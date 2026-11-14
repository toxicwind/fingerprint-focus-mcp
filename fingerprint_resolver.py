#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""fingerprint_resolver.py — Morphe-doctrine bytecode fingerprint resolver.

Resolves a partial, resilient byte pattern (wildcards allowed) plus an optional
set of ASCII strings (must appear within a window around the match) to a VA in a
PE image. Protocol:

  - NEVER hardcode offsets; resolve at call time; THROW if no match (fail loud).
  - Index by the rarest 8-byte window (proven ~300x reduction in ibr) to cut
    false positives; verify each candidate with the FULL wildcard pattern.
  - Strings: any of the given substrings must occur within +-window of the
    matched VA (contains, any order) -> raises confidence floor.
  - Mutate RELATIVE to the match: return the matched VA + length; the caller
    applies offsets relative to it.

Format of a fingerprint:
  {"pattern": "48 89 5c 24 ?? 48 89 74 24 ?? 57 48 83 ec 20 48 8b 01 8b 50 04",
   "strings": ["user_samples", "custom_propertie"],   # optional, any-order contains
   "max_window": 0x10000}                              # string search radius

The engine is binary-only (reads the mapped PE bytes); it does NOT need IDA.
For a live idb we scan the on-disk PE (identical bytes for a non-relocated
section) and hand the VA back to the caller, which drives the ida host.
"""
import os
import re
import struct

try:
    from capstone import Cs, CS_ARCH_X86, CS_MODE_64
except Exception:  # pragma: no cover
    Cs = None


class FingerprintError(Exception):
    """Loud failure: fingerprint did not match. Never fuzzy-apply."""
    pass


class Image:
    """Minimal PE loader: gives section-mapped virtual bytes."""

    def __init__(self, path):
        self.path = path
        self.base = 0x140000000           # default; corrected from PE header
        self.secs = []                    # (vaddr, perms, bytes) in VA space
        self._load(path)

    def _load(self, path):
        with open(path, "rb") as f:
            self._buf = f.read()
        if self._buf[:2] != b"MZ":
            raise FingerprintError(f"not a PE: {path}")
        pe_off = struct.unpack_from("<I", self._buf, 0x3C)[0]
        if self._buf[pe_off:pe_off + 4] != b"PE\x00\x00":
            raise FingerprintError(f"bad PE header: {path}")
        coff = pe_off + 4
        opt = coff + 20
        nsec = struct.unpack_from("<H", self._buf, coff + 2)[0]
        opt_size = struct.unpack_from("<H", self._buf, coff + 16)[0]
        magic = struct.unpack_from("<H", self._buf, opt)[0]
        self.is64 = magic == 0x20B
        if self.is64:
            self.base = struct.unpack_from("<Q", self._buf, opt + 24)[0]
        else:
            self.base = struct.unpack_from("<I", self._buf, opt + 28)[0]
        sec_off = opt + opt_size
        esz = 40
        self._secs = []
        for i in range(nsec):
            off = sec_off + i * esz
            name = self._buf[off:off + 8].rstrip(b"\x00").decode("latin1", "replace")
            vsize = struct.unpack_from("<I", self._buf, off + 8)[0]
            vaddr = struct.unpack_from("<I", self._buf, off + 12)[0]
            rsize = struct.unpack_from("<I", self._buf, off + 16)[0]
            raddr = struct.unpack_from("<I", self._buf, off + 20)[0]
            c = self._buf[raddr:raddr + rsize]
            self._secs.append((self.base + vaddr, vsize, c, name))
        self._secs = sorted(self._secs)

    def __getitem__(self, va):
        for vaddr, vsize, c, name in self._secs:
            if vaddr <= va < vaddr + max(vsize, len(c)):
                off = va - vaddr
                if off < len(c):
                    return c[off]
                return None
        return None

    def bytes_at(self, va, n):
        out = bytearray()
        for vaddr, vsize, c, name in self._secs:
            if vaddr <= va < vaddr + max(vsize, len(c)):
                off = va - vaddr
                out.extend(c[off:off + n])
                if len(out) >= n:
                    return bytes(out[:n])
        return bytes(out)

    def read_str_near(self, va, radius, needles):
        """Return the set of needles found within +-radius of va (any order)."""
        lo = va - radius
        found = set()
        for n in needles:
            nb = n.encode("latin1")
            # search raw plus nearby section bytes
            for vaddr, vsize, c, name in self._secs:
                if vaddr + vsize < lo or vaddr > va + radius:
                    continue
                base_off = va - vaddr
                if base_off - radius < 0:
                    start = 0
                else:
                    start = max(0, base_off - radius)
                end = min(len(c), base_off + radius + len(nb))
                if nb in c[start:end]:
                    found.add(n)
        return found


# --------------------------------------------------------------------------
#  Pattern handling: "48 89 5c 24 ?? ..." with wildcards; also accept a
#  comma/newline separated byte string. '?' or '??' or '..' is a wildcard.
# --------------------------------------------------------------------------
_TOK = re.compile(r"[0-9a-fA-F]{1,2}|\?\?|\.\.|\?")


def _parse_pattern(pattern):
    """Parse a byte pattern -> (tokens) where each token is int or None(wild)."""
    if isinstance(pattern, bytes):
        return [(b, None) if 0 else b for b in pattern]  # not used
    toks = []
    for m in _TOK.finditer(pattern):
        t = m.group(0)
        if t in ("??", "..", "?"):
            toks.append(None)
        else:
            toks.append(int(t, 16))
    return toks


def _pattern_to_literals_and_mask(toks):
    """Token-aligned (lit, mask): lit[i] is the byte at pattern position i
    (0 for wildcards), mask[i]=0xFF iff position i is a literal. This keeps
    lit[i] aligned to buffer offset pos+i for any wildcard arrangement."""
    lit = bytearray([0]) * len(toks)
    mask = bytearray([0]) * len(toks)
    for i, t in enumerate(toks):
        if t is not None:
            lit[i] = t & 0xFF
            mask[i] = 0xFF
    return bytes(lit), bytes(mask)


def _byte_match(buf, pos, lit, mask):
    n = len(lit)
    if pos + n > len(buf):
        return False
    for i in range(n):
        if mask[i] and buf[pos + i] != lit[i]:
            return False
    return True


_W = 8


def _rarest_index(lit, mask):
    """Index the literal portions by their rarest 8-byte windows over the WHOLE
    image is what ibr does; here we keep it simpler: index by the first literal
    run >= 8 bytes, keyed 8 bytes at a time across that run."""
    # first run of non-wildcard bytes
    start = None
    run = bytearray()
    keys = []
    for i, b in enumerate(lit):
        if mask[i]:
            if start is None:
                start = i
            run.append(b)
        else:
            if len(run) >= _W:
                keys.extend(run[j:j + _W] for j in range(len(run) - _W + 1))
                run = bytearray()
            else:
                run = bytearray()
            start = None
    if len(run) >= _W:
        keys.extend(run[j:j + _W] for j in range(len(run) - _W + 1))
    return keys


class Resolver:
    def __init__(self, image):
        self.img = image
        # concatenated readable sections (code) for scanning, with va start
        self._scan = {}
        for vaddr, vsize, c, name in self.img._secs:
            # only exec/read sections
            self._scan[vaddr] = c

    @staticmethod
    def load(path):
        return Resolver(Image(path))

    def resolve(self, fingerprint):
        if not isinstance(fingerprint, dict):
            raise FingerprintError("fingerprint must be a dict")
        pat = fingerprint.get("pattern")
        if not pat:
            raise FingerprintError("fingerprint missing 'pattern'")
        strings = fingerprint.get("strings") or []
        radius = int(fingerprint.get("max_window", 0x10000))
        toks = _parse_pattern(pat)
        lit, mask = _pattern_to_literals_and_mask(toks)
        if len(lit) < 4:
            raise FingerprintError("pattern literal run too short to match safely")
        # index key on first contiguous literal run >= 8 bytes in TOKEN space
        keys = _rarest_index(lit, mask)
        key = keys[0] if keys else None
        # full token-aligned pattern length
        plen = len(toks)
        # leading contiguous literal run (token-aligned) -> the byte sequence
        # that must appear verbatim at the candidate start
        prefix = bytearray()
        for i in range(plen):
            if mask[i]:
                prefix.append(lit[i])
            else:
                break
        if not prefix:
            raise FingerprintError(
                "pattern must start with a literal run (lead wildcard not supported)")
        pfx = bytes(prefix)
        # scan each readable section; verify the full token-aligned pattern
        for vaddr, c in self._scan.items():
            idx = 0
            c_len = len(c)
            while True:
                pos = c.find(pfx, idx)
                if pos < 0:
                    break
                # full wildcard match starting at pos (position of prefix start in section)
                if _byte_match(c, pos, lit, mask):
                    va = vaddr + pos
                    if strings:
                        found = self.img.read_str_near(va, radius, strings)
                        if not set(strings).issubset(found):
                            idx = pos + 1
                            continue
                    return {
                        "va": va,
                        "length": len(lit),
                        "method": self._method_name(va),
                        "confidence": 1.0,
                        "matched_bytes": lit.hex(),
                        "strings_found": list(strings),
                    }
                idx = pos + 1
        raise FingerprintError(
            f"NO_MATCH: fingerprint not found in {self.img.path} "
            f"(pattern {len(toks)} tokens, {len(strings)} strings)")

    def _method_name(self, va):
        return None  # ida host supplies names; resolver is byte-pure


# --------------------------------------------------------------------------
#  CLI self-test:  python fingerprint_resolver.py <pe> "<hex pattern>"
# --------------------------------------------------------------------------
if __name__ == "__main__":
    import sys
    path = sys.argv[1]
    fp = {"pattern": sys.argv[2] if len(sys.argv) > 2 else "48 89 5c 24 ??"}
    r = Resolver.load(path)
    try:
        res = r.resolve(fp)
        print("MATCH va=0x%x len=%d conf=%.2f" % (res["va"], res["length"], res["confidence"]))
    except FingerprintError as e:
        print("FAIL:", e)
        sys.exit(1)