# fingerprint-focus MCP — Morphe-doctrine bytecode fingerprint prober

Resolves a **resilient bytecode fingerprint** to a VA in a PE binary and couples
to **desktop window focus** for the owning IDA host. Installed DIRECTLY into
`~/.omp/agent/mcp.json` (stdio, like `desktop-gui`), NOT via thresher.

## Doctrine (Morphe, from MORPHE_REF.md)
- NEVER hardcode offsets — updates shift everything.
- Describe a site by a **partial, resilient FINGERPRINT**: hex byte pattern with
  `??`/`..` wildcards + optional ASCII strings the site must contain.
- Resolve at call time; **fail loud** (never fuzzy-apply to a wrong site).
- Index by the **rarest 8-byte window** (proven ~300x false-positive cut in the
  `ida-better-reverse` ibr plugin), verify with the full wildcard pattern.

## Files
- `fingerprint_resolver.py` — byte-pure engine: PE loader (hand-rolled PE32/PE32+
  section parser), wildcard pattern matcher, co-located-string constraint,
  rarest-window indexing. `Resolver.load(path).resolve({pattern, strings, ...})`.
- `server.py` — FastMCP stdio server exposing the tools below; silent banner
  (FastMCP 3.4 `Settings().show_server_banner=False` + a stdout filter shim that
  captures the real write once and drops figlet pixels, exactly like
  `desktop-mcp-launch.py`).

## Tools
- `fingerprint_list_binaries()` -> live ida hosts (pid + binary), from the
  process table's `__omp_worker_ida_host` workers.
- `fingerprint_resolve(binary, pattern, strings?, max_window?)` -> `{va, length,
  confidence, matched_bytes, strings_found, host_pid}`. Raises NO_MATCH on
  failure (fail loud).
- `fingerprint_focus(binary, va)` -> focus the host's window, or report headless.
- `fingerprint_couple(binary, pattern, focus?)` -> resolve (and focus) in one call.

## Install
Entry in `~/.omp/agent/mcp.json`:
    "fingerprint-focus": {
      "type": "stdio",
      "command": "C:\\Python315\\python.exe",
      "args": ["C:\\Users\\beebe\\bin\\fingerprint-mcp\\server.py"],
      "env": {"FP_IDBS_DIR": "C:\\Users\\beebe\\.omp\\agent\\idbs",
              "FASTMCP_SHOW_SERVER_BANNER": "false"}
    }

## Prove / self-test
    python fingerprint_resolver.py <pe> "<hex pattern>"   # CLI match
Resolves the Objekt64 create-dispatcher to 0x18002d8f0 (verified exact).

## Acceleration for Objekt
The Objekt descriptor-decode (CStaticSampleData/IAudioReader -> +0x2e0 voice
array) needs Hex-Rays data-flow on the load subroutines. With fingerprint-focus
the load-pattern survives any rebuild: fingerprint the `0x18001fb00` load-append
byte signature, resolve it in the live Objekt64.dll idb, and drive the host
window — per the Morphe doctrine (see waw_notes/FINGERPRINT_FOCUS_MCP.md design).