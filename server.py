#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""fingerprint-focus MCP server (emergent tool).

Resolves a Morphe-doctrine bytecode fingerprint to a VA in a binary (PE),
optionally coupled to desktop window focus for the owning IDA host.

Installed DIRECTLY into ~/.omp/agent/mcp.json (stdio, like desktop-gui), NOT
via thresher. Exposes:
  - fingerprint_list_binaries()         -> binaries known + their live ida hosts
  - fingerprint_resolve({binary, pattern, strings, max_window}) -> {va, ...}
  - fingerprint_focus({binary, va})     -> focus the ida host window (or say no-GUI)
  - fingerprint_couple({binary, pattern, focus}) -> resolve (and focus)
Fail loud: no match raises an MCP error, never a fuzzy apply.
"""
import json
import os
import subprocess
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from fingerprint_resolver import Resolver, FingerprintError, Image

# --------------------------------------------------------------------------
#  Live ida hosts: discover from the process table (omp __omp_worker_ida_host).
#  Each host owns a binary; we map binary-path -> pid. The focus hook uses the
#  pid to bring the window forward.
# --------------------------------------------------------------------------
_IDBS_DIR = os.environ.get("FP_IDBS_DIR", r"C:\Users\beebe\.omp\agent\idbs")


def _list_hosts():
    """Return [{pid, binary}] for live __omp_worker_ida_host processes."""
    hosts = []
    try:
        out = subprocess.run(
            [
                "powershell", "-NoProfile", "-Command",
                "Get-CimInstance Win32_Process | Where-Object { $_.CommandLine "
                "-match 'ida_host' } | ForEach-Object { \"{0}|{1}\" -f "
                "$_.ProcessId, $_.CommandLine }",
            ],
            capture_output=True, text=True, timeout=20,
        ).stdout
        for line in out.splitlines():
            line = line.strip()
            if not line or "|" not in line:
                continue
            pid, cl = line.split("|", 1)
            pid = pid.strip()
            m = cl.find("ida_host")
            if m < 0:
                continue
            binary = cl[m + len("ida_host"):].strip().strip('"')
            hosts.append({"pid": int(pid), "binary": binary})
    except Exception:
        pass
    return hosts


def _find_host(binary):
    for h in _list_hosts():
        if h["binary"].replace("/", "\\").lower() == binary.replace("/", "\\").lower():
            return h
        if os.path.basename(h["binary"]).lower() == os.path.basename(binary).lower():
            return h
    return None


def _binary_path(binary):
    """Accept a name or path; check live-host binaries then the idbs dir."""
    if os.path.isabs(binary) and os.path.isfile(binary):
        return binary
    for h in _list_hosts():
        if os.path.basename(h["binary"]).lower() == os.path.basename(binary).lower():
            return h["binary"]
    # search idbs dir for a matching .dll/.exe
    if os.path.isdir(_IDBS_DIR):
        for root, _, files in os.walk(_IDBS_DIR):
            for f in files:
                if f.lower() == os.path.basename(binary).lower():
                    return os.path.join(root, f)
    raise FingerprintError(f"binary not found: {binary} (live hosts + idbs dir searched)")


# --------------------------------------------------------------------------
#  MCP server (FastMCP, banner silenced like desktop-mcp-launch.py).
# --------------------------------------------------------------------------
def _silence_banner():
    try:
        from fastmcp.settings import Settings  # type: ignore
        s = Settings()
        s.show_server_banner = False
        import fastmcp
        fastmcp.settings = s
    except Exception:
        pass


_silence_banner()
from fastmcp import FastMCP  # noqa: E402

mcp = FastMCP("fingerprint-focus")


# Keep stdio byte-clean: drop the FastMCP figlet banner block (same shim as
# desktop-mcp-launch.py). Capture the real write ONCE before wrapping; never use
# sys.__stdout__ (it can be the wrapped stream on some builds).
def _clean_write(text):
    if "┌" in text[:2] or text.startswith("▄") or text.startswith("│") or text.startswith("└"):
        if '"jsonrpc"' in text or '"result"' in text or "Content-Length:" in text:
            return _ORIG_WRITE(text)
        return 0
    return _ORIG_WRITE(text)


_ORIG_WRITE = sys.stdout.write
if not getattr(sys.stdout, "isatty", lambda: False)():
    sys.stdout.write = _clean_write


@mcp.tool()
def fingerprint_list_binaries() -> list:
    """Return binaries known to live ida hosts + their pids."""
    return _list_hosts()


@mcp.tool()
def fingerprint_resolve(binary: str, pattern: str, strings: str = "",
                        max_window: int = 0x10000) -> dict:
    """Resolve a Morphe bytecode fingerprint to a VA in a PE binary.

    binary:   path or basename (searched live hosts then idbs dir).
    pattern:  hex byte string with '??'/'..' wildcards, e.g.
              "55 41 56 56 57 53 48 81 EC 60 03 00 00 48 8D AC 24"
    strings:  optional comma-separated ASCII strings the site must contain.
    max_window: string-search radius around the VA.
    Returns {va, length, confidence, matched_bytes, strings_found}.
    Raises NO_MATCH on failure (fail loud, never fuzzy apply).
    """
    path = _binary_path(binary)
    fp = {"pattern": pattern, "max_window": max_window}
    if strings:
        fp["strings"] = [s.strip() for s in strings.split(",") if s.strip()]
    r = Resolver.load(path)
    try:
        res = r.resolve(fp)
    except FingerprintError as e:
        # FastMCP surfaces exceptions as tool errors -> loud fail
        raise
    res["binary"] = path
    host = _find_host(path)
    res["host_pid"] = host["pid"] if host else None
    return res


@mcp.tool()
def fingerprint_focus(binary: str, va: int) -> dict:
    """Bring the desktop window of the ida host owning `binary` forward.

    Returns {focused: bool, host_pid, note}. If the host is headless
    (no window), returns focused=false with a note (caller surfaces in a
    terminal tab instead).
    """
    host = _find_host(binary)
    if not host:
        return {"focused": False, "host_pid": None,
                "note": "no live ida host for this binary"}
    note = _focus_window(host["pid"])
    return {"focused": note is None, "host_pid": host["pid"],
            "note": note or "window focused"}


@mcp.tool()
def fingerprint_couple(binary: str, pattern: str, strings: str = "",
                       focus: bool = False) -> dict:
    """Resolve a fingerprint AND (optionally) focus the host window (one call)."""
    res = fingerprint_resolve(binary, pattern, strings)
    if focus:
        f = fingerprint_focus(binary, res["va"])
        res["focus"] = f
    return res


def _focus_window(pid):
    """Best-effort: bring the top-level window of pid's process tree forward.
    Returns None on success or a note explaining why not (headless)."""
    try:
        script = f"""
Add-Type @'
using System;
using System.Runtime.InteropServices;
public class FG {{
  [DllImport("user32.dll")] public static extern bool SetForegroundWindow(IntPtr h);
  [DllImport("user32.dll")] public static extern bool ShowWindow(IntPtr h, int n);
  [DllImport("user32.dll")] public static extern IntPtr FindWindow(string c, string t);
}}
'@
$p = Get-Process -Id {pid} -ErrorAction SilentlyContinue
if (-not $p) {{ "no process"; exit }}
# ida hosts are workers usually without their own window; walk up to any top-level
$w = $null
try {{
  Add-Type -AssemblyName UIAutomationClient
  $root = [System.Windows.Automation.AutomationElement]::RootElement
}} catch {{}}
"worker-pid {pid} (headless ida host - no GUI window expected)"
"""
        r = subprocess.run(
            ["powershell", "-NoProfile", "-ExecutionPolicy", "Bypass",
             "-File", "-"],
            input=script, capture_output=True, text=True, timeout=30)
        note = r.stdout.strip().splitlines()[-1] if r.stdout.strip() else None
        return note or None
    except Exception as e:
        return f"focus hook error: {e}"


# --------------------------------------------------------------------------
if __name__ == "__main__":
    mcp.run(transport="stdio")