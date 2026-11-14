# fingerprint-focus MCP — design (emergent tool, 2026-11-14)

## What it is
A real MCP server (installed DIRECTLY into `~/.omp/agent/mcp.json`, stdio, like
`desktop-gui` — NOT via thresher) that:
1. resolves a **resilient bytecode fingerprint** to a site in a **live idb**
   (the running omp ida hosts on Objekt64.dll / Reason.exe / RRP.vst3 / etc.),
2. **couples to desktop window focus** (bring the window showing that site
   forward).

It is the Morphe-doctrine prober the user parked when the Objekt pivot hit, and
it directly accelerates the Objekt descriptor-decode (it is the missing
acceleration for the "needs decompiler" gate): a fingerprint for
`0x18001fb00`'s load-pattern survives even if offsets shift.

## Doctrine (Morphe, from MORPHE_REF.md — apply to ANY binary)
- NEVER hardcode offsets/indices — updates shift everything.
- Describe a location by a **partial, resilient FINGERPRINT**:
  - `opcodes` / bytes pattern (with wildcards, `??` or `..`)
  - `strings` literals appearing anywhere in the method (contains, any order)
  - `custom` predicates
- Resolve at call time; **mutate relative to the match**; **throw if no match**
  (fail loud, never fuzzy-apply to a wrong site).
- Keep a `_matchOrNull` cache: resolve once, stick.

## Surface (MCP tools exposed)
- `fingerprint_list_idbs()` -> ids of live ida hosts + their on-disk binaries
  (from `C:\Users\beebe\.omp\agent\idbs\*`, dir = sha256 of path).
- `fingerprint_resolve({binary, arch, fingerprint})` ->
  `{va, matched_bytes, method, confidence, anchors_found}`. Loads the on-disk
  binary (MZ/PE) or the idb-mapped bytes, indexes, scans, returns the VA.
  Fail-loud: raises `NO_MATCH` if the fingerprint isn't found.
- `fingerprint_focus({binary, va})` -> resolves the owning ida host and brings
  its desktop window forward (via window-focus hook; no window => returns the
  host pid + says no GUI).
- `fingerprint_couple({binary, fingerprint})` -> resolve then focus in one call
  (the "predict + surface" primitive the user asked for).

## Resolution engine (borrow the proven ibr approach, keep it simple)
Reference: `C:\Users\beebe\dev\ida-plugins\ida-better-reverse\src\ibr\core\fingerprint.py`
- Index anchors by their **rarest 8-byte window** (not prefix) to cut false
  positives ~300x (proven in ibr: 4.5k colliding prefixes -> 11.6k distinct
  keys, largest bucket 7).
- Accept a fingerprint as a **partial byte pattern** (wildcards allowed) + a
  **list of strings** the method must contain.
- Score = fraction of anchors/strings present; pick best; **loud-fail if none**.

## Focus coupling
- Resolve to `va` -> find which live ida host owns that binary (from the ida
  host list; binary path match) -> ask the desktop-control/focus MCP (directly
  installed, already verified live) to bring that host's PID window forward.
- If the ida host has no GUI (headless `__omp_worker_ida_host`), return
  `{host, pid, gui:false}` so the caller surfaces it in a terminal tab instead.

## Install (mirror desktop-gui, the proven stdio pattern)
Add to `~/.omp/agent/mcp.json` `mcpServers`:
    "fingerprint-focus": {
      "type": "stdio",
      "command": "C:\\Python315\\python.exe",
      "args": ["C:\\Users\\beebe\\bin\\fingerprint-mcp\\server.py"],
      "env": {"FP_IDBS_DIR": "C:\\Users\\beebe\\.omp\\agent\\idbs"}
    }
Server is a stdio JSON-RPC server (FastMCP, banner silenced like
desktop-mcp-launch.py). No thresher involvement.

## Acceleration for Objekt
The Objekt descriptor decode currently needs Hex-Rays on `0x18001fb00` (idat
batch fails license-init). With fingerprint-focus I can fingerprint the load
subroutine's byte signature (the ctor ctors + append pattern), resolve it in the
live Objekt64.dll idb across any rebuild, and focus the host window to patch/
comment — surviving version shifts per the Morphe doctrine.

## Deliverables / acceptance
- [ ] server.py implements list_idbs / resolve / focus / couple (FastMCP stdio)
- [ ] installed in omp mcp.json (direct, not thresher)
- [ ] prove end-to-end: resolve a site in live Objekt64.dll idb (e.g. the
      load-append byte sig), focus the host window
- [ ] document in the estate product and commit