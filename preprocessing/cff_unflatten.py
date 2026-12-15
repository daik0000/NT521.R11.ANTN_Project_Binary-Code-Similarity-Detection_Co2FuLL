"""Control-flow-flattening and opaque-predicate removal on the binary (step 0.2c).

Runs *before* the decompiler (design 5.4, "pre-pass" option) and patches a copy of the
binary in place, function by function, in this order:

  fla   cff/      one recognizer per kind of flattening in cff/signatures/; the dispatcher
                  is emulated to find the real successors, then bypassed (dead code)
  bcf   opaque/   one file per family of opaque predicates in opaque/signatures/
  sub   sub_simplify.py

Scope / limits: the only flattening that can be removed so far is OLLVM's as emitted at -O0 (state
in a stack slot). Register-allocated state (-O2 builds), indirect dispatchers (jump
tables) and non-x86 architectures are not handled.

Usage:
  python cff_unflatten.py <in> <out>
"""
from __future__ import annotations

import json
from dataclasses import replace
from pathlib import Path

from binutil import BinaryInfo, capstone_for, load_binary
from cff.engine import unflatten_function
from cff.graph import build_cfg, is_state_constant as _is_state_constant, list_functions  # noqa: F401
from cff.resolver import DispatcherEmulator
from opaque import engine as opaque_engine
from opaque.signatures.ollvm import _patch_opaque_loads, find_opaque_globals  # noqa: F401


def unflatten_binary(in_path, out_path, patch_opaque_loads: bool = True,
                     simplify_sub: bool | None = None) -> dict:
    """Patch every flattened function; write the result to out_path.

    With `patch_opaque_loads`, the opaque predicates known to opaque/signatures/ are
    removed from the binary (opaque/engine.py), so it is clean for any decompiler.
    Without it the OLLVM globals are only reported, for the Ghidra script.

    `simplify_sub` (sub_simplify.py) rewrites OLLVM instruction substitution back
    to the original operations, after the CFF / BCF patches. None (default): only
    when detect's sub_pattern fires on the input, also with --force, so a clean
    binary is never touched; True / False force it on / off. x86-64 only.
    """
    info = load_binary(in_path)
    md = capstone_for(info)
    report = {"input": str(in_path), "output": str(out_path), "supported": md is not None,
              "functions": [], "opaque_globals": [], "patches": 0}
    data = bytearray(info.data)
    if md is None:
        Path(out_path).write_bytes(data)
        report["error"] = f"architecture {info.arch} not supported"
        return report
    funcs = list_functions(info, md)
    emu = DispatcherEmulator(info)
    for name, start, end in funcs:
        try:
            rep, patches = unflatten_function(md, info, emu, name, start, end)
        except Exception as exc:  # never break the pipeline on one function
            rep, patches = {"name": name, "address": hex(start), "error": repr(exc)}, []
        if rep.get("flattened"):
            report["functions"].append(rep)
        for va, code in patches:
            off = info.va_to_offset(va)
            if off is None:
                continue
            data[off:off + len(code)] = code
            report["patches"] += 1
    if patch_opaque_loads:
        # works on the *patched* bytes: with -fla the predicate often sits in the
        # condition that the CFF patch just relocated, so its old address is gone
        bcf = opaque_engine.remove(md, info, funcs, data)
        ollvm = bcf.pop("ollvm_bcf")
        report["opaque_globals"] = ollvm["globals"]
        if ollvm["globals"]:
            report["opaque_loads_patched"] = ollvm["loads_patched"]
            report["opaque_loads_skipped"] = ollvm["loads_skipped"]
        report["opaque_predicates"] = bcf
    else:
        report["opaque_globals"] = [hex(a) for a in find_opaque_globals(md, info, funcs)]
    report["substitution"] = _simplify_substitution(md, info, funcs, data, simplify_sub)
    Path(out_path).write_bytes(bytes(data))
    return report


def _simplify_substitution(md, info: BinaryInfo, funcs: list, data: bytearray, enabled) -> dict:
    import time
    import config
    from detect import scan_code_patterns
    rep: dict = {"enabled": False}
    if enabled is False:
        rep["reason"] = "disabled"
        return rep
    if info.arch != "x86_64":
        rep["reason"] = f"x86-64 only ({info.arch})"
        return rep
    if enabled is None:
        n = scan_code_patterns(info)["sub_patterns"]
        rep["sub_patterns"] = n
        if n < config.SUB_MIN_PATTERNS:
            rep["reason"] = f"sub_pattern not detected ({n} < {config.SUB_MIN_PATTERNS})"
            return rep
    from sub_simplify import simplify_functions
    t0 = time.time()
    rep.update(simplify_functions(md, replace(info, data=bytes(data)), funcs, data))
    rep["enabled"], rep["seconds"] = True, round(time.time() - t0, 1)
    return rep


if __name__ == "__main__":
    import argparse

    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("input")
    ap.add_argument("output")
    a = ap.parse_args()
    print(json.dumps(unflatten_binary(a.input, a.output), indent=2))
