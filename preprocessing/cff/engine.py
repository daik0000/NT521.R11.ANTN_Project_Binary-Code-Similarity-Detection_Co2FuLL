"""Detection on a binary (detect.py), and recognize -> resolve -> patch on one function."""
from __future__ import annotations

import importlib
import pkgutil
from functools import lru_cache

from binutil import BinaryInfo
from cff.graph import build_cfg, linear_cfg, list_functions


class NotFlattened(Exception):
    """Raised by a recognizer to give a reason (the next recognizer is still tried)."""


@lru_cache(maxsize=1)
def signatures() -> tuple:
    from cff import signatures as pkg
    out = []
    for m in sorted(pkgutil.iter_modules(pkg.__path__), key=lambda m: m.name):
        out += importlib.import_module(f"{pkg.__name__}.{m.name}").SIGNATURES
    return tuple(out)


# ----------------------------------------------------------------------------- detection
def scan(insns: list) -> dict:
    """{signature: strength} from a linear piece of code, for the signatures with scan()."""
    return {s.name: s.scan(insns) for s in signatures() if hasattr(s, "scan")}


def flags(name: str, strength: int) -> bool:
    return strength >= next(s.scan_min for s in signatures() if s.name == name)


def detect_functions(md, info: BinaryInfo) -> dict:
    """{function: (signature, strength)} for the signatures with detect()."""
    sigs = [s for s in signatures() if hasattr(s, "detect")]
    out = {}
    for name, start, end in list_functions(info, md) if sigs else []:
        blocks = linear_cfg(list(md.disasm(info.read_va(start, end - start), start)))
        for s in sigs:
            n = s.detect(blocks) if blocks else 0
            if n:
                out[name] = (s.name, n)
                break
    return out


def removable(names) -> bool:
    """Can a function found by one of these signatures be unflattened?"""
    return any(s.name in names and hasattr(s, "recognize") for s in signatures())


# ----------------------------------------------------------------------------- removal
def recognize(blocks: dict) -> tuple:
    """(model of the first recognizer that accepts the function or None, last reason)."""
    reason = None
    for sig in signatures():
        if not hasattr(sig, "recognize"):           # detection only
            continue
        try:
            model = sig.recognize(blocks)
        except NotFlattened as exc:
            reason = str(exc)
            continue
        if model is not None:
            return model, None
    return None, reason


def unflatten_function(md, info: BinaryInfo, emu, name: str, start: int, end: int) -> tuple:
    """Return (report_dict, list_of_patches[(va, bytes)])."""
    from cff.patcher import encode
    from cff.resolver import Resolver
    rep = {"name": name, "address": hex(start), "flattened": False}
    blocks = build_cfg(md, info, start, end)
    if not blocks:
        rep["error"] = "no code"
        return rep, []
    model, reason = recognize(blocks)
    if model is None:
        if reason:
            rep["error"] = reason
        return rep, []
    base, disp = model.state
    rep.update(flattened=True, signature=model.signature, state_slot=f"{base}{disp:+#x}",
               dispatcher_blocks=len(model.dispatcher), loop_entry=hex(model.loop_entry),
               loop_end=hex(model.loop_end))

    resolver = Resolver(emu, model, blocks)
    patches, unresolved = [], []
    for edge in model.back_edges:
        succ = resolver.resolve(edge)
        patch = encode(succ, edge) if succ else None
        if patch:
            patches.append(patch)
        else:
            unresolved.append(hex(edge.block))
    rep.update(states=len(resolver.cache), patched_blocks=len(patches), unresolved_blocks=unresolved)
    return rep, patches
