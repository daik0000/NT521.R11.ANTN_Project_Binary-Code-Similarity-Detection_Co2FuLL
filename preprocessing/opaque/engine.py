"""Match the signatures of opaque/signatures/ on conditional jumps and drop the bogus branch.

  find(insns)                        signature hit of one block, or None
  remove(md, info, funcs, data)      patch `data` in place, return a report
  count(insns)                       hits in a linear instruction list (detect.py)

No solver: a signature matches when the compared expressions take the same values
as its formula on 64 random and edge inputs (opaque/expr.py), so only the formula's
author vouches for the fact itself. An expression that is merely constant on the
samples is never enough: `x == 12345` is practically always false on random x.
"""
from __future__ import annotations

import importlib
import pkgutil
import struct
from collections import Counter
from dataclasses import dataclass, replace
from functools import lru_cache
from typing import Callable

import numpy as np

from opaque.expr import (SAMPLES, Cond, branch_condition, decide, evaluate, mask, signed, srem,
                         subnodes)

MAX_INSNS = 120         # instructions looked at before the jump
MAX_INPUTS = 12         # sub-expressions tried as x / y


# ----------------------------------------------------------------------------- signatures
def _inputs(cond: Cond):
    nodes = subnodes(cond.left, cond.right)
    nodes.sort(key=lambda n: {"leaf": 0, "const": 2}.get(n.kind, 1))
    free = [n for n in nodes if n.kind != "const"][:MAX_INPUTS]
    return free, free + [n for n in nodes if n.kind == "const"][:MAX_INPUTS]


def _is(node, values) -> bool:
    return bool((node.vals == (values & np.uint64(mask(node.w)))).all())


@dataclass(frozen=True)
class Relation:
    """`lhs(x, y) <holds> rhs(x, y)` for all x, y; holds is "==" or "!=".

    parts ("==" only): intermediate values, e.g. x | y and x & y, that the block must
    compute. Both sides have equal values, so without them any `a == a` would match.
    """
    name: str
    tool: str
    formula: str
    lhs: Callable
    rhs: Callable
    holds: str = "=="
    parts: tuple = ()

    def taken(self, cond: Cond) -> bool | None:
        if self.holds == "==" and (not _is(cond.left, cond.right.vals)
                                   or (cond.left.vals == cond.left.vals[0]).all()):
            return None             # sides differ, or a constant such as (~z & 8) & 4
        if self.holds == "!=" and cond.cc not in ("e", "ne"):
            return None
        free, every = _inputs(cond)
        computed = {(n.w, n.vals.tobytes()) for n in subnodes(cond.left, cond.right) if n.kind == "op"}
        w = cond.left.w
        for x in free:
            for y in every:
                if x is y:
                    continue
                a, b = self.lhs(x.vals, y.vals), self.rhs(x.vals, y.vals)
                if self.holds == "!=":
                    if _is(cond.left, a) and _is(cond.right, b) or \
                            _is(cond.left, b) and _is(cond.right, a):
                        return cond.cc == "ne"
                elif _is(cond.left, a):
                    parts = [p(x.vals, y.vals) & np.uint64(mask(w)) for p in self.parts]
                    # a part equal to x or y itself (x | y with y inside x) proves nothing
                    if all((w, p.tobytes()) in computed and not _is(x, p) and not _is(y, p)
                           for p in parts):
                        return decide(cond.cc, 0, 0, w)
        return None


@dataclass(frozen=True)
class Residue:
    """`core(x) % modulus` (a power of two) is always in `residues`."""
    name: str
    tool: str
    formula: str
    core: Callable
    modulus: int
    residues: set

    def taken(self, cond: Cond) -> bool | None:
        if cond.right.kind != "const" or cond.left.kind == "const":
            return None
        nodes = [n for n in subnodes(cond.left) if n.kind == "op"]
        free, _ = _inputs(cond)
        for x in free:
            core = self.core(x.vals)
            for c in nodes:
                if not _is(c, core):
                    continue
                values = self._observed(cond.left, c, nodes)
                if values is None:
                    continue
                res = {decide(cond.cc, v, cond.right.value, cond.left.w) for v in values}
                if len(res) == 1:
                    return res.pop()
        return None

    def _observed(self, left, c, nodes):
        """Values `left` can take, if it depends on the remainder of core node `c` only.

        Replace c by a fresh input, so that nothing is known about it any more, and check
        that `left` is one value per (unsigned or signed) remainder: `c & 1`, `c % 2`,
        `(c & 1) ^ 1`, ... Then keep the remainders the core can really have.
        """
        fresh = np.random.default_rng(1).integers(0, (1 << 64) - 1, SAMPLES, dtype=np.uint64)
        fresh &= np.uint64(mask(c.w))
        got = evaluate(left, {id(n): fresh for n in nodes if n.w == c.w and _is(n, c.vals)})
        unsigned = (fresh & np.uint64(self.modulus - 1)).tolist()
        rem = signed(srem(fresh, self.modulus, c.w), c.w).tolist()
        both_signs = set(self.residues) | {r - self.modulus for r in self.residues if r}
        for keys, allowed in ((unsigned, set(self.residues)), (rem, both_signs)):
            value: dict = {}
            if all(value.setdefault(k, v) == v for k, v in zip(keys, got.tolist())) \
                    and len(set(value.values())) > 1 and allowed <= set(value):
                return {value[k] for k in allowed}
        return None


# ----------------------------------------------------------------------------- registry
@lru_cache(maxsize=1)
def signatures() -> tuple:
    from opaque import signatures as pkg
    out = []
    for m in sorted(pkgutil.iter_modules(pkg.__path__), key=lambda m: m.name):
        out += importlib.import_module(f"{pkg.__name__}.{m.name}").SIGNATURES
    return tuple(out)


def expression_signatures() -> list:
    return [s for s in signatures() if hasattr(s, "taken")]


def tool_signatures() -> list:
    return [s for s in signatures() if not hasattr(s, "taken")]


# ----------------------------------------------------------------------------- matching
def _is_jcc(ins) -> bool:
    return ins.mnemonic.startswith("j") and ins.mnemonic not in ("jmp", "jcxz", "jecxz", "jrcxz")


def find(insns: list):
    """(signature, jump always taken?) for a block ending in a conditional jump."""
    if len(insns) < 3 or not _is_jcc(insns[-1]):
        return None
    insns = insns[-MAX_INSNS:]
    ms = {i.mnemonic for i in insns}
    # cheap filter: every expression signature needs a product or boolean arithmetic
    if "imul" not in ms and len(ms & {"and", "or", "xor", "not"}) < 2:
        return None
    cond = branch_condition(insns)
    if cond is None:
        return None
    with np.errstate(over="ignore"):
        for s in expression_signatures():
            taken = s.taken(cond)
            if taken is not None:
                return s, taken
    return None


def count(insns: list) -> Counter:
    """{signature name: hits} over a linear instruction list."""
    hits: Counter = Counter()
    tools = tool_signatures()
    targets = {i.operands[0].imm for i in insns if i.mnemonic.startswith("j") and i.operands}
    start = head = 0                # head: start of the basic block inside insns[start:]
    for i, ins in enumerate(insns):
        m = ins.mnemonic
        if ins.address in targets:
            head = i
        if not (m.startswith("j") or m.startswith("ret")):
            continue
        block, body = insns[start:i + 1], insns[max(start, head):i + 1]
        start = i + 1
        # an OLLVM predicate also is an even product: count it once, for the tool
        found = False
        for s in tools:
            n = sum(s.matches_at(insns, i - len(block) + 1 + k) for k in range(len(block)))
            if n:
                hits[s.name] += n
                found = True
        if not found and (h := find(body)):
            hits[h[0].name] += 1
    for s in tools:             # instructions after the last jump
        n = sum(s.matches_at(insns, k) for k in range(start, len(insns)))
        if n:
            hits[s.name] += n
    return hits


# ----------------------------------------------------------------------------- removal
def _patch(ins, taken: bool) -> bytes | None:
    if not taken:
        return b"\x90" * ins.size
    if ins.size == 2:
        return b"\xEB" + bytes(ins.bytes[1:])
    if ins.size == 6 and ins.bytes[0] == 0x0F:
        target = ins.operands[0].imm
        return b"\xE9" + struct.pack("<i", target - (ins.address + 5)) + b"\x90"
    return None


def remove(md, info, funcs: list, data: bytearray) -> dict:
    """Remove every known opaque predicate from `data` (functions: [(name, start, end)]).

    `info` describes the original file, `data` may already hold other patches.
    Tool signatures first, then the expression signatures on what is left.
    """
    from cff_unflatten import build_cfg
    report: dict = {"signatures": {}, "branches": [], "errors": 0}
    for s in tool_signatures():
        rep = s.remove(md, info, funcs, data)
        report[s.name] = rep
        if rep["found"]:
            report["signatures"][s.name] = rep["found"]
    now = replace(info, data=bytes(data))
    for _name, start, end in funcs:
        for b in build_cfg(md, now, start, end).values():
            try:
                hit = find(b.insns)
            except Exception:           # never break the pipeline on one block
                report["errors"] += 1
                continue
            if not hit:
                continue
            sig, taken = hit
            jump = b.last
            code, off = _patch(jump, taken), info.va_to_offset(jump.address)
            if code is None or off is None:
                continue
            data[off:off + len(code)] = code
            report["signatures"][sig.name] = report["signatures"].get(sig.name, 0) + 1
            report["branches"].append({
                "address": hex(jump.address), "signature": sig.name, "tool": sig.tool,
                "bogus_branch": hex(b.end if taken else jump.operands[0].imm)})
    return report
