"""Flattening of any origin, recognized by what it does to the control flow (detection only).

No instruction pattern, constant range or place of the state is assumed. A function is
flattened when one block H (the loop header) is such that

  1. H leads to a dispatcher: blocks that only compute and branch, by a chain of compares
     or a jump table;
  2. the dispatcher leads to cases, and most cases go back to H without entering another
     case (a case is one block for OLLVM, a few when it holds a condition);
  3. before going back they set the same variable (stack slot, global or register) to a
     constant, or to one of several constants, and the dispatcher reads that variable.

The third condition separates flattening from interpreters, lexers and parsers, which have
the same shape but compute the next state from their input. A hand-written state machine
whose states are all assigned as constants does match: in machine code it *is* flattened.

There is no recognize(): finding the state is not enough to patch, so functions seen only
here are reported, not rewritten.
"""
from __future__ import annotations

from collections import Counter, defaultdict

from binutil import reg_family, regs_touched
from cff.graph import Block, branch_target, is_jcc

MIN_CASES = 4            # fewer is an ordinary loop with `continue`
MIN_SHARE = 0.6          # of the cases: return to the header on their own
MIN_STATE_SHARE = 0.8    # of those: set the state to a constant before
_MAX_DEPTH = 3           # blocks looked back through for `cond ? C1 : C2`
_ARITHMETIC = {"add", "sub", "and", "or", "xor", "shl", "shr", "sar", "not", "neg", "inc", "dec", "lea",
               "movzx", "movsx", "movsxd"}


def _indirect(b: Block) -> bool:
    return b.last.mnemonic.endswith("jmp") and branch_target(b.last) is None


def _successors(blocks: dict) -> dict:
    """Edges, with an indirect jump leading to every block that nothing else reaches, and
    blocks holding a lone `jmp` (OLLVM's loopEnd) replaced by their target."""
    entry = min(blocks)
    orphans = [a for a, b in blocks.items() if not b.preds and a != entry]
    succ = {a: (orphans if _indirect(b) else b.succs) for a, b in blocks.items()}

    def through(a):
        for _ in range(8):
            b = blocks[a]
            if a == entry or len(b.insns) != 1 or b.last.mnemonic != "jmp" or not b.succs:
                break
            a = b.succs[0]
        return a

    return {a: {through(t) for t in ts} for a, ts in succ.items()}


def _dominated(succ: dict, entry: int, header: int) -> set:
    """Blocks reachable from the entry only through `header` (header excluded)."""
    def reach(start, avoid):
        seen, todo = {start}, [start]
        while todo:
            for t in succ[todo.pop()]:
                if t not in seen and t != avoid:
                    seen.add(t)
                    todo.append(t)
        return seen
    if header == entry:
        return reach(entry, None) - {entry}
    return reach(entry, None) - reach(entry, header) - {header}


def _place(op, ins):
    """Where an operand lives: a stack slot, a global or a register; None if unknown."""
    import capstone.x86 as x86
    if op.type == x86.X86_OP_REG:
        return "reg", reg_family(ins, op.reg)
    if op.type != x86.X86_OP_MEM or op.mem.index:
        return None
    base = ins.reg_name(op.mem.base) if op.mem.base else None
    if base in ("rip", "eip"):
        return "global", ins.address + ins.size + op.mem.disp
    if base is None:
        return "global", op.mem.disp
    return base, op.mem.disp         # stack slot, GOT-relative global (32-bit PIC), field


def _only_decides(b: Block) -> bool:
    """Dispatcher block: branches, calls nothing, stores at most registers to the stack."""
    import capstone.x86 as x86
    if not (is_jcc(b.last) or _indirect(b)):
        return False
    for ins in b.insns[:-1]:
        if ins.mnemonic == "call" or ins.mnemonic.startswith("rep"):
            return False
        ops = ins.operands
        if ops and ops[0].type == x86.X86_OP_MEM and ins.mnemonic not in ("cmp", "test", "nop", "push"):
            where = _place(ops[0], ins)
            if ins.mnemonic != "mov" or ops[1].type != x86.X86_OP_REG or where is None \
                    or where[0] not in ("rbp", "ebp", "rsp", "esp"):
                return False
    return True


def _constants(blocks: dict, a: int, depth: int = 0) -> dict:
    """{place: is it a compile-time constant?} for the places written by block `a`."""
    import capstone.x86 as x86
    known: dict = {}

    def constant(place) -> bool:
        if place in known:
            return known[place]
        preds = blocks[a].preds
        if place is None or depth >= _MAX_DEPTH or not preds or len(preds) > 4:
            return False
        return all(_constants(blocks, p, depth + 1).get(place, False) for p in preds)

    for ins in blocks[a].insns:
        m, ops = ins.mnemonic, ins.operands
        if len(ops) == 2 and (m in ("mov", "movabs") or m.startswith("cmov")):
            dst, src = _place(ops[0], ins), ops[1]
            value = src.type == x86.X86_OP_IMM or constant(_place(src, ins))
            if m.startswith("cmov"):
                value = value and constant(dst)
            if dst is not None:
                known[dst] = value
            continue
        if m == "xor" and len(ops) == 2 and ops[0].type == ops[1].type == x86.X86_OP_REG \
                and ops[0].reg == ops[1].reg:
            known[_place(ops[0], ins)] = True
            continue
        if m.startswith("set") or m == "sbb" and len(ops) == 2 and ops[1].type == x86.X86_OP_REG \
                and ops[0].type == x86.X86_OP_REG and ops[0].reg == ops[1].reg:
            known[_place(ops[0], ins)] = True           # 0 / 1 or 0 / -1
            continue
        if m in _ARITHMETIC and ops:                    # constants in, constant out
            dst = _place(ops[0], ins)
            args = ops[1:] if m in ("lea", "movzx", "movsx", "movsxd") else ops
            if m == "lea":
                mem = ops[1].mem
                value = all(constant(("reg", reg_family(ins, r))) for r in (mem.base, mem.index) if r)
            else:
                value = all(o.type == x86.X86_OP_IMM or constant(_place(o, ins)) for o in args)
            if dst is not None:
                known[dst] = value
            continue
        if m == "call":
            for r in ("ax", "cx", "dx", "si", "di", "r8", "r9", "r10", "r11"):
                known["reg", r] = False
            continue
        for r in regs_touched(ins)[1]:
            known["reg", reg_family(ins, r)] = False
        if ops and ops[0].type == x86.X86_OP_MEM and m not in ("cmp", "test", "push"):
            known[_place(ops[0], ins)] = False
    return known


def _reads(blocks: dict, names) -> set:
    import capstone.x86 as x86
    out = set()
    for a in names:
        for ins in blocks[a].insns:
            for k, op in enumerate(ins.operands):
                if k == 0 and ins.mnemonic in ("mov", "movabs", "lea", "movzx", "movsx", "movsxd"):
                    continue
                if op.type in (x86.X86_OP_REG, x86.X86_OP_MEM):
                    out.add(_place(op, ins))
                if op.type == x86.X86_OP_MEM and op.mem.index:       # table[state]
                    out.add(("reg", reg_family(ins, op.mem.index)))
    return out - {None}


def analyse(blocks: dict) -> dict | None:
    """Best header of the function and its measures; None if no header has enough cases."""
    if len(blocks) < MIN_CASES + 2:
        return None
    incoming = Counter(t for b in blocks.values() for t in b.succs)
    if not incoming or incoming.most_common(1)[0][1] < 2:
        return None
    succ = _successors(blocks)
    preds = defaultdict(set)
    for a, ts in succ.items():
        for t in ts:
            preds[t].add(a)
    entry, best = min(blocks), None
    for h in sorted(preds, key=lambda a: -len(preds[a]))[:3]:
        if len(preds[h]) < MIN_CASES:
            break
        inside = _dominated(succ, entry, h)
        deciding, todo = {h}, list(succ[h]) if _only_decides(blocks[h]) else []
        while todo:
            a = todo.pop()
            if a in inside and a not in deciding and _only_decides(blocks[a]):
                deciding.add(a)
                todo += succ[a]
        working = inside - deciding
        cases = {t for a in deciding for t in succ[a] if t in working}
        if len(cases) < MIN_CASES:
            continue
        reads, returning, writes = _reads(blocks, deciding), 0, Counter()
        for c in cases:
            region, todo, alone = {c}, [c], True
            while todo and alone:
                for t in succ[todo.pop()]:
                    if t in cases and t != c:
                        alone = False
                    elif t in working and t not in region:
                        region.add(t)
                        todo.append(t)
            last = [a for a in region if h in succ[a]]
            if not alone or not last:
                continue
            returning += 1
            sets = [{p for p, const in _constants(blocks, a).items() if const} for a in last]
            writes.update(set.intersection(*sets) & reads)
        if returning < MIN_CASES:
            continue
        place, n = writes.most_common(1)[0] if writes else (None, 0)
        m = {"header": h, "cases": returning, "share": returning / len(cases),
             "state": place, "state_share": n / returning}
        if best is None or (m["share"], m["cases"]) > (best["share"], best["cases"]):
            best = m
    return best


class Structure:
    name = "dispatcher_structure"
    tool = "generic"

    @staticmethod
    def detect(blocks: dict) -> int:
        """Number of cases behind the dispatcher, 0 when the function is not flattened."""
        m = analyse(blocks)
        if m is None or m["share"] < MIN_SHARE or m["state_share"] < MIN_STATE_SHARE:
            return 0
        return m["cases"]


SIGNATURES = [Structure()]
