"""CFG of one function and small operand helpers (x86 / x86-64)."""
from __future__ import annotations

from dataclasses import dataclass, field

from binutil import BinaryInfo


@dataclass
class Block:
    start: int
    insns: list = field(default_factory=list)
    succs: list = field(default_factory=list)
    preds: list = field(default_factory=list)

    @property
    def end(self) -> int:
        last = self.insns[-1]
        return last.address + last.size

    @property
    def last(self):
        return self.insns[-1]


def is_state_constant(v: int) -> bool:
    v &= 0xFFFFFFFF
    if v < 0x100000 or v > 0xFFF00000:
        return False
    return 6 <= bin(v).count("1") <= 26


def branch_target(ins):
    import capstone.x86 as x86
    if ins.operands and ins.operands[0].type == x86.X86_OP_IMM:
        return ins.operands[0].imm
    return None


def is_jcc(ins) -> bool:
    return ins.mnemonic.startswith("j") and ins.mnemonic != "jmp"


def build_cfg(md, info: BinaryInfo, start: int, end: int) -> dict:
    """Recursive descent disassembly of [start, end) -> {addr: Block}."""
    code = info.read_va(start, end - start)
    if not code:
        return {}
    insn_at: dict = {}
    leaders = {start}
    todo = [start]
    while todo:
        a = todo.pop()
        while start <= a < end and a not in insn_at:
            off = a - start
            ins = next(md.disasm(code[off:off + 16], a, 1), None)
            if ins is None or ins.id == 0:
                break
            insn_at[a] = ins
            m = ins.mnemonic
            if m == "jmp":
                t = branch_target(ins)
                if t is not None and start <= t < end:
                    leaders.add(t)
                    todo.append(t)
                break
            if is_jcc(ins):
                t = branch_target(ins)
                if t is not None and start <= t < end:
                    leaders.add(t)
                    todo.append(t)
                leaders.add(a + ins.size)
            if m in ("ret", "retn", "hlt", "ud2") or m.startswith("ret"):
                break
            a += ins.size

    return _blocks(insn_at, leaders)


def linear_cfg(insns: list) -> dict:
    """CFG of a function from its linear disassembly: faster than build_cfg, and it also
    has the blocks only reached through a jump table (they have no predecessor)."""
    insns = [i for i in insns if i.id]
    leaders, indirect = set(), set()
    for ins in insns:
        if ins.mnemonic.endswith("jmp") or is_jcc(ins):         # also `notrack jmp`, `bnd jmp`
            leaders.add(branch_target(ins))
            leaders.add(ins.address + ins.size)
            if not is_jcc(ins) and branch_target(ins) is None:
                indirect.add(ins.address)
    return _blocks({i.address: i for i in insns}, leaders, indirect)


def _blocks(insn_at: dict, leaders: set, no_fallthrough=frozenset()) -> dict:
    blocks: dict = {}
    cur = None
    for a in sorted(insn_at):
        ins = insn_at[a]
        if cur is None or a in leaders or cur.end != a:
            cur = Block(a)
            blocks[a] = cur
        cur.insns.append(ins)
        m = ins.mnemonic
        if m == "jmp" or is_jcc(ins) or m.startswith("ret") or m in ("hlt", "ud2"):
            cur = None
    for b in blocks.values():
        last = b.last
        m = last.mnemonic
        if m == "jmp":
            t = branch_target(last)
            if t in blocks:
                b.succs.append(t)
        elif is_jcc(last):
            t = branch_target(last)
            if t in blocks:
                b.succs.append(t)
            if b.end in blocks:
                b.succs.append(b.end)
        elif not (m.startswith("ret") or m in ("hlt", "ud2") or last.address in no_fallthrough):
            if b.end in blocks:
                b.succs.append(b.end)
    for b in blocks.values():
        for s in b.succs:
            blocks[s].preds.append(b.start)
    return blocks


# ============================================================================ functions
def list_functions(info: BinaryInfo, md) -> list:
    """[(name, start, end)] from symbols, else entry + direct call targets."""
    execs = info.exec_sections()

    def sec_end(a):
        for s in execs:
            if s.vaddr <= a < s.vaddr + s.size:
                return s.vaddr + s.size
        return None

    funcs = [(n, a, a + sz) for n, (a, sz) in info.functions.items() if sz > 0 and sec_end(a)]
    if funcs:
        return sorted(funcs, key=lambda f: f[1])
    starts = {info.entry}
    for s in execs:
        code = info.data[s.offset:s.offset + s.size]
        for ins in md.disasm(code, s.vaddr):
            if ins.mnemonic == "call":
                t = branch_target(ins)
                if t is not None and sec_end(t):
                    starts.add(t)
    starts = sorted(a for a in starts if sec_end(a))
    out = []
    for i, a in enumerate(starts):
        nxt = starts[i + 1] if i + 1 < len(starts) else sec_end(a)
        out.append((f"sub_{a:x}", a, min(nxt, sec_end(a))))
    return out


# ============================================================================ operands
def mem_key(op, ins):
    """(base_reg_name, disp) for a stack memory operand, else None."""
    import capstone.x86 as x86
    if op.type != x86.X86_OP_MEM or op.mem.index != 0:
        return None
    base = ins.reg_name(op.mem.base) if op.mem.base else None
    if base not in ("rbp", "ebp", "rsp", "esp"):
        return None
    return base, op.mem.disp


def store_imm_to(ins, key=None):
    """If ins is `mov dword [stack], imm` (optionally to `key`) return imm."""
    import capstone.x86 as x86
    if ins.mnemonic != "mov" or len(ins.operands) != 2:
        return None
    dst, src = ins.operands
    if src.type != x86.X86_OP_IMM or dst.size != 4:
        return None
    k = mem_key(dst, ins)
    if k is None or (key is not None and k != key):
        return None
    return src.imm & 0xFFFFFFFF


def store_reg_to(ins, key):
    import capstone.x86 as x86
    if ins.mnemonic != "mov" or len(ins.operands) != 2:
        return None
    dst, src = ins.operands
    if src.type != x86.X86_OP_REG or mem_key(dst, ins) != key:
        return None
    return src.reg


def writes_slot(ins, key) -> bool:
    import capstone.x86 as x86
    if not ins.operands:
        return False
    op = ins.operands[0]
    return op.type == x86.X86_OP_MEM and mem_key(op, ins) == key and ins.mnemonic not in ("cmp", "test")
