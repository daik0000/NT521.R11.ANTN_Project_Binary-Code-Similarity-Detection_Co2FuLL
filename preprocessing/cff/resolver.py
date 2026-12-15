"""Back edge -> real successor(s), shared by all recognizers.

The state value a back edge writes is read from its instructions; the dispatcher is
then run in unicorn with that value until execution leaves it.

  mov [S], C                                     one successor
  mov R, A ; mov R2, B ; <cmp> ; cmovCC R, R2 ;
  mov [S], R                                     two: CC ? succ(B) : succ(A)
"""
from __future__ import annotations

import struct

from binutil import BinaryInfo, reg_family, regs_touched
from cff.graph import store_imm_to, store_reg_to, writes_slot
from cff.model import BackEdge, FlatteningModel, Successor
from cff.patcher import JCC_OPCODE

PAGE = 0x1000
STACK_BASE = 0x7FF00000
STACK_SIZE = 0x20000


class DispatcherEmulator:
    """Maps the binary into unicorn once; resolves state -> successor."""

    def __init__(self, info: BinaryInfo):
        import unicorn as uc
        import unicorn.x86_const as ux
        self.uc_mod, self.ux = uc, ux
        mode = uc.UC_MODE_64 if info.arch == "x86_64" else uc.UC_MODE_32
        self.mu = uc.Uc(uc.UC_ARCH_X86, mode)
        self.is64 = info.arch == "x86_64"
        pages = set()
        for s in info.segments:
            lo, hi = s.vaddr & ~(PAGE - 1), (s.vaddr + max(s.memsz, s.filesz) + PAGE - 1) & ~(PAGE - 1)
            pages.update(range(lo, hi, PAGE))
        for run_lo, run_hi in _runs(sorted(pages)):
            self.mu.mem_map(run_lo, run_hi - run_lo)
        for s in info.segments:
            if s.filesz:
                self.mu.mem_write(s.vaddr, info.data[s.offset:s.offset + s.filesz])
        self.mu.mem_map(STACK_BASE, STACK_SIZE)

    def resolve(self, entry: int, slot, value: int, dispatcher_addrs: set, limit: int = 4000):
        ux, mu = self.ux, self.mu
        frame = STACK_BASE + STACK_SIZE // 2
        regs = [ux.UC_X86_REG_RAX, ux.UC_X86_REG_RBX, ux.UC_X86_REG_RCX, ux.UC_X86_REG_RDX,
                ux.UC_X86_REG_RSI, ux.UC_X86_REG_RDI] if self.is64 else \
               [ux.UC_X86_REG_EAX, ux.UC_X86_REG_EBX, ux.UC_X86_REG_ECX, ux.UC_X86_REG_EDX,
                ux.UC_X86_REG_ESI, ux.UC_X86_REG_EDI]
        for r in regs:
            mu.reg_write(r, 0)
        bp = ux.UC_X86_REG_RBP if self.is64 else ux.UC_X86_REG_EBP
        sp = ux.UC_X86_REG_RSP if self.is64 else ux.UC_X86_REG_ESP
        mu.reg_write(bp, frame)
        mu.reg_write(sp, frame - 0x400)
        base, disp = slot
        addr = (frame if base in ("rbp", "ebp") else frame - 0x400) + disp
        mu.mem_write(addr, struct.pack("<I", value))
        result = {"target": None}

        def hook(_mu, address, _size, _ud):
            if address not in dispatcher_addrs:
                result["target"] = address
                _mu.emu_stop()

        h = mu.hook_add(self.uc_mod.UC_HOOK_CODE, hook)
        try:
            mu.emu_start(entry, 0, count=limit)
        except self.uc_mod.UcError:
            pass
        finally:
            mu.hook_del(h)
        return result["target"]


def _runs(pages):
    if not pages:
        return []
    out, lo, prev = [], pages[0], pages[0]
    for p in pages[1:]:
        if p != prev + PAGE:
            out.append((lo, prev + PAGE))
            lo = p
        prev = p
    out.append((lo, prev + PAGE))
    return out


# ============================================================================ state update
def _relocatable(ins) -> bool:
    """Instruction can be copied to another address unchanged."""
    import capstone.x86 as x86
    if ins.mnemonic.startswith(("j", "call", "loop", "ret")):
        return False
    return not any(op.type == x86.X86_OP_MEM and op.mem.base == x86.X86_REG_RIP
                   for op in ins.operands)


def _writes_flags(ins) -> bool:
    import capstone.x86 as x86
    _r, w = regs_touched(ins)
    return x86.X86_REG_EFLAGS in w


def _split_at_state_store(tail, slot):
    """(head, store_insn, trailing) where store_insn is the last write of S.

    OLLVM sometimes schedules unrelated stores after the state update, e.g.
        mov [S], eax ; mov byte [rbp-0x1d], 0 ; jmp loopEnd
    """
    for k in range(len(tail) - 1, -1, -1):
        if writes_slot(tail[k], slot):
            trailing = tail[k + 1:]
            if all(_relocatable(t) and not writes_slot(t, slot) for t in trailing):
                return tail[:k], tail[k], trailing
            return None
    return None


class Resolver:
    """Successors of the back edges of one function."""

    def __init__(self, emu: DispatcherEmulator, model: FlatteningModel, blocks: dict):
        self.emu, self.model, self.blocks = emu, model, blocks
        self.addrs = {i.address for a in model.dispatcher for i in blocks[a].insns}
        self.cache: dict = {}           # state value -> successor block or None

    def successor_of(self, value: int) -> int | None:
        if value not in self.cache:
            m = self.model
            t = self.emu.resolve(m.loop_entry, m.state, value, self.addrs)
            self.cache[value] = t if (t in self.blocks and t not in m.dispatcher) else None
        return self.cache[value]

    def resolve(self, edge: BackEdge) -> Successor | None:
        split = _split_at_state_store(edge.tail, self.model.state)
        if split is None:
            return None
        head, store, trailing = split
        imm = store_imm_to(store, self.model.state)
        if imm is not None:
            target = self.successor_of(imm)
            return None if target is None else Successor(store.address, trailing, target)
        return self._conditional(head, store, trailing)

    def _conditional(self, head, store, trailing) -> Successor | None:
        import capstone.x86 as x86
        if len(head) < 3 or any(_writes_flags(t) for t in trailing):
            return None
        reg_r = store_reg_to(store, self.model.state)
        cmov = head[-1]
        if reg_r is None or not cmov.mnemonic.startswith("cmov") or len(cmov.operands) != 2:
            return None
        if cmov.operands[0].type != x86.X86_OP_REG or cmov.operands[1].type != x86.X86_OP_REG:
            return None
        cc = cmov.mnemonic[4:]
        if cc not in JCC_OPCODE or cmov.operands[0].reg != reg_r:
            return None
        reg_r2 = cmov.operands[1].reg
        fam_r, fam_r2 = reg_family(cmov, reg_r), reg_family(cmov, reg_r2)

        mov_a = mov_b = None
        body = head[:-1]
        for idx in range(len(body) - 1, -1, -1):
            ins = body[idx]
            if ins.mnemonic == "mov" and len(ins.operands) == 2 and ins.operands[0].type == x86.X86_OP_REG \
                    and ins.operands[1].type == x86.X86_OP_IMM:
                fam = reg_family(ins, ins.operands[0].reg)
                if fam == fam_r and mov_a is None:
                    mov_a = idx
                elif fam == fam_r2 and mov_b is None:
                    mov_b = idx
            if mov_a is not None and mov_b is not None:
                break
        if mov_a is None or mov_b is None:
            return None
        val_a = body[mov_a].operands[1].imm & 0xFFFFFFFF
        val_b = body[mov_b].operands[1].imm & 0xFFFFFFFF
        first = min(mov_a, mov_b)
        middle = [ins for i, ins in enumerate(body[first:], first) if i not in (mov_a, mov_b)]
        for ins in middle + list(trailing):   # position independent, independent of R / R2
            if not _relocatable(ins):
                return None
            rd, wr = regs_touched(ins)
            fams = {reg_family(ins, r) for r in rd | wr}
            if fam_r in fams or fam_r2 in fams:
                return None
        t_true, t_false = self.successor_of(val_b), self.successor_of(val_a)
        if t_true is None or t_false is None:
            return None
        return Successor(body[first].address, middle + list(trailing), t_true, cc, t_false)
