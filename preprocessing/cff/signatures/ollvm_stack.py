"""OLLVM / Obfuscator-LLVM flattening (`-mllvm -fla`) as emitted at -O0.

  state       stack slot most often assigned random 32-bit constants
              (`mov dword [rbp-X], 0x4335ff95`)
  loop end    the block with the most predecessors; loop entry = its jump target
  dispatcher  blocks reachable from the loop entry that only load, copy or compare
              the state and branch (a chain of compares, no jump table)
"""
from __future__ import annotations

from collections import Counter

import config
from cff.engine import NotFlattened
from cff.graph import (Block, branch_target, is_jcc, is_state_constant, mem_key, store_imm_to,
                       writes_slot)
from cff.model import BackEdge, FlatteningModel

_DISPATCH_MNEMS = {"mov", "sub", "cmp", "jmp", "nop", "movsxd", "movzx"}


def _is_dispatcher_block(b: Block, slot) -> bool:
    import capstone.x86 as x86
    reads_state = False
    for ins in b.insns:
        m = ins.mnemonic
        if not (m in _DISPATCH_MNEMS or is_jcc(ins)):
            return False
        if writes_slot(ins, slot):
            return False
        for op in ins.operands:
            if op.type == x86.X86_OP_MEM:
                if mem_key(op, ins) is None:      # only stack slots allowed
                    return False
                reads_state = True
        if m == "sub" and ins.operands and ins.operands[0].type != x86.X86_OP_REG:
            return False
    return reads_state or (len(b.insns) == 1 and b.last.mnemonic == "jmp")


def _state_slot(blocks: dict):
    counts = Counter()
    for b in blocks.values():
        for ins in b.insns:
            imm = store_imm_to(ins)
            if imm is not None and is_state_constant(imm):
                counts[mem_key(ins.operands[0], ins)] += 1
    if not counts:
        return None
    slot, n_assign = counts.most_common(1)[0]
    return slot if n_assign >= 2 else None


def _dispatcher(blocks: dict, slot, loop_entry: Block, loop_end: Block) -> set:
    found = {loop_end.start}
    work = [loop_entry.start]
    while work:
        a = work.pop()
        if a in found and a != loop_end.start:
            continue
        b = blocks[a]
        if not _is_dispatcher_block(b, slot):
            continue
        found.add(a)
        work.extend(s for s in b.succs if s not in found)
    return found


def _back_edges(blocks: dict, dispatcher: set, entries: set) -> list:
    out = []
    for b in sorted(blocks.values(), key=lambda b: b.start):
        if b.start in dispatcher:
            continue
        last = b.last
        if last.mnemonic == "jmp" and branch_target(last) in entries:
            out.append(BackEdge(b.start, b.insns[:-1], b.end))
        elif b.end in entries and not (last.mnemonic == "jmp" or is_jcc(last)
                                       or last.mnemonic.startswith("ret")):
            out.append(BackEdge(b.start, b.insns, b.end))       # falls through into it
    return out


class OllvmStack:
    name = "ollvm_stack"
    tool = "ollvm"
    scan_min = config.CFF_MIN_STATE_CONSTANTS

    @staticmethod
    def scan(insns: list) -> int:
        """Distinct random-looking constants compared for equality. Looser than recognize():
        it also sees the dispatcher of -O2 builds, where the state is in a register."""
        import capstone.x86 as x86
        seen = set()
        for i, ins in enumerate(insns):
            if ins.mnemonic in ("cmp", "sub") and len(ins.operands) == 2 \
                    and ins.operands[1].type == x86.X86_OP_IMM \
                    and any(n.mnemonic in ("je", "jne", "jz", "jnz") for n in insns[i + 1:i + 3]) \
                    and is_state_constant(ins.operands[1].imm):
                seen.add(ins.operands[1].imm & 0xFFFFFFFF)
        return len(seen)

    @staticmethod
    def recognize(blocks: dict) -> FlatteningModel | None:
        slot = _state_slot(blocks)
        if slot is None:
            return None
        loop_end = max(blocks.values(), key=lambda b: len(b.preds))
        if len(loop_end.preds) < 3:
            return None
        if len(loop_end.insns) == 1 and loop_end.last.mnemonic == "jmp" and loop_end.succs:
            loop_entry = blocks[loop_end.succs[0]]
        else:
            loop_entry = loop_end
        dispatcher = _dispatcher(blocks, slot, loop_entry, loop_end)
        if loop_entry.start not in dispatcher:
            raise NotFlattened("loop entry is not a dispatcher block")
        return FlatteningModel(OllvmStack.name, slot, dispatcher, loop_entry.start, loop_end.start,
                               _back_edges(blocks, dispatcher, {loop_end.start, loop_entry.start}))


SIGNATURES = [OllvmStack()]
