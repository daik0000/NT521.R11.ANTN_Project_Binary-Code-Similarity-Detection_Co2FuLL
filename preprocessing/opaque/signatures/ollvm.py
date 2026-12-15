"""OLLVM / Obfuscator-LLVM bogus control flow (`-mllvm -bcf`), BogusControlFlow.cpp.

  formula   y < 10 || x * (x - 1) % 2 == 0     always true; x, y are globals the pass adds
  removal   x and y are never written, so they stay 0: every load becomes `mov reg, 0`.
            Any decompiler then folds the condition and drops the bogus branch. Unlike
            patching the jump, this also works when -fla or -sub has split the
            condition over several blocks.
"""
from __future__ import annotations

from collections import Counter
from dataclasses import replace

from binutil import BinaryInfo, reg_family as _reg_family, regs_touched as _regs_touched


_ARG_REGS = {"di", "si", "dx", "cx", "r8", "r9"}       # SysV x86-64 integer argument registers
_PREDICATE_WINDOW = 14


def _copy_reloc_ranges(info: BinaryInfo) -> list:
    """[(start, end)] covered by R_*_COPY relocations.

    Library data such as stdout/stderr/optarg is copied into the executable's .bss
    and written by libc, never by the program: it looks "read-only" to a scan of
    the program's own code but is not constant.
    """
    if info.fmt != "elf":
        return []
    import io
    from elftools.elf.elffile import ELFFile
    from elftools.elf.relocation import RelocationSection
    out = []
    try:
        elf = ELFFile(io.BytesIO(info.data))
        dynsym = elf.get_section_by_name(".dynsym")
        for sec in elf.iter_sections():
            if not isinstance(sec, RelocationSection):
                continue
            for r in sec.iter_relocations():
                if r["r_info_type"] != 5:                    # R_X86_64_COPY == R_386_COPY == 5
                    continue
                size = 0
                if dynsym is not None and r["r_info_sym"]:
                    size = dynsym.get_symbol(r["r_info_sym"])["st_size"]
                out.append((r["r_offset"], r["r_offset"] + (size or 8)))
    except Exception:
        pass
    return out


def _feeds_opaque_predicate(insns: list, i: int, dst: str) -> bool:
    """Does the value loaded into `dst` by insns[i] reach an OLLVM opaque predicate?

    Follows `dst` and its register copies for a few instructions and accepts only
      x * (x - 1) & 1   -> an `imul` on a tracked register, then `and`/`test` tracked, 1
      y < 10            -> `cmp tracked, 9|10`
    (OLLVM -bcf, see BogusControlFlow.cpp). The old heuristic accepted *any* imul or
    `cmp ..., 0xa` nearby, which let real globals (elf_header, ...) through.
    """
    import capstone.x86 as x86
    tracked, seen_imul = {dst}, False
    for w in insns[i + 1:i + 1 + _PREDICATE_WINDOW]:
        m, ops = w.mnemonic, w.operands
        if m.startswith(("j", "ret")) or m == "call":
            break
        regs = [_reg_family(w, o.reg) if o.type == x86.X86_OP_REG else None for o in ops]
        if m in ("and", "test") and len(ops) == 2 and ops[1].type == x86.X86_OP_IMM and ops[1].imm == 1 \
                and regs[0] in tracked and seen_imul:
            return True
        if m == "cmp" and len(ops) == 2 and ops[1].type == x86.X86_OP_IMM and ops[1].imm in (9, 10) \
                and regs[0] in tracked:
            return True
        if m == "imul" and any(r in tracked for r in regs if r):
            seen_imul = True
            if regs and regs[0]:
                tracked.add(regs[0])
            continue
        if not ops or ops[0].type != x86.X86_OP_REG:
            continue
        # x - 1 computed into a new register: `lea R, [T - 1]` (optimised builds)
        if m == "lea" and ops[1].type == x86.X86_OP_MEM and ops[1].mem.base and \
                _reg_family(w, ops[1].mem.base) in tracked:
            tracked.add(regs[0])
            continue
        if m in ("mov", "movsxd", "movzx", "movsx") and len(ops) == 2:
            if regs[1] in tracked:
                tracked.add(regs[0])                   # copy of the loaded value
            else:
                tracked.discard(regs[0])               # overwritten with something else
    return False


def find_opaque_globals(md, info: BinaryInfo, functions: list) -> list:
    """Globals that are never written, never have their address taken, and are only
    read into OLLVM opaque-predicate shapes (see `_feeds_opaque_predicate`).

    Ghidra later maps every returned address to read-only zero memory, so a false
    positive silently deletes real code; every filter here errs towards "not opaque".
    """
    import capstone.x86 as x86
    bss = [s for s in info.sections if s.nobits]
    if not bss:
        return []
    copy_ranges = _copy_reloc_ranges(info)

    def in_bss(a):
        return any(s.vaddr <= a < s.vaddr + s.size for s in bss)

    loads, stores, predicate_use, taken = Counter(), Counter(), Counter(), set()
    for _name, start, end in functions:
        code = info.read_va(start, end - start)
        insns = list(md.disasm(code, start))
        consts: dict = {}          # register family -> .bss address it holds (`mov R, imm`)
        for i, ins in enumerate(insns):
            ops = ins.operands
            if ins.mnemonic in ("mov", "movabs") and len(ops) == 2 and ops[0].type == x86.X86_OP_REG \
                    and ops[1].type == x86.X86_OP_IMM:
                consts[_reg_family(ins, ops[0].reg)] = ops[1].imm
                continue
            # an address held in a register that is used as a *value* (call argument,
            # arithmetic, stored to memory) escapes: the global may be written through it
            if ins.mnemonic == "call":
                taken.update(a for r, a in consts.items() if r in _ARG_REGS and in_bss(a))
            write_only_dst = ins.mnemonic in ("mov", "movabs", "movzx", "movsx", "movsxd", "lea")
            for k, op in enumerate(ops):
                if k == 0 and write_only_dst:
                    continue                             # destination is overwritten, not read
                if op.type == x86.X86_OP_REG and _reg_family(ins, op.reg) in consts \
                        and in_bss(consts[_reg_family(ins, op.reg)]):
                    taken.add(consts[_reg_family(ins, op.reg)])
                elif op.type == x86.X86_OP_IMM and in_bss(op.imm):
                    taken.add(op.imm)                    # push imm / mov [mem], imm
            if ins.mnemonic == "lea" and len(ops) == 2 and ops[1].type == x86.X86_OP_MEM:
                m = ops[1].mem
                a = ins.address + ins.size + m.disp if m.base == x86.X86_REG_RIP else \
                    m.disp if m.base == 0 and m.index == 0 else None
                if a is not None and in_bss(a):
                    taken.add(a)                         # &global
            for j, op in enumerate(ops):
                if op.type != x86.X86_OP_MEM or ins.mnemonic == "lea":
                    continue
                if op.mem.base == x86.X86_REG_RIP:
                    a = ins.address + ins.size + op.mem.disp
                elif op.mem.base == 0 and op.mem.index == 0:
                    a = op.mem.disp
                elif op.mem.index == 0 and _reg_family(ins, op.mem.base) in consts:
                    a = consts[_reg_family(ins, op.mem.base)] + op.mem.disp
                else:
                    continue
                if not in_bss(a):
                    continue
                is_store = j == 0 and len(ops) == 2 and ins.mnemonic not in ("cmp", "test")
                if is_store:
                    stores[a] += 1
                    continue
                loads[a] += 1
                if ins.mnemonic == "cmp" and len(ops) == 2 and ops[1].type == x86.X86_OP_IMM \
                        and ops[1].imm in (9, 10):
                    predicate_use[a] += 1                # `cmp dword [y], 9|10`
                elif ins.mnemonic in ("mov", "movsxd") and ops[0].type == x86.X86_OP_REG and \
                        _feeds_opaque_predicate(insns, i, _reg_family(ins, ops[0].reg)):
                    predicate_use[a] += 1
            # a register redefined by anything else loses its constant
            _r, w = _regs_touched(ins)
            for reg in w:
                consts.pop(_reg_family(ins, reg), None)
    return sorted(a for a in loads
                  if stores[a] == 0 and predicate_use[a] > 0 and a not in taken
                  and not any(lo <= a < hi for lo, hi in copy_ranges))


_GPR_INDEX = {n: i for i, n in enumerate(("ax", "cx", "dx", "bx", "sp", "bp", "si", "di"))}


def _mov_reg_zero(reg_name: str) -> bytes | None:
    """Encoding of `mov <reg32>, 0` for the 32/64-bit GPR `reg_name` (None for 8/16-bit).

    Writing the 32-bit register also zeroes the upper half of the 64-bit one, so this
    is a valid replacement for both `mov eax, [g]` and `mov rax, [g]` when g == 0.
    """
    n = reg_name.lower()
    if n.startswith("r") and n[1:].rstrip("d").isdigit():          # r8..r15 / r8d..r15d
        idx = int(n[1:].rstrip("d"))
        return bytes([0x41, 0xB8 + idx - 8]) + b"\0\0\0\0" if 8 <= idx <= 15 else None
    if len(n) == 3 and n[0] in "er" and n[1:] in _GPR_INDEX:        # eax.. / rax..
        return bytes([0xB8 + _GPR_INDEX[n[1:]]]) + b"\0\0\0\0"
    return None


def _patch_opaque_loads(md, info: BinaryInfo, funcs: list, opaque: set, data: bytearray) -> tuple:
    """Rewrite `mov reg, [g]` (g opaque) in place as `mov reg32, 0` + NOPs.

    Disassembles linearly per function (the patched code is still contiguous) and
    resolves absolute and RIP-relative operands only. Returns (patched, skipped).
    """
    import capstone.x86 as x86
    ok = skipped = 0
    for _name, start, end in funcs:
        for ins in md.disasm(info.read_va(start, end - start), start):
            ops = ins.operands
            if ins.mnemonic != "mov" or len(ops) != 2 or ops[0].type != x86.X86_OP_REG \
                    or ops[1].type != x86.X86_OP_MEM:
                continue
            m = ops[1].mem
            a = ins.address + ins.size + m.disp if m.base == x86.X86_REG_RIP else \
                m.disp if m.base == 0 and m.index == 0 else None
            if a not in opaque:
                continue
            code, off = _mov_reg_zero(ins.reg_name(ops[0].reg)), info.va_to_offset(ins.address)
            if code is None or len(code) > ins.size or off is None:
                skipped += 1
                continue
            data[off:off + ins.size] = code + b"\x90" * (ins.size - len(code))
            ok += 1
    return ok, skipped


class OllvmBcf:
    name = "ollvm_bcf"
    tool = "ollvm"
    formula = "y < 10 || x * (x - 1) % 2 == 0"

    @staticmethod
    def matches_at(insns: list, i: int) -> bool:
        """detect.py: the predicate's product at insns[i], with `& 1` and `cmp 10` after it."""
        if insns[i].mnemonic != "imul":
            return False
        window = insns[i + 1:i + 12]
        return any(w.mnemonic == "and" and w.op_str.endswith(", 1") for w in window) and \
            any(w.mnemonic == "cmp" and w.op_str.endswith(", 0xa") for w in window)

    @staticmethod
    def remove(md, info: BinaryInfo, funcs: list, data: bytearray) -> dict:
        found = find_opaque_globals(md, info, funcs)
        ok = skipped = 0
        if found:
            ok, skipped = _patch_opaque_loads(md, replace(info, data=bytes(data)), funcs,
                                              set(found), data)
        return {"found": len(found), "globals": [hex(a) for a in found],
                "loads_patched": ok, "loads_skipped": skipped}


SIGNATURES = [OllvmBcf()]
