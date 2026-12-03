"""OLLVM instruction substitution (-mllvm -sub): sub_simplify rewrites the
patterns back to the original operation, in place (NOP padding).

Blocks are assembled with keystone in the shape clang -O0 + OLLVM emits them
(constants hoisted to the top of the block and shared, patterns interleaved,
in-place updates). Every case also runs the old and the new block in unicorn
and compares memory writes and the registers live afterwards.
"""
import numpy as np
import pytest

from conftest import sample  # noqa: F401  (keeps the conftest fixtures loaded)
from sub_simplify import Rewriter, verify_window

BASE = 0x401000


def _asm(text):
    from keystone import Ks, KS_ARCH_X86, KS_MODE_64
    enc, _ = Ks(KS_ARCH_X86, KS_MODE_64).asm(text, BASE)
    return bytes(enc)


def _md():
    import capstone as cs
    md = cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_64)
    md.detail = True
    return md


def rewrite(text, live=("rsp", "rbp")):
    """(rewrites, new instruction list without NOPs, old bytes, new bytes).
    live: registers live after the block (function liveness gives them in the
    pipeline; here nothing but rsp / rbp is read afterwards)."""
    code = _asm(text)
    md = _md()
    buf = bytearray(code)
    rw = Rewriter(md)
    n = rw.rewrite_block(list(md.disasm(code, BASE)), buf, BASE, live_out=set(live))
    new = [f"{i.mnemonic} {i.op_str}" for i in md.disasm(bytes(buf), BASE)
           if not i.mnemonic.startswith("nop")]
    assert len(buf) == len(code)
    # whole block, old vs new: same memory writes, same live registers
    assert verify_window(code, bytes(buf), BASE, set(live), trials=8)
    return n, new, code, bytes(buf)


# ------------------------------------------------------------------ must simplify
def test_and_with_hoisted_shared_constant():
    """b & 0xff  ->  (b ^ ~0xff) & b, the -1 materialised once for two patterns."""
    n, new, *_ = rewrite("""
        mov rax, -1
        mov rcx, qword ptr [rbp-0x10]
        mov rdx, rax
        xor rdx, 0xff
        mov rsi, rcx
        xor rsi, rdx
        and rsi, rcx
        mov byte ptr [rbp-0x20], sil
        mov rcx, qword ptr [rbp-0x18]
        xor rax, 0xff
        mov rdx, rcx
        xor rdx, rax
        and rdx, rcx
        mov byte ptr [rbp-0x21], dl""")
    assert n >= 2
    assert "and rsi, 0xff" in new and "and rdx, 0xff" in new
    assert not any(x.startswith("xor") for x in new), new


def test_add_rand():
    """b + c  ->  ((b + r) + c) - r with a random r."""
    n, new, *_ = rewrite("""
        movabs rax, 0x58e292184420045d
        mov rcx, qword ptr [rbp-0x8]
        mov rdx, qword ptr [rbp-0x10]
        add rcx, rax
        add rcx, rdx
        sub rcx, rax
        mov qword ptr [rbp-0x18], rcx""")
    assert n == 1 and "add rcx, rdx" in new and not any("0x58e2" in x for x in new), new


def test_xor_and_sub_rand_chain():
    """(x ^ 0x80) - 0x80 (sign extension of a byte) as OLLVM emits it."""
    n, new, *_ = rewrite("""
        movabs rax, 0x557c15224f96747b
        mov rcx, -1
        mov rdx, qword ptr [rbp-0x20]
        mov rsi, rdx
        xor rsi, -1
        and rsi, 0x80
        xor rcx, 0x80
        and rdx, rcx
        or rsi, rdx
        sub rsi, rax
        sub rsi, 0x80
        add rsi, rax
        mov qword ptr [rbp-0x8], rsi""")
    assert n >= 1
    ops = [x for x in new if x.split()[0] in ("xor", "sub", "add", "and", "or")]
    assert ops == ["xor rsi, 0x80", "sub rsi, 0x80"] or \
        ops == ["xor rdx, 0x80", "sub rdx, 0x80"] or len(ops) == 2, new


def test_nested_or_chain():
    """a | b | c built as ((a & b) | (a ^ b)) ... with shifts in between."""
    n, new, *_ = rewrite("""
        mov rax, qword ptr [rbp-0x30]
        movzx ecx, byte ptr [rax]
        mov eax, ecx
        mov rdx, qword ptr [rbp-0x30]
        movzx ecx, byte ptr [rdx+1]
        mov edx, ecx
        shl rdx, 8
        mov rsi, rax
        and rsi, rdx
        xor rax, rdx
        or rsi, rax
        mov rax, qword ptr [rbp-0x30]
        movzx ecx, byte ptr [rax+2]
        mov eax, ecx
        shl rax, 0x10
        mov rdx, rsi
        and rdx, rax
        xor rsi, rax
        or rdx, rsi
        mov qword ptr [rbp-0x28], rdx""")
    assert n >= 2
    assert [x.split()[0] for x in new].count("or") == 2
    assert not any(x.split()[0] in ("and", "xor") for x in new), new


def test_sub_via_negation_32bit():
    """b - c  ->  b + (-c), 32-bit, with c negated through 0 - c."""
    n, new, *_ = rewrite("""
        mov eax, dword ptr [rbp-0x4]
        mov ecx, dword ptr [rbp-0x8]
        xor edx, edx
        sub edx, ecx
        add eax, edx
        mov dword ptr [rbp-0xc], eax""")
    assert n == 1 and "sub eax, ecx" in new, new


# ------------------------------------------------------------------ must not change
def test_clean_code_untouched():
    text = """
        mov rax, qword ptr [rbp-0x10]
        shr rax, 0x18
        and rax, 0xff
        mov cl, al
        mov rax, qword ptr [rbp-0x8]
        mov byte ptr [rax+3], cl
        mov eax, dword ptr [rbp-0x4]
        add eax, 1
        mov dword ptr [rbp-0x4], eax"""
    n, _new, old, new_bytes = rewrite(text)
    assert n == 0 and old == new_bytes


def test_flags_read_after_pattern_kept():
    """adc reads the carry of the obfuscated add: rewriting would change CF."""
    text = """
        movabs rax, 0x58e292184420045d
        mov rcx, qword ptr [rbp-0x8]
        mov rdx, qword ptr [rbp-0x10]
        add rcx, rax
        add rcx, rdx
        sub rcx, rax
        adc rbx, 0
        mov qword ptr [rbp-0x18], rcx
        mov qword ptr [rbp-0x20], rbx"""
    n, _new, old, new_bytes = rewrite(text)
    assert n == 0 and old == new_bytes


def test_intermediate_used_later_is_kept():
    """~0xff is also stored: the instructions computing it must stay."""
    n, new, *_ = rewrite("""
        mov rax, -1
        mov rcx, qword ptr [rbp-0x10]
        mov rdx, rax
        xor rdx, 0xff
        mov rsi, rcx
        xor rsi, rdx
        and rsi, rcx
        mov qword ptr [rbp-0x20], rsi
        mov qword ptr [rbp-0x28], rdx""")
    assert "and rsi, 0xff" in new or "and rsi, rcx" in new
    assert any(x.startswith("mov qword ptr [rbp - 0x28], rdx") for x in new)


def test_verify_window_catches_a_wrong_rewrite():
    old = _asm("mov rcx, qword ptr [rbp-0x8]; add rcx, 1; mov qword ptr [rbp-0x10], rcx")
    bad = _asm("mov rcx, qword ptr [rbp-0x8]; add rcx, 2; mov qword ptr [rbp-0x10], rcx")
    assert verify_window(old, old, BASE, {"rcx"})
    assert not verify_window(old, bad, BASE, {"rcx"})


def test_register_live_after_block_is_kept():
    """rdx (= ~0xff) is read by the next block: its computation must stay."""
    n, new, *_ = rewrite("""
        mov rax, -1
        mov rcx, qword ptr [rbp-0x10]
        mov rdx, rax
        xor rdx, 0xff
        mov rsi, rcx
        xor rsi, rdx
        and rsi, rcx
        mov qword ptr [rbp-0x20], rsi""", live=("rsp", "rbp", "rdx"))
    assert "xor rdx, 0xff" in new or any(x.startswith("mov rdx, 0xffff") for x in new), new


def test_function_liveness_through_jump_table_and_ret():
    from sub_simplify import function_liveness, linear_blocks
    import types
    code = _asm("""
        mov rax, qword ptr [rbp-8]
        cmp rax, 1
        ja done
        mov rcx, 7
        jmp done
    done:
        mov rax, rcx
        ret""")
    view = types.SimpleNamespace(read_va=lambda a, n: code[a - BASE:a - BASE + n])
    tables = set()
    blocks = linear_blocks(_md(), view, BASE, BASE + len(code), tables)
    live = function_liveness(blocks, BASE, BASE + len(code), tables)
    first = live[blocks[0][0].address]
    assert "rcx" in first and "flags" in first          # read in `done`, ja reads flags
    ret_live = live[blocks[-1][0].address]
    assert {"rax", "rbx"} <= ret_live and "rdx" not in ret_live      # ret (rdx: only if
                                                                      # the ret block sets it)


# ------------------------------------------------------------------ BinKit (Data_RQ5_RQ6)
def _rq56(subdir, prog):
    import config as pp_config
    p = next(iter((pp_config.PREPROC_DIR.parent / "Data_RQ5_RQ6" / subdir).glob(f"*_{prog}.elf.strip")), None)
    if p is None:
        pytest.skip("Data_RQ5_RQ6 not present")
    return p


def _gt_addr(binary, variant, func):
    import json
    gt = binary.parents[2 if variant != "clean" else 1] / "ground_truth" / variant / (binary.name + ".json")
    return next(int(a, 16) for a, v in json.loads(gt.read_text()).items() if v["name"] == func)


@pytest.mark.slow
def test_detect_sub_pattern_on_binkit():
    from detect import analyze_signals
    sub = analyze_signals(_rq56("A/sub", "elfedit"))
    clean = analyze_signals(_rq56("B", "elfedit"))
    assert sub["signals"]["sub_pattern"] and sub["metrics"]["sub_patterns"] >= 3
    assert not clean["signals"]["sub_pattern"] and clean["metrics"]["sub_patterns"] == 0


@pytest.mark.slow
def test_unflatten_binary_rewrites_sub_and_never_touches_clean(tmp_path):
    """auto mode: the sub binary is rewritten (same size, every rewrite proved and
    emulated), the clean one is copied byte for byte even though stage 0 runs on it."""
    from cff_unflatten import unflatten_binary
    src = _rq56("A/sub", "elfedit")
    rep = unflatten_binary(src, tmp_path / "sub.bin")
    sb = rep["substitution"]
    assert sb["enabled"] and sb["rewritten"] >= 50, sb
    assert "emulation mismatch" not in sb["rejected"] and "not proved" not in sb["rejected"]
    assert (tmp_path / "sub.bin").stat().st_size == src.stat().st_size
    clean = _rq56("B", "elfedit")
    rep = unflatten_binary(clean, tmp_path / "clean.bin")
    assert not rep["substitution"]["enabled"]
    assert "sub_pattern not detected" in rep["substitution"]["reason"]
    assert (tmp_path / "clean.bin").read_bytes() == clean.read_bytes()


@pytest.mark.slow
@pytest.mark.ida
def test_pseudocode_back_to_clean_shape(tmp_path, ida_path):
    """Hex-Rays on byte_get_signed (sign extension, (x ^ 0x80) - 0x80 ...): the
    rewritten sub binary reads like the clean one, not like the -sub one."""
    from augment_dg import export_pseudocode, make_idb
    from cff_unflatten import unflatten_binary
    func = "byte_get_signed"
    sub, clean = _rq56("A/sub", "elfedit"), _rq56("B", "elfedit")
    unflatten_binary(sub, tmp_path / "fixed.elf.strip")

    def code(binary, variant, name):
        b = tmp_path / name
        b.write_bytes(binary.read_bytes())
        idb = make_idb(b, tmp_path / f"{name}.i64", ida_path)
        ea = _gt_addr(binary, variant, func)
        out = export_pseudocode(idb, tmp_path / f"{name}.json", [hex(ea)], ida_path)
        return next(iter(out.values()))["pseudo_code"]

    c_sub = code(sub, "sub", "sub.elf.strip")
    b = tmp_path / "fix.elf.strip"                 # same addresses as the sub binary
    b.write_bytes((tmp_path / "fixed.elf.strip").read_bytes())
    idb = make_idb(b, tmp_path / "fix.i64", ida_path)
    out = export_pseudocode(idb, tmp_path / "fix.json", [hex(_gt_addr(sub, "sub", func))], ida_path)
    c_fix = next(iter(out.values()))["pseudo_code"]
    c_clean = code(clean, "clean", "clean.elf.strip")
    ops = lambda c: c.count("~") + c.count("^") + c.count("|")
    assert ops(c_fix) < ops(c_sub) and ops(c_fix) <= ops(c_clean) + 2, (c_sub, c_fix, c_clean)
    assert len(c_fix) < 0.8 * len(c_sub)


def test_cmov_destination_is_read():
    """BinKit c++filt d_cv_qualifiers: `mov ecx, 0x19 ... cmovne ecx, edx` keeps
    0x19 when the condition is false; the mov is not dead (regression: dead-code
    removal deleted it and c++filt -n stopped demangling)."""
    from sub_simplify import BlockFlow, access_of
    code = _asm("""
        mov ecx, 0x19
        mov edx, 0x1c
        cmp dword ptr [rbp-0x1c], 0
        cmovne ecx, edx
        mov dword ptr [rbp-0x30], ecx""")
    insns = list(_md().disasm(code, BASE))
    assert "rcx" in access_of(insns[3])[0]
    flow = BlockFlow(insns, np.random.default_rng(0), {"rsp", "rbp"})
    assert flow.readers.get((0, "rcx")) == [3]
