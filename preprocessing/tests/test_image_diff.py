"""Milestone 4, B2: the run-time image scan keeps the strings on bytes that changed
between the program's entry point (after relocation) and its exit.

Sample tests/samples/test_datadup.c decodes "config.ini" into a .data global
while the same text is a .rodata literal (fopen): before B2 the scan dropped it
as a static string. It also stores a qword whose bytes read "ABCD" (dropped by
the adapter, inside_scalar_variable), and has relocated PIE pointers ("UUUU",
written before the entry snapshot) and a .data string never written.
"""
import pytest

from conftest import sample
from recover_imports import _pointer_bytes


class _Mem:
    def __init__(self, mapped):
        self.mapped = mapped

    def is_mapped(self, a, n):
        return any(lo <= a < hi for lo, hi in self.mapped)


class _QL:
    def __init__(self, mapped):
        self.arch = type("A", (), {"pointersize": 8})()
        self.mem = _Mem(mapped)


def test_pointer_bytes():
    ql = _QL([(0x555555554000, 0x555555560000)])
    start = 0x555555559000
    blob = bytearray(64)
    blob[8:16] = (0x555555554010).to_bytes(8, "little")          # a pointer: "\x10@UUUU"
    blob[16:24] = (start + 16 >> 12).to_bytes(8, "little")        # tcache next = NULL, mangled
    blob[24:32] = b"ABCD\x00\x00\x00\x00"                          # not an address
    blob[32:40] = ((0x555555554020) ^ (start + 32 >> 12)).to_bytes(8, "little")  # mangled pointer
    assert _pointer_bytes(ql, bytes(blob), start, 10, 4)
    assert _pointer_bytes(ql, bytes(blob), start, 17, 4)
    assert not _pointer_bytes(ql, bytes(blob), start, 24, 4)
    assert _pointer_bytes(ql, bytes(blob), start, 34, 4)
    assert not _pointer_bytes(ql, bytes(blob), start, 12, 8)      # crosses a word


def _image(d):
    return {r["value"]: r for r in d["records"] if r["source"] == "dynamic_image"}


@pytest.mark.qiling
def test_data_string_duplicating_rodata_is_kept(rootfs):
    from recover_imports import recover_strings_dynamic
    d = recover_strings_dynamic(sample("test_datadup"), rootfs)
    img = _image(d)
    assert d["image_diff"]["snapshot"] and d["image_diff"]["static_duplicates"] == 1
    assert img["config.ini"]["static_duplicate"] is True and "generated" not in img["config.ini"]
    assert "ABCD" in img                                   # changed bytes; the adapter drops it
    assert not any("UU" in r["value"] for r in d["records"])
    assert "unchanged data string" not in img
    off = recover_strings_dynamic(sample("test_datadup"), rootfs, image_diff=False)
    assert "config.ini" not in _image(off)
    assert any("UUUU" in v for v in _image(off))           # the relocated pointer (old noise)


@pytest.mark.qiling
@pytest.mark.parametrize("name", ["test_ollvm_sobf", "test_hidden", "test_hidden_pie"])
def test_image_diff_loses_no_decrypted_string(rootfs, name):
    from recover_imports import recover_strings_dynamic
    on = recover_strings_dynamic(sample(name), rootfs)
    off = recover_strings_dynamic(sample(name), rootfs, image_diff=False)
    assert on["image_diff"]["snapshot"]
    lost = {v for v in _image(off) if "UU" not in v} - set(_image(on))
    assert not lost, lost


@pytest.mark.ida
@pytest.mark.qiling
def test_context_datadup_vs_clean(tmp_path, ida_path, rootfs):
    """check_name gets "config.ini" with B2; "ABCD" is dropped (inside_scalar_variable).
    FLOSS off in both: it also decodes this simple XOR loop (its emulation does not
    know the string is static), so only B2 tells the two runs apart."""
    from evaluate_context import ablation, run_pair
    on = run_pair(sample("test_datadup"), sample("test_datadup_clean"), tmp_path / "on", ida_path,
                  stage0_kw={"use_floss": False})
    off = run_pair(sample("test_datadup"), sample("test_datadup_clean"), tmp_path / "off", ida_path,
                   stage0_kw={"use_floss": False, "image_diff": False})
    for max_dist in (1, 99):
        t_on = ablation(on, max_dist)["B3 on, B4 on"]["totals"]
        t_off = ablation(off, max_dist)["B3 on, B4 on"]["totals"]
        assert t_on["recall_after"] == 1.0 and t_on["added_noise"] == 0, t_on
        assert t_off["recall_after"] < 1.0 and t_off["added_noise"] == 0, t_off
    drops = {x["value"]: x["reason"] for x in on["report"]["dropped"]}
    assert drops.get("ABCD") == "inside_scalar_variable", drops


@pytest.mark.qiling
@pytest.mark.slow
def test_program_reading_its_own_file_adds_no_code_bytes(rootfs):
    """BinKit `as -o x <self>` reads its own ELF into .data/.bss buffers: the changed
    bytes hold pieces of its code ("AWAVSH", "H;7A"), static strings found only in
    the executable sections -> not kept (code_duplicates)."""
    from pathlib import Path
    from recover_imports import recover_strings
    import config as pp_config
    b = next(iter((pp_config.PREPROC_DIR.parent / "Data_RQ5_RQ6" / "A" / "sub").glob("*_as.elf.strip")), None)
    if b is None:
        pytest.skip("Data_RQ5_RQ6 not present")
    d = {}
    recover_strings(b, rootfs, use_floss=False, details=d, runs=[["-o", "/tmp/as.out", "{self}"]])
    assert d["image_diff"]["code_duplicates"] > 0
    dups = [r["value"] for r in d["records"] if r.get("static_duplicate")]
    assert not any(v.startswith(("AWAV", "H;")) for v in dups), dups


def test_unfinished_format_outputs():
    """A sprintf cut by the end of emulation (timeout) leaves a half-written output
    ("0x8b)" while writing "(0x8b)", BinKit `as`); its buffer is reported so that
    the strings there are marked `formatted` (unfinished)."""
    from qiling_scripts.call_args import CallArgHooks
    h = CallArgHooks.__new__(CallArgHooks)
    h._pending_ret = {0x401234: [("sprintf", 0xb4cc10, 0x401220)], 0x401300: []}
    mem = {0xb4cc10: b"(0x8b"}
    h._read = lambda _ql, p: mem.get(p)
    assert h.unfinished_outputs(None) == [(0xb4cc10, 0xb4cc16, "sprintf", 0x401220)]
