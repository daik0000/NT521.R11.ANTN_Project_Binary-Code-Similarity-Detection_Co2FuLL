"""Milestone 4, A3: library functions reached by indirect calls without a static
import (API hashing, dlsym, ...) become import anchors (source call_target).

Sample tests/samples/test_apihash.c finds puts / getenv / printf by a djb2 hash of
libc's .dynsym names (dl_iterate_phdr, no dlsym); it also calls atoi — a static
import — through a pointer, which must not be recorded. printf shares its address
with the alias _IO_printf: the anchor (and B3) must use the name printf.
"""
import pytest

from augment_dg import attach_anchors
from binutil import load_binary
from conftest import HIDDEN_APIS, sample
from qiling_scripts.call_args import CallArgHooks, canonical_name


def _hooks(imports=("atoi", "strstr"), lo=0x400000, hi=0x500000):
    h = CallArgHooks.__new__(CallArgHooks)
    h.__init__(type("I", (), {"arch": "none", "imports": list(imports)})(), "/", set(), 0, lo, hi)
    return h


def test_call_target_skips_static_imports_and_keeps_slots_in_image():
    h = _hooks()
    h._lib_of[0x7f0001000] = "libc.so.6"
    h._call_target("puts", 0x7f0001000, 0x404020, 0x401100)        # call [g_puts]
    h._call_target("puts", 0x7f0001000, None, 0x401200)            # call rax
    h._call_target("getenv", 0x7f0002000, 0x7ffff000, 0x401300)    # pointer on the stack
    h._call_target("atoi", 0x7f0003000, None, 0x401400)            # static import
    recs = {r["value"]: r for r in h.import_records(
        lambda kind, value, source, data_addr, used_at, **kw:
            {"kind": kind, "value": value, "source": source, "data_addr": data_addr,
             "used_at": [hex(a) for a in used_at], **kw})}
    assert set(recs) == {"puts", "getenv"}
    assert recs["puts"]["used_at"] == ["0x401100", "0x401200"] and recs["puts"]["slots"] == ["0x404020"]
    assert recs["puts"]["data_addr"] == 0x404020 and recs["puts"]["library"] == "libc.so.6"
    assert recs["getenv"]["slots"] == [] and recs["getenv"]["data_addr"] is None
    assert all(r["kind"] == "import" and r["source"] == "call_target" for r in recs.values())


def test_canonical_name_of_aliases():
    # a known API (B3 tables or DBs/libc_functions.json) wins over its aliases
    assert canonical_name({"_IO_printf", "printf"}) == "printf"
    assert canonical_name({"_IO_fwrite", "fwrite"}) == "fwrite"
    assert canonical_name({"fopen64", "fopen", "_IO_fopen"}) == "fopen"
    assert canonical_name({"_IO_puts", "puts"}) == "puts"
    # none known: a name without a leading '_', then the shortest
    assert canonical_name({"__zz_internal", "zz_alias_long", "zz_alias"}) == "zz_alias"
    assert canonical_name({"__b", "_a"}) == "_a"


def test_name_of_picks_canonical_alias():
    h = _hooks()
    h._lib_names[0x7f0010000] = {"_IO_printf", "printf"}
    h._lib_names[0x7f0020000] = {"fopen64", "_IO_fopen", "fopen"}
    assert h._name_of(None, 0x7f0010000) == "printf"
    assert h._name_of(None, 0x7f0020000) == "fopen"


def _import(value, used_at, slots=()):
    return {"kind": "import", "value": value, "source": "call_target",
            "data_addr": slots[0] if slots else None, "used_at": list(used_at), "slots": list(slots)}


def test_attach_call_targets_and_flag():
    anchors = [_import("puts", ["0x1110"], ["0x4020"]), _import("getenv", ["0x1210"])]
    facts = {"init_array_funcs": [], "functions": {"0x1100": "show", "0x1200": "lookup",
                                                   "0x1300": "resolve"},
             "anchors": [
                 {"i": 0, "range": None, "hints": {}, "used_at": [{"ea": "0x1110", "func": "0x1100"}],
                  "refs": [{"frm": "0x1108", "func": "0x1100", "type": "R", "to": "0x4020"},
                           {"frm": "0x1320", "func": "0x1300", "type": "W", "to": "0x4020"}]},
                 {"i": 1, "range": None, "hints": {}, "refs": [],
                  "used_at": [{"ea": "0x1210", "func": "0x1200"}]}]}
    att = attach_anchors(anchors, facts)
    assert set(att[0]["users"]) == {"0x1100"} and att[0]["excluded"] == {"0x1300": "writes_slot_only"}
    assert set(att[1]["users"]) == {"0x1200"}
    off = attach_anchors(anchors, facts, use_call_targets=False)
    assert [x["drop"] for x in off] == ["call_targets_disabled"] * 2


def _elf_funcs(path):
    info = load_binary(path)
    return sorted((a, a + max(sz, 1), n) for n, (a, sz) in info.functions.items())


def _func_of(addr, funcs):
    return next((n for lo, hi, n in funcs if lo <= addr < hi), None)


@pytest.mark.qiling
def test_api_hashing_recovered(rootfs):
    from recover_imports import recover_strings_dynamic
    path = sample("test_apihash")
    d = recover_strings_dynamic(path, rootfs)
    assert d["status"] == "ok"
    funcs = _elf_funcs(path)
    got = {r["value"]: {_func_of(int(a, 16), funcs) for a in r["used_at"]} for r in d["import_records"]}
    # puts / getenv in the functions calling them; atoi (static import) and the
    # calls libc makes internally are not there
    assert got == {"puts": {"show_banner"}, "getenv": {"lookup_home"},
                   "printf": {"show_level"}}, got
    # B3 named the call printf (not _IO_printf) and kept the decoded heap format
    fmt = [r for r in d["records"] if r.get("value") == "hashed api level %d\n"]
    assert fmt and all(r.get("api") == "printf" and not r.get("generated") for r in fmt), fmt
    assert all(r["library"] == "libc.so.6" for r in d["import_records"])
    off = recover_strings_dynamic(path, rootfs, call_targets=False)
    assert off["import_records"] == []


@pytest.mark.qiling
@pytest.mark.parametrize("name", ["test_hidden", "test_hidden_pie"])
def test_dlsym_pointers_are_call_targets_too(rootfs, name):
    """The same APIs dlsym recovers; the adapter merges them by (kind, value)."""
    from recover_imports import recover_strings_dynamic
    d = recover_strings_dynamic(sample(name), rootfs)
    assert {r["value"] for r in d["import_records"]} == HIDDEN_APIS


@pytest.mark.qiling
def test_no_call_targets_without_hidden_imports(rootfs):
    from recover_imports import recover_strings_dynamic
    for name in ("test_callargs", "test_ollvm", "test_writes"):
        assert recover_strings_dynamic(sample(name), rootfs)["import_records"] == [], name


@pytest.mark.ida
@pytest.mark.qiling
def test_context_api_hashing_vs_clean(tmp_path, ida_path, rootfs, co2full):
    """test_apihash vs its -DCLEAN build (direct calls): A3 brings show_banner /
    lookup_home / show_level their APIs (printf, not its alias _IO_printf) and
    show_level its hidden format; nothing else is added (B4 also marks the libc path
    that dl_iterate_phdr hands to strstr)."""
    from evaluate_context import ablation, run_pair
    g = run_pair(sample("test_apihash"), sample("test_apihash_clean"), tmp_path, ida_path)
    for max_dist in (1, 99):
        res = ablation(g, max_dist)
        on, off = res["B3 on, B4 on"]["totals"], res["A3 off"]["totals"]
        assert on["recall_after"] == 1.0 and on["added_noise"] == 0, on
        assert off["recall_after"] < 1.0 and off["added_noise"] == 0, off
    groups = {x["value"]: x for x in g["report"]["groups"] if x["kind"] == "import"}
    assert set(groups) == {"puts", "getenv", "printf"}
    assert groups["puts"]["sources"] == ["call_target"]
