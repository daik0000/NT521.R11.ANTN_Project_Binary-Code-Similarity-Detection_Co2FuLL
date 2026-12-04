"""Milestone 3, A5: recovered import slots named in IDA before the pseudocode
export (ida_scripts/name_imports.py, then the project's IDA_code.py)."""
import json
import re
import shutil

import pytest

from augment_dg import export_pseudocode, make_idb, run_name_imports
from conftest import HIDDEN_APIS, sample
from evaluate_pseudocode import by_name, calls, compare, similarity, tokens


def _code_only(binary, funcs):
    """Functions inside executable sections: IDA 9.4 also lists the hidden API
    pointer slots in .bss as functions, which Hex-Rays cannot decompile (and the
    project's IDA_code.py stops on the first one)."""
    from binutil import load_binary
    secs = [(s.vaddr, s.vaddr + s.size) for s in load_binary(binary).exec_sections()]
    return [f for f in funcs if any(lo <= int(f, 16) < hi for lo, hi in secs)]

MAIN_CALLS = {"puts", "snprintf", "free"}
COPY_CALLS = {"strlen", "malloc", "memset", "strcpy"}


def test_tokens_ignore_local_names_and_comments():
    a = "int f()\n{\n  int v4; // [rsp+0h] [rbp-30h]\n  v4 = g(a1: v4);\n}"
    b = "int f()\n{\n  int v9; // [rsp+8h]\n  v9 = g(a1: v9);\n}"
    assert tokens(a) == tokens(b) and similarity(a, b) == 1.0
    assert calls(a) == {"g"}


@pytest.fixture(scope="module")
def hidden_named(tmp_path_factory, ida_path, rootfs):
    """test_hidden database: unchanged, ptr_ names, plain names (+ pseudocode)."""
    from run_pipeline import run_stage0
    work = tmp_path_factory.mktemp("a5")
    binary = work / "test_hidden"
    shutil.copy(sample("test_hidden"), binary)
    idb = make_idb(binary, work / "test_hidden.i64", ida_path)
    run_stage0(binary, work / "s0", force=True, skip_ghidra=True, use_floss=False,
               echo=lambda *_: None)
    anchors = work / "s0" / "test_hidden" / "recovered_anchors.json"
    out = {}
    for mode in ("none", "ptr", "plain"):
        db = work / f"{mode}.i64"
        shutil.copy(idb, db)
        rep = run_name_imports(db, anchors if mode != "none" else _no_anchors(work), mode
                               if mode != "none" else "ptr", work / f"{mode}.json", ida_path)
        funcs = _code_only(binary, [f[0] for f in rep["functions_after"]])
        out[mode] = {"report": rep, "db": idb, "code": export_pseudocode(
            db, work / f"{mode}.code.json", funcs, ida_path)}
    out["anchors"] = anchors
    return out


def _no_anchors(work):
    p = work / "no_anchors.json"
    p.write_text(json.dumps({"anchors": []}))
    return p


@pytest.mark.ida
@pytest.mark.qiling
@pytest.mark.parametrize("mode,prefix", [("ptr", "ptr_"), ("plain", "")])
def test_slots_named_and_typed(hidden_named, mode, prefix):
    rep = hidden_named[mode]["report"]
    assert {r["api"] for r in rep["slots"]} == HIDDEN_APIS
    for r in rep["slots"]:
        assert r["old_name"] == f"p_{r['api']}"                 # the static symbol
        assert r["new_name"] == prefix + r["api"] and r["typed"], r
    # only names / types change
    assert rep["functions_before"] == rep["functions_after"]
    assert rep["functions_after"] == hidden_named["none"]["report"]["functions_after"]


@pytest.mark.ida
@pytest.mark.qiling
@pytest.mark.parametrize("mode,prefix", [("ptr", "ptr_"), ("plain", "")])
def test_pseudocode_shows_recovered_apis(hidden_named, mode, prefix):
    code = by_name(hidden_named[mode]["code"])
    before = by_name(hidden_named["none"]["code"])
    assert set(code) == set(before)                          # same functions
    for fn, apis in (("main", MAIN_CALLS), ("copy_secret", COPY_CALLS)):
        assert {prefix + a for a in apis} <= calls(code[fn]), code[fn]
        assert not {prefix + a for a in apis} & calls(before[fn])
        # typed: Hex-Rays now names the API's parameters
        assert re.search(r"\b%sputs\(s: " % prefix, code["main"])


@pytest.mark.ida
@pytest.mark.qiling
def test_pseudocode_closer_to_clean_build(hidden_named, ida_path, tmp_path):
    """Against test_hidden_clean (direct libc calls): plain >= ptr > unnamed."""
    clean = tmp_path / "test_hidden_clean"
    shutil.copy(sample("test_hidden_clean"), clean)
    idb = make_idb(clean, tmp_path / "clean.i64", ida_path)
    funcs = _code_only(clean, [f[0] for f in run_name_imports(
        shutil.copy(idb, tmp_path / "c2.i64"), _no_anchors(tmp_path), "ptr", tmp_path / "f.json",
        ida_path)["functions_after"]])
    pseudo = {"clean": by_name(export_pseudocode(idb, tmp_path / "clean.code.json", funcs, ida_path))}
    for mode in ("none", "ptr", "plain"):
        pseudo[mode] = by_name(hidden_named[mode]["code"])
    t = compare(pseudo, ["main", "copy_secret"])["totals"]
    assert t["plain"]["calls_matched"] == t["plain"]["calls"] == 8
    assert t["plain"]["similarity_mean"] >= t["ptr"]["similarity_mean"] > t["none"]["similarity_mean"]


@pytest.mark.ida
@pytest.mark.qiling
def test_default_mode_is_plain(hidden_named, ida_path, tmp_path):
    """No mode given: the API's own name (closest to a clean build)."""
    import subprocess
    from augment_dg import PREPROC_DIR
    work = tmp_path
    db = work / "d.i64"
    shutil.copy(hidden_named["none"]["db"], db)
    rep = work / "r.json"
    subprocess.run([ida_path, "-A", f"-L{work}/l.log",
                    f"-S{PREPROC_DIR / 'ida_scripts' / 'name_imports.py'} "
                    f"{hidden_named['anchors']} {rep}", str(db)], check=True,
                   env={"TVHEADLESS": "1", **__import__("os").environ}, timeout=600)
    names = {r["api"]: r["new_name"] for r in json.loads(rep.read_text())["slots"]}
    assert names == {a: a for a in HIDDEN_APIS}
