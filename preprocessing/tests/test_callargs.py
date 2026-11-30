"""Milestone 3, B3/B4: strings read at library call sites (source dynamic_call_arg)
and output of the program marked `generated`.

Samples (tests/samples/test_callargs.c, test_hidden.c): strings decoded into a
stack buffer, into a heap buffer wiped + freed after use, and snprintf output.
"""
import json
import shutil

import pytest

from augment_dg import attach_anchors, make_idb, merge_attached, run_anchor_facts
from binutil import load_binary
from conftest import HIDDEN_APIS, sample
from qiling_scripts.call_args import (INPUT_ARGS, call_sites, format_string_args,
                                      mark_generated, plt_names)


# ===================================================================== which args are inputs
@pytest.mark.parametrize("fmt,want", [
    (b"%s=%d", [0]),
    (b"value=%d", []),
    (b"%d %s", [1]),
    (b"%*d %s %.*s|%%s", [2, 4]),            # width 0, d 1, s 2, precision 3, s 4; %% none
    (b"%-10s %lu %5.2f %s", [0, 3]),
    (b"%2$s %1$d", [1]),                     # positional
    (b"%ls %s", [1]),                        # wide string: not read
    (b"%zu %hhx %lld %s", [3]),
])
def test_format_string_args(fmt, want):
    assert format_string_args(fmt) == want


def test_destination_buffers_are_not_inputs():
    """snprintf(str, n, fmt, ...) / strcpy(dest, src): the destination is not
    read at the call (not written yet); its result is output (B4)."""
    idx, fmt, dest = INPUT_ARGS["snprintf"]
    assert idx == (2,) and fmt == 2 and dest == 0
    assert INPUT_ARGS["sprintf"] == ((1,), 1, 0)
    assert INPUT_ARGS["__snprintf_chk"][0] == (4,)
    assert INPUT_ARGS["strcpy"] == ((1,), None, None)
    assert INPUT_ARGS["strncpy"][0] == (1,)
    assert 0 not in INPUT_ARGS["strcat"][0]
    assert INPUT_ARGS["printf"] == ((0,), 0, None)
    assert "memcpy" not in INPUT_ARGS and "write" not in INPUT_ARGS   # buffers, not C strings


def test_plt_names_and_call_sites():
    info = load_binary(sample("test_callargs"))
    names = set(plt_names(info).values())
    assert {"puts", "fopen", "snprintf", "malloc", "memset", "free"} <= names
    sites = call_sites(info)
    named = [s["name"] for s in sites if s["name"]]
    for api in ("puts", "fopen", "snprintf"):
        assert api in named, named
    # calls to the program's own functions are not hooked
    funcs = {a for a, _ in info.functions.values()}
    assert not any(s["op"] and s["op"][0] == "imm" and s["op"][1] in funcs for s in sites)


# ===================================================================== B4 marks (pure)
def _rec(value, source="dynamic_heap", **kw):
    return {"kind": "str", "value": value, "source": source, "data_addr": None, "used_at": [], **kw}


def test_mark_generated():
    recs = [_rec("value=42"), _rec("value=42", "dynamic_call_arg", used_at=["0x10"]),
            _rec("Hello, hidden world!"), _rec("Hello, hidden world!", "dynamic_call_arg"),
            _rec("sum=13, product=42"), _rec("usage: /tmp/qiling_stage/ab_prog [-v]"),
            _rec("/etc/callargs.conf", "dynamic_call_arg")]
    marks = mark_generated(recs, {"value=42": {"reason": "formatted", "api": "snprintf",
                                               "call_site": "0x40"}},
                           ["Hello, hidden world!", "value=42", "sum=13, product=42"],
                           ["/tmp/qiling_stage/ab_prog"],
                           inputs={"value=42", "Hello, hidden world!", "/etc/callargs.conf"})
    by = {(r["value"], r["source"]): r.get("generated") for r in recs}
    assert by[("value=42", "dynamic_heap")]["reason"] == "formatted"
    assert by[("value=42", "dynamic_call_arg")]["reason"] == "formatted"   # puts(line)
    # printed as-is by puts(msg): an input string, not output
    assert by[("Hello, hidden world!", "dynamic_heap")] is None
    assert by[("sum=13, product=42", "dynamic_heap")]["reason"] == "stdout"
    assert by[("usage: /tmp/qiling_stage/ab_prog [-v]", "dynamic_heap")]["reason"] == "argv_env"
    assert by[("/etc/callargs.conf", "dynamic_call_arg")] is None
    assert set(marks) >= {"value=42", "sum=13, product=42"}


def test_mark_generated_pieces():
    """Path components split off static prefixes / host paths, section names
    read from an input file (BinKit nm with an input: "home/", ".plt")."""
    static = {"/home/dongkwan/data/gogo/bin", ".rela.plt", "classify: even value",
              "_Jv_RegisterClasses"}
    recs = [_rec("home/", "dynamic_call_arg"), _rec(".plt", "dynamic_heap"),
            _rec("qiling_rootfs/", "dynamic_call_arg"), _rec("x_prog", "dynamic_call_arg"),
            _rec("session-token", "dynamic_call_arg"),
            _rec("even value", "dynamic_image"),           # decrypted in place: never a piece
            _rec("ab", "dynamic_call_arg"), _rec("bin/", "dynamic_call_arg"),
            _rec("_jv_registerclasses", "dynamic_call_arg")]
    mark_generated(recs, {}, [], ["ab", "/tmp/qiling_stage/x_prog", "/h/p/qiling_rootfs/x86"],
                   inputs=set(), static=static)
    got = {r["value"]: (r.get("generated") or {}).get("reason") for r in recs}
    assert got == {"home/": "piece", ".plt": "piece", "qiling_rootfs/": "argv_env",
                   "x_prog": "argv_env", "session-token": None, "even value": None, "ab": None,
                   "bin/": "piece", "_jv_registerclasses": "piece"}


# ===================================================================== adapter rules (pure)
F_MAIN, F_COPY, F_REPORT = "0x1000", "0x1100", "0x1200"


def _call_arg_scenario():
    anchors = [
        # 0: decoded on the stack, passed to fopen in report()
        _rec("/etc/callargs.conf", "dynamic_call_arg", used_at=["0x1210"], api="fopen",
             arg="arg0", region="stack"),
        # 1: also at a global (decrypted in place): main only puts() a heap copy of it
        _rec("secret message decoded", "dynamic_call_arg", used_at=["0x1020"], api="puts",
             arg="arg0", region="heap"),
        {"kind": "str", "value": "secret message decoded", "source": "dynamic_image",
         "data_addr": "0x4070", "used_at": [], "size": 22},
        # 3: snprintf output passed to puts
        _rec("session-token=7", "dynamic_call_arg", used_at=["0x1230"], api="puts", arg="arg0",
             region="stack", generated={"reason": "formatted", "api": "snprintf"}),
        # 4: FLOSS "GLOBAL" address outside the image (its emulator heap)
        {"kind": "str", "value": "callargs banner: ready", "source": "floss_decoded",
         "data_addr": "0x94960000", "used_at": [], "address_type": "GLOBAL"},
        _rec("callargs banner: ready", "dynamic_call_arg", used_at=["0x1040"], api="puts",
             arg="arg0", region="heap"),
    ]
    facts = {"init_array_funcs": [], "functions": {F_MAIN: "main", F_COPY: "copy_secret",
                                                   F_REPORT: "report"},
             "anchors": [
                 {"i": 0, "range": None, "refs": [], "hints": {},
                  "used_at": [{"ea": "0x1210", "func": F_REPORT}]},
                 {"i": 1, "range": None, "refs": [], "hints": {},
                  "used_at": [{"ea": "0x1020", "func": F_MAIN}]},
                 {"i": 2, "range": ["0x4070", "0x4087"], "segment": ".data", "hints": {},
                  "used_at": [], "refs": [{"frm": "0x1110", "func": F_COPY, "type": "O",
                                           "to": "0x4070"}]},
                 {"i": 3, "range": None, "refs": [], "hints": {},
                  "used_at": [{"ea": "0x1230", "func": F_REPORT}]},
                 {"i": 4, "range": ["0x94960000", "0x94960017"], "segment": None, "refs": [],
                  "hints": {}, "used_at": []},
                 {"i": 5, "range": None, "refs": [], "hints": {},
                  "used_at": [{"ea": "0x1040", "func": F_MAIN}]},
             ]}
    return anchors, facts


def test_attach_call_args():
    anchors, facts = _call_arg_scenario()
    att = attach_anchors(anchors, facts)
    drops = [x["drop"] for x in att]
    assert drops[0] is None and set(att[0]["users"]) == {F_REPORT}
    assert att[0]["users"][F_REPORT] == {"evidence": ["call_arg"], "refs": ["0x1210"]}
    # the global's xrefs decide: copy_secret, not main (which only prints a copy)
    assert drops[1] == "has_global_location"
    assert set(att[2]["users"]) == {F_COPY}
    # program output is dropped with a reason, the stage 0 record is untouched
    assert drops[3] == "program_output" and anchors[3]["generated"]
    # a FLOSS "GLOBAL" outside every segment is not a global location
    assert drops[5] is None and set(att[5]["users"]) == {F_MAIN}
    groups, dropped = merge_attached(att)
    assert {g["value"] for g in groups} == {"/etc/callargs.conf", "secret message decoded",
                                            "callargs banner: ready"}
    assert {d["reason"] for d in dropped} >= {"program_output", "has_global_location"}


def test_attach_call_args_flags():
    """Ablation switches: B3 off ignores the records, keep_generated keeps output."""
    anchors, facts = _call_arg_scenario()
    off = attach_anchors(anchors, facts, use_call_args=False)
    assert all(x["drop"] == "call_args_disabled" for x in off
               if x["anchor"]["source"] == "dynamic_call_arg")
    keep = attach_anchors(anchors, facts, keep_generated=True)
    assert keep[3]["drop"] is None and set(keep[3]["users"]) == {F_REPORT}


# ===================================================================== Qiling
def _elf_funcs(path):
    info = load_binary(path)
    return sorted((a, a + max(sz, 1), n) for n, (a, sz) in info.functions.items())


def _func_of(addr, funcs):
    return next((n for lo, hi, n in funcs if lo <= addr < hi), None)


@pytest.mark.qiling
def test_call_args_stack_and_wiped_strings(rootfs):
    """test_callargs (gcc PIE): every string is gone or never in the image/heap
    scan, except the stdio buffer; the call sites find them all, in the right
    function, with link-time addresses."""
    from recover_imports import recover_strings_dynamic
    path = sample("test_callargs")
    d = recover_strings_dynamic(path, rootfs)
    assert d["status"] == "ok"
    funcs = _elf_funcs(path)
    calls = {}
    for r in d["records"]:
        if r["source"] == "dynamic_call_arg":
            calls.setdefault(r["value"], []).append(
                (_func_of(int(r["used_at"][0], 16), funcs), r["api"], r["region"], r.get("generated")))
    assert ("open_config", "fopen", "stack", None) in calls["/etc/callargs.conf"]
    assert ("show_banner", "puts", "heap", None) in calls["callargs banner: ready"]
    assert ("report", "snprintf", "stack", None) in calls["session-token"]      # a %s argument
    assert ("report", "snprintf", "stack", None) in calls["%s=%d"]
    [(fn, api, region, gen)] = calls["session-token=7"]
    assert (fn, api) == ("report", "puts") and gen["reason"] == "formatted"
    # the end-of-run scan cannot see the stack strings
    scanned = {r["value"] for r in d["records"] if r["source"] in ("dynamic_image", "dynamic_heap")}
    assert not {"/etc/callargs.conf", "session-token", "%s=%d"} & scanned
    # "r" (fopen mode) is too short; static strings are never call-arg records
    assert all(len(v) >= 4 for v in calls)
    assert d["call_args"]["enabled"] and d["call_args"]["records"] == sum(map(len, calls.values()))


@pytest.mark.qiling
def test_call_args_off(rootfs):
    from recover_imports import recover_strings_dynamic
    d = recover_strings_dynamic(sample("test_callargs"), rootfs, call_args=False)
    assert not [r for r in d["records"] if r["source"] == "dynamic_call_arg"]
    # B4 marks do not depend on B3 records
    gen = {r["value"]: r["generated"]["reason"] for r in d["records"] if r.get("generated")}
    assert gen == {"session-token=7": "formatted"}


@pytest.mark.qiling
@pytest.mark.parametrize("name", ["test_hidden", "test_hidden_pie"])
def test_call_args_hidden(rootfs, name):
    """Calls through dlsym'd pointers (call [rip+p_puts]) are named from this run's
    dlsym results; snprintf's output "value=42" is marked, its format is not."""
    from recover_imports import recover_strings_dynamic
    path = sample(name)
    d = recover_strings_dynamic(path, rootfs)
    funcs = _elf_funcs(path)
    got = {(r["value"], _func_of(int(r["used_at"][0], 16), funcs), r["api"])
           for r in d["records"] if r["source"] == "dynamic_call_arg"}
    assert {("Hello, hidden world!", "main", "puts"), ("secret message decoded", "copy_secret", "strlen"),
            ("secret message decoded", "copy_secret", "strcpy"), ("value=%d", "main", "snprintf"),
            ("secret message decoded", "main", "puts"), ("puts", "resolve", "dlsym")} <= got, got
    gen = {r["value"]: r["generated"]["reason"] for r in d["records"] if r.get("generated")}
    assert gen.pop("value=42") == "formatted"
    # the API names passed to dlsym are pieces of the static symbols p_<api>
    # (unstripped sample); dropped either way (api_or_library_name)
    assert set(gen) <= HIDDEN_APIS and set(gen.values()) <= {"piece"}, gen
    assert not {"Hello, hidden world!", "secret message decoded", "value=%d"} & set(gen)


# ===================================================================== IDA + context
@pytest.mark.ida
@pytest.mark.qiling
@pytest.mark.parametrize("obf,clean,recall_off", [("test_callargs", "test_callargs_clean", 0.7),
                                                  ("test_hidden", "test_hidden_clean", 1.0)])
def test_context_call_args_vs_clean(tmp_path, ida_path, rootfs, co2full, obf, clean, recall_off):
    """B3 brings test_callargs to the clean build's context (stack / wiped strings);
    on test_hidden it must add nothing (the copy main prints is not main's)."""
    from evaluate_context import ablation, run_pair
    g = run_pair(sample(obf), sample(clean), tmp_path, ida_path)
    res = ablation(g, 1)
    on, off, keep = (res[k]["totals"] for k in ("B3 on, B4 on", "B3 off", "B3 on, B4 off"))
    assert on["recall_after"] == 1.0 and on["added_noise"] == 0, on
    assert off["added_noise"] == 0 and off["recall_after"] <= recall_off, off
    assert keep["added_noise"] >= 1, keep               # B4 is what removes the output
    for x in res["B3 on, B4 on"]["functions"]:
        assert not x["added_noise"], x


@pytest.mark.ida
@pytest.mark.qiling
def test_ida_call_arg_sites_in_functions(tmp_path, ida_path, rootfs):
    """anchor_facts resolves every call site to the IDA function the .dg has."""
    from run_pipeline import run_stage0
    binary = tmp_path / "test_callargs"
    shutil.copy(sample("test_callargs"), binary)
    idb = make_idb(binary, tmp_path / "t.i64", ida_path)
    run_stage0(binary, tmp_path / "s0", force=True, skip_ghidra=True, use_floss=False,
               echo=lambda *_: None)
    ap = tmp_path / "s0" / "test_callargs" / "recovered_anchors.json"
    facts = run_anchor_facts(idb, ap, tmp_path / "facts.json", ida_path)
    anchors = json.loads(ap.read_text())["anchors"]
    for i, a in enumerate(anchors):
        if a["source"] == "dynamic_call_arg":
            [u] = facts["anchors"][i]["used_at"]
            assert facts["functions"][u["func"]] in ("open_config", "show_banner", "report"), u
