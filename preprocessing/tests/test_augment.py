"""Stage 0 -> Co2FuLL adapter (augment_dg.py): anchors become .dg nodes/edges that
Co2FuLL's real ContextGener turns into function context.

Unit tests use a small graph with the structure IDA_DG.py produces (node id =
hex(ea), attrs value/type/tags, edge attr called_ea) and hand-written IDA facts.
The `ida` tests run the real thing: IDA analysis -> IDA_DG.py -> stage 0 ->
anchor_facts.py -> augment -> ContextGener, on a non-PIE and a PIE sample.
"""
import json
import pickle
import shutil

import networkx as nx
import pytest

from augment_dg import (attach_anchors, augment_dg, augment_graph, context_by_name,
                        export_dg, libc_db_filter, make_idb, merge_attached, normalize_api,
                        run_anchor_facts, stack_string_from_constants, _with_ranges)
from conftest import HIDDEN_APIS, PREPROC_DIR, sample

MAIN, COPY, RESOLVER, DECODE, CTOR, OTHER = "0x1000", "0x1100", "0x1200", "0x1300", "0x1400", "0x1500"
NAMES = {MAIN: "main", COPY: "copy_secret", RESOLVER: "resolve_all", DECODE: "decode",
         CTOR: "datadiv_decode", OTHER: "other"}


def ref(func, typ, frm=None, to="0x4050"):
    return {"frm": frm or hex(int(func, 16) + 0x10), "func": func, "type": typ, "to": to}


def make_graph():
    """Like IDA_DG.py output for an obfuscated binary: functions, call edges and
    one encrypted string node (IDA made a string out of the ciphertext)."""
    g = nx.DiGraph()
    for ea, name in NAMES.items():
        g.add_node(ea, value=name, type="func", tags=["FUNC_FRAME"])
    g.add_node("0x4050", value="?665vz23>>?4z", type="str", tags=[])
    g.add_edge(MAIN, DECODE, called_ea=["0x1008"])
    g.add_edge(MAIN, "0x4050", called_ea=["0x1004"])
    g.add_edge(COPY, DECODE, called_ea=["0x1108"])
    return g


# movabs rax, "stackstr" ; mov [rbp-0x10], rax ; mov byte [rbp-0x8], 0
STACKSTR_STORES = [["rbp", -0x10, 8, int.from_bytes(b"stackstr", "little")], ["rbp", -0x8, 1, 0]]
# what an -fla function stores: state constants (one of them ends in "NDr"), no string
FLA_STORES = [["rbp", -0x18, 4, 0x0c72444e], ["rbp", -0x18, 4, 0x3a11c2f0], ["rbp", -0x4, 4, 0]]


def scenario():
    """anchors + IDA facts covering every attachment rule."""
    anchors = [
        # 0: import read by main (run) and by other (never executed: A2); resolver only writes
        {"kind": "import", "value": "puts", "source": "dlsym", "data_addr": "0x40a0",
         "used_at": ["0x1020"], "slots": ["0x40a0"], "library": "libc.so.6"},
        # 1: decrypted global used by main; decode() is the FLOSS decoding routine
        {"kind": "str", "value": "Hello, hidden world!", "source": "floss_decoded",
         "data_addr": "0x4050", "used_at": [], "decoded_at": "0x1008", "decoding_routine": "0x1300"},
        # 2: same string from the run-time scan (merged with 1)
        {"kind": "str", "value": "Hello, hidden world!", "source": "dynamic_image",
         "data_addr": "0x4050", "used_at": [], "size": 20},
        # 3: only referenced by copy_secret, which FLOSS also calls a decoder
        {"kind": "str", "value": "secret message decoded", "source": "floss_decoded",
         "data_addr": "0x4070", "used_at": [], "decoded_at": "0x1180", "decoding_routine": "0x1100"},
        # 4-6: centralised decoder (constructor) is the only function touching these
        *[{"kind": "str", "value": v, "source": "dynamic_image", "data_addr": a, "used_at": [],
           "size": len(v)} for v, a in (("only-in-ctor-1", "0x4100"), ("only-in-ctor-2", "0x4120"),
                                        ("only-in-ctor-3", "0x4140"))],
        # 7: relocated pointer bytes in a PIE
        {"kind": "str", "value": "UUUU", "source": "dynamic_image", "data_addr": "0x4008",
         "used_at": [], "size": 4},
        # 8: decrypted API name (passed to dlsym) — referenced by main here on purpose
        {"kind": "str", "value": "puts", "source": "dynamic_image", "data_addr": "0x4048",
         "used_at": [], "size": 4},
        # 9: heap noise: no function to attach to
        {"kind": "str", "value": "value=42", "source": "dynamic_heap", "data_addr": None,
         "used_at": [], "suspect_leftover": None},
        # 10: marked as a possible leftover but a function demonstrably produces it
        {"kind": "str", "value": "heap message", "source": "floss_decoded", "data_addr": None,
         "used_at": [], "decoded_at": "0x1510", "decoding_routine": "0x1300",
         "address_type": "HEAP", "suspect_leftover": {"reason": "tail_of", "of": "x heap message"}},
        # 11: FLOSS stack string
        {"kind": "str", "value": "stackstr", "source": "floss_stack", "data_addr": None,
         "used_at": [], "function": "0x1500", "program_counter": "0x1540"},
        # 12: Windows API: kept in the graph, but ContextGener ignores it
        {"kind": "import", "value": "GetTickCount", "source": "GetProcAddress",
         "data_addr": "0x40b0", "used_at": [], "slots": ["0x40b0"]},
        # 13: FLOSS "stack string" on an OLLVM -fla binary: the dispatcher's spilled
        #     state differences, not built from constants (BinKit elfedit, fla)
        {"kind": "str", "value": "6&ojNDr", "source": "floss_stack", "data_addr": None,
         "used_at": [], "function": "0x1500", "program_counter": "0x1548"},
        # 14: stack string in a function IDA gave no store facts for (not x86)
        {"kind": "str", "value": "armstack", "source": "floss_stack", "data_addr": None,
         "used_at": [], "function": "0x1500", "program_counter": "0x1550"},
    ]

    def f(i, refs=(), rng=None, **kw):
        return {"i": i, "range": rng, "refs": list(refs), "used_at": [], "hints": {}, **kw}

    facts = {"imagebase": "0x0", "ptr_size": 8, "init_array_funcs": [CTOR], "functions": NAMES,
             "anchors": [
                 f(0, [ref(MAIN, "R", "0x1020", "0x40a0"), ref(OTHER, "R", "0x1520", "0x40a0"),
                       ref(RESOLVER, "W", "0x1210", "0x40a0")],
                   used_at=[{"ea": "0x1020", "func": MAIN}], slot_names={"0x40a0": "p_puts"}),
                 f(1, [ref(MAIN, "O", "0x1004")], ["0x4050", "0x4065"],
                   hints={"decoded_at": {"ea": "0x1008", "func": MAIN},
                          "decoding_routine": {"ea": "0x1300", "func": DECODE}}),
                 f(2, [ref(MAIN, "O", "0x1004")], ["0x4050", "0x4065"]),
                 f(3, [ref(COPY, "O", "0x1110", "0x4070")], ["0x4070", "0x4087"],
                   hints={"decoded_at": {"ea": "0x1180", "func": MAIN},
                          "decoding_routine": {"ea": "0x1100", "func": COPY}}),
                 *[f(4 + k, [ref(CTOR, "O", hex(0x1410 + k), a)], [a, hex(int(a, 16) + 15)])
                   for k, a in enumerate(("0x4100", "0x4120", "0x4140"))],
                 f(7, [ref(OTHER, "R", "0x1530", "0x4008")], ["0x4008", "0x400d"], fixup=True),
                 f(8, [ref(MAIN, "O", "0x1030", "0x4048")], ["0x4048", "0x404d"]),
                 f(9),
                 f(10, hints={"decoded_at": {"ea": "0x1510", "func": OTHER},
                              "decoding_routine": {"ea": "0x1300", "func": DECODE}}),
                 f(11, hints={"function": {"ea": "0x1500", "func": OTHER},
                              "program_counter": {"ea": "0x1540", "func": OTHER}},
                   stack_stores=STACKSTR_STORES),
                 f(12, [ref(OTHER, "R", "0x1550", "0x40b0")]),
                 f(13, hints={"function": {"ea": "0x1500", "func": OTHER}},
                   stack_stores=FLA_STORES),
                 f(14, hints={"function": {"ea": "0x1500", "func": OTHER}}),
             ]}
    return anchors, facts


def test_normalize_api():
    assert normalize_api("puts@@GLIBC_2.2.5") == "puts"
    assert normalize_api(".puts") == "puts"
    assert normalize_api("__imp_GetProcAddress") == "GetProcAddress"
    assert normalize_api("_exit") == "_exit"


def test_attach_rules():
    anchors, facts = scenario()
    att = attach_anchors(anchors, facts, use_hints=True)
    users = [set(x["users"]) for x in att]
    drops = [x["drop"] for x in att]
    # import: readers incl. a path never executed (A2); the resolver only writes the slot
    assert users[0] == {MAIN, OTHER}
    assert att[0]["excluded"] == {RESOLVER: "writes_slot_only"}
    assert set(att[0]["users"][MAIN]["evidence"]) == {"xref_slot", "call_site"}
    # string: the user, not the decoding routine; decoded_at is not needed
    assert users[1] == {MAIN} and DECODE not in att[1]["users"]
    # B5: a decoder that is the only user of one string is still its user ...
    assert users[3] == {COPY} and att[3]["users"][COPY]["evidence"] == ["decoder_also_user"]
    # ... but a centralised decoder touching many strings is not
    for i in (4, 5, 6):
        assert drops[i] == "unattached" and att[i]["excluded"] == {CTOR: "decoder"}
    assert drops[7] == "relocated_pointer"
    assert drops[9] == "unattached"
    # a suspect_leftover alone does not drop an anchor that a function produces
    assert drops[10] is None and users[10] == {OTHER}
    assert att[10]["users"][OTHER]["evidence"] == ["decoded_at_hint"]
    assert users[11] == {OTHER} and att[11]["users"][OTHER]["evidence"] == ["stack_string"]
    # a FLOSS stack string whose bytes no constant store produces is dropped ...
    assert drops[13] == "stack_bytes_not_constants" and not users[13]
    # ... but without store facts nothing is decided
    assert drops[14] is None and users[14] == {OTHER}
    # by default decoded_at is ignored: the string has no function to go to
    assert attach_anchors(anchors, facts)[10]["drop"] == "unattached"


def test_stack_string_from_constants():
    assert stack_string_from_constants("stackstr", STACKSTR_STORES) is True
    # byte by byte (mov byte [rbp-k], imm), two dwords, a wide string
    by_byte = [["rbp", -0x20 + i, 1, c] for i, c in enumerate(b"hello\0")]
    assert stack_string_from_constants("hello", by_byte) is True
    dwords = [["rsp", 0x8, 4, int.from_bytes(b"conf", "little")],
              ["rsp", 0xc, 4, int.from_bytes(b"ig\0\0", "little")]]
    assert stack_string_from_constants("config", dwords) is True
    wide = [["rbp", -0x20, 8, int.from_bytes("ab".encode("utf-16le") + b"c\0", "little")],
            ["rbp", -0x18, 2, 0]]
    assert stack_string_from_constants("abc", wide) is True
    # the bytes exist, but not at consecutive offsets of one frame register
    assert stack_string_from_constants("config", [dwords[0], ["rbp", 0xc, 4, dwords[1][3]]]) is False
    assert stack_string_from_constants("cnof", dwords) is False
    # not where a store starts / no NUL after it
    assert stack_string_from_constants("onfig", dwords) is False
    assert stack_string_from_constants("conf", [dwords[0]]) is False
    # -fla: the tail of a state constant; a printable state constant ("jCvV")
    # in the state slot, which gets several values
    assert stack_string_from_constants("6&ojNDr", FLA_STORES) is False
    state = [["rbp", -0x24, 4, int.from_bytes(b"jCvV", "little")], ["rbp", -0x24, 4, 0x1234],
             ["rbp", -0x20, 4, 0]]
    assert stack_string_from_constants("jCvV", state) is False
    # a 64-bit constant whose low bytes happen to be printable ("B7YG", BinKit)
    assert stack_string_from_constants("B7YG", [["rbp", -0x100, 8, 0xbd9626ca47593742]]) is False
    assert stack_string_from_constants("33jY", []) is False
    assert stack_string_from_constants("x", None) is None


def test_merge_filters_and_dedups():
    anchors, facts = scenario()
    groups, dropped = merge_attached(_with_ranges(attach_anchors(anchors, facts, use_hints=True),
                                                  facts))
    by = {(g["kind"], g["value"]): g for g in groups}
    assert set(by) == {("import", "puts"), ("str", "Hello, hidden world!"),
                       ("str", "secret message decoded"), ("str", "heap message"),
                       ("str", "stackstr"), ("import", "GetTickCount"), ("str", "armstack")}
    hello = by[("str", "Hello, hidden world!")]
    assert hello["sources"] == ["floss_decoded", "dynamic_image"] and hello["data_addrs"] == ["0x4050"]
    reasons = {(d["value"], d["reason"]) for d in dropped}
    assert ("puts", "api_or_library_name") in reasons            # dlsym name, though main refs it
    assert ("UUUU", "relocated_pointer") in reasons and ("value=42", "unattached") in reasons


def test_libc_db_filter(co2full_dbs):
    anchors, facts = scenario()
    groups, _ = merge_attached(_with_ranges(attach_anchors(anchors, facts), facts))
    assert libc_db_filter(groups, co2full_dbs) == {"checked": True,
                                                   "ignored_by_context": ["GetTickCount"]}
    assert libc_db_filter(groups, co2full_dbs / "missing") == {"checked": False}


def test_augment_graph_structure_and_real_contextgener(co2full):
    anchors, facts = scenario()
    g = make_graph()
    before = context_by_name(g.copy())
    groups, dropped = merge_attached(_with_ranges(attach_anchors(anchors, facts), facts))
    rep = augment_graph(g, groups, NAMES, dropped=dropped)
    # encrypted string node at the same address: value replaced, old one kept
    n = g.nodes["0x4050"]
    assert n["value"] == "Hello, hidden world!" and n["orig_value"] == "?665vz23>>?4z"
    assert "RECOVERED" in n["tags"] and rep["nodes_replaced"] == ["0x4050"]
    # recovered import = thunk-like func node at its slot, edge from each user
    p = g.nodes["0x40a0"]
    assert (p["type"], p["value"], p["tags"]) == ("func", "puts", ["FUNC_THUNK", "RECOVERED"])
    assert set(g.predecessors("0x40a0")) == {MAIN, OTHER}
    assert g[MAIN]["0x40a0"]["called_ea"] == ["0x1020"]
    assert not g.has_edge(RESOLVER, "0x40a0")
    # existing edge main -> encrypted node is extended, not duplicated
    assert g[MAIN]["0x4050"]["called_ea"] == ["0x1004"]
    for node in rep["nodes_added"] + rep["nodes_replaced"]:
        assert "RECOVERED" in g.nodes[node]["tags"]

    ctx = context_by_name(g)
    assert before["main"] == {("?665vz23>>?4z", "str"): 1}
    assert ctx["main"][("puts", "func")] == 1
    assert ctx["main"][("Hello, hidden world!", "str")] == 1
    assert ctx["copy_secret"] == {("secret message decoded", "str"): 1}
    assert ("GetTickCount", "func") not in ctx.get("other", {})   # not in DBs/libc_functions.json
    for f in ("decode", "resolve_all", "datadiv_decode"):
        assert not ctx.get(f), (f, ctx.get(f))


def test_options_drop_resolver_and_encrypted_api_names():
    anchors, facts = scenario()
    g = make_graph()
    g.add_node("0x4048", value=")*.)", type="str", tags=[])       # encrypted "puts"
    g.add_edge(RESOLVER, "0x4048", called_ea=["0x1204"])
    g.add_node("0x2000", value=".dlsym", type="func", tags=["FUNC_THUNK"])
    g.add_edge(RESOLVER, "0x2000", called_ea=["0x1208"])
    groups, dropped = merge_attached(_with_ranges(attach_anchors(anchors, facts), facts))
    keep = g.copy()
    augment_graph(keep, groups, NAMES, dropped=dropped)
    assert "0x4048" in keep and keep.has_edge(RESOLVER, "0x2000")          # default: untouched
    rep = augment_graph(g, groups, NAMES, drop_resolver_apis=True, dropped=dropped,
                        drop_encrypted_api_names=True)
    assert "0x4048" not in g and rep["encrypted_api_name_nodes_removed"] == [["0x4048", ")*.)", "puts"]]
    assert not g.has_edge(RESOLVER, "0x2000")


# ============================================================== real IDA + IDA_DG + ContextGener
# what a clean build of test_hidden.c would give each function (distance 1)
EXPECTED_DIRECT = {
    "main": {("puts", "func"), ("snprintf", "func"), ("free", "func"),
             ("Hello, hidden world!", "str"), ("value=%d", "str")},
    "copy_secret": {("strlen", "func"), ("malloc", "func"), ("memset", "func"),
                    ("strcpy", "func"), ("secret message decoded", "str")},
}
DECODERS = ("decode", "resolve", "resolve_all")


@pytest.fixture(scope="module", params=["test_hidden", "test_hidden_pie"])
def hidden_e2e(request, tmp_path_factory, ida_path, rootfs, co2full):
    from run_pipeline import run_stage0
    name = request.param
    work = tmp_path_factory.mktemp(name)
    binary = work / name
    shutil.copy(sample(name), binary)
    idb = make_idb(binary, work / f"{name}.i64", ida_path)
    dg_path = work / f"{name}.dg"
    before = export_dg(idb, dg_path, ida_path)
    run_stage0(binary, work / "stage0", force=True, skip_ghidra=True, echo=lambda *_: None)
    anchors = work / "stage0" / name / "recovered_anchors.json"
    facts = run_anchor_facts(idb, anchors, work / "facts.json", ida_path)
    rep = augment_dg(dg_path, anchors, facts, work / f"{name}.recovered.dg")
    with open(work / f"{name}.recovered.dg", "rb") as f:
        after = pickle.load(f)
    return {"name": name, "before": before, "after": after, "facts": facts, "rep": rep,
            "anchors": json.loads(anchors.read_text())["anchors"]}


def _elf_symbols(path):
    from elftools.elf.elffile import ELFFile
    with open(path, "rb") as f:
        return {s.name: s["st_value"] for s in ELFFile(f).get_section_by_name(".symtab").iter_symbols()}


@pytest.mark.ida
@pytest.mark.qiling
def test_ida_addresses_match(hidden_e2e):
    """Recovered link-time addresses are what IDA shows, PIE and non-PIE."""
    e = hidden_e2e
    assert e["facts"]["imagebase"] == ("0x0" if e["name"].endswith("_pie") else "0x400000")
    syms = _elf_symbols(sample(e["name"]))
    for fact in e["facts"]["anchors"]:
        a = e["anchors"][fact["i"]]
        if a["kind"] == "import":
            # call_target (A3) through a register / stack pointer: no slot in the image
            want = {a["data_addr"]: f"p_{a['value']}"} if a["data_addr"] else {}
            assert fact["slot_names"] == want, (a, fact)
        elif a["source"] in ("floss_decoded", "dynamic_image") and a["data_addr"] \
                and not fact.get("fixup"):
            assert fact["item_name"].startswith("enc_"), (a, fact)
            assert int(fact["item_head"], 16) == syms[fact["item_name"]]


@pytest.mark.ida
@pytest.mark.qiling
def test_ida_context_before_after(hidden_e2e):
    """Real .dg from IDA_DG.py + real ContextGener: anchors land in the right functions."""
    e = hidden_e2e
    before = context_by_name(e["before"])
    after = context_by_name(e["after"])
    recovered_values = {(a["value"], a["type"]) for _, a in e["after"].nodes(data=True)
                        if "RECOVERED" in a.get("tags", [])}
    for func, expected in EXPECTED_DIRECT.items():
        direct_after = {k for k, d in after[func].items() if d == 1}
        assert expected <= direct_after, (func, expected - direct_after)
        assert not expected & set(before.get(func, {})), before.get(func)
        # nothing recovered at distance 1 that a clean build would not have
        assert direct_after & recovered_values == expected, direct_after
    for func in DECODERS:
        got = {k for k in after.get(func, {}) if k in recovered_values}
        assert not got, (func, got)
    # noise that must not become nodes
    values = {a["value"] for _, a in e["after"].nodes(data=True)}
    assert not {"value=42", "UUUU", "]UUU", "libc.so.6"} & (values - {
        a["value"] for _, a in e["before"].nodes(data=True)})
    assert not any(v.endswith("ecoded") and v != "secret message decoded" for v in values)
    assert {g["value"] for g in e["rep"]["groups"] if g["kind"] == "import"} == HIDDEN_APIS


@pytest.mark.ida
@pytest.mark.qiling
@pytest.mark.parametrize("obf,min_recall_after", [("test_ollvm_sobf", 1.0), ("test_ollvm", 1.0)])
def test_context_vs_clean_build(tmp_path, ida_path, rootfs, co2full, obf, min_recall_after):
    """Same source, clang -O0: the clean build's context is the reference.
    sobf hides every literal (recall before 0.6); plain OLLVM hides nothing and
    the augmentation must not add anything there."""
    from evaluate_context import compare, run_pair
    g = run_pair(sample(obf), sample("test_clean_O0"), tmp_path, ida_path)
    for max_dist in (1, 99):
        t = compare(g["clean"], g["before"], g["after"], max_dist)["totals"]
        assert t["recall_after"] >= min_recall_after, t
        assert t["added_noise"] == 0, t
        assert t["recall_after"] >= t["recall_before"]
    if obf == "test_ollvm_sobf":
        assert compare(g["clean"], g["before"], g["after"], 1)["totals"]["recall_before"] < 0.7


# ================================================================== FLOSS stack strings, real IDA
def _stack_anchors(binary, work, ida_path):
    from run_pipeline import run_stage0
    idb = make_idb(binary, work / f"{binary.name}.i64", ida_path)
    run_stage0(binary, work / "stage0", force=True, skip_ghidra=True, unflatten=False,
               use_floss=True, echo=lambda *_: None)          # FLOSS is opt-in
    anchors_path = work / "stage0" / binary.stem / "recovered_anchors.json"
    anchors = json.loads(anchors_path.read_text())["anchors"]
    facts = run_anchor_facts(idb, anchors_path, work / "facts.json", ida_path)
    att = attach_anchors(anchors, facts)
    return [(x, facts["anchors"][i]) for i, x in enumerate(att)
            if x["anchor"]["source"] == "floss_stack"], facts


@pytest.mark.ida
@pytest.mark.qiling
def test_ida_real_stack_strings_kept(tmp_path, ida_path, rootfs, floss_bin):
    """gcc -O0: one string stored byte by byte, one with movabs + mov qword."""
    binary = tmp_path / "test_stackstr"
    shutil.copy(sample("test_stackstr"), binary)
    stack, facts = _stack_anchors(binary, tmp_path, ida_path)
    got = {x["anchor"]["value"]: x for x, _ in stack}
    assert {"/etc/stk.conf", "stack greeting %s"} <= set(got), list(got)
    for value, func in (("/etc/stk.conf", "open_config"), ("stack greeting %s", "greet")):
        x = got[value]
        assert x["drop"] is None, (value, x["drop"])
        assert [facts["functions"][f] for f in x["users"]] == [func]


BINKIT_FLA = PREPROC_DIR.parent / "Data_RQ5_RQ6" / "A" / "fla" / \
    "binutils-2.30_clang-obfus-fla_x86_64_O0_elfedit.elf.strip"


@pytest.mark.ida
@pytest.mark.qiling
@pytest.mark.skipif(not BINKIT_FLA.exists(), reason="BinKit sample not present")
def test_ida_fla_dispatcher_values_dropped(tmp_path, ida_path, rootfs, floss_bin):
    """BinKit elfedit, OLLVM -fla, stripped: FLOSS reports ~11 "stack strings"
    ("fG5JZm=Ay", "33jY", ...) that are spilled dispatcher values; the clean
    build has none. Every one of them must be dropped, on evidence."""
    binary = tmp_path / BINKIT_FLA.name
    shutil.copy(BINKIT_FLA, binary)
    stack, _ = _stack_anchors(binary, tmp_path, ida_path)
    assert len(stack) >= 5
    for x, f in stack:
        assert "stack_stores" in f, x["anchor"]["value"]
        assert x["drop"] == "stack_bytes_not_constants", (x["anchor"]["value"], x["drop"])


def test_printable_bytes_inside_scalar_variable_dropped():
    """BinKit as (bcf/fla): run-time integers in a .bss qword whose high bytes
    happen to be printable ("YD", '"#e3'); a string starting at its variable stays."""
    anchors = [{"kind": "str", "value": '"#e3', "source": "dynamic_image",
                "data_addr": "0xb4bcaa", "used_at": [], "size": 4},
               {"kind": "str", "value": "Hello, hidden world!", "source": "dynamic_image",
                "data_addr": "0x4050", "used_at": [], "size": 20}]
    facts = {"init_array_funcs": [], "functions": NAMES, "anchors": [
        {"i": 0, "range": ["0xb4bca8", "0xb4bcaf"], "item_head": "0xb4bca8", "item_scalar": True,
         "segment": ".bss", "refs": [ref(MAIN, "R", "0x1010", "0xb4bca8")], "used_at": [], "hints": {}},
        {"i": 1, "range": ["0x4050", "0x4065"], "item_head": "0x4050", "item_scalar": True,
         "segment": ".data", "refs": [ref(MAIN, "O", "0x1004")], "used_at": [], "hints": {}}]}
    att = attach_anchors(anchors, facts)
    assert att[0]["drop"] == "inside_scalar_variable"
    assert att[1]["drop"] is None and set(att[1]["users"]) == {MAIN}
