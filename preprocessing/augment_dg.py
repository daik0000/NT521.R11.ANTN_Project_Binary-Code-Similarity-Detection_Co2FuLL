"""Stage 0 -> Co2FuLL: add recovered imports / strings to a dependency graph (.dg).

Replaces inject_context.py (which merged flat lists into a features dict that
Co2FuLL does not use). Co2FuLL's ContextGener (core/context.py) only sees an
anchor if it is a *node* of the .dg with an edge from the function that uses
it, so this step adds nodes and edges; Co2FuLL itself is not modified.

  1. facts   — IDA, on the same database the .dg was exported from
               (ida_scripts/anchor_facts.py): xrefs to every data_addr / import
               slot, with their type (read / write / offset), fixups, names.
  2. attach  — decide which functions *use* each anchor (attach_anchors):
               import  : functions reading the pointer slot (static xrefs, also
                         paths never executed: A2) + run-time call sites;
                         call_target (A3): same, from indirect calls to library
                         functions without a static import (API hashing);
                         functions that only write the slot (the resolver) are not.
               string  : functions referencing the decrypted global, minus
                         decoders (B5): FLOSS decoding routines and .init_array
                         constructors — unless a decoder is the only function
                         referencing it and touches at most a couple of
                         recovered strings (copy_secret in test_hidden).
                         FLOSS stack strings go to their `function` if the
                         function builds them from constants (dropped
                         otherwise: OLLVM -fla dispatcher values, copied
                         .rodata fragments; see stack_string_from_constants).
                         dynamic_call_arg (B3): the functions containing
                         the call sites where the string was passed to an API;
                         not when the string also lives at a global address
                         (its xrefs decide; the call only sees a copy).
                         decoded_at (FLOSS decoded strings without a global
                         address) is a hint only, off by default
                         (use_hints): on test_ollvm its only effect was to
                         attach FLOSS garbage ("\t3Ibe @") to main.
  3. augment — merge records, filter, add nodes/edges (augment_graph):
               import -> node type="func", tags FUNC_THUNK + RECOVERED,
                         edge user -> node
               string -> replaces the value of the encrypted string node at the
                         same address if IDA made one, else a new type="str"
                         node; tag RECOVERED; edge user -> node
               dropped: output of the program (`generated` from stage 0, B4:
                        "value=42"; keep_generated=True keeps it),
                        anchors no function uses, relocated pointers ("UUUU"),
                        printable bytes inside a word/dword/qword variable
                        (run-time integers, BinKit as: "YD" in qword_ADACA8),
                        strings that are an API / library name already
                        recovered as an import ("memset", "libc.so.6").
               `suspect_leftover` alone never drops an anchor: it only matters
               through "no function uses it".

Usage:
  python augment_dg.py --dg X.dg --anchors out/X/recovered_anchors.json \\
                       --idb X.i64 --out X.recovered.dg [--report r.json]
  (--facts facts.json instead of --idb reuses an earlier IDA run)
"""
from __future__ import annotations

import json
import os
import pickle
import shutil
import subprocess
import tempfile
from collections import defaultdict
from pathlib import Path

PREPROC_DIR = Path(__file__).resolve().parent
REPO_ROOT = PREPROC_DIR.parent
FACTS_SCRIPT = PREPROC_DIR / "ida_scripts" / "anchor_facts.py"

TAG = "RECOVERED"
RESOLVER_APIS = {"dlopen", "dlsym", "dlvsym", "dlmopen", "GetProcAddress", "LoadLibraryA",
                 "LoadLibraryW", "LoadLibraryExA", "LoadLibraryExW", "GetModuleHandleA",
                 "GetModuleHandleW"}


def _int(x):
    return None if x is None else int(x, 16)


def normalize_api(name: str) -> str:
    """'puts@@GLIBC_2.2.5' / '.puts' / '__imp_puts' -> 'puts' (context.py strips '.')."""
    name = name.split("@")[0].strip(".")
    for p in ("__imp___", "__imp_", "_imp__"):
        if name.startswith(p):
            name = name[len(p):]
    return name


# ================================================================================= 1. facts
def ida_bin() -> str:
    return os.environ.get("IDA_PATH") or shutil.which("idat64") or shutil.which("idat") or ""


def make_idb(binary, out_i64, ida: str | None = None, timeout: int = 600) -> Path:
    """IDA auto-analysis -> .i64 (what IDA_scripts/cli_idbs.py does)."""
    ida = ida or ida_bin()
    out_i64 = Path(out_i64)
    subprocess.run([ida, "-a-", "-B", f"-o{out_i64}", str(binary)], check=True, timeout=timeout,
                   env={**os.environ, "TVHEADLESS": "1"}, capture_output=True,
                   cwd=out_i64.parent)
    if not out_i64.exists():
        raise RuntimeError(f"IDA did not create {out_i64}")
    return out_i64


def export_dg(idb, dg_path, ida: str | None = None, timeout: int = 600):
    """The project's own IDA_scripts/IDA_DG/IDA_DG.py on an analysed database."""
    ida = ida or ida_bin()
    script = REPO_ROOT / "IDA_scripts" / "IDA_DG" / "IDA_DG.py"
    dg_path = Path(dg_path)
    subprocess.run([ida, "-A", f"-L{dg_path}.log", f"-S{script}", f"-ODG:{dg_path.resolve()}",
                    str(idb)], check=True, timeout=timeout, capture_output=True,
                   env={**os.environ, "TVHEADLESS": "1"})
    with open(dg_path, "rb") as f:
        return pickle.load(f)


def run_anchor_facts(idb, anchors_path, out_path, ida: str | None = None,
                     timeout: int = 600) -> dict:
    """Run ida_scripts/anchor_facts.py on an *analysed* database (.i64/.idb)."""
    ida = ida or ida_bin()
    if not ida:
        raise RuntimeError("IDA not found: set IDA_PATH to idat/idat64")
    out_path = Path(out_path)
    log = out_path.with_suffix(".ida.log")
    r = subprocess.run([ida, "-A", f"-L{log}",
                        f"-S{FACTS_SCRIPT} {Path(anchors_path).resolve()} {out_path.resolve()}",
                        str(idb)], timeout=timeout, capture_output=True, text=True,
                       env={**os.environ, "TVHEADLESS": "1"})
    if r.returncode != 0 or not out_path.exists():
        tail = log.read_text(errors="replace")[-2000:] if log.exists() else r.stderr
        raise RuntimeError(f"anchor_facts.py failed ({r.returncode}): {tail}")
    return json.loads(out_path.read_text())


def run_name_imports(idb, anchors_path, mode: str = "plain", report_path=None,
                     ida: str | None = None, timeout: int = 600) -> dict:
    """A5: ida_scripts/name_imports.py — name (<api> by default | ptr_<api>) and
    type the recovered import slots *in* `idb` (modifies the database; pass a copy)."""
    ida = ida or ida_bin()
    report_path = Path(report_path or Path(idb).with_suffix(".names.json"))
    log = report_path.with_suffix(".ida.log")
    script = PREPROC_DIR / "ida_scripts" / "name_imports.py"
    r = subprocess.run([ida, "-A", f"-L{log}",
                        f"-S{script} {Path(anchors_path).resolve()} {report_path.resolve()} {mode}",
                        str(idb)], timeout=timeout, capture_output=True, text=True,
                       env={**os.environ, "TVHEADLESS": "1"})
    if r.returncode != 0 or not report_path.exists():
        tail = log.read_text(errors="replace")[-2000:] if log.exists() else r.stderr
        raise RuntimeError(f"name_imports.py failed ({r.returncode}): {tail}")
    return json.loads(report_path.read_text())


def export_pseudocode(idb, out_json, functions: list, ida: str | None = None,
                      timeout: int = 1800) -> dict:
    """The project's IDA_scripts/IDA_code/IDA_code.py: {"0x<ea>": {"pseudo_code", ...}}."""
    ida = ida or ida_bin()
    out_json = Path(out_json).resolve()
    out_json.unlink(missing_ok=True)
    sel = out_json.with_suffix(".functions.json")
    sel.write_text(json.dumps({"functions": list(functions)}))
    script = REPO_ROOT / "IDA_scripts" / "IDA_code" / "IDA_code.py"
    subprocess.run([ida, "-A", f"-L{out_json}.log", f"-S{script}",
                    f"-Ocode:{out_json}:{sel}:functions", str(idb)], timeout=timeout,
                   capture_output=True, env={**os.environ, "TVHEADLESS": "1"})
    if not out_json.exists():
        raise RuntimeError(f"IDA_code.py wrote no {out_json} (see {out_json}.log)")
    return json.loads(out_json.read_text())


# ================================================================================ 2. attach
def attach_anchors(anchors: list, facts: dict, use_hints: bool = False,
                   max_decoder_strings: int = 2, use_call_args: bool = True,
                   keep_generated: bool = False, use_call_targets: bool = True) -> list:
    """Per anchor: {"anchor", "users": {func: {"evidence": [...], "refs": [...]}},
    "excluded": {func: why}, "drop": None | reason}. See module docstring."""
    fa = {f["i"]: f for f in facts["anchors"]}
    decoders = set(facts.get("init_array_funcs", []))
    for i, a in enumerate(anchors):
        f = fa.get(i, {})
        if a["source"] == "floss_decoded":
            d = f.get("hints", {}).get("decoding_routine", {}).get("func")
            if d:
                decoders.add(d)
    # how many distinct recovered strings each function references (centralised
    # decoders reference all of them)
    str_refs = defaultdict(set)
    for i, a in enumerate(anchors):
        f = fa.get(i, {})
        if a["kind"] == "str" and f.get("range") and not f.get("fixup"):
            for r in f["refs"]:
                if r["func"]:
                    str_refs[r["func"]].add(a["value"])

    # strings that also live at a global address: its static xrefs say who uses
    # them; a call elsewhere only sees a copy flowing through a pointer
    # (test_hidden: main puts() the heap copy copy_secret returns)
    # (inside a segment: FLOSS sometimes calls its emulator heap GLOBAL, 0x94960000)
    global_values = {a["value"] for i, a in enumerate(anchors)
                     if a["kind"] == "str" and fa.get(i, {}).get("range")
                     and fa.get(i, {}).get("segment") and not fa.get(i, {}).get("fixup")}
    out = []
    for i, a in enumerate(anchors):
        f = fa.get(i, {"refs": [], "used_at": [], "hints": {}})
        users: dict = {}
        excluded: dict = {}
        drop = None

        def use(func, evidence, ea):
            if func is None:
                return
            u = users.setdefault(func, {"evidence": [], "refs": []})
            if evidence not in u["evidence"]:
                u["evidence"].append(evidence)
            if ea and ea not in u["refs"]:
                u["refs"].append(ea)

        by_func = defaultdict(list)
        for r in f.get("refs", []):
            if r["func"]:
                by_func[r["func"]].append(r)

        if a["kind"] == "import" and a["source"] == "call_target" and not use_call_targets:
            drop = "call_targets_disabled"
        elif a["kind"] == "import":
            for func, refs in by_func.items():
                if all(r["type"] == "W" for r in refs):
                    excluded[func] = "writes_slot_only"
                else:
                    for r in refs:
                        if r["type"] != "W":
                            use(func, "xref_slot", r["frm"])
            for u in f.get("used_at", []):
                use(u["func"], "call_site", u["ea"])
        elif f.get("range"):
            if f.get("fixup"):
                drop = "relocated_pointer"
            elif f.get("item_scalar") and a.get("data_addr") != f.get("item_head"):
                drop = "inside_scalar_variable"
            else:
                cand = {}
                for func, refs in by_func.items():
                    if all(r["type"] == "W" for r in refs):
                        excluded[func] = "writes_only"
                    else:
                        cand[func] = refs
                for func, refs in cand.items():
                    if func in decoders:
                        excluded[func] = "decoder"
                    else:
                        for r in refs:
                            use(func, "xref_data", r["frm"])
                if not users:
                    for func, refs in cand.items():
                        if func in decoders and len(str_refs[func]) <= max_decoder_strings:
                            excluded.pop(func, None)
                            for r in refs:
                                use(func, "decoder_also_user", r["frm"])
        elif a["source"] == "dynamic_call_arg":
            if not use_call_args:
                drop = "call_args_disabled"
            elif a["value"] in global_values:
                drop = "has_global_location"
            else:
                for u in f.get("used_at", []):
                    use(u["func"], "call_arg", u["ea"])
        else:
            hints = f.get("hints", {})
            if a["source"] in ("floss_stack", "floss_tight"):
                h = hints.get("function") or hints.get("program_counter") or {}
                if a["source"] == "floss_stack" and \
                        stack_string_from_constants(a["value"], f.get("stack_stores")) is False:
                    drop = "stack_bytes_not_constants"
                else:
                    use(h.get("func"), "stack_string", h.get("ea"))
            elif a["source"] == "floss_decoded" and use_hints:
                h = hints.get("decoded_at") or {}
                if h.get("func") in decoders:
                    excluded[h["func"]] = "decoder"
                else:
                    use(h.get("func"), "decoded_at_hint", h.get("ea"))
        if drop is None and a.get("generated") and not keep_generated:
            drop = "program_output"
        if drop is None and not users:
            drop = "unattached"
        out.append({"anchor": a, "users": users, "excluded": excluded, "drop": drop})
    return out


def stack_string_from_constants(value: str, stores) -> bool | None:
    """Did the function build this FLOSS stack string from constants?

    A C string built on the stack (char-by-char, or movabs reg, imm + mov
    [rbp-k], reg) is: written by constant stores, starts where a store starts,
    every byte at consecutive frame offsets, and followed by a stored NUL. Each
    slot of the buffer is written with one value.
    What FLOSS also reports as "stack strings" on BinKit (RQ5/RQ6, 0 of 7811
    pass):
      - OLLVM -fla dispatcher: spilled `state - case` values (computed: in no
        constant, "fG5JZm=Ay") and the state constants themselves (printable
        dwords, "jCvV"), stored to a state slot with many values or to slots
        not followed by a NUL;
      - fragments of .rodata strings copied into a buffer ("tFILPHABETS");
      - random 64-bit constants ("B7YG" inside 0xbd9626ca47593742).
    Tries latin-1 and UTF-16LE bytes. True / False, or None when there are no
    facts (not x86, no function): then nothing is decided."""
    if stores is None:
        return None
    if not value:
        return None
    per_slot = defaultdict(set)
    for base, disp, size, v in stores:
        per_slot[(base, disp, size)].add(v)
    at = defaultdict(set)                       # (base, offset) -> bytes stored there
    starts = set()
    for base, disp, size, v in stores:
        if len(per_slot[(base, disp, size)]) > 1:   # a variable, not a buffer
            continue
        starts.add((base, disp))
        for k in range(size):
            at[(base, disp + k)].add((v >> (8 * k)) & 0xFF)
    for enc in ("latin-1", "utf-16le"):
        data = value.encode(enc, "replace")
        for base, off in starts:
            if all(data[i] in at.get((base, off + i), ()) for i in range(len(data))) \
                    and 0 in at.get((base, off + len(data)), ()):
                return True
    return False


# =============================================================================== 3. augment
def merge_attached(attached: list) -> tuple[list, list]:
    """Group by (kind, value); drop strings that are a recovered API / library name.
    Returns (kept groups, dropped [{kind, value, reason, sources}])."""
    api_names, libraries = set(), set()
    for x in attached:
        a = x["anchor"]
        if a["kind"] == "import":
            api_names.add(normalize_api(a["value"]))
            if a.get("library"):
                libraries.add(a["library"])
                libraries.add(Path(a["library"]).name)
    groups: dict = {}
    dropped = []
    for x in attached:
        a = x["anchor"]
        value = normalize_api(a["value"]) if a["kind"] == "import" else a["value"]
        reason = x["drop"]
        if a["kind"] == "str" and (value in api_names or value in libraries):
            reason = "api_or_library_name"
        if reason:
            dropped.append({"kind": a["kind"], "value": value, "reason": reason,
                            "source": a["source"], "data_addr": a.get("data_addr"),
                            "range": x.get("range")})
            continue
        g = groups.setdefault((a["kind"], value), {
            "kind": a["kind"], "value": value, "sources": [], "data_addrs": [], "ranges": [],
            "users": {}, "suspect_leftover": None})
        if a["source"] not in g["sources"]:
            g["sources"].append(a["source"])
        for d in [a.get("data_addr")] + list(a.get("slots") or []):
            if d and d not in g["data_addrs"]:
                g["data_addrs"].append(d)
        if x.get("range") and x["range"] not in g["ranges"]:
            g["ranges"].append(x["range"])
        g["suspect_leftover"] = g["suspect_leftover"] or a.get("suspect_leftover")
        for func, u in x["users"].items():
            gu = g["users"].setdefault(func, {"evidence": [], "refs": []})
            gu["evidence"] += [e for e in u["evidence"] if e not in gu["evidence"]]
            gu["refs"] += [r for r in u["refs"] if r not in gu["refs"]]
    return list(groups.values()), dropped


def _with_ranges(attached: list, facts: dict) -> list:
    fa = {f["i"]: f for f in facts["anchors"]}
    for i, x in enumerate(attached):
        x["range"] = fa.get(i, {}).get("range")
    return attached


def augment_graph(dg, groups: list, functions: dict | None = None,
                  drop_resolver_apis: bool = False, dropped: list | None = None,
                  drop_encrypted_api_names: bool = False) -> dict:
    """Add the merged anchors to `dg` (networkx DiGraph from IDA_DG.py) in place.

    drop_resolver_apis: remove edges to dlopen/dlsym/GetProcAddress/... thunks
        (a clean build has no such calls).
    drop_encrypted_api_names: remove the encrypted string nodes IDA made out of
        names that were decoded only to be passed to dlsym (`)4*(34.<Z` =
        "snprintf"): junk in the obfuscated graph that a clean build lacks.
    Both change nodes/edges that were already in the graph, so they are off by
    default and reported.
    """
    functions = functions or {}
    rep = {"nodes_added": [], "nodes_replaced": [], "edges_added": 0, "edges_extended": 0,
           "resolver_edges_removed": [], "encrypted_api_name_nodes_removed": []}
    thunks = {normalize_api(a["value"]): n for n, a in dg.nodes(data=True)
              if a.get("type") == "func" and "FUNC_THUNK" in a.get("tags", [])}
    str_nodes = {_int(n): n for n, a in dg.nodes(data=True)
                 if a.get("type") == "str" and str(n).startswith("0x")}

    def fresh(base: str) -> str:
        n, k = base, 1
        while n in dg.nodes:
            n, k = f"{base}#{k}", k + 1
        return n

    for g in groups:
        node = None
        if g["kind"] == "import":
            if g["value"] in thunks:                       # statically imported too
                node = thunks[g["value"]]
            else:
                base = g["data_addrs"][0] if g["data_addrs"] else f"recovered:import:{g['value']}"
                node = fresh(base)
                dg.add_node(node, value=g["value"], type="func", tags=["FUNC_THUNK", TAG],
                            recovered=g)
                rep["nodes_added"].append(node)
        else:
            for lo, hi in [(_int(r[0]), _int(r[1])) for r in g["ranges"]]:
                for ea, n in str_nodes.items():
                    if lo <= ea < hi:
                        node = n
                        break
                if node:
                    break
            if node is not None:                           # encrypted string node
                attr = dg.nodes[node]
                if TAG not in attr.get("tags", []):
                    attr.setdefault("orig_value", attr["value"])
                    attr["value"] = g["value"]
                    attr["tags"] = list(attr.get("tags", [])) + [TAG]
                    attr["recovered"] = g
                    rep["nodes_replaced"].append(node)
            else:
                base = g["data_addrs"][0] if g["data_addrs"] else f"recovered:str:{len(rep['nodes_added'])}"
                node = fresh(base)
                dg.add_node(node, value=g["value"], type="str", tags=[TAG], recovered=g)
                rep["nodes_added"].append(node)
        for func, u in g["users"].items():
            if func not in dg.nodes:
                dg.add_node(func, value=functions.get(func, f"sub_{func[2:].upper()}"),
                            type="func", tags=[])
            if dg.has_edge(func, node):
                ce = dg[func][node].setdefault("called_ea", [])
                ce += [r for r in u["refs"] if r not in ce]
                rep["edges_extended"] += 1
            else:
                dg.add_edge(func, node, called_ea=list(u["refs"]), recovered=True,
                            evidence=list(u["evidence"]))
                rep["edges_added"] += 1
    if drop_encrypted_api_names:
        for d in dropped or []:
            if d["reason"] != "api_or_library_name" or not d.get("range"):
                continue
            lo, hi = _int(d["range"][0]), _int(d["range"][1])
            for ea, n in str_nodes.items():
                if lo <= ea < hi and n in dg.nodes and TAG not in dg.nodes[n].get("tags", []):
                    rep["encrypted_api_name_nodes_removed"].append(
                        [n, dg.nodes[n]["value"], d["value"]])
                    dg.remove_node(n)
    if drop_resolver_apis:
        for n, a in list(dg.nodes(data=True)):
            if a.get("type") == "func" and normalize_api(a.get("value", "")) in RESOLVER_APIS:
                for u in list(dg.predecessors(n)):
                    dg.remove_edge(u, n)
                    rep["resolver_edges_removed"].append([u, n])
    return rep


def libc_db_filter(groups: list, db_dir=REPO_ROOT / "DBs") -> dict:
    """Which recovered imports ContextGener will ignore (not in libc_functions.json
    or in useless_functions.json) — e.g. Windows APIs."""
    try:
        libc = set(json.loads((Path(db_dir) / "libc_functions.json").read_text()))
        useless = set(json.loads((Path(db_dir) / "useless_functions.json").read_text()))
    except OSError:
        return {"checked": False}
    apis = [g["value"] for g in groups if g["kind"] == "import"]
    return {"checked": True,
            "ignored_by_context": sorted(a for a in apis if a not in libc or a in useless)}


def augment_dg(dg_path, anchors_path, facts: dict, out_path=None, use_hints: bool = False,
               drop_resolver_apis: bool = False, drop_encrypted_api_names: bool = False,
               use_call_args: bool = True, keep_generated: bool = False,
               use_call_targets: bool = True) -> dict:
    """Load .dg + recovered_anchors.json + IDA facts, write the augmented .dg."""
    with open(dg_path, "rb") as f:
        dg = pickle.load(f)
    doc = json.loads(Path(anchors_path).read_text())
    anchors = doc["anchors"] if isinstance(doc, dict) else doc
    attached = _with_ranges(attach_anchors(anchors, facts, use_hints, use_call_args=use_call_args,
                                           keep_generated=keep_generated,
                                           use_call_targets=use_call_targets), facts)
    groups, dropped = merge_attached(attached)
    rep = augment_graph(dg, groups, facts.get("functions"), drop_resolver_apis, dropped,
                        drop_encrypted_api_names)
    rep.update(anchors=len(anchors), kept=len(groups), dropped=dropped,
               db_filter=libc_db_filter(groups),
               groups=[{k: v for k, v in g.items() if k != "ranges"} for g in groups])
    dg.recovered_report = {k: v for k, v in rep.items() if k != "groups"}
    if out_path:
        with open(out_path, "wb") as f:
            pickle.dump(dg, f)
    rep["graph"] = dg
    return rep


# ========================================================================= context helpers
def co2full_context(dg) -> dict:
    """Run Co2FuLL's real ContextGener on a graph: {func_ea: {(value, type): dist}}.
    ContextGener reads DBs/*.json relative to the working directory."""
    import sys
    if str(REPO_ROOT) not in sys.path:
        sys.path.insert(0, str(REPO_ROOT))
    from core.context import ContextGener
    cwd = os.getcwd()
    try:
        os.chdir(REPO_ROOT)
        return ContextGener().get_dist(dg)
    finally:
        os.chdir(cwd)


def context_by_name(dg, max_dist: int | None = None) -> dict:
    """{function name: {(value, type): dist}} for function nodes only."""
    out = {}
    for ea, acs in co2full_context(dg).items():
        a = dg.nodes[ea]
        if a.get("type") != "func":
            continue
        out[a["value"]] = {k: d for k, d in acs.items() if max_dist is None or d <= max_dist}
    return out


if __name__ == "__main__":
    import argparse

    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--dg", required=True)
    ap.add_argument("--anchors", required=True, help="recovered_anchors.json (not recovered_strings.json)")
    src = ap.add_mutually_exclusive_group(required=True)
    src.add_argument("--idb", help="the analysed IDA database the .dg was exported from")
    src.add_argument("--facts", help="output of an earlier anchor_facts.py run")
    ap.add_argument("--out", required=True)
    ap.add_argument("--report", default=None)
    ap.add_argument("--use-hints", action="store_true",
                    help="also attach FLOSS decoded strings without an address to the function "
                         "containing decoded_at (off: on test_ollvm it only added noise)")
    ap.add_argument("--drop-resolver-apis", action="store_true",
                    help="remove edges to dlopen/dlsym/GetProcAddress/... thunks")
    ap.add_argument("--drop-encrypted-api-names", action="store_true",
                    help="remove encrypted string nodes that decode to a recovered API name")
    ap.add_argument("--no-call-args", action="store_true",
                    help="ignore dynamic_call_arg anchors (B3; ablation)")
    ap.add_argument("--no-call-targets", action="store_true",
                    help="ignore call_target import anchors (A3; ablation)")
    ap.add_argument("--keep-generated", action="store_true",
                    help="keep anchors marked `generated` (program output, B4; ablation)")
    a = ap.parse_args()
    if a.idb:
        with tempfile.TemporaryDirectory() as td:
            facts = run_anchor_facts(a.idb, a.anchors, Path(td) / "facts.json")
    else:
        facts = json.loads(Path(a.facts).read_text())
    rep = augment_dg(a.dg, a.anchors, facts, a.out, a.use_hints, a.drop_resolver_apis,
                     a.drop_encrypted_api_names, not a.no_call_args, a.keep_generated,
                     not a.no_call_targets)
    rep.pop("graph")
    if a.report:
        Path(a.report).write_text(json.dumps(rep, indent=2, default=str))
    print(json.dumps({k: rep[k] for k in ("anchors", "kept", "nodes_added", "nodes_replaced",
                                         "edges_added", "db_filter")}, indent=2))
    print(f"dropped: {len(rep['dropped'])} -> " +
          ", ".join(f"{d['value']!r}:{d['reason']}" for d in rep["dropped"]))
