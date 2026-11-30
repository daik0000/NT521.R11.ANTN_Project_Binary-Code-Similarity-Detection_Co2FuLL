"""A5: does naming the recovered import slots bring the pseudocode closer to a
clean build? Compares, per function of the clean build (matched by name), the
Hex-Rays pseudocode (project's IDA_code.py) of

  none   — the obfuscated database as is              (qword_4040A8(...) / p_puts(...))
  ptr    — after name_imports.py ptr                    (ptr_puts(s: ...))
  plain  — after name_imports.py plain                  (puts(s: ...))

with the clean build's:
  similarity  difflib ratio of the token sequences, after renaming locals /
              arguments (v12, a1) and dropping the stack-variable comments
  calls       callees of the clean function (puts, strlen, ...) that appear as
              `name(` in the pseudocode

  python evaluate_pseudocode.py --obf tests/bin/test_hidden --clean tests/bin/test_hidden_clean
"""
from __future__ import annotations

import argparse
import difflib
import json
import re
import shutil
from pathlib import Path

from augment_dg import export_pseudocode, make_idb, run_name_imports

MODES = ("none", "ptr", "plain")
_TOK = re.compile(r"[A-Za-z_]\w*|0x[0-9A-Fa-f]+|\d+|\S")
_LOCAL = re.compile(r"^(v\d+|a\d+)$")
_CALL = re.compile(r"\b([A-Za-z_]\w*)\s*\(")
_HEAD = re.compile(r"([A-Za-z_]\w*)\s*\(")


def tokens(code: str) -> list:
    out = []
    for line in code.splitlines():
        line = line.split("//")[0]
        for t in _TOK.findall(line):
            out.append("VAR" if _LOCAL.match(t) else t)
    return out


def similarity(a: str, b: str) -> float:
    return round(difflib.SequenceMatcher(None, tokens(a), tokens(b), autojunk=False).ratio(), 3)


def by_name(pseudo: dict) -> dict:
    """{"0x<ea>": {"pseudo_code"}} -> {function name: code} (name from the signature)."""
    out = {}
    for v in pseudo.values():
        code = v.get("pseudo_code") or ""
        m = _HEAD.search(code.split("\n", 1)[0])
        if m:
            out[m.group(1)] = code
    return out


def calls(code: str) -> set:
    body = code.split("\n", 1)[1] if "\n" in code else ""
    return set(_CALL.findall(body)) - {"if", "while", "for", "switch", "return", "sizeof"}


def run(obf, clean, work, anchors=None, ida=None) -> dict:
    """IDA databases, stage 0 (unless `anchors` is given), the three variants."""
    from run_pipeline import run_stage0
    work = Path(work)
    work.mkdir(parents=True, exist_ok=True)
    idbs = {}
    for role, b in (("clean", clean), ("obf", obf)):
        local = work / role / Path(b).name
        local.parent.mkdir(exist_ok=True)
        shutil.copy(b, local)
        idbs[role] = make_idb(local, local.with_suffix(".i64"), ida)
    if anchors is None:
        run_stage0(work / "obf" / Path(obf).name, work / "stage0", force=True, skip_ghidra=True,
                   echo=lambda *_: None)
        anchors = work / "stage0" / Path(obf).name / "recovered_anchors.json"
    pseudo, reports = {}, {}
    pseudo["clean"] = by_name(export_pseudocode(idbs["clean"], work / "clean.code.json",
                                                _all_functions(idbs["clean"], work, ida), ida))
    for mode in MODES:
        db = work / f"obf_{mode}.i64"
        shutil.copy(idbs["obf"], db)
        if mode != "none":
            reports[mode] = run_name_imports(db, anchors, mode, work / f"name_{mode}.json", ida)
        pseudo[mode] = by_name(export_pseudocode(db, work / f"{mode}.code.json",
                                                 _all_functions(db, work, ida), ida))
    return {"pseudo": pseudo, "name_reports": reports}


def _all_functions(idb, work, ida) -> list:
    """Function starts of a database (via name_imports.py with no import anchors)."""
    empty = Path(work) / "no_anchors.json"
    empty.write_text(json.dumps({"anchors": []}))
    tmp = Path(work) / "functions.i64"
    shutil.copy(idb, tmp)
    try:
        rep = run_name_imports(tmp, empty, "ptr", Path(work) / "functions.json", ida)
    finally:
        tmp.unlink(missing_ok=True)
    return [f[0] for f in rep["functions_after"]]


def compare(pseudo: dict, functions=None) -> dict:
    clean = pseudo["clean"]
    names = functions or [n for n in clean if n in pseudo["none"]]
    rows = []
    for fn in names:
        want = calls(clean[fn])
        row = {"function": fn, "clean_calls": sorted(want)}
        for mode in MODES:
            code = pseudo[mode].get(fn, "")
            row[mode] = {"similarity": similarity(code, clean[fn]),
                         "calls_matched": sorted(want & calls(code))}
        rows.append(row)
    tot = {m: {"similarity_mean": round(sum(r[m]["similarity"] for r in rows) / len(rows), 3)
               if rows else None,
               "calls_matched": sum(len(r[m]["calls_matched"]) for r in rows),
               "calls": sum(len(r["clean_calls"]) for r in rows)} for m in MODES}
    return {"functions": rows, "totals": tot}


def render_markdown(res: dict) -> str:
    out = ["| function | " + " | ".join(f"{m}: sim / calls" for m in MODES) + " |",
           "|---|" + "---|" * len(MODES)]
    for r in res["functions"]:
        n = len(r["clean_calls"])
        out.append(f"| {r['function']} | " + " | ".join(
            f"{r[m]['similarity']} / {len(r[m]['calls_matched'])}/{n}" for m in MODES) + " |")
    t = res["totals"]
    out.append("| **all** | " + " | ".join(
        f"**{t[m]['similarity_mean']}** / {t[m]['calls_matched']}/{t[m]['calls']}" for m in MODES) + " |")
    return "\n".join(out) + "\n"


if __name__ == "__main__":
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--obf", required=True)
    ap.add_argument("--clean", required=True)
    ap.add_argument("--anchors", default=None, help="recovered_anchors.json (default: run stage 0)")
    ap.add_argument("--work", default="output/pseudocode_eval")
    ap.add_argument("--functions", nargs="*", default=None)
    ap.add_argument("--json", default=None)
    a = ap.parse_args()
    r = run(a.obf, a.clean, a.work, a.anchors)
    res = compare(r["pseudo"], a.functions)
    res["name_reports"] = r["name_reports"]
    if a.json:
        Path(a.json).write_text(json.dumps(res, indent=1))
    print(render_markdown(res))
