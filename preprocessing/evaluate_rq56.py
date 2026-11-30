"""augment_dg.py on the RQ5/RQ6 BinKit sets: how much does it add, and how much noise.

For each obfuscated binary A/<variant>/<bin> and each clean binary B/<bin>:
  stage 0 (0.2b only: --force, no unflatten, no Ghidra) -> recovered_anchors.json
  anchor_facts.py on a *copy* of the existing IDBs/RQ56_<set>/.../<bin>.i64
  augment the existing DBs/RQ56_<set>-DGs/.../<bin>.dg
then compare the Co2FuLL context (real ContextGener) of every function with the
clean build's (B), functions matched by name through Data_RQ5_RQ6/ground_truth
(the binaries are stripped). The existing IDBs/.dg are only read.

  python evaluate_rq56.py --work output/rq56_eval [--jobs 8] [--sets A_fla B ...] [--max-dist 1]
"""
from __future__ import annotations

import argparse
import json
import pickle
import shutil
import traceback
from concurrent.futures import ProcessPoolExecutor, as_completed
from pathlib import Path

from augment_dg import REPO_ROOT, augment_dg, run_anchor_facts
from evaluate_context import compare, relabel

DATA = REPO_ROOT / "Data_RQ5_RQ6"
SETS = {f"A_{v}": (DATA / "A" / v, v) for v in ("sub", "bcf", "fla", "all")}
SETS["B"] = (DATA / "B", "clean")


def _program(name: str) -> str:
    return name.split("_x86_64_O0_")[1]                     # a2ps.elf.strip


def _package(name: str) -> str:
    return name.split("-")[0]                               # a2ps / binutils


def _gt(variant: str, name: str) -> dict:
    d = json.loads((DATA / "ground_truth" / variant / f"{name}.json").read_text())
    return {ea: v["name"] for ea, v in d.items()}


def _paths(set_name: str, name: str):
    pkg = _package(name)
    return (REPO_ROOT / "IDBs" / f"RQ56_{set_name}" / pkg / f"{name}.i64",
            REPO_ROOT / "DBs" / f"RQ56_{set_name}-DGs" / pkg / f"{name}.dg")


def run_one(set_name: str, binary: Path, work: Path) -> dict:
    """stage 0 + facts + augment for one binary; cached in work/<set>/<name>/."""
    from run_pipeline import run_stage0
    name = binary.name
    d = work / set_name / name
    d.mkdir(parents=True, exist_ok=True)
    done = d / "augment_report.json"
    if done.exists():
        return json.loads(done.read_text())
    idb, dg = _paths(set_name, name)
    anchors = d / "stage0" / binary.stem / "recovered_anchors.json"
    if not anchors.exists():
        rep0 = run_stage0(binary, d / "stage0", force=True, skip_ghidra=True, unflatten=False,
                          echo=lambda *_: None)
        (d / "stage0_summary.json").write_text(json.dumps(
            {"elapsed_s": rep0.get("elapsed_s"), "strings": rep0.get("strings"),
             "imports": rep0.get("imports")}, indent=1, default=str))
    local = d / idb.name                                      # IDA may write to the database
    shutil.copy(idb, local)
    try:
        facts = run_anchor_facts(local, anchors, d / "facts.json", timeout=3600)
    finally:
        local.unlink(missing_ok=True)
    rep = augment_dg(dg, anchors, facts, d / f"{name}.recovered.dg")
    rep.pop("graph")
    out = {k: rep[k] for k in ("anchors", "kept", "nodes_added", "nodes_replaced", "edges_added",
                               "db_filter", "groups") if k in rep}
    out["dropped_reasons"] = {}
    for x in rep["dropped"]:
        out["dropped_reasons"][x["reason"]] = out["dropped_reasons"].get(x["reason"], 0) + 1
    out["stage0"] = json.loads((d / "stage0_summary.json").read_text()) \
        if (d / "stage0_summary.json").exists() else None
    done.write_text(json.dumps(out, indent=1, default=str))
    return out


def evaluate(set_name: str, binary: Path, work: Path, max_dist: int) -> dict:
    name = binary.name
    variant = SETS[set_name][1]
    clean_name = next((DATA / "B").glob(f"*_x86_64_O0_{_program(name)}")).name
    _, clean_dg = _paths("B", clean_name)
    _, before_dg = _paths(set_name, name)
    after_dg = work / set_name / name / f"{name}.recovered.dg"
    load = lambda p: pickle.load(open(p, "rb"))                              # noqa: E731
    clean = relabel(load(clean_dg), _gt("clean", clean_name))
    gt = _gt(variant, name)
    res = compare(clean, relabel(load(before_dg), gt), relabel(load(after_dg), gt), max_dist)
    res["binary"], res["set"] = name, set_name
    return res


def _job(set_name, binary, work):
    try:
        return set_name, binary.name, run_one(set_name, binary, work), None
    except Exception:
        return set_name, binary.name, None, traceback.format_exc()


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--work", default="output/rq56_eval")
    ap.add_argument("--jobs", type=int, default=8)
    ap.add_argument("--sets", nargs="*", default=list(SETS))
    ap.add_argument("--max-dist", type=int, nargs="*", default=[1, 99])
    a = ap.parse_args()
    work = Path(a.work).resolve()
    jobs = [(s, b, work) for s in a.sets for b in sorted(SETS[s][0].glob("*.elf.strip"))]
    errors = {}
    with ProcessPoolExecutor(a.jobs) as ex:
        for f in as_completed([ex.submit(_job, *j) for j in jobs]):
            s, n, rep, err = f.result()
            if err:
                errors[f"{s}/{n}"] = err
            print(f"[{'ERR' if err else 'ok'}] {s}/{n}"
                  + (f" anchors={rep['anchors']} kept={rep['kept']}" if rep else ""), flush=True)
    results = []
    for s, b, _ in jobs:
        if f"{s}/{b.name}" in errors:
            continue
        for md in a.max_dist:
            results.append(evaluate(s, b, work, md))
    (work / "results.json").write_text(json.dumps({"results": results, "errors": errors}, indent=1))
    print(json.dumps({"done": len(results), "errors": list(errors)}))


if __name__ == "__main__":
    main()
