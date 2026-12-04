"""Before/after report for augment_dg.py, against a clean build of the same source.

For every function present in the clean build (matched by name), compare the
Co2FuLL context (real ContextGener) of
  clean   — the clean binary's .dg                        (reference)
  before  — the obfuscated binary's .dg                   (what Co2FuLL sees today)
  after   — the same .dg after augment_dg.py
on anchors at distance <= max_dist (1 = used directly by the function).

  recall    = |after ∩ clean| / |clean|        (before: |before ∩ clean| / |clean|)
  added_ok  = anchors added by the augmentation that the clean build also has
  added_noise = anchors added that the clean build does not have
  kept_noise  = anchors of the obfuscated graph that are not in the clean one
                (ciphertext strings, ...) and are still there after

Usage:
  python evaluate_context.py --clean clean.dg --before obf.dg --after obf.recovered.dg [--max-dist 1]
"""
from __future__ import annotations

import json
import pickle
from pathlib import Path

from augment_dg import augment_dg, context_by_name, normalize_api


def _load(p):
    with open(p, "rb") as f:
        return pickle.load(f)


def compare(clean_dg, before_dg, after_dg, max_dist: int = 1, functions=None) -> dict:
    clean = context_by_name(clean_dg, max_dist)
    before = context_by_name(before_dg, max_dist)
    after = context_by_name(after_dg, max_dist)
    # only the program's own functions: skip thunks / externs (their "context"
    # is themselves) and CRT helpers absent from either build
    own = {a["value"] for _, a in clean_dg.nodes(data=True)
           if a.get("type") == "func" and "FUNC_THUNK" not in a.get("tags", [])}
    # extern entries ("free" next to the thunk ".free") and recovered import
    # nodes are imports too, not functions of the program
    own -= {normalize_api(a["value"]) for g in (clean_dg, before_dg, after_dg)
            for _, a in g.nodes(data=True)
            if a.get("type") == "func" and {"FUNC_THUNK", "RECOVERED"} & set(a.get("tags", []))}
    names = sorted(functions or (own & set(after_dg_func_names(after_dg))))
    rows, tot = [], {"clean": 0, "before_hit": 0, "after_hit": 0, "added_ok": 0,
                     "added_noise": 0, "kept_noise": 0}
    for fn in names:
        c, b, a = set(clean.get(fn, {})), set(before.get(fn, {})), set(after.get(fn, {}))
        added = a - b
        row = {"function": fn, "clean": len(c), "before_hit": len(b & c), "after_hit": len(a & c),
               "added_ok": sorted(map(list, added & c)), "added_noise": sorted(map(list, added - c)),
               "kept_noise": sorted(map(list, (a & b) - c)), "missing": sorted(map(list, c - a))}
        rows.append(row)
        for k in ("clean", "before_hit", "after_hit"):
            tot[k] += row[k]
        for k in ("added_ok", "added_noise", "kept_noise"):
            tot[k] += len(row[k])
    tot["recall_before"] = round(tot["before_hit"] / tot["clean"], 3) if tot["clean"] else None
    tot["recall_after"] = round(tot["after_hit"] / tot["clean"], 3) if tot["clean"] else None
    added = tot["added_ok"] + tot["added_noise"]
    tot["precision_added"] = round(tot["added_ok"] / added, 3) if added else None
    return {"max_dist": max_dist, "totals": tot, "functions": rows}


def relabel(dg, names: dict):
    """Copy of dg whose function nodes are named from a ground truth {"0x<ea>": name}
    (stripped binaries: IDA's sub_XXXX differ between builds; thunks keep their names)."""
    g = dg.copy()
    for ea, a in g.nodes(data=True):
        if a.get("type") == "func" and ea in names and "FUNC_THUNK" not in a.get("tags", []):
            g.nodes[ea]["value"] = names[ea]
    return g


def after_dg_func_names(dg):
    return [a["value"] for _, a in dg.nodes(data=True) if a.get("type") == "func"]


def render_markdown(res: dict, title: str = "") -> str:
    t = res["totals"]
    out = [f"### {title} (distance <= {res['max_dist']})", "",
           f"recall vs clean: **{t['recall_before']} -> {t['recall_after']}** "
           f"({t['before_hit']} -> {t['after_hit']} of {t['clean']} clean anchors); "
           f"added: {t['added_ok']} correct, {t['added_noise']} noise "
           f"(precision {t['precision_added']}); obfuscation noise left: {t['kept_noise']}", "",
           "| function | clean | before | after | added (noise) | still missing |",
           "|---|---|---|---|---|---|"]
    for r in res["functions"]:
        if not (r["clean"] or r["added_noise"] or r["kept_noise"]):
            continue
        noise = ", ".join(f"`{v}`" for v, _ in r["added_noise"])
        miss = ", ".join(f"`{v}`" for v, _ in r["missing"])
        out.append(f"| {r['function']} | {r['clean']} | {r['before_hit']} | {r['after_hit']} | "
                   f"{len(r['added_ok']) + len(r['added_noise'])}"
                   f"{' (' + noise + ')' if noise else ''} | {miss} |")
    return "\n".join(out) + "\n"


def run_pair(obf_bin, clean_bin, work, ida=None, runs=None, stage0_kw=None,
             **augment_kw) -> dict:
    """IDA -> IDA_DG.py for both builds, stage 0 on the obfuscated one (`runs`:
    its Qiling runs, A4), anchor_facts.py, augment_dg -> the three graphs."""
    import shutil
    from augment_dg import export_dg, make_idb, run_anchor_facts
    from run_pipeline import run_stage0
    work = Path(work)
    work.mkdir(parents=True, exist_ok=True)
    dgs = {}
    for role, b in (("clean", clean_bin), ("before", obf_bin)):
        d = work / role
        d.mkdir(exist_ok=True)
        local = d / Path(b).name
        shutil.copy(b, local)
        idb = make_idb(local, d / f"{local.name}.i64", ida)
        dgs[role] = export_dg(idb, d / f"{local.name}.dg", ida)
        if role == "before":
            run_stage0(local, d / "stage0", force=True, skip_ghidra=True, echo=lambda *_: None,
                       runs=runs, **(stage0_kw or {}))
            anchors = d / "stage0" / local.name / "recovered_anchors.json"
            facts = run_anchor_facts(idb, anchors, d / "facts.json", ida)
            rep = augment_dg(d / f"{local.name}.dg", anchors, facts, d / f"{local.name}.recovered.dg",
                             **augment_kw)
            dgs["after"] = rep.pop("graph")
            dgs["report"] = rep
            dgs["inputs"] = {"dg": d / f"{local.name}.dg", "anchors": anchors, "facts": facts}
    return dgs


# milestone 3 ablation (RQ5): adapter options, same stage 0 output
ABLATION = {"A3 off": {"use_call_targets": False},
            "B3 off": {"use_call_args": False},
            "B3 on, B4 off": {"use_call_args": True, "keep_generated": True},
            "B3 on, B4 on": {"use_call_args": True}}


def ablation(g: dict, max_dist: int = 1, variants=ABLATION) -> dict:
    """{variant: compare(...) totals} from the inputs of one run_pair."""
    out = {}
    for name, kw in variants.items():
        rep = augment_dg(g["inputs"]["dg"], g["inputs"]["anchors"], g["inputs"]["facts"], **kw)
        out[name] = compare(g["clean"], g["before"], rep["graph"], max_dist)
    return out


if __name__ == "__main__":
    import argparse
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--clean", required=True, help="clean .dg (or binary with --run)")
    ap.add_argument("--before", help="obfuscated .dg")
    ap.add_argument("--after", help="augmented .dg")
    ap.add_argument("--run", metavar="OBF_BINARY",
                    help="do everything from binaries: --clean is then the clean binary")
    ap.add_argument("--work", default="output/context_eval")
    ap.add_argument("--max-dist", type=int, default=1)
    ap.add_argument("--json", default=None)
    ap.add_argument("--ablation", action="store_true",
                    help="with --run: also the B3/B4 adapter variants (ABLATION), totals only")
    a = ap.parse_args()
    if a.run:
        g = run_pair(a.run, a.clean, a.work)
        clean, before, after = g["clean"], g["before"], g["after"]
        if a.ablation:
            for name, r in ablation(g, a.max_dist).items():
                t = r["totals"]
                print(f"{name}: recall {t['recall_before']} -> {t['recall_after']} "
                      f"({t['before_hit']} -> {t['after_hit']} / {t['clean']}), added "
                      f"{t['added_ok']} ok / {t['added_noise']} noise")
    else:
        clean, before, after = _load(a.clean), _load(a.before), _load(a.after)
    res = compare(clean, before, after, a.max_dist)
    if a.json:
        Path(a.json).write_text(json.dumps(res, indent=2))
    print(render_markdown(res, Path(a.run or a.before).name))
