"""RQ5/RQ6 step 6: pick the queries, build query x pool pairs, score them with Co2FuLL's own code
(HermesSim + Context, author's alpha) and write the Top-5 for the LLM.

Run from the repo root with the Co2FuLL env:
    PY=~/miniconda3/envs/co2full-public/bin/python
    $PY Experiment/scripts/rq56_retrieval.py --make-queries          # once: Experiment/RQ5/data/queries.csv
    $PY Experiment/scripts/rq56_retrieval.py                          # every RQ5 condition whose inputs exist
    $PY Experiment/scripts/rq56_retrieval.py --conds A_fla C_fla      # some conditions
    $PY Experiment/scripts/rq56_retrieval.py --conds D_string_import  # RQ6 part 2b
    $PY Experiment/scripts/rq56_retrieval.py --score context          # no embedding yet: context only

Per condition (Experiment/RQ5/data/, D_* in Experiment/RQ6/data/):
    pairs_<cond>.pkl.gz   every pair with its similarities (cache; delete to recompute)
    ranks_<cond>.csv      rank of the true match of each query
    top5_<cond>.csv       Top-5 per query, same columns as DBs/xm-full_top5-250515.csv -> rq56_llm.py
"""
import argparse
import json
import random
import sys
from collections import Counter
from pathlib import Path

import numpy as np
import pandas as pd
from tqdm import tqdm

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))
sys.path.insert(0, str(Path(__file__).resolve().parent))
from rq56_common import (ALPHA_FILE, CRT_FUNCS, DATA, EMBED_DIR, ROOT, VARIANTS, all_conds,  # noqa: E402
                         cond_spec, out_dir, program_of)

tqdm.pandas()
QUERIES = ROOT / "Experiment/RQ5/data/queries.csv"


# ----------------------------------------------------------------------------- ground truth
def load_gt(variant: str) -> dict:
    """{bin_name: {fva: (name, size)}} for one variant ('clean' = B/D)."""
    out = {}
    for f in sorted((DATA / "ground_truth" / variant).glob("*.json")):
        out[f.stem] = {ea: (v["name"], int(v.get("size") or 0)) for ea, v in json.loads(f.read_text()).items()}
    return out


def by_program(gt: dict) -> dict:
    return {program_of(b): (b, funcs) for b, funcs in gt.items()}


def unique_names(funcs: dict) -> dict:
    """name -> fva, only for names that occur once in the binary (static functions can repeat)."""
    cnt = Counter(n for n, _ in funcs.values())
    return {n: ea for ea, (n, _) in funcs.items() if cnt[n] == 1}


def eligible(name: str, size: int, min_size: int) -> bool:
    return name not in CRT_FUNCS and "$" not in name and size >= min_size


def pool_of(funcs: dict, min_size: int) -> dict:
    """fva -> name of the candidate functions of one clean binary."""
    return {ea: n for ea, (n, s) in funcs.items() if eligible(n, s, min_size)}


# ----------------------------------------------------------------------------- queries
def make_queries(n_per_prog: int, min_size: int, seed: int) -> pd.DataFrame:
    clean = by_program(load_gt("clean"))
    var = {v: by_program(load_gt(v)) for v in VARIANTS}
    rng = random.Random(seed)
    rows = []
    for prog in sorted(clean):
        cbin, cfuncs = clean[prog]
        cnames = unique_names(cfuncs)
        csize = {n: s for n, s in cfuncs.values()}
        names = {n for n in cnames if eligible(n, csize[n], min_size)}
        vnames = {}
        for v in VARIANTS:
            vbin, vfuncs = var[v][prog]
            vnames[v] = (vbin, unique_names(vfuncs))
            names &= set(vnames[v][1])
        pick = sorted(rng.sample(sorted(names), min(n_per_prog, len(names))))
        print(f"{prog:10s} {len(names):5d} eligible names, picked {len(pick)}")
        for n in pick:
            row = dict(program=prog, func_name=n, size_clean=csize[n], bin_B=cbin, fva_B=cnames[n])
            for v in VARIANTS:
                row[f"bin_{v}"], row[f"fva_{v}"] = vnames[v][0], vnames[v][1][n]
            rows.append(row)
    return pd.DataFrame(rows)


# ----------------------------------------------------------------------------- similarities
def dg_path(dg_root: Path, bin_name: str) -> Path:
    hits = list(dg_root.glob(f"*/{bin_name}.dg"))
    if not hits:
        raise FileNotFoundError(f"no .dg for {bin_name} under {dg_root}")
    return hits[0]


def load_contexts(dg_root: Path, bin2fvas: dict) -> dict:
    from core.context import ContextGener
    gener, out = ContextGener(), {}
    for b, fvas in tqdm(bin2fvas.items(), desc=f"context {dg_root.name}"):
        out[b] = gener.extract(dg_path=dg_path(dg_root, b), sources=set(fvas))
    return out


def load_embeddings(sets, model: str) -> dict:
    from cptools import read_pickle
    embed = {}
    for s in sets:
        f = EMBED_DIR / f"{s}_{model}.pkl"
        if not f.exists():
            raise FileNotFoundError(f"missing embedding {f} (see step 5 of Experiment/RQ5/README.md)")
        embed.update(read_pickle(f))
    return embed


def build_pairs(spec: dict, queries: pd.DataFrame, min_size: int) -> pd.DataFrame:
    v = spec["variant"]
    clean = {program_of(b): f for b, f in load_gt("clean").items()}
    rows = []
    for q in queries.itertuples():
        pool = pool_of(clean[program_of(q.bin_B)], min_size)
        for ea, name in pool.items():
            rows.append((getattr(q, f"bin_{v}"), getattr(q, f"fva_{v}"), q.func_name,
                         q.bin_B, ea, name, int(name == q.func_name)))
    df = pd.DataFrame(rows, columns=["bin_name_1", "fva_1", "func_name_1", "bin_name_2", "fva_2",
                                     "func_name_2", "label"])
    df["db_type"] = f"RQ56_{v}"
    df["func_key_1"] = df.bin_name_1 + "@" + df.fva_1
    df["func_key_2"] = df.bin_name_2 + "@" + df.fva_2
    df["key_pair"] = df.func_key_1 + "#" + df.func_key_2
    assert df.groupby("func_key_1").label.sum().eq(1).all(), "every query must have exactly one true match"
    return df


def context_sim(df: pd.DataFrame, qdg: Path, pdg: Path) -> pd.Series:
    from utils.model_sim_rank import get_context_sim_for_key
    ctx = load_contexts(qdg, df.groupby("bin_name_1").fva_1.unique().to_dict())
    ctx.update(load_contexts(pdg, df.groupby("bin_name_2").fva_2.unique().to_dict()))
    return df.key_pair.progress_apply(lambda k: get_context_sim_for_key(k, ctx, select_feats=None, direct=False))


def changed_context(fkeys: pd.Series, dg_new: Path, dg_old: Path) -> pd.Series:
    """True for functions whose context differs between two DG folders (stage-0 context vs original)."""
    if dg_new == dg_old:
        return pd.Series(False, index=fkeys.index)
    b2f = {}
    for k in fkeys.unique():
        b, ea = k.split("@")
        b2f.setdefault(b, set()).add(ea)
    new, old = load_contexts(dg_new, b2f), load_contexts(dg_old, b2f)

    def diff(k):
        b, ea = k.split("@")
        return new[b].get(ea, {}) != old[b].get(ea, {})
    return fkeys.map(diff)


def score(spec: dict, queries: pd.DataFrame, args) -> pd.DataFrame:
    from settings import RANK_STRATEGY
    cache = out_dir(spec["cond"]) / f"pairs_{spec['cond']}.pkl.gz"
    if cache.exists():
        df = pd.read_pickle(cache)
    else:
        df = build_pairs(spec, queries, args.min_size)
        df["full-sim"] = context_sim(df, spec["query_dg"], spec["pool_dg"])
        df.to_pickle(cache)
    m = args.model
    if args.score != "context" and f"{m}-sim" not in df:
        from sklearn.metrics.pairwise import cosine_similarity
        from utils.model_sim_rank import calculate_model_sim_rank
        embed = load_embeddings([spec["query_set"], spec["pool_set"]], m)
        df = calculate_model_sim_rank(df, m, embed, sim_method=cosine_similarity, rank_strategy=RANK_STRATEGY)
        df[f"{m}-has_query_embed"] = df.func_key_1.isin(embed.keys())
        df[f"{m}-has_cand_embed"] = df.func_key_2.isin(embed.keys())
        del embed
        a = float(json.loads(ALPHA_FILE.read_text())[m])
        df[f"{m}+context-sim"] = a * df[f"{m}-sim"] + (1 - a) * df["full-sim"]
        df.to_pickle(cache)
    for col in {"context": ["full"], "model": [m], "model+context": [m, f"{m}+context", "full"]}[args.score]:
        df[f"{col}-rank"] = df.groupby("func_key_1")[f"{col}-sim"].rank(method=RANK_STRATEGY, ascending=False)
    return df


def run_cond(cond: str, queries: pd.DataFrame, args):
    spec = cond_spec(cond)
    need = [spec["query_dg"], spec["pool_dg"]]
    if any(not p.exists() for p in need):
        print(f"[skip] {cond}: missing {[str(p.relative_to(ROOT)) for p in need if not p.exists()]}")
        return
    print(f"== {cond}")
    df = score(spec, queries, args)
    main_col = {"context": "full", "model": args.model, "model+context": f"{args.model}+context"}[args.score]
    sim = f"{main_col}-sim"
    od = out_dir(cond)

    pos = df[df.label == 1].copy()
    pos["query_ctx_changed"] = changed_context(pos.func_key_1, spec["query_dg"], spec["query_dg_plain"])
    pos["cand_ctx_changed"] = changed_context(pos.func_key_2, spec["pool_dg"], spec["pool_dg_plain"])
    rank_cols = [c for c in pos if c.endswith("-rank")]
    keep = ["func_name_1", "bin_name_1", "fva_1", "bin_name_2", "fva_2", "query_ctx_changed", "cand_ctx_changed"]
    pos.assign(score=main_col)[keep + ["score"] + rank_cols + [c for c in pos if c.endswith("-sim")]] \
        .to_csv(od / f"ranks_{cond}.csv", index=False)

    # Top-5: exactly 5 per query; ties broken by candidate address so the result is reproducible
    top = (df.sort_values(["func_key_1", sim, "fva_2"], ascending=[True, False, True])
             .groupby("func_key_1").head(args.topk))
    cols = ["bin_name_1", "fva_1", "func_name_1", "bin_name_2", "fva_2", "func_name_2", "db_type", "label",
            "func_key_1", "func_key_2", "key_pair"] + [c for c in df if c.endswith("-sim")]
    top[cols].to_csv(od / f"top5_{cond}.csv", index=False)
    r = pos[f"{main_col}-rank"]
    print(f"   {df.func_key_1.nunique()} queries, {len(df)} pairs; score={main_col}: "
          f"R@1={(r <= 1).mean() * 100:.1f} R@5={(r <= 5).mean() * 100:.1f} MRR={(1 / r).mean() * 100:.1f}; "
          f"positives in Top-{args.topk}: {int(top.label.sum())}; "
          f"queries with changed context: {int(pos.query_ctx_changed.sum())}")


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--make-queries", action="store_true", help="(re)write queries.csv and exit")
    ap.add_argument("--per-program", type=int, default=5, help="queries per program (10 programs)")
    ap.add_argument("--seed", type=int, default=2026)
    ap.add_argument("--min-size", type=int, default=50, help="min size (bytes, clean build) of queries/candidates")
    ap.add_argument("--conds", nargs="*", help="default: every RQ5 condition (A_*, C_*, C-noaug_*)")
    ap.add_argument("--rq6", action="store_true", help="with no --conds: also D_* conditions")
    ap.add_argument("--model", default="hermessim")
    ap.add_argument("--score", choices=["model+context", "model", "context"], default="model+context",
                    help="what ranks the Top-5 (Co2FuLL: model+context)")
    ap.add_argument("--topk", type=int, default=5)
    args = ap.parse_args()

    if args.make_queries or not QUERIES.exists():
        q = make_queries(args.per_program, args.min_size, args.seed)
        QUERIES.parent.mkdir(parents=True, exist_ok=True)
        q.to_csv(QUERIES, index=False)
        print(f"wrote {QUERIES.relative_to(ROOT)} ({len(q)} queries)")
        if args.make_queries:
            return
    queries = pd.read_csv(QUERIES)
    for cond in args.conds or all_conds(args.rq6):
        run_cond(cond, queries, args)


if __name__ == "__main__":
    import os
    os.chdir(ROOT)  # Co2FuLL code reads DBs/... relative to the repo root
    main()
