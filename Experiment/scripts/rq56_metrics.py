"""RQ5/RQ6 step 8: metrics from the outputs of rq56_retrieval.py (ranks/top5) and rq56_llm.py (LLM answers).

Run from the repo root (Co2FuLL env):
    PY=~/miniconda3/envs/co2full-public/bin/python
    $PY Experiment/scripts/rq56_metrics.py              # every condition with a ranks_<cond>.csv
    $PY Experiment/scripts/rq56_metrics.py --tokens     # also count prompt tokens (slower)

Writes
    Experiment/RQ5/data/metrics.csv          one row per condition (+ "OLLVM" rows pooling sub/bcf/fla/all)
    Experiment/RQ5/data/metrics_delta.csv    per variant: A vs C vs C-noaug, with C - A
    Experiment/RQ5/data/stage0_diag.csv      what stage 0 did per variant (summary*.csv) + query pseudocode length
    Experiment/RQ6/data/metrics.csv          D_<v> vs C_<v> (only if D conditions were run)

Definitions (same as RQ1/RQ2/RQ4):
    retrieval   R@1, R@5, MRR of the true match (rank method "average", as Co2FuLL)
    LLM         P/R/F2 over the Top-5 pairs with a valid <same_source> tag; malformed answers counted apart
    pipeline    Table III style with K=5: Nv = pairs answered "yes" (malformed = "no"), TP = true matches among
                them, P = TP/Nv, R = TP/#queries, F2
"""
import argparse
import json
import sys
from pathlib import Path

import numpy as np
import pandas as pd

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))
sys.path.insert(0, str(Path(__file__).resolve().parent))
from compute_rq_metrics import parse, scores  # noqa: E402
from rq56_common import DATA, DBS, OLLVM, ROOT, VARIANTS, all_conds, cond_spec, llm_result_dir, out_dir, parse_cond, read_code_file  # noqa: E402

TOKEN_LIMIT = 8192


def f2(p, r):
    return 5 * p * r / (4 * p + r) if p + r else 0.0


def retrieval(ranks: pd.DataFrame) -> dict:
    out = {"n_queries": len(ranks), "score": ranks.score.iloc[0],
           "queries_ctx_changed": int(ranks.query_ctx_changed.sum()),
           "true_cand_ctx_changed": int(ranks.cand_ctx_changed.sum())}
    for col in [c for c in ranks if c.endswith("-rank")]:
        r = ranks[col]
        name = col.removesuffix("-rank")
        out |= {f"{name}_R@1": (r <= 1).mean() * 100, f"{name}_R@5": (r <= 5).mean() * 100,
                f"{name}_MRR": (1 / r).mean() * 100}
    main = ranks[f"{ranks.score.iloc[0]}-rank"]
    out |= {"R@1": (main <= 1).mean() * 100, "R@5": (main <= 5).mean() * 100, "MRR": (1 / main).mean() * 100}
    return out


_TOK = {}


def prompt_tokens(js: dict) -> int:
    """system + few-shot history + the question, with the Qwen tokenizer bundled in dashscope."""
    if "tok" not in _TOK:
        from cptools import read_json
        from dashscope import get_tokenizer
        from core.prompts import PROMPTS
        _TOK["tok"] = get_tokenizer("qwen-7b-chat")
        shots = read_json(ROOT / js["content"][0])
        _TOK["base"] = len(_TOK["tok"].encode(PROMPTS["system"])) + sum(
            len(_TOK["tok"].encode(s["content"])) + len(_TOK["tok"].encode(s["reply"])) for s in shots)
    return _TOK["base"] + len(_TOK["tok"].encode(js["content"][-1]))


def llm_answers(cond: str, top: pd.DataFrame, args) -> pd.DataFrame:
    d = llm_result_dir(cond, args.model, args.top_p, args.temperature)
    rows = []
    for k, label, q in zip(top.key_pair, top.label, top.func_key_1):
        f = d / f"{k}.json"
        if not f.exists():
            rows.append((k, q, label, None, np.nan, np.nan, False))
            continue
        js = json.loads(f.read_text())
        rows.append((k, q, label, parse(js), js.get("time_cost", np.nan),
                     prompt_tokens(js) if args.tokens else np.nan, True))
    return pd.DataFrame(rows, columns=["key_pair", "q", "label", "pred", "time", "tokens", "found"])


def llm_metrics(ans: pd.DataFrame, n_queries: int) -> dict:
    if not ans.found.any():
        return {"llm_pairs": len(ans), "llm_answered": 0}
    a = ans[ans.found]
    s = scores(a)
    yes = a.pred.fillna(0) == 1
    nv, tp = int(yes.sum()), int((yes & (a.label == 1)).sum())
    P, R = (tp / nv * 100 if nv else 0.0), tp / n_queries * 100
    out = {"llm_pairs": len(ans), "llm_answered": len(a), "llm_P": s["precision"], "llm_R": s["recall"],
           "llm_F2": s["f2"], "llm_malformed": s["malformed"], "pipe_Nv": nv, "pipe_TP": tp,
           "pipe_P": P, "pipe_R": R, "pipe_F2": f2(P, R), "llm_hours": a.time.sum() / 3600}
    if a.tokens.notna().any():
        out |= {"prompt_tokens_median": a.tokens.median(), "prompt_over_8k_pct": (a.tokens > TOKEN_LIMIT).mean() * 100}
    return out


def evaluate(conds, args):
    rows, raw = [], {}
    for cond in conds:
        od = out_dir(cond)
        rk, tp = od / f"ranks_{cond}.csv", od / f"top5_{cond}.csv"
        if not rk.exists() or not tp.exists():
            continue
        ranks, top = pd.read_csv(rk), pd.read_csv(tp)
        ans = llm_answers(cond, top, args)
        kind, v = parse_cond(cond)
        rows.append({"cond": cond, "kind": kind, "variant": v, **retrieval(ranks), **llm_metrics(ans, len(ranks))})
        raw[cond] = (ranks, ans)
    # pooled OLLVM row per kind: concatenate queries and pairs of sub/bcf/fla/all
    for kind in ("A", "C", "C-noaug", "D"):
        parts = [raw[f"{kind}_{v}"] for v in OLLVM if f"{kind}_{v}" in raw]
        if len(parts) == len(OLLVM):
            ranks = pd.concat([p[0] for p in parts]); ans = pd.concat([p[1] for p in parts])
            rows.append({"cond": f"{kind}_OLLVM", "kind": kind, "variant": "OLLVM", **retrieval(ranks),
                         **llm_metrics(ans, len(ranks))})
    return pd.DataFrame(rows)


def delta(m: pd.DataFrame, base: str, others, cols) -> pd.DataFrame:
    out = []
    for v in VARIANTS + ["OLLVM"]:
        sub = m[m.variant == v].set_index("kind")
        if base not in sub.index:
            continue
        row = {"variant": v}
        for c in cols:
            if c not in sub:
                continue
            row[f"{base}_{c}"] = sub.at[base, c]
            for k in others:
                if k in sub.index:
                    row[f"{k}_{c}"] = sub.at[k, c]
                    row[f"d({k}-{base})_{c}"] = sub.at[k, c] - sub.at[base, c]
        out.append(row)
    return pd.DataFrame(out)


def stage0_diag() -> pd.DataFrame:
    s = pd.concat([pd.read_csv(DATA / "summary.csv"), pd.read_csv(DATA / "summary_string_import.csv")])
    s = s[s.set == "C"]
    num = ["recovered_apis", "recovered_strings", "flattened_funcs", "flattened_fully_patched", "opaque_globals",
           "opaque_loads_patched", "sub_rewrites", "sub_insns_saved"]
    d = s.groupby("variant")[[c for c in num if c in s]].sum()
    d["detected_without_force"] = s.groupby("variant").detected_without_force.apply(lambda x: (x.astype(str) == "True").sum())
    d["seconds_median"] = s.groupby("variant").seconds.median()
    # pseudocode length (lines) of the query functions, A vs C
    q = pd.read_csv(ROOT / "Experiment/RQ5/data/queries.csv")
    for side in ("A", "C"):
        for v in VARIANTS:
            code = {}
            for f in (DBS / f"RQ56_{side}_{v}-top_k_code").glob("*/*.json"):
                code[f.stem] = read_code_file(f) or {}
            n = [len(code[b][ea]["pseudo_code"].splitlines()) for b, ea in zip(q[f"bin_{v}"], q[f"fva_{v}"])
                 if b in code and ea in code[b]]
            if v in d.index:
                d.at[v, f"query_pseudo_lines_{side}_median"] = np.median(n) if n else np.nan
                d.at[v, f"query_pseudo_found_{side}"] = len(n)
    return d.reset_index()


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--model", default="qwen2.5-coder-14b-8k")
    ap.add_argument("--top-p", type=float, default=1.0)
    ap.add_argument("--temperature", type=float, default=0.0)
    ap.add_argument("--tokens", action="store_true", help="count prompt tokens (share of prompts > 8192)")
    args = ap.parse_args()

    m = evaluate(all_conds(rq6=True), args)
    if m.empty:
        sys.exit("no ranks_<cond>.csv yet: run rq56_retrieval.py first")
    key = ["R@1", "R@5", "MRR", "llm_F2", "pipe_P", "pipe_R", "pipe_F2", "pipe_Nv", "llm_malformed"]
    rq5, rq6 = m[m.kind != "D"], m[m.kind.isin(["C", "D"])]
    od5 = out_dir("A_sub")
    rq5.round(2).to_csv(od5 / "metrics.csv", index=False)
    d5 = delta(rq5, "A", ["C", "C-noaug"], key)
    d5.round(2).to_csv(od5 / "metrics_delta.csv", index=False)
    stage0_diag().round(1).to_csv(od5 / "stage0_diag.csv", index=False)
    show = [c for c in ["cond", "n_queries", "R@1", "R@5", "MRR", "llm_answered", "llm_F2", "pipe_F2", "pipe_Nv"] if c in m]
    print(rq5[show].round(1).to_string(index=False))
    if (m.kind == "D").any():
        d6 = delta(rq6, "C", ["D"], key)
        d6.round(2).to_csv(out_dir("D_sub") / "metrics.csv", index=False)
        print("\nRQ6 (D vs C):\n", d6.round(2).to_string(index=False))


if __name__ == "__main__":
    import os
    os.chdir(ROOT)
    main()
