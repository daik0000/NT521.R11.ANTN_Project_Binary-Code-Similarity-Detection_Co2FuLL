"""RQ4 (Bảng III) trên mẫu 50 query của nhóm.

- Baseline (Trex, GMN, Asteria, HermesSim, HermesSim+Context): tính độ tương đồng của 50 query
  với toàn bộ 10.000 ứng viên mỗi query trong D1-XM, bằng đúng code của repo
  (utils.model_sim_rank, core.context, alpha của tác giả), rồi quét ngưỡng T và Top-K.
- Co2FuLL: HermesSim+Context Top-5 (D2) + LLM Few-Shot (top_p=1.0, temperature=0.0), lấy từ kết quả RQ2.

Chạy từ thư mục gốc dự án:
    ~/miniconda3/envs/co2full-public/bin/python Experiment/scripts/rq4_table3.py
"""
import json
import sys
from pathlib import Path

import numpy as np
import pandas as pd
from tqdm import tqdm

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(Path(__file__).resolve().parent))

from cptools import read_json, read_pickle  # noqa: E402
from sklearn.metrics.pairwise import cosine_similarity  # noqa: E402
from core.context import ContextGener  # noqa: E402
from utils.model_sim_rank import calculate_model_sim_rank, get_context_sim_for_key  # noqa: E402
from settings import RANK_STRATEGY  # noqa: E402
from compute_rq_metrics import parse, LMODELS  # noqa: E402

tqdm.pandas()
OUT = ROOT / "Experiment/RQ4/data"
OUT.mkdir(parents=True, exist_ok=True)
PAIRS = ROOT / "DBs/Binkit-1.0-dataset/pairs/experiments/full"
EMBED = ROOT / "DBs/Binkit-1.0-normal-strip-embedding"
PREVIEW = ROOT / "docs/rq2-preview-50queries/rq2-preview-50queries-input.csv"
LLM_DIR = ROOT / "saved/Binkit-1.0-dataset/pairs/experiments/rq2_preview_50queries"
ALPHA = read_json(ROOT / "saved/Binkit-1.0-dataset/pairs/train/model2best_prop-250530.json")
MODELS = ["gmn", "trex", "asteria", "hermessim"]
THRESHOLDS = np.round(np.arange(0, 1.0001, 0.05), 2)
TOPKS = range(1, 51)


def load_pairs(queries):
    pos = pd.read_csv(PAIRS / "Binkit-1.0-normal-strip_xm_1000_10000_pos.csv")
    pos["label"] = 1
    neg = []
    for ch in pd.read_csv(PAIRS / "Binkit-1.0-normal-strip_xm_1000_10000_neg.csv", chunksize=1_000_000,
                          usecols=["bin_name_1", "fva_1", "bin_name_2", "fva_2"]):
        ch = ch[(ch.bin_name_1 + "@" + ch.fva_1).isin(queries)]
        neg.append(ch)
    neg = pd.concat(neg)
    neg["label"] = 0
    df = pd.concat([pos[["bin_name_1", "fva_1", "bin_name_2", "fva_2", "label"]], neg], ignore_index=True)
    df["func_key_1"] = df.bin_name_1 + "@" + df.fva_1
    df["func_key_2"] = df.bin_name_2 + "@" + df.fva_2
    df = df[df.func_key_1.isin(queries)].reset_index(drop=True)
    df["key_pair"] = df.func_key_1 + "#" + df.func_key_2
    return df


def load_contexts(df):
    """Context của một hàm chỉ phụ thuộc DG của binary chứa nó -> trích riêng các hàm cần dùng."""
    test = pd.read_csv(ROOT / "DBs/Binkit-1.0-dataset/Binkit-1.0-normal-strip_testing.csv",
                       usecols=["fva", "bin_name", "strip_idb_path"])
    need = set(df.func_key_1) | set(df.func_key_2)
    test = test[(test.bin_name + "@" + test.fva).isin(need)]
    gener, bin2ctx = ContextGener(), {}
    for idb_path, fvas in tqdm(test.groupby("strip_idb_path")["fva"], desc="context"):
        p = Path(idb_path)
        org = p.parts[1]
        dg = ROOT / str(p).replace("IDBs", "DBs").replace(org, f"{org}-DGs").replace(p.suffix, ".dg")
        bin2ctx[dg.stem] = gener.extract(dg_path=dg, sources=set(fvas))
    return bin2ctx


def sweep(df, sim_col):
    n_pos = int(df.label.sum())
    rank_min = df.groupby("func_key_1")[sim_col].rank(method="min", ascending=False)  # giữ hòa hạng như bài báo
    # Query mà mọi ứng viên có cùng độ tương đồng (vd. thiếu embedding -> vector 0) thì phương pháp không
    # phân biệt được gì: coi như không trả về ứng viên, thay vì để 10.000 cặp hòa hạng 1 vào Nv.
    degenerate = df.groupby("func_key_1")[sim_col].transform("nunique") == 1
    rows = []
    for t in THRESHOLDS:
        sel = df[sim_col] >= t
        rows.append(("T", t, int(sel.sum()), int((sel & (df.label == 1)).sum())))
    for k in TOPKS:
        sel = (rank_min <= k) & ~degenerate
        rows.append(("K", k, int(sel.sum()), int((sel & (df.label == 1)).sum())))
    r = pd.DataFrame(rows, columns=["mode", "value", "nv", "tp"])
    r["precision"] = np.where(r.nv > 0, r.tp / r.nv.clip(lower=1) * 100, 0.0)
    r["recall"] = r.tp / n_pos * 100
    p, rc = r.precision, r.recall
    r["f2"] = np.where(p + rc > 0, 5 * p * rc / (4 * p + rc).replace(0, 1), 0.0)
    return r


def main():
    inp = pd.read_csv(PREVIEW)
    queries = set(inp.func_key_1)
    cache = OUT / "rq4_sims_50queries.pkl.gz"
    if cache.exists():
        df = pd.read_pickle(cache)
    else:
        df = load_pairs(queries)
        for m in MODELS:
            files = list(EMBED.glob(f"*_{m}_embedding_*.pkl"))
            embed = read_pickle(files[0])
            df = calculate_model_sim_rank(df, m, embed, sim_method=cosine_similarity, rank_strategy=RANK_STRATEGY)
            df[f"{m}-has_query_embed"] = df.func_key_1.isin(embed.keys())
            del embed
        bin2ctx = load_contexts(df)
        df["full-sim"] = df.key_pair.progress_apply(
            lambda x: get_context_sim_for_key(x, bin2ctx, select_feats=None, direct=False))
        a = float(ALPHA["hermessim"])
        df["hermessim+context-sim"] = a * df["hermessim-sim"] + (1 - a) * df["full-sim"]
        df["hermessim+context-rank"] = df.groupby("func_key_1")["hermessim+context-sim"].rank(
            method=RANK_STRATEGY, ascending=False)
        df.to_pickle(cache)
    print(f"{df.func_key_1.nunique()} query, {len(df)} cặp, {int(df.label.sum())} cặp dương")
    print("Query thiếu embedding:", {m: int((~df.groupby('func_key_1')[f'{m}-has_query_embed'].first()).sum())
                                     for m in MODELS})

    # Kiểm tra chéo: thứ hạng cặp dương phải trùng với kết quả RQ1 (tính trên toàn bộ 1.000 query)
    rq1 = pd.read_csv(ROOT / "saved/Binkit-1.0-dataset/pairs/experiments/full/"
                      "Binkit-1.0-normal-strip_xm_1000_10000_homo.csv").set_index("key_pair")
    pos = df[df.label == 1].set_index("key_pair")
    chk = {m: bool(np.allclose(pos[f"{m}-rank"], rq1.loc[pos.index, f"{m}-rank"])) for m in MODELS}
    chk["hermessim+context"] = bool(np.allclose(pos["hermessim+context-rank"],
                                                rq1.loc[pos.index, "hermessim-full-rank"]))
    print("Thứ hạng khớp RQ1:", chk)
    # Top-5 của HermesSim+Context phải trùng D2 của 50 query
    r5 = df.groupby("func_key_1")["hermessim+context-sim"].rank(method="min", ascending=False) <= 5
    d2_match = set(df[r5].key_pair) == set(inp.key_pair)
    print("Top-5 HermesSim+Context trùng 250 cặp D2:", d2_match,
          f"({len(set(df[r5].key_pair) & set(inp.key_pair))}/{len(inp)})")

    best, sweeps = [], []
    for name, col in [("GMN", "gmn-sim"), ("Trex", "trex-sim"), ("Asteria", "asteria-sim"),
                      ("HermesSim", "hermessim-sim"), ("HermesSim+Context", "hermessim+context-sim")]:
        s = sweep(df, col)
        s.insert(0, "method", name)
        sweeps.append(s)
        bt = s[s["mode"] == "T"].sort_values(["f2", "value"], ascending=[False, False]).iloc[0]
        bk = s[s["mode"] == "K"].sort_values(["f2", "value"], ascending=[False, True]).iloc[0]
        best.append(dict(method=name, llm="N/A", T=bt.value, P_T=bt.precision, R_T=bt.recall, F2_T=bt.f2,
                         Nv_T=bt.nv, K=int(bk.value), P_K=bk.precision, R_K=bk.recall, F2_K=bk.f2, Nv_K=bk.nv))
    pd.concat(sweeps).round(2).to_csv(OUT / "rq4_baseline_sweep.csv", index=False)

    # Co2FuLL: LLM Few-Shot (1.0/0.0) xác minh Top-5; phản hồi sai định dạng tính là "no"
    n_pos = int(df.label.sum())
    lab = inp.set_index("key_pair").label
    for m in LMODELS:
        d = LLM_DIR / f"{m}#1.0#0.0" / "few_shot-pseudo_code"
        pred, secs, mal = {}, 0.0, 0
        for k in inp.key_pair:
            js = json.loads((d / f"{k}.json").read_text())
            p = parse(js)
            mal += p is None
            pred[k] = p or 0
            secs += js.get("time_cost") or 0
        pr = pd.Series(pred)
        nv = int(pr.sum()); tp = int(((pr == 1) & (lab[pr.index] == 1)).sum())
        P = tp / nv * 100 if nv else 0; R = tp / n_pos * 100
        best.append(dict(method="Co2FuLL (HermesSim+Context)", llm=m, K=5, P_K=P, R_K=R,
                         F2_K=5 * P * R / (4 * P + R) if P + R else 0, Nv_K=nv, malformed=mal,
                         llm_hours=secs / 3600))
    t3 = pd.DataFrame(best)
    t3.round(2).to_csv(OUT / "rq4_table3.csv", index=False)
    pd.Series(chk | {"top5_equals_D2": d2_match}).to_csv(OUT / "rq4_sanity_checks.csv")
    print(t3.round(2).to_string())


if __name__ == "__main__":
    main()
