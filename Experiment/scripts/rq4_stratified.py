"""RQ4 (chỉ baseline, không LLM) trên các mẫu 50 query khác của D1-XM.

--sample stratified (mặc định): ngẫu nhiên phân tầng theo project. 25 query có hàm đích + 25 query không có, số query mỗi project tỉ lệ với D1 (phương pháp số dư lớn nhất),
seed cố định. Việc chọn mẫu KHÔNG dùng thứ hạng/độ tương đồng của bất kỳ phương pháp nào.
--sample tail: 25 query có đích + 25 query không có, đứng CUỐI danh sách xếp theo tên (mẫu cũ là phần đầu).
Không ghi đè kết quả của rq4_table3.py (mẫu 50 query cũ).

Chạy từ thư mục gốc dự án:
    ~/miniconda3/envs/co2full-public/bin/python Experiment/scripts/rq4_stratified.py [--sample tail]
"""
import argparse

import numpy as np
import pandas as pd

from rq4_table3 import (ALPHA, EMBED, MODELS, OUT, PAIRS, RANK_STRATEGY, ROOT, calculate_model_sim_rank,
                        cosine_similarity, get_context_sim_for_key, load_contexts, load_pairs, read_pickle, sweep)

SEED = 2026
N_EACH = 25
N_BOOT = 10_000
METHODS = [("GMN", "gmn"), ("Trex", "trex"), ("Asteria", "asteria"), ("HermesSim", "hermessim"),
           ("HermesSim+Context", "hermessim+context")]
RQ1_RANK = {"hermessim+context": "hermessim-full-rank"}


def all_queries():
    pos = pd.read_csv(PAIRS / "Binkit-1.0-normal-strip_xm_1000_10000_pos.csv", usecols=["bin_name_1", "fva_1"])
    pos_q = set(pos.bin_name_1 + "@" + pos.fva_1)
    qs = set(pos_q)
    for ch in pd.read_csv(PAIRS / "Binkit-1.0-normal-strip_xm_1000_10000_neg.csv", chunksize=1_000_000,
                          usecols=["bin_name_1", "fva_1"]):
        qs |= set((ch.bin_name_1 + "@" + ch.fva_1).unique())
    d = pd.DataFrame({"func_key_1": sorted(qs)})  # sắp xếp để kết quả lấy mẫu tái lập được
    d["has_target"] = d.func_key_1.isin(pos_q)
    d["project"] = d.func_key_1.str.split("_").str[0]
    return d


def allocate(counts, n):
    quota = counts / counts.sum() * n
    base = np.floor(quota).astype(int)
    extra = (quota - base).sort_values(ascending=False, kind="stable").index[: n - base.sum()]
    base[extra] += 1
    return base


def stratified(d, rng):
    out = []
    for _, g in d.groupby("has_target"):
        for proj, k in allocate(g.project.value_counts().sort_index(), N_EACH).items():
            if k:
                out.append(rng.choice(g.index[g.project == proj].to_numpy(), size=k, replace=False))
    return d.loc[np.concatenate(out)]


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--sample", choices=["stratified", "tail"], default="stratified")
    kind = ap.parse_args().sample
    d = all_queries()
    if kind == "tail":
        sample = d.groupby("has_target").tail(N_EACH)
    else:
        sample = stratified(d, np.random.default_rng(SEED))
    sample.to_csv(OUT / f"rq4_{kind}_queries.csv", index=False)
    print(sample.groupby(["project", "has_target"]).size().unstack(fill_value=0).to_string(), flush=True)

    cache = OUT / f"rq4_{kind}_sims.pkl.gz"
    if cache.exists():
        df = pd.read_pickle(cache)
    else:
        df = load_pairs(set(sample.func_key_1))
        for m in MODELS:
            embed = read_pickle(next(EMBED.glob(f"*_{m}_embedding_*.pkl")))
            df = calculate_model_sim_rank(df, m, embed, sim_method=cosine_similarity, rank_strategy=RANK_STRATEGY)
            df[f"{m}-has_query_embed"] = df.func_key_1.isin(embed.keys())
            del embed
        bin2ctx = load_contexts(df)
        df["full-sim"] = [get_context_sim_for_key(k, bin2ctx, select_feats=None, direct=False) for k in df.key_pair]
        a = float(ALPHA["hermessim"])
        df["hermessim+context-sim"] = a * df["hermessim-sim"] + (1 - a) * df["full-sim"]
        df["hermessim+context-rank"] = df.groupby("func_key_1")["hermessim+context-sim"].rank(
            method=RANK_STRATEGY, ascending=False)
        df.to_pickle(cache)
    assert df.func_key_1.nunique() == 2 * N_EACH and df.label.sum() == N_EACH
    print(len(df), "cặp; query thiếu embedding:",
          {m: int((~df.groupby("func_key_1")[f"{m}-has_query_embed"].first()).sum()) for m in MODELS})

    # Kiểm tra chéo với RQ1 (500 query có đích)
    rq1 = pd.read_csv(ROOT / "saved/Binkit-1.0-dataset/pairs/experiments/full/"
                      "Binkit-1.0-normal-strip_xm_1000_10000_homo.csv")
    rq1["func_key_1"] = rq1.bin_name_1 + "@" + rq1.fva_1
    by_key = rq1.set_index("key_pair")
    pos = df[df.label == 1].set_index("key_pair")
    chk = {m: bool(np.allclose(pos[f"{m}-rank"], by_key.loc[pos.index, RQ1_RANK.get(m, f"{m}-rank")]))
           for _, m in METHODS}
    print("Thứ hạng khớp RQ1:", chk)
    pd.Series(chk).to_csv(OUT / f"rq4_{kind}_sanity_checks.csv")

    best, sweeps = [], []
    for name, m in METHODS:
        s = sweep(df, f"{m}-sim")
        s.insert(0, "method", name)
        sweeps.append(s)
        bt = s[s["mode"] == "T"].sort_values(["f2", "value"], ascending=[False, False]).iloc[0]
        bk = s[s["mode"] == "K"].sort_values(["f2", "value"], ascending=[False, True]).iloc[0]
        best.append(dict(method=name, T=bt.value, P_T=bt.precision, R_T=bt.recall, F2_T=bt.f2, Nv_T=bt.nv,
                         K=int(bk.value), P_K=bk.precision, R_K=bk.recall, F2_K=bk.f2, Nv_K=bk.nv))
    pd.concat(sweeps).round(2).to_csv(OUT / f"rq4_{kind}_sweep.csv", index=False)
    t = pd.DataFrame(best).round(2)
    t.to_csv(OUT / f"rq4_{kind}_table3.csv", index=False)
    print(t.to_string())

    if kind == "tail":
        return
    # Mẫu này có phải may rủi? Lặp lại đúng cách lấy mẫu với nhiều seed, dùng thứ hạng có sẵn của RQ1.
    r1 = rq1.set_index("func_key_1")
    hit = pd.DataFrame({n: r1[RQ1_RANK.get(m, f"{m}-rank")] <= 1 for n, m in METHODS})
    dp = d[d.has_target]
    vals = []
    for seed in range(N_BOOT):
        rng = np.random.default_rng(seed)
        vals.append(hit.loc[stratified(dp, rng).func_key_1].mean() * 100)
    v = pd.DataFrame(vals)
    v["context_gain"] = v["HermesSim+Context"] - v["HermesSim"]
    full = hit.mean() * 100
    full["context_gain"] = full["HermesSim+Context"] - full["HermesSim"]
    this = hit.loc[sample[sample.has_target].func_key_1].mean() * 100
    this["context_gain"] = this["HermesSim+Context"] - this["HermesSim"]
    b = pd.DataFrame({"D1_500": full, "this_sample": this, "mean": v.mean(), "p2.5": v.quantile(.025),
                      "p97.5": v.quantile(.975)}).round(1)
    b.to_csv(OUT / "rq4_stratified_r1_resampling.csv")
    print(b.to_string())
    print("Tỉ lệ mẫu có context_gain > 0:", (v.context_gain > 0).mean())


if __name__ == "__main__":
    main()
