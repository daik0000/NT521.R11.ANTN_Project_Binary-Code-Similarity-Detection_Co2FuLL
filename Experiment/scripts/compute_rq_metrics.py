"""Tính lại số liệu RQ1-RQ3 từ kết quả thô và ghi CSV vào Experiment/RQ{1,2,3}/data/.

Chạy từ thư mục gốc dự án:  python Experiment/scripts/compute_rq_metrics.py
Chỉ dùng pandas/numpy; không gọi LLM, không sửa kết quả gốc.
"""
import json
import random
import re
from pathlib import Path

import numpy as np
import pandas as pd

ROOT = Path(__file__).resolve().parents[2]
EXP = ROOT / "saved/Binkit-1.0-dataset/pairs/experiments"
OUT = ROOT / "Experiment"
PREVIEW_INPUT = ROOT / "docs/rq2-preview-50queries/rq2-preview-50queries-input.csv"
PREVIEW_METRICS = ROOT / "docs/rq2-preview-50queries/rq2-preview-50queries-metrics.csv"

MODELS = ["trex", "gmn", "asteria", "hermessim"]
TASKS = ["xc", "xa", "xm"]
PAPER_T2 = {  # Bảng II của bài báo: (Base, +Context)
    ("trex", "xc"): (43.7, 75.1), ("trex", "xa"): (16.2, 64.9), ("trex", "xm"): (25.8, 71.1),
    ("gmn", "xc"): (34.9, 69.5), ("gmn", "xa"): (33.6, 73.1), ("gmn", "xm"): (24.7, 70.4),
    ("asteria", "xc"): (55.1, 77.7), ("asteria", "xa"): (81.5, 89.9), ("asteria", "xm"): (52.2, 79.6),
    ("hermessim", "xc"): (80.6, 90.3), ("hermessim", "xa"): (90.1, 94.4), ("hermessim", "xm"): (74.7, 92.2),
}


def mrr(r):
    return float((1 / r).mean() * 100)


def rec(r, k):
    return float((r <= k).mean() * 100)


# ----------------------------------------------------------------------------- RQ1
def rq1():
    out = OUT / "RQ1/data"
    out.mkdir(parents=True, exist_ok=True)
    rows, abl, topk = [], [], []
    for t in TASKS:
        df = pd.read_csv(EXP / f"full/Binkit-1.0-normal-strip_{t}_1000_10000_homo.csv")
        assert df["label"].eq(1).all() and len(df) == 500
        for m in MODELS:
            b, c = df[f"{m}-rank"], df[f"{m}-full-rank"]
            pb, pc = PAPER_T2[(m, t)]
            rows.append(dict(task=t.upper(), method=m, n_queries=len(df),
                             base_mrr=mrr(b), ctx_mrr=mrr(c), gain_pct=(mrr(c) / mrr(b) - 1) * 100,
                             paper_base=pb, paper_ctx=pc, paper_gain_pct=(pc / pb - 1) * 100,
                             base_r1=rec(b, 1), ctx_r1=rec(c, 1), base_r5=rec(b, 5), ctx_r5=rec(c, 5)))
        rows.append(dict(task=t.upper(), method="context_only(alpha=0)", n_queries=len(df),
                         ctx_mrr=mrr(df["full-rank"]), ctx_r1=rec(df["full-rank"], 1), ctx_r5=rec(df["full-rank"], 5)))
        if t == "xm":
            for m in MODELS:
                for cfg, col in [("Base", f"{m}-rank"), ("+Context(direct)", f"{m}-direct_only-rank"),
                                 ("+Context(imp)", f"{m}-import_only-rank"), ("+Context(str)", f"{m}-str_only-rank"),
                                 ("+Context", f"{m}-full-rank")]:
                    abl.append(dict(method=m, config=cfg, mrr=mrr(df[col])))
            for m in MODELS:
                for k in [1, 3, 5, 10, 20, 50]:
                    topk.append(dict(method=m, K=k, base_recall=rec(df[f"{m}-rank"], k),
                                     ctx_recall=rec(df[f"{m}-full-rank"], k)))
    t2 = pd.DataFrame(rows)
    t2.round(2).to_csv(out / "rq1_table2_mrr.csv", index=False)

    # Trung bình theo cách bài báo: tăng tương đối của trung bình (không phải trung bình các % tăng)
    m4 = t2[t2.method.isin(MODELS)]
    avg = m4.groupby("task", sort=False)[["base_mrr", "ctx_mrr", "paper_base", "paper_ctx"]].mean()
    avg["gain_pct"] = (avg.ctx_mrr / avg.base_mrr - 1) * 100
    avg["paper_gain_pct"] = (avg.paper_ctx / avg.paper_base - 1) * 100
    avg.round(2).to_csv(out / "rq1_table2_average.csv")

    a = pd.DataFrame(abl).pivot(index="method", columns="config", values="mrr")
    a = a[["Base", "+Context(direct)", "+Context(imp)", "+Context(str)", "+Context"]].loc[MODELS]
    a.loc["average"] = a.mean()
    full = a.loc["average", "+Context"]
    gains = {c: (full / a.loc["average", c] - 1) * 100 for c in a.columns if c != "+Context"}
    a.round(2).to_csv(out / "rq1_ablation_xm.csv")
    pd.Series(gains, name="full_ctx_gain_over_pct").round(2).to_csv(out / "rq1_ablation_gain.csv")
    pd.DataFrame(topk).round(2).to_csv(out / "rq1_topk_recall_xm.csv", index=False)
    print("RQ1 average:\n", avg.round(2), "\nAblation gains:", {k: round(v, 2) for k, v in gains.items()})


# ----------------------------------------------------------------------------- RQ2
TAG = re.compile(r"<same_source>\s*(yes|no)\s*</same_source>", re.I)
PROMPTS = ["zero_shot", "few_shot", "critique", "cot-lite", "cot-pro", "cot-self"]
SETTINGS = [("1.0", "0.5"), ("0.5", "0.5"), ("0.5", "1.0"), ("1.0", "1.0"), ("1.0", "0.0")]
LMODELS = ["qwen2.5-7b-8k", "qwen2.5-coder-14b-8k", "qwen2.5-14b-8k", "deepseek-r1-14b-16k"]


def parse(js):
    m = TAG.findall(js.get("output") or "")
    return None if not m else int(m[-1].lower() == "yes")


def scores(df):
    v = df[df.pred.notna()]
    tp = int(((v.pred == 1) & (v.label == 1)).sum()); fp = int(((v.pred == 1) & (v.label == 0)).sum())
    fn = int(((v.pred == 0) & (v.label == 1)).sum()); tn = int(((v.pred == 0) & (v.label == 0)).sum())
    p = tp / (tp + fp) if tp + fp else 0.0
    r = tp / (tp + fn) if tp + fn else 0.0
    f2 = 5 * p * r / (4 * p + r) if p + r else 0.0
    return dict(valid=len(v), malformed=len(df) - len(v), tp=tp, fp=fp, tn=tn, fn=fn,
                precision=p * 100, recall=r * 100, f2=f2 * 100)


def boot_f2(df, n=2000, seed=0):
    """Khoảng tin cậy 95% của F2 bằng bootstrap theo query (mỗi query = 5 cặp)."""
    rng = np.random.default_rng(seed)
    groups = [g for _, g in df.groupby("q")]
    vals = []
    for _ in range(n):
        idx = rng.integers(0, len(groups), len(groups))
        vals.append(scores(pd.concat([groups[i] for i in idx]))["f2"])
    return np.percentile(vals, [2.5, 97.5])


def load_cond(base_dir, model, tp, temp, prompt, keys):
    d = base_dir / f"{model}#{tp}#{temp}" / f"{prompt}-pseudo_code"
    recs = []
    for k in keys:
        f = d / f"{k}.json"
        if not f.exists():
            recs.append((k, None, np.nan, False)); continue
        js = json.loads(f.read_text())
        recs.append((k, parse(js), js.get("time_cost", np.nan), True))
    return pd.DataFrame(recs, columns=["key_pair", "pred", "time", "found"])


def rq2():
    out = OUT / "RQ2/data"
    out.mkdir(parents=True, exist_ok=True)
    inp = pd.read_csv(PREVIEW_INPUT)
    inp["q"] = inp["func_key_1"]
    keys = inp["key_pair"].tolist()
    base = EXP / "rq2_preview_50queries"
    rows, preds = [], {}
    conds = [("prompt", p, "1.0", "0.0") for p in PROMPTS] + [("setting", "few_shot", a, b) for a, b in SETTINGS]
    for m in LMODELS:
        for kind, p, tp, temp in conds:
            d = load_cond(base, m, tp, temp, p, keys).merge(inp[["key_pair", "label", "q"]], on="key_pair")
            s = scores(d)
            lo, hi = boot_f2(d)
            preds[(m, kind, p, tp, temp)] = d
            rows.append(dict(model=m, exp=kind, prompt=p, top_p=tp, temperature=temp, found=int(d.found.sum()),
                             **s, f2_ci_low=lo, f2_ci_high=hi, time_hours=d.time.sum() / 3600,
                             mean_sec_per_pair=d.time.mean()))
    res = pd.DataFrame(rows)
    res.round(2).to_csv(out / "rq2_metrics_recomputed.csv", index=False)

    # Đối chiếu với file metrics đã có
    old = pd.read_csv(PREVIEW_METRICS)
    cmp_ = []
    for _, r in res.iterrows():
        cond = f"prompt:{r.prompt}" if r.exp == "prompt" else f"sampling:top_p={r.top_p},temperature={r.temperature}"
        o = old[(old.model == r.model) & (old.condition == cond)]
        if len(o):
            cmp_.append(abs(o.f2.iloc[0] * 100 - r.f2) < 1e-3 and int(o.tp.iloc[0]) == r.tp and int(o.fp.iloc[0]) == r.fp)
    print(f"RQ2: {sum(cmp_)}/{len(cmp_)} điều kiện khớp với rq2-preview-50queries-metrics.csv")

    # Lượt chạy D2 đầy đủ (dở dang): Qwen 7B Zero-Shot
    d2 = pd.read_csv(ROOT / "DBs/xm-full_top5-rq2-ready.csv")
    d2["key_pair"] = d2["bin_name_1"] + "@" + d2["fva_1"] + "#" + d2["bin_name_2"] + "@" + d2["fva_2"]
    d2["q"] = d2["bin_name_1"] + "@" + d2["fva_1"]
    fdir = EXP / "rq2_ollama/qwen2.5-7b-8k#1.0#0.0/zero_shot-pseudo_code"
    have = {f.stem for f in fdir.glob("*.json")}
    part = d2[d2.key_pair.isin(have)][["key_pair", "label", "q"]].copy()
    part["pred"] = [parse(json.loads((fdir / f"{k}.json").read_text())) for k in part.key_pair]
    s = scores(part)
    lo, hi = boot_f2(part)
    pd.DataFrame([dict(model="qwen2.5-7b-8k", prompt="zero_shot", d2_rows=len(d2), done=len(part),
                       queries_touched=part.q.nunique(), positives=int(part.label.sum()), **s,
                       f2_ci_low=lo, f2_ci_high=hi)]).round(2).to_csv(out / "rq2_d2_partial_qwen7b_zeroshot.csv", index=False)
    print("D2 partial:", len(part), s)
    return inp, preds


# ----------------------------------------------------------------------------- RQ3
RQ3_PAIRS = {
    "Duong/c1": "a2ps-4.14_clang-4.0_x86_32_O1_a2ps.elf.strip@0x804e3d0#a2ps-4.14_clang-7.0_x86_64_O1_a2ps.elf.strip@0x406e30",
    "Duong/c2": "a2ps-4.14_clang-6.0_arm_32_O0_a2ps.elf.strip@0x66e08#a2ps-4.14_gcc-8.2.0_arm_32_O0_a2ps.elf.strip@0x5ff68",
    "Duong/c3": "a2ps-4.14_clang-6.0_x86_32_O3_a2ps.elf.strip@0x807f3e0#a2ps-4.14_clang-7.0_x86_32_O3_a2ps.elf.strip@0x807dcf0",
    "Duong/c4": "a2ps-4.14_gcc-4.9.4_arm_32_O3_a2ps.elf.strip@0x26214#a2ps-4.14_gcc-8.2.0_arm_64_O3_a2ps.elf.strip@0x416150",
    "Duong/c5": "a2ps-4.14_gcc-4.9.4_x86_32_O2_a2ps.elf.strip@0x807be20#a2ps-4.14_clang-7.0_arm_32_O1_a2ps.elf.strip@0x40bf4",
    "Am/c1": "a2ps-4.14_clang-4.0_x86_32_O1_a2ps.elf.strip@0x804e3d0#a2ps-4.14_gcc-4.9.4_x86_32_O0_a2ps.elf.strip@0x80859a6",
    "Am/c2": "a2ps-4.14_clang-4.0_x86_32_O1_a2ps.elf.strip@0x804e3d0#a2ps-4.14_clang-4.0_arm_64_O0_a2ps.elf.strip@0x4517a0",
    "Am/c3": "a2ps-4.14_clang-4.0_x86_32_O1_a2ps.elf.strip@0x804e3d0#gsl-2.5_gcc-6.4.0_arm_32_O0_libgsl.so.23.1.0.elf.strip@0xc0cc8",
    "Am/c4": "a2ps-4.14_clang-4.0_x86_32_O1_a2ps.elf.strip@0x804e3d0#a2ps-4.14_gcc-8.2.0_x86_64_O2_a2ps.elf.strip@0x41dcb0",
    "Am/c5": "a2ps-4.14_clang-6.0_arm_32_O0_a2ps.elf.strip@0x66e08#recutils-1.7_clang-4.0_x86_32_O0_librec.so.1.0.0.elf.strip@0x1e050",
    "Sai/c1": "binutils-2.30_clang-4.0_arm_32_O2_objdump.elf.strip@0x7267c#binutils-2.30_clang-6.0_arm_32_O0_addr2line.elf.strip@0x18860",
    "Sai/c2": "a2ps-4.14_gcc-7.3.0_arm_64_O3_a2ps.elf.strip@0x416a10#a2ps-4.14_gcc-6.4.0_arm_64_O3_a2ps.elf.strip@0x4189e0",
    "Sai/c3": "binutils-2.30_clang-4.0_arm_32_O2_objdump.elf.strip@0x7267c#binutils-2.30_clang-7.0_x86_32_O0_ranlib.elf.strip@0x805a5c0",
}


def rq3(inp, preds):
    out = OUT / "RQ3/data"
    out.mkdir(parents=True, exist_ok=True)
    # 1) Xác minh 13 cặp đã phân tích: nhãn và dự đoán của Qwen2.5-Coder-14B Few-Shot (1.0/0.0)
    d = preds[("qwen2.5-coder-14b-8k", "prompt", "few_shot", "1.0", "0.0")].set_index("key_pair")
    rows = []
    for name, k in RQ3_PAIRS.items():
        r = d.loc[k]
        rows.append(dict(case=name, key_pair=k, label=int(r.label),
                         pred=None if pd.isna(r.pred) else int(r.pred),
                         outcome={(1, 1): "TP", (0, 0): "TN", (0, 1): "FP", (1, 0): "FN"}.get(
                             (int(r.label), None if pd.isna(r.pred) else int(r.pred)), "malformed")))
    pd.DataFrame(rows).to_csv(out / "rq3_analyzed_pairs.csv", index=False)
    # Tất cả lỗi của Coder-14B Few-Shot trên 250 cặp
    err = d[(d.pred.notna()) & (d.pred != d.label)].reset_index()[["key_pair", "label", "pred"]]
    err["type"] = np.where(err.label == 1, "FN (tương ứng 'syntactic error')", "FP (tương ứng 'semantic error')")
    err.to_csv(out / "rq3_coder14b_fewshot_errors.csv", index=False)

    # 2) Mẫu 50 cặp kiểu bài báo (25 dương + 25 âm, seed=2026) -> # câu trả lời đúng (#CA) theo model x prompt
    pos = inp[inp.label == 1].key_pair.tolist()
    neg = inp[inp.label == 0].key_pair.tolist()
    random.Random(2026).shuffle(neg)
    sample = set(pos + neg[:25])
    ca = []
    for m in LMODELS:
        for p in ["zero_shot", "few_shot"]:
            x = preds[(m, "prompt", p, "1.0", "0.0")]
            x = x[x.key_pair.isin(sample)]
            ca.append(dict(model=m, prompt=p, n=len(x), correct=int((x.pred == x.label).sum()),
                           malformed=int(x.pred.isna().sum()),
                           correct_pos=int(((x.pred == 1) & (x.label == 1)).sum()),
                           correct_neg=int(((x.pred == 0) & (x.label == 0)).sum())))
    pd.DataFrame(ca).to_csv(out / "rq3_ca_50sample.csv", index=False)
    pd.Series(sorted(sample), name="key_pair").to_csv(out / "rq3_50sample_keys.csv", index=False)
    print(pd.DataFrame(rows)[["case", "label", "pred", "outcome"]].to_string())
    print(pd.DataFrame(ca).to_string())


if __name__ == "__main__":
    rq1()
    inp, preds = rq2()
    rq3(inp, preds)
