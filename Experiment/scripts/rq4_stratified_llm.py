"""RQ4: chạy Co2FuLL (HermesSim+Context Top-5 + LLM Few-Shot, top_p=1.0, temperature=0.0) trên mẫu phân tầng.

Chạy từ thư mục gốc dự án (python của môi trường co2full-public):
    ... rq4_stratified_llm.py prepare            # tạo 250 cặp Top-5, dùng lại kết quả các cặp trùng mẫu đầu
    ... rq4_stratified_llm.py run --model NAME   # chạy LLM; dừng giữa chừng thì chạy lại, sẽ làm tiếp
    ... rq4_stratified_llm.py status             # tiến độ
    ... rq4_stratified_llm.py table              # bảng III đầy đủ (chỉ gồm các model đã đủ 250 cặp)
Dùng nguyên prompt, lời gọi và cách lưu của repo (llm_judgement.py), không sửa code gốc.
"""
import argparse
import json
import os
import re
import shutil
import sys
import urllib.request
from pathlib import Path

import pandas as pd

ROOT = Path(__file__).resolve().parents[2]
os.chdir(ROOT)
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(Path(__file__).resolve().parent))
from compute_rq_metrics import LMODELS, parse  # noqa: E402

OUT = ROOT / "Experiment/RQ4/data"
PAIRS = OUT / "rq4_stratified_top5.csv"
SAVE = "rq4_stratified_50queries"
EXP = ROOT / "saved/Binkit-1.0-dataset/pairs/experiments"
OLD = EXP / "rq2_preview_50queries"
READY = ROOT / "docs/rq2-preview-50queries/xm-full_top5-rq2-ready.csv"
OLLAMA = "http://localhost:11434"
N_POS = 25
# LLM.ask() lưu thông báo lỗi API vào "output"; đây không phải câu trả lời của model
API_ERR = re.compile(r"^\s*(Connection error|Request timed out|timed out|Error code:|peer closed|Server disconnected"
                     r"|incomplete chunked|An error occurred)", re.I)


def rdir(model, base=EXP / SAVE):
    return base / f"{model}#1.0#0.0" / "few_shot-pseudo_code"


def load(f):
    """Trả về kết quả hợp lệ, hoặc None nếu thiếu / hỏng / là lỗi API."""
    try:
        js = json.loads(f.read_text())
    except (OSError, ValueError):
        return None
    out = js.get("output") or ""
    return None if not out.strip() and not js.get("think") or API_ERR.match(out) else js


def prepare():
    sims = pd.read_pickle(OUT / "rq4_stratified_sims.pkl.gz")
    r = sims.groupby("func_key_1")["hermessim+context-sim"].rank(method="min", ascending=False)
    top = sims[r <= 5]
    ready = pd.read_csv(READY)
    df = ready[ready.key_pair.isin(set(top.key_pair))]
    assert len(df) == len(top) == 250 and df.func_key_1.nunique() == 50
    assert (df.set_index("key_pair").label.sort_index() == top.set_index("key_pair").label.sort_index()).all()
    df.to_csv(PAIRS, index=False)
    for m in LMODELS:
        n = 0
        rdir(m).mkdir(parents=True, exist_ok=True)
        for k in df.key_pair:
            src, dst = rdir(m, OLD) / f"{k}.json", rdir(m) / f"{k}.json"
            if not dst.exists() and load(src) is not None:
                shutil.copy2(src, dst)
                n += 1
        print(f"{m}: dùng lại {n} cặp từ mẫu đầu")
    print(f"Đã ghi {PAIRS.relative_to(ROOT)}: {len(df)} cặp, {int(df.label.sum())} cặp dương")


def done(model, keys):
    return sum(load(rdir(model) / f"{k}.json") is not None for k in keys)


def status():
    keys = pd.read_csv(PAIRS).key_pair
    for m in LMODELS:
        print(f"{m:24s} {done(m, keys)}/{len(keys)}")


def run(model, n_jobs, limit):
    try:
        tags = json.load(urllib.request.urlopen(f"{OLLAMA}/api/tags", timeout=10))["models"]
    except OSError as e:
        sys.exit(f"Không kết nối được Ollama ({e}). Chạy: sudo systemctl start ollama")
    if model not in {t["name"].removesuffix(":latest") for t in tags}:
        sys.exit(f"Ollama chưa có model {model}")
    df = pd.read_csv(PAIRS)
    for k in df.key_pair:  # xóa kết quả lỗi của lần chạy trước để chạy lại
        f = rdir(model) / f"{k}.json"
        if f.exists() and load(f) is None:
            f.unlink()
    from llm_judgement import LLM, execute, get_query_func_pair_list
    llm = LLM(base_url=f"{OLLAMA}/v1", model_name=model, api_key="sk-null", top_p=1.0, temperature=0.0,
              use_system=True)
    params = get_query_func_pair_list(df, [llm], prompt_key="few_shot", save_dir=SAVE)
    execute({"few_shot": params[:limit]}, n_jobs=n_jobs)
    n = done(model, df.key_pair)
    print(f"\n{model}: {n}/{len(df)} cặp hợp lệ")
    if n < len(df) and limit is None:
        sys.exit("Chưa đủ: chạy lại đúng lệnh này để làm tiếp.")


def table():
    df = pd.read_csv(PAIRS)
    lab = df.set_index("key_pair").label
    rows = []
    for m in LMODELS:
        res = {k: load(rdir(m) / f"{k}.json") for k in lab.index}
        miss = sum(v is None for v in res.values())
        if miss:
            print(f"BỎ QUA {m}: còn thiếu {miss} cặp")
            continue
        p = pd.Series({k: parse(v) for k, v in res.items()}, dtype="float")
        mal = int(p.isna().sum())
        yes = p.fillna(0) == 1  # sai định dạng tính là "no", như rq4_table3.py
        nv, tp = int(yes.sum()), int((yes & (lab == 1)).sum())
        P, R = (tp / nv * 100 if nv else 0.0), tp / N_POS * 100
        rows.append(dict(method="Co2FuLL (HermesSim+Context)", llm=m, K=5, P_K=P, R_K=R,
                         F2_K=5 * P * R / (4 * P + R) if P + R else 0.0, Nv_K=nv, malformed=mal,
                         llm_hours=sum(v.get("time_cost") or 0 for v in res.values()) / 3600))
    base = pd.read_csv(OUT / "rq4_stratified_table3.csv")
    t = pd.concat([base, pd.DataFrame(rows)], ignore_index=True).round(2)
    t.to_csv(OUT / "rq4_stratified_table3_full.csv", index=False)
    print(t.to_string())


if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    ap.add_argument("cmd", choices=["prepare", "run", "status", "table"])
    ap.add_argument("--model", choices=LMODELS)
    ap.add_argument("--n_jobs", type=int, default=2)
    ap.add_argument("--limit", type=int, help="chỉ chạy N cặp (để thử)")
    a = ap.parse_args()
    if a.cmd == "run":
        if not a.model:
            ap.error("run cần --model")
        run(a.model, a.n_jobs, a.limit)
    else:
        globals()[a.cmd]()
