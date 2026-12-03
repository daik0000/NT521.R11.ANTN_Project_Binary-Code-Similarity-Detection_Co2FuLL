"""RQ5/RQ6 step 7: LLM verification of the Top-5 of each condition, with Co2FuLL's own code
(llm_judgement.main, prompt few_shot, top_p=1.0, temperature=0.0 by default).

What this wrapper adds to llm_judgement.py (which is not modified):
  * pseudocode: llm_judgement.FUNC_KEY2CODE is hard-wired to DBs/Binkit-1.0-normal-strip-top_k_code/. It is
    refilled with DBs/<query set>-top_k_code/ + DBs/RQ56_B-top_k_code/. A and C share every key
    (<bin>@<fva>), so one run loads the pseudocode of ONE query set only.
  * results go to saved/Binkit-1.0-dataset/pairs/experiments/rq56/<cond>/<model>#<top_p>#<temp>/few_shot-pseudo_code/,
    one JSON per pair (the save path inside llm_judgement is keyed by pair only, so each condition needs
    its own save_dir).
  * reuse: C_<v>, C-noaug_<v> and D_<v> send the same pseudocode for the same pair (same C binary, D == B), so a
    pair already answered in one of them is copied instead of asked again.
  * pairs whose pseudocode is missing are listed in llm_missing_code_<cond>.csv and skipped.

Run from the repo root with the Co2FuLL env, Ollama serving the model:
    PY=~/miniconda3/envs/co2full-public/bin/python
    $PY Experiment/scripts/rq56_llm.py --conds A_fla C_fla
    $PY Experiment/scripts/rq56_llm.py                 # every condition that has top5_<cond>.csv
    $PY Experiment/scripts/rq56_llm.py --dry-run       # only count what would be asked
"""
import argparse
import json
import os
import shutil
import sys
from pathlib import Path

import pandas as pd

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))
sys.path.insert(0, str(Path(__file__).resolve().parent))
from rq56_common import ROOT, all_conds, cond_spec, llm_result_dir, out_dir, parse_cond, read_code_file  # noqa: E402


def load_code(dirs) -> dict:
    from utils.tool_function import clean_pseudo_code
    code = {}
    for d in dirs:
        for f in sorted(Path(d).glob("*/*.json")):
            for ea, info in (read_code_file(f) or {}).items():
                info["pseudo_code"] = clean_pseudo_code(info["pseudo_code"])
                code[f"{f.stem}@{ea}"] = info
    return code


def reuse_sources(cond: str):
    kind, v = parse_cond(cond)
    return [] if kind == "A" else [c for c in (f"C_{v}", f"C-noaug_{v}", f"D_{v}") if c != cond]


def run_cond(cond: str, args):
    import llm_judgement
    spec = cond_spec(cond)
    od = out_dir(cond)
    top_csv = od / f"top5_{cond}.csv"
    if not top_csv.exists():
        print(f"[skip] {cond}: no {top_csv.relative_to(ROOT)} (run rq56_retrieval.py first)")
        return
    top = pd.read_csv(top_csv)

    code = load_code([spec["query_code"], spec["pool_code"]])
    has = top.func_key_1.isin(code.keys()) & top.func_key_2.isin(code.keys())
    if (~has).any():
        top[~has][["func_key_1", "func_key_2"]].to_csv(od / f"llm_missing_code_{cond}.csv", index=False)
        print(f"   {int((~has).sum())} pairs without pseudocode -> llm_missing_code_{cond}.csv (skipped)")
    top = top[has]
    if args.limit:
        top = top.head(args.limit)

    dst = llm_result_dir(cond, args.model, args.top_p, args.temperature, args.prompt)
    reused = 0
    for src_cond in reuse_sources(cond):
        src = llm_result_dir(src_cond, args.model, args.top_p, args.temperature, args.prompt)
        for k in top.key_pair:
            s, d = src / f"{k}.json", dst / f"{k}.json"
            if s.exists() and not d.exists():
                if not args.dry_run:
                    d.parent.mkdir(parents=True, exist_ok=True)
                    shutil.copyfile(s, d)
                reused += 1
    todo = sum(not (dst / f"{k}.json").exists() for k in top.key_pair) - (reused if args.dry_run else 0)
    print(f"== {cond}: {len(top)} pairs, {reused} reused from {reuse_sources(cond)}, {todo} to ask")
    if args.dry_run or todo == 0:
        return

    llm_judgement.FUNC_KEY2CODE.clear()
    llm_judgement.FUNC_KEY2CODE.update(code)
    inp = od / f".llm_input_{cond}.csv"
    top.to_csv(inp, index=False)
    llm_judgement.main(argparse.Namespace(
        data_path=str(inp), url=args.url, model=args.model, api_key=args.api_key, n_jobs=args.n_jobs,
        top_p=args.top_p, temperature=args.temperature, prompt=args.prompt, code_type="pseudo_code",
        save_dir=spec["llm_save_dir"]))
    inp.unlink()
    done = sum((dst / f"{k}.json").exists() for k in top.key_pair)
    print(f"   {done}/{len(top)} pairs answered -> {dst.relative_to(ROOT)}")


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--conds", nargs="*", help="default: every condition with a top5_<cond>.csv")
    ap.add_argument("--model", default="qwen2.5-coder-14b-8k")
    ap.add_argument("--url", default="http://localhost:11434/v1")
    ap.add_argument("--api-key", default="sk-null")
    ap.add_argument("--n-jobs", type=int, default=2)
    ap.add_argument("--prompt", default="few_shot")
    ap.add_argument("--top-p", type=float, default=1.0)
    ap.add_argument("--temperature", type=float, default=0.0)
    ap.add_argument("--dry-run", action="store_true")
    ap.add_argument("--limit", type=int, help="only the first N pairs of each condition (smoke test)")
    args = ap.parse_args()
    for cond in args.conds or all_conds(rq6=True):
        run_cond(cond, args)


if __name__ == "__main__":
    os.chdir(ROOT)  # llm_judgement saves and reads (few-shot examples) relative to the repo root
    main()
