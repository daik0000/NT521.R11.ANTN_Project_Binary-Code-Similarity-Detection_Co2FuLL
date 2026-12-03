"""Shared definitions for the RQ5/RQ6 scripts (rq56_retrieval.py, rq56_llm.py, rq56_metrics.py).

Conditions (<cond>):
    A_<v>        query: A/<v>   (original .dg)          pool: B (original .dg)        RQ5 base
    C_<v>        query: C/<v>   (.dg + stage-0 context) pool: B (original .dg)        RQ5
    C-noaug_<v>  query: C/<v>   (original .dg)          pool: B (original .dg)        RQ5 ablation "C - step 3"
    D_<v>        query: C/<v>   (.dg + stage-0 context) pool: B (.dg + D's context)   RQ6 part 2b
D is byte-identical to B, so D reuses B's IDB, embedding and pseudocode; only its .dg differs.
"""
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
DATA = ROOT / "Data_RQ5_RQ6"
DBS = ROOT / "DBs"
VARIANTS = ["sub", "bcf", "fla", "all", "string_import"]
OLLVM = ["sub", "bcf", "fla", "all"]
POOL_SET = "RQ56_B"
EMBED_DIR = DBS / "RQ56-embedding"          # RQ56_<set>_<model>.pkl, one file per set (A and C share keys)
LLM_SAVE_ROOT = ROOT / "saved/Binkit-1.0-dataset/pairs/experiments"  # fixed by llm_judgement.py
ALPHA_FILE = ROOT / "saved/Binkit-1.0-dataset/pairs/train/model2best_prop-250530.json"

# Functions never used as queries or candidates: CRT/linker stubs.
CRT_FUNCS = {
    "_start", "_init", "_fini", "frame_dummy", "register_tm_clones", "deregister_tm_clones",
    "__do_global_dtors_aux", "__libc_csu_init", "__libc_csu_fini", "_dl_relocate_static_pie",
    "__libc_start_main", "__gmon_start__",
}


def out_dir(cond: str) -> Path:
    rq = "RQ6" if cond.startswith("D_") else "RQ5"
    d = ROOT / "Experiment" / rq / "data"
    d.mkdir(parents=True, exist_ok=True)
    return d


def parse_cond(cond: str):
    kind, v = cond.split("_", 1)
    assert kind in ("A", "C", "C-noaug", "D") and v in VARIANTS, f"bad condition {cond!r}"
    return kind, v


def cond_spec(cond: str) -> dict:
    """Where each input of a condition lives."""
    kind, v = parse_cond(cond)
    qset = f"RQ56_{'A' if kind == 'A' else 'C'}_{v}"
    query_dg = {"A": f"{qset}-DGs", "C": f"RQ56_C_{v}_s0-DGs",
                "C-noaug": f"{qset}-DGs", "D": f"RQ56_C_{v}_s0-DGs"}[kind]
    pool_dg = "RQ56_D_s0-DGs" if kind == "D" else f"{POOL_SET}-DGs"
    return dict(cond=cond, kind=kind, variant=v, query_set=qset, pool_set=POOL_SET,
                query_dg=DBS / query_dg, pool_dg=DBS / pool_dg,
                # the same DG without stage-0 context, to flag functions whose context changed
                query_dg_plain=DBS / f"{qset}-DGs", pool_dg_plain=DBS / f"{POOL_SET}-DGs",
                query_code=DBS / f"{qset}-top_k_code", pool_code=DBS / f"{POOL_SET}-top_k_code",
                llm_save_dir=f"rq56/{cond}")


def all_conds(rq6: bool = False):
    conds = [f"{k}_{v}" for v in VARIANTS for k in ("A", "C", "C-noaug")]
    return conds + ([f"D_{v}" for v in VARIANTS] if rq6 else [])


def program_of(bin_name: str) -> str:
    """'binutils-2.30_clang-obfus-sub_x86_64_O0_c++filt.elf.strip' -> 'c++filt'"""
    return bin_name.split("_O0_", 1)[1].removesuffix(".elf.strip")


def read_code_file(f: Path):
    """One DBs/<set>-top_k_code/<proj>/<bin>.json, or None if it is empty/broken (IDA died mid-export)."""
    import json
    try:
        return json.loads(Path(f).read_text())
    except (ValueError, OSError):
        print(f"[warn] unreadable pseudocode file, treated as missing: {f}")
        return None


def llm_result_dir(cond: str, model: str, top_p=1.0, temperature=0.0, prompt="few_shot") -> Path:
    return LLM_SAVE_ROOT / cond_spec(cond)["llm_save_dir"] / f"{model}#{top_p}#{temperature}" / f"{prompt}-pseudo_code"
