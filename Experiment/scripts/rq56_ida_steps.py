"""RQ5/RQ6 steps 1-2: IDB and dependency graph (.dg) for some DBs/<set> folders, with Co2FuLL's own functions.

IDA_scripts/cli_idbs.py and IDA_scripts/IDA_DG/cli_DG.py build the job list but never consume the generator returned
by utils.tool_function.execute_by_multi_process, so on their own they run nothing. This script reuses their
export_idb / gen_dependency_graph unchanged and consumes the generator. Existing .i64/.dg files are skipped.

Run from the repo root with the Co2FuLL env (IDA_PATH must point to idat):
    export IDA_PATH=/home/rl/ida-pro/extracted/opt/ida-pro/idat
    ~/miniconda3/envs/co2full-public/bin/python Experiment/scripts/rq56_ida_steps.py RQ56_C_sub RQ56_C_all
    ... --jobs 8 (default 8) --skip-dg
"""
import argparse
import os
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path[:0] = [str(ROOT), str(ROOT / "IDA_scripts"), str(ROOT / "IDA_scripts/IDA_DG")]


def dg_path(idb: Path) -> Path:
    return Path(str(idb).replace("IDBs", "DBs").replace(idb.parts[1], f"{idb.parts[1]}-DGs").replace(idb.suffix, ".dg"))


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("sets", nargs="+", help="folders under DBs/, e.g. RQ56_C_sub")
    ap.add_argument("--jobs", type=int, default=8)
    ap.add_argument("--skip-dg", action="store_true")
    args = ap.parse_args()
    os.chdir(ROOT)
    from utils.tool_function import execute_by_multi_process, load_bin_idb
    import cli_idbs
    import cli_DG
    for s in args.sets:
        jobs = [x for x in load_bin_idb(f"DBs/{s}") if not x["idb_path"].exists()]
        print(f"== IDB {s}: {len(jobs)} to export", flush=True)
        res = list(execute_by_multi_process(cli_idbs.export_idb, jobs, n_jobs=args.jobs))
        print(f"   errors: {[r for r in res if r['errcode']]}", flush=True)
        if args.skip_dg:
            continue
        jobs = []
        for x in load_bin_idb(f"DBs/{s}"):
            save = dg_path(x["idb_path"])
            if x["idb_path"].exists() and not save.exists():
                save.parent.mkdir(parents=True, exist_ok=True)
                jobs.append({"idb_path": x["idb_path"], "save_path": save})
        print(f"== DG {s}: {len(jobs)} to export", flush=True)
        res = list(execute_by_multi_process(cli_DG.gen_dependency_graph, jobs, n_jobs=args.jobs))
        print(f"   errors: {[r for r in res if r['errcode']]}", flush=True)


if __name__ == "__main__":
    main()
