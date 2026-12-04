"""RQ5/RQ6 step 4: pseudocode of every function in rq56_idb_path2func_eas.json -> DBs/<set>-top_k_code/<proj>/<bin>.json
(same format as IDA_scripts/IDA_code/IDA_code.py, whose get_pseudo does the decompiling).

Why not IDA_scripts/IDA_code/cli_code.py: IDA_code.py stops at the first extern function (decompile() returns None)
and writes a binary's file only after its last function, so one error loses the whole binary. Here:
  * extern functions get an empty pseudocode;
  * a function that raises, kills IDA twice, or runs longer than --timeout gets an empty pseudocode (what Co2FuLL
    stores for a failed decompilation) and is listed in Experiment/RQ5/data/ida_code_skipped.csv; the rest continues;
  * IDA works on a temporary copy of the .i64, so the IDB is never modified or left half-unpacked;
  * when less than --min-free-gb is left on the disk the run stops instead of blaming functions (the 2026-11-29 run
    failed because the disk was full);
  * functions already exported are kept, so the command can simply be run again.

Run from the repo root with the Co2FuLL env (IDA_PATH must point to idat):
    export IDA_PATH=/home/rl/ida-pro/extracted/opt/ida-pro/idat
    PY=~/miniconda3/envs/co2full-public/bin/python
    $PY Experiment/scripts/rq56_ida_code.py --dry-run               # what is missing
    $PY Experiment/scripts/rq56_ida_code.py RQ56_B RQ56_A_fla       # some sets
    $PY Experiment/scripts/rq56_ida_code.py --jobs 8                # everything missing
"""
import argparse
import collections
import csv
import json
import os
import shutil
import signal
import subprocess
import sys
import tempfile
import time
from concurrent.futures import ThreadPoolExecutor, as_completed
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from rq56_common import ROOT, read_code_file  # noqa: E402

WORKER = Path(__file__).resolve().with_name("rq56_ida_code_worker.py")
IDA_CODE_DIR = ROOT / "IDA_scripts/IDA_code"
FUNC_LIST = ROOT / "Experiment/RQ5/data/rq56_idb_path2func_eas.json"
SKIPPED = ROOT / "Experiment/RQ5/data/ida_code_skipped.csv"


def code_path(idb: str) -> Path:
    """IDBs/<set>/<proj>/<bin>.i64 -> DBs/<set>-top_k_code/<proj>/<bin>.json"""
    _, s, proj, name = Path(idb).parts
    return ROOT / "DBs" / f"{s}-top_k_code" / proj / (Path(name).stem + ".json")


def free_gb() -> float:
    return shutil.disk_usage(ROOT).free / 1e9


def run_ida(ida, idb: Path, eas, timeout: float):
    """One IDA process on a copy of idb. Returns (results, function running when IDA stopped, done, timed out, log)."""
    with tempfile.TemporaryDirectory(prefix=".rq56_code_", dir=ROOT / "IDBs") as tmp:
        tmp = Path(tmp)
        db, out, job, log = tmp / f"db{idb.suffix}", tmp / "out.jsonl", tmp / "job.json", tmp / "ida.log"
        shutil.copyfile(idb, db)
        out.touch()
        job.write_text(json.dumps({"eas": eas, "out": str(out), "ida_code_dir": str(IDA_CODE_DIR)}))
        proc = subprocess.Popen([str(ida), "-A", f"-L{log}", f"-S{WORKER}", str(db)], cwd=tmp,
                                env={**os.environ, "TVHEADLESS": "1", "RQ56_CODE_JOB": str(job)},
                                stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                                start_new_session=True)
        timed_out = False
        try:
            while proc.poll() is None:
                if time.time() - out.stat().st_mtime > timeout:  # no function finished for that long
                    timed_out = True
                    break
                time.sleep(0.5)
        finally:
            if proc.poll() is None:
                os.killpg(proc.pid, signal.SIGKILL)
                proc.wait()
        results, running, done = {}, None, False
        for line in out.read_text().splitlines():
            try:
                rec = json.loads(line)
            except ValueError:  # last line cut by the crash
                break
            if "start" in rec:
                running = rec["start"]
            elif "ea" in rec:
                results[rec.pop("ea")], running = rec, None
            else:
                done = True
        tail = log.read_text(errors="replace")[-600:] if log.exists() else "(no IDA log)"
        return results, running, done, timed_out, tail


def export(ida, idb: Path, eas, save: Path, timeout: float, min_free: float):
    """Returns (functions exported now, [(ea, reason)] skipped, error or None)."""
    code = (read_code_file(save) or {}) if save.exists() else {}
    todo = [ea for ea in eas if ea not in code]
    n_before, skipped, crashes, error = len(code), [], collections.Counter(), None
    while todo:
        if free_gb() < min_free:
            error = f"only {free_gb():.1f} GB free on disk"
            break
        results, running, done, timed_out, tail = run_ida(ida, idb, todo, timeout)
        for ea, r in results.items():
            err = r.pop("error")
            code[ea] = r
            if err:
                skipped.append((ea, err))
        todo = [ea for ea in todo if ea not in code]
        if done:
            break
        if free_gb() < min_free:
            continue  # a full disk also kills IDA: stop above, do not blame the function
        if running is None:
            error = f"IDA stopped outside any function: {tail}"
            break
        crashes[running] += 1
        if timed_out or crashes[running] >= 2:  # a crash is retried once
            code[running] = {"pseudo_code": "", "pseudo_time": 0.0}
            skipped.append((running, f"timeout {timeout:.0f}s" if timed_out else "IDA crashed twice"))
            todo.remove(running)
    if len(code) > n_before:
        save.parent.mkdir(parents=True, exist_ok=True)
        part = save.with_name(save.name + ".part")
        part.write_text(json.dumps(code, indent=2, ensure_ascii=False))
        part.replace(save)
    return len(code) - n_before, skipped, error


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("sets", nargs="*", help="e.g. RQ56_B RQ56_A_fla (default: every set in the function list)")
    ap.add_argument("--jobs", type=int, default=8)
    ap.add_argument("--timeout", type=float, default=900, help="seconds for one function")
    ap.add_argument("--min-free-gb", type=float, default=3)
    ap.add_argument("--dry-run", action="store_true")
    args = ap.parse_args()

    func_list = json.loads(FUNC_LIST.read_text())
    known = {Path(k).parts[1] for k in func_list}
    if set(args.sets) - known:
        ap.error(f"not in {FUNC_LIST.name}: {sorted(set(args.sets) - known)}")
    jobs, missing = [], collections.defaultdict(lambda: [0, 0, 0])
    for idb, eas in func_list.items():
        s = Path(idb).parts[1]
        if args.sets and s not in args.sets:
            continue
        save = code_path(idb)
        have = (read_code_file(save) or {}) if save.exists() else {}
        n = sum(ea not in have for ea in eas)
        missing[s][0] += 1
        missing[s][1] += n > 0
        missing[s][2] += n
        if n:
            jobs.append((n, idb, eas, save))
    for s, (total, bins, n) in missing.items():
        print(f"{s:24s} {total - bins}/{total} binaries complete, {n} functions to export")
    if args.dry_run or not jobs:
        return

    ida = Path(os.environ.get("IDA_PATH", ""))
    if not ida.is_file():
        sys.exit("IDA_PATH must point to idat")
    failed = 0
    with ThreadPoolExecutor(args.jobs) as pool:
        futures = {pool.submit(export, ida, ROOT / idb, eas, save, args.timeout, args.min_free_gb): idb
                   for _, idb, eas, save in sorted(jobs, key=lambda j: -j[0])}
        for i, fut in enumerate(as_completed(futures), 1):
            idb = futures[fut]
            try:
                n, skipped, error = fut.result()
            except Exception as e:
                n, skipped, error = 0, [], repr(e)
            failed += error is not None
            print(f"[{i}/{len(futures)}] {'FAIL' if error else 'ok  '} {idb}: +{n} functions, {len(skipped)} skipped"
                  + (f"\n    {error}" if error else ""), flush=True)
            if skipped:
                new = not SKIPPED.exists()
                with SKIPPED.open("a", newline="") as f:
                    w = csv.writer(f)
                    if new:
                        w.writerow(["idb", "func_ea", "reason"])
                    w.writerows([idb, ea, reason] for ea, reason in skipped)
    if failed:
        sys.exit(f"{failed} binaries incomplete; run the same command again to continue")


if __name__ == "__main__":
    main()
