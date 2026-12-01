"""Add the `string_import` variant (import-hidden + string-encrypted) to the
RQ5/RQ6 sets, reusing the exact same operations as build_sets.py.

Source : Data_advance/string_import/combined/<program>   (10 ELF, unstripped,
         built with clang; imports hidden behind dlopen/dlsym, strings encrypted)
Targets (variant = "string_import"):
    A/string_import/<binkit>.elf.strip              strip --strip-all
    ground_truth/string_import/<binkit>.elf.strip.json   STT_FUNC of the original
    C/string_import/<binkit>.elf.strip              A after stage 0 (--force)
    C/string_import/stage0/<binkit>.elf.strip/      stage0_report.json,
                                                    recovered_imports.json,
                                                    recovered_strings.json, log.txt
    summary_string_import.csv                       one row per binary

B/D are the clean sets; this obfuscated set has no clean counterpart, so it only
extends A and C (like sub/bcf/fla/all do).

This is the first RQ5/RQ6 set that actually exercises stage 0's import/string
RECOVERY (dlsym hook + FLOSS/Qiling): recovered_imports.json is expected to be
NON-empty here, unlike the OLLVM sets where it was 0/50.

usage (repo root, stage-0 venv active):
    python Data_RQ5_RQ6/build_string_import.py --list          # show name mapping
    python Data_RQ5_RQ6/build_string_import.py --prep-only     # strip + ground_truth only
    python Data_RQ5_RQ6/build_string_import.py [--jobs 6] [--only addr2line,nm]
Re-running skips binaries already finished (same as build_sets.py).
"""
import argparse
import csv
import json
import subprocess
import sys
import time
from concurrent.futures import ProcessPoolExecutor, as_completed
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import build_sets as bs  # reuse ground_truth(), stage0_job(), _summary(), OUT, ROOT

VARIANT = "string_import"
TAG = "clang-obfus-strimp"                 # compiler/obfuscation tag in the filename

# A4 multi-run. What this obfuscation actually does (verified on the binaries):
#   * Imports: Tigress virtualises exactly ONE external call in main()
#     (_1_main__externalFunctionPtrArray is 8 bytes = 1 entry => setlocale),
#     resolved via dlsym at start-up. The default single run already recovers it,
#     so NO special run is needed for imports.
#   * Strings: Tigress EncodeStrings encodes the string literals inside main()
#     (getopt string, option descriptions, version/usage text) and decodes them
#     at run time. Reaching more of main() decodes more of them -- that is the
#     only thing these extra runs buy. --help prints every option description in
#     one go; --version decodes the version literal; a stdin run exercises the
#     tools that read standard input (c++filt/addr2line/as). Heavy "real work"
#     runs (feeding an ELF to bfd) are deliberately NOT used: under Qiling bfd is
#     so slow it times out in ELF init before decoding anything extra.
RUNS = [
    [],                                                 # no args -> usage/error path
    "--help",                                           # decodes every option description
    "--version",                                        # decodes the version literal
    {"argv": [], "stdin": "_Z3foov\n0x401000\ntest\n"}, # stdin readers
]
SRC = bs.ROOT / "Data_advance/string_import/combined"
OUT = bs.OUT

# program -> BinKit/Co2FuLL package prefix (same 10 programs as selected_10)
A2PS = {"a2ps", "fixnt"}
def package(program: str) -> str:
    return "a2ps-4.14" if program in A2PS else "binutils-2.30"

def binkit_name(program: str) -> str:
    return f"{package(program)}_{TAG}_x86_64_O0_{program}.elf.strip"


def prep(programs):
    """strip -> A/string_import, ground_truth/string_import. Returns task tuples."""
    tasks = []
    for prog in programs:
        orig = SRC / prog
        name = binkit_name(prog)
        raw = OUT / "A" / VARIANT / name
        if not raw.exists():
            raw.parent.mkdir(parents=True, exist_ok=True)
            subprocess.run(["strip", "--strip-all", "-o", str(raw), str(orig)], check=True)
        gt = OUT / "ground_truth" / VARIANT / (name + ".json")
        if not gt.exists():
            gt.parent.mkdir(parents=True, exist_ok=True)
            gt.write_text(json.dumps(bs.ground_truth(orig), indent=1))
        tasks.append((raw.stat().st_size, VARIANT, str(raw)))
    return tasks


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--jobs", type=int, default=6)
    ap.add_argument("--only", help="comma-separated program names (default: all 10)")
    ap.add_argument("--prep-only", action="store_true", help="strip + ground_truth, skip stage 0")
    ap.add_argument("--list", action="store_true", help="print program -> filename mapping and exit")
    a = ap.parse_args()

    programs = sorted(p.name for p in SRC.iterdir() if p.is_file())
    if a.only:
        want = {s.strip() for s in a.only.split(",")}
        programs = [p for p in programs if p in want]

    if a.list:
        for p in programs:
            print(f"{p:12s} -> A/{VARIANT}/{binkit_name(p)}")
        return

    tasks = prep(programs)
    print(f"prepared {len(tasks)} binaries in A/{VARIANT} + ground_truth/{VARIANT}", flush=True)
    if a.prep_only:
        return

    tasks.sort(reverse=True)                                   # biggest first
    print(f"{len(tasks)} stage-0 jobs, {a.jobs} workers", flush=True)
    rows = []
    with ProcessPoolExecutor(max_workers=a.jobs) as ex:
        futs = [ex.submit(bs.stage0_job, v, r, RUNS) for _s, v, r in tasks]
        for f in as_completed(futs):
            r = f.result()
            rows.append(r)
            print(f"[{time.strftime('%H:%M:%S')}] {r['set']} {r['variant']:12s} {r['binary']:52s} "
                  f"{r['status']}  recov_apis={r.get('recovered_apis')} "
                  f"recov_str={r.get('recovered_strings')} flat={r.get('flattened_funcs')} "
                  f"{r.get('seconds')}s", flush=True)
    rows.sort(key=lambda r: r["binary"])
    keys = list(dict.fromkeys(k for r in rows for k in r))
    with open(OUT / "summary_string_import.csv", "w", newline="") as fh:
        w = csv.DictWriter(fh, fieldnames=keys)
        w.writeheader()
        w.writerows(rows)
    print(f"wrote {OUT / 'summary_string_import.csv'}", flush=True)


if __name__ == "__main__":
    main()
