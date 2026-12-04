"""Does the IDA_DG.py fix (caller.ea -> caller.start_ea, commit cda7bac) change
what Co2FuLL computes from the .dg files?

The original line was
    if caller is not None and caller.ea != callee_ea:
IDA 9 has no func_t.ea (AttributeError: the original script writes no .dg at
all). The fixed line compares start_ea, so it drops exactly the edges
caller == callee, i.e. self-loops (recursive calls); the callee node is always
added before, so nothing else can change. The 2025 BinKit .dg files of the
Co2FuLL dataset do contain self-loops (in the authors' IDA the check did not
filter recursion).

  context  ContextGener.get_dist on existing .dg files, with and without their
           self-loops (needs DBs/ + cptools; no IDA):
             python check_ida_dg_fix.py context [--n 600]
  scripts  run the original script, the original semantics (no check) and the
           fixed script on copies of existing IDBs and compare the graphs; also
           compares with the .dg already in DBs/ (needs IDA):
             python check_ida_dg_fix.py scripts IDBs/RQ56_B/a2ps/X.i64 ...
"""
from __future__ import annotations

import argparse
import glob
import json
import os
import pickle
import random
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

REPO = Path(__file__).resolve().parent.parent
SCRIPT = REPO / "IDA_scripts" / "IDA_DG" / "IDA_DG.py"
FIX_COMMIT = "cda7bac"


def check_context(n: int) -> dict:
    sys.path.insert(0, str(REPO))
    os.chdir(REPO)
    from core.context import ContextGener
    g = ContextGener()
    files = sorted(glob.glob("DBs/Binkit-1.0-normal-strip-DGs/*/*.dg")) + \
        sorted(glob.glob("DBs/RQ56_*-DGs/*/*.dg"))
    random.seed(0)
    files = random.sample(files, min(n, len(files)))
    tot = {"files": 0, "files_with_self_loops": 0, "self_loops": 0, "functions": 0,
           "function_anchor_distances": 0, "files_where_context_differs": []}
    for p in files:
        dg = pickle.load(open(p, "rb"))
        loops = [(u, v) for u, v in dg.edges() if u == v]
        a = g.get_dist(dg)
        h = dg.copy()
        h.remove_edges_from(loops)
        b = g.get_dist(h)
        tot["files"] += 1
        tot["self_loops"] += len(loops)
        tot["files_with_self_loops"] += bool(loops)
        tot["functions"] += len(a)
        tot["function_anchor_distances"] += sum(len(v) for v in a.values())
        if {k: dict(v) for k, v in a.items()} != {k: dict(v) for k, v in b.items()}:
            tot["files_where_context_differs"].append(p)
    return tot


def _sig(g):
    return ({n: (a["value"], a["type"], tuple(a["tags"])) for n, a in g.nodes(data=True)},
            {(u, v): tuple(sorted(d.get("called_ea", []))) for u, v, d in g.edges(data=True)})


def check_scripts(idbs: list, ida: str) -> list:
    work = Path(tempfile.mkdtemp(prefix="ida_dg_fix_"))
    orig = subprocess.run(["git", "-C", str(REPO), "show", f"{FIX_COMMIT}^:IDA_scripts/IDA_DG/IDA_DG.py"],
                          capture_output=True, text=True, check=True).stdout
    variants = {"orig": orig,
                "orig_semantics": orig.replace("caller is not None and caller.ea != callee_ea",
                                               "caller is not None"),
                "fixed": SCRIPT.read_text()}
    assert variants["orig_semantics"] != orig
    rows = []
    for idb in map(Path, idbs):
        row, graphs = {"idb": str(idb)}, {}
        for k, src in variants.items():
            d = work / k
            d.mkdir(exist_ok=True)
            script = d / "IDA_DG.py"
            script.write_text(src)
            local = d / idb.name
            shutil.copy(idb, local)                       # IDA may write to the database
            out = d / (idb.stem + ".dg")
            out.unlink(missing_ok=True)
            subprocess.run([ida, "-A", f"-L{d}/{idb.stem}.log", f"-S{script}", f"-ODG:{out}", str(local)],
                           capture_output=True, env={**os.environ, "TVHEADLESS": "1"}, timeout=3600)
            local.unlink(missing_ok=True)
            g = pickle.load(open(out, "rb")) if out.exists() else None
            graphs[k] = g
            log = (d / f"{idb.stem}.log").read_text(errors="replace")
            row[k] = {"dg_written": g is not None,
                      "error": next((l for l in log.splitlines() if "Error:" in l), None)}
            if g is not None:
                row[k].update(nodes=len(g), edges=g.number_of_edges(),
                              self_loops=sum(1 for u, v in g.edges() if u == v))
        o, f = graphs["orig_semantics"], graphs["fixed"]
        if o is not None and f is not None:
            o = o.copy()
            o.remove_edges_from([(u, v) for u, v in o.edges() if u == v])
            row["orig_semantics_minus_self_loops_equals_fixed"] = _sig(o) == _sig(f)
        rel = idb.resolve().relative_to(REPO / "IDBs")
        disk = REPO / "DBs" / f"{rel.parts[0]}-DGs" / Path(*rel.parts[1:]).with_suffix(".dg")
        if disk.exists() and f is not None:
            row["fixed_equals_existing_dg"] = _sig(pickle.load(open(disk, "rb"))) == _sig(f)
        rows.append(row)
        print(json.dumps(row), flush=True)
    shutil.rmtree(work, ignore_errors=True)
    return rows


if __name__ == "__main__":
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = ap.add_subparsers(dest="cmd", required=True)
    c = sub.add_parser("context")
    c.add_argument("--n", type=int, default=600)
    s = sub.add_parser("scripts")
    s.add_argument("idbs", nargs="+")
    a = ap.parse_args()
    if a.cmd == "context":
        print(json.dumps(check_context(a.n), indent=1))
    else:
        from augment_dg import ida_bin
        check_scripts(a.idbs, ida_bin())
