import argparse, os
from pathlib import Path
SRC = Path("Data_RQ5_RQ6")
SETS = {f"{s}_{v}": SRC / s / v for s in "AC" for v in ["sub", "bcf", "fla", "all", "string_import"]}
SETS["B"] = SRC / "B"
ap = argparse.ArgumentParser()
ap.add_argument("--sets", nargs="*", default=list(SETS))
a = ap.parse_args()
for name in a.sets:
    n = 0
    for f in sorted(SETS[name].resolve().glob("*.elf.strip")):
        d = Path("DBs") / f"RQ56_{name}" / f.name.split("-")[0] / f.name   # a2ps / binutils
        d.parent.mkdir(parents=True, exist_ok=True)
        if not d.exists(): os.symlink(f, d)
        n += 1
    print(name, n)
