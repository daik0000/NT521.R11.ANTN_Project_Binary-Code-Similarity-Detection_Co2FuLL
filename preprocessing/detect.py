"""STEP 0.1 — Obfuscation signal check (design section 5.1).

Cheap static heuristics that decide whether a binary needs the full stage-0
normalisation. The goal is a low false-negative rate: flagging a clean binary
only costs some extra processing, missing an obfuscated one hurts Co2FuLL.

Signals (any one => obfuscated):
  high_entropy     file entropy > 7.0                       (packing)
  few_imports      < 5 non-CRT static imports                (packing / import hiding)
  low_strings      printable-string byte density < 0.05     (packing / string encryption)
  cff_pattern      a function matches cff/signatures/: >= 6 distinct random
                   32-bit constants compared (OLLVM), or the shape of a
                   flattening dispatcher whatever made it    (control-flow flattening)
  bcf_pattern      >= 2 opaque predicates known to opaque/signatures/
                   (OLLVM -bcf, number theory, Tigress MBA)  (bogus control flow)        [extra]
  sub_pattern      a random constant r both added and subtracted
                   (b + r + c - r and its variants)          (OLLVM substitution)        [extra]
  packer_signature a packer identified by packer_id.py: Detect It
                   Easy signatures, then the built-in
                   UPX!/UPX0/... markers and ELF without section headers (packing)

Besides `signals` (one boolean each, kept for the old reports), the result has
`findings`: one dict per thing seen, {"kind", "source", "evidence", ...}. The
kinds are packer, high_entropy, few_imports, low_strings, fla, bcf, sub, plus
the hint no_imports_no_symbols (unpack only: it never makes a binary
obfuscated). stage0_handlers.py picks the stage-0 steps from these kinds, so
a new detector only has to return findings of a kind some handler accepts:

  register_detector("my_check", lambda path, info: [{"kind": "packer", ...}])

Usage:
  python detect.py <binary> [--json]
"""
from __future__ import annotations

import json
import sys

import config
from binutil import (BinaryInfo, capstone_for, load_binary, printable_string_bytes,
                     shannon_entropy)
from cff import engine as cff_engine
from opaque import engine as opaque_engine
from packer_id import PACKER_SECTION_NAMES, builtin_provider, identify_packers  # noqa: F401

# finding kind -> the boolean signal it sets (kinds missing here are hints)
SIGNAL_OF_KIND = {"high_entropy": "high_entropy", "few_imports": "few_imports",
                  "low_strings": "low_strings", "fla": "cff_pattern", "bcf": "bcf_pattern",
                  "sub": "sub_pattern", "packer": "packer_signature"}
HINT_KINDS = {"no_imports_no_symbols"}

# extra detectors: name -> fn(path, info) -> list of findings
DETECTORS: dict = {}


def register_detector(name: str, fn) -> None:
    """Add a detector; any finding it returns (not a hint) makes the binary obfuscated."""
    DETECTORS[name] = fn



# ----------------------------------------------------------------------------- metrics
def calc_file_entropy(binary_path) -> float:
    with open(binary_path, "rb") as f:
        return shannon_entropy(f.read())


def count_static_imports(binary_path, info: BinaryInfo | None = None) -> int:
    info = info or load_binary(binary_path)
    return len(info.meaningful_imports)


def calc_string_density(binary_path) -> float:
    """Fraction of file bytes that belong to printable ASCII runs of >= 4 chars."""
    with open(binary_path, "rb") as f:
        data = f.read()
    return printable_string_bytes(data) / max(len(data), 1)


def _code_regions(info: BinaryInfo):
    """Yield (name, start_va, bytes) chunks to scan: per function if symbols exist."""
    execs = info.exec_sections()
    if info.functions:
        for name, (addr, size) in sorted(info.functions.items(), key=lambda kv: kv[1][0]):
            if size <= 0:
                continue
            code = info.read_va(addr, size)
            if code:
                yield name, addr, code
        return
    for sec in execs:
        code = info.data[sec.offset:sec.offset + sec.size]
        step = 0x1000
        for i in range(0, len(code), step):
            yield f"{sec.name}+{i:#x}", sec.vaddr + i, code[i:i + step + 64]


def _rand_const(v: int, bits: int) -> bool:
    """OLLVM's random constant of the add/sub substitutions (not a mask, not small)."""
    if bits == 64:
        v &= 0xFFFFFFFFFFFFFFFF
        return 0xFFFFFFFF < v < 0xFFFFFFFF00000000 and 16 <= bin(v).count("1") <= 48
    v &= 0xFFFFFFFF
    return 0x100000 <= v <= 0xFFF00000 and 8 <= bin(v).count("1") <= 24


def _sub_rand_pattern(insns, i, x86) -> bool:
    """OLLVM -sub rand forms at insns[i]: `movabs r, R` then both `add x, r` and
    `sub x, r` shortly after (64-bit), or `add/sub x, R` then the opposite op with
    the same immediate R (32-bit)."""
    ins = insns[i]
    ops = ins.operands
    if len(ops) != 2 or ops[1].type != x86.X86_OP_IMM:
        return False
    if ins.mnemonic in ("movabs", "mov") and ops[0].type == x86.X86_OP_REG and ops[0].size == 8 \
            and _rand_const(ops[1].imm, 64):
        reg, seen = ops[0].reg, set()
        for j in insns[i + 1:i + 40]:
            jo = j.operands
            if j.mnemonic in ("add", "sub") and len(jo) == 2 and jo[1].type == x86.X86_OP_REG \
                    and jo[1].reg == reg:
                seen.add(j.mnemonic)
        return seen == {"add", "sub"}
    if ins.mnemonic in ("add", "sub") and ops[0].type == x86.X86_OP_REG and ops[0].size == 4 \
            and _rand_const(ops[1].imm, 32):
        other = "sub" if ins.mnemonic == "add" else "add"
        for j in insns[i + 1:i + 8]:
            jo = j.operands
            if j.mnemonic == other and len(jo) == 2 and jo[1].type == x86.X86_OP_IMM \
                    and jo[1].imm & 0xFFFFFFFF == ops[1].imm & 0xFFFFFFFF:
                return True
    return False


def scan_code_patterns(info: BinaryInfo) -> dict:
    """Disassemble code and look for CFF dispatchers, BCF opaque predicates and
    the random-constant add/sub of OLLVM instruction substitution."""
    md = capstone_for(info)
    result = {"cff_constants_max": 0, "cff_functions": {}, "cff_signatures": {},
              "bcf_predicates": 0, "bcf_signatures": {},
              "sub_patterns": 0, "supported": md is not None}
    if md is None:
        return result
    import capstone.x86 as x86

    for name, start, code in _code_regions(info):
        insns = [i for i in md.disasm(code, start) if i.mnemonic != ".byte"]
        for i, ins in enumerate(insns):
            mnem = ins.mnemonic
            if mnem in ("movabs", "mov", "add", "sub") and _sub_rand_pattern(insns, i, x86):
                result["sub_patterns"] += 1
        for sig, n in cff_engine.scan(insns).items():
            result["cff_constants_max"] = max(result["cff_constants_max"], n)
            if cff_engine.flags(sig, n):
                result["cff_functions"][name] = n
                result["cff_signatures"][sig] = result["cff_signatures"].get(sig, 0) + 1
        for sig, n in opaque_engine.count(insns).items():
            result["bcf_predicates"] += n
            result["bcf_signatures"][sig] = result["bcf_signatures"].get(sig, 0) + n
    if not result["cff_functions"]:
        # nothing known matched: look at the shape of every function (slower)
        for name, (sig, n) in cff_engine.detect_functions(md, info).items():
            result["cff_functions"][name] = n
            result["cff_signatures"][sig] = result["cff_signatures"].get(sig, 0) + 1
    return result


def detect_cff_pattern(binary_path, info: BinaryInfo | None = None) -> bool:
    info = info or load_binary(binary_path)
    return bool(scan_code_patterns(info)["cff_functions"])


def detect_packer_signature(info: BinaryInfo) -> list:
    """Evidence strings of the built-in packer checks only (no DIE)."""
    return [f["evidence"] for f in builtin_provider(None, info)]


# ----------------------------------------------------------------------------- main API
def _f(kind, evidence, **kw) -> dict:
    return {"kind": kind, "source": "detect", "evidence": evidence, **kw}


def analyze_signals(binary_path, code_scan: bool = True, packer_providers=None) -> dict:
    """Return all metrics, boolean signals and findings for a binary.

    code_scan=False skips the CFF/BCF/sub disassembly (the slow part): enough
    for the unpack decision. packer_providers overrides config.PACKER_PROVIDERS.
    """
    info = load_binary(binary_path)
    entropy = shannon_entropy(info.data)
    imports = info.meaningful_imports
    density = printable_string_bytes(info.data) / max(len(info.data), 1)
    patterns = scan_code_patterns(info) if code_scan else \
        {"cff_constants_max": 0, "cff_functions": {}, "cff_signatures": {}, "bcf_predicates": 0, "bcf_signatures": {},
         "sub_patterns": 0, "supported": False}
    pid = identify_packers(binary_path, info, packer_providers)

    findings = list(pid["findings"])
    if entropy > config.ENTROPY_THRESHOLD:
        findings.append(_f("high_entropy", f"entropy {entropy:.3f} > {config.ENTROPY_THRESHOLD}"))
    if len(imports) < config.MIN_IMPORTS:
        findings.append(_f("few_imports", f"{len(imports)} imports < {config.MIN_IMPORTS}"))
    if density < config.STRING_DENSITY_THRESHOLD:
        findings.append(_f("low_strings", f"string density {density:.4f} < "
                                          f"{config.STRING_DENSITY_THRESHOLD}"))
    if patterns["cff_functions"]:
        findings.append(_f("fla", f"{len(patterns['cff_functions'])} flattened-looking functions "
                                  f"({', '.join(patterns['cff_signatures'])})",
                           functions=sorted(patterns["cff_functions"]),
                           signatures=patterns["cff_signatures"],
                           removable=cff_engine.removable(patterns["cff_signatures"])))
    if patterns["bcf_predicates"] >= config.BCF_MIN_PREDICATES:
        findings.append(_f("bcf", f"{patterns['bcf_predicates']} opaque predicates "
                                  f">= {config.BCF_MIN_PREDICATES}",
                           signatures=patterns["bcf_signatures"]))
    if patterns["sub_patterns"] >= config.SUB_MIN_PATTERNS:
        findings.append(_f("sub", f"{patterns['sub_patterns']} add/sub random-constant pairs "
                                  f">= {config.SUB_MIN_PATTERNS}"))
    if info.fmt in ("elf", "pe") and not info.imports and not info.functions:
        findings.append(_f("no_imports_no_symbols", "no import and no symbol at all"))
    for name, fn in DETECTORS.items():
        try:
            findings += [{"source": name, **x} for x in fn(binary_path, info)]
        except Exception as exc:  # a broken detector must not stop the pipeline
            pid["providers"][f"detector:{name}"] = f"error: {type(exc).__name__}: {exc}"

    signals = {sig: False for sig in ("high_entropy", "few_imports", "low_strings", "cff_pattern",
                                      "bcf_pattern", "sub_pattern", "packer_signature")}
    for x in findings:
        if x["kind"] in SIGNAL_OF_KIND:
            signals[SIGNAL_OF_KIND[x["kind"]]] = True
    packer = [f"{x['source']}: {x['evidence']}" for x in findings if x["kind"] == "packer"]
    return {
        "path": str(binary_path),
        "format": info.fmt,
        "arch": info.arch,
        "os_type": info.os_type,
        "is_obfuscated": any(x["kind"] not in HINT_KINDS for x in findings),
        "signals": signals,
        "findings": findings,
        "packer_providers": pid["providers"],
        "metrics": {
            "entropy": round(entropy, 4),
            "import_count": len(imports),
            "imports": imports,
            "string_density": round(density, 4),
            "cff_constants_max": patterns["cff_constants_max"],
            "cff_functions": patterns["cff_functions"],
            "cff_signatures": patterns["cff_signatures"],
            "bcf_predicates": patterns["bcf_predicates"],
            "bcf_signatures": patterns["bcf_signatures"],
            "sub_patterns": patterns["sub_patterns"],
            "packer_signatures": packer,
            "code_scan_supported": patterns["supported"],
        },
    }


def check_obfuscation_signals(binary_path) -> bool:
    """True if the binary shows any obfuscation signal (design API)."""
    return analyze_signals(binary_path)["is_obfuscated"]


if __name__ == "__main__":
    import argparse

    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("binary", nargs="+")
    ap.add_argument("--json", action="store_true", help="print the full report as JSON")
    args = ap.parse_args()
    rc = 0
    for b in args.binary:
        rep = analyze_signals(b)
        if args.json:
            print(json.dumps(rep, indent=2))
        else:
            fired = [k for k, v in rep["signals"].items() if v]
            tag = "OBFUSCATED" if rep["is_obfuscated"] else "CLEAN"
            m = rep["metrics"]
            print(f"[{tag}] {b}  signals={fired}  entropy={m['entropy']}  "
                  f"imports={m['import_count']}  str_density={m['string_density']}  "
                  f"cff_max={m['cff_constants_max']}  bcf={m['bcf_predicates']}  sub={m['sub_patterns']}")
            for p in m["packer_signatures"]:
                print(f"    packer  {p}")
            off = {k: v for k, v in rep["packer_providers"].items() if v != "ok"}
            if off:
                print(f"    providers not used: {off}")
    sys.exit(rc)
