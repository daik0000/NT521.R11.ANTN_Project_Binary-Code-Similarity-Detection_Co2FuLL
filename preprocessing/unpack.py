"""STEP 0.2a — Packing recovery (design section 5.2).

Which unpacker runs is decided by stage0_handlers.py from the detector
findings (packer_id.py: Detect It Easy, built-in markers):
  1. a packer named UPX*             -> `upx -d` (fast, exact)
  2. any packer finding, entropy > 7,
     or no import and no symbol      -> Qiling emulation, OEP detection, memory dump
  3. nothing accepted / all failed   -> normalized.bin is a plain copy of the input
The accepted handlers are tried in that order until one succeeds, so a UPX
binary whose header was tampered with (upx -d fails) still gets the Qiling dump.

Usage:
  python unpack.py <binary> --output <normalized.bin> [--method auto|upx|qiling|none]
                   [--rootfs DIR]
"""
from __future__ import annotations

import json
import shutil
import subprocess
import tempfile
from pathlib import Path

import config
import stage0_handlers
from binutil import load_binary
from packer_id import identify_packers, is_upx


def _packing_findings(binary_path) -> list:
    from detect import analyze_signals
    return analyze_signals(binary_path, code_scan=False)["findings"]


def is_upx_packed(binary_path) -> bool:
    return is_upx(identify_packers(binary_path)["findings"])


def looks_packed(binary_path) -> bool:
    plan = stage0_handlers.plan(_packing_findings(binary_path), "unpack")
    return "qiling_dump" in stage0_handlers.selected(plan, "unpack")


def upx_unpack(binary_path, output_path) -> bool:
    """Run `upx -d`; True on success."""
    if shutil.which(config.UPX_BIN) is None:
        return False
    out = Path(output_path)
    if out.exists():
        out.unlink()
    r = subprocess.run([config.UPX_BIN, "-d", "-q", "-o", str(out), str(binary_path)],
                       capture_output=True, text=True)
    return r.returncode == 0 and out.exists()


def qiling_unpack(binary_path, output_path, rootfs: str | None = None) -> dict:
    from qiling_scripts.dump_unpacked import find_oep_and_dump
    info = load_binary(binary_path)
    rootfs = rootfs or config.default_rootfs(info.os_type, info.arch)
    return find_oep_and_dump(str(binary_path), rootfs, str(output_path),
                             timeout_us=config.QILING_TIMEOUT_US)


# ----------------------------------------------------------------------------- handlers
def _run_upx(binary_path, output_path, rootfs, details) -> bool:
    with tempfile.TemporaryDirectory() as td:
        tmp = Path(td) / "unpacked.bin"
        if upx_unpack(binary_path, tmp):
            shutil.copyfile(tmp, output_path)
            return True
    details["upx_error"] = "upx -d failed (modified / custom UPX?)"
    return False


def _run_qiling(binary_path, output_path, rootfs, details) -> bool:
    try:
        details.update(qiling_unpack(binary_path, output_path, rootfs))
        return True
    except Exception as exc:  # emulation failure -> next handler / keep the original
        details["qiling_error"] = str(exc)
        return False


RUNNERS = {"upx": _run_upx, "qiling_dump": _run_qiling}
METHOD_NAME = {"upx": "upx", "qiling_dump": "qiling"}     # report["method"], as before


def unpack_binary(binary_path, output_path, rootfs: str | None = None,
                  method: str = "auto", report: dict | None = None,
                  findings: list | None = None) -> Path:
    """Write the unpacked binary to `output_path` and return its Path.

    `report` (optional dict) receives {"method", "details", "plan", "attempts"}.
    `findings`: detector findings of this binary (detect.analyze_signals); computed
    here (without the code scan) when not given. method upx / qiling forces that
    handler and raises if it fails; none copies.
    """
    binary_path, output_path = Path(binary_path), Path(output_path)
    output_path.parent.mkdir(parents=True, exist_ok=True)
    report = report if report is not None else {}
    report.update(method="none", details={}, attempts=[])

    def copy_through():
        if binary_path.resolve() != output_path.resolve():
            shutil.copyfile(binary_path, output_path)
        return output_path

    if method == "none":
        report["plan"] = []
        return copy_through()
    if method == "auto":
        findings = _packing_findings(binary_path) if findings is None else findings
        report["plan"] = stage0_handlers.plan(findings, "unpack")
        names = stage0_handlers.selected(report["plan"], "unpack")
    else:
        names = {"upx": ["upx"], "qiling": ["qiling_dump"]}[method]
        report["plan"] = [{"step": "unpack", "handler": names[0], "run": True,
                           "reason": f"forced by --unpack-method {method}", "findings": 0}]

    for name in names:
        h = stage0_handlers.get(name)
        runner = h.run or RUNNERS.get(name)
        ok = bool(runner and runner(binary_path, output_path, rootfs, report["details"]))
        report["attempts"].append({"handler": name, "ok": ok})
        if ok:
            report["method"] = METHOD_NAME.get(name, name)
            return output_path
        if method != "auto":
            raise RuntimeError(report["details"].get("upx_error") or
                               report["details"].get("qiling_error") or f"{name} failed")
    return copy_through()


if __name__ == "__main__":
    import argparse

    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("binary")
    ap.add_argument("--output", "-o", required=True)
    ap.add_argument("--method", choices=["auto", "upx", "qiling", "none"], default="auto")
    ap.add_argument("--rootfs", default=None)
    a = ap.parse_args()
    rep: dict = {}
    out = unpack_binary(a.binary, a.output, a.rootfs, a.method, rep)
    print(f"[UNPACK] {a.binary} -> {out}  method={rep['method']}")
    for r in rep["plan"]:
        print(f"  {'RUN ' if r['run'] else 'skip'} {r['handler']:<12} {r['reason']}")
    if rep["details"]:
        print(json.dumps(rep["details"], indent=2, default=str))
