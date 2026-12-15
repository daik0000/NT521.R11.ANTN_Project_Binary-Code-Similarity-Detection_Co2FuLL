"""Stage-0 entry point: normalise one binary before Co2FuLL (design 5.5).

  0.1 detect  ->  findings (detect.py + packer_id.py)
                  [CLEAN] bypass  |  [OBFUSCATED] continue
                  the handlers of each step are picked from the findings by
                  stage0_handlers.py; the choice is in the report under "plan"
  0.2a unpack ->  normalized.bin
  0.2b recover -> recovered_strings.json, recovered_imports.json,
                  recovered_anchors.json (same data + where it lives / is used)
  0.2c deobfuscate (pre-pass + Ghidra) -> clean_pseudocode/<addr>.c

Everything that happened is summarised in <out>/stage0_report.json.

Examples:
  python run_pipeline.py sample.bin
  python run_pipeline.py sample.bin --force --output-dir ./output
  python run_pipeline.py sample.bin --run "" --run "--help" --run "{self}" --stdin-file in.txt
  for f in binaries/*; do python run_pipeline.py "$f" --output-dir ./output; done
"""
from __future__ import annotations

import json
import shutil
import time
from pathlib import Path

import click

import config
import stage0_handlers
from binutil import load_binary
from deobfuscate_cfg import run_ghidra_deobfuscate
from detect import analyze_signals
from recover_imports import recover_imports, recover_strings
from unpack import unpack_binary


QILING_SCOPE = {("linux", "x86"), ("linux", "x86_64")}


def anchor_coverage(anchors: list) -> dict:
    """Per kind, over *distinct* (kind, value) pairs — the records are not merged
    across sources, so counting records would count one string several times."""
    out = {"records": len(anchors)}
    for kind in ("import", "str"):
        vals: dict = {}
        for a in anchors:
            if a["kind"] == kind:
                v = vals.setdefault(a["value"], [False, False])
                v[0] |= a["data_addr"] is not None
                v[1] |= bool(a["used_at"])
        out[kind] = {"distinct": len(vals),
                     "with_data_addr": sum(d for d, _ in vals.values()),
                     "with_used_at": sum(u for _, u in vals.values())}
    return out


def _dump(path: Path, obj) -> None:
    path.write_text(json.dumps(obj, indent=2, default=str))


def run_stage0(binary_path, output_dir="./output", arch=None, os_type=None, rootfs=None,
               force=False, skip_ghidra=False, unflatten=True, use_floss=False,
               unpack_method="auto", echo=print, call_args=True, call_targets=True,
               runs=None, image_diff=True, floss_types=None, floss_cache=True,
               sub_simplify: bool | None = None) -> dict:
    """Programmatic version of the CLI; returns the stage-0 report.

    runs (A4): inputs of the Qiling string runs (recover_imports.parse_run);
    default one run without arguments and with empty stdin."""
    t0 = time.time()
    binary_path = Path(binary_path)
    out = Path(output_dir) / binary_path.stem
    if out.exists():
        shutil.rmtree(out)
    out.mkdir(parents=True)

    info = load_binary(binary_path)
    arch = arch or info.arch
    os_type = os_type or info.os_type
    rootfs = rootfs or config.default_rootfs(os_type, arch)
    report: dict = {"input": str(binary_path), "arch": arch, "os_type": os_type,
                    "rootfs": rootfs, "forced": force}

    # --- STEP 0.1: detection ------------------------------------------------
    det = analyze_signals(binary_path)
    report["detection"] = det
    if not force and not det["is_obfuscated"]:
        echo(f"[CLEAN] {binary_path} — bypass preprocessing")
        shutil.copyfile(binary_path, out / "normalized.bin")
        report.update(status="bypassed", elapsed_s=round(time.time() - t0, 2))
        _dump(out / "stage0_report.json", report)
        return report
    fired = [k for k, v in det["signals"].items() if v]
    echo(f"[{'OBFUSCATED' if det['is_obfuscated'] else 'FORCED'}] {binary_path} "
         f"— running normalization (signals: {', '.join(fired) or 'none'})")
    for p in det["metrics"]["packer_signatures"]:
        echo(f"  [0.1] packer: {p}")

    # --- STEP 0.2a: unpack --------------------------------------------------
    unpack_rep: dict = {}
    normalized = unpack_binary(binary_path, out / "normalized.bin", rootfs, unpack_method, unpack_rep,
                               findings=det["findings"])
    report["unpack"] = unpack_rep
    echo(f"  [0.2a] unpack method: {unpack_rep['method']}")

    # the later steps work on normalized.bin: their handlers follow its findings
    # (a packed binary shows its fla/bcf/sub only once unpacked)
    det2 = analyze_signals(normalized)
    report["detection_after_unpack"] = det2["metrics"]
    later = stage0_handlers.plan(det2["findings"],
                                 overrides={"sub_simplify": sub_simplify,
                                            "cff_unflatten": None if unflatten else False})
    report["plan"] = unpack_rep.get("plan", []) + [r for r in later if r["step"] != "unpack"]
    for r in report["plan"]:
        echo(f"  [plan] {'run ' if r['run'] else 'skip'} {r['step']:<11} {r['handler']:<14} {r['reason']}")
    unflatten = "cff_unflatten" in stage0_handlers.selected(later, "deobfuscate")
    sub_simplify = "sub_simplify" in stage0_handlers.selected(later, "deobfuscate")

    # --- STEP 0.2b: import & string recovery --------------------------------
    # Qiling recovery (strings, imports, B2-B4, A3, A4) is built and tested for
    # Linux ELF x86 / x86-64 only; anything else (PE, ARM, MIPS) -> "unsupported"
    supported = (os_type, arch) in QILING_SCOPE and load_binary(normalized).fmt == "elf"
    can_emulate = supported and bool(rootfs) and Path(rootfs).is_dir()
    sdet: dict = {}
    strings = recover_strings(normalized, rootfs if can_emulate else None,
                              use_floss=use_floss, details=sdet, call_args=call_args,
                              call_targets=call_targets, runs=runs, image_diff=image_diff,
                              floss_types=floss_types, floss_cache=floss_cache)
    imports: dict = {}
    idet: dict = {}
    imports_status = "disabled"
    if can_emulate:
        try:
            imports = recover_imports(normalized, rootfs, os_type, idet)
            imports_status = idet.get("status", "ok")
        except Exception as exc:
            idet["error"] = f"{type(exc).__name__}: {exc}"
            imports_status = "error"
    if not supported:
        why = f"Qiling recovery supports Linux ELF x86/x86-64 only (this binary: " \
              f"{load_binary(normalized).fmt}, {os_type}, {arch})"
        sdet.update(dynamic_status="unsupported", dynamic_error=why)
        imports_status, idet["error"] = "unsupported", why
    # A3: indirect calls to library functions without a static import
    for a in sdet.get("import_records", []):
        for addr in a["slots"] + a["used_at"]:
            imports.setdefault(addr, a["value"])
    _dump(out / "recovered_strings.json", strings)
    _dump(out / "recovered_imports.json", imports)
    anchors = sdet.get("records", []) + idet.get("anchors", []) + sdet.get("import_records", [])
    _dump(out / "recovered_anchors.json",
          {"format": 1, "binary": str(normalized), "load_base": idet.get("load_base"),
           "anchors": anchors})
    # status per source: ok | missing | timeout | error | disabled — an empty result
    # is only "nothing hidden" when the status is ok
    report["strings"] = {"count": len(strings), "floss": len(sdet.get("floss", [])),
                         "floss_status": sdet.get("floss_status"),
                         "floss_error": sdet.get("floss_error"),
                         "floss_elapsed_s": sdet.get("floss_elapsed_s"),
                         "floss_types": sdet.get("floss_types"),
                         "floss_by_type": sdet.get("floss_by_type"),
                         "floss_cache": sdet.get("floss_cache"),
                         "dynamic": len(sdet.get("dynamic", [])),
                         "dynamic_status": sdet.get("dynamic_status"),
                         "dynamic_elapsed_s": sdet.get("dynamic_elapsed_s"),
                         "dynamic_error": sdet.get("dynamic_error"),
                         "call_args": sdet.get("call_args"),
                         "runs": sdet.get("runs"),
                         "image_diff": sdet.get("image_diff")}
    report["imports"] = {"count": len(imports), "apis": sorted(set(imports.values())),
                         "libraries": idet.get("libraries", []), "status": imports_status,
                         "error": idet.get("error"),
                         "call_targets": sorted(a["value"] for a in sdet.get("import_records", []))}
    report["anchors"] = anchor_coverage(anchors)
    echo(f"  [0.2b] recovered {len(set(imports.values()))} APIs, {len(strings)} strings "
         f"(floss: {sdet.get('floss_status')}, dynamic: {sdet.get('dynamic_status')}, "
         f"imports: {imports_status})")
    for r in sdet.get("runs") or []:
        if len(sdet["runs"]) > 1:
            echo(f"         run {r['run']} argv={r['argv']} stdin={r['stdin_bytes']}B: "
                 f"{r['status']} {r['elapsed_s']}s, {r['strings']} strings")

    # --- STEP 0.2c: CFG deobfuscation ---------------------------------------
    pseudo_dir = out / "clean_pseudocode"
    if skip_ghidra:
        report["deobfuscation"] = {"skipped": True}
    else:
        drep: dict = {}
        try:
            run_ghidra_deobfuscate(normalized, pseudo_dir, imports, unflatten, drep,
                                   simplify_sub=sub_simplify)
        except Exception as exc:
            drep["error"] = f"{type(exc).__name__}: {exc}"
        report["deobfuscation"] = drep
        uf = drep.get("unflatten", {})
        echo(f"  [0.2c] unflattened {len(uf.get('functions', []))} functions "
             f"({uf.get('patches', 0)} patches), opaque globals: {len(uf.get('opaque_globals', []))}"
             + (f"  ERROR: {drep['error']}" if "error" in drep else ""))
        sb = uf.get("substitution", {})
        echo(f"  [0.2c] substitution: " + (f"{sb.get('rewritten', 0)} rewrites, "
             f"{sb.get('removed_insns', 0)} -> {sb.get('added_insns', 0)} insns, "
             f"{sb.get('functions', 0)} functions" if sb.get("enabled") else sb.get("reason", "-")))

    report.update(status="normalized", elapsed_s=round(time.time() - t0, 2))
    _dump(out / "stage0_report.json", report)

    echo(f"[DONE] Output saved to: {out}")
    echo(f"  normalized binary : {normalized}")
    echo(f"  recovered imports : {len(set(imports.values()))} APIs")
    echo(f"  recovered strings : {len(strings)} strings")
    echo(f"  clean pseudocode  : {pseudo_dir if not skip_ghidra else '(skipped)'}")
    return report


@click.command(help=__doc__)
@click.argument("binary_path", type=click.Path(exists=True, dir_okay=False))
@click.option("--arch", default=None, help="x86, x86_64, arm, arm64, mips (default: from headers)")
@click.option("--os-type", default=None, help="windows | linux (default: from headers)")
@click.option("--rootfs", default=None, help="Qiling rootfs (default: config.default_rootfs)")
@click.option("--output-dir", default="./output", show_default=True)
@click.option("--force", is_flag=True, help="Bỏ qua detection, chạy full pipeline")
@click.option("--skip-ghidra", is_flag=True, help="Skip step 0.2c (no pseudocode)")
@click.option("--no-unflatten", is_flag=True, help="Ghidra export without the CFF/BCF pre-pass")
@click.option("--sub-simplify", type=click.Choice(["auto", "on", "off"]), default="auto",
              help="Undo OLLVM instruction substitution (sub_simplify.py) in the 0.2c pre-pass: "
                   "auto = only when detect's sub_pattern fires (also with --force)")
@click.option("--floss", is_flag=True,
              help="C3 (opt-in, OFF by default): also run FLOSS static string decoding. "
                   "Needs `pip install flare-floss` (~200-300 MB) and adds ~2-10 min/binary "
                   "(up to the 600 s timeout; ~6 GB RAM/process). Complementary to the Qiling "
                   "runs; see preprocessing/DETAILS.md.")
@click.option("--unpack-method", type=click.Choice(["auto", "upx", "qiling", "none"]), default="auto")
@click.option("--no-call-args", is_flag=True,
              help="Do not record string arguments of library calls (B3, source dynamic_call_arg)")
@click.option("--no-call-targets", is_flag=True,
              help="Do not record library functions reached by indirect calls (A3, source call_target)")
@click.option("--floss-types", default=None,
              help="C3: FLOSS string types, comma-separated subset of stack,tight,decoded "
                   "(default: config.FLOSS_TYPES)")
@click.option("--no-floss-cache", is_flag=True,
              help="C3: run FLOSS even if config.FLOSS_CACHE_DIR has its result for this file")
@click.option("--no-image-diff", is_flag=True,
              help="B2 off: keep the run-time image strings that are not in the file, "
                   "instead of the strings on bytes changed after the entry point")
@click.option("--run", "run_args", multiple=True,
              help='A4: one Qiling run with these arguments ("" = none, "{self}" = the '
                   "program's own file); repeat for several runs, merged")
@click.option("--stdin-file", multiple=True, type=click.Path(exists=True, dir_okay=False),
              help="A4: one more run without arguments, reading this file on stdin")
@click.option("--runs-file", type=click.Path(exists=True, dir_okay=False),
              help='A4: JSON list of runs [{"argv": "...", "stdin": "...", "stdin_file": "..."}]')
def main(binary_path, arch, os_type, rootfs, output_dir, force, skip_ghidra, no_unflatten,
         sub_simplify, floss, unpack_method, no_call_args, no_call_targets, floss_types, no_floss_cache,
         no_image_diff, run_args, stdin_file, runs_file):
    runs = list(run_args) + [{"stdin_file": f} for f in stdin_file]
    if runs_file:
        runs += json.loads(Path(runs_file).read_text())
    run_stage0(binary_path, output_dir, arch, os_type, rootfs, force, skip_ghidra,
               not no_unflatten, floss, unpack_method, echo=click.echo,
               call_args=not no_call_args, call_targets=not no_call_targets,
               runs=runs or None, image_diff=not no_image_diff,
               floss_types=floss_types.split(",") if floss_types else None,
               floss_cache=not no_floss_cache,
               sub_simplify={"auto": None, "on": True, "off": False}[sub_simplify])


if __name__ == "__main__":
    main()
