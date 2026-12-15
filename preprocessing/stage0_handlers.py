"""Stage 0: which handler runs for which detector finding.

detect.py (with packer_id.py) only *reports* findings; this module decides
what to do about them. A handler belongs to one step and says which findings
it accepts:

  step        handler        accepts                                 runs
  ----------  -------------  --------------------------------------  ---------------------------
  unpack      upx            packer named UPX*                       `upx -d`
  unpack      qiling_dump    any packer, high_entropy,               emulate, find OEP, dump
                             no_imports_no_symbols
  recover     qiling_recover every flagged binary (*)                strings / imports at run time
  deobfuscate cff_unflatten  every flagged binary (*)                fla, then bcf (patches binary)
  deobfuscate sub_simplify   sub                                     z3 + unicorn rewrite

(*) "always": string encryption and import hiding have no reliable static
signal (detect catches 1/10 of the Tigress binaries), and cff_unflatten finds
the dispatchers itself, so these run on every binary that reaches stage 0.

Within the unpack step the matching handlers are tried in order until one
succeeds (upx -d fails on a modified UPX -> qiling_dump). The other steps run
every matching handler.

Extending: append a Handler to HANDLERS (or call register()); its `accepts`
is a predicate on one finding. Nothing else in the pipeline changes. The plan
(handler, run or not, why) is written to stage0_report.json under "plan".
"""
from __future__ import annotations

from dataclasses import dataclass
from typing import Callable

ALWAYS = "always"


@dataclass
class Handler:
    name: str
    step: str                                    # unpack | recover | deobfuscate
    accepts: Callable[[dict], bool] | str        # predicate on a finding, or ALWAYS
    description: str = ""
    # unpack step only: run(binary, output, rootfs, report_details) -> bool (True = unpacked).
    # None for the built-in handlers, which unpack.py implements itself.
    run: Callable | None = None


def _kind(*kinds):
    return lambda f: f.get("kind") in kinds


def _upx(f):
    return f.get("kind") == "packer" and str(f.get("name", "")).upper().startswith("UPX")


HANDLERS: list[Handler] = [
    Handler("upx", "unpack", _upx, "upx -d"),
    Handler("qiling_dump", "unpack", _kind("packer", "high_entropy", "no_imports_no_symbols"),
            "Qiling emulation, OEP detection, memory dump"),
    Handler("qiling_recover", "recover", ALWAYS, "strings / imports seen at run time"),
    Handler("cff_unflatten", "deobfuscate", ALWAYS, "fla then bcf (cff_unflatten.py)"),
    Handler("sub_simplify", "deobfuscate", _kind("sub"), "OLLVM substitution (sub_simplify.py)"),
]

STEPS = ("unpack", "recover", "deobfuscate")


def register(handler: Handler, before: str | None = None) -> None:
    """Add a handler (before the one named `before`, else at the end)."""
    idx = next((i for i, h in enumerate(HANDLERS) if h.name == before), len(HANDLERS))
    HANDLERS.insert(idx, handler)


def get(name: str) -> Handler:
    return next(h for h in HANDLERS if h.name == name)


def _evidence(f: dict) -> str:
    who = f"{f.get('source', '?')}"
    what = f.get("name") if f.get("kind") == "packer" else f.get("kind")
    return f"{who}:{what}" + (f" ({f['evidence']})" if f.get("evidence") and f["evidence"] != what else "")


def plan(findings: list, step: str | None = None, overrides: dict | None = None) -> list:
    """[{"step", "handler", "run", "reason", "findings"}] in HANDLERS order.

    overrides: {handler name: True/False} — a CLI choice (e.g. --sub-simplify on)
    beats the findings.
    """
    overrides = overrides or {}
    out = []
    for h in HANDLERS:
        if step and h.step != step:
            continue
        if h.accepts == ALWAYS:
            hits, run, reason = [], True, "always (no reliable static signal / self-detecting)"
        else:
            hits = [f for f in findings if h.accepts(f)]
            run = bool(hits)
            reason = ("accepted " + "; ".join(_evidence(f) for f in hits)) if hits \
                else "no finding it accepts"
        if h.name in overrides and overrides[h.name] is not None:
            run = bool(overrides[h.name])
            reason = f"forced {'on' if run else 'off'} by option"
        out.append({"step": h.step, "handler": h.name, "run": run, "reason": reason,
                    "findings": len(hits)})
    return out


def selected(plan_rows: list, step: str) -> list:
    """Names of the handlers of `step` that run, in order."""
    return [r["handler"] for r in plan_rows if r["step"] == step and r["run"]]
