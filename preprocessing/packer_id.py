"""STEP 0.1 — packer identification with pluggable providers.

Each provider looks at a file and returns *findings*:

  {"kind": "packer", "name": "UPX", "version": "4.24", "info": "NRV,brute",
   "source": "die", "confidence": "signature" | "heuristic", "evidence": "..."}

Providers (config.PACKER_PROVIDERS, in order; all of them run, findings are merged):
  die      Detect It Easy (die-python, `pip install die-python`): signature
           database for ELF, PE, Mach-O, ... — the maintained successor of the
           PEiD-style detectors (PEiD, RDG, PackerID only read PE files).
  builtin  The original hard-coded checks: `UPX!` magic, packer section names,
           ELF without section headers, malformed headers. Kept as the
           fallback for files the signature databases do not know.

A provider that is not installed reports status "missing" and adds nothing,
so the pipeline still runs with `builtin` alone. Adding a detector means
writing `def my_provider(path, info) -> list[dict]` and registering it with
`register_provider("name", my_provider)`; adding it to PACKER_PROVIDERS
turns it on.

Usage:
  python packer_id.py <binary> [...]
"""
from __future__ import annotations

import json
import sys
from pathlib import Path
from typing import Callable

import config
from binutil import BinaryInfo, load_binary

PACKER_SECTION_NAMES = {"UPX0", "UPX1", "UPX2", ".aspack", ".adata", ".petite", ".nsp0",
                        ".nsp1", "MPRESS1", "MPRESS2", ".themida", ".vmp0", ".vmp1",
                        ".enigma1", ".enigma2"}

# DIE result types that mean "the code on disk is not the code that runs"
DIE_PACKING_TYPES = {"packer", "protector", "cryptor", "crypter", "protection"}


class ProviderMissing(RuntimeError):
    """The provider's tool or rules are not installed."""


def _finding(name, source, confidence, version="", info="", evidence=""):
    return {"kind": "packer", "name": name, "version": version, "info": info,
            "source": source, "confidence": confidence, "evidence": evidence or name}


# ----------------------------------------------------------------------------- providers
def die_provider(path, info: BinaryInfo | None = None) -> list:
    try:
        import die
    except ImportError as exc:
        raise ProviderMissing("die-python not installed (pip install die-python)") from exc
    flags = die.ScanFlags.RESULT_AS_JSON | die.ScanFlags.DEEP_SCAN
    if config.DIE_HEURISTIC:
        flags |= die.ScanFlags.HEURISTIC_SCAN
    raw = die.scan_file(str(path), flags, str(die.database_path))
    out = []
    for det in json.loads(raw or "{}").get("detects", []):
        for v in det.get("values", []):
            typ = v.get("type", "")
            heur = typ.lower().startswith("(heur)")
            if typ.lower().removeprefix("(heur)").strip() not in DIE_PACKING_TYPES:
                continue
            out.append(_finding(v.get("name", "?"), "die", "heuristic" if heur else "signature",
                                v.get("version", ""), v.get("info", ""), v.get("string", "")))
    return out


def builtin_provider(path, info: BinaryInfo | None = None) -> list:
    info = info or load_binary(path)
    out = []
    if b"UPX!" in info.data[:0x400] or b"UPX!" in info.data[-0x400:]:
        out.append(_finding("UPX", "builtin", "signature", evidence="UPX! magic"))
    for s in info.sections:
        if s.name in PACKER_SECTION_NAMES:
            name = "UPX" if s.name.startswith("UPX") else s.name.lstrip(".").rstrip("0123456789")
            out.append(_finding(name, "builtin", "signature", evidence=f"section {s.name}"))
    if info.fmt == "elf" and info.segments and not info.sections:
        out.append(_finding("unknown", "builtin", "heuristic",
                            evidence="ELF without section headers"))
    if info.fmt.endswith("-malformed"):
        out.append(_finding("unknown", "builtin", "heuristic", evidence="malformed headers"))
    return out


PROVIDERS: dict[str, Callable] = {"die": die_provider, "builtin": builtin_provider}


def register_provider(name: str, fn: Callable) -> None:
    """fn(path, info) -> list of findings (see the module docstring)."""
    PROVIDERS[name] = fn


# ----------------------------------------------------------------------------- main API
def identify_packers(path, info: BinaryInfo | None = None,
                     providers: list | tuple | None = None) -> dict:
    """Run the providers; return {"findings": [...], "providers": {name: status}}.

    status: ok | missing: <why> | error: <exception> | unknown provider
    """
    names = list(providers if providers is not None else config.PACKER_PROVIDERS)
    findings, status = [], {}
    for name in names:
        fn = PROVIDERS.get(name)
        if fn is None:
            status[name] = "unknown provider"
            continue
        try:
            found = fn(path, info)
            findings += found
            status[name] = "ok"
        except ProviderMissing as exc:
            status[name] = f"missing: {exc}"
        except Exception as exc:  # a broken provider must not stop the pipeline
            status[name] = f"error: {type(exc).__name__}: {exc}"
    return {"findings": findings, "providers": status}


def is_upx(findings: list) -> bool:
    return any(f["kind"] == "packer" and f["name"].upper().startswith("UPX") for f in findings)


if __name__ == "__main__":
    for b in sys.argv[1:]:
        print(b)
        print(json.dumps(identify_packers(b), indent=2))
