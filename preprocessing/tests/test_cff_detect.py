"""cff/signatures: detection of flattening, of OLLVM and of unknown origin."""
import shutil
import subprocess
from types import SimpleNamespace

import pytest

from binutil import capstone_for, load_binary
from cff import engine
from cff.graph import linear_cfg
from cff.signatures.structure import Structure
from conftest import FLATTENED_FUNCS, TESTS_DIR, sample
from detect import analyze_signals
from stage0_handlers import plan, selected


def _build(tmp_path, flags, name="flat"):
    if shutil.which("gcc") is None:
        pytest.skip("gcc not installed")
    out = tmp_path / name
    r = subprocess.run(["gcc", *flags, "-o", str(out), str(TESTS_DIR / "samples" / "test_flatten.c")],
                       capture_output=True, text=True)
    if r.returncode:
        pytest.skip(f"gcc {flags}: {r.stderr.splitlines()[0]}")
    return out


def _detected(path) -> dict:
    info = load_binary(path)
    md = capstone_for(info)
    return {n: Structure.detect(linear_cfg(list(md.disasm(info.read_va(a, z), a))))
            for n, (a, z) in info.functions.items() if z}


# -O2 is left out: gcc threads constant states through the switch, i.e. unflattens the sample
@pytest.mark.parametrize("flags", [["-O0"], ["-O1"], ["-O0", "-m32"], ["-O0", "-fcf-protection=none"]],
                         ids=" ".join)
def test_flattened_samples_found_others_not(tmp_path, flags):
    """Small states in a stack slot, a global or a register; jump table or compare chain."""
    hits = {n for n, v in _detected(_build(tmp_path, flags)).items() if v}
    assert hits == {"flat_switch", "flat_global", "flat_register", "flat_compare"}


def test_unknown_flattening_reaches_stage0(tmp_path):
    """No random constant here: the old rule called this binary clean of flattening."""
    binary = _build(tmp_path, ["-O0"])
    rep = analyze_signals(binary)
    assert rep["metrics"]["cff_constants_max"] < 6
    assert rep["signals"]["cff_pattern"] and rep["is_obfuscated"]
    f = next(x for x in rep["findings"] if x["kind"] == "fla")
    assert f["signatures"] == {"dispatcher_structure": 4} and f["removable"] is False
    assert "cff_unflatten" in selected(plan(rep["findings"]), "deobfuscate")


def test_stripped_binary(tmp_path):
    binary = _build(tmp_path, ["-O0"])
    if shutil.which("strip") is None:
        pytest.skip("strip not installed")
    subprocess.run(["strip", "--strip-all", str(binary)], check=True)
    assert analyze_signals(binary)["metrics"]["cff_signatures"] == {"dispatcher_structure": 4}


def test_ollvm_found_by_both():
    rep = analyze_signals(sample("test_ollvm"))
    assert set(rep["metrics"]["cff_signatures"]) == {"ollvm_stack"}
    assert next(x for x in rep["findings"] if x["kind"] == "fla")["removable"] is True
    hits = {n for n, v in _detected(sample("test_ollvm")).items() if v}
    assert hits and hits <= set(rep["metrics"]["cff_functions"])
    assert hits & FLATTENED_FUNCS


def test_slow_detection_only_when_needed(monkeypatch):
    monkeypatch.setattr(engine, "detect_functions", lambda *a: pytest.fail("not needed"))
    analyze_signals(sample("test_ollvm"))


@pytest.mark.parametrize("name", ["test_clean", "test_clean_O0", "test_clean.exe"])
def test_clean(name):
    assert analyze_signals(sample(name))["metrics"]["cff_signatures"] == {}


def test_samples_behave(tmp_path):
    """The flattened samples are real programs, not just shapes."""
    outs = {subprocess.run([str(_build(tmp_path, [o], o[1:]))], capture_output=True).stdout
            for o in ("-O0", "-O2")}
    assert len(outs) == 1 and len(outs.pop()) > 100
