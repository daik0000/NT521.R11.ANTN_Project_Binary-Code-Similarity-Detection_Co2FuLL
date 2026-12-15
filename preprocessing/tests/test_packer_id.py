"""packer_id.py (DIE / built-in providers) and stage0_handlers.py (finding -> handler)."""
from pathlib import Path

import pytest

import packer_id
import stage0_handlers
from conftest import sample
from detect import analyze_signals, register_detector, DETECTORS
from unpack import unpack_binary


def _die():
    pytest.importorskip("die", reason="die-python not installed")


def _no_magic_upx(tmp_path) -> Path:
    """test_clean_upx with every UPX! marker zeroed: `upx -d` refuses it."""
    p = tmp_path / "upx_nomagic"
    p.write_bytes(sample("test_clean_upx").read_bytes().replace(b"UPX!", b"\0\0\0\0"))
    return p


@pytest.mark.parametrize("name", ["test_clean_upx", "test_ollvm_upx", "test_hidden_upx"])
def test_die_names_upx(name):
    _die()
    found = packer_id.identify_packers(sample(name), providers=["die"])
    assert found["providers"] == {"die": "ok"}
    assert any(f["name"] == "UPX" and f["source"] == "die" and f["version"]
               for f in found["findings"])


@pytest.mark.parametrize("name", ["test_clean", "test_clean_O0", "test_ollvm", "test_hidden",
                                  "test_clean.exe"])
def test_no_packer_on_unpacked(name):
    assert packer_id.identify_packers(sample(name))["findings"] == []


def test_die_sees_upx_without_magic(tmp_path):
    """The built-in check needs UPX!; DIE still names the packer."""
    _die()
    f = _no_magic_upx(tmp_path)
    assert not packer_id.is_upx(packer_id.identify_packers(f, providers=["builtin"])["findings"])
    assert packer_id.is_upx(packer_id.identify_packers(f, providers=["die"])["findings"])


def test_missing_provider_is_skipped(monkeypatch):
    import sys
    monkeypatch.setitem(sys.modules, "die", None)          # die-python not installed
    r = packer_id.identify_packers(sample("test_clean_upx"), providers=["die", "nope", "builtin"])
    assert r["providers"]["die"].startswith("missing")
    assert r["providers"]["nope"] == "unknown provider"
    assert r["providers"]["builtin"] == "ok"
    assert packer_id.is_upx(r["findings"])


def test_broken_provider_does_not_stop(monkeypatch):
    def boom(path, info):
        raise ValueError("x")
    monkeypatch.setitem(packer_id.PROVIDERS, "boom", boom)
    r = packer_id.identify_packers(sample("test_clean_upx"), providers=["boom", "builtin"])
    assert r["providers"]["boom"].startswith("error: ValueError")
    assert r["findings"]


def test_findings_keep_old_signals():
    rep = analyze_signals(sample("test_ollvm_upx"))
    kinds = {f["kind"] for f in rep["findings"]}
    assert {"packer", "high_entropy", "few_imports"} <= kinds
    assert rep["signals"]["packer_signature"] and rep["is_obfuscated"]


def test_registered_detector_flags_binary():
    register_detector("always_vm", lambda path, info: [{"kind": "vm", "evidence": "test"}])
    try:
        rep = analyze_signals(sample("test_clean"), code_scan=False)
        assert rep["is_obfuscated"]
        assert {"kind": "vm", "evidence": "test", "source": "always_vm"} in rep["findings"]
    finally:
        DETECTORS.pop("always_vm")


# ----------------------------------------------------------------------------- handlers
def test_plan_routes_findings():
    upx = {"kind": "packer", "name": "UPX", "source": "die", "evidence": "Packer: UPX(4.24)"}
    plan = stage0_handlers.plan([upx, {"kind": "sub", "source": "detect"}])
    assert stage0_handlers.selected(plan, "unpack") == ["upx", "qiling_dump"]
    assert stage0_handlers.selected(plan, "deobfuscate") == ["cff_unflatten", "sub_simplify"]
    assert stage0_handlers.selected(plan, "recover") == ["qiling_recover"]

    other = {"kind": "packer", "name": "MPRESS", "source": "die"}
    plan = stage0_handlers.plan([other])
    assert stage0_handlers.selected(plan, "unpack") == ["qiling_dump"]
    assert "sub_simplify" not in stage0_handlers.selected(plan, "deobfuscate")


def test_plan_override():
    plan = stage0_handlers.plan([], overrides={"sub_simplify": True})
    row = next(r for r in plan if r["handler"] == "sub_simplify")
    assert row["run"] and "forced on" in row["reason"]


def test_registered_unpack_handler_runs_first(tmp_path):
    calls = []

    def fake(binary, out, rootfs, details):
        calls.append(binary)
        Path(out).write_bytes(b"unpacked")
        return True

    h = stage0_handlers.Handler("fake_unpacker", "unpack",
                                lambda f: f.get("kind") == "packer", "test", run=fake)
    stage0_handlers.register(h, before="upx")
    try:
        rep = {}
        out = unpack_binary(sample("test_clean_upx"), tmp_path / "n.bin", report=rep)
        assert rep["method"] == "fake_unpacker" and out.read_bytes() == b"unpacked"
        assert rep["attempts"] == [{"handler": "fake_unpacker", "ok": True}]
    finally:
        stage0_handlers.HANDLERS.remove(h)


def test_clean_binary_plan_has_no_unpacker(tmp_path):
    rep = {}
    unpack_binary(sample("test_clean"), tmp_path / "n.bin", report=rep)
    assert rep["method"] == "none" and rep["attempts"] == []


@pytest.mark.qiling
def test_tampered_upx_falls_back_to_qiling(tmp_path, rootfs, upx_bin):
    """upx -d fails on the tampered file; the next accepted handler dumps it."""
    _die()
    rep = {}
    unpack_binary(_no_magic_upx(tmp_path), tmp_path / "n.bin", rootfs, report=rep)
    assert [a["handler"] for a in rep["attempts"]] == ["upx", "qiling_dump"]
    assert rep["attempts"][0]["ok"] is False
    assert rep["method"] == "qiling"
    from elftools.elf.elffile import ELFFile
    with open(sample("test_clean"), "rb") as fh:
        assert rep["details"]["oep_rva"] == ELFFile(fh)["e_entry"]
