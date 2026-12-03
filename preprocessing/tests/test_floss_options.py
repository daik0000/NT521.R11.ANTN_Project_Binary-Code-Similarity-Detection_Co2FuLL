"""Milestone 4, C3: FLOSS cache (SHA-256 of the file + options), string types,
size threshold."""
import json

import pytest

import config as pp_config
from conftest import sample
from recover_imports import recover_strings, recover_strings_floss_detailed

DOC = {"metadata": {"imagebase": 0x400000},
       "strings": {"decoded_strings": [{"string": "decoded one", "address": 0x404020,
                                        "address_type": "GLOBAL", "decoded_at": 0x401100,
                                        "decoding_routine": 0x401200}],
                   "stack_strings": [{"string": "stack one", "function": 0x401300,
                                      "program_counter": 0x401310, "frame_offset": 8,
                                      "stack_pointer": 0, "original_stack_pointer": 0}],
                   "tight_strings": []}}


@pytest.fixture
def fake_floss(monkeypatch, tmp_path):
    """A `floss` that logs its arguments and prints DOC."""
    log = tmp_path / "calls.log"
    doc = tmp_path / "doc.json"
    doc.write_text(json.dumps(DOC))
    fake = tmp_path / "floss"
    fake.write_text(f'#!/bin/sh\nif [ "$1" = --version ]; then echo "floss 9.9"; exit 0; fi\n'
                    f'echo "$@" >> {log}\ncat {doc}\n')
    fake.chmod(0o755)
    monkeypatch.setattr(pp_config, "FLOSS_BIN", str(fake))
    monkeypatch.setattr(pp_config, "FLOSS_CACHE_DIR", str(tmp_path / "cache"))
    return log


def _calls(log):
    return log.read_text().splitlines() if log.exists() else []


def test_cache_hit_by_hash(fake_floss, tmp_path):
    b = sample("test_hidden")
    first = recover_strings_floss_detailed(b)
    assert first["status"] == "ok" and first["cache"] == "stored"
    # a copy with another name: same SHA-256 -> same entry
    copy = tmp_path / "renamed.bin"
    copy.write_bytes(b.read_bytes())
    again = recover_strings_floss_detailed(copy)
    assert again["cache"] == "hit" and again["records"] == first["records"]
    assert again["elapsed_s"] == first["elapsed_s"] and "cache_load_s" in again
    assert len(_calls(fake_floss)) == 1
    other = recover_strings_floss_detailed(sample("test_hidden_pie"))   # other bytes
    assert other["cache"] == "stored" and len(_calls(fake_floss)) == 2


def test_cache_off_and_types_in_key(fake_floss):
    b = sample("test_hidden")
    recover_strings_floss_detailed(b)
    assert recover_strings_floss_detailed(b, cache=False)["cache"] == "off"
    only = recover_strings_floss_detailed(b, types=["decoded", "stack"])
    assert only["cache"] == "stored" and only["types"] == ["stack", "decoded"]
    calls = _calls(fake_floss)
    assert len(calls) == 3
    assert calls[0].startswith("--only stack tight decoded -j -q --")
    assert calls[2].startswith("--only stack decoded -j -q --")
    assert all("static" not in c for c in calls)


def test_failures_are_not_cached(monkeypatch, tmp_path):
    fake = tmp_path / "floss"
    fake.write_text("#!/bin/sh\necho boom >&2\nexit 1\n")
    fake.chmod(0o755)
    monkeypatch.setattr(pp_config, "FLOSS_BIN", str(fake))
    monkeypatch.setattr(pp_config, "FLOSS_CACHE_DIR", str(tmp_path / "cache"))
    for _ in range(2):
        rep = recover_strings_floss_detailed(sample("test_hidden"))
        assert rep["status"] == "error" and rep["cache"] is None
    assert not (tmp_path / "cache").exists()


def test_skipped_size(fake_floss, monkeypatch):
    monkeypatch.setattr(pp_config, "FLOSS_MAX_SIZE_MB", 0.001)
    rep = recover_strings_floss_detailed(sample("test_hidden"))
    assert rep["status"] == "skipped_size" and "FLOSS_MAX_SIZE_MB" in rep["error"]
    assert _calls(fake_floss) == []
    d = {}
    recover_strings(sample("test_hidden"), None, details=d, use_floss=True)
    assert d["floss_status"] == "skipped_size"


def test_no_types_is_disabled(fake_floss):
    assert recover_strings_floss_detailed(sample("test_hidden"), types=["static"])["status"] == "disabled"
    assert _calls(fake_floss) == []


def test_details_count_by_type(fake_floss):
    d = {}
    recover_strings(sample("test_hidden"), None, details=d, use_floss=True)
    assert d["floss_by_type"] == {"stack": 1, "tight": 0, "decoded": 1}
    assert d["floss_types"] == ["stack", "tight", "decoded"] and d["floss_cache"] == "stored"


@pytest.mark.slow
def test_real_floss_cache_and_types(monkeypatch, tmp_path):
    """Real FLOSS: a cache hit gives the same records, and `decoded` alone still
    finds the hidden globals of test_hidden."""
    monkeypatch.setattr(pp_config, "FLOSS_CACHE_DIR", str(tmp_path / "cache"))
    full = recover_strings_floss_detailed(sample("test_hidden"))
    if full["status"] == "missing":
        pytest.skip("floss not installed")
    hit = recover_strings_floss_detailed(sample("test_hidden"))
    assert hit["cache"] == "hit" and hit["records"] == full["records"]
    dec = recover_strings_floss_detailed(sample("test_hidden"), types=["decoded"])
    assert {r["value"] for r in dec["records"]} == \
        {r["value"] for r in full["records"] if r["source"] == "floss_decoded"}


def test_pe_is_unsupported_not_error(tmp_path):
    """A6 dropped: Qiling recovery is Linux ELF x86/x86-64 only; a PE gets
    `unsupported` (strings and imports), not `error`."""
    from run_pipeline import run_stage0
    rep = run_stage0(sample("test_ollvm.exe"), tmp_path, force=True, skip_ghidra=True,
                     use_floss=False, echo=lambda *_: None)
    assert rep["strings"]["dynamic_status"] == "unsupported"
    assert rep["imports"]["status"] == "unsupported"
    assert "Linux ELF x86/x86-64" in rep["strings"]["dynamic_error"]
    assert rep["status"] == "normalized"
