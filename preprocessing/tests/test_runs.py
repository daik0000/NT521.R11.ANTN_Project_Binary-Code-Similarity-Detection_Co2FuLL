"""Milestone 4, A4: several Qiling runs with different argv / stdin, merged.

Sample tests/samples/test_inputs.c decodes "debug channel enabled" only with
argv[1] == "--debug" (compared by hash) and "unlock" / "maintenance unlocked"
only when stdin starts with "unlock"; it echoes argv[1] and the stdin line,
which are input of the run and must be marked, not kept.
"""
import json

import pytest

from conftest import sample
from recover_imports import merge_runs, parse_run, stdin_lines

RUNS = ["", "--debug", {"stdin": "unlock please\n"}]
HIDDEN = {"debug channel enabled", "unlock", "maintenance unlocked"}
ECHOED = {"--debug", "unlock please"}


def test_parse_run():
    assert parse_run("") == {"argv": [], "stdin": None}
    assert parse_run("-e {self} 0x401000") == {"argv": ["-e", "{self}", "0x401000"], "stdin": None}
    assert parse_run(["--help"]) == {"argv": ["--help"], "stdin": None}
    assert parse_run({"argv": "--x 1", "stdin": "abc\n"}) == {"argv": ["--x", "1"], "stdin": b"abc\n"}


def test_parse_run_stdin_file(tmp_path):
    f = tmp_path / "in.txt"
    f.write_bytes(b"hello\n")
    assert parse_run({"stdin_file": str(f)}) == {"argv": [], "stdin": b"hello\n"}


def test_stdin_lines():
    assert stdin_lines(b"unlock please\r\n\n  \nsecond\n") == ["unlock please", "second"]
    assert stdin_lines(None) == []


def _rec(value, source="dynamic_heap", used_at=(), generated=None, **kw):
    r = {"kind": "str", "value": value, "source": source, "data_addr": None,
         "used_at": list(used_at), **kw}
    if generated:
        r["generated"] = {"reason": generated}
    return r


def test_merge_runs_dedupes_and_keeps_run_indices():
    run0 = [_rec("abcd", runtime_addr="0x1000"), _rec("img!", "dynamic_image", data_addr="0x4010"),
            _rec("argx", "dynamic_call_arg", ["0x1100"], api="puts", arg=0)]
    run1 = [_rec("abcd", runtime_addr="0x2000"), _rec("img!", "dynamic_image", data_addr="0x4010"),
            _rec("argx", "dynamic_call_arg", ["0x1200"], api="puts", arg=0)]
    out = merge_runs([run0, run1])
    by = {(r["source"], tuple(r["used_at"])): r for r in out}
    assert len(out) == 4                                    # heap / image merged, two call sites
    assert by[("dynamic_heap", ())]["runs"] == [0, 1]
    assert by[("dynamic_heap", ())]["runtime_addr"] == "0x1000"
    assert by[("dynamic_image", ())]["runs"] == [0, 1]
    assert by[("dynamic_call_arg", ("0x1100",))]["runs"] == [0]


def test_merge_runs_generated_only_if_every_run_marks_it():
    out = merge_runs([[_rec("--help text", generated="argv_env")], [_rec("--help text")]])
    assert "generated" not in out[0]                        # seen unmarked without the input
    out = merge_runs([[_rec("echo")], [_rec("echo", generated="argv_env")]])
    assert "generated" not in out[0]
    out = merge_runs([[], [_rec("--debug", generated="argv_env")]])
    assert out[0]["generated"] == {"reason": "argv_env"} and out[0]["runs"] == [1]


def test_merge_runs_imports_union_used_at_and_slots():
    imp = lambda used, slots: {"kind": "import", "value": "puts", "source": "call_target",  # noqa: E731
                               "data_addr": slots[0] if slots else None, "used_at": used,
                               "slots": slots}
    out = merge_runs([[imp(["0x10"], [])], [imp(["0x20"], ["0x4020"])]])
    assert len(out) == 1
    assert out[0]["used_at"] == ["0x10", "0x20"] and out[0]["slots"] == ["0x4020"]
    assert out[0]["data_addr"] == "0x4020" and out[0]["runs"] == [0, 1]


def _kept_marked(records):
    kept = {r["value"].strip("\r\n") for r in records if not r.get("generated")}
    marked = {r["value"].strip("\r\n") for r in records if r.get("generated")}
    return kept, marked


@pytest.mark.qiling
def test_one_run_sees_no_hidden_input_strings(rootfs):
    from recover_imports import recover_strings
    d = {}
    recover_strings(sample("test_inputs"), rootfs, use_floss=False, details=d)
    kept, _ = _kept_marked(d["records"])
    assert not kept & HIDDEN and len(d["runs"]) == 1


@pytest.mark.qiling
def test_runs_recover_input_dependent_strings(rootfs):
    from recover_imports import recover_strings
    d = {}
    recover_strings(sample("test_inputs"), rootfs, use_floss=False, details=d, runs=RUNS)
    assert [r["status"] for r in d["runs"]] == ["ok"] * 3 and d["dynamic_status"] == "ok"
    assert [r["stdin_bytes"] for r in d["runs"]] == [0, 0, 14]
    kept, marked = _kept_marked(d["records"])
    assert HIDDEN <= kept, kept
    assert ECHOED <= marked and not kept & ECHOED, (kept, marked)
    runs_of = {r["value"]: r["runs"] for r in d["records"] if r["value"] in HIDDEN}
    assert runs_of == {"debug channel enabled": [1], "unlock": [2], "maintenance unlocked": [2]}


@pytest.mark.qiling
def test_cli_runs_report(tmp_path, rootfs):
    from click.testing import CliRunner
    from run_pipeline import main
    stdin = tmp_path / "in.txt"
    stdin.write_text("unlock please\n")
    res = CliRunner().invoke(main, [str(sample("test_inputs")), "--force", "--skip-ghidra", "--no-floss",
                                    "--output-dir", str(tmp_path), "--run", "", "--run=--debug",
                                    "--stdin-file", str(stdin)])
    assert res.exit_code == 0, res.output
    rep = json.loads((tmp_path / "test_inputs" / "stage0_report.json").read_text())
    runs = rep["strings"]["runs"]
    assert [r["argv"] for r in runs] == [[], ["--debug"], []] and runs[2]["stdin_bytes"] == 14
    assert all(r["status"] == "ok" and r["elapsed_s"] is not None for r in runs)
    strings = set(json.loads((tmp_path / "test_inputs" / "recovered_strings.json").read_text()))
    assert HIDDEN - {"unlock"} <= strings            # "unlock" is only a call argument


@pytest.mark.ida
@pytest.mark.qiling
def test_context_runs_vs_clean(tmp_path, ida_path, rootfs):
    """test_inputs vs its -DCLEAN build: with the three runs every hidden string
    reaches its function and the echoed inputs add no noise; one run finds none."""
    from evaluate_context import ablation, run_pair
    many = run_pair(sample("test_inputs"), sample("test_inputs_clean"), tmp_path / "runs",
                    ida_path, runs=RUNS)
    one = run_pair(sample("test_inputs"), sample("test_inputs_clean"), tmp_path / "one", ida_path)
    for max_dist in (1, 99):
        on = ablation(many, max_dist)["B3 on, B4 on"]["totals"]
        off = ablation(one, max_dist)["B3 on, B4 on"]["totals"]
        assert on["recall_after"] == 1.0 and on["added_noise"] == 0, on
        assert off["recall_after"] < 1.0 and off["added_noise"] == 0, off
