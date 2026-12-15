"""opaque/: signatures are true facts, their branches are removed, look-alikes are kept."""
import itertools
import shutil
import subprocess
import textwrap
from types import SimpleNamespace

import numpy as np
import pytest

from binutil import capstone_for, load_binary
from cff_unflatten import build_cfg, unflatten_binary
from conftest import TESTS_DIR, sample
from detect import analyze_signals
from opaque import engine
from opaque.engine import Relation, Residue

EDGE = [0, 1, 2, 3, 5, 255, 46341, 65536, 0x7FFFFFFF, 0x80000000, 0xFFFFFFFF, 1 << 63, (1 << 64) - 1]


def _ids(s):
    return s.name


@pytest.mark.parametrize("sig", engine.expression_signatures(), ids=_ids)
@pytest.mark.parametrize("bits", [32, 64])
def test_signature_fact_holds(sig, bits):
    """Wrap-around arithmetic, all edge pairs + 200k random pairs."""
    rng = np.random.default_rng(7)
    pairs = np.array(list(itertools.product(EDGE, EDGE)), dtype=np.uint64)
    rand = rng.integers(0, (1 << 64) - 1, (200_000, 2), dtype=np.uint64, endpoint=True)
    m = np.uint64((1 << bits) - 1)
    x, y = np.concatenate([pairs, rand]).T & m
    with np.errstate(over="ignore"):
        if isinstance(sig, Residue):
            assert set(np.unique((sig.core(x) & m) % np.uint64(sig.modulus)).tolist()) <= sig.residues
        else:
            same = (sig.lhs(x, y) & m) == (sig.rhs(x, y) & m)
            assert same.all() if sig.holds == "==" else not same.any()


def test_every_file_is_loaded():
    assert {"ollvm", "generic", "tigress"} <= {s.tool for s in engine.signatures()}
    names = [s.name for s in engine.signatures()]
    assert len(names) == len(set(names))


# gcc -O0 uses shifts for `% 2`, -O1 folds some predicates itself but not all
@pytest.fixture(scope="module", params=[["-O0"], ["-O0", "-fno-pie", "-no-pie"], ["-O1"],
                                        ["-O0", "-m32"]], ids=" ".join)
def built(request, tmp_path_factory):
    if shutil.which("gcc") is None:
        pytest.skip("gcc not installed")
    d = tmp_path_factory.mktemp("opaque")
    src, out = TESTS_DIR / "samples" / "test_opaque.c", d / "in.bin"
    # -fwrapv: the facts are about wrapping arithmetic, not C's undefined overflow
    r = subprocess.run(["gcc", "-fwrapv", *request.param, "-o", str(out), str(src)],
                       capture_output=True, text=True)
    if r.returncode:
        pytest.skip(f"gcc {request.param}: {r.stderr.splitlines()[0]}")
    patched = d / "out.bin"
    rep = unflatten_binary(out, patched, simplify_sub=False)
    patched.chmod(0o755)
    return SimpleNamespace(flags=request.param, src=out, out=patched, rep=rep)


def _calls_bogus(path) -> dict:
    """{function: does a reachable block call bogus()?}"""
    info = load_binary(path)
    md = capstone_for(info)
    target, res = info.functions["bogus"][0], {}
    for name, (a, size) in info.functions.items():
        if not name.startswith(("op_", "real_")):
            continue
        blocks = build_cfg(md, info, a, a + size)
        res[name] = any(i.mnemonic in ("call", "jmp") and i.operands[0].type == 2
                        and i.operands[0].imm == target for b in blocks.values() for i in b.insns)
    return res


def test_bogus_branches_removed(built):
    before, after = _calls_bogus(built.src), _calls_bogus(built.out)
    ops = {n for n in before if n.startswith("op_")}
    if "-O0" in built.flags:
        assert all(before[n] for n in ops)
        assert {n for n in ops if after[n]} == set()
    else:
        assert sum(after[n] for n in ops) < sum(before[n] for n in ops) or not any(before.values())


def test_real_conditions_untouched(built):
    a, b = load_binary(built.src), load_binary(built.out)
    for name, (va, size) in a.functions.items():
        if name.startswith("real_") or name in ("main", "bogus"):
            assert a.read_va(va, size) == b.read_va(va, size), name


def test_same_behaviour(built):
    r = [subprocess.run([str(p)], capture_output=True, timeout=20) for p in (built.src, built.out)]
    assert r[0].stdout == r[1].stdout and r[0].returncode == r[1].returncode == 0
    assert b"BOGUS" not in r[0].stdout


def test_detect_reports_signatures(built):
    if "-O0" not in built.flags:
        pytest.skip("only -O0 keeps every predicate")
    rep = analyze_signals(built.src)
    assert rep["signals"]["bcf_pattern"]
    assert {"even_product_next", "mba_add_or_and"} <= set(rep["metrics"]["bcf_signatures"])


def test_clean_sample_has_no_hit(tmp_path):
    rep = unflatten_binary(sample("test_clean_O0"), tmp_path / "o.bin")
    assert rep["opaque_predicates"]["branches"] == [] and rep["opaque_predicates"]["errors"] == 0
    assert (tmp_path / "o.bin").read_bytes() == sample("test_clean_O0").read_bytes()


def test_new_signature_file_is_enough(tmp_path, monkeypatch):
    """Dropping a file into the signatures package registers it."""
    from opaque import signatures as pkg
    (tmp_path / "zz_mytool.py").write_text(textwrap.dedent('''
        from opaque.engine import Relation
        SIGNATURES = [Relation("zz", "mytool", "x ^ y == y ^ x", lambda x, y: x ^ y, lambda x, y: y ^ x)]
    '''))
    monkeypatch.setattr(pkg, "__path__", [*pkg.__path__, str(tmp_path)])
    engine.signatures.cache_clear()
    try:
        assert "zz" in {s.name for s in engine.signatures()}
    finally:
        engine.signatures.cache_clear()
