"""Shared fixtures for the stage-0 preprocessing tests.

Test binaries are produced by tests/build_samples.sh (OLLVM docker image +
UPX). Tests needing Qiling / Ghidra / FLOSS / UPX are skipped when the tool
is unavailable.

Markers:
  qiling  — emulation (≈5–30 s each)
  ghidra  — Ghidra headless (≈15 s per test binary, mostly JVM start-up)
  slow    — FLOSS / full pipeline
  ida     — IDA Pro headless (IDA_PATH=/path/to/idat), ≈5 s per database
Run fast tests only:  pytest -m "not ghidra and not slow"
"""
from __future__ import annotations

import shutil
import sys
from pathlib import Path

import pytest

TESTS_DIR = Path(__file__).resolve().parent
PREPROC_DIR = TESTS_DIR.parent
BIN_DIR = TESTS_DIR / "bin"
sys.path.insert(0, str(PREPROC_DIR))

import config as pp_config  # noqa: E402

# literals of test_subject.c — what "readable strings" means in the evaluation
SUBJECT_LITERALS = [
    "Hello, %s!", "sum=%d, product=%d", "classify: negative value", "classify: even value",
    "classify: odd value", "binary code similarity detection", "result=%d class=%d msg=%s",
    "BinKit",
]
HIDDEN_APIS = {"puts", "malloc", "free", "strlen", "memset", "strcpy", "snprintf"}
HIDDEN_STRINGS = ["Hello, hidden world!", "secret message decoded", "value=%d"]
FLATTENED_FUNCS = {"greet", "classify", "duplicate_message"}


def pytest_configure(config):
    for m in ("qiling", "ghidra", "slow", "ida"):
        config.addinivalue_line("markers", f"{m}: see tests/conftest.py")


def sample(name: str) -> Path:
    p = BIN_DIR / name
    if not p.exists():
        pytest.skip(f"{p} missing — run: bash tests/build_samples.sh")
    return p


@pytest.fixture(scope="session")
def rootfs() -> str:
    r = pp_config.default_rootfs("linux", "x86_64")
    if not (Path(r) / "lib" / "x86_64-linux-gnu" / "libc.so.6").exists() and \
            not (Path(r) / "lib" / "libc.so.6").exists():
        pytest.skip("Qiling rootfs not installed — run setup.sh")
    try:
        import qiling  # noqa: F401
    except ImportError:
        pytest.skip("qiling not installed")
    return r


@pytest.fixture(scope="session")
def ghidra_home() -> str:
    home = pp_config.GHIDRA_HOME
    if not home or not (Path(home) / "support" / "analyzeHeadless").exists():
        pytest.skip("Ghidra not installed (GHIDRA_HOME)")
    if shutil.which("java") is None:
        pytest.skip("java not on PATH")
    return home


@pytest.fixture(scope="session")
def upx_bin() -> str:
    if shutil.which(pp_config.UPX_BIN) is None:
        pytest.skip("upx not installed")
    return pp_config.UPX_BIN


@pytest.fixture(scope="session")
def work_dir(tmp_path_factory) -> Path:
    return tmp_path_factory.mktemp("stage0")


@pytest.fixture(scope="session")
def co2full_dbs() -> Path:
    """Co2FuLL's DBs/libc_functions.json + useless_functions.json (part of the
    Co2FuLL dataset download, git-ignored): needed by ContextGener and libc_db_filter."""
    dbs = PREPROC_DIR.parent / "DBs"
    missing = [f for f in ("libc_functions.json", "useless_functions.json") if not (dbs / f).is_file()]
    if missing:
        pytest.skip(f"Co2FuLL {dbs}/{{{','.join(missing)}}} missing — download the Co2FuLL "
                    f"dataset (see the repo README)")
    return dbs


@pytest.fixture(scope="session")
def co2full(co2full_dbs) -> Path:
    """Co2FuLL's real ContextGener (core/context.py) is importable: needs DBs/ and the
    `cptools` package, which the stage 0 venv only has if `pip install cptools`."""
    try:
        import cptools  # noqa: F401
    except ImportError as e:
        pytest.skip(f"Co2FuLL dependency `cptools` not importable ({e}) — pip install cptools")
    return co2full_dbs


@pytest.fixture(scope="session")
def ida_path() -> str:
    from augment_dg import ida_bin
    ida = ida_bin()
    if not ida or not Path(ida).exists():
        pytest.skip("IDA not found — export IDA_PATH=/path/to/idat")
    return ida


@pytest.fixture(scope="session")
def floss_bin() -> str:
    """The real FLOSS (config.FLOSS_BIN): it lives in the stage 0 venv's bin/, which
    is on PATH only when the venv is activated."""
    path = shutil.which(pp_config.FLOSS_BIN)
    if path is None:
        pytest.skip(f"floss ({pp_config.FLOSS_BIN}) not on PATH — activate the stage 0 venv "
                    "(source ~/venvs/co2full_preproc/bin/activate) or export FLOSS_BIN")
    return path


@pytest.fixture(autouse=True, scope="session")
def _floss_cache_per_session(tmp_path_factory):
    """C3: FLOSS results are cached by file hash; tests use a fresh cache (a fake
    `floss` in one test must not feed another)."""
    old = pp_config.FLOSS_CACHE_DIR
    pp_config.FLOSS_CACHE_DIR = str(tmp_path_factory.mktemp("floss_cache"))
    yield
    pp_config.FLOSS_CACHE_DIR = old
