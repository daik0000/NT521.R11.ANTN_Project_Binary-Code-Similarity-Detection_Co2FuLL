"""Helpers shared by the Qiling scripts."""
from __future__ import annotations

import os
import shutil
import subprocess
import uuid
from contextlib import contextmanager
from pathlib import Path


def _strip_isa_note(path: Path) -> None:
    """Remove .note.gnu.property from the staged copy.

    Binaries built with -march=x86-64-v2/v3 carry a GNU-property note that lists
    the required x86 ISA level. glibc's start-up checks it against the CPU and
    aborts ("CPU ISA level is lower than required") when the CPU is lower --
    Qiling/Unicorn emulate a baseline x86-64 (v1), so every such binary dies in
    __libc_start_main before main() with UC_ERR_FETCH_UNMAPPED. The note only
    gates start-up, not the code (at -O0 the emitted instructions stay
    baseline-compatible), so dropping it on the throw-away emulation copy lets
    recovery run. The real artifact on disk is untouched; a binary that actually
    uses v3 instructions would still fault later, exactly as before (no
    regression). No-op if objcopy is missing or the note is absent."""
    try:
        tmp = path.with_suffix(path.suffix + ".noisa")
        subprocess.run(["objcopy", "--remove-section=.note.gnu.property", str(path), str(tmp)],
                       check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        os.replace(tmp, path)
    except Exception:
        pass  # objcopy unavailable / not an ELF with that note: emulate as-is


@contextmanager
def staged_in_rootfs(binary_path: str, rootfs: str):
    """Copy the binary into <rootfs>/tmp/qiling_stage/ for the duration of the run.

    Qiling resolves guest paths (e.g. /proc/self/exe, which UPX's stub opens)
    relative to the rootfs, so the emulated program must live inside it.
    """
    stage_dir = Path(rootfs) / "tmp" / "qiling_stage"
    stage_dir.mkdir(parents=True, exist_ok=True)
    staged = stage_dir / f"{uuid.uuid4().hex[:8]}_{Path(binary_path).name}"
    shutil.copy2(binary_path, staged)
    os.chmod(staged, 0o755)
    _strip_isa_note(staged)
    try:
        yield str(staged.resolve())
    finally:
        try:
            staged.unlink()
        except OSError:
            pass


def new_qiling(binary_path: str, rootfs: str, verbose: bool = False, argv_extra=None,
               capture_stdout: bool = False, stdin: bytes | None = None):
    """Create a Qiling instance. The guest's stdout/stderr are discarded unless
    `verbose`; with `capture_stdout` they go to `ql.os.stdout` (SimpleOutStream,
    read it back with `.read()`). stdin is `stdin` (default: empty, the program
    sees end of file at once), never the host's terminal."""
    from qiling import Qiling
    from qiling.const import QL_VERBOSE

    ql = Qiling([binary_path] + list(argv_extra or []), str(Path(rootfs).resolve()),
                verbose=QL_VERBOSE.DEFAULT if verbose else QL_VERBOSE.DISABLED,
                console=verbose)
    if capture_stdout or not verbose:
        # in-memory streams (NullOutStream lacks attributes some syscalls need)
        ql.os.stdout = _OutStream(1)
        if not verbose:
            ql.os.stderr = _OutStream(2)
    ql.os.stdin = _InStream(stdin or b"")
    _no_unix_sockets(ql)
    return ql


def _out_stream_class():
    from qiling.extensions import pipe

    class OutStream(pipe.SimpleOutStream):
        """SimpleOutStream that survives dup/dup2 and fcntl (BinKit gprof: dup(1),
        fcntl -> AttributeError, emulation stopped in its start-up). The duplicate
        shares the buffer, as a duplicated descriptor shares the open file."""
        def dup(self):
            return self

        def fcntl(self, cmd, arg=0):
            return 1 if cmd == 3 else 0           # F_GETFL: O_WRONLY; others: success
    return OutStream


def _OutStream(fd):
    return _out_stream_class()(fd)


def _InStream(content: bytes):
    """stdin holding `content` (A4: a run with a given input)."""
    from qiling.extensions import pipe

    class InStream(pipe.SimpleInStream):
        def dup(self):
            return self

        def fcntl(self, cmd, arg=0):
            return 0                              # F_GETFL: O_RDONLY; others: success

    s = InStream(0)
    if content:
        s.write(content)
    return s


def _no_unix_sockets(ql):
    """connect() to an AF_UNIX socket (nscd, D-Bus, ...) fails with ENOENT, as on a
    host without those services. Qiling would map the path into the rootfs and
    the host refuses it when that is longer than 108 bytes (BinKit a2ps:
    OSError "AF_UNIX path too long", emulation stopped in the libc start-up)."""
    from qiling.const import QL_INTERCEPT
    from qiling.os.posix.syscall.socket import ql_syscall_connect

    def connect(_ql, sockfd, addr, addrlen, *_rest):
        try:
            family = _ql.unpack16(_ql.mem.read(addr, 2))
        except Exception:
            family = None
        if family == 1:                                   # AF_UNIX
            return -2                                     # -ENOENT
        return ql_syscall_connect(_ql, sockfd, addr, addrlen)

    ql.os.set_syscall("connect", connect, QL_INTERCEPT.CALL)


def run_and_capture(binary_path: str, rootfs: str, argv_extra=None,
                    timeout_us: int = 30_000_000) -> bytes:
    """Run a program under Qiling and return what it printed on stdout."""
    with staged_in_rootfs(binary_path, rootfs) as staged:
        ql = new_qiling(staged, rootfs, argv_extra=argv_extra, capture_stdout=True)
        ql.run(timeout=timeout_us)
        return ql.os.stdout.read()


def image_layout(ql, binary_path: str, os_type: str = "linux"):
    """(load_base, img_lo, img_hi) of the emulated main image.

    `load_base` is what must be subtracted from a run-time address to get the
    link-time VA that IDA/Ghidra show (non-zero only for PIE ELF).
    """
    head = Path(binary_path).read_bytes()[:18]
    is_dyn = head[:4] == b"\x7fELF" and head[16] == 3          # e_type == ET_DYN (PIE)
    base = ql.loader.load_address if is_dyn and os_type != "windows" else 0
    lo = hi = None
    for start, end, _perm, _label, image in ql.mem.get_mapinfo():
        if image and Path(image).name == Path(binary_path).name:
            lo = start if lo is None else min(lo, start)
            hi = end if hi is None else max(hi, end)
    return base, lo, hi


def run_with_status(ql, timeout_us: int, os_type: str = "linux") -> dict:
    """ql.run() that tells *why* emulation stopped.

    Qiling returns normally when the time budget runs out, so "no exception"
    does not mean the program ran to completion. Watching for the exit call
    distinguishes the cases:
      ok         — the program exited
      timeout    — no exit and the time budget was used up (with or without
                   an exception)
      incomplete — no exit, stopped early without an exception
      error      — ql.run raised before the budget was used up
    Whatever was observed before stopping is kept by the callers.
    """
    import time
    from qiling.const import QL_INTERCEPT

    exited = []

    def on_exit(_ql, *_args):
        exited.append(True)

    if os_type == "windows":
        for api in ("ExitProcess", "exit", "_exit"):
            try:
                ql.os.set_api(api, on_exit, QL_INTERCEPT.ENTER)
            except Exception:
                pass
    else:
        ql.os.set_syscall("exit_group", on_exit, QL_INTERCEPT.ENTER)
        ql.os.set_syscall("exit", on_exit, QL_INTERCEPT.ENTER)

    t0 = time.monotonic()
    error = None
    try:
        ql.run(timeout=timeout_us)
    except Exception as exc:
        error = f"{type(exc).__name__}: {exc}"
    elapsed = time.monotonic() - t0
    out_of_time = elapsed * 1e6 >= timeout_us * 0.9
    if exited and not error:
        status = "ok"
    elif not exited and out_of_time:
        # Qiling may also *raise* when the budget stops unicorn mid-way (seen:
        # UcError FETCH_UNMAPPED with a 1 ms budget) -> still a timeout
        status = "timeout"
        error = (f"no exit after {elapsed:.2f}s (timeout {timeout_us / 1e6:g}s)"
                 + (f"; then {error}" if error else ""))
    elif error:
        status = "error"
    else:
        status = "incomplete"
        error = f"emulation stopped after {elapsed:.1f}s without the program exiting"
    return {"status": status, "error": error, "elapsed_s": round(elapsed, 2)}
