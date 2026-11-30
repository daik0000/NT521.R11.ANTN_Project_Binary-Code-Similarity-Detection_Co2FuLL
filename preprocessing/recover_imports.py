"""STEP 0.2b — Import & string recovery (design section 5.3).

Strings (two complementary sources, merged):
  * FLOSS  (`floss --no static -j`): stack / tight / decoded strings found by
    FLOSS's own function emulation (no OS context needed).
  * Qiling run-time scan: run the program to completion, then read the
    image's writable segments and the heap and keep every printable string
    that does not exist statically in the file. This catches in-place
    decryptors that FLOSS misses (e.g. OLLVM `-sobf`, which decrypts global
    strings at start-up).

Imports:
  * Qiling hooks on dlopen/dlsym (Linux) or LoadLibrary/GetProcAddress
    (Windows) — see qiling_scripts/hook_imports.py.

Anchor records (recovered_anchors.json) — one format for every source, so a
later step can attach each recovered value to the function(s) that use it:
  {"kind": "str" | "import", "value": "...", "source": "<where it came from>",
   "data_addr": "0x..." | null,   # where the value lives in the image (link-time VA)
   "used_at":  ["0x...", ...],    # instructions observed *using* it (link-time VA);
                                  # where it was produced (decoder call, ...) is
                                  # kept in separate source-specific fields
   ...source-specific fields}
  source: floss_decoded | floss_stack | floss_tight | dynamic_image | dynamic_heap
          | dynamic_call_arg | dlsym | GetProcAddress
  dynamic_call_arg (B3): an input string argument of a library call, read when
  the call executes; used_at = the call site, plus `api`, `arg`, `region`
  (stack | heap | image | other). Records of any dynamic source whose value is
  output of the program carry `generated` (B4: formatted | composed | stdout |
  argv_env);
  they are kept, the adapter decides.

Usage:
  python recover_imports.py <binary> [--rootfs DIR] [--os-type linux|windows]
"""
from __future__ import annotations

import json
import os
import shutil
import subprocess
from pathlib import Path

import config
from binutil import extract_strings, extract_strings_at, load_binary
from qiling_scripts.call_args import CallArgHooks, mark_generated
from qiling_scripts.common import image_layout, new_qiling, run_with_status, staged_in_rootfs
from qiling_scripts.hook_imports import (recover_dynamic_imports,  # noqa: F401 (design API)
                                         recover_dynamic_imports_detailed)

MIN_LEN = 4


# =============================================================================== anchors
def _hex(a):
    return None if a is None else f"{a:#x}"


def make_anchor(kind: str, value: str, source: str, data_addr: int | None = None,
                used_at=(), **extra) -> dict:
    """Common record for every recovered string / import (see module docstring)."""
    used = []
    for a in used_at:
        if a is not None and _hex(a) not in used:
            used.append(_hex(a))
    return {"kind": kind, "value": value, "source": source, "data_addr": _hex(data_addr),
            "used_at": used, **extra}


def _clean(s: str) -> str | None:
    """Anchor values keep the string exactly ("sum=%d\n"): IDA keeps the newline
    too, so stripping it would make the recovered anchor differ from the one a
    clean build has. Only the length check ignores surrounding newlines."""
    return s if len(s.strip("\r\n")) >= MIN_LEN else None


# =============================================================================== strings
FLOSS_KINDS = {"decoded_strings": "floss_decoded", "stack_strings": "floss_stack",
               "tight_strings": "floss_tight"}


def parse_floss_records(stdout: str, link_base: int | None = None) -> list:
    """FLOSS JSON (-j) -> anchor records that keep FLOSS's location info.

    used_at stays empty: FLOSS only says where a string was *produced*, not
    where it is used (test_hidden: msg2 is decoded in copy_secret, its copy is
    printed by main). The location fields are kept as-is for the adapter:
    decoded: data_addr = `address` (GLOBAL only; STACK/HEAP addresses are
             emulator addresses), `decoded_at` (the call of the decoder),
             `decoding_routine`, `address_type`.
    stack/tight: `function`, `program_counter` (where FLOSS extracted it).

    FLOSS (vivisect) maps PIE images at its own base (`metadata.imagebase`,
    e.g. 0x2000000); passing the link-time `link_base` converts back.
    Raises ValueError when stdout is not FLOSS JSON.
    """
    try:
        doc = json.loads(stdout)
    except json.JSONDecodeError as exc:
        raise ValueError(f"FLOSS output is not JSON: {exc}") from None
    floss_base = doc.get("metadata", {}).get("imagebase")
    delta = floss_base - link_base if floss_base is not None and link_base is not None else 0

    def link(a):
        return None if a is None else a - delta

    out = []
    for kind, source in FLOSS_KINDS.items():
        for item in doc.get("strings", {}).get(kind, []):
            value = _clean(item.get("string", ""))
            if value is None:
                continue
            if kind == "decoded_strings":
                glob = item.get("address_type") == "GLOBAL"
                out.append(make_anchor("str", value, source,
                                       link(item.get("address")) if glob else None, [],
                                       address_type=item.get("address_type"),
                                       decoded_at=_hex(link(item.get("decoded_at"))),
                                       decoding_routine=_hex(link(item.get("decoding_routine")))))
            else:
                out.append(make_anchor("str", value, source, None, [],
                                       function=_hex(link(item.get("function"))),
                                       program_counter=_hex(link(item.get("program_counter")))))
    return out


def parse_floss_output(stdout: str) -> list:
    """Parse FLOSS JSON (-j) output into a flat, de-duplicated list."""
    try:
        records = parse_floss_records(stdout)
    except ValueError:
        # plain-text fallback: one string per line, skip FLOSS banners
        return [ln.strip() for ln in stdout.splitlines()
                if ln.strip() and not ln.startswith(("FLOSS", "+", "|", "─", "INFO"))]
    return list(dict.fromkeys(r["value"] for r in records))


def _limit_floss_memory():
    """preexec_fn: cap FLOSS's address space (config.FLOSS_MAX_MEM_GB).

    FLOSS emulates every function; on large OLLVM binaries (BinKit binutils -O0) one
    run grew to 54 GB and the kernel OOM killer took down the whole desktop session
    with it. Past the cap FLOSS fails on its own and we fall back to no FLOSS strings.
    """
    import resource
    cap = int(config.FLOSS_MAX_MEM_GB * 1024 ** 3)
    resource.setrlimit(resource.RLIMIT_AS, (cap, cap))


def recover_strings_floss_detailed(binary_path, timeout: int | None = None) -> dict:
    """Run FLOSS; {"status", "error", "records", "elapsed_s"}.

    status: ok | missing (not installed) | timeout | error (non-zero exit —
    including hitting FLOSS_MAX_MEM_GB — or unparsable output). Only "ok" means
    an empty `records` really is "no hidden strings".
    """
    import time
    t0 = time.time()
    rep = {"status": "ok", "error": None, "records": [], "elapsed_s": 0.0}
    if shutil.which(config.FLOSS_BIN) is None:
        rep.update(status="missing", error=f"{config.FLOSS_BIN!r} not on PATH")
        return rep
    timeout = timeout or config.FLOSS_TIMEOUT
    try:
        r = subprocess.run([config.FLOSS_BIN, "--no", "static", "-j", "-q", "--", str(binary_path)],
                           capture_output=True, text=True, timeout=timeout,
                           preexec_fn=_limit_floss_memory if os.name == "posix" else None)
    except subprocess.TimeoutExpired:
        rep.update(status="timeout", error=f"FLOSS_TIMEOUT={timeout}s exceeded")
    except OSError as exc:
        rep.update(status="error", error=f"{type(exc).__name__}: {exc}")
    else:
        if r.returncode != 0:
            tail = " | ".join(r.stderr.strip().splitlines()[-3:])
            hint = " (MemoryError: FLOSS_MAX_MEM_GB reached?)" if "MemoryError" in r.stderr else ""
            rep.update(status="error", error=f"exit code {r.returncode}{hint}: {tail}"[:1000])
        else:
            try:
                rep["records"] = parse_floss_records(r.stdout, load_binary(binary_path).image_base)
            except ValueError as exc:
                rep.update(status="error", error=str(exc)[:1000])
    rep["elapsed_s"] = round(time.time() - t0, 2)
    return rep


def recover_strings_floss(binary_path, timeout: int | None = None) -> list:
    """Run FLOSS and return its non-static strings (design API)."""
    recs = recover_strings_floss_detailed(binary_path, timeout)["records"]
    return list(dict.fromkeys(r["value"] for r in recs))


STRONG_LEFTOVER = {"tcache_tail", "tcache_header"}   # left out of recovered_strings.json


def flat_strings(records: list) -> list:
    """Values for recovered_strings.json (format unchanged: newlines at both ends
    stripped): every record except strong leftovers."""
    return list(dict.fromkeys(
        r["value"].strip("\r\n") for r in records
        if (r.get("suspect_leftover") or {}).get("reason") not in STRONG_LEFTOVER))


def buffer_leftover(s: str, every, ptr_size: int = 8, addr: int | None = None) -> dict | None:
    """Is heap string `s` (at run-time address `addr`) probably a fragment of a
    freed / reused buffer?

    Returns None, or {"reason", "of"} naming the longer string it came from.
    The string is only *marked*; the caller decides whether to drop it.

    tcache_tail (strong) — all of:
      * free() (glibc >= 2.26 tcache, random key since 2.34) overwrites the
        first two pointer-sized words of a chunk: `next`, then `tcache_key`,
        and leaves the rest. So `s` ends with exactly orig[2*ptr:] of a longer
        recovered `orig` ("secret message decoded" -> "ecoded");
      * at most `ptr_size` junk characters in front: `next` is a pointer whose
        high bytes are 0, so a printable run can only start inside the key
        ("&ecoded", "Oecoded", up to 8 random key bytes);
      * the chunk data start implied by that cut (addr + junk - 2*ptr) is
        aligned like a malloc result (2*ptr = 16 bytes on 64-bit).
      Strings that merely share an ending ("Error: module A failed to open
      file" / "... module B ...", "/tmp/config.json" /
      "/usr/local/share/config.json") fail the junk length or the alignment.
      Without `addr` this case is never reported.
    tail_of (weak): `s` is a proper suffix of a longer recovered string at any
        offset (partially overwritten buffer). Often legitimate too
        ("password" / "Enter password"), so callers should keep it.
    """
    header = 2 * ptr_size
    if addr is not None:
        for orig in every:
            if len(orig) <= header or orig == s:
                continue
            rest = orig[header:]
            junk = len(s) - len(rest)
            if (len(rest) >= MIN_LEN and s.endswith(rest) and 0 <= junk <= ptr_size
                    and (addr + junk - header) % header == 0):
                return {"reason": "tcache_tail", "of": orig}
    for orig in every:
        if len(orig) > len(s) and orig.endswith(s):
            return {"reason": "tail_of", "of": orig}
    return None


def mark_tcache_headers(heap: list, ptr_size: int = 8) -> list:
    """[(addr, s, leftover)] -> same, with strings lying entirely inside the
    chunk header (next pointer + random tcache_key) of a `tcache_tail` marked
    as {"reason": "tcache_header"}: the random key bytes alone sometimes form a
    printable run (".w#(4" right before "ecoded")."""
    header = 2 * ptr_size
    spans = []
    for addr, s, lo in heap:
        if lo and lo["reason"] == "tcache_tail":
            data = addr + len(s) - (len(lo["of"]) - header) - header   # chunk data start
            spans.append((data, data + header, lo["of"]))
    out = []
    for addr, s, lo in heap:
        if lo is None:
            for start, end, of in spans:
                if start <= addr and addr + len(s) <= end:
                    lo = {"reason": "tcache_header", "of": of}
                    break
        out.append((addr, s, lo))
    return out


def recover_strings_dynamic(binary_path, rootfs: str, timeout_us: int | None = None,
                            call_args: bool = True, argv: list | None = None) -> dict:
    """Emulate the program and harvest strings that only exist at run time.

    call_args (B3): also hook the calls to library APIs and keep their input
    strings (source dynamic_call_arg, see qiling_scripts/call_args.py). The
    hooks run in any case: they also tell which strings are output of the
    program (`generated`, B4).
    argv: arguments for the program; "{self}" becomes the guest path of the
    program itself (an input file that is always there)."""
    timeout_us = timeout_us or config.QILING_TIMEOUT_US
    file_bytes = Path(binary_path).read_bytes()
    # same splitting as the run-time scan below (newlines kept), plus the
    # classic one, so a static multi-line string is not taken for a new one
    static = set(extract_strings(file_bytes, MIN_LEN)) | {
        v.strip("\r\n") for _, v in extract_strings_at(file_bytes, MIN_LEN, newlines=True)}
    with staged_in_rootfs(str(binary_path), rootfs) as staged:
        from qiling.const import QL_INTERCEPT
        guest_self = "/" + Path(staged).relative_to(Path(rootfs).resolve()).as_posix()
        ql = new_qiling(staged, rootfs,
                        argv_extra=[a.replace("{self}", guest_self) for a in argv or []])
        stdout_chunks: list = []

        def on_write(_ql, fd, buf, count, *_rest):
            if fd in (1, 2) and 0 < count < 1 << 16:
                try:
                    stdout_chunks.append(bytes(_ql.mem.read(buf, count)))
                except Exception:
                    pass

        ql.os.set_syscall("write", on_write, QL_INTERCEPT.ENTER)
        base, lo, hi = image_layout(ql, staged)
        hooks = CallArgHooks(load_binary(binary_path), rootfs, static, base, lo, hi)
        hooks.install(ql)
        run = run_with_status(ql, timeout_us)
        argv_env = list(ql.argv or []) + [Path(a).name for a in ql.argv or []] + \
            [f"{k}={v}" for k, v in (ql.env or {}).items()] + \
            [str(v) for v in (ql.env or {}).values()] + hooks.host_names + \
            [staged, str(Path(rootfs).resolve())]           # what /proc/self/exe shows
        ptr_size = ql.arch.pointersize
        image_name = Path(staged).name
        # (runtime address, string); image = decrypted in place in .data/.bss (high
        # confidence), heap = decrypted copies, but also stdio buffers/fragments
        from_image: list = []
        from_heap: list = []
        for start, end, perm, label, image in ql.mem.get_mapinfo():
            writable = "w" in perm if isinstance(perm, str) else bool(perm & 2)
            in_image = bool(image) and Path(image).name == image_name
            in_heap = "brk" in label or "heap" in label
            if not writable or not (in_image or in_heap) or end - start > 64 << 20:
                continue
            try:
                blob = bytes(ql.mem.read(start, end - start))
            except Exception:
                continue
            bucket = from_image if in_image else from_heap
            # image globals are NUL-terminated C strings: keep their newlines
            # ("sum=%d\n"); the heap holds stdio buffers with many lines -> split
            for off, raw in extract_strings_at(blob, MIN_LEN, newlines=in_image):
                if raw.strip("\r\n") not in static:
                    bucket.append((start + off, raw))

    image_values = {s for _, s in from_image}
    every = image_values | {s for _, s in from_heap}
    # fragments of freed buffers are marked, not dropped (see buffer_leftover)
    heap_kept = [(a, s, buffer_leftover(s, every, ptr_size, a)) for a, s in from_heap
                 if s not in image_values]
    heap_kept = mark_tcache_headers(heap_kept, ptr_size)

    records, seen = [], set()
    for addr, s in from_image:
        if (s, addr) not in seen:
            seen.add((s, addr))
            # data_addr: start of the printable run we scanned; the program may
            # reference it at a slightly different offset -> match by range later
            records.append(make_anchor("str", s, "dynamic_image", addr - base,
                                       size=len(s)))
    for addr, s, leftover in heap_kept:
        if (s, addr) not in seen:
            seen.add((s, addr))
            records.append(make_anchor("str", s, "dynamic_heap", None, runtime_addr=_hex(addr),
                                       suspect_leftover=leftover))
    if call_args:
        records += hooks.records(make_anchor)
    stdout = b"".join(stdout_chunks).decode("latin-1", errors="replace")
    # output of the program is marked (`generated`), not dropped (B4)
    generated = mark_generated(records, hooks.produced, stdout.splitlines(), argv_env,
                               hooks.input_values(), static)
    # the flat list (recovered_strings.json) leaves out only the strong cases;
    # weak `tail_of` strings stay — they are often real strings
    found = flat_strings([r for r in records if r["source"] != "dynamic_call_arg"])
    return {"strings": found, "records": records, "load_base": _hex(base),
            "stdout": stdout.splitlines(), "status": run["status"], "error": run["error"],
            "elapsed_s": run["elapsed_s"],
            "call_args": {"enabled": call_args, "call_sites_hooked": len(hooks.sites),
                          "api_calls_seen": hooks.hits, "records": len(hooks.calls),
                          "generated": len(generated)}}


def recover_strings(binary_path, rootfs: str | None = None, use_floss: bool = True,
                    use_dynamic: bool = True, details: dict | None = None,
                    call_args: bool = True, argv: list | None = None) -> list:
    """Merged FLOSS + run-time strings (order: FLOSS first).

    `details` receives, per source, the values, the anchor records
    (details["records"]) and a status: details["floss_status"] /
    details["dynamic_status"] in ok | missing | timeout | incomplete | error | disabled.
    """
    details = details if details is not None else {}
    records: list = []
    if use_floss:
        fl = recover_strings_floss_detailed(binary_path)
        details["floss"] = list(dict.fromkeys(r["value"] for r in fl["records"]))
        details["floss_status"], details["floss_error"] = fl["status"], fl["error"]
        details["floss_elapsed_s"] = fl["elapsed_s"]
        records += fl["records"]
    else:
        details["floss_status"] = "disabled"
    if use_dynamic and rootfs:
        try:
            dyn = recover_strings_dynamic(binary_path, rootfs, call_args=call_args, argv=argv)
        except Exception as exc:         # Qiling could not even load the binary
            dyn = {"strings": [], "records": [], "stdout": [], "status": "error",
                   "error": f"{type(exc).__name__}: {exc}"}
        details["dynamic"] = dyn["strings"]
        details["stdout"] = dyn["stdout"]
        details["dynamic_error"] = dyn["error"]
        # error / timeout still leave what was decrypted so far in the records
        details["dynamic_status"] = dyn["status"]
        details["dynamic_elapsed_s"] = dyn.get("elapsed_s")
        details["call_args"] = dyn.get("call_args")
        records += dyn["records"]
    else:
        details["dynamic_status"] = "disabled"
    details["records"] = records
    return flat_strings(records)


# =============================================================================== imports
def import_anchors(records: list, os_type: str = "linux") -> list:
    """hook_imports records -> anchor records (kind "import").

    data_addr = first pointer slot, `slots` keeps all of them; used_at = call
    sites observed at run time (only the paths that actually executed).
    """
    source = "GetProcAddress" if os_type == "windows" else "dlsym"
    out = []
    for r in records:
        slots = [int(x, 16) for x in r.get("slots", [])]
        out.append(make_anchor("import", r["api"], source, slots[0] if slots else None,
                               [int(x, 16) for x in r.get("call_sites", [])],
                               library=r.get("library", ""),
                               slots=[_hex(x) for x in slots],
                               resolver_call_site=r.get("resolver_call_site"),
                               resolved_value=r.get("resolved_value")))
    return out


def recover_imports(binary_path, rootfs: str, os_type: str = "linux",
                    details: dict | None = None) -> dict:
    """{"0x<addr>": "api"} for every recovered pointer slot / call site.

    `details` also gets details["anchors"] (see import_anchors).
    """
    det = recover_dynamic_imports_detailed(str(binary_path), rootfs, os_type,
                                           timeout_us=config.QILING_TIMEOUT_US)
    if details is not None:
        details.update(det)
        details["anchors"] = import_anchors(det["records"], os_type)
    return det["imports"]


if __name__ == "__main__":
    import argparse

    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("binary")
    ap.add_argument("--rootfs", default=None)
    ap.add_argument("--os-type", default=None)
    ap.add_argument("--no-floss", action="store_true")
    ap.add_argument("--no-call-args", action="store_true")
    a = ap.parse_args()
    info = load_binary(a.binary)
    os_type = a.os_type or info.os_type
    rootfs = a.rootfs or config.default_rootfs(os_type, info.arch)
    sdet: dict = {}
    strings = recover_strings(a.binary, rootfs, use_floss=not a.no_floss, details=sdet,
                              call_args=not a.no_call_args)
    idet: dict = {}
    imports = recover_imports(a.binary, rootfs, os_type, idet)
    print(json.dumps({"strings": strings, "imports": imports,
                      "libraries": idet.get("libraries"),
                      "floss_status": sdet.get("floss_status"),
                      "anchors": sdet.get("records", []) + idet.get("anchors", [])}, indent=2))
