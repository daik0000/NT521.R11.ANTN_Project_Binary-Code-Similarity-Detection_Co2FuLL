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
          | dynamic_call_arg | dlsym | GetProcAddress | call_target
  dynamic_call_arg (B3): an input string argument of a library call, read when
  the call executes; used_at = the call site, plus `api`, `arg`, `region`
  (stack | heap | image | other). Records of any dynamic source whose value is
  output of the program carry `generated` (B4: formatted | composed | stdout |
  argv_env);
  they are kept, the adapter decides.
  call_target (A3, kind import): a library function the program called through
  a pointer without a static import (API hashing, ...); used_at = call sites,
  `slots` = pointer cells in the image for call [mem].
  runs (A4): indices of the runs that saw the record (recover_strings(runs=...)).
  static_duplicate (B2, dynamic_image): on bytes changed after the entry point
  although the text is also a static string of the file.

Usage:
  python recover_imports.py <binary> [--rootfs DIR] [--os-type linux|windows]
"""
from __future__ import annotations

import functools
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


FLOSS_TYPE_NAMES = ("stack", "tight", "decoded")


@functools.lru_cache(maxsize=None)
def _floss_version(floss_bin: str) -> str:
    """Part of the cache key: another FLOSS may find other strings."""
    import re
    try:
        r = subprocess.run([floss_bin, "--version"], capture_output=True, text=True, timeout=60)
        v = (r.stdout or r.stderr).strip().split()[-1]
    except Exception:
        v = "unknown"
    return re.sub(r"[^A-Za-z0-9.+-]", "_", v)[:40]


def recover_strings_floss_detailed(binary_path, timeout: int | None = None,
                                   types=None, cache: bool = True) -> dict:
    """Run FLOSS; {"status", "error", "records", "elapsed_s", "types", "cache"}.

    status: ok | missing (not installed) | timeout | error (non-zero exit —
    including hitting FLOSS_MAX_MEM_GB — or unparsable output) | skipped_size
    (file larger than FLOSS_MAX_SIZE_MB). Only "ok" means an empty `records`
    really is "no hidden strings".
    C3: `types` (default config.FLOSS_TYPES) are the string types asked for
    (`floss --only ...`); an ok result is cached in config.FLOSS_CACHE_DIR under
    the SHA-256 of the file and the options (FLOSS version, types), `cache` =
    "hit" | "stored" | "off" | None; elapsed_s of a hit is FLOSS's original time,
    `cache_load_s` the time to load it.
    """
    import hashlib
    import time
    t0 = time.time()
    types = tuple(t for t in FLOSS_TYPE_NAMES if t in (types or config.FLOSS_TYPES))
    rep = {"status": "ok", "error": None, "records": [], "elapsed_s": 0.0,
           "types": list(types), "cache": None}
    if not types:
        rep.update(status="disabled")
        return rep
    if shutil.which(config.FLOSS_BIN) is None:
        rep.update(status="missing", error=f"{config.FLOSS_BIN!r} not on PATH")
        return rep
    size = Path(binary_path).stat().st_size
    if size > config.FLOSS_MAX_SIZE_MB * 1024 * 1024:
        rep.update(status="skipped_size",
                   error=f"{size / 1048576:.1f} MB > FLOSS_MAX_SIZE_MB={config.FLOSS_MAX_SIZE_MB:g}")
        return rep
    cache_file = None
    if cache and config.FLOSS_CACHE_DIR:
        digest = hashlib.sha256(Path(binary_path).read_bytes()).hexdigest()
        cache_file = Path(config.FLOSS_CACHE_DIR) / \
            f"{digest}_{_floss_version(config.FLOSS_BIN)}_{'-'.join(types)}.json"
        if cache_file.exists():
            try:
                hit = json.loads(cache_file.read_text())
                rep["records"] = parse_floss_records(hit["stdout"], load_binary(binary_path).image_base)
                rep.update(elapsed_s=hit["elapsed_s"], cache="hit",
                           cache_load_s=round(time.time() - t0, 2))
                return rep
            except (ValueError, KeyError, OSError):
                pass                                    # unreadable entry: run again
    else:
        rep["cache"] = "off"
    timeout = timeout or config.FLOSS_TIMEOUT
    stdout = None
    try:
        r = subprocess.run([config.FLOSS_BIN, "--only", *types, "-j", "-q", "--", str(binary_path)],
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
                stdout = r.stdout
            except ValueError as exc:
                rep.update(status="error", error=str(exc)[:1000])
    rep["elapsed_s"] = round(time.time() - t0, 2)
    if cache_file is not None and stdout is not None:   # only complete results
        try:
            cache_file.parent.mkdir(parents=True, exist_ok=True)
            tmp = cache_file.with_suffix(f".{os.getpid()}.tmp")
            tmp.write_text(json.dumps({"stdout": stdout, "elapsed_s": rep["elapsed_s"],
                                       "binary": str(binary_path), "types": list(types)}))
            tmp.replace(cache_file)
            rep["cache"] = "stored"
        except OSError:
            pass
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


def stdin_lines(stdin: bytes | None) -> list:
    """The non-empty lines of a run's stdin (fgets / getline read them whole)."""
    text = (stdin or b"").decode("latin-1")
    return [t for t in (x.strip("\r\n") for x in text.splitlines()) if t.strip()]


def _mapped_library_names(ql) -> list:
    """File names of the shared objects mapped in the emulated process ("libc.so.6"):
    a program that walks the loaded objects passes their paths around."""
    names = set()
    for _s, _e, _p, label, image in ql.mem.get_mapinfo():
        n = Path(image).name if image else label.replace("[mmap]", "").strip()
        if ".so" in n and not n.startswith("["):
            names.add(n)
    return sorted(names)


def _writable_image(ql, image_name: str):
    for start, end, perm, _label, image in ql.mem.get_mapinfo():
        writable = "w" in perm if isinstance(perm, str) else bool(perm & 2)
        if writable and image and Path(image).name == image_name and end - start <= 64 << 20:
            yield start, end


def _pointer_bytes(ql, blob: bytes, start: int, off: int, n: int) -> bool:
    """The string lies inside one aligned pointer-sized word whose value is a
    mapped address: printable bytes of a pointer (PIE addresses 0x5555... read
    "UUUU"), on the heap or in the image. Only with image_diff (B2)."""
    size = ql.arch.pointersize
    w = (start + off) // size * size
    if (start + off + n - 1) // size * size != w or w - start + size > len(blob):
        return False
    value = int.from_bytes(blob[w - start:w - start + size], "little")
    # also a tcache `next` pointer, mangled by glibc's safe-linking (>= 2.32):
    # stored as next ^ (its own address >> 12); next == NULL leaves the key itself
    if value and value == w >> 12:
        return True
    for v in (value, value ^ (w >> 12)):
        try:
            if v >= 0x10000 and ql.mem.is_mapped(v, 1):
                return True
        except Exception:
            pass
    return False


def _snapshot_at_entry(ql, image_name: str, out: dict) -> None:
    """B2: copy the image's writable segments into `out` ({start: bytes}) when the
    program's own entry point runs: ld.so has relocated them by then (the PIE
    pointers whose high bytes read "UUUU" are already there), and no code of
    the program — constructors included — has run yet."""
    entry = getattr(ql.loader, "elf_entry", None)
    if not entry:
        return
    state = {}

    def on_entry(_ql):
        if out:
            return
        for start, end in _writable_image(_ql, image_name):
            try:
                out[start] = bytes(_ql.mem.read(start, end - start))
            except Exception:
                pass
        try:
            state["h"].remove()
        except Exception:
            pass

    state["h"] = ql.hook_address(on_entry, entry)


def static_facts(binary_path) -> dict:
    """What every run of one binary needs from the file: parsed headers, static
    strings, call sites (computed once for all the runs, A4)."""
    from qiling_scripts.call_args import call_sites
    file_bytes = Path(binary_path).read_bytes()
    info = load_binary(binary_path)
    # same splitting as the run-time scan (newlines kept), plus the classic one,
    # so a static multi-line string is not taken for a new one
    static = set(extract_strings(file_bytes, MIN_LEN)) | {
        v.strip("\r\n") for _, v in extract_strings_at(file_bytes, MIN_LEN, newlines=True)}
    # B2 keeps a changed-bytes string that duplicates a static *data* string; one
    # that is only found in code is the file itself read as input (`as <self>`)
    data_only = bytearray(file_bytes)
    for sec in info.exec_sections():
        data_only[sec.offset:sec.offset + sec.size] = bytes(sec.size)
    static_data = set(extract_strings(bytes(data_only), MIN_LEN)) | {
        v.strip("\r\n") for _, v in extract_strings_at(bytes(data_only), MIN_LEN, newlines=True)}
    return {"info": info, "static": static, "static_data": static_data,
            "sites": call_sites(info) if info.arch in ("x86", "x86_64") else []}


def recover_strings_dynamic(binary_path, rootfs: str, timeout_us: int | None = None,
                            call_args: bool = True, argv: list | None = None,
                            call_targets: bool = True, stdin: bytes | None = None,
                            facts: dict | None = None, image_diff: bool = True) -> dict:
    """Emulate the program and harvest strings that only exist at run time.

    call_args (B3): also hook the calls to library APIs and keep their input
    strings (source dynamic_call_arg, see qiling_scripts/call_args.py). The
    hooks run in any case: they also tell which strings are output of the
    program (`generated`, B4).
    argv: arguments for the program; "{self}" becomes the guest path of the
    program itself (an input file that is always there).
    stdin: content of the program's standard input (default: empty). argv and
    the stdin lines are input of this run: a value containing them is marked
    `argv_env` (the program echoing its input), see mark_generated.
    call_targets (A3): library functions reached by indirect calls without a
    static import (API hashing, ...) -> "import_records" (source call_target).
    image_diff (B2): snapshot the image's writable segments when the program
    reaches its entry point (after the loader has relocated them) and keep, at
    exit, only the strings on bytes that changed — also when their content is
    a static string of the file (`static_duplicate`: a string decoded into
    .data that duplicates a .rodata literal). Without a snapshot (the entry was
    never reached) or with the flag off: the strings not in the file."""
    timeout_us = timeout_us or config.QILING_TIMEOUT_US
    facts = facts or static_facts(binary_path)
    static = facts["static"]
    with staged_in_rootfs(str(binary_path), rootfs) as staged:
        from qiling.const import QL_INTERCEPT
        guest_self = "/" + Path(staged).relative_to(Path(rootfs).resolve()).as_posix()
        ql = new_qiling(staged, rootfs,
                        argv_extra=[a.replace("{self}", guest_self) for a in argv or []],
                        stdin=stdin)
        stdout_chunks: list = []

        def on_write(_ql, fd, buf, count, *_rest):
            if fd in (1, 2) and 0 < count < 1 << 16:
                try:
                    stdout_chunks.append(bytes(_ql.mem.read(buf, count)))
                except Exception:
                    pass

        ql.os.set_syscall("write", on_write, QL_INTERCEPT.ENTER)
        base, lo, hi = image_layout(ql, staged)
        hooks = CallArgHooks(facts["info"], rootfs, static, base, lo, hi, facts["sites"])
        hooks.install(ql)
        snapshot: dict = {}
        if image_diff:
            _snapshot_at_entry(ql, Path(staged).name, snapshot)
        run = run_with_status(ql, timeout_us)
        unfinished = hooks.unfinished_outputs(ql)
        argv_env = list(ql.argv or []) + [Path(a).name for a in ql.argv or []] + \
            [f"{k}={v}" for k, v in (ql.env or {}).items()] + \
            [str(v) for v in (ql.env or {}).values()] + hooks.host_names + \
            [staged, str(Path(rootfs).resolve())] + \
            _mapped_library_names(ql) + \
            stdin_lines(stdin)                              # A4: input of this run
        ptr_size = ql.arch.pointersize
        image_name = Path(staged).name
        # (runtime address, string); image = decrypted in place in .data/.bss (high
        # confidence), heap = decrypted copies, but also stdio buffers/fragments
        from_image: list = []
        from_heap: list = []
        diff_stats = {"enabled": image_diff, "snapshot": bool(snapshot),
                      "snapshot_bytes": sum(len(b) for b in snapshot.values()),
                      "changed_strings": 0, "static_duplicates": 0, "code_duplicates": 0,
                      "pointer_bytes": 0}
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
            old = snapshot.get(start) if in_image else None
            if old is not None and len(old) != len(blob):
                old = None
            # image globals are NUL-terminated C strings: keep their newlines
            # ("sum=%d\n"); the heap holds stdio buffers with many lines -> split
            for off, raw in extract_strings_at(blob, MIN_LEN, newlines=in_image):
                if image_diff and _pointer_bytes(ql, blob, start, off, len(raw)):
                    diff_stats["pointer_bytes"] += 1
                    continue
                if old is not None:              # B2: changed bytes decide
                    if blob[off:off + len(raw)] != old[off:off + len(raw)]:
                        v = raw.strip("\r\n")
                        if v in static and v not in facts["static_data"]:
                            diff_stats["code_duplicates"] += 1    # code bytes read as input
                            continue
                        bucket.append((start + off, raw))
                        diff_stats["changed_strings"] += 1
                        diff_stats["static_duplicates"] += v in static
                elif raw.strip("\r\n") not in static:
                    bucket.append((start + off, raw))

    image_values = {s for _, s in from_image}
    every = image_values | {s for _, s in from_heap}
    # fragments of freed buffers are marked, not dropped (see buffer_leftover)
    heap_kept = [(a, s, buffer_leftover(s, every, ptr_size, a)) for a, s in from_heap
                 if s not in image_values]
    heap_kept = mark_tcache_headers(heap_kept, ptr_size)

    def half_written(addr):
        """Inside the buffer of a format call cut by the end of emulation (B4)."""
        for lo, hi, api, site in unfinished:
            if lo <= addr < hi:
                return {"reason": "formatted", "api": api, "call_site": _hex(site),
                        "unfinished": True}
        return None

    records, seen = [], set()
    for addr, s in from_image:
        if (s, addr) not in seen:
            seen.add((s, addr))
            # data_addr: start of the printable run we scanned; the program may
            # reference it at a slightly different offset -> match by range later
            extra = {"static_duplicate": True} if s.strip("\r\n") in static else {}
            records.append(make_anchor("str", s, "dynamic_image", addr - base,
                                       size=len(s), **extra))
            if half_written(addr):
                records[-1]["generated"] = half_written(addr)
    for addr, s, leftover in heap_kept:
        if (s, addr) not in seen:
            seen.add((s, addr))
            records.append(make_anchor("str", s, "dynamic_heap", None, runtime_addr=_hex(addr),
                                       suspect_leftover=leftover))
            if half_written(addr):
                records[-1]["generated"] = half_written(addr)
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
            "import_records": hooks.import_records(make_anchor) if call_targets else [],
            "image_diff": diff_stats,
            "call_args": {"enabled": call_args, "call_sites_hooked": len(hooks.sites),
                          "api_calls_seen": hooks.hits, "records": len(hooks.calls),
                          "generated": len(generated)}}


def parse_run(spec) -> dict:
    """A run of the program (A4): {"argv": [...], "stdin": bytes | None}.
    `spec` is such a dict (argv may be a command-line string, stdin a str, or
    "stdin_file" a path), an argv list, or a command-line string ("--debug",
    "-e {self} 0x401000"; "" = no argument)."""
    import shlex
    if isinstance(spec, dict):
        stdin = spec.get("stdin")
        if spec.get("stdin_file"):
            stdin = Path(spec["stdin_file"]).read_bytes()
        argv = spec.get("argv")
        if isinstance(argv, str):
            argv = shlex.split(argv)
        return {"argv": list(argv or []),
                "stdin": stdin.encode() if isinstance(stdin, str) else stdin}
    if isinstance(spec, str):
        return {"argv": shlex.split(spec), "stdin": None}
    return {"argv": list(spec or []), "stdin": None}


def _merge_key(r: dict):
    if r["kind"] == "import":
        return ("import", r["source"], r["value"])
    if r["source"] == "dynamic_heap":                 # heap addresses differ per run
        return ("str", "dynamic_heap", r["value"])
    if r["source"] == "dynamic_call_arg":
        return ("str", r["source"], r["value"], r.get("api"), r.get("arg"), tuple(r["used_at"]))
    return (r["kind"], r["source"], r["value"], r["data_addr"])


def merge_runs(per_run: list) -> list:
    """Records of several runs -> one list without duplicates (A4).

    A record seen in several runs is kept once with `runs` = the run indices,
    `used_at` / `slots` = the union. It stays `generated` only if every run that
    saw it marked it: a value that is the echo of run 2's input (`argv_env`)
    but also appears, unmarked, in a run without that input is the program's
    own string."""
    merged: dict = {}
    for i, records in enumerate(per_run):
        for r in records:
            k = _merge_key(r)
            m = merged.get(k)
            if m is None:
                m = merged[k] = dict(r, runs=[i], used_at=list(r["used_at"]))
                continue
            if i not in m["runs"]:
                m["runs"].append(i)
            for f in ("used_at", "slots"):
                for a in r.get(f) or []:
                    if a not in m.setdefault(f, []):
                        m[f].append(a)
            if "generated" not in r:
                m.pop("generated", None)
            if m["data_addr"] is None and m.get("slots"):
                m["data_addr"] = m["slots"][0]
    return list(merged.values())


def _overall_status(statuses: list) -> str:
    return next((s for s in statuses if s != "ok"), "ok") if statuses else "disabled"


def recover_strings(binary_path, rootfs: str | None = None, use_floss: bool = False,
                    use_dynamic: bool = True, details: dict | None = None,
                    call_args: bool = True, argv: list | None = None,
                    call_targets: bool = True, runs: list | None = None,
                    image_diff: bool = True, floss_types=None, floss_cache: bool = True) -> list:
    """Merged FLOSS + run-time strings (order: FLOSS first).

    image_diff (B2): see recover_strings_dynamic.
    floss_types / floss_cache (C3): see recover_strings_floss_detailed.
    runs (A4): run the program several times (see parse_run) and merge the
    records (merge_runs, field `runs`); default: one run with `argv`.
    `details` receives, per source, the values, the anchor records
    (details["records"]) and a status: details["floss_status"] /
    details["dynamic_status"] in ok | missing | timeout | incomplete | error | disabled
    (dynamic: the first run that is not ok); details["runs"]: status, time and
    counts per run.
    """
    details = details if details is not None else {}
    records: list = []
    if use_floss:
        fl = recover_strings_floss_detailed(binary_path, types=floss_types, cache=floss_cache)
        details["floss"] = list(dict.fromkeys(r["value"] for r in fl["records"]))
        details["floss_status"], details["floss_error"] = fl["status"], fl["error"]
        details["floss_elapsed_s"] = fl["elapsed_s"]
        details["floss_types"], details["floss_cache"] = fl["types"], fl["cache"]
        details["floss_by_type"] = {t: sum(r["source"] == f"floss_{t}" for r in fl["records"])
                                    for t in fl["types"]}
        records += fl["records"]
    else:
        details["floss_status"] = "disabled"
    if use_dynamic and rootfs:
        runs = [parse_run(r) for r in runs] if runs else [{"argv": list(argv or []), "stdin": None}]
        per_run, per_imp, info, stdout = [], [], [], []
        call_stats: dict = {}
        diff_stats: dict = {}
        facts = None
        import time
        for i, run in enumerate(runs):
            t0 = time.monotonic()
            try:
                facts = facts or static_facts(binary_path)
                dyn = recover_strings_dynamic(binary_path, rootfs, call_args=call_args,
                                              argv=run["argv"], call_targets=call_targets,
                                              stdin=run["stdin"], facts=facts,
                                              image_diff=image_diff)
            except Exception as exc:         # Qiling could not even load the binary
                dyn = {"strings": [], "records": [], "stdout": [], "status": "error",
                       "error": f"{type(exc).__name__}: {exc}"}
            # error / timeout still leave what was decrypted so far in the records
            per_run.append(dyn["records"])
            per_imp.append(dyn.get("import_records", []))
            stdout += dyn["stdout"]
            for k, v in (dyn.get("image_diff") or {}).items():
                diff_stats[k] = v if isinstance(v, bool) else diff_stats.get(k, 0) + v
            for k, v in (dyn.get("call_args") or {}).items():
                call_stats[k] = v if isinstance(v, bool) or k == "call_sites_hooked" \
                    else call_stats.get(k, 0) + v
            info.append({"run": i, "argv": run["argv"],
                         "stdin_bytes": len(run["stdin"] or b""),
                         "status": dyn["status"], "error": dyn["error"],
                         "elapsed_s": dyn.get("elapsed_s"),          # emulation
                         "wall_s": round(time.monotonic() - t0, 2),  # + setup, scan
                         "strings": len(dyn["strings"]), "records": len(dyn["records"]),
                         "call_targets": len(dyn.get("import_records", []))})
        dyn_records = merge_runs(per_run)
        details["dynamic"] = flat_strings([r for r in dyn_records
                                           if r["source"] != "dynamic_call_arg"])
        details["stdout"] = stdout
        details["runs"] = info
        details["dynamic_status"] = _overall_status([x["status"] for x in info])
        details["dynamic_error"] = next((x["error"] for x in info if x["error"]), None)
        details["dynamic_elapsed_s"] = round(sum(x["elapsed_s"] or 0 for x in info), 2)
        details["call_args"] = call_stats or None
        details["image_diff"] = diff_stats or None
        details["import_records"] = merge_runs(per_imp)
        records += dyn_records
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
    ap.add_argument("--floss", action="store_true",
                    help="opt-in (off by default): also run FLOSS static string decoding "
                         "(needs flare-floss; ~2-10 min/binary, ~6 GB RAM)")
    ap.add_argument("--no-call-args", action="store_true")
    a = ap.parse_args()
    info = load_binary(a.binary)
    os_type = a.os_type or info.os_type
    rootfs = a.rootfs or config.default_rootfs(os_type, info.arch)
    sdet: dict = {}
    strings = recover_strings(a.binary, rootfs, use_floss=a.floss, details=sdet,
                              call_args=not a.no_call_args)
    idet: dict = {}
    imports = recover_imports(a.binary, rootfs, os_type, idet)
    print(json.dumps({"strings": strings, "imports": imports,
                      "libraries": idet.get("libraries"),
                      "floss_status": sdet.get("floss_status"),
                      "anchors": sdet.get("records", []) + idet.get("anchors", [])}, indent=2))
