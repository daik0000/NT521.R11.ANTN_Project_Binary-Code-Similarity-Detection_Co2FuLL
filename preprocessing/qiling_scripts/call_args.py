"""Qiling: strings passed to library APIs, read at the call site (milestone 3, B3).

The end-of-run scan of recover_strings_dynamic only sees what is still in the
image / heap when the program exits. A string decoded into a stack buffer, or
wiped / freed after use, is gone by then. Here every `call` instruction of the
main image that goes to a known API is hooked *before* it executes, and the
API's *input* string arguments are read (INPUT_ARGS); the record keeps the call
site, so the adapter knows exactly which function uses the string.

Which arguments are inputs is fixed per API: destination buffers (snprintf's
`str`, strcpy's `dest`) are never read at the call (not written yet). For the
printf family the format string is an input and so are the `%s` arguments it
names. Output is recognised too (B4, see `generated`):
  formatted — what a sprintf-family call wrote into its destination (read when
              the call returns): "value=42"
  stdout    — a line the program wrote to stdout/stderr that is not itself an
              input string of some call: printf("x=%d\\n", 4) -> "x=4". Never
              for a string decrypted in place in the image (dynamic_image).
  composed  — built at run time from pieces by library copies (memcpy /
              stpcpy / strcat ... writing *inside* the string): paths like
              getenv("HOME") + "/.a2ps/a2psrc" (BinKit a2ps)
  argv_env  — contains the program path or name / an argv / environment value
              / the emulated host name / a mapped library ("libc.so.6": paths
              from dl_iterate_phdr) / the host paths the program can see
              (/proc/self/exe), or is whole component(s) of one of them that
              end with '/' or have >= 6 characters ("qiling_rootfs/"; not "/tmp")
  piece     — a proper substring of a longer static string: path components
              split off a configured prefix ("home/", "bin/" of
              "/home/.../gogo/bin"), section names read from an input file
              (".plt" of ".rela.plt"). Call arguments and heap strings only;
              a string decrypted in place in the image is never a piece
Records are only *marked* with `generated`; the adapter decides (and reports).
Output APIs with a length (fwrite, write, send) are hooked too: their bytes are
inputs like puts' string.
A string whose pointer is in the image and whose bytes are the file's own
(.rodata, also tail-merged or glued to other data so that `strings` splits it
differently) is static: IDA already has it, it is not recorded.

x86 / x86-64 (SysV / cdecl) only. Call targets:
  call <PLT stub>           name from the ELF relocations (also IFUNCs: strlen, ...)
  call [GOT slot]           name from the relocations (-fno-plt)
  call reg / call [mem]     target read at run time, named from dlsym results of
                            this run or from the dynamic symbols of mapped libraries
"""
from __future__ import annotations

import re
from pathlib import Path

# api -> (input string argument indexes, index of the printf format or None,
#         index of the destination of formatted output or None)
_P = {"printf": (0, None), "vprintf": (0, None), "fprintf": (1, None), "vfprintf": (1, None),
      "dprintf": (1, None), "sprintf": (1, 0), "vsprintf": (1, 0), "snprintf": (2, 0),
      "vsnprintf": (2, 0), "asprintf": (1, None), "syslog": (1, None),
      "__printf_chk": (1, None), "__fprintf_chk": (2, None), "__dprintf_chk": (2, None),
      "__sprintf_chk": (3, 0), "__snprintf_chk": (4, 0), "__vsnprintf_chk": (4, 0),
      "__vsprintf_chk": (3, 0), "__vfprintf_chk": (2, None), "__vprintf_chk": (1, None),
      "warn": (0, None), "warnx": (0, None), "err": (1, None), "errx": (1, None),
      "error": (2, None)}
INPUT_ARGS: dict = {api: ((fmt,), fmt, dest) for api, (fmt, dest) in _P.items()}
for _api, _idx in {
        "puts": (0,), "fputs": (0,), "fputs_unlocked": (0,), "puts_unlocked": (0,), "perror": (0,),
        "strcpy": (1,), "stpcpy": (1,), "strncpy": (1,), "strcat": (1,), "strncat": (1,),
        "__strcpy_chk": (1,), "__strcat_chk": (1,), "__strncpy_chk": (1,),
        "strcmp": (0, 1), "strncmp": (0, 1), "strcasecmp": (0, 1), "strncasecmp": (0, 1),
        "strstr": (0, 1), "strcasestr": (0, 1), "strcoll": (0, 1), "strspn": (1,),
        "strcspn": (1,), "strpbrk": (1,), "strtok": (1,), "strlen": (0,), "strdup": (0,),
        "strndup": (0,), "__strdup": (0,),
        "fopen": (0, 1), "fopen64": (0, 1), "freopen": (0, 1), "fdopen": (1,), "popen": (0, 1),
        "open": (0,), "open64": (0,), "openat": (1,), "creat": (0,), "access": (0,),
        "stat": (0,), "lstat": (0,), "stat64": (0,), "lstat64": (0,), "__xstat": (1,),
        "__lxstat": (1,), "opendir": (0,), "mkdir": (0,), "rmdir": (0,), "unlink": (0,),
        "remove": (0,), "rename": (0, 1), "chdir": (0,), "chmod": (0,), "chown": (0,),
        "realpath": (0,), "readlink": (0,), "symlink": (0, 1), "link": (0, 1), "truncate": (0,),
        "getenv": (0,), "secure_getenv": (0,), "setenv": (0, 1), "unsetenv": (0,), "putenv": (0,),
        "system": (0,), "execl": (0, 1), "execlp": (0, 1), "execv": (0,), "execvp": (0,),
        "execve": (0,), "dlopen": (0,), "dlsym": (1,), "dlvsym": (1, 2),
        "setlocale": (1,), "bindtextdomain": (0, 1), "textdomain": (0,), "gettext": (0,),
        "dgettext": (0, 1), "dcgettext": (0, 1), "ngettext": (0, 1),
        "atoi": (0,), "atol": (0,), "strtol": (0,), "strtoul": (0,), "strtoll": (0,),
        "strtoull": (0,), "strtod": (0,), "sscanf": (0, 1), "__isoc99_sscanf": (0, 1),
        "inet_addr": (0,), "inet_pton": (1,), "gethostbyname": (0,), "getaddrinfo": (0, 1),
        "getpwnam": (0,), "getgrnam": (0,), "mkstemp": (0,), "tmpnam": (0,),
        "regcomp": (1,), "iconv_open": (0, 1)}.items():
    INPUT_ARGS[_api] = (_idx, None, None)

# output APIs taking a buffer and a length: api -> (buffer arg, args whose product
# is the length). The bytes are an input like puts' string (milestone 3 review:
# fwrite(g, 1, 17, stdout) of a decrypted global was taken for program output)
LEN_ARGS = {"fwrite": (0, (1, 2)), "fwrite_unlocked": (0, (1, 2)), "write": (1, (2,)),
            "send": (1, (2,)), "__write_nocancel": (1, (2,))}

# api -> how it writes into its first argument: ("n", i) = arg i bytes,
# ("src", i) = strlen(arg i) + 1, ("cat", i) = appended at strlen(dest)
COPY_APIS = {"memcpy": ("n", 2), "memmove": ("n", 2), "mempcpy": ("n", 2),
             "__memcpy_chk": ("n", 2), "__memmove_chk": ("n", 2), "__mempcpy_chk": ("n", 2),
             "strcpy": ("src", 1), "stpcpy": ("src", 1), "__strcpy_chk": ("src", 1),
             "__stpcpy_chk": ("src", 1), "strncpy": ("n", 2), "stpncpy": ("n", 2),
             "__strncpy_chk": ("n", 2), "strcat": ("cat", 1), "strncat": ("cat", 1),
             "__strcat_chk": ("cat", 1), "__strncat_chk": ("cat", 1)}
MAX_WRITES = 200_000


def known_apis() -> frozenset:
    """Names preferred among a library address's aliases: the APIs hooked here
    (INPUT_ARGS / LEN_ARGS / COPY_APIS) and Co2FuLL's DBs/libc_functions.json."""
    global _KNOWN
    if _KNOWN is None:
        names = set(INPUT_ARGS) | set(LEN_ARGS) | set(COPY_APIS)
        try:
            import json
            db = Path(__file__).resolve().parents[2] / "DBs" / "libc_functions.json"
            names |= set(json.loads(db.read_text()))
        except (OSError, ValueError):
            pass
        _KNOWN = frozenset(names)
    return _KNOWN


_KNOWN = None


def canonical_name(names) -> str:
    """One name for a library address with aliases (printf / _IO_printf, fopen /
    fopen64 / _IO_fopen): a known API first, then a name without a leading '_',
    then the shortest (alphabetical on ties)."""
    cands = set(names)
    known = cands & known_apis()
    cands = known or cands
    cands = {n for n in cands if not n.startswith("_")} or cands
    return min(cands, key=lambda n: (len(n), n))

ARG_REGS_64 = ("rdi", "rsi", "rdx", "rcx", "r8", "r9")
_FMT = re.compile(rb"%(?:(\d+)\$)?([-+ #0']*)(\*|\d+)?(?:\.(\*|\d+))?(hh|h|ll|l|L|q|j|z|Z|t)?([a-zA-Z%])")
PRINTABLE = re.compile(r"[\x20-\x7e\t\r\n]+")
MAX_STR = 4096


def format_string_args(fmt: bytes) -> list:
    """printf format -> [k] such that the k-th variadic argument (0 = first after
    the format) is a `%s` string. `%ls`/`%S` (wide) and `%n` are skipped."""
    out, k = [], 0
    for m in _FMT.finditer(fmt):
        pos, _flags, width, prec, length, conv = m.groups()
        if conv == b"%":
            continue
        if pos:                                   # positional: %2$s
            if conv == b"s" and length != b"l":
                out.append(int(pos) - 1)
            continue
        k += (width == b"*") + (prec == b"*")
        if conv == b"s" and length != b"l":
            out.append(k)
        k += 1
    return out


# ============================================================================ static plan
def plt_names(info) -> dict:
    """{link-time address: api} for PLT stubs and GOT slots of an ELF image."""
    import io
    from elftools.elf.elffile import ELFFile
    from elftools.elf.relocation import RelocationSection
    elf = ELFFile(io.BytesIO(info.data))
    slots = {}
    for sec in elf.iter_sections():
        if not isinstance(sec, RelocationSection):
            continue
        symtab = elf.get_section(sec["sh_link"])
        for r in sec.iter_relocations():
            if r["r_info_sym"] == 0:
                continue
            name = symtab.get_symbol(r["r_info_sym"]).name.split("@")[0]
            if name:
                slots[r["r_offset"]] = name
    names = dict(slots)
    md = _capstone(info)
    if md is None:
        return names
    for s in info.sections:
        if not s.name.startswith(".plt") or s.nobits:
            continue
        code = info.data[s.offset:s.offset + s.size]
        for insn in md.disasm(code, s.vaddr):
            target = _mem_target_static(insn)
            if insn.mnemonic in ("jmp", "bnd jmp") and target in slots:
                names[insn.address & ~0xF] = slots[target]          # 16-byte stubs
    return names


def _capstone(info):
    from binutil import capstone_for
    md = capstone_for(info)
    if md is not None:
        md.skipdata = True
    return md


def _mem_target_static(insn):
    """[rip + disp] -> absolute address, else None."""
    import capstone.x86 as x86
    if not insn.operands:
        return None
    op = insn.operands[0]
    if op.type == x86.X86_OP_MEM and op.mem.base == x86.X86_REG_RIP and op.mem.index == 0:
        return insn.address + insn.size + op.mem.disp
    if op.type == x86.X86_OP_MEM and op.mem.base == 0 and op.mem.index == 0:
        return op.mem.disp & 0xFFFFFFFF                            # 32-bit absolute
    return None


def call_sites(info) -> list:
    """Every `call` in the image's code that does not go to the image's own code:
    [{"ea", "size", "name" | None, "op": how to read the target at run time}]."""
    import capstone.x86 as x86
    md = _capstone(info)
    if md is None:
        return []
    names = plt_names(info)
    code_secs = [s for s in info.exec_sections() if not s.name.startswith(".plt")]
    plt = [(s.vaddr, s.vaddr + s.size) for s in info.exec_sections() if s.name.startswith(".plt")]
    own = [(s.vaddr, s.vaddr + s.size) for s in code_secs]
    out = []
    for s in code_secs:
        code = info.data[s.offset:s.offset + s.size]
        for insn in md.disasm(code, s.vaddr):
            if insn.mnemonic not in ("call", "bnd call") or not insn.operands:
                continue
            op = insn.operands[0]
            site = {"ea": insn.address, "size": insn.size, "name": None, "op": None}
            if op.type == x86.X86_OP_IMM:
                t = op.imm
                if any(lo <= t < hi for lo, hi in plt):
                    site["name"] = names.get(t & ~0xF) or names.get(t)
                    if site["name"] is None:
                        continue
                elif any(lo <= t < hi for lo, hi in own):
                    continue                                       # the program's own function
                else:
                    site["op"] = ("imm", t)
            elif op.type == x86.X86_OP_REG:
                site["op"] = ("reg", insn.reg_name(op.reg))
            elif op.type == x86.X86_OP_MEM:
                t = _mem_target_static(insn)
                if t is not None and t in names:
                    site["name"] = names[t]
                else:
                    m = op.mem
                    site["op"] = ("mem", insn.reg_name(m.base) if m.base else None,
                                  insn.reg_name(m.index) if m.index else None, m.scale, m.disp,
                                  insn.address + insn.size)
            else:
                continue
            out.append(site)
    return out


# ============================================================================== run time
class CallArgHooks:
    """Install with `install(ql)` before ql.run(); afterwards `records(...)`."""

    def __init__(self, info, rootfs: str, static_strings: set, base: int,
                 img_lo: int | None, img_hi: int | None, sites: list | None = None):
        """`sites`: call_sites(info) computed earlier (A4: shared by the runs of one
        binary; the scan is the slow part of a short run, the sites are only read)."""
        self.info, self.rootfs, self.static = info, Path(rootfs), static_strings
        self.base, self.img_lo, self.img_hi = base, img_lo, img_hi
        if sites is None:
            sites = call_sites(info) if info.arch in ("x86", "x86_64") else []
        self.sites = sites
        self.calls: dict = {}           # (value, site, api, arg) -> record fields
        self.produced: dict = {}        # value -> mark (formatted | composed)
        self.writes: list = []          # (run-time dest, length, api, site) of library copies
        self.host_names: list = []      # uname() nodename seen by the program
        self.dlsym_values: dict = {}    # resolved address -> api (this run)
        self._lib_syms: dict = {}       # run-time address -> canonical name (mapped libraries)
        self._lib_names: dict = {}      # run-time address -> every .dynsym name (aliases)
        self._libs_seen: set = set()
        self._miss: set = set()         # targets not named (cleared when a library maps)
        self._lib_of: dict = {}         # run-time address -> library file name
        # A3: library functions called without a static PLT/GOT entry (API hashing,
        # dlsym, ...): api -> {"call_sites", "slots", "library", "values"}
        self.call_targets: dict = {}
        self.static_imports = {i.split("@")[0] for i in getattr(info, "imports", []) or []}
        self._pending_ret: dict = {}    # return address -> [(api, dest_ptr, site)]
        self._ret_hooked: set = set()   # return addresses with a hook
        self.hits = 0

    # ------------------------------------------------------------------ helpers
    def link(self, a: int) -> int:
        return a - self.base if self.img_lo is not None and self.img_lo <= a < self.img_hi else a

    def _arg(self, ql, i: int) -> int:
        if ql.arch.bits == 64:
            if i < 6:
                return ql.arch.regs.read(ARG_REGS_64[i])
            return ql.unpack64(ql.mem.read(ql.arch.regs.rsp + 8 * (i - 6), 8))
        return ql.unpack32(ql.mem.read(ql.arch.regs.esp + 4 * i, 4))   # before the call: no ret yet

    @staticmethod
    def _read(ql, ptr: int) -> bytes | None:
        if not ptr or ptr < 0x1000:
            return None
        out = bytearray()
        while len(out) < MAX_STR:
            try:
                chunk = bytes(ql.mem.read(ptr + len(out), 64))
            except Exception:
                # page end: fall back to byte reads
                try:
                    chunk = bytes(ql.mem.read(ptr + len(out), 1))
                except Exception:
                    return None
            z = chunk.find(b"\0")
            if z >= 0:
                return bytes(out + chunk[:z])
            out += chunk
        return None

    def _region(self, ql, ptr: int) -> str:
        if self.img_lo is not None and self.img_lo <= ptr < self.img_hi:
            return "image"
        for start, end, _p, label, _img in ql.mem.get_mapinfo():
            if start <= ptr < end:
                return "stack" if "stack" in label else "heap" if ("brk" in label or "heap" in label
                                                                     or "anonymous" in label) else "other"
        return "other"

    def _refresh_libs(self, ql):
        from elftools.elf.elffile import ELFFile
        from elftools.elf.sections import SymbolTableSection
        bases = {}
        for start, _end, _p, label, image in ql.mem.get_mapinfo():
            name = Path(image).name if image else label.replace("[mmap]", "").strip()
            if not name or name.startswith("[") or ".so" not in name:
                continue
            bases[name] = min(start, bases.get(name, start))
        for name, base in bases.items():
            if name in self._libs_seen:
                continue
            self._libs_seen.add(name)
            self._miss.clear()
            path = next(iter(self.rootfs.glob(f"lib*/**/{name}")), None) or \
                next(iter(self.rootfs.glob(f"**/{name}")), None)
            if path is None:
                continue
            try:
                with open(path, "rb") as f:
                    elf = ELFFile(f)
                    sec = elf.get_section_by_name(".dynsym")
                    if not isinstance(sec, SymbolTableSection):
                        continue
                    for sym in sec.iter_symbols():
                        if sym["st_info"]["type"] == "STT_FUNC" and sym["st_value"] and sym.name:
                            self._lib_names.setdefault(base + sym["st_value"], set()).add(
                                sym.name.split("@")[0])
                            self._lib_of.setdefault(base + sym["st_value"], name)
            except Exception:
                continue

    def _name_of(self, ql, target: int) -> str | None:
        if target in self.dlsym_values:
            return self.dlsym_values[target]
        if target not in self._lib_syms and target not in self._miss:
            if target not in self._lib_names:
                self._refresh_libs(ql)
            names = self._lib_names.get(target)
            if names:
                self._lib_syms[target] = canonical_name(names)
            else:
                self._miss.add(target)
        return self._lib_syms.get(target)

    def _target(self, ql, op):
        """(call target, address of the pointer it was read from or None)."""
        try:
            if op[0] == "imm":
                return op[1], None
            if op[0] == "reg":
                return ql.arch.regs.read(op[1]), None
            _k, base, index, scale, disp, nxt = op
            a = disp
            if base:
                a += nxt if base in ("rip", "eip") else ql.arch.regs.read(base)
            if index:
                a += ql.arch.regs.read(index) * scale
            a &= (1 << ql.arch.bits) - 1
            return ql.unpack(ql.mem.read(a, ql.arch.pointersize)), a
        except Exception:
            return None, None

    # -------------------------------------------------------------------- hooks
    def install(self, ql) -> int:
        from qiling.const import QL_INTERCEPT
        for site in self.sites:
            ql.hook_address(self._on_call, site["ea"] + self.base, site)

        pending = []

        def dlsym_enter(_ql, *_):
            pending.append(self._read(_ql, self._arg(_ql, 1)) if _ql.arch.bits == 64 else
                           self._read(_ql, _ql.unpack32(_ql.mem.read(_ql.arch.regs.esp + 8, 4))))

        def dlsym_exit(_ql, *_):
            if pending:
                name = pending.pop()
                v = _ql.arch.regs.rax if _ql.arch.bits == 64 else _ql.arch.regs.eax
                if name and v:
                    self.dlsym_values[v] = name.decode("latin-1")
        try:
            ql.os.set_api("dlsym", dlsym_enter, QL_INTERCEPT.ENTER)
            ql.os.set_api("dlsym", dlsym_exit, QL_INTERCEPT.EXIT)
        except Exception:
            pass

        def uname_exit(_ql, buf, *_rest):
            try:                                   # struct utsname: 65-byte fields
                node = bytes(_ql.mem.read(buf + 65, 65)).split(b"\0")[0].decode("latin-1")
            except Exception:
                return
            if node and node not in self.host_names:
                self.host_names.append(node)
        try:
            ql.os.set_syscall("uname", uname_exit, QL_INTERCEPT.EXIT)
        except Exception:
            pass
        return len(self.sites)

    def _on_call(self, ql, site):
        name = site["name"]
        if name is None:
            t, slot = self._target(ql, site["op"])
            if t is None or (self.img_lo is not None and self.img_lo <= t < self.img_hi):
                return
            name = self._name_of(ql, t)
            if name:
                self._call_target(name.split("@")[0], t, slot, site["ea"])
        if not name:
            return
        name = name.split("@")[0]
        if name in COPY_APIS:
            self._record_write(ql, name, site["ea"])
        if name in LEN_ARGS:
            self._on_len_call(ql, name, site)
            return
        spec = INPUT_ARGS.get(name)
        if spec is None:
            return
        self.hits += 1
        idxs, fmt_i, dest_i = spec
        args = list(idxs)
        try:
            if fmt_i is not None and not name.startswith(("vprintf", "vfprintf", "vsprintf",
                                                          "vsnprintf", "__v")):
                fmt = self._read(ql, self._arg(ql, fmt_i))
                if fmt:
                    args += [fmt_i + 1 + k for k in format_string_args(fmt)]
            for i in args:
                ptr = self._arg(ql, i)
                raw = self._read(ql, ptr)
                if raw is None:
                    continue
                self._keep(ql, raw, ptr, site["ea"], name,
                           f"arg{i}" if i <= (fmt_i if fmt_i is not None else 99) else f"%s@arg{i}")
            if dest_i is not None:
                ret = site["ea"] + self.base + site["size"]
                if ret not in self._pending_ret:           # one hook per return address
                    self._pending_ret[ret] = []
                if ret not in self._ret_hooked:
                    self._ret_hooked.add(ret)
                    ql.hook_address(self._on_return, ret)
                self._pending_ret[ret].append((name, self._arg(ql, dest_i), site["ea"]))
        except Exception:
            return

    def _call_target(self, api, target, slot, site):
        """A3: an indirect call (call reg / call [mem] / call to an address outside
        the image) reached a named library function. Static imports are left out:
        IDA already has their thunk / extern (calling atoi through a pointer)."""
        if api in self.static_imports:
            return
        rec = self.call_targets.setdefault(api, {"call_sites": [], "slots": [], "values": [],
                                                 "library": self._lib_of.get(target, "")})
        if site not in rec["call_sites"]:
            rec["call_sites"].append(site)
        if slot is not None and self.img_lo is not None and self.img_lo <= slot < self.img_hi:
            s = self.link(slot)
            if s not in rec["slots"]:
                rec["slots"].append(s)
        if target not in rec["values"]:
            rec["values"].append(target)

    def import_records(self, make_anchor) -> list:
        """A3 anchors: kind import, source call_target, used_at = call sites."""
        return [make_anchor("import", api, "call_target", r["slots"][0] if r["slots"] else None,
                            r["call_sites"], slots=[hex(x) for x in r["slots"]],
                            library=r["library"], resolved_value=hex(r["values"][0]))
                for api, r in self.call_targets.items()]

    def _on_len_call(self, ql, name, site):
        buf_i, len_is = LEN_ARGS[name]
        self.hits += 1
        try:
            ptr = self._arg(ql, buf_i)
            n = 1
            for i in len_is:
                n *= self._arg(ql, i)
            if not ptr or not 0 < n <= MAX_STR:
                return
            raw = bytes(ql.mem.read(ptr, n)).split(b"\0")[0]
        except Exception:
            return
        self._keep(ql, raw, ptr, site["ea"], name, f"arg{buf_i}[n]")

    def _record_write(self, ql, name, site):
        how, i = COPY_APIS[name]
        try:
            dest = self._arg(ql, 0)
            if how == "n":
                n = self._arg(ql, i)
            else:
                src = self._read(ql, self._arg(ql, i))
                if src is None:
                    return
                n = len(src) + 1
                if how == "cat":
                    cur = self._read(ql, dest)
                    if cur is None:
                        return
                    dest += len(cur)
        except Exception:
            return
        if 0 < n < 1 << 20 and len(self.writes) < MAX_WRITES:
            self.writes.append((dest, n, name, site))

    def _composed(self, ptr: int, length: int):
        """A library copy wrote a piece starting *inside* [ptr, ptr + length)."""
        for dest, _n, api, site in reversed(self.writes):
            if ptr < dest < ptr + length:
                return api, site
        return None

    def _on_return(self, ql, *_):
        pc = ql.arch.regs.arch_pc
        for name, dest, site in self._pending_ret.pop(pc, []):
            raw = self._read(ql, dest)
            if raw:
                s = raw.decode("latin-1")
                if PRINTABLE.fullmatch(s):
                    self.produced.setdefault(s, {"reason": "formatted", "api": name,
                                                 "call_site": hex(site)})

    def unfinished_outputs(self, ql) -> list:
        """[(lo, hi, api, site)]: destinations of sprintf-like calls that had not
        returned when emulation stopped (timeout): what is there is a half-written
        output ("0x8b)" of "(0x8b)"), never seen by _on_return."""
        out = []
        for pending in self._pending_ret.values():
            for name, dest, site in pending:
                raw = self._read(ql, dest) or b""
                if dest:
                    out.append((dest, dest + len(raw) + 1, name, site))
        return out

    def _static_bytes(self, ptr: int, raw: bytes) -> bool:
        """The string is the file's own bytes at that address (IDA has it)."""
        if self.img_lo is None or not self.img_lo <= ptr < self.img_hi:
            return False
        return self.info.read_va(self.link(ptr), len(raw) + 1) == raw + b"\0"

    def _keep(self, ql, raw: bytes, ptr: int, site: int, api: str, arg: str):
        s = raw.decode("latin-1")
        if not PRINTABLE.fullmatch(s) or len(s.strip("\r\n")) < 4:
            return
        if s.strip("\r\n") in self.static or s in self.static or self._static_bytes(ptr, raw):
            return
        key = (s, site, api, arg)
        if key not in self.calls:
            region = self._region(ql, ptr)
            self.calls[key] = {"region": region,
                               "arg_addr": hex(self.link(ptr)) if region == "image" else None}
            c = self._composed(ptr, len(raw))
            if c is not None:
                self.produced.setdefault(s, {"reason": "composed", "api": c[0],
                                             "call_site": hex(c[1])})

    # ------------------------------------------------------------------ results
    def records(self, make_anchor) -> list:
        out = []
        for (s, site, api, arg), extra in self.calls.items():
            out.append(make_anchor("str", s, "dynamic_call_arg", None, [site], api=api, arg=arg,
                                   **extra))
        return out


    def input_values(self) -> set:
        """Every string some call received as an input (also when B3 records are off)."""
        return {s for s, _site, _api, _arg in self.calls}


def mark_generated(records: list, produced: dict, stdout_lines: list, argv_env: list,
                   inputs: set, static=()) -> dict:
    """Mark (in place) records whose value is output of the program (B4):
    record["generated"] = {"reason": formatted | composed | stdout | argv_env, ...}.
    `produced`: {value: mark} seen by the hooks (CallArgHooks.produced);
    `inputs`: strings passed as input to some API (CallArgHooks.input_values);
    `argv_env`: argv, environment, program name, host name, host paths;
    `static`: the file's own strings (for `piece`).
    Returns {value: mark} for the report (stdout marks included)."""
    marks: dict = {}
    for s, m in produced.items():
        marks[s] = m
        marks.setdefault(s.strip("\r\n"), m)
    # a printed line that some call received as-is (puts(msg)) is not output;
    # unless that input was itself formatted (snprintf(line, ...); puts(line))
    real_inputs = {v.strip("\r\n") for v in inputs
                   if v not in marks and v.strip("\r\n") not in marks}
    # stdout marks never apply to a string decrypted in place in the image: the
    # program prints its own string, it does not produce it
    printed: dict = {}
    for line in stdout_lines:
        t = line.strip("\r\n")
        if len(t) >= 4 and t not in real_inputs and t not in marks:
            printed[t] = {"reason": "stdout"}
    argv_env = [a for a in argv_env if a and len(a) >= 4]
    static_blob = "\0".join(static)
    static_folded = static_blob.lower()
    for r in records:
        v = r["value"]
        m = marks.get(v) or marks.get(v.strip("\r\n"))
        if m is None and r.get("source") != "dynamic_image":
            m = printed.get(v.strip("\r\n"))
        if m is None and any(a in v or _path_part(v, a) for a in argv_env):
            m = {"reason": "argv_env"}
        if m is None and r.get("source") in ("dynamic_call_arg", "dynamic_heap") and \
                _is_piece(v, static, static_blob, static_folded):
            m = {"reason": "piece"}
        if m is not None and r.get("kind") == "str":
            r["generated"] = m
    return {**printed, **marks}


def _path_part(v: str, path: str) -> bool:
    """`v` is whole path component(s) of `path` ("qiling_rootfs/", "x_prog"), and
    looks like a piece of a path walk (ends with '/') or is not short: a real
    "/tmp" or "linux" is not marked because the rootfs path contains it."""
    core = v.strip("/")
    if not core or not (v.endswith("/") or len(core) >= 6):
        return False
    return "/" + core + "/" in "/" + path.strip("/") + "/"


def _is_piece(v: str, static, blob: str, folded: str) -> bool:
    """`v` (or `v` without the '/' a path walk added, "bin/") is a proper
    substring of a static string, also case-folded ("_jv_registerclasses" from
    "_Jv_RegisterClasses", lower-cased by `as` reading its input)."""
    for c in dict.fromkeys((v, v.strip("/"))):
        if len(c) < (3 if c != v else 4) or c in static:
            continue
        if c in blob or c.lower() in folded:
            return True
    return False
