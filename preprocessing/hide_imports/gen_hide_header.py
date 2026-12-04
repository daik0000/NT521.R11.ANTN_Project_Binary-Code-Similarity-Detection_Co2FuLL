#!/usr/bin/env python3
"""Generate a force-includable C header that hides a chosen set of libc
imports behind run-time dlsym() resolution.

Why this exists
---------------
OLLVM (BinKit's `sub`/`bcf`/`fla`/`all`) does NOT hide imports: every binary
in Data_RQ5_RQ6 keeps the full dynamic symbol table and plaintext API names.
To build an "import-hidden" variant *on the same BinKit sources, differing
only at compile time*, force-include the header this script emits:

    CC = clang                       # the compiler BinKit already uses
    CFLAGS += -include hide_imports.h
    LDFLAGS += -ldl

Each call to a hidden function (e.g. `malloc(n)`) is rewritten by a macro to a
tiny wrapper that, on first use, decodes the XOR-obfuscated API name and
resolves it with `dlsym(RTLD_DEFAULT, name)`. Result:

  * `nm -D` no longer lists the hidden functions (only `dlsym` remains),
  * `strings` does not show the hidden API names (stored XOR-encoded),
  * stage 0 recovers them: `preprocessing/qiling_scripts/hook_imports.py`
    hooks dlsym and records the decoded name at the call  ->  shows up in
    `recovered_imports.json` / `recovered_anchors.json` (source "dlsym").

This mirrors the hand-written `preprocessing/tests/samples/test_hidden.c`,
generalised to an arbitrary function list so it can be applied to real
programs at build time.

Limits (by design)
------------------
  * Variadic functions (printf, fprintf, snprintf, ...) cannot be forwarded
    through a fixed-signature pointer, so they are NOT in the default list.
    Leave them as normal imports, or hide only their `v*` variants yourself.
  * Only functions with a known prototype (see SIGS below) can be hidden,
    because the wrapper must cast the resolved pointer to the right type.
  * Macro redirection can, in rare cases, clash with a local identifier of
    the same name (a struct field called `free`, etc.). If one program fails
    to build, drop that name from --funcs for that program.

Usage
-----
    python gen_hide_header.py                 > hide_imports.h          # default set
    python gen_hide_header.py --funcs malloc,free,strlen,strcmp,memcpy > hide_imports.h
    python gen_hide_header.py --list          # print the known function names
    python gen_hide_header.py --key 0x3C      > hide_imports.h          # different XOR key
"""
from __future__ import annotations

import argparse
import sys

# name -> (return_type, [arg_types...]).  Non-variadic libc only.
SIGS: dict[str, tuple[str, list[str]]] = {
    # memory
    "malloc":  ("void *", ["size_t"]),
    "calloc":  ("void *", ["size_t", "size_t"]),
    "realloc": ("void *", ["void *", "size_t"]),
    "free":    ("void",   ["void *"]),
    # mem ops
    "memcpy":  ("void *", ["void *", "const void *", "size_t"]),
    "memmove": ("void *", ["void *", "const void *", "size_t"]),
    "memset":  ("void *", ["void *", "int", "size_t"]),
    "memcmp":  ("int",    ["const void *", "const void *", "size_t"]),
    "memchr":  ("void *", ["const void *", "int", "size_t"]),
    # strings
    "strlen":  ("size_t", ["const char *"]),
    "strnlen": ("size_t", ["const char *", "size_t"]),
    "strcmp":  ("int",    ["const char *", "const char *"]),
    "strncmp": ("int",    ["const char *", "const char *", "size_t"]),
    "strcpy":  ("char *", ["char *", "const char *"]),
    "strncpy": ("char *", ["char *", "const char *", "size_t"]),
    "strcat":  ("char *", ["char *", "const char *"]),
    "strncat": ("char *", ["char *", "const char *", "size_t"]),
    "strchr":  ("char *", ["const char *", "int"]),
    "strrchr": ("char *", ["const char *", "int"]),
    "strstr":  ("char *", ["const char *", "const char *"]),
    "strdup":  ("char *", ["const char *"]),
    "strtol":  ("long",   ["const char *", "char **", "int"]),
    "atoi":    ("int",    ["const char *"]),
    "getenv":  ("char *", ["const char *"]),
    # stdio (non-variadic)
    "puts":    ("int",    ["const char *"]),
    "fputs":   ("int",    ["const char *", "FILE *"]),
    "fopen":   ("FILE *", ["const char *", "const char *"]),
    "fclose":  ("int",    ["FILE *"]),
    "fread":   ("size_t", ["void *", "size_t", "size_t", "FILE *"]),
    "fwrite":  ("size_t", ["const void *", "size_t", "size_t", "FILE *"]),
    # unistd
    "open":    ("int",    ["const char *", "int"]),
    "close":   ("int",    ["int"]),
    "read":    ("long",   ["int", "void *", "size_t"]),
    "write":   ("long",   ["int", "const void *", "size_t"]),
    # process
    "exit":    ("void",   ["int"]),
    "abort":   ("void",   []),
}

DEFAULT = [
    "malloc", "calloc", "realloc", "free",
    "memcpy", "memmove", "memset", "memcmp",
    "strlen", "strcmp", "strncmp", "strcpy", "strncpy", "strcat", "strncat",
    "strchr", "strrchr", "strstr", "strdup",
    "getenv", "puts", "fopen", "fclose",
]


def enc(name: str, key: int) -> str:
    """XOR-encode `name`; terminator is stored as KEY (decodes to 0)."""
    body = ", ".join(f"0x{b ^ key:02x}" for b in name.encode()) + f", 0x{key:02x}"
    return "{" + body + "}"


def fnptr(ret: str, args: list[str]) -> str:
    """Abstract function-pointer type, for a cast: `ret (*)(args)`."""
    return f"{ret} (*)({', '.join(args) if args else 'void'})"


def ptr_var(ret: str, args: list[str], var: str) -> str:
    """Function-pointer *variable* declaration: `ret (*var)(args)`."""
    return f"{ret} (*{var})({', '.join(args) if args else 'void'})"


def wrapper(name: str, ret: str, args: list[str], idx: int, key: int) -> str:
    params = ", ".join(f"{t} a{i}" for i, t in enumerate(args))
    call_args = ", ".join(f"a{i}" for i in range(len(args)))
    ret_kw = "" if ret == "void" else "return "
    cast = fnptr(ret, args)
    lines = [
        f"static unsigned char __hi_n{idx}[] = {enc(name, key)};",
        f"static inline {ret} __hi_f{idx}({params if params else 'void'}) {{",
        f"    static {ptr_var(ret, args, 'p')};",
        f"    if (!p) {{ unsigned char nm[48]; __hi_decode(nm, __hi_n{idx});"
        f" p = ({cast})dlsym(RTLD_DEFAULT, (const char *)nm); }}",
        f"    {ret_kw}p({call_args});",
        "}",
        f"#undef {name}",  # glibc declares some of these as fortified macros
        f"#define {name} __hi_f{idx}",
    ]
    return "\n".join(lines)


def generate(funcs: list[str], key: int) -> str:
    unknown = [f for f in funcs if f not in SIGS]
    if unknown:
        sys.exit(f"error: no signature for: {', '.join(unknown)} "
                 f"(add it to SIGS or drop it from --funcs)")
    out = [
        "/* AUTO-GENERATED by preprocessing/tools/hide_imports/gen_hide_header.py",
        f" * Hidden imports ({len(funcs)}): {', '.join(funcs)}",
        " * Force-include this file (clang/gcc -include hide_imports.h) and link -ldl.",
        " * Do not edit by hand; re-run the generator instead. */",
        "#ifndef HIDE_IMPORTS_H",
        "#define HIDE_IMPORTS_H",
        "/* Pull in the real prototypes/typedefs FIRST, before any macro below,",
        " * so the macros only rewrite call sites in the program's own code and",
        " * never clash with the library's own declarations. */",
        "#include <dlfcn.h>",
        "#include <stddef.h>",
        "#include <stdio.h>",
        "#include <stdlib.h>",
        "#include <string.h>",
        "#include <unistd.h>",
        f"#define HI_KEY 0x{key:02x}",
        "/* decode XOR'd name into dst; input ends at the byte equal to HI_KEY */",
        "static inline void __hi_decode(unsigned char *dst, const unsigned char *src) {",
        "    while (*src != HI_KEY) *dst++ = (unsigned char)(*src++ ^ HI_KEY);",
        "    *dst = 0;",
        "}",
        "",
    ]
    for i, name in enumerate(funcs):
        ret, args = SIGS[name]
        out.append(wrapper(name, ret, args, i, key))
        out.append("")
    out.append("#endif /* HIDE_IMPORTS_H */")
    return "\n".join(out) + "\n"


def main() -> None:
    ap = argparse.ArgumentParser(description=__doc__,
                                 formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--funcs", help="comma-separated list (default: a curated safe set)")
    ap.add_argument("--key", default="0x5a", help="XOR key byte (default 0x5a)")
    ap.add_argument("--list", action="store_true", help="print known function names and exit")
    args = ap.parse_args()

    if args.list:
        print(" ".join(sorted(SIGS)))
        return
    key = int(args.key, 0)
    if not (0 < key < 256):
        sys.exit("error: --key must be a single non-zero byte (0x01..0xff)")
    funcs = [f.strip() for f in args.funcs.split(",")] if args.funcs else DEFAULT
    sys.stdout.write(generate(funcs, key))


if __name__ == "__main__":
    main()
