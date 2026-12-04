"""STEP 0.2b — design 8.2 'Test string recovery' + import recovery."""
import pytest

from binutil import extract_strings, load_binary
from conftest import HIDDEN_APIS, HIDDEN_STRINGS, SUBJECT_LITERALS, sample
import config as pp_config
from recover_imports import (buffer_leftover, mark_tcache_headers, parse_floss_output, parse_floss_records,
                             recover_imports, recover_strings, recover_strings_dynamic,
                             recover_strings_floss, recover_strings_floss_detailed)

ANCHOR_KEYS = {"kind", "value", "source", "data_addr", "used_at"}
HIDDEN_SAMPLES = ["test_hidden", "test_hidden_pie"]          # non-PIE (clang) / PIE (gcc)
# every call through a p_<api> pointer in test_hidden.c: api -> {function: number of calls}
HIDDEN_CALLS = {"puts": {"main": 3}, "snprintf": {"main": 1}, "free": {"main": 1},
                "strlen": {"copy_secret": 1}, "malloc": {"copy_secret": 1},
                "memset": {"copy_secret": 1}, "strcpy": {"copy_secret": 1}}
# decoded global -> (variable, function that calls decode() on it)
HIDDEN_DECODED = {"Hello, hidden world!": ("enc_msg1", "main"),
                  "secret message decoded": ("enc_msg2", "copy_secret"),
                  "value=%d": ("enc_fmt", "main")}


def _elf_symbols(path, kinds=("STT_OBJECT", "STT_FUNC")) -> dict:
    from elftools.elf.elffile import ELFFile
    with open(path, "rb") as f:
        symtab = ELFFile(f).get_section_by_name(".symtab")
        return {s.name: (s["st_value"], s["st_size"]) for s in symtab.iter_symbols()
                if s["st_info"]["type"] in kinds and s.name}


def _func_of(addr: int, funcs: dict) -> str | None:
    for name, (start, size) in funcs.items():
        if start <= addr < start + size:
            return name
    return None


def test_parse_floss_json():
    doc = ('{"strings": {"decoded_strings": [{"string": "abc1"}], '
           '"stack_strings": [{"string": "abc1"}, {"string": "xyz2"}], "tight_strings": []}}')
    assert parse_floss_output(doc) == ["abc1", "xyz2"]


def test_static_baseline():
    """Before recovery: hidden sample shows neither its APIs nor its messages."""
    hidden = load_binary(sample("test_hidden"))
    assert not HIDDEN_APIS & set(hidden.imports)
    static = set(extract_strings(hidden.data))
    assert not any(s in static for s in HIDDEN_STRINGS)
    sobf_static = set(extract_strings(sample("test_ollvm_sobf").read_bytes()))
    assert sum(lit in sobf_static for lit in SUBJECT_LITERALS) <= 1   # design: 0–1
    clean_static = set(extract_strings(sample("test_clean").read_bytes()))
    assert sum(lit in clean_static for lit in SUBJECT_LITERALS) >= 3  # design: >= 3


FLOSS_DOC = """{"metadata": {"imagebase": 33554432},
 "strings": {
  "decoded_strings": [
    {"address": 33570848, "address_type": "GLOBAL", "decoded_at": 33558765,
     "decoding_routine": 33559264, "encoding": "ASCII", "string": "hello world"},
    {"address": 2526412800, "address_type": "HEAP", "decoded_at": 33558800,
     "decoding_routine": 33559264, "encoding": "ASCII", "string": "on the heap"}],
  "stack_strings": [
    {"function": 33558528, "string": "stackstr", "encoding": "ASCII",
     "program_counter": 33558600, "stack_pointer": 0, "original_stack_pointer": 0,
     "offset": 0, "frame_offset": 0}],
  "tight_strings": [
    {"function": 33558528, "string": "ab", "encoding": "ASCII",
     "program_counter": 33558610, "stack_pointer": 0, "original_stack_pointer": 0,
     "offset": 0, "frame_offset": 0}]}}"""


def test_parse_floss_records_keeps_locations():
    """C1: FLOSS location info survives; PIE addresses go back to link-time VAs."""
    recs = parse_floss_records(FLOSS_DOC, link_base=0)        # PIE: FLOSS base 0x2000000
    assert all(ANCHOR_KEYS <= set(r) for r in recs)
    by = {r["value"]: r for r in recs}
    assert set(by) == {"hello world", "on the heap", "stackstr"}       # "ab" < MIN_LEN
    g = by["hello world"]
    assert (g["source"], g["data_addr"]) == ("floss_decoded", "0x4020")
    # where the string was produced is kept apart from used_at (FLOSS does not see uses)
    assert g["used_at"] == []
    assert (g["decoded_at"], g["decoding_routine"]) == ("0x10ed", "0x12e0")
    assert by["on the heap"]["data_addr"] is None                       # emulator heap address
    st = by["stackstr"]
    assert (st["source"], st["used_at"]) == ("floss_stack", [])
    assert (st["function"], st["program_counter"]) == ("0x1000", "0x1048")
    # non-PIE (link base == FLOSS base): unchanged
    assert parse_floss_records(FLOSS_DOC, link_base=0x2000000)[0]["data_addr"] == "0x2004020"
    with pytest.raises(ValueError):
        parse_floss_records("not json")


def test_floss_status_missing(monkeypatch, tmp_path):
    """C2: "FLOSS not installed" is not reported as "no strings"."""
    monkeypatch.setattr(pp_config, "FLOSS_BIN", "floss-does-not-exist")
    rep = recover_strings_floss_detailed(tmp_path / "x")
    assert rep["status"] == "missing" and rep["records"] == []


@pytest.mark.parametrize("script,status", [
    ("sleep 5", "timeout"),
    ("echo 'MemoryError' >&2; exit 1", "error"),
    ("echo garbage", "error"),
    ('echo \'{"metadata": {"imagebase": 0}, "strings": {}}\'', "ok"),
])
def test_floss_status_kinds(monkeypatch, tmp_path, script, status):
    fake = tmp_path / "floss"
    fake.write_text(f"#!/bin/sh\n{script}\n")
    fake.chmod(0o755)
    monkeypatch.setattr(pp_config, "FLOSS_BIN", str(fake))
    rep = recover_strings_floss_detailed(sample("test_hidden"), timeout=1)
    assert rep["status"] == status, rep
    assert rep["records"] == []
    if status == "error":
        assert rep["error"]
    details = {}
    monkeypatch.setattr(pp_config, "FLOSS_TIMEOUT", 1)
    recover_strings(sample("test_hidden"), None, details=details, use_floss=True)
    assert details["floss_status"] == status and details["dynamic_status"] == "disabled"


@pytest.mark.slow
@pytest.mark.parametrize("name", HIDDEN_SAMPLES)
def test_floss_records_hidden(name):
    """C1 on real FLOSS output, non-PIE and PIE (FLOSS maps PIE at 0x2000000):
    data_addr is the global's link-time VA, decoded_at lies in the function that
    decodes the string, decoding_routine is decode()."""
    rep = recover_strings_floss_detailed(sample(name))
    if rep["status"] == "missing":
        pytest.skip("floss not installed")
    assert rep["status"] == "ok", rep
    syms = _elf_symbols(sample(name))
    funcs = _elf_symbols(sample(name), ("STT_FUNC",))
    for value, (var, user) in HIDDEN_DECODED.items():
        recs = [r for r in rep["records"] if r["value"] == value]
        assert recs, value
        for r in recs:
            assert r["used_at"] == []
            assert int(r["data_addr"], 16) == syms[var][0], r
        routines = {_func_of(int(r["decoding_routine"], 16), funcs) for r in recs}
        # FLOSS also reports copy_secret as a "decoder" of msg2 (it returns a copy):
        # decoding_routine / decoded_at are hints, not the function that uses it (B5)
        assert "decode" in routines and routines <= {"decode", "copy_secret"}, recs
        assert user in {_func_of(int(r["decoded_at"], 16), funcs) for r in recs}, recs


@pytest.mark.qiling
@pytest.mark.parametrize("name", HIDDEN_SAMPLES)
def test_dynamic_imports_hidden(rootfs, name):
    details = {}
    imports = recover_imports(sample(name), rootfs, "linux", details)
    assert details["status"] == "ok", details["error"]
    assert set(imports.values()) == HIDDEN_APIS
    assert details["libraries"] == ["libc.so.6"]
    syms = _elf_symbols(sample(name))
    funcs = _elf_symbols(sample(name), ("STT_FUNC",))
    pvars = {n[2:]: a for n, (a, _) in syms.items() if n.startswith("p_")}
    assert set(pvars) == HIDDEN_APIS
    # every API must be mapped to the global pointer it is stored in (p_<api>);
    # on the PIE this only holds once the load base is removed
    for rec in details["records"]:
        assert [int(x, 16) for x in rec["slots"]] == [pvars[rec["api"]]], rec
    # A1: the classification is kept as anchor records
    anchors = details["anchors"]
    assert sorted(a["value"] for a in anchors) == sorted(HIDDEN_APIS)
    for a in anchors:
        assert ANCHOR_KEYS <= set(a) and a["kind"] == "import" and a["source"] == "dlsym"
        assert a["library"] == "libc.so.6"
        assert int(a["data_addr"], 16) == pvars[a["value"]]
        assert _func_of(int(a["resolver_call_site"], 16), funcs) == "resolve"
        # every call made on the run path has its own call site, in the right function
        # (malloc included: libc runs it inside dlopen before dlsym returns it)
        got: dict = {}
        for c in a["used_at"]:
            f = _func_of(int(c, 16), funcs)
            got[f] = got.get(f, 0) + 1
        assert got == HIDDEN_CALLS[a["value"]], (a["value"], a["used_at"], got)


@pytest.mark.qiling
def test_qiling_timeout_is_reported(rootfs):
    """A run cut short by the time budget is not reported as ok."""
    from qiling_scripts.hook_imports import recover_dynamic_imports_detailed
    rep = recover_strings_dynamic(sample("test_hidden"), rootfs, timeout_us=1000)
    assert rep["status"] == "timeout" and rep["error"], rep["error"]
    assert "Hello, hidden world!" not in rep["stdout"]
    det = recover_dynamic_imports_detailed(str(sample("test_hidden")), rootfs, timeout_us=1000)
    assert det["status"] == "timeout", det
    details: dict = {}
    pp_timeout = pp_config.QILING_TIMEOUT_US
    try:
        pp_config.QILING_TIMEOUT_US = 1000
        recover_strings(sample("test_hidden"), rootfs, use_floss=False, details=details)
    finally:
        pp_config.QILING_TIMEOUT_US = pp_timeout
    assert details["dynamic_status"] == "timeout"


@pytest.mark.parametrize("raises,exits,sleep_s,status", [
    (None, True, 0, "ok"),
    (None, False, 0.02, "timeout"),          # Qiling returned normally at the budget
    (RuntimeError("UcError"), False, 0.02, "timeout"),
    (RuntimeError("UcError"), False, 0, "error"),
    (None, False, 0, "incomplete"),
])
def test_run_with_status(raises, exits, sleep_s, status):
    """Qiling's run() returns or raises at the budget; neither may look like ok."""
    import time
    from types import SimpleNamespace
    from qiling_scripts.common import run_with_status
    hooks = {}

    class FakeOs:
        def set_syscall(self, name, cb, _when):
            hooks[name] = cb

    def run(timeout):
        time.sleep(sleep_s)
        if exits:
            hooks["exit_group"](None, 0)
        if raises:
            raise raises
    rep = run_with_status(SimpleNamespace(os=FakeOs(), run=run), timeout_us=20_000)
    assert rep["status"] == status, rep
    assert (rep["error"] is None) == (status == "ok")


MSG = "secret message decoded"                    # 22 chars; tcache keeps MSG[16:] = "ecoded"
CHUNK = 0x4092E0                                  # malloc'd data (16-aligned), as in a real run
TAIL = CHUNK + 16                                 # where MSG[16:] stays after free()


@pytest.mark.parametrize("frag", ["ecoded", "&ecoded", "Oecoded", "!=ecoded", "U\"M)Q;@Oecoded"])
def test_buffer_leftover_tcache_marked(frag):
    """free() overwrote next + random tcache_key (seen: up to 8 printable key bytes)."""
    addr = TAIL - (len(frag) - len("ecoded"))
    got = buffer_leftover(frag, {MSG, frag}, addr=addr)
    assert got == {"reason": "tcache_tail", "of": MSG}, got


def _keep(s, others, addr):
    got = buffer_leftover(s, others | {s}, addr=addr)
    return got is None or got["reason"] != "tcache_tail"


MOD_A = "Error: module A failed to open file"
MOD_B = "Error: module B failed to open file"


@pytest.mark.parametrize("s,others", [
    # share an ending with a longer string, not a tcache cut
    ("my.conf", {"/etc/app.conf"}),
    ("GetValue", {"SetDefaultValue"}),
    ("mypassword", {"Enter password"}),
    ("mypassword", {"Please enter your password"}),       # long, but rest = "r password"
    ("my_config_value", {"SetDefaultValue"}),
    ("value=42", {MSG}),
    (MSG, {MSG}),
    ("hello", set()),
    # messages that differ in a few leading characters: neither is junk of the other
    (MOD_A, {MOD_B}),
    (MOD_B, {MOD_A}),
    ("/home/user/data/input.txt", {"/var/cache/data0/input.txt"}),
    ("/tmp/config.json", {"/usr/local/share/config.json"}),
    # more than 8 junk bytes in front of MSG[16:] cannot come from the key
    ("0123456789Xecoded", {MSG}),
])
@pytest.mark.parametrize("addr", [CHUNK, CHUNK + 0x40, CHUNK + 4, CHUNK + 8])
def test_buffer_leftover_keeps_real_strings(s, others, addr):
    """At malloc-aligned addresses (where a heap string returned by malloc lives)
    and a few others. Known limit: see test_buffer_leftover_rules_are_both_needed."""
    assert _keep(s, others, addr)


def test_buffer_leftover_rules_are_both_needed():
    # "/tmp" (4 chars) fits in the key, so only alignment separates it: at a
    # malloc-aligned address the implied chunk start (addr + 4 - 16) is not aligned
    s, orig = "/tmp/config.json", "/usr/local/share/config.json"
    assert _keep(s, {orig}, CHUNK)
    # KNOWN LIMIT: at addr = 12 mod 16 (e.g. inside a struct or a stdio buffer;
    # "value=42" sat at 0x4072fc in a real run) it looks exactly like a cut
    assert not _keep(s, {orig}, CHUNK + 12)
    assert not _keep(s, {orig}, 0x4072FC)
    # MOD_A vs MOD_B: 16 differing leading chars > 8 junk bytes, at any alignment
    for addr in range(CHUNK, CHUNK + 16):
        assert _keep(MOD_A, {MOD_B}, addr)
    # misaligned cut of a real fragment is not tcache
    assert _keep("&ecoded", {MSG}, TAIL - 1 + 3)
    # no address -> never tcache_tail
    assert _keep("ecoded", {MSG}, None)


def test_tcache_header_junk_marked_by_address():
    """Random tcache_key bytes forming their own printable run, seen in a real
    run: ".w#(4" at 0x4092ea, then "ecoded" at 0x4092f0 (chunk data 0x4092e0)."""
    tail = {"reason": "tcache_tail", "of": MSG}
    heap = [(0x4072FC, "value=42", None), (0x4092EA, ".w#(4", None),
            (0x4092F0, "ecoded", tail),
            (0x4092D0, "abcd", None),            # before the chunk: kept
            (0x4092EC, "w#(4ecoded", None)]       # crosses the header end: not header junk
    got = {s: lo for _, s, lo in mark_tcache_headers(heap)}
    assert got[".w#(4"] == {"reason": "tcache_header", "of": MSG}
    assert got["value=42"] is None and got["abcd"] is None and got["w#(4ecoded"] is None
    assert got["ecoded"] == tail
    # junk in front of the tail moves the chunk start back accordingly
    got = mark_tcache_headers([(0x4092E2, "1234", None), (0x4092EE, "{(ecoded", tail)])
    assert got[0][2] == {"reason": "tcache_header", "of": MSG}


def test_buffer_leftover_weak_tail_is_only_a_hint():
    # proper suffix at another offset: marked as weak, never as tcache_tail
    assert buffer_leftover("password", {"Enter password"}, addr=CHUNK) == \
        {"reason": "tail_of", "of": "Enter password"}
    assert buffer_leftover("ecoded", {MSG}, ptr_size=4, addr=TAIL) == \
        {"reason": "tail_of", "of": MSG}
    # 32-bit: the header is 8 bytes -> MSG[8:] = "essage decoded"
    assert buffer_leftover("essage decoded", {MSG}, ptr_size=4, addr=CHUNK + 8)["reason"] \
        == "tcache_tail"
    assert buffer_leftover("sage decoded", {MSG}, ptr_size=4, addr=CHUNK + 8)["reason"] == "tail_of"


@pytest.mark.qiling
def test_dynamic_strings_sobf(rootfs):
    """OLLVM -sobf encrypts every literal; they appear after emulation."""
    rep = recover_strings_dynamic(sample("test_ollvm_sobf"), rootfs)
    assert rep["status"] == "ok" and rep["error"] is None
    recovered = set(rep["strings"])
    missing = [lit for lit in SUBJECT_LITERALS if lit not in recovered]
    assert not missing, missing


@pytest.mark.qiling
@pytest.mark.parametrize("name", HIDDEN_SAMPLES)
def test_dynamic_strings_hidden(rootfs, name):
    rep = recover_strings_dynamic(sample(name), rootfs)
    assert rep["status"] == "ok", rep["error"]
    assert set(HIDDEN_STRINGS) <= set(rep["strings"])
    assert (int(rep["load_base"], 16) != 0) == name.endswith("_pie")
    # B1: strings decrypted in place keep the link-time address of their global
    syms = _elf_symbols(sample(name))
    image = {r["value"]: r for r in rep["records"] if r["source"] == "dynamic_image"}
    for value, var in (("Hello, hidden world!", "enc_msg1"), ("value=%d", "enc_fmt"),
                       ("secret message decoded", "enc_msg2"), ("snprintf", "enc_snprintf"),
                       ("malloc", "enc_malloc")):
        assert int(image[value]["data_addr"], 16) == syms[var][0], image[value]
    assert all(ANCHOR_KEYS <= set(r) for r in rep["records"])
    assert HIDDEN_APIS <= set(rep["strings"])          # decoded API names too
    assert "Hello, hidden world!" in rep["stdout"]
    # tcache fragments ("?ecoded", nondeterministic) are left out of the flat list
    # but kept, marked, in the records
    assert not any(s.endswith("ecoded") and s != MSG for s in rep["strings"])
    for r in rep["records"]:
        if r["value"].endswith("ecoded") and r["value"] != MSG:
            assert r["suspect_leftover"] == {"reason": "tcache_tail", "of": MSG}, r
    # what is left in the flat list from the heap is exactly the snprintf output
    heap_values = {r["value"] for r in rep["records"] if r["source"] == "dynamic_heap"}
    assert heap_values & set(rep["strings"]) == {"value=42"}, rep["records"]
    assert all("suspect_leftover" in r for r in rep["records"] if r["source"] == "dynamic_heap")


@pytest.mark.slow
def test_floss_decodes_hidden_strings():
    floss = recover_strings_floss(sample("test_hidden"))
    if not floss:
        pytest.skip("floss not installed")
    assert "Hello, hidden world!" in floss
    assert "secret message decoded" in floss


@pytest.mark.slow
@pytest.mark.qiling
def test_recover_strings_merged(rootfs):
    details = {}
    merged = recover_strings(sample("test_hidden"), rootfs, details=details, use_floss=True)
    assert len(merged) == len(set(merged))
    assert set(HIDDEN_STRINGS) <= set(merged)
    assert details["floss_status"] in ("ok", "missing")
    assert details["dynamic_status"] == "ok"
    # the flat list = every record except strong freed-buffer leftovers
    strong = {r["value"] for r in details["records"]
              if (r.get("suspect_leftover") or {}).get("reason") in ("tcache_tail", "tcache_header")}
    assert set(merged) == {r["value"] for r in details["records"]} - strong
    assert not any(s.endswith("ecoded") and s != MSG for s in merged), merged
