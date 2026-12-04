"""IDAPython: name the pointer slots of recovered imports (milestone 3, A5).

Run on the analysed database *before* exporting pseudocode with
IDA_scripts/IDA_code/IDA_code.py, so Hex-Rays shows `ptr_puts(msg)` (or
`puts(msg)`) instead of `qword_4040A8(msg)` / `p_puts(msg)`:

  idat -A -S"name_imports.py <recovered_anchors.json> <report.json> [plain|ptr]" <db.i64>

mode:
  plain  — (default) slot named <api>, as in a clean build's pseudocode; when the
           name is taken, e.g. by the PLT thunk of a static import, IDA adds a
           suffix. test_hidden vs its clean build: 8/8 calls match, token
           similarity 0.73 (evaluate_pseudocode.py)
  ptr    — slot named ptr_<api> (ablation: shows the call goes through a
           pointer; 1/8 calls match, similarity 0.68)
For each slot the type becomes "pointer to the API's prototype" when IDA's type
libraries know the API (Hex-Rays then shows the right arguments too).
Only names and types change: no function is created, deleted or moved; the
report lists the functions before and after so a caller can check it.

Report: {"mode", "slots": [{"slot", "api", "old_name", "new_name", "typed"}],
         "functions_before", "functions_after"}  (functions: [[start, end], ...])
"""
import json

import ida_auto
import ida_segment
import ida_funcs
import ida_name
import ida_pro
import ida_typeinf
import idautils
import idc


def _hex(a):
    return "%#x" % a


def normalize_api(name):
    name = name.split("@")[0].strip(".")
    for p in ("__imp___", "__imp_", "_imp__"):
        if name.startswith(p):
            name = name[len(p):]
    return name


def _functions():
    return [[_hex(f), _hex(idc.get_func_attr(f, idc.FUNCATTR_END))] for f in idautils.Functions()]


def _api_ptr_type(api):
    """Pointer to the API's prototype from the loaded type libraries (gnulnx_x64,
    mssdk, ...), where prototypes are symbols, not named types."""
    til = ida_typeinf.get_idati()
    sym = ida_typeinf.get_named_type(til, api, ida_typeinf.NTF_SYMU)
    if not sym:
        return None
    tif = ida_typeinf.tinfo_t()
    if not tif.deserialize(til, sym[1], sym[2]) or not tif.is_func():
        return None
    ptr = ida_typeinf.tinfo_t()
    ptr.create_ptr(tif)
    return ptr


def name_slots(anchors, mode):
    rows, done = [], set()
    for a in anchors:
        if a.get("kind") != "import":
            continue
        api = normalize_api(a["value"])
        slots = a.get("slots") or ([a["data_addr"]] if a.get("data_addr") else [])
        for s in slots:
            ea = int(s, 16)
            if ea in done or ida_segment.getseg(ea) is None:          # .bss: not 'loaded'
                continue
            done.add(ea)
            want = ("ptr_" + api) if mode == "ptr" else api
            old = idc.get_name(ea)
            ok = ida_name.set_name(ea, want, ida_name.SN_NOWARN | ida_name.SN_NOCHECK
                                   | ida_name.SN_FORCE)
            typed = False
            ptr = _api_ptr_type(api)
            if ptr is not None:
                typed = bool(ida_typeinf.apply_tinfo(ea, ptr, ida_typeinf.TINFO_DEFINITE))
            rows.append({"slot": _hex(ea), "api": api, "old_name": old,
                         "new_name": idc.get_name(ea) if ok else old, "typed": typed})
    return rows


def main():
    anchors_path, out_path = idc.ARGV[1], idc.ARGV[2]
    mode = idc.ARGV[3] if len(idc.ARGV) > 3 else "plain"
    if mode not in ("ptr", "plain"):
        raise ValueError("mode must be ptr or plain, not %r" % mode)
    ida_auto.auto_wait()
    doc = json.load(open(anchors_path))
    anchors = doc["anchors"] if isinstance(doc, dict) else doc
    before = _functions()
    rows = name_slots(anchors, mode)
    ida_auto.auto_wait()
    rep = {"mode": mode, "slots": rows, "functions_before": before, "functions_after": _functions()}
    with open(out_path, "w") as f:
        json.dump(rep, f, indent=1)


if __name__ == "__main__":
    code = 0
    try:
        main()
    except Exception:
        import traceback
        traceback.print_exc()
        code = 1
    ida_pro.qexit(code)
