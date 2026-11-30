"""IDAPython: collect the facts needed to attach recovered anchors to functions.

Runs inside IDA on the *same* database the Co2FuLL dependency graph (.dg) was
exported from, so every address and function start matches the graph. It only
gathers facts; deciding which function *uses* an anchor is done outside IDA
(augment_dg.attach_anchors), where it can be unit-tested.

  idat -A -S"anchor_facts.py <recovered_anchors.json> <out_facts.json>" <db.i64>

Output:
  {"imagebase", "ptr_size", "init_array_funcs": [...], "functions": {ea: name},
   "anchors": [ {"i": index in anchors, "range": [lo, hi] | null,
                 "item_head", "item_name", "segment", "fixup": bool,
                 "refs": [{"frm", "func", "type": "R"|"W"|"O"|"other", "to"}],
                 "slot_names": {slot: name},
                 "used_at": [{"ea", "func"}],
                 "hints": {field: {"ea", "func"}}} ]}
"""
import json

import ida_auto
import ida_bytes
import ida_fixup
import ida_funcs
import ida_ida
import ida_nalt
import ida_pro
import ida_segment
import ida_xref
import idautils
import idc

XREF_TYPES = {ida_xref.dr_R: "R", ida_xref.dr_W: "W", ida_xref.dr_O: "O"}
MAX_HEAD_GAP = 16      # a scanned string may start a few bytes after its variable


def _hex(a):
    return None if a is None else "%#x" % a


def _func(ea):
    f = ida_funcs.get_func(ea)
    return _hex(f.start_ea) if f else None


def _int(x):
    return None if x is None else int(x, 16)


def _refs_to(ea_lo, ea_hi):
    out = []
    for ea in range(ea_lo, ea_hi):
        for x in idautils.XrefsTo(ea, 0):
            if x.iscode:
                continue
            out.append({"frm": _hex(x.frm), "func": _func(x.frm),
                        "type": XREF_TYPES.get(x.type, "other"), "to": _hex(ea)})
    return out


def _init_array_funcs(ptr_size):
    funcs = []
    for name in (".init_array", ".ctors"):
        seg = ida_segment.get_segm_by_name(name)
        if not seg:
            continue
        ea = seg.start_ea
        while ea + ptr_size <= seg.end_ea:
            target = ida_bytes.get_qword(ea) if ptr_size == 8 else ida_bytes.get_dword(ea)
            f = _func(target)
            if f and f not in funcs:
                funcs.append(f)
            ea += ptr_size
    return funcs


def _seg_name(ea):
    s = ida_segment.getseg(ea)
    return ida_segment.get_segm_name(s) if s else None


def collect(anchors, ptr_size):
    out = []
    for i, a in enumerate(anchors):
        fact = {"i": i, "range": None, "refs": [], "used_at": [], "hints": {}}
        data = _int(a.get("data_addr"))
        if a["kind"] == "import":
            fact["slot_names"] = {}
            for slot in [_int(s) for s in a.get("slots") or []] or ([data] if data else []):
                fact["refs"] += _refs_to(slot, slot + 1)
                fact["slot_names"][_hex(slot)] = idc.get_name(slot)
            for key in ("resolver_call_site",):
                if a.get(key):
                    fact["hints"][key] = {"ea": a[key], "func": _func(_int(a[key]))}
        elif data is not None:
            size = a.get("size") or len(a["value"])
            lo, hi = data, data + size + 1                     # + NUL
            head = idc.get_item_head(data)
            if head != idc.BADADDR and 0 < data - head <= MAX_HEAD_GAP:
                lo = head
            fact["range"] = [_hex(lo), _hex(hi)]
            fact["item_head"] = _hex(head)
            fact["item_name"] = idc.get_name(head)
            fact["segment"] = _seg_name(data)
            fact["refs"] = _refs_to(lo, hi)
            # a run-time "string" made of relocated pointer bytes (PIE: 0x5555...
            # -> "UUUU") is not a decrypted string
            fact["fixup"] = any(ida_fixup.exists_fixup(ea)
                                for ea in range(max(0, lo - ptr_size + 1), hi))
        for ea in a.get("used_at") or []:
            fact["used_at"].append({"ea": ea, "func": _func(_int(ea))})
        for key in ("decoded_at", "decoding_routine", "function", "program_counter"):
            if a.get(key):
                fact["hints"][key] = {"ea": a[key], "func": _func(_int(a[key]))}
        out.append(fact)
    return out


def main():
    anchors_path, out_path = idc.ARGV[1], idc.ARGV[2]
    ida_auto.auto_wait()
    doc = json.load(open(anchors_path))
    anchors = doc["anchors"] if isinstance(doc, dict) else doc
    ptr_size = 8 if ida_ida.inf_is_64bit() else 4
    res = {"imagebase": _hex(ida_nalt.get_imagebase()), "ptr_size": ptr_size,
           "input_file": ida_nalt.get_root_filename(),
           "init_array_funcs": _init_array_funcs(ptr_size),
           "functions": {_hex(f): ida_funcs.get_func_name(f) for f in idautils.Functions()},
           "anchors": collect(anchors, ptr_size)}
    with open(out_path, "w") as f:
        json.dump(res, f, indent=1)


if __name__ == "__main__":
    code = 0
    try:
        main()
    except Exception:
        import traceback
        traceback.print_exc()
        code = 1
    ida_pro.qexit(code)
