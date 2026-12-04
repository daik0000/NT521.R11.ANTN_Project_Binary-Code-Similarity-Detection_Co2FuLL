"""IDAPython: collect the facts needed to attach recovered anchors to functions.

Runs inside IDA on the *same* database the Co2FuLL dependency graph (.dg) was
exported from, so every address and function start matches the graph. It only
gathers facts; deciding which function *uses* an anchor is done outside IDA
(augment_dg.attach_anchors), where it can be unit-tested.

  idat -A -S"anchor_facts.py <recovered_anchors.json> <out_facts.json>" <db.i64>

Output:
  {"imagebase", "ptr_size", "init_array_funcs": [...], "functions": {ea: name},
   "anchors": [ {"i": index in anchors, "range": [lo, hi] | null,
                 "item_head", "item_name", "item_scalar", "segment", "fixup": bool,
                 "refs": [{"frm", "func", "type": "R"|"W"|"O"|"other", "to"}],
                 "slot_names": {slot: name},
                 "used_at": [{"ea", "func"}],
                 "hints": {field: {"ea", "func"}},
                 "stack_stores": [[base_reg, disp, size, value], ...]   (FLOSS stack
                     strings, x86/x86-64 only: constants the function writes to its
                     frame, directly or through a register loaded with a constant)
               } ]}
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
import ida_ua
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


def _signed(v, bits):
    v &= (1 << bits) - 1
    return v - (1 << bits) if v >> (bits - 1) else v


def stack_stores(func_ea, ptr_size):
    """Constants a function writes into its stack frame:
         mov [rbp/rsp/ebp/esp + disp], imm
         mov reg, imm ; ... ; mov [rbp/... + disp], reg      (movabs + mov qword)
    -> [[base_reg_name, disp, size, value]]. None when not x86 or no function."""
    if ida_ida.inf_get_procname().lower() not in ("metapc", "pc"):
        return None
    f = ida_funcs.get_func(func_ea)
    if not f:
        return None
    bits = 8 * ptr_size
    frame_regs = ("rbp", "rsp", "ebp", "esp")
    regs = {}                              # register number -> constant it holds
    out = []
    for ea in idautils.FuncItems(f.start_ea):
        insn = ida_ua.insn_t()
        if not ida_ua.decode_insn(insn, ea):
            continue
        mnem = insn.get_canon_mnem()
        op0, op1 = insn.ops[0], insn.ops[1]
        if mnem == "mov" and op0.type == ida_ua.o_reg and op1.type == ida_ua.o_imm:
            regs[op0.reg] = op1.value
            continue
        if mnem == "mov" and op0.type in (ida_ua.o_displ, ida_ua.o_phrase):
            # base register from the operand text: with a SIB byte IDA's
            # op.phrase is not the register number
            txt = idc.print_operand(ea, 0).lower()
            base = next((r for r in frame_regs if r in txt), None)
            if base and "*" not in txt:
                size = ida_ua.get_dtype_size(op0.dtype)
                value = op1.value if op1.type == ida_ua.o_imm else \
                    regs.get(op1.reg) if op1.type == ida_ua.o_reg else None
                if value is not None:
                    disp = _signed(op0.addr, bits) if op0.type == ida_ua.o_displ else 0
                    out.append([base, disp, size, value & ((1 << (8 * size)) - 1)])
                continue
        # anything else that writes a register forgets what it held
        if mnem in ("call", "syscall", "int"):
            regs.clear()
        elif op0.type == ida_ua.o_reg:
            regs.pop(op0.reg, None)
    return out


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
            # a word/dword/qword variable (not a string or array): a printable run
            # starting inside it is integer / pointer bytes (BinKit as: "YD" in
            # the high bytes of qword_ADACA8 in .bss)
            fl = ida_bytes.get_flags(head)
            fact["item_scalar"] = bool(
                head != idc.BADADDR and ida_bytes.is_data(fl) and not ida_bytes.is_strlit(fl)
                and (ida_bytes.is_word(fl) or ida_bytes.is_dword(fl) or ida_bytes.is_qword(fl))
                and ida_bytes.get_item_size(head) in (2, 4, 8))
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
        if a.get("source") == "floss_stack" and fact["hints"].get("function", {}).get("func"):
            st = stack_stores(_int(fact["hints"]["function"]["func"]), ptr_size)
            if st is not None:
                fact["stack_stores"] = st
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
