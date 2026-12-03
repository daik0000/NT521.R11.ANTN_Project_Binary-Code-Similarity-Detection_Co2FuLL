"""STEP 0.2c (sub) — undo OLLVM instruction substitution (`-mllvm -sub`) in place.

OLLVM replaces each add / sub / and / or / xor of the IR by an equivalent
sequence (Substitution.cpp), e.g.

    a = b + c   ->  a = b - (-c)            | a = -(-b + -c)
                    r = rand; a = ((b + r) + c) - r   (and the b - r ... + r form)
    a = b - c   ->  a = b + (-c)            | the two rand forms
    a = b & c   ->  a = (b ^ ~c) & b        | a = ~(~b | ~c) & (r | ~r)
    a = b | c   ->  a = (b & c) | (b ^ c)   | a rand form
    a = b ^ c   ->  a = (~b & c) | (b & ~c) | a = ((~b & r) | (b & ~r)) ^ ((~c & r) | (c & ~r))

At -O0 the instructions of one pattern are *not* contiguous: clang materialises
constants once at the top of the block (`mov rax, -1` shared by several
patterns), patterns interleave, and the last user of a constant modifies it in
place (`xor rax, 0xff`). So instead of matching fixed instruction sequences, this
works on the data flow of each basic block:

  1. symbolic execution over the 64-bit GPRs builds an expression DAG of the
     pure register ALU instructions (mov / movabs / add / sub / and / or / xor /
     not / neg, 32 and 64 bit); everything else (loads, stores, calls, shifts,
     8/16-bit writes, ...) is kept as is and yields a fresh leaf;
  2. every node gets random 64-bit evaluations (leaves random); bottom-up, the
     cheapest form `op(b, c)` (b, c nodes below it, or a constant) with the same
     values is chosen: the OLLVM identities are exact, so the original
     operation is found whatever pattern produced it;
  3. a *root* (value used by a kept instruction, or live at the block end) whose
     form is cheaper than its computation is rewritten: the instructions only
     feeding it are removed, the kept ones in the window move up (they are
     position independent), the new code is placed at the end of the window,
     NOP padding keeps the length;
  4. every rewrite is checked by running the old and the new window in unicorn on
     random register / memory states (registers live after the window, memory
     writes); a mismatch drops the rewrite.

Liveness at the block end assumes clang -O0 (RegAllocFast spills every live
virtual register before the terminator): a register is live out only if the
terminator reads it (ret: rax/rdx), plus rsp / rbp. Callee-saved registers are
ordinary allocatable registers there (restored by the epilogue's pops).

The same data flow gives the detect signal (`sub_pattern`): number of roots
whose computation is at least two instructions longer than the simplified form.
x86 / x86-64 only.
"""
from __future__ import annotations

import numpy as np
from capstone import CS_AC_WRITE

K = 64                                   # random evaluations per node
MAX_DESC = 40                            # nodes examined below a node
M32, M64 = 0xFFFFFFFF, 0xFFFFFFFFFFFFFFFF

_FAMS = {
    "rax": ("rax", "eax", "ax", "al", "ah"), "rbx": ("rbx", "ebx", "bx", "bl", "bh"),
    "rcx": ("rcx", "ecx", "cx", "cl", "ch"), "rdx": ("rdx", "edx", "dx", "dl", "dh"),
    "rsi": ("rsi", "esi", "si", "sil"), "rdi": ("rdi", "edi", "di", "dil"),
    "rbp": ("rbp", "ebp", "bp", "bpl"), "rsp": ("rsp", "esp", "sp", "spl"),
    **{f"r{i}": (f"r{i}", f"r{i}d", f"r{i}w", f"r{i}b") for i in range(8, 16)},
}
FAMILY = {n: f for f, names in _FAMS.items() for n in names}
NAME32 = {f: names[1] for f, names in _FAMS.items()}
PARTIAL = {n for names in _FAMS.values() for n in names[2:]}   # 8/16-bit names
CALLEE_SAVED = frozenset({"rbx", "rbp", "rsp", "r12", "r13", "r14", "r15"})
ARG_REGS = ("rdi", "rsi", "rdx", "rcx", "r8", "r9", "rax")
CALLER_SAVED = ("rax", "rcx", "rdx", "rsi", "rdi", "r8", "r9", "r10", "r11")
BINOPS = ("add", "sub", "and", "or", "xor")


def _np(v: int) -> np.ndarray:
    return np.full(K, v & M64, dtype=np.uint64)


class Node:
    __slots__ = ("id", "kind", "op", "w", "args", "val", "cost", "best")

    def __init__(self, nid, kind, val, op=None, w=64, args=()):
        self.id, self.kind, self.op, self.w, self.args, self.val = nid, kind, op, w, args, val
        self.cost = 0 if kind in ("leaf", "const") else None
        self.best = None                 # ("op", w, b, c) | ("const", v) | ("same", node)

    @property
    def mask(self):
        return M32 if self.w == 32 else M64


def _apply(op, w, a, b=None):
    with np.errstate(over="ignore"):
        if op == "add":
            r = a + b
        elif op == "sub":
            r = a - b
        elif op == "rsub":
            r = b - a
        elif op == "and":
            r = a & b
        elif op == "or":
            r = a | b
        elif op == "xor":
            r = a ^ b
        elif op == "not":
            r = ~a
        elif op == "neg":
            r = np.uint64(0) - a
        elif op == "zx":
            r = a
        else:
            raise ValueError(op)
    return r & np.uint64(M32 if w == 32 else M64)


# ============================================================================ block analysis
_ACCESS_CACHE: dict = {}
O0_CALLS = {"on": False}    # binary looks like clang -O0 (looks_o0) and the current
                            # function has a frame prologue: a call reads only the
                            # argument registers written before it in its block
CALL_READS: dict = {}        # callee address -> argument registers it reads (set by
                             # simplify_functions from the callee's own liveness)


def access_of(ins):
    """(read fams, written fams, reads flags, writes flags) of an instruction,
    implicit registers included; calls read the argument registers and clobber
    the caller-saved ones, ret reads rax and the callee-saved registers."""
    key = (ins.address, bytes(ins.bytes))
    hit = _ACCESS_CACHE.get(key)
    if hit is not None:
        return hit
    import capstone.x86 as x86
    try:
        r, w = ins.regs_access()
    except Exception:
        r, w = [], []
    rf = {FAMILY[ins.reg_name(x)] for x in r if ins.reg_name(x) in FAMILY}
    wf = set()
    for x in w:
        n = ins.reg_name(x)
        if n in FAMILY:
            wf.add(FAMILY[n])
            if n in PARTIAL:
                rf.add(FAMILY[n])        # 8/16-bit write keeps the other bits
    fr = x86.X86_REG_EFLAGS in r
    fw = x86.X86_REG_EFLAGS in w
    m = ins.mnemonic
    if m.startswith("cmov") or m in ("bsf", "bsr"):
        rf |= wf                         # the destination may keep its old value
    if m == "call":
        t = ins.operands[0].imm if ins.operands and ins.operands[0].type == x86.X86_OP_IMM else None
        rf |= set(CALL_READS.get(t, ARG_REGS))      # arguments the callee reads
        wf |= set(CALLER_SAVED)
    if m.startswith("ret"):
        rf |= {"rax"} | CALLEE_SAVED     # rdx: see function_liveness
    if m.startswith("j") and m != "jmp" or m.startswith(("set", "cmov", "adc", "sbb")):
        fr = True
    hit = (frozenset(rf), frozenset(wf), fr, fw)
    if len(_ACCESS_CACHE) > 500_000:
        _ACCESS_CACHE.clear()
    _ACCESS_CACHE[key] = hit
    return hit


class BlockFlow:
    """Symbolic execution of one basic block (list of capstone insns, detail on)."""

    def __init__(self, insns, rng, live_out: set, slot_ok=None):
        import capstone.x86 as x86
        self.x86 = x86
        self.slot_ok = slot_ok or (lambda k: False)
        self.slots: dict = {}            # (rbp offset k, size) -> node: [rbp - k]
        self.insns = insns
        self.rng = rng
        self.nodes: list = []
        self.live_out = live_out
        self.state_before: list = []     # per insn: {fam: node}
        self.reads: list = []            # per insn: [(fam, def insn index | None)]
        self.writes: list = []           # per insn: {fam: node}
        self.pure: list = []             # per insn: pure register ALU (removable)
        self.flags_r: list = []
        self.flags_w: list = []
        self.readers: dict = {}          # (def idx, fam) -> [reader idx]
        self.const_vals: dict = {}
        self.proved: dict = {}           # node id -> z3 proved its chosen form
        self.z3memo: dict = {}
        self._run()

    # ------------------------------------------------------------------ nodes
    def _new(self, kind, val, **kw):
        n = Node(len(self.nodes), kind, val, **kw)
        self.nodes.append(n)
        return n

    def leaf(self):
        """Random values with mixed bit densities (1/2, 1/8, 7/8, 1/32): with
        uniform values only, an OR of a few leaves has almost every bit set and
        x ^ k looks like x - k on all samples."""
        r = self.rng.integers(0, 1 << 64, (5, K), dtype=np.uint64, endpoint=False)
        q = K // 4
        v = r[0].copy()                                       # density 1/2
        v[q:2 * q] = (r[1] & r[2] & r[3])[q:2 * q]            # 1/8
        v[2 * q:3 * q] = (r[1] | r[2] | r[3])[2 * q:3 * q]    # 7/8
        v[3 * q:] = (r[0] & r[1] & r[2] & r[3] & r[4])[3 * q:]  # 1/32
        return self._new("leaf", v)

    def const(self, v, w=64):
        v &= M32 if w == 32 else M64
        n = self.const_vals.get(v)
        if n is None:
            n = self.const_vals[v] = self._new("const", _np(v), op=v)
        return n

    def opnode(self, op, w, *args):
        val = _apply(op, w, *[a.val for a in args])
        if all(a.kind == "const" for a in args):
            return self.const(int(val[0]), w)
        return self._new("op", val, op=op, w=w, args=args)

    # ------------------------------------------------------------------ insn semantics
    def _alu(self, ins, state):
        """(dst fam, node, regs read) for a pure register ALU insn, else None."""
        x86 = self.x86
        ops = ins.operands
        m = ins.mnemonic
        if not ops or ops[0].type != x86.X86_OP_REG or ops[0].size not in (4, 8):
            return None
        dst = ins.reg_name(ops[0].reg)
        fam, w = FAMILY.get(dst), ops[0].size * 8
        if fam is None or fam in ("rsp", "rbp"):
            return None

        def get(f):
            if f not in state:
                state[f] = self.leaf()
            return state[f]

        if m in ("not", "neg") and len(ops) == 1:
            return fam, self.opnode(m, w, get(fam)), [fam]
        if len(ops) != 2:
            return None
        src = ops[1]
        if m == "mov" and src.type == x86.X86_OP_MEM and src.size == ops[0].size:
            k = self._slot(ins, src)
            if k is None:
                return None
            n = self.slots.get((k, w // 8))
            if n is None:                # first load of the slot in this block
                n = self.leaf() if w == 64 else self.opnode("zx", 32, self.leaf())
                self.slots[(k, w // 8)] = n
            return fam, n, ["rbp"]
        if src.type == x86.X86_OP_IMM:
            imm = src.imm
            if m in ("mov", "movabs"):
                return fam, self.const(imm, w), []
            if m in BINOPS:
                return fam, self.opnode(m, w, get(fam), self.const(imm, w)), [fam]
            return None
        if src.type != x86.X86_OP_REG or src.size != ops[0].size:
            return None
        sf = FAMILY.get(ins.reg_name(src.reg))
        if sf is None or sf in ("rsp", "rbp") and m != "mov":
            return None
        if m == "mov":
            if sf in ("rsp", "rbp"):
                return None
            n = get(sf)
            return fam, (n if w == 64 else self.opnode("zx", 32, n)), [sf]
        if m in BINOPS:
            if sf == fam and m in ("xor", "sub"):
                return fam, self.const(0, w), []
            return fam, self.opnode(m, w, get(fam), get(sf)), [fam, sf]
        return None

    def _slot(self, ins, op):
        """k for a tracked stack slot operand [rbp - k], else None."""
        x86 = self.x86
        mem = op.mem
        if mem.base != x86.X86_REG_RBP or mem.index or mem.segment:
            return None
        k = -mem.disp
        return k if k > 0 and self.slot_ok(k) else None

    def _store(self, ins, state):
        """Track `mov [rbp - k], reg/imm`; forget slots overwritten otherwise."""
        x86 = self.x86
        for j, op in enumerate(ins.operands):
            if op.type != x86.X86_OP_MEM or op.mem.base != x86.X86_REG_RBP:
                continue
            if not op.access & CS_AC_WRITE:
                continue
            lo, osz = -op.mem.disp, op.size      # writes [rbp - lo, rbp - lo + osz)
            for key in [(k, sz) for k, sz in self.slots if lo - osz < k < lo + sz]:
                del self.slots[key]
            if op.mem.index or ins.mnemonic != "mov" or j != 0 or len(ins.operands) != 2:
                continue
            k = self._slot(ins, op)
            src = ins.operands[1]
            if k is None or op.size not in (4, 8):
                continue
            if src.type == x86.X86_OP_IMM:
                self.slots[(k, op.size)] = self.const(src.imm, op.size * 8)
            elif src.type == x86.X86_OP_REG and src.size == op.size:
                f = FAMILY.get(ins.reg_name(src.reg))
                if f is None:
                    continue
                if f not in state:
                    state[f] = self.leaf()
                n = state[f]
                self.slots[(k, op.size)] = n if op.size == 8 else self.opnode("zx", 32, n)

    def _access(self, ins):
        rf, wf, fr, fw = access_of(ins)
        return set(rf), set(wf), fr, fw

    def _run(self):
        state, last_def = {}, {}
        for i, ins in enumerate(self.insns):
            self.state_before.append(dict(state))
            alu = self._alu(ins, state)
            if alu is None:
                self._store(ins, state)
            rf, wf, fr, fw = self._access(ins)
            if ins.mnemonic == "call" and O0_CALLS["on"]:
                rf = (rf - set(ARG_REGS)) | (set(ARG_REGS) & set(last_def))
            if alu is not None:
                fam, node, rd = alu
                rf, wf = set(rd), {fam}
                self.pure.append(True)
            else:
                self.pure.append(False)
            reads = [(f, last_def.get(f)) for f in sorted(rf)]
            self.reads.append(reads)
            for f, d in reads:
                self.readers.setdefault((d, f), []).append(i)
            wr = {}
            for f in wf:
                wr[f] = node if alu is not None else self.leaf()
                state[f] = wr[f]
                last_def[f] = i
            self.writes.append(wr)
            self.flags_r.append(fr)
            self.flags_w.append(fw or alu is not None and ins.mnemonic not in ("mov", "movabs"))
        self.state_after = dict(state)
        self.last_def = last_def

    # ------------------------------------------------------------------ simplification
    def _desc(self, n):
        out, seen, todo = [], {n.id}, list(n.args)
        while todo and len(out) < MAX_DESC:
            a = todo.pop(0)
            if a.id in seen:
                continue
            seen.add(a.id)
            out.append(a)
            todo.extend(a.args)
        return out

    def simplify(self, n):
        """Fill n.cost / n.best (DP over the nodes below n)."""
        if n.cost is not None:
            return n.cost
        desc = self._desc(n)
        for d in reversed(desc):
            self.simplify(d)
        m = np.uint64(n.mask)
        nv = n.val & m
        if np.all(nv == nv[0]):
            n.cost, n.best = 0, ("const", int(nv[0]))
            return 0
        cost = lambda x: x.cost if x.kind == "op" else 0
        # direct form
        if n.op == "zx":
            best = (cost(n.args[0]), ("zx", n.args[0]))
        else:
            best = (1 + sum(cost(a) for a in n.args), ("op", n.op, n.args))
        consts = [d for d in desc if d.kind == "const"]
        vars_ = [d for d in desc if d.kind != "const"]
        if not vars_:
            n.cost, n.best = best
            return n.cost
        index = {}
        for d in vars_:
            index.setdefault((d.val & m).tobytes(), d)
        V = np.stack([d.val for d in vars_]) & m                 # |vars| x K
        vcost = np.array([cost(d) for d in vars_])
        # b & k / b | k: k from the samples (bits ever set / always set)
        cnodes = consts + [self.const(int(np.bitwise_or.reduce(nv)), n.w),
                           self.const(int(np.bitwise_and.reduce(nv)), n.w)]
        C = np.stack([c.val for c in cnodes]) & m                # |consts| x K
        with np.errstate(over="ignore"):
            same = (V == nv).all(axis=1)
            k_add = (nv - V) & m
            k_xor = nv ^ V
            k_rsub = (nv + V) & m
            c_add = (k_add == k_add[:, :1]).all(axis=1)
            c_xor = (k_xor == k_xor[:, :1]).all(axis=1)
            c_rsub = (k_rsub == k_rsub[:, :1]).all(axis=1)
            is_not = ((~V & m) == nv).all(axis=1)
            is_neg = (((np.uint64(0) - V) & m) == nv).all(axis=1)
            and_c = ((V[:, None, :] & C[None, :, :]) == nv).all(axis=2)   # vars x consts
            or_c = ((V[:, None, :] | C[None, :, :]) == nv).all(axis=2)
            and_v = ((V[:, None, :] & V[None, :, :]) == nv).all(axis=2)   # vars x vars
            or_v = ((V[:, None, :] | V[None, :, :]) == nv).all(axis=2)
            for bi, b in enumerate(vars_):
                cb = int(vcost[bi])
                if cb >= best[0]:
                    continue
                if same[bi]:
                    best = (cb, ("same", b))
                    continue
                if 1 + cb >= best[0]:
                    continue
                for op, ok, kk in (("add", c_add, k_add), ("xor", c_xor, k_xor), ("rsub", c_rsub, k_rsub)):
                    if ok[bi] and 1 + cb < best[0]:
                        best = (1 + cb, ("op", op, (b, self.const(int(kk[bi, 0]), n.w))))
                if is_not[bi] and 1 + cb < best[0]:
                    best = (1 + cb, ("op", "not", (b,)))
                if is_neg[bi] and 1 + cb < best[0]:
                    best = (1 + cb, ("op", "neg", (b,)))
                for ci in np.nonzero(and_c[bi] | or_c[bi])[0]:
                    if 1 + cb < best[0]:
                        best = (1 + cb, ("op", "and" if and_c[bi, ci] else "or", (b, cnodes[ci])))
                # b op c with c a node
                bv = V[bi]
                for op, cv in (("add", nv - bv), ("sub", bv - nv), ("xor", nv ^ bv)):
                    c = index.get((cv & m).tobytes())
                    if c is not None and c is not b:
                        t = 1 + cb + cost(c)
                        if t < best[0]:
                            best = (t, ("op", op, (b, c)))
                for ci in np.nonzero(and_v[bi] | or_v[bi])[0]:
                    c = vars_[ci]
                    t = 1 + cb + int(vcost[ci])
                    if c is not b and t < best[0]:
                        best = (t, ("op", "and" if and_v[bi, ci] else "or", (b, c)))
        n.cost, n.best = best
        return n.cost


# ============================================================================ proof
def _z3(node, memo):
    """z3 bit-vector of a node from its definition (leaves are free variables)."""
    import z3
    if node.id in memo:
        return memo[node.id]
    if node.kind == "leaf":
        r = z3.BitVec(f"l{node.id}", 64)
    elif node.kind == "const":
        r = z3.BitVecVal(node.op, 64)
    else:
        a = [_z3(x, memo) for x in node.args]
        r = _z3_op(node.op, node.w, *a)
    memo[node.id] = r
    return r


def _z3_op(op, w, a, b=None):
    import z3
    r = {"add": lambda: a + b, "sub": lambda: a - b, "rsub": lambda: b - a,
         "and": lambda: a & b, "or": lambda: a | b, "xor": lambda: a ^ b,
         "not": lambda: ~a, "neg": lambda: -a, "zx": lambda: a}[op]()
    return z3.ZeroExt(32, z3.Extract(31, 0, r)) if w == 32 else r


def prove(node, flow) -> bool:
    """z3: the node's chosen form equals its definition (one step: the operands
    are other nodes, each with its own proof when it is emitted)."""
    import z3
    cache = flow.proved
    if node.id in cache:
        return cache[node.id]
    kind, *rest = node.best
    memo = flow.z3memo
    lhs = _z3(node, memo)
    if node.w == 32:
        lhs = z3.ZeroExt(32, z3.Extract(31, 0, lhs))
    if kind == "const":
        rhs = z3.BitVecVal(rest[0], 64)
    elif kind == "same":
        rhs = _z3(rest[0], memo)
    elif kind == "zx":
        rhs = z3.ZeroExt(32, z3.Extract(31, 0, _z3(rest[0], memo)))
    else:
        op, args = rest
        rhs = _z3_op(op, node.w, *[_z3(x, memo) for x in args])
    if node.w == 32:
        rhs = z3.ZeroExt(32, z3.Extract(31, 0, rhs))
    sol = z3.Solver()
    sol.set("timeout", 2000)
    sol.add(lhs != rhs)
    ok = sol.check() == z3.unsat
    cache[node.id] = ok
    return ok


# ============================================================================ code generation
class _Fail(Exception):
    pass


def _reg(fam, w):
    return fam if w == 64 else NAME32[fam]


def _imm_ok(v, w):
    if w == 32:
        return True
    s = v - (1 << 64) if v >> 63 else v
    return -(1 << 31) <= s < (1 << 31)


def _hex(v, w):
    return hex(v & (M32 if w == 32 else M64))


def emit(node, dst, w, avail: dict, flow: BlockFlow, depth=0, scratch=None) -> list:
    """Assembly computing `node` (as a w-bit value) into register family dst.
    avail: {node id: fam} of the values available in registers. scratch: list of
    free register families (dead after the window, holding nothing needed)."""
    if depth > 12:
        raise _Fail("deep")
    if node.id in avail:
        src = avail[node.id]
        return [] if src == dst else [f"mov {_reg(dst, w)}, {_reg(src, w)}"]
    if node.kind == "const":
        return [f"mov {_reg(dst, w)}, {_hex(node.op, w)}"]
    if node.kind == "leaf":
        raise _Fail("leaf not available")
    flow.simplify(node)
    if node.kind == "op":
        w = min(w, node.w)
    if not prove(node, flow):
        raise _Fail("not proved")
    kind, *rest = node.best
    if kind == "const":
        return [f"mov {_reg(dst, w)}, {_hex(rest[0], w)}"]
    if kind == "same":
        return emit(rest[0], dst, w, avail, flow, depth + 1)
    if kind == "zx":
        return emit(rest[0], dst, 32, avail, flow, depth + 1)
    op, args = rest
    if op in ("not", "neg"):
        return emit(args[0], dst, w, avail, flow, depth + 1, scratch) + [f"{op} {_reg(dst, w)}"]
    b, c = args
    if op == "rsub":                     # k - b
        return emit(b, dst, w, avail, flow, depth + 1, scratch) + [f"neg {_reg(dst, w)}",
                                                         f"add {_reg(dst, w)}, {_hex(c.op, w)}"]
    pre = []

    def operand(x):
        if x.kind == "const":
            if not _imm_ok(x.op, w):
                if not scratch:
                    raise _Fail("imm64")
                pre.append(f"mov {_reg(scratch[0], w)}, {_hex(x.op, w)}")
                return _reg(scratch[0], w)
            return _hex(x.op, w)
        if x.id in avail and avail[x.id] != dst:
            return _reg(avail[x.id], w)
        return None
    oc = operand(c)
    if oc is None and op != "sub":
        b, c = c, b
        oc = operand(c)
    if oc is not None and pre:           # 64-bit constant in a scratch register
        rest = scratch[1:]
        av = {k: v for k, v in avail.items() if v != scratch[0]}
        return pre + emit(b, dst, w, av, flow, depth + 1, rest) + [f"{op} {_reg(dst, w)}, {oc}"]
    if oc is not None:
        if op in ("add", "sub") and c.kind == "const" and (c.op >> (w - 1)) & 1 \
                and _imm_ok(-c.op & M64, w):    # x + (-k) -> x - k, x - (-k) -> x + k
            op2 = "sub" if op == "add" else "add"
            return emit(b, dst, w, avail, flow, depth + 1, scratch) + [f"{op2} {_reg(dst, w)}, {_hex(-c.op, w)}"]
        return emit(b, dst, w, avail, flow, depth + 1, scratch) + [f"{op} {_reg(dst, w)}, {oc}"]
    if op == "sub":                      # b - c with c compound: dst = c; neg; add b
        ob = operand(b)
        if ob is not None:
            return emit(c, dst, w, avail, flow, depth + 1, scratch) + [f"neg {_reg(dst, w)}",
                                                                      f"add {_reg(dst, w)}, {ob}"]
    if not scratch:
        raise _Fail("two compound operands")
    t, rest_scratch = scratch[0], scratch[1:]   # c into a free register, then b into dst
    code = emit(c, t, w, avail, flow, depth + 1, rest_scratch)
    avail = {k: v for k, v in avail.items() if v != t}
    return code + emit(b, dst, w, avail, flow, depth + 1, rest_scratch) + \
        [f"{op} {_reg(dst, w)}, {_reg(t, w)}"]


def _tree_ids(n, out=None, depth=0):
    """Ids of the nodes of n's simplified form (to keep their registers)."""
    out = set() if out is None else out
    if n.id in out or depth > 14:
        return out
    out.add(n.id)
    if n.kind == "op" and n.best:
        kind, *rest = n.best
        args = rest[0] if kind != "op" else rest[1]
        for a in (args if isinstance(args, tuple) else (args,)):
            if isinstance(a, Node):
                _tree_ids(a, out, depth + 1)
    return out


# ============================================================================ rewriting
def _relocatable(ins) -> bool:
    import capstone.x86 as x86
    m = ins.mnemonic
    if m.startswith(("j", "call", "loop", "ret")) or m in ("syscall", "int", "hlt", "ud2"):
        return False
    return not any(op.type == x86.X86_OP_MEM and op.mem.base == x86.X86_REG_RIP
                   for op in ins.operands)


def _live_after(flow: BlockFlow, i: int):
    """(fams live after insn i, flags live after insn i)."""
    live, dead, flags = set(), set(), None
    for j in range(i + 1, len(flow.insns)):
        for f, _d in flow.reads[j]:
            if f not in dead:
                live.add(f)
        dead |= set(flow.writes[j])
        if flags is None:
            if flow.flags_r[j]:
                flags = True
            elif flow.flags_w[j]:
                flags = False
    live |= flow.live_out - dead
    if flags is None:
        flags = "flags" in flow.live_out
    return live - {"flags"}, bool(flags)


def _rand_const(v: int, w: int) -> bool:
    """A random-looking constant of OLLVM's rand forms (r in b + r + c - r, ...)."""
    v &= M32 if w == 32 else M64
    if w == 64 and v > M32 and v < M64 - M32:
        return 16 <= bin(v).count("1") <= 48
    return w == 32 and 0x100000 <= v <= 0xFFF00000 and 8 <= bin(v).count("1") <= 24


def _ollvm_marker(flow: BlockFlow, S) -> bool:
    """The removed instructions look like an OLLVM substitution, not ordinary
    code: a NOT (xor -1 / not / the constant -1), neg, a random constant, one
    value used twice (b in (b ^ ~c) & b, r in b + r + c - r), or the and / or /
    xor mix of the bitwise identities. A 64-bit `b + (0 - c)` alone is not one:
    clang -O0 lowers p - n (pointer minus index) exactly so, also in clean code;
    the 32-bit one (int b - c) is."""
    ops = set()
    uses: dict = {}
    for k in S:
        ins = flow.insns[k]
        m = ins.mnemonic
        ops.add(m)
        if m in ("not", "neg"):
            return True
        (node,) = flow.writes[k].values()
        if node.kind == "const" and (node.op in (M32, M64) or _rand_const(node.op, 64)):
            return True
        if node.kind == "op":
            for a in node.args:
                if a.kind == "const" and (a.op in (M32, M64) or _rand_const(a.op, node.w)):
                    return True
            if node.op == "sub" and node.w == 32 and node.args[0].kind == "const" \
                    and node.args[0].op == 0:
                return True                  # 32-bit 0 - c (pointer p - n is 64-bit)
            if node.op == "zx":          # a copy (mov r32, r32): not a use
                continue
            for a in node.args:
                while a.kind == "op" and a.op == "zx":
                    a = a.args[0]            # x and its zero-extended copy are one value
                if a.kind != "const":
                    uses[a.id] = uses.get(a.id, 0) + 1
                    if uses[a.id] >= 2:      # one value used twice: b in (b ^ ~c) & b
                        return True
    return {"and", "or", "xor"} <= ops


def _removal_set(flow: BlockFlow, root: int, keep_nodes: set = frozenset()):
    """Instructions that only feed the root (removable once the root is computed
    from its simplified form). Instructions defining a node the simplified form
    uses (keep_nodes) stay: their value is an operand of the new code."""
    S = {root}
    changed = True
    while changed:
        changed = False
        for j in sorted(S, reverse=True):
            for f, d in flow.reads[j]:
                if d is None or d in S or not flow.pure[d]:
                    continue
                (wf,) = flow.writes[d]
                if flow.writes[d][wf].id in keep_nodes:
                    continue
                rd = flow.readers.get((d, wf), [])
                if not all(r in S for r in rd):
                    continue
                if flow.last_def.get(wf) == d and wf in flow.live_out:
                    continue
                S.add(d)
                changed = True
    return S


class Rewriter:
    block_budget = 10.0                  # seconds per basic block

    def __init__(self, md, seed=0, verify=True):
        import capstone.x86 as x86
        from keystone import Ks, KS_ARCH_X86, KS_MODE_64
        self.md, self.x86 = md, x86
        self.ks = Ks(KS_ARCH_X86, KS_MODE_64)
        self.rng = np.random.default_rng(seed)
        self.verify = verify
        self.stats = {"roots": 0, "rewritten": 0, "removed_insns": 0, "added_insns": 0,
                      "rejected": {}}

    def _reject(self, why):
        self.stats["rejected"][why] = self.stats["rejected"].get(why, 0) + 1

    slot_ok = None

    def flow(self, insns, live_out=None):
        live = set(_FAMS) | {"flags"} if live_out is None else set(live_out)
        return BlockFlow(insns, self.rng, live | {"rsp", "rbp"}, self.slot_ok)

    def roots(self, flow):
        out = []
        for i, ins in enumerate(flow.insns):
            if not flow.pure[i]:
                continue
            (f, n), = flow.writes[i].items()
            if n.kind != "op":
                continue
            out.append((i, f, n))       # also values used only by other patterns:
        return out                       # nested patterns are rewritten inside out

    def try_root(self, flow, i, f, n):
        """New bytes for the window of root i, or None. First removes everything
        that only feeds the root; if an operand of the simplified form is then
        missing, keeps the instructions defining the nodes of that form."""
        flow.simplify(n)
        why = None
        for keep in (frozenset(), _tree_ids(n) - {n.id}):
            res = self._attempt(flow, i, f, n, keep)
            if not isinstance(res, str):
                return res
            why = res
        if why:
            self._reject(why)
        return None

    def _attempt(self, flow, i, f, n, keep):
        """(start, code, removed, added) | None (no gain) | rejection reason."""
        S = _removal_set(flow, i, keep)
        if len(S) < 2:                   # gain: len(new code) < len(S), checked below
            return None
        lo = min(S)
        kept = [k for k in range(lo, i)                # NOPs of earlier rewrites go:
                if k not in S and not flow.insns[k].mnemonic.startswith("nop")]  # free space
        if any(not _relocatable(flow.insns[k]) or flow.flags_r[k] for k in kept):
            return "kept insn not movable"
        live, flags = _live_after(flow, i)
        if flags:
            return "flags live"
        state = dict(flow.state_before[lo])
        for k in kept:
            state.update(flow.writes[k])
        avail = {}
        for fam, node in state.items():
            if fam not in ("rsp", "rbp"):
                avail.setdefault(node.id, fam)
        scratch = [r for r in CALLER_SAVED
                   if r != f and r not in live
                   and (r not in state or state[r].id not in _tree_ids(n))]
        try:
            asm = emit(n, f, n.w, avail, flow, scratch=scratch)
        except _Fail as e:
            return str(e)
        if len(asm) >= len(S) or not _ollvm_marker(flow, S):
            return None                  # no gain, or ordinary code (constant folding,
                                         # a redundant mov): not touched
        orig_after = flow.state_before[i + 1] if i + 1 < len(flow.insns) else flow.state_after
        for fam in live - {f}:
            a, b = state.get(fam), orig_after.get(fam)
            if a is not b and (a is None or b is None or not np.array_equal(a.val, b.val)):
                return "live register changed"
        start = flow.insns[lo].address
        end = flow.insns[i].address + flow.insns[i].size
        code = b"".join(bytes(flow.insns[k].bytes) for k in kept)
        try:
            enc, _ = self.ks.asm("; ".join(asm), start + len(code)) if asm else ([], 0)
        except Exception:
            return "assemble"
        code += bytes(enc)
        if len(code) > end - start:
            return "too long"
        code += b"\x90" * (end - start - len(code))
        old = b"".join(bytes(flow.insns[k].bytes) for k in range(lo, i + 1))
        # emulate from the block start (values set before the window count), or from
        # the last instruction unicorn cannot follow (indirect call, branch)
        h0 = 0
        for k in range(lo):
            ins = flow.insns[k]
            if ins.mnemonic.startswith(("j", "loop", "ret")) or \
                    ins.mnemonic == "call" and ins.bytes[0] != 0xE8:
                h0 = k + 1
        head = b"".join(bytes(flow.insns[k].bytes) for k in range(h0, lo))
        if self.verify:
            v = verify_window(head + old, head + code, start - len(head), live | {f})
            if v is None:
                return "emulation inconclusive"
            if not v:
                return "emulation mismatch"
        return start, code, len(S), len(asm)

    def rewrite_block(self, insns, buf: bytearray, base: int, max_iter=400, live_out=None):
        """Rewrite one block (insns of buf at base) in place; returns rewrites done.
        live_out: registers (+ "flags") live after the last instruction (None: all)."""
        done = 0
        start, size = insns[0].address, insns[-1].address + insns[-1].size - insns[0].address
        tried = set()                    # (address, bytes): a changed insn is new
        import time
        deadline = time.monotonic() + self.block_budget
        for _ in range(max_iter):
            if time.monotonic() > deadline:
                self.stats["blocks_over_budget"] = self.stats.get("blocks_over_budget", 0) + 1
                break
            flow = self.flow(insns, live_out)
            progress = False
            for i, f, n in self.roots(flow):
                key = (flow.insns[i].address, bytes(flow.insns[i].bytes))
                if key in tried:
                    continue
                tried.add(key)
                self.stats["roots"] += 1
                res = self.try_root(flow, i, f, n)
                if res is None:
                    continue
                wstart, code, removed, added = res
                off = wstart - base
                buf[off:off + len(code)] = code
                self.stats["rewritten"] += 1
                self.stats["removed_insns"] += removed
                self.stats["added_insns"] += added
                done += 1
                insns = list(self.md.disasm(bytes(buf[start - base:start - base + size]), start))
                progress = True
                break
            if not progress:
                break
        return done


# ============================================================================ verification
def verify_window(old: bytes, new: bytes, addr: int, live: set, trials: int = 4) -> bool | None:
    """Run both code ranges (block prefix + old / new window) in unicorn on the
    same random states; compare live registers and the sequence of memory writes.
    Direct calls in the prefix are skipped (rax gets a fixed value). One emulator
    per check; pages are mapped on demand and reset before every run."""
    from unicorn import (Uc, UC_ARCH_X86, UC_MODE_64, UC_HOOK_CODE, UC_HOOK_MEM_WRITE,
                         UC_HOOK_MEM_UNMAPPED, UcError)
    from unicorn import x86_const as R
    regs = {f: getattr(R, f"UC_X86_REG_{f.upper()}") for f in _FAMS}
    page = addr & ~0xFFF
    span = ((addr + max(len(old), len(new)) + 0xFFF) & ~0xFFF) - page
    rng = np.random.default_rng(addr & 0xFFFFFFFF)
    uc = Uc(UC_ARCH_X86, UC_MODE_64)
    uc.mem_map(page, span)
    pages: dict = {}                     # data page -> initial content
    writes: list = []
    cur = {"seed": 0}

    def unmapped(uc_, _acc, a, size, _v, _d):
        for q in {a & ~0xFFF, (a + size - 1) & ~0xFFF}:
            if q in pages or page <= q < page + span:
                continue
            try:
                uc_.mem_map(q, 0x1000)
            except UcError:
                return False
            # pointer-like qwords: code that chases pointers keeps running
            pages[q] = (np.random.default_rng(q & 0xFFFFFFFF).integers(
                1 << 24, 1 << 44, 0x200, dtype=np.uint64) & ~np.uint64(7)).tobytes()
            uc_.mem_write(q, pages[q])
        return True

    def on_code(uc_, a, size, _d):
        if size == 5 and uc_.mem_read(a, 1) == b"\xe8":           # call rel32: skip
            uc_.reg_write(R.UC_X86_REG_RIP, a + 5)
            uc_.reg_write(R.UC_X86_REG_RAX, 0x5A5A5A5A ^ cur["seed"])

    uc.hook_add(UC_HOOK_MEM_UNMAPPED, unmapped)
    uc.hook_add(UC_HOOK_CODE, on_code)
    uc.hook_add(UC_HOOK_MEM_WRITE,
                lambda _u, _a, a, size, v, _d: writes.append((a, size, v & ((1 << (8 * size)) - 1))))

    ctx = uc.context_save()              # flags, xmm, ... identical for every run

    def run(code, init):
        uc.context_restore(ctx)
        writes.clear()
        for q, content in pages.items():
            uc.mem_write(q, content)
        uc.mem_write(page, b"\x90" * span)
        uc.mem_write(addr, code)
        uc.ctl_remove_cache(page, page + span)   # same addresses, new code: drop the
                                                 # translation blocks of the last run
        for f, v in init.items():
            uc.reg_write(regs[f], v)
        uc.emu_start(addr, addr + len(code), count=20000)
        return {f: uc.reg_read(regs[f]) for f in live if f in regs}, list(writes)

    ok = 0
    for t in range(trials):
        cur["seed"] = t
        init = {f: int(rng.integers(1 << 20, 1 << 46)) & ~0x7 for f in _FAMS}
        if t % 2:
            for f in ("rax", "rcx", "rdx", "rsi", "rdi", "r8", "r9", "r10", "r11"):
                init[f] = int(rng.integers(0, 1 << 63)) * 2 + int(rng.integers(0, 2))
        try:
            a = run(old, init)
        except Exception:
            continue
        try:
            b = run(new, init)
        except Exception:
            return False
        if a != b:
            return False
        ok += 1
    return True if ok >= 2 else None     # None: inconclusive (emulation failed)


# ============================================================================ driver
def linear_blocks(md, info, start: int, end: int, tables: set | None = None) -> list:
    """Basic blocks of [start, end) by linear sweep (the whole function, also the
    cases of a switch reached through a jump table). Leaders: direct branch
    targets, the instruction after a terminator, every jump-table entry and every
    constant pointing into the function — a rewrite window never spans one.
    `tables` (optional set) receives the jump-table entries."""
    import capstone.x86 as x86
    import struct
    code = info.read_va(start, end - start)
    if not code:
        return []
    insns = list(md.disasm(code, start))
    leaders = {start}
    for k, ins in enumerate(insns):
        m = ins.mnemonic
        for op in ins.operands:
            if op.type == x86.X86_OP_IMM and start < op.imm < end:
                leaders.add(op.imm)
            elif op.type == x86.X86_OP_MEM and op.mem.base != x86.X86_REG_RIP and op.mem.disp:
                if op.mem.index and op.mem.scale in (4, 8):          # jump table
                    t, sz = op.mem.disp & M64, op.mem.scale
                    for e in range(4096):
                        raw = info.read_va(t + e * sz, sz)
                        if not raw or len(raw) < sz:
                            break
                        v = struct.unpack("<Q" if sz == 8 else "<i", raw)[0]
                        if sz == 4:
                            v += t                                     # PIC relative table
                        if not start <= v < end:
                            break
                        leaders.add(v)
                        if tables is not None:
                            tables.add(v)
        if m.startswith(("j", "ret", "loop")) or m in ("hlt", "ud2", ".byte"):
            leaders.add(ins.address + ins.size)
    blocks, cur = [], []
    for ins in insns:
        if ins.address in leaders and cur:
            blocks.append(cur)
            cur = []
        cur.append(ins)
    if cur:
        blocks.append(cur)
    return blocks


def _slot_rule(blocks):
    """Stack slots [rbp - k] tracked as values: only below every object whose
    address escapes (lea / indexed access from rbp), so no pointer reaches them.
    clang -O0 puts its spill slots (values live across a call) there."""
    import capstone.x86 as x86
    taken = 0
    for body in blocks:
        for ins in body:
            if ins.mnemonic == ".byte":
                continue
            for op in ins.operands:
                if op.type == x86.X86_OP_MEM and op.mem.base == x86.X86_REG_RBP and \
                        (ins.mnemonic == "lea" or op.mem.index):
                    taken = max(taken, -op.mem.disp + 1)
    return lambda k: k > taken


_TERM = ("j", "ret", "loop")


def _is_term(ins) -> bool:
    m = ins.mnemonic
    return m.startswith(_TERM) or m in ("hlt", "ud2")


def function_liveness(blocks: list, start: int, end: int, tables: set, want_in=False):
    """{block start: registers (+ "flags") live after the block's last
    non-terminator instruction}. Iterative dataflow over the blocks of one
    function; an indirect jump goes to the jump-table entries (all registers live
    if there is no table), a jump out of the function and the end of the range
    keep everything live, ret keeps rax and the callee-saved registers, and rdx
    only if the ret block writes it (a value returned in rdx:rax is loaded right
    before ret, as clang -O0 does: an assumption on code that returns 128 bits)."""
    ALL = set(_FAMS) | {"flags"}
    starts = [b[0].address for b in blocks]
    info = {}
    for k, b in enumerate(blocks):
        use, defs = set(), set()
        for ins in b:
            if ins.mnemonic == ".byte":
                use |= ALL
                break
            rf, wf, fr, fw = access_of(ins)
            if ins.mnemonic == "call" and O0_CALLS["on"]:
                rf = (set(rf) - set(ARG_REGS)) | (set(ARG_REGS) & defs)
            if ins.mnemonic.startswith("ret") and "rdx" in defs:
                rf = set(rf) | {"rdx"}       # rdx:rax return value, set in the ret block
            use |= (set(rf) | ({"flags"} if fr else set())) - defs
            defs |= set(wf) | ({"flags"} if fw else set())
        last = b[-1]
        m = last.mnemonic
        succ, exit_live = [], set()
        nxt = starts[k + 1] if k + 1 < len(starts) else None
        if m == "jmp" or m.startswith("j") or m.startswith("loop"):
            ops = last.operands if m != ".byte" else []
            t = ops[0].imm if ops and ops[0].type == 2 else None     # X86_OP_IMM
            if t is None:                                            # indirect jump
                if tables:
                    succ += sorted(tables)
                else:
                    exit_live = ALL
            elif start <= t < end:
                succ.append(t)
            else:
                exit_live = ALL                                      # tail call
            if m != "jmp" and nxt is not None:
                succ.append(nxt)
            elif m != "jmp":
                exit_live = ALL
        elif m.startswith("ret") or m in ("hlt", "ud2"):
            pass
        elif nxt is not None:
            succ.append(nxt)
        else:
            exit_live = ALL                                          # runs off the range
        info[b[0].address] = (use, defs, succ, exit_live, b)
    live_in = {a: set() for a in info}
    live_out = {a: set() for a in info}
    changed = True
    while changed:
        changed = False
        for a in reversed(starts):
            use, defs, succ, exit_live, _b = info[a]
            out = set(exit_live)
            for t in succ:
                out |= live_in.get(t, ALL)
            inn = use | (out - defs)
            if out != live_out[a] or inn != live_in[a]:
                live_out[a], live_in[a] = out, inn
                changed = True
    res = {}
    for a, (_u, _d, _s, _e, b) in info.items():
        out = set(live_out[a])
        if _is_term(b[-1]):                  # live after the body = what the
            rf, _wf, fr, _fw = access_of(b[-1])  # terminator reads + live out
            out |= set(rf) | ({"flags"} if fr else set())
        res[a] = out
    return (res, live_in) if want_in else res


def _cleanup(rw, md, start, end, buf: bytearray, slot_ok) -> tuple:
    """After the rewrites: NOP dead stores to tracked spill slots (no instruction of
    the function reads the slot any more) and pure register instructions whose
    result nobody reads (function liveness). Returns (stores, insns) removed."""
    import capstone.x86 as x86
    from capstone import CS_AC_READ

    def blocks_now():
        code = bytes(buf)
        view = type("V", (), {"read_va": lambda _s, a, n: code[a - start:a - start + n]})()
        tables: set = set()
        bl = linear_blocks(md, view, start, end, tables)
        return bl, function_liveness(bl, start, end, tables)

    stores = removed = 0
    blocks, _live = blocks_now()
    read, rsp_read = [], False
    for body in blocks:
        for ins in body:
            if ins.mnemonic == ".byte":
                continue
            for op in ins.operands:
                if op.type == x86.X86_OP_MEM and (op.access & CS_AC_READ or ins.mnemonic == "lea"):
                    if op.mem.base == x86.X86_REG_RSP:
                        rsp_read = True
                    if op.mem.base == x86.X86_REG_RBP:
                        read.append((-op.mem.disp, op.size))
    if not rsp_read:                         # dead stores to spill slots
        for body in blocks:
            for ins in body:
                if ins.mnemonic != "mov" or len(ins.operands) != 2:
                    continue
                op = ins.operands[0]
                if op.type != x86.X86_OP_MEM or op.mem.base != x86.X86_REG_RBP or op.mem.index:
                    continue
                k, sz = -op.mem.disp, op.size
                if not slot_ok(k) or any(k - sz < rk and rk - rsz < k for rk, rsz in read):
                    continue
                off = ins.address - start
                buf[off:off + ins.size] = b"\x90" * ins.size
                stores += 1
    for _ in range(50):                      # dead pure register instructions
        changed = False
        blocks, live = blocks_now()
        for body in blocks:
            if any(i.mnemonic == ".byte" for i in body):
                continue
            insns = body[:-1] if _is_term(body[-1]) else body
            if not insns:
                continue
            flow = rw.flow(insns, live[body[0].address])
            dead = []
            for i, ins in enumerate(insns):
                if not flow.pure[i]:
                    continue
                (f,) = flow.writes[i]
                if flow.readers.get((i, f)) or (flow.last_def.get(f) == i and f in flow.live_out):
                    continue
                if flow.flags_w[i] and _live_after(flow, i)[1]:
                    continue
                dead.append(ins)
            if not dead:
                continue
            lo, hi = insns[0].address - start, insns[-1].address + insns[-1].size - start
            old = bytes(buf[lo:hi])
            for ins in dead:
                off = ins.address - start
                buf[off:off + ins.size] = b"\x90" * ins.size
            # same check as a rewrite: the whole block, old vs new, on random states
            if rw.verify and verify_window(old, bytes(buf[lo:hi]), insns[0].address,
                                           flow.live_out - {"flags"}) is not True:
                buf[lo:hi] = old
                rw._reject("dead code not verified")
                continue
            removed += len(dead)
            changed = True
        if not changed:
            break
    return stores, removed


def _frame_prologue(blocks: list) -> bool:
    insns = [i for b in blocks for i in b if i.mnemonic != ".byte"]
    return len(insns) >= 2 and insns[0].mnemonic == "push" and insns[0].op_str == "rbp" \
        and insns[1].mnemonic == "mov" and insns[1].op_str == "rbp, rsp"


def looks_o0(all_blocks: list) -> bool:
    """The binary looks like clang -O0: >= 90 % of its functions of >= 20
    instructions start with `push rbp; mov rbp, rsp` (BinKit -O0: 99-100 %, -O2:
    0-10 %). Per-function ratios of [rbp] accesses do not separate the two: OLLVM
    -sub adds so many register instructions that -O0 functions drop below -O2 ones."""
    big = [bl for bl in all_blocks if sum(len(b) for b in bl) >= 20]
    return bool(big) and sum(_frame_prologue(bl) for bl in big) >= 0.9 * len(big)


def simplify_functions(md, info, funcs, data: bytearray, verify=True) -> dict:
    """Rewrite every function of `funcs` [(name, start, end)] in `data` (file bytes)."""
    from dataclasses import replace
    rw = Rewriter(md, verify=verify)
    per_func = {}
    view = replace(info, data=bytes(data))
    # argument registers each function of the binary reads (live at its entry):
    # a direct call to it reads only those, not all six
    CALL_READS.clear()
    _ACCESS_CACHE.clear()
    # two streaming passes (decoded instructions of a whole binary do not fit in
    # memory: several GB for a BinKit `all` binary): -O0 shape, then callee reads
    big = framed = 0
    for _name, start, end in funcs:
        try:
            bl = linear_blocks(md, view, start, end)
        except Exception:
            continue
        if sum(len(b) for b in bl) >= 20:
            big += 1
            framed += _frame_prologue(bl)
    o0 = rep_o0 = bool(big) and framed >= 0.9 * big
    for _name, start, end in funcs:
        try:
            t: set = set()
            bl = linear_blocks(md, view, start, end, t)
        except Exception:
            continue
        O0_CALLS["on"] = o0 and _frame_prologue(bl)
        _res, lin = function_liveness(bl, start, end, t, want_in=True)
        CALL_READS[start] = frozenset(lin.get(start, set(ARG_REGS)) & set(ARG_REGS))
    _ACCESS_CACHE.clear()
    for name, start, end in funcs:
        off = info.va_to_offset(start)
        if off is None:
            continue
        buf = bytearray(data[off:off + (end - start)])
        tables: set = set()
        try:
            blocks = linear_blocks(md, view, start, end, tables)
            O0_CALLS["on"] = o0 and _frame_prologue(blocks)
            live = function_liveness(blocks, start, end, tables)
        except Exception:
            continue
        rw.slot_ok = _slot_rule(blocks)
        n = 0
        for body in blocks:
            if any(i.mnemonic == ".byte" for i in body):
                continue
            lo = live[body[0].address]
            if _is_term(body[-1]):
                body = body[:-1]
            if len(body) < 3:
                continue
            try:
                n += rw.rewrite_block(body, buf, start, live_out=lo)
            except Exception as exc:  # never break the pipeline on one block
                rw._reject(f"error {type(exc).__name__}")
        if n:
            ds, di = _cleanup(rw, md, start, end, buf, rw.slot_ok)
            rw.stats["dead_stores"] = rw.stats.get("dead_stores", 0) + ds
            rw.stats["dead_insns"] = rw.stats.get("dead_insns", 0) + di
            data[off:off + len(buf)] = buf
            per_func[name] = n
    rep = dict(rw.stats)
    rep["functions"] = len(per_func)
    rep["o0_calls"] = rep_o0
    return rep
