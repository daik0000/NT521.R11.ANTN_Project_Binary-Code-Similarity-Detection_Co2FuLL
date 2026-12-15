"""Data flow of one basic block, as expressions over its inputs (x86 / x86-64).

`branch_condition(insns)` executes a block symbolically up to its final
conditional jump and returns what the jump compares: Cond(cc, left, right).
Matching on these expressions does not depend on the registers, the
instruction order or the idiom the compiler picked: `p % 2` is `and 1`, the
`shr 31; add; and; sub` idiom or `idiv`, and all three give the same values.

Every Node carries its values on SAMPLES random inputs. Memory reads of the
same stack slot or global give the same input until something may write it.
"""
from __future__ import annotations

from dataclasses import dataclass

import numpy as np

from binutil import reg_family, regs_touched

SAMPLES = 64
M64 = (1 << 64) - 1
_EDGE = [0, 1, 2, 3, M64, M64 - 1, 0x7FFFFFFF, 0x80000000, 0xFFFFFFFF, 1 << 63, (1 << 63) - 1]
_CC = {"z": "e", "nz": "ne", "c": "b", "nae": "b", "nb": "ae", "nc": "ae", "na": "be", "nbe": "a",
       "nge": "l", "nl": "ge", "ng": "le", "nle": "g"}
_INVERSE = {"e": "ne", "b": "ae", "be": "a", "l": "ge", "le": "g", "s": "ns"}
_INVERSE.update({v: k for k, v in _INVERSE.items()})
_NO_FLAGS = {"mov", "movabs", "movzx", "movsx", "movsxd", "lea", "not", "cdq", "cqo", "cdqe", "cwde",
             "nop", "endbr64", "endbr32", "push", "pop"}


def mask(w: int) -> int:
    return (1 << w) - 1


def signed(v: np.ndarray, w: int) -> np.ndarray:
    s = np.uint64(64 - w)
    return (v << s).astype(np.int64) >> np.int64(64 - w)


def srem(v: np.ndarray, d: int, w: int) -> np.ndarray:
    """C's signed remainder (sign of the dividend), d > 0."""
    return np.fmod(signed(v, w), np.int64(d)).astype(np.uint64) & np.uint64(mask(w))


class Node:
    """kind: leaf (input) | const | bool (a setcc, .cond) | op"""
    __slots__ = ("kind", "op", "w", "args", "imm", "vals", "cond")

    def __init__(self, kind, w, vals, op=None, args=(), imm=None, cond=None):
        self.kind, self.w, self.op, self.args, self.imm, self.cond = kind, w, op, args, imm, cond
        self.vals = vals & np.uint64(mask(w))

    @property
    def value(self) -> int:
        return int(self.vals[0])


@dataclass
class Cond:
    cc: str
    left: Node
    right: Node


def _compute(op, w, a, imm):
    """Value of an op node from the values of its arguments."""
    x = a[0]
    if op == "add": return x + a[1]
    if op == "sub": return x - a[1]
    if op == "mul": return x * a[1]
    if op == "and": return x & a[1]
    if op == "or": return x | a[1]
    if op == "xor": return x ^ a[1]
    if op == "not": return ~x
    if op == "neg": return np.uint64(0) - x
    if op == "shl": return x << np.uint64(imm)
    if op == "shr": return x >> np.uint64(imm)
    if op == "sar": return (signed(x, w) >> np.int64(imm)).astype(np.uint64)
    if op == "sext": return signed(x, imm).astype(np.uint64)
    if op in ("zext", "trunc"): return x
    if op == "srem": return srem(x, imm, w)
    if op == "urem": return x % np.uint64(imm)
    raise ValueError(op)


def evaluate(node: Node, replaced: dict, memo: dict | None = None) -> np.ndarray:
    """Values of `node` with the nodes in `replaced` {id(node): values} taken as inputs."""
    memo = {} if memo is None else memo
    if id(node) in replaced:
        return replaced[id(node)]
    if node.kind != "op":
        return node.vals
    if id(node) not in memo:
        v = _compute(node.op, node.w, [evaluate(a, replaced, memo) for a in node.args], node.imm)
        memo[id(node)] = v & np.uint64(mask(node.w))
    return memo[id(node)]


def subnodes(*roots) -> list:
    out, seen, todo = [], set(), list(roots)
    while todo:
        n = todo.pop()
        if id(n) in seen:
            continue
        seen.add(id(n))
        out.append(n)
        todo += n.args
    return out


def decide(cc: str, left: int, right: int, w: int) -> bool | None:
    """Is the jump taken after `cmp left, right`? None: condition not modelled."""
    def s(v):
        v &= mask(w)
        return v - (1 << w) if v >> (w - 1) else v
    a, b = left & mask(w), right & mask(w)
    r = {"e": a == b, "ne": a != b, "b": a < b, "ae": a >= b, "be": a <= b, "a": a > b,
         "l": s(a) < s(b), "ge": s(a) >= s(b), "le": s(a) <= s(b), "g": s(a) > s(b),
         "s": s(a - b) < 0, "ns": s(a - b) >= 0}
    return r.get(cc)


class _Flow:
    def __init__(self, seed=0):
        self.rng = np.random.default_rng(seed)
        self.regs: dict = {}       # family -> 64-bit node
        self.low: dict = {}        # family -> node of the last 8/16-bit write
        self.mem: dict = {}        # (space, disp, size) -> node
        self.flags = None          # (left, right, only zero/sign flags valid)

    # ---- nodes
    def leaf(self, w):
        v = self.rng.integers(0, M64, SAMPLES, dtype=np.uint64, endpoint=True)
        at = self.rng.permutation(SAMPLES)[:len(_EDGE)]
        v[at] = np.array(_EDGE, dtype=np.uint64)
        return Node("leaf", w, v)

    def const(self, v, w):
        return Node("const", w, np.full(SAMPLES, v & mask(w), dtype=np.uint64))

    def op(self, op, w, *args, imm=None):
        vals = _compute(op, w, [a.vals for a in args], imm)
        if all(a.kind == "const" for a in args):
            return Node("const", w, vals)
        return Node("op", w, vals, op, args, imm)

    def resize(self, n, w, sign=False):
        if n.w == w:
            return n
        if n.w > w:
            if n.op in ("zext", "sext") and n.args[0].w <= w:
                return self.resize(n.args[0], w, n.op == "sext")
            return self.op("trunc", w, n)
        return self.op("sext", w, n, imm=n.w) if sign else self.op("zext", w, n)

    # ---- registers
    def get_reg(self, ins, reg, w):
        fam = reg_family(ins, reg)
        if w < 32:
            if ins.reg_name(reg) in ("ah", "bh", "ch", "dh"):
                return self.leaf(w)
            n = self.low.get(fam)
            if n is not None:
                return n if n.w == w else self.resize(n, w) if n.w > w else self.leaf(w)
        elif fam in self.low:
            return self.leaf(w)
        if fam not in self.regs:
            self.regs[fam] = self.leaf(64)
        return self.resize(self.regs[fam], w)

    def set_reg(self, ins, reg, n):
        name = ins.reg_name(reg)
        if name in ("ah", "bh", "ch", "dh"):
            self.kill(name[0] + "x")
            return
        fam = reg_family(ins, reg)
        if fam in ("sp", "bp"):
            self.mem.clear()
        if n.w < 32:
            self.low[fam] = n
        else:
            self.low.pop(fam, None)
            self.regs[fam] = self.resize(n, 64)

    def kill(self, fam):
        self.low.pop(fam, None)
        self.regs[fam] = self.leaf(64)
        if fam in ("sp", "bp"):
            self.mem.clear()

    # ---- memory
    def place(self, ins, op):
        """(space, address) of a stack slot / global, None for anything else."""
        m = op.mem
        if m.index or m.segment:
            return None
        base = ins.reg_name(m.base) if m.base else None
        if base in ("rip", "eip"):
            return "global", ins.address + ins.size + m.disp
        if base is None:
            return "global", m.disp
        fam = reg_family(ins, m.base)
        return (fam, m.disp) if fam in ("bp", "sp") else None

    def load(self, ins, op):
        p, w = self.place(ins, op), op.size * 8
        if p is None or w > 64:
            return self.leaf(min(w, 64))
        key = (*p, op.size)
        if key not in self.mem:
            self.mem[key] = self.leaf(w)
        return self.mem[key]

    def store(self, ins, op, n):
        p = self.place(ins, op)
        if p is None:                       # through a pointer: may hit any of them
            self.mem.clear()
            return
        space, a = p
        frame = {"bp", "sp"}
        for k in list(self.mem):
            same = k[0] == space and k[1] < a + op.size and a < k[1] + k[2]
            if same or (k[0] != space and {k[0], space} == frame):
                del self.mem[k]
        if n is not None:
            self.mem[(space, a, op.size)] = n

    # ---- operands
    def read(self, ins, op):
        import capstone.x86 as x86
        w = op.size * 8
        if op.type == x86.X86_OP_IMM:
            return self.const(op.imm, w)
        if op.type == x86.X86_OP_REG:
            return self.get_reg(ins, op.reg, w) if w <= 64 else self.leaf(64)
        return self.load(ins, op)

    def write(self, ins, op, n):
        import capstone.x86 as x86
        if op.type == x86.X86_OP_REG:
            self.set_reg(ins, op.reg, n)
        else:
            self.store(ins, op, n)

    # ---- instructions
    def step(self, ins):
        m, ops = ins.mnemonic, ins.operands
        flags, self.flags = self.flags, None
        if m in _NO_FLAGS or m.startswith("set"):
            self.flags = flags
        if not self._known(ins, m, ops, flags):
            self._unknown(ins, m, ops)

    def _known(self, ins, m, ops, flags) -> bool:
        import capstone.x86 as x86
        if any(o.type not in (x86.X86_OP_REG, x86.X86_OP_IMM, x86.X86_OP_MEM) or o.size > 8
               for o in ops if not (m == "lea" and o.type == x86.X86_OP_MEM)):
            return False
        if m in ("nop", "endbr64", "endbr32"):
            return True
        w = ops[0].size * 8 if ops else 0
        if m in ("mov", "movabs"):
            # segment / control registers have no family we track
            self.write(ins, ops[0], self.resize(self.read(ins, ops[1]), w))
        elif m in ("movzx", "movsx", "movsxd"):
            self.write(ins, ops[0], self.resize(self.read(ins, ops[1]), w, m != "movzx"))
        elif m == "lea":
            mem = ops[1].mem
            base = ins.reg_name(mem.base) if mem.base else None
            if base in ("rip", "eip"):
                n = self.const(ins.address + ins.size + mem.disp, w)
            else:
                n = self.const(mem.disp, 64)
                if mem.base:
                    n = self.op("add", 64, self._full(ins, mem.base), n)
                if mem.index:
                    i = self._full(ins, mem.index)
                    n = self.op("add", 64, n, self.op("mul", 64, i, self.const(mem.scale, 64)))
                n = self.resize(n, w)
            self.write(ins, ops[0], n)
        elif m in ("add", "sub", "and", "or", "xor", "cmp", "test"):
            a, b = self.read(ins, ops[0]), self.resize(self.read(ins, ops[1]), w, True)
            if m == "cmp":
                self.flags = (a, b, False)
                return True
            if m in ("xor", "sub") and ops[1].type == x86.X86_OP_REG and \
                    ops[0].type == x86.X86_OP_REG and ops[0].reg == ops[1].reg:
                r = self.const(0, w)
            elif m == "test":
                same = ops[0].type == ops[1].type == x86.X86_OP_REG and ops[0].reg == ops[1].reg
                r = a if same else self.op("and", w, a, b)
            else:
                r = self.op(m, w, a, b)
            if m == "sub":
                self.flags = (a, b, False)
            else:                            # logic ops clear CF and OF like cmp r, 0
                self.flags = (r, self.const(0, w), m == "add")
            if m != "test":
                self.write(ins, ops[0], r)
        elif m in ("inc", "dec"):
            r = self.op("add" if m == "inc" else "sub", w, self.read(ins, ops[0]), self.const(1, w))
            self.flags = (r, self.const(0, w), True)
            self.write(ins, ops[0], r)
        elif m in ("not", "neg"):
            self.write(ins, ops[0], self.op(m, w, self.read(ins, ops[0])))
        elif m == "imul" and len(ops) in (2, 3):
            a, b = (ops[0], ops[1]) if len(ops) == 2 else (ops[1], ops[2])
            self.write(ins, ops[0], self.op("mul", w, self.read(ins, a),
                                            self.resize(self.read(ins, b), w, True)))
        elif m in ("shl", "sal", "shr", "sar") and len(ops) == 2 and ops[1].type == x86.X86_OP_IMM:
            k = ops[1].imm & (63 if w == 64 else 31)
            if k >= w:
                return False
            a = self.read(ins, ops[0])
            self.write(ins, ops[0], self.op("shl" if m == "sal" else m, w, a, imm=k) if k else a)
        elif m == "cdqe" or m == "cwde":
            src = 32 if m == "cdqe" else 16
            self._put("ax", self.resize(self._get("ax", src), src * 2, True))
        elif m in ("cdq", "cqo"):
            src = 32 if m == "cdq" else 64
            self._put("dx", self.op("sar", src, self._get("ax", src), imm=src - 1))
        elif m in ("idiv", "div") and w in (32, 64):
            d, a, hi = self.read(ins, ops[0]), self._get("ax", w), self._get("dx", w)
            want = signed(a.vals, w) < 0 if m == "idiv" else np.zeros(SAMPLES, bool)
            ext = np.where(want, np.uint64(mask(w)), np.uint64(0))
            if d.kind != "const" or not 0 < d.value < 1 << 31 or not (hi.vals == ext).all():
                return False
            self.kill("ax")                  # the quotient is not modelled
            self._put("dx", self.op("srem" if m == "idiv" else "urem", w, a, imm=d.value))
        elif m.startswith("set"):
            c = self.condition(m[3:], flags)
            n = self.leaf(8)
            if c is not None:
                v = n.vals & np.uint64(1)
                n = Node("bool", 8, v, cond=c)
            self.write(ins, ops[0], n)
        else:
            return False
        return True

    def _full(self, ins, reg):
        return self.resize(self.get_reg(ins, reg, 64 if ins.reg_name(reg)[0] == "r" and
                                        not ins.reg_name(reg).endswith("d") else 32), 64)

    def _get(self, fam, w):
        if fam in self.low:
            n = self.low[fam]
            return n if n.w == w else self.leaf(w)
        if fam not in self.regs:
            self.regs[fam] = self.leaf(64)
        return self.resize(self.regs[fam], w)

    def _put(self, fam, n):
        self.low.pop(fam, None)
        self.regs[fam] = self.resize(n, 64)

    def _unknown(self, ins, m, ops):
        import capstone.x86 as x86
        if m == "call":
            for fam in ("ax", "cx", "dx", "si", "di", "r8", "r9", "r10", "r11"):
                self.kill(fam)
            self.mem.clear()
            return
        _r, written = regs_touched(ins)
        for reg in written:
            name = ins.reg_name(reg)
            self.kill(name[0] + "x" if name in ("ah", "bh", "ch", "dh") else reg_family(ins, reg))
        if m in ("push", "pop"):
            self.mem.clear()
        elif ins.mnemonic.startswith(("rep", "stos", "movs", "xchg", "cmpxchg", "lock", "xadd")):
            self.mem.clear()
        elif ops and ops[0].type == x86.X86_OP_MEM:
            self.store(ins, ops[0], None)

    # ---- conditions
    def condition(self, cc, flags) -> Cond | None:
        cc = _CC.get(cc, cc)
        if flags is None or cc not in _INVERSE:
            return None
        left, right, partial = flags
        if partial and cc not in ("e", "ne", "s", "ns"):
            return None
        # `if (b)` with b = (p == q) computed earlier: look through the setcc
        inner = left
        while inner.kind == "op" and (inner.op in ("zext", "trunc") or (
                inner.op == "and" and inner.args[1].kind == "const" and inner.args[1].value == 1)):
            inner = inner.args[0]
        if inner.kind == "bool" and right.kind == "const" and right.value in (0, 1) \
                and cc in ("e", "ne"):
            c = inner.cond
            return c if (cc == "e") == (right.value == 1) else Cond(_INVERSE[c.cc], c.left, c.right)
        return Cond(cc, left, right)


def branch_condition(insns: list) -> Cond | None:
    """Condition under which the conditional jump insns[-1] is taken."""
    flow = _Flow()
    with np.errstate(over="ignore"):
        for ins in insns[:-1]:
            flow.step(ins)
        return flow.condition(insns[-1].mnemonic[1:], flow.flags)
