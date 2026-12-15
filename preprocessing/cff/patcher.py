"""Successor -> bytes: the block jumps to its real destination, not to the dispatcher."""
from __future__ import annotations

import struct

from cff.model import BackEdge, Successor

JCC_OPCODE = {
    "o": 0x80, "no": 0x81, "b": 0x82, "c": 0x82, "nae": 0x82, "ae": 0x83, "nb": 0x83, "nc": 0x83,
    "e": 0x84, "z": 0x84, "ne": 0x85, "nz": 0x85, "be": 0x86, "na": 0x86, "a": 0x87, "nbe": 0x87,
    "s": 0x88, "ns": 0x89, "p": 0x8A, "pe": 0x8A, "np": 0x8B, "po": 0x8B, "l": 0x8C, "nge": 0x8C,
    "ge": 0x8D, "nl": 0x8D, "le": 0x8E, "ng": 0x8E, "g": 0x8F, "nle": 0x8F,
}


def _jmp(src: int, dst: int) -> bytes:
    return b"\xE9" + struct.pack("<i", dst - (src + 5))


def _jcc(src: int, dst: int, cc: str) -> bytes:
    return bytes([0x0F, JCC_OPCODE[cc]]) + struct.pack("<i", dst - (src + 6))


def encode(succ: Successor, edge: BackEdge) -> tuple | None:
    """(va, bytes) filling the block from succ.at to its end, None if it does not fit."""
    code = b"".join(bytes(i.bytes) for i in succ.keep)
    if succ.cc is not None:
        code += _jcc(succ.at + len(code), succ.target, succ.cc)
        code += _jmp(succ.at + len(code), succ.otherwise)
    else:
        code += _jmp(succ.at + len(code), succ.target)
    room = edge.region_end - succ.at
    return None if len(code) > room else (succ.at, code + b"\x90" * (room - len(code)))
