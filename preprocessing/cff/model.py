"""What a recognizer says about a flattened function, whatever tool produced it."""
from __future__ import annotations

from dataclasses import dataclass


@dataclass
class BackEdge:
    """A real block that returns to the dispatcher."""
    block: int              # address of the block
    tail: list              # its instructions, without the final `jmp` to the dispatcher
    region_end: int         # end of the block: bytes up to here may be overwritten


@dataclass
class FlatteningModel:
    signature: str          # name of the recognizer
    state: tuple            # stack slot holding the state: (base register, displacement)
    dispatcher: set         # addresses of the dispatcher blocks (loop_end included)
    loop_entry: int         # first dispatcher block: the state is compared from here on
    loop_end: int           # block the real blocks jump back to (may be loop_entry)
    back_edges: list        # [BackEdge], in address order


@dataclass
class Successor:
    """Real destination of a back edge, as computed by the resolver.

    The code from `at` to the end of the block is replaced by `keep` followed by
    `jmp target`, or by `j<cc> target ; jmp otherwise` when cc is set.
    """
    at: int
    keep: list              # instructions of the replaced region that must survive
    target: int
    cc: str | None = None
    otherwise: int | None = None
