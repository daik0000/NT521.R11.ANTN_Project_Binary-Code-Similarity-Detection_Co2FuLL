"""One file per family of opaque predicates; every file here is loaded automatically.

A file defines SIGNATURES, a list of entries of three kinds:

  Relation(name, tool, formula, lhs, rhs, holds, parts)
                                                   `lhs == rhs` (or `!=`) for all inputs
  Residue(name, tool, formula, core, modulus, residues)
                                                   `core % modulus` only takes these values
  an object with the methods of ollvm.OllvmBcf     a tool that needs its own removal

The first two state a mathematical fact. From it and from the comparison in the
binary, the engine works out whether the jump is always or never taken, i.e.
which branch is bogus, whatever way round the compiler wrote the condition:
always taken -> `jmp`, never taken -> NOPs.

Example, a new file opaque/signatures/mytool.py:

    from opaque.engine import Relation
    SIGNATURES = [
        Relation("or_and_sum", "mytool", "(x | y) + (x & y) == x + y",
                 lhs=lambda x, y: (x | y) + (x & y), rhs=lambda x, y: x + y,
                 parts=(lambda x, y: x | y, lambda x, y: x & y)),
    ]

The fact must hold with machine arithmetic (wrap-around at 2^32 and 2^64), not only
for integers: x*x >= 0 and (x*x*x - x) % 3 == 0 do NOT. tests/test_opaque.py checks
every signature on random and edge values.
"""
