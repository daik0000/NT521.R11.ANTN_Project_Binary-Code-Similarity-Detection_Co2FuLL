"""Tigress (AddOpaque): the kinds that a single expression decides.

The Tigress manual (tigress.wtf/addOpaque.html, opaque.html) names its families but
does not publish the formulas. What is covered here:
  mba       mixed boolean-arithmetic identities. The manual's sample output contains
            `(e | 6) + (e & 6)`, i.e. the first one; the others are the standard
            identities of the same kind, not confirmed against Tigress output.
  modular   the parity facts are in number_theory.py.
Not covered: structure_state (list / array), scalar_state, environment. Their truth
depends on data built at run time (`array[(x & 2147483647) % 30] >= 22`), so no
expression of the block decides them.
"""
from opaque.engine import Relation


def _mba(name, formula, lhs, rhs, *parts):
    return Relation(name, "tigress", formula, lhs, rhs, parts=parts)


SIGNATURES = [
    _mba("mba_add_or_and", "(x | y) + (x & y) == x + y",
         lambda x, y: (x | y) + (x & y), lambda x, y: x + y,
         lambda x, y: x | y, lambda x, y: x & y),
    _mba("mba_add_xor_and", "(x ^ y) + 2 * (x & y) == x + y",
         lambda x, y: (x ^ y) + 2 * (x & y), lambda x, y: x + y,
         lambda x, y: x ^ y, lambda x, y: x & y),
    _mba("mba_sub_xor", "(x ^ y) - 2 * (~x & y) == x - y",
         lambda x, y: (x ^ y) - 2 * (~x & y), lambda x, y: x - y,
         lambda x, y: x ^ y, lambda x, y: ~x & y),
    _mba("mba_xor", "(x | y) - (x & y) == x ^ y",
         lambda x, y: (x | y) - (x & y), lambda x, y: x ^ y,
         lambda x, y: x | y, lambda x, y: x & y),
    _mba("mba_or", "(x & ~y) + y == x | y",
         lambda x, y: (x & ~y) + y, lambda x, y: x | y,
         lambda x, y: x & ~y, lambda x, y: x | y),
    _mba("mba_and", "(~x | y) - ~x == x & y",
         lambda x, y: (~x | y) - ~x, lambda x, y: x & y,
         lambda x, y: ~x | y, lambda x, y: x & y),
]
