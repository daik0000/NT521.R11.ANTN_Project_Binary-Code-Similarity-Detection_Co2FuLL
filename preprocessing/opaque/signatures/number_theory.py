"""Classic number-theoretic opaque predicates, independent of any tool.

Only facts that survive wrap-around at 2^32 / 2^64. Left out on purpose because
overflow breaks them: x*x >= 0, (x*x*x - x) % 3 == 0, (x*x + x + 7) % 81 != 0.
"""
from opaque.engine import Relation, Residue

SIGNATURES = [
    # x*x + x has the same values, so it is covered as well
    Residue("even_product_next", "generic", "x * (x + 1) % 2 == 0",
            core=lambda x: x * (x + 1), modulus=2, residues={0}),
    Residue("even_product_prev", "generic", "x * (x - 1) % 2 == 0",
            core=lambda x: x * (x - 1), modulus=2, residues={0}),
    Residue("square_mod_4", "generic", "x * x % 4 is 0 or 1",
            core=lambda x: x * x, modulus=4, residues={0, 1}),
    Relation("seven_squares", "generic", "7 * y * y - 1 != x * x",
             lhs=lambda x, y: 7 * y * y - 1, rhs=lambda x, y: x * x, holds="!="),
]
