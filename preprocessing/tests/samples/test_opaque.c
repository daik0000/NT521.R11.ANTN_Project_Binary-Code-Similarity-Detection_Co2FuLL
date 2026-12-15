/* Opaque predicates re-created by hand (tests/test_opaque.py compiles this file).
 * op_*  : the branch that calls bogus() never runs, its jump must be removed.
 * real_*: look-alikes whose condition really depends on the input; never touched. */
#include <stdio.h>
#include <stdlib.h>

#define NOINLINE __attribute__((noinline))
NOINLINE int bogus(int a) { printf("BOGUS %d\n", a); return a * 31; }

/* ---- number_theory */
NOINLINE int op_even_next(int x)      { if (x * (x + 1) % 2 == 0) return x + 5; return bogus(x); }
NOINLINE int op_even_next_u(unsigned x) { if (x * (x + 1) % 2 != 0) return bogus(x); return x + 6; }
NOINLINE int op_even_prev(int x)      { if ((x * (x - 1) & 1) != 0) return bogus(x); return x - 3; }
NOINLINE int op_even_expanded(int x)  { if ((x * x + x) % 2) return bogus(x); return x ^ 9; }
NOINLINE long op_even_long(long x)    { if (x * (x + 1) % 2 == 0) return x * 3; return bogus(x); }
NOINLINE int op_even_stored(int x)    { int ok = x * (x + 1) % 2 == 0; if (ok) return x + 8; return bogus(x); }
NOINLINE int op_square_mod4(int x)    { if (x * x % 4 == 2) return bogus(x); return x + 1; }
NOINLINE int op_square_mod4_lt(unsigned x) { if ((x * x & 3) < 2) return x + 2; return bogus(x); }
NOINLINE int op_seven(int x, int y)   { if (7 * y * y - 1 != x * x) return x - y; return bogus(x); }

/* ---- tigress (MBA); temporaries keep gcc's front end from folding the identity */
NOINLINE int op_mba_add(int x, int y) { int a = x | y, b = x & y; if (a + b == x + y) return x; return bogus(x); }
NOINLINE int op_mba_add6(int x) { int a = x | 6, b = x & 6; if (x + 6 <= a + b) return x; return bogus(x); }
NOINLINE int op_mba_add_xor(int x, int y) { int a = x ^ y, b = x & y; if (a + 2 * b == x + y) return y; return bogus(x); }
NOINLINE int op_mba_sub(int x, int y) { int a = x ^ y, b = ~x & y; if (a - 2 * b == x - y) return y; return bogus(x); }
NOINLINE int op_mba_xor(int x, int y) { int a = x | y, b = x & y; if (a - b == (x ^ y)) return x; return bogus(x); }
NOINLINE int op_mba_or(int x, int y) { int a = x & ~y, b = y; if (a + b == (x | y)) return x; return bogus(x); }
NOINLINE int op_mba_and(int x, int y) { int a = ~x | y, b = ~x; if (a - b == (x & y)) return x; return bogus(x); }

/* ---- real conditions */
NOINLINE int real_product_eq(int x)   { if (x * (x + 1) == 12) return 100; return x; }
NOINLINE int real_mod3(int x)         { if (x * (x + 1) % 3 == 0) return 101; return x; }
NOINLINE int real_mod4(int x)         { if (x * (x + 1) % 4 == 0) return 102; return x; }
NOINLINE int real_plus2(int x)        { if (x * (x + 2) % 2 == 0) return 103; return x; }
NOINLINE int real_square_neg(int x)   { if (x * x >= 0) return 104; return x; }      /* overflow */
NOINLINE int real_square_one(int x)   { if (x * x % 4 == 1) return 105; return x; }
NOINLINE int real_magic(int x)        { if ((x ^ 0x5bd1e995) == (x & 0xff) + 0x1234567) return 106; return x; }
NOINLINE int real_mba_typo(int x, int y) { if ((x | y) + (x & y) == x + y + 1 - (x & 1)) return 107; return x; }
NOINLINE int real_changed(int *p, int *q) { int a = *p; *q = 4; if (a * (*p + 1) % 2 == 0) return 108; return a; }
NOINLINE int real_and_logic(int x, int y) { if ((x & 1) == (y & 1)) return 109; return (x | y); }
NOINLINE int real_dead_bits(int x)     { int a = ~x & 8; if ((a & 4) == 0) return 110; return x; }

int main(int argc, char **argv) {
    static const int v[] = {0, 1, 2, 3, 5, -1, -2, -4, 6, 255, 46341, 65536, 0x7fffffff, -2147483647 - 1};
    int n = sizeof v / sizeof *v;
    (void)argc; (void)argv;
    for (int i = 0; i < n; i++) {
        int x = v[i];
        printf("%d: %d %d %d %d %ld %d %d %d", x, op_even_next(x), op_even_next_u(x), op_even_prev(x),
               op_even_expanded(x), op_even_long(x), op_even_stored(x), op_square_mod4(x), op_square_mod4_lt(x));
        printf(" %d %d %d %d %d %d %d\n", op_mba_add6(x), real_product_eq(x), real_mod3(x), real_mod4(x),
               real_plus2(x), real_square_neg(x), real_square_one(x));
        for (int j = 0; j < n; j++) {
            int y = v[j], c = x;
            printf(" %d %d %d %d %d %d %d", op_seven(x, y), op_mba_add(x, y), op_mba_add_xor(x, y),
                   op_mba_sub(x, y), op_mba_xor(x, y), op_mba_or(x, y), op_mba_and(x, y));
            printf(" %d %d %d\n", real_mba_typo(x, y), real_and_logic(x, y), real_changed(&c, &c));
        }
    }
    printf("%d %d\n", real_magic(7), real_dead_bits(n));
    return 0;
}
