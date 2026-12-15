/* Hand-flattened functions (tests/test_cff_detect.py compiles this file).
 * flat_* : next state is a constant or a choice of constants, as any flattener emits.
 * real_* : same loops and switches, but the next step comes from the data. */
#include <stdio.h>
#include <string.h>
#define NOINLINE __attribute__((noinline))
static int g_state;

#define BODY(S) \
    case 1: r = x * 3; S = 2; break; \
    case 2: S = (r > 20) ? 3 : 4; break; \
    case 3: r -= y; S = 5; break; \
    case 4: r += y; S = 6; break; \
    case 5: r ^= 0x55; S = 7; break; \
    case 6: r = r * 2 + 1; S = 7; break; \
    case 7: S = (r & 1) ? 8 : 9; break; \
    case 8: r += 100; S = 9; break;

NOINLINE int flat_switch(int x, int y)   /* small states, jump table */
{ int r = 0, s = 1; for (;;) switch (s) { BODY(s) default: return r; } }

NOINLINE int flat_global(int x, int y)   /* state in a global */
{ int r = 0; g_state = 1; for (;;) switch (g_state) { BODY(g_state) default: return r; } }

NOINLINE int flat_register(int x, int y) /* state in a register */
{ int r = 0; register int s __asm__("ebx") = 1; for (;;) { __asm__("" : "+r"(s)); switch (s) { BODY(s) default: return r; } } }

NOINLINE int flat_compare(int x, int y)  /* compare chain, small states */
{
    int r = 0, s = 11;
    while (s != 99) {
        if (s == 11) { r = x + 7; s = 23; }
        else if (s == 23) { s = (r > y) ? 31 : 47; }
        else if (s == 31) { r -= 5; s = 58; }
        else if (s == 47) { r += 9; s = 58; }
        else if (s == 58) { r *= 3; s = 64; }
        else if (s == 64) { r ^= x; s = 99; }
    }
    return r;
}

NOINLINE int real_interpreter(const char *p) /* next state read from the program */
{
    int a = 0, b = 1;
    for (;;) switch (*p++) {
        case 'a': a++; break;     case 'b': b *= 2; break;
        case 'c': a += b; break;  case 'd': b -= a; break;
        case 'e': a ^= b; break;  case 'f': b = a; break;
        case 'g': a = -a; break;  case 'h': b += 3; break;
        default: return a * 31 + b;
    }
}
NOINLINE int real_table_lexer(const char *p) /* state = table[state][input] */
{
    static const unsigned char t[4][4] = {{1,2,3,0},{2,1,0,3},{3,0,1,2},{0,3,2,1}};
    int s = 0, n = 0;
    for (; *p; p++) {
        s = t[s][*p & 3];
        switch (s) { case 0: n += 1; break; case 1: n += 5; break; case 2: n ^= 9; break; default: n *= 3; }
    }
    return n;
}
NOINLINE int real_continue(const int *v, int n)
{
    int r = 0;
    for (int i = 0; i < n; i++) {
        if (v[i] < 0) { r--; continue; }
        if (v[i] == 3) { r += 3; continue; }
        if (v[i] > 100) { r += 7; continue; }
        if (v[i] & 1) { r ^= 1; continue; }
        r += v[i];
    }
    return r;
}
NOINLINE int real_options(const char *s)     /* getopt loop: sets flags, not a state */
{
    int va = 0, vb = 0, vc = 0, vd = 0, ve = 0;
    for (; *s; s++) switch (*s) {
        case 'a': va = 1; break; case 'b': vb = 1; break; case 'c': vc = 1; break;
        case 'd': vd = 1; break; case 'e': ve = 1; break; default: return -1;
    }
    return va + 2 * vb + 4 * vc + 8 * vd + 16 * ve;
}
int main(void)
{
    static const int v[] = {-1, 3, 200, 5, 8};
    for (int i = -3; i < 12; i++)
        printf("%d %d %d %d\n", flat_switch(i, 4), flat_global(i, 4), flat_register(i, 4), flat_compare(i, 4));
    printf("%d %d %d %d\n", real_interpreter("abcdefgh."), real_table_lexer("hello"), real_continue(v, 5), real_options("ace"));
    return 0;
}
