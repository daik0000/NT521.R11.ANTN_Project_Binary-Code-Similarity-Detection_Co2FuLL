/*
 * test_inputs.c — strings that are only decoded for some inputs (milestone 4, A4:
 * several runs with different argv / stdin, merged).
 *
 *   show_debug   : "debug channel enabled", only when argv[1] is "--debug"; the
 *                  flag is compared by a djb2 hash, so "--debug" is not in the
 *                  file. The program echoes argv[1] (puts): "--debug" is input
 *                  of the run, not a string of the program -> must be marked
 *   check_stdin  : reads one line of stdin; if it starts with "unlock" (decoded
 *                  keyword, a real hidden string) it prints "maintenance
 *                  unlocked". It echoes the line: the stdin content -> marked
 * One run without arguments and with empty stdin sees none of the three hidden
 * strings. XOR key 0xA5: no printable byte of them in the file.
 * -DCLEAN: same functions with literals (reference build).
 */
#include <stdint.h>
#include <stdio.h>
#include <string.h>

#define K 0xA5
#define H_DEBUG 0xfbff14a6u   /* djb2("--debug") */

static const unsigned char enc_dbg[] = {0xc1,0xc0,0xc7,0xd0,0xc2,0x85,0xc6,0xcd,0xc4,0xcb,0xcb,0xc0,0xc9,0x85,0xc0,0xcb,0xc4,0xc7,0xc9,0xc0,0xc1,0xa5};  /* debug channel enabled */
static const unsigned char enc_mnt[] = {0xc8,0xc4,0xcc,0xcb,0xd1,0xc0,0xcb,0xc4,0xcb,0xc6,0xc0,0x85,0xd0,0xcb,0xc9,0xca,0xc6,0xce,0xc0,0xc1,0xa5};  /* maintenance unlocked */
static const unsigned char enc_kw[] = {0xd0,0xcb,0xc9,0xca,0xc6,0xce,0xa5};  /* unlock */

#ifdef CLEAN
#define STR(var, size, name) const char *var = name##_lit
#else
#define STR(var, size, name) char var[size]; dec(var, enc_##name)
static void dec(char *d, const unsigned char *s) {
    while ((*d++ = (char)(*s++ ^ K)))
        ;
}
#endif
#define dbg_lit "debug channel enabled"
#define mnt_lit "maintenance unlocked"
#define kw_lit "unlock"

static uint32_t djb2(const char *s) {
    uint32_t h = 5381;
    while (*s)
        h = h * 33 + (unsigned char)*s++;
    return h;
}

static void show_debug(const char *arg) {
    puts(arg);                                   /* echo of the input */
    if (djb2(arg) != H_DEBUG)
        return;
    STR(msg, 32, dbg);
    puts(msg);
}

static void check_stdin(void) {
    char line[64];
    if (!fgets(line, sizeof line, stdin))
        return;
    fputs(line, stdout);                         /* echo of the input */
    STR(kw, 8, kw);
    if (strncmp(line, kw, 6) != 0)
        return;
    STR(msg, 32, mnt);
    puts(msg);
}

int main(int argc, char **argv) {
    if (argc > 1)
        show_debug(argv[1]);
    check_stdin();
    return 0;
}
