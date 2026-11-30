/*
 * test_callargs.c — strings that only exist while a library call uses them
 * (milestone 3, B3/B4: source dynamic_call_arg, `generated`).
 *
 * All strings are XOR-encoded (key 0xA5: no printable byte in the file) and
 * decoded right before the call:
 *   open_config : "/etc/callargs.conf" decoded into a *stack* buffer, passed
 *                 to fopen — the end-of-run scan only reads the image and heap
 *   show_banner : "callargs banner: ready" decoded into a heap buffer, printed,
 *                 then wiped and freed — gone when the program exits
 *   report      : "session-token" (a %s argument) and the format "%s=%d", both
 *                 on the stack; snprintf's result "session-token=7" is output
 *                 of the program and must be marked `generated`, not attached
 * -DCLEAN builds the same functions with plain literals (the reference build
 * for evaluate_context.py).
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define K 0xA5

static const unsigned char enc_path[] = {0x8a,0xc0,0xd1,0xc6,0x8a,0xc6,0xc4,0xc9,0xc9,0xc4,0xd7,0xc2,0xd6,0x8b,0xc6,0xca,0xcb,0xc3,0xa5};  /* /etc/callargs.conf */
static const unsigned char enc_banner[] = {0xc6,0xc4,0xc9,0xc9,0xc4,0xd7,0xc2,0xd6,0x85,0xc7,0xc4,0xcb,0xcb,0xc0,0xd7,0x9f,0x85,0xd7,0xc0,0xc4,0xc1,0xdc,0xa5};  /* callargs banner: ready */
static const unsigned char enc_key[] = {0xd6,0xc0,0xd6,0xd6,0xcc,0xca,0xcb,0x88,0xd1,0xca,0xce,0xc0,0xcb,0xa5};  /* session-token */
static const unsigned char enc_fmt[] = {0x80,0xd6,0x98,0x80,0xc1,0xa5};  /* %s=%d */

#ifdef CLEAN
/* reference build: the same calls with the literals themselves */
#define STR(var, size, name) const char *var = name##_lit
#else
#define STR(var, size, name) char var[size]; dec(var, enc_##name)
static void dec(char *dst, const unsigned char *src) {
    while ((*dst++ = (char)(*src++ ^ K)))
        ;
}
#endif
#define path_lit "/etc/callargs.conf"
#define banner_lit "callargs banner: ready"
#define key_lit "session-token"
#define fmt_lit "%s=%d"

static int open_config(void) {
    STR(path, 32, path);
    FILE *f = fopen(path, "r");
    if (f)
        fclose(f);
    return f != NULL;
}

static void show_banner(void) {
    char *b = malloc(64);
#ifdef CLEAN
    puts(banner_lit);
#else
    dec(b, enc_banner);
    puts(b);
#endif
    memset(b, 0, 64);
    free(b);
}

static void report(int v) {
    char line[48];
    STR(key, 16, key);
    STR(fmt, 8, fmt);
    snprintf(line, sizeof line, fmt, key, v);
    puts(line);
}

int main(void) {
    show_banner();
    open_config();
    report(7);
    return 0;
}
