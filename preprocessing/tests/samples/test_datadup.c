/*
 * test_datadup.c — a string decoded into .data that duplicates a .rodata
 * literal (milestone 4, B2: diff of the writable image between the program's
 * entry and its exit).
 *
 *   open_config : fopen("config.ini") — a plain literal in .rodata
 *   check_name  : decodes "config.ini" (XOR 0xA5) into the .data global g_name
 *                 and compares with it. Before B2 the run-time scan dropped it,
 *                 its content being a static string of the file -> must be kept
 *   tick        : stores 0x4443424100000001 in the .data qword g_counter: its
 *                 bytes 4..7 read "ABCD" -> changed bytes too, must still be
 *                 dropped by the adapter (inside_scalar_variable)
 *   g_static    : a .data string never written -> unchanged, not a new string
 *   g_banner    : a pointer in .data relocated by the loader (PIE: its high bytes
 *                 0x55 0x55 ... read "UUUU") -> written *before* the entry
 *                 snapshot, so it is not a changed byte
 * -DCLEAN: check_name compares with the literal (reference build).
 */
#include <stdio.h>
#include <string.h>

#define K 0xA5

static const unsigned char enc_cfg[] = {0xc6,0xca,0xcb,0xc3,0xcc,0xc2,0x8b,0xcc,0xcb,0xcc,0xa5};  /* config.ini */
static char g_name[16] = {1};                   /* .data, not .bss */
static volatile unsigned long g_counter = 1;
static char g_static[] = "unchanged data string";
static const char *volatile g_banner = "datadup sample";

static void open_config(void) {
    FILE *f = fopen("config.ini", "r");
    if (f)
        fclose(f);
}

static int check_name(const char *s) {
#ifdef CLEAN
    return strcmp(s, "config.ini") == 0;
#else
    const unsigned char *e = enc_cfg;
    char *d = g_name;
    while ((*d++ = (char)(*e++ ^ K)))
        ;
    return strcmp(s, g_name) == 0;
#endif
}

static void tick(void) {
    g_counter = 0x4443424100000001ul;
}

int main(int argc, char **argv) {
    open_config();
    tick();
    puts(g_static);
    puts(g_banner);
    return check_name(argc > 1 ? argv[1] : "none") ? 0 : 1;
}
