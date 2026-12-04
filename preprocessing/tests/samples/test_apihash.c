/*
 * test_apihash.c — API hashing without dlsym (milestone 4, A3: source call_target).
 *
 * resolve_by_hash() walks the loaded objects with dl_iterate_phdr, finds libc's
 * .dynsym / .dynstr through its PT_DYNAMIC, and compares a djb2 hash of every
 * symbol name with constants: the names "puts", "getenv" and "printf" never appear
 * in the file, and neither does a dlsym call.
 *   show_banner  : calls puts through a global pointer   (call [mem]: slot g_puts)
 *   lookup_home  : calls getenv through a local pointer  (call reg: no slot)
 *   show_level   : calls printf through a global pointer with a format decoded
 *                  (XOR 0x5a) into the heap. printf has aliases in libc's .dynsym
 *                  (_IO_printf at the same address): the anchor must be named
 *                  printf, and B3 must keep the hidden format
 *   parse_number : calls atoi through a pointer, but atoi is a *static* import
 *                  too (called directly in main): IDA already sees it, so it must
 *                  not become a call_target anchor
 * libc's own calls (puts -> strlen, ... inside libc) are not call sites of the
 * program and must not be recorded either.
 * -DCLEAN: the same functions calling puts / getenv directly (reference build).
 */
#define _GNU_SOURCE
#include <link.h>
#include <stdio.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>

#define H_PUTS   0x7c9c7b11u   /* djb2("puts")   */
#define H_GETENV 0xff8760aeu   /* djb2("getenv") */
#define H_PRINTF 0x156b2bb8u   /* djb2("printf") */
#define NREQ 3

struct req { uint32_t hash; void *addr; };

static int (*g_puts)(const char *);
static char *(*g_getenv)(const char *);
static int (*g_printf)(const char *, ...);

static const unsigned char enc_level[] = {   /* "hashed api level %d\n" ^ 0x5a */
    0x32,0x3b,0x29,0x32,0x3f,0x3e,0x7a,0x3b,0x2a,0x33,0x7a,0x36,0x3f,0x2c,0x3f,0x36,
    0x7a,0x7f,0x3e,0x50,0x5a};

static uint32_t djb2(const char *s) {
    uint32_t h = 5381;
    while (*s)
        h = h * 33 + (unsigned char)*s++;
    return h;
}

static int find_in_object(struct dl_phdr_info *info, size_t size, void *data) {
    struct req *reqs = data;
    (void)size;
    if (!info->dlpi_name || !strstr(info->dlpi_name, "libc.so"))
        return 0;
    ElfW(Dyn) *dyn = NULL;
    for (int i = 0; i < info->dlpi_phnum; i++)
        if (info->dlpi_phdr[i].p_type == PT_DYNAMIC)
            dyn = (ElfW(Dyn) *)(info->dlpi_addr + info->dlpi_phdr[i].p_vaddr);
    if (!dyn)
        return 0;
    uintptr_t symtab = 0, strtab = 0;
    for (; dyn->d_tag != DT_NULL; dyn++) {
        if (dyn->d_tag == DT_SYMTAB)
            symtab = dyn->d_un.d_ptr;
        else if (dyn->d_tag == DT_STRTAB)
            strtab = dyn->d_un.d_ptr;
    }
    if (symtab < info->dlpi_addr)          /* not relocated by ld.so */
        symtab += info->dlpi_addr, strtab += info->dlpi_addr;
    const ElfW(Sym) *sym = (const ElfW(Sym) *)symtab;
    size_t n = (strtab - symtab) / sizeof(ElfW(Sym));   /* .dynsym precedes .dynstr */
    for (size_t i = 0; i < n; i++) {
        if (!sym[i].st_name || !sym[i].st_value || ELF64_ST_TYPE(sym[i].st_info) != STT_FUNC)
            continue;
        uint32_t h = djb2((const char *)strtab + sym[i].st_name);
        for (int k = 0; k < NREQ; k++)
            if (h == reqs[k].hash)
                reqs[k].addr = (void *)(info->dlpi_addr + sym[i].st_value);
    }
    return 1;
}

static int resolve_by_hash(void) {
#ifdef CLEAN
    return 0;
#endif
    struct req reqs[NREQ] = {{H_PUTS, NULL}, {H_GETENV, NULL}, {H_PRINTF, NULL}};
    dl_iterate_phdr(find_in_object, reqs);
    g_puts = (int (*)(const char *))reqs[0].addr;
    g_getenv = (char *(*)(const char *))reqs[1].addr;
    g_printf = (int (*)(const char *, ...))reqs[2].addr;
    return g_puts && g_getenv && g_printf ? 0 : -1;
}

static void show_banner(void) {
#ifdef CLEAN
    puts("api hashing sample");
#else
    g_puts("api hashing sample");
#endif
}

static int lookup_home(void) {
#ifdef CLEAN
    return getenv("HOME") != NULL;
#else
    char *(*volatile get)(const char *) = g_getenv;
    return get("HOME") != NULL;
#endif
}

static void show_level(int level) {
#ifdef CLEAN
    printf("hashed api level %d\n", level);
#else
    char *fmt = malloc(sizeof enc_level);
    if (!fmt)
        return;
    for (size_t i = 0; i < sizeof enc_level; i++)
        fmt[i] = (char)(enc_level[i] ^ 0x5a);
    g_printf(fmt, level);
    free(fmt);
#endif
}

static int parse_number(const char *s) {
    int (*volatile conv)(const char *) = atoi;
    return conv(s);
}

int main(void) {
    if (resolve_by_hash() != 0)
        return 1;
    show_banner();
    lookup_home();
    show_level(3);
    return parse_number("42") + atoi("0") == 42 ? 0 : 2;
}
