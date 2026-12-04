/*
 * test_writes.c — hidden strings printed with length-based output APIs
 * (milestone 3 review: B4 marked them `stdout` because fwrite / write were not
 * hooked, so the adapter dropped real hidden strings as program output).
 *
 *   via_fwrite   : "hidden via fwrite" decoded in place into a global, printed
 *                  with fwrite(g, 1, 17, stdout)            (tester's probe)
 *   via_write    : "stack secret via write" decoded on the stack, write(1, ...)
 *   report       : snprintf(line, ..., "count=%d\n", 3) then fwrite(line):
 *                  "count=3" *is* output and must stay marked `formatted`
 * XOR key 0xA5: no printable byte of the hidden strings in the file.
 */
#include <stdio.h>
#include <string.h>
#include <unistd.h>

#define K 0xA5

static const unsigned char enc_fw[] = {0xcd,0xcc,0xc1,0xc1,0xc0,0xcb,0x85,0xd3,0xcc,0xc4,0x85,0xc3,0xd2,0xd7,0xcc,0xd1,0xc0,0xa5};  /* hidden via fwrite */
static const unsigned char enc_wr[] = {0xd6,0xd1,0xc4,0xc6,0xce,0x85,0xd6,0xc0,0xc6,0xd7,0xc0,0xd1,0x85,0xd3,0xcc,0xc4,0x85,0xd2,0xd7,0xcc,0xd1,0xc0,0xa5};  /* stack secret via write */
static char g_fw[32];

static void dec(char *d, const unsigned char *s) {
    while ((*d++ = (char)(*s++ ^ K)))
        ;
}

static void via_fwrite(void) {
    dec(g_fw, enc_fw);
    fwrite(g_fw, 1, 17, stdout);
    fputc('\n', stdout);
    fflush(stdout);
}

static void via_write(void) {
    char buf[32];
    dec(buf, enc_wr);
    write(1, buf, strlen(buf));
    write(1, "\n", 1);
}

static void report(int n) {
    char line[32];
    int len = snprintf(line, sizeof line, "count=%d\n", n);
    fwrite(line, 1, (size_t)len, stdout);
}

int main(void) {
    via_fwrite();
    via_write();
    report(3);
    return 0;
}
