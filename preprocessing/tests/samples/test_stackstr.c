/* Stack strings: built at run time from constant stores, never in .rodata.
 * FLOSS reports them as stack strings; augment_dg must keep them and attach them
 * to the function that builds them (and drop FLOSS "stack strings" that are not
 * built from constants, see stack_string_from_constants). */
#include <stdio.h>
#include <string.h>

__attribute__((noinline)) static int open_config(void)
{
    char path[16];                       /* byte by byte: mov byte [rbp-k], imm */
    path[0] = '/'; path[1] = 'e'; path[2] = 't'; path[3] = 'c'; path[4] = '/';
    path[5] = 's'; path[6] = 't'; path[7] = 'k'; path[8] = '.'; path[9] = 'c';
    path[10] = 'o'; path[11] = 'n'; path[12] = 'f'; path[13] = 0;
    FILE *f = fopen(path, "r");
    if (!f)
        return -1;
    fclose(f);
    return 0;
}

__attribute__((noinline)) static void greet(const char *who)
{
    /* movabs reg, imm64 + mov qword [rbp-k], reg with any -O0 compiler
     * (char msg[] = "..." would be a memcpy from .rodata with clang) */
    union { unsigned long long q[3]; char c[24]; } msg;
    msg.q[0] = 0x7267206b63617473ULL;   /* "stack gr" */
    msg.q[1] = 0x2520676e69746565ULL;   /* "eeting %" */
    msg.q[2] = 0x73ULL;                 /* "s"        */
    printf(msg.c, who);
    putchar('\n');
}

int main(int argc, char **argv)
{
    greet(argc > 1 ? argv[1] : "you");
    return open_config() < 0;
}
