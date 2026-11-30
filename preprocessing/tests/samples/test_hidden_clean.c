/*
 * test_hidden_clean.c — reference build for test_hidden.c: the same main /
 * copy_secret, with direct libc calls and plain literals (no dlopen/dlsym,
 * no XOR). Used by evaluate_context.py (context recall) and
 * evaluate_pseudocode.py (A5: how close the pseudocode gets once the import
 * slots are named).
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static char *copy_secret(void) {
    const char *msg = "secret message decoded";
    size_t n = strlen(msg);
    char *buf = (char *)malloc(n + 1);
    memset(buf, 0, n + 1);
    strcpy(buf, msg);
    return buf;
}

int main(void) {
    puts("Hello, hidden world!");

    char *secret = copy_secret();
    puts(secret);

    char line[32];
    snprintf(line, sizeof(line), "value=%d", 42);
    puts(line);

    free(secret);
    return 0;
}
