/* main.c -- host/standalone test harness (not shipped in the .so).
 * Verifies the virtualized routine accepts the secret and rejects others. */
#include <stdio.h>
#include <string.h>

int license_verify(const char *key);

int main(int argc, char **argv) {
    if (argc > 1) {
        printf("license_verify(\"%s\") = %d\n", argv[1], license_verify(argv[1]));
        return 0;
    }
    struct { const char *k; int expect; } cases[] = {
        { "S3cr3t-KEY-2024", 1 },
        { "wrong-key",       0 },
        { "S3cr3t-KEY-2023", 0 },
        { "",                0 },
    };
    int fail = 0;
    for (unsigned i = 0; i < sizeof(cases)/sizeof(cases[0]); i++) {
        int got = license_verify(cases[i].k);
        int ok  = (got == cases[i].expect);
        printf("  %-18s -> %d  (want %d)  %s\n",
               cases[i].k, got, cases[i].expect, ok ? "OK" : "FAIL");
        if (!ok) fail = 1;
    }
    printf(fail ? "\nSELF-TEST FAILED\n" : "\nSELF-TEST PASSED\n");
    return fail;
}
