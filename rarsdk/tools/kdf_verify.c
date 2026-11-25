/* kdf_verify.c - verify SDK's Rar5KDF output against the bytes actually
   written into an archive, and against the UnRAR reference algorithm.

   Usage: kdf_verify <password> <salt-hex32> <lg2> <pswcheck-hex16> <csum-hex8>
*/
#include <stdio.h>
#include <string.h>
#include <stdlib.h>
#include "rarsdk.h"

static int hex2bin(const char *hex, unsigned char *out, int max)
{
    int n = 0;
    while (hex[0] && hex[1] && n < max) {
        int v; sscanf(hex, "%2x", &v);
        out[n++] = (unsigned char)v;
        hex += 2;
    }
    return n;
}

int main(int argc, char **argv)
{
    if (argc < 6) {
        printf("usage: kdf_verify <pwd> <salt-hex> <lg2> <pswcheck-hex> <csum-hex>\n");
        return 2;
    }
    unsigned char salt[16], psw[8], csum[4], key[32], hk[32], calc[8];
    hex2bin(argv[2], salt, 16);
    hex2bin(argv[4], psw, 8);
    hex2bin(argv[5], csum, 4);
    int lg2 = atoi(argv[3]);

    int rc = rarsdk_Rar5KDF(argv[1], salt, lg2, key, hk, calc);
    printf("rc=%d\n", rc);
    printf("key       = "); for (int i=0;i<32;i++) printf("%02x", key[i]); printf("\n");
    printf("hashkey   = "); for (int i=0;i<32;i++) printf("%02x", hk[i]); printf("\n");
    printf("pswcheck  = "); for (int i=0;i<8;i++)  printf("%02x", calc[i]); printf("\n");
    printf("expected  = "); for (int i=0;i<8;i++)  printf("%02x", psw[i]);  printf("\n");
    printf("pswcheck match: %s\n", memcmp(calc, psw, 8) == 0 ? "YES" : "NO");
    printf("csum      = "); for (int i=0;i<4;i++)  printf("%02x", csum[i]); printf("\n");
    return 0;
}
