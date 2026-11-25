#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <windows.h>
#include "rarsdk.h"

int main(void)
{
    const size_t N = 16 * 1024 * 1024;
    unsigned char *buf  = (unsigned char*)malloc(N);
    unsigned char *buf2 = (unsigned char*)malloc(N);
    unsigned char dg[32];

    LARGE_INTEGER f, s, e;
    QueryPerformanceFrequency(&f);

    QueryPerformanceCounter(&s);
    unsigned crc = 0;
    for (int i = 0; i < 1000; i++) crc = rarsdk_CRC32(crc, buf, N);
    QueryPerformanceCounter(&e);
    double sec = (double)(e.QuadPart - s.QuadPart) / f.QuadPart;
    printf("CRC32   %2d MB x 1000: %6.3f s, %8.1f MB/s\n",
           (int)(N/1048576), sec, (double)N*1000/sec/1048576);

    QueryPerformanceCounter(&s);
    for (int i = 0; i < 100; i++) rarsdk_Blake2sp(buf, N, dg);
    QueryPerformanceCounter(&e);
    sec = (double)(e.QuadPart - s.QuadPart) / f.QuadPart;
    printf("Blake2sp %2d MB x  100: %6.3f s, %8.1f MB/s\n",
           (int)(N/1048576), sec, (double)N*100/sec/1048576);

    rarsdk_la_aes ctx = rarsdk_LaAesInit(buf, 128);
    unsigned char iv[16] = {0};
    QueryPerformanceCounter(&s);
    for (int i = 0; i < 100; i++) rarsdk_LaAesCbcEncrypt(ctx, iv, buf, buf2, N);
    QueryPerformanceCounter(&e);
    sec = (double)(e.QuadPart - s.QuadPart) / f.QuadPart;
    printf("AES-128 CBC %2d MB x  100: %6.3f s, %8.1f MB/s\n",
           (int)(N/1048576), sec, (double)N*100/sec/1048576);

    QueryPerformanceCounter(&s);
    for (int i = 0; i < 100; i++) rarsdk_LaAesCbcDecrypt(ctx, iv, buf2, buf, N);
    QueryPerformanceCounter(&e);
    sec = (double)(e.QuadPart - s.QuadPart) / f.QuadPart;
    printf("AES-128 CBC %2d MB x  100: %6.3f s, %8.1f MB/s (decrypt)\n",
           (int)(N/1048576), sec, (double)N*100/sec/1048576);
    rarsdk_LaAesFree(ctx);

    rarsdk_la_sha256_ctx sh;
    QueryPerformanceCounter(&s);
    for (int i = 0; i < 100; i++) {
        rarsdk_LaSha256Init(&sh);
        rarsdk_LaSha256Update(&sh, buf, N);
        rarsdk_LaSha256Final(&sh, dg);
    }
    QueryPerformanceCounter(&e);
    sec = (double)(e.QuadPart - s.QuadPart) / f.QuadPart;
    printf("SHA-256 %2d MB x  100: %6.3f s, %8.1f MB/s\n",
           (int)(N/1048576), sec, (double)N*100/sec/1048576);

    free(buf); free(buf2);
    return 0;
}