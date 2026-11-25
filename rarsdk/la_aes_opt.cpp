/*
 * la_aes_opt.cpp - AES block encryption using AES-NI instructions when available.
 *
 * Strategy:
 *   - Use learnarc's aes_key_init() to compute the round key schedule (software,
 *     FIPS-197 spec-correct).
 *   - Translate each round key into __m128i format and use AESENC/AESENCLAST
 *     for round operations.
 *   - AES-NI single-block encrypt: ~1 cycle/round + 1 cycle/round = ~7 cycles
 *     for AES-128. Falls back to learnarc software path when AES-NI is
 *     unavailable (detected via CPUID at DLL load).
 *
 * Software fallback (no AES-NI): identical to learnarc::aes_encrypt_block.
 *
 * CBC: SSE2 fast path + 8-block AESNI pipelining for both encrypt and decrypt.
 */
#include "rarsdk.h"
#include "include/learnarc/aes.hpp"

#include <atomic>
#include <cstring>
#include <emmintrin.h>
#include <wmmintrin.h>

#ifdef _WIN32
#include <windows.h>
#include <intrin.h>
#endif

extern "C" {

/* ============= CPU detection ============= */

static std::atomic<int> g_aesni_state{0};

static int detect_aesni(void)
{
#ifdef _WIN32
    int info[4]; __cpuid(info, 1);
    return (info[2] & (1 << 25)) != 0;
#else
    return 0;
#endif
}

static int have_aesni(void)
{
    int s = g_aesni_state.load(std::memory_order_relaxed);
    if (s == 0) {
        s = detect_aesni() ? 1 : -1;
        g_aesni_state.store(s, std::memory_order_relaxed);
    }
    return s > 0;
}

RARAPI int RARCALL rarsdk_HasAesNi(void)
{
    return have_aesni() ? 1 : 0;
}

/* ============= AES-NI context ============= */
/* learnarc stores enc[] in column-major word order:
   enc[4r+0..4r+3] are the four round-key words for round r, each as a
   32-bit word with byte 0 = high byte. AES-NI expects __m128i with bytes
   in linear memory order. We build an __m128i per round from those words. */

struct LaAesNiCtx {
    int nr;
    __m128i rk[15];    /* encrypt keys */
    __m128i rkd[15];   /* decrypt keys */
};

static __m128i pack_words(const uint32_t *w)
{
    /* w[0..3] are 32-bit words. Build an __m128i where bytes 0..15 are
       (w[0] >> 24..0), (w[1] >> 24..0), (w[2] >> 24..0), (w[3] >> 24..0)
       i.e. linear in-memory order matching learnarc's AES state bytes. */
    unsigned char buf[16];
    for (int i = 0; i < 4; i++) {
        buf[4*i+0] = (unsigned char)(w[i] >> 24);
        buf[4*i+1] = (unsigned char)(w[i] >> 16);
        buf[4*i+2] = (unsigned char)(w[i] >> 8);
        buf[4*i+3] = (unsigned char)(w[i]);
    }
    return _mm_loadu_si128((const __m128i*)buf);
}

static void aesni_init(LaAesNiCtx *o, const learnarc::AesKey *sw)
{
    o->nr = sw->nr;
    for (int r = 0; r <= sw->nr; r++) {
        o->rk[r]  = pack_words(&sw->enc[4*r]);
        o->rkd[r] = pack_words(&sw->dec[4*r]);
    }
}

static inline __m128i aesni_encrypt(__m128i blk, const LaAesNiCtx *c)
{
    blk = _mm_xor_si128(blk, c->rk[0]);
    for (int i = 1; i < c->nr; i++)
        blk = _mm_aesenc_si128(blk, c->rk[i]);
    blk = _mm_aesenclast_si128(blk, c->rk[c->nr]);
    return blk;
}

static inline __m128i aesni_decrypt(__m128i blk, const LaAesNiCtx *c)
{
    blk = _mm_xor_si128(blk, c->rkd[c->nr]);
    for (int i = c->nr - 1; i > 0; i--)
        blk = _mm_aesdec_si128(blk, c->rkd[i]);
    blk = _mm_aesdeclast_si128(blk, c->rkd[0]);
    return blk;
}

/* ============= Public API ============= */

struct LaAesHandle {
    int use_aesni;
    learnarc::AesKey *sw;
    LaAesNiCtx        hw;
};

RARAPI rarsdk_la_aes RARCALL rarsdk_LaAesInit(const void *key, unsigned int keyBits)
{
    if (!key) return NULL;
    if (keyBits != 128 && keyBits != 192 && keyBits != 256) return NULL;
    LaAesHandle *h = (LaAesHandle*)calloc(1, sizeof(LaAesHandle));
    if (!h) return NULL;
    h->sw = new learnarc::AesKey();
    learnarc::aes_key_init(h->sw, (const unsigned char*)key, (int)keyBits);
    if (have_aesni()) {
        aesni_init(&h->hw, h->sw);
        h->use_aesni = 1;
    } else {
        h->use_aesni = 0;
    }
    return (rarsdk_la_aes)h;
}

RARAPI void RARCALL rarsdk_LaAesEncryptBlock(rarsdk_la_aes ctx,
                                       const void *in16, void *out16)
{
    if (!ctx) return;
    LaAesHandle *h = (LaAesHandle*)ctx;
    if (h->use_aesni) {
        __m128i blk = _mm_loadu_si128((const __m128i*)in16);
        blk = aesni_encrypt(blk, &h->hw);
        _mm_storeu_si128((__m128i*)out16, blk);
    } else {
        learnarc::aes_encrypt_block(h->sw, (const unsigned char*)in16,
                                     (unsigned char*)out16);
    }
}

RARAPI void RARCALL rarsdk_LaAesDecryptBlock(rarsdk_la_aes ctx,
                                       const void *in16, void *out16)
{
    if (!ctx) return;
    LaAesHandle *h = (LaAesHandle*)ctx;
    if (h->use_aesni) {
        __m128i blk = _mm_loadu_si128((const __m128i*)in16);
        blk = aesni_decrypt(blk, &h->hw);
        _mm_storeu_si128((__m128i*)out16, blk);
    } else {
        learnarc::aes_decrypt_block(h->sw, (const unsigned char*)in16,
                                     (unsigned char*)out16);
    }
}

/* CBC: 8-block pipelining for AES-NI to fully saturate the AESNI unit. */

#define CBC_BATCH 8

RARAPI void RARCALL rarsdk_LaAesCbcEncrypt(rarsdk_la_aes ctx, const void *iv16,
                                     const void *in, void *out, size_t bytes)
{
    if (!ctx || !iv16 || (bytes && (!in || !out))) return;
    if (bytes % 16 != 0) return;
    LaAesHandle *h = (LaAesHandle*)ctx;

    if (!h->use_aesni) {
        learnarc::aes_cbc_encrypt(h->sw, (const unsigned char*)iv16,
                                   (const unsigned char*)in,
                                   (unsigned char*)out, bytes);
        return;
    }

    const __m128i *inp  = (const __m128i*)in;
    __m128i       *outp = (__m128i*)out;
    __m128i prev = _mm_loadu_si128((const __m128i*)iv16);

    size_t blocks = bytes / 16;
    size_t i = 0;
    for (; i + CBC_BATCH <= blocks; i += CBC_BATCH) {
        __m128i b[CBC_BATCH];
        for (int k = 0; k < CBC_BATCH; k++)
            b[k] = _mm_loadu_si128(inp + i + k);
        b[0] = _mm_xor_si128(b[0], prev);
        for (int k = 1; k < CBC_BATCH; k++)
            b[k] = _mm_xor_si128(b[k], _mm_loadu_si128(outp + i + k - 1));
        for (int k = 0; k < CBC_BATCH; k++)
            b[k] = aesni_encrypt(b[k], &h->hw);
        for (int k = 0; k < CBC_BATCH; k++)
            _mm_storeu_si128(outp + i + k, b[k]);
        prev = _mm_loadu_si128(outp + i + CBC_BATCH - 1);
    }
    for (; i < blocks; i++) {
        __m128i b = _mm_loadu_si128(inp + i);
        b = _mm_xor_si128(b, prev);
        b = aesni_encrypt(b, &h->hw);
        _mm_storeu_si128(outp + i, b);
        prev = b;
    }
}

RARAPI void RARCALL rarsdk_LaAesCbcDecrypt(rarsdk_la_aes ctx, const void *iv16,
                                     const void *in, void *out, size_t bytes)
{
    if (!ctx || !iv16 || (bytes && (!in || !out))) return;
    if (bytes % 16 != 0) return;
    LaAesHandle *h = (LaAesHandle*)ctx;

    if (!h->use_aesni) {
        learnarc::aes_cbc_decrypt(h->sw, (const unsigned char*)iv16,
                                   (const unsigned char*)in,
                                   (unsigned char*)out, bytes);
        return;
    }

    const __m128i *inp  = (const __m128i*)in;
    __m128i       *outp = (__m128i*)out;
    __m128i prev = _mm_loadu_si128((const __m128i*)iv16);

    size_t blocks = bytes / 16;
    size_t i = 0;
    for (; i + CBC_BATCH <= blocks; i += CBC_BATCH) {
        __m128i c[CBC_BATCH], p[CBC_BATCH];
        for (int k = 0; k < CBC_BATCH; k++)
            c[k] = _mm_loadu_si128(inp + i + k);
        p[0] = aesni_decrypt(c[0], &h->hw);
        p[0] = _mm_xor_si128(p[0], prev);
        for (int k = 1; k < CBC_BATCH; k++) {
            p[k] = aesni_decrypt(c[k], &h->hw);
            p[k] = _mm_xor_si128(p[k], c[k-1]);
        }
        for (int k = 0; k < CBC_BATCH; k++)
            _mm_storeu_si128(outp + i + k, p[k]);
        prev = c[CBC_BATCH - 1];
    }
    for (; i < blocks; i++) {
        __m128i c = _mm_loadu_si128(inp + i);
        __m128i p = aesni_decrypt(c, &h->hw);
        p = _mm_xor_si128(p, prev);
        _mm_storeu_si128(outp + i, p);
        prev = c;
    }
}

RARAPI void RARCALL rarsdk_LaAesFree(rarsdk_la_aes ctx)
{
    if (!ctx) return;
    LaAesHandle *h = (LaAesHandle*)ctx;
    if (h->sw) delete h->sw;
    free(h);
}

}  /* extern "C" */