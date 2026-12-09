/* SPDX-License-Identifier: GPL-2.0-or-later */
/*
 * Pure-C11 NIST FIPS 204 ML-DSA-65 and ML-DSA-87 implementation.
 * Self-contained Keccak-f[1600] / SHAKE128 / SHAKE256 + NTT + KeyGen/Sign/Verify.
 */

#include "mldsa.h"

#include <stdlib.h>
#include <string.h>

/* =========================================================================
 * Keccak-f[1600] & SHAKE128 / SHAKE256 (FIPS 202)
 * ========================================================================= */

#define SHAKE128_RATE 168
#define SHAKE256_RATE 136

typedef struct {
    uint64_t s[25];
    size_t rate;
    size_t pos;
    int squeezing;
} shake_ctx_t;

static const uint64_t keccak_rc[24] = {
    0x0000000000000001ULL, 0x0000000000008082ULL, 0x800000000000808aULL,
    0x8000000080008000ULL, 0x000000000000808bULL, 0x0000000080000001ULL,
    0x8000000080008081ULL, 0x8000000000008009ULL, 0x000000000000008aULL,
    0x0000000000000088ULL, 0x0000000080008009ULL, 0x000000008000000aULL,
    0x000000008000808bULL, 0x800000000000008bULL, 0x8000000000008089ULL,
    0x8000000000008003ULL, 0x8000000000008002ULL, 0x8000000000000080ULL,
    0x000000000000800aULL, 0x800000008000000aULL, 0x8000000080008081ULL,
    0x8000000000008080ULL, 0x0000000080000001ULL, 0x8000000080008008ULL,
};

static const unsigned keccak_rot[24] = {
    1,  3,  6,  10, 15, 21, 28, 36, 45, 55, 2,  14,
    27, 41, 56, 8,  25, 43, 62, 18, 39, 61, 20, 44,
};

static const unsigned keccak_piln[24] = {
    10, 7,  11, 17, 18, 3, 5,  16, 8,  21, 24, 4,
    15, 23, 19, 13, 12, 2, 20, 14, 22, 9,  6,  1,
};

static inline uint64_t rol64(uint64_t x, unsigned n)
{
    return (x << n) | (x >> (64 - n));
}

static void keccak_f1600(uint64_t st[25])
{
    uint64_t bc[5];

    for (int round = 0; round < 24; round++) {
        for (int i = 0; i < 5; i++) {
            bc[i] = st[i] ^ st[i + 5] ^ st[i + 10] ^ st[i + 15] ^ st[i + 20];
        }
        for (int i = 0; i < 5; i++) {
            uint64_t t = bc[(i + 4) % 5] ^ rol64(bc[(i + 1) % 5], 1);
            for (int j = 0; j < 25; j += 5) {
                st[j + i] ^= t;
            }
        }
        uint64_t t = st[1];
        for (int i = 0; i < 24; i++) {
            unsigned j = keccak_piln[i];
            bc[0] = st[j];
            st[j] = rol64(t, keccak_rot[i]);
            t = bc[0];
        }
        for (int j = 0; j < 25; j += 5) {
            for (int i = 0; i < 5; i++) {
                bc[i] = st[j + i];
            }
            for (int i = 0; i < 5; i++) {
                st[j + i] ^= (~bc[(i + 1) % 5]) & bc[(i + 2) % 5];
            }
        }
        st[0] ^= keccak_rc[round];
    }
}

static void shake_init(shake_ctx_t *ctx, size_t rate)
{
    memset(ctx, 0, sizeof(*ctx));
    ctx->rate = rate;
}

static void shake_absorb(shake_ctx_t *ctx, const uint8_t *in, size_t len)
{
    while (len > 0) {
        size_t take = ctx->rate - ctx->pos;
        if (take > len) take = len;
        for (size_t i = 0; i < take; i++) {
            size_t idx = ctx->pos + i;
            ctx->s[idx >> 3] ^= (uint64_t)in[i] << ((idx & 7) << 3);
        }
        ctx->pos += take;
        in += take;
        len -= take;
        if (ctx->pos == ctx->rate) {
            keccak_f1600(ctx->s);
            ctx->pos = 0;
        }
    }
}

static void shake_finalize(shake_ctx_t *ctx)
{
    ctx->s[ctx->pos >> 3] ^= (uint64_t)0x1fULL << ((ctx->pos & 7) << 3);
    size_t last = ctx->rate - 1;
    ctx->s[last >> 3] ^= (uint64_t)0x80ULL << ((last & 7) << 3);
    keccak_f1600(ctx->s);
    ctx->pos = 0;
    ctx->squeezing = 1;
}

static void shake_squeeze(shake_ctx_t *ctx, uint8_t *out, size_t len)
{
    if (!ctx->squeezing) shake_finalize(ctx);
    while (len > 0) {
        if (ctx->pos == ctx->rate) {
            keccak_f1600(ctx->s);
            ctx->pos = 0;
        }
        size_t take = ctx->rate - ctx->pos;
        if (take > len) take = len;
        for (size_t i = 0; i < take; i++) {
            size_t idx = ctx->pos + i;
            out[i] = (uint8_t)(ctx->s[idx >> 3] >> ((idx & 7) << 3));
        }
        ctx->pos += take;
        out += take;
        len -= take;
    }
}

/* =========================================================================
 * ML-DSA Field, Parameters, and NTT (FIPS 204)
 * ========================================================================= */

#define MLDSA_Q      8380417
#define MLDSA_D      13
#define MLDSA_N      256
#define MLDSA_QINV   58728449   /* q^(-1) mod 2^32 */
#define MLDSA_GAMMA1 (1 << 19)  /* 524288 for both ML-DSA-65 and ML-DSA-87 */
#define MLDSA_GAMMA2 ((MLDSA_Q - 1) / 32) /* 261888 for both ML-DSA-65 and ML-DSA-87 */
#define MLDSA_MAX_K  8
#define MLDSA_MAX_L  7

typedef struct {
    int k;
    int l;
    int eta;
    int tau;
    int beta;
    int omega;
    size_t c_tilde_bytes;
    size_t poly_eta_bytes;
    size_t pk_bytes;
    size_t sk_bytes;
    size_t sig_bytes;
} mldsa_params_t;

static int get_params(mldsa_level_t level, mldsa_params_t *p)
{
    if (level == MLDSA_LEVEL_65) {
        p->k = 6;
        p->l = 5;
        p->eta = 4;
        p->tau = 49;
        p->beta = 196;
        p->omega = 55;
        p->c_tilde_bytes = 48;
        p->poly_eta_bytes = 128;
        p->pk_bytes = MLDSA65_PK_BYTES;
        p->sk_bytes = MLDSA65_SK_BYTES;
        p->sig_bytes = MLDSA65_SIG_BYTES;
        return 0;
    }
    if (level == MLDSA_LEVEL_87) {
        p->k = 8;
        p->l = 7;
        p->eta = 2;
        p->tau = 60;
        p->beta = 120;
        p->omega = 75;
        p->c_tilde_bytes = 64;
        p->poly_eta_bytes = 96;
        p->pk_bytes = MLDSA87_PK_BYTES;
        p->sk_bytes = MLDSA87_SK_BYTES;
        p->sig_bytes = MLDSA87_SIG_BYTES;
        return 0;
    }
    return -1;
}

size_t mldsa_pk_bytes(mldsa_level_t level)
{
    mldsa_params_t p;
    return get_params(level, &p) == 0 ? p.pk_bytes : 0;
}

size_t mldsa_sk_bytes(mldsa_level_t level)
{
    mldsa_params_t p;
    return get_params(level, &p) == 0 ? p.sk_bytes : 0;
}

size_t mldsa_sig_bytes(mldsa_level_t level)
{
    mldsa_params_t p;
    return get_params(level, &p) == 0 ? p.sig_bytes : 0;
}

typedef struct {
    int32_t coeffs[MLDSA_N];
} poly_t;

static inline int32_t montgomery_reduce(int64_t a)
{
    int32_t t = (int32_t)((uint32_t)a * (uint32_t)MLDSA_QINV);
    return (int32_t)((a - (int64_t)t * MLDSA_Q) >> 32);
}

static inline int32_t reduce32(int32_t a)
{
    int32_t t = (a + (1 << 22)) >> 23;
    return a - t * MLDSA_Q;
}

static inline int32_t caddq(int32_t a)
{
    a += (a >> 31) & MLDSA_Q;
    return a;
}

static inline int32_t freeze(int32_t a)
{
    a = reduce32(a);
    a = caddq(a);
    return a;
}

/* Precomputed Montgomery-form zetas: zeta^(bitrev8(k)) * 2^32 mod q, centered in (-q/2, q/2]. */
static int32_t mldsa_zetas[MLDSA_N];
static int mldsa_zetas_inited = 0;

static void init_zetas(void)
{
    if (mldsa_zetas_inited) return;
    /* Compute powers of zeta=1753 mod q in normal domain, then convert to Montgomery form. */
    int64_t pows[MLDSA_N];
    pows[0] = 1;
    for (int i = 1; i < MLDSA_N; i++) {
        pows[i] = (pows[i - 1] * 1753LL) % MLDSA_Q;
    }
    const int64_t r_mod_q = (1LL << 32) % MLDSA_Q;
    for (int i = 0; i < MLDSA_N; i++) {
        int rev = 0;
        for (int b = 0; b < 8; b++) {
            rev = (rev << 1) | ((i >> b) & 1);
        }
        int64_t v = (pows[rev] * r_mod_q) % MLDSA_Q;
        if (v > MLDSA_Q / 2) v -= MLDSA_Q;
        mldsa_zetas[i] = (int32_t)v;
    }
    mldsa_zetas_inited = 1;
}

static void poly_ntt(poly_t *a)
{
    unsigned int k = 0;
    for (unsigned int len = 128; len > 0; len >>= 1) {
        for (unsigned int start = 0; start < MLDSA_N; start += 2 * len) {
            int32_t zeta = mldsa_zetas[++k];
            for (unsigned int j = start; j < start + len; j++) {
                int32_t t = montgomery_reduce((int64_t)zeta * a->coeffs[j + len]);
                a->coeffs[j + len] = a->coeffs[j] - t;
                a->coeffs[j] = a->coeffs[j] + t;
            }
        }
    }
}

static void poly_invntt_tomont(poly_t *a)
{
    /* f = 256^(-1) * R^2 mod q = 41978 */
    const int32_t f = 41978;
    unsigned int k = 256;
    for (unsigned int len = 1; len < MLDSA_N; len <<= 1) {
        for (unsigned int start = 0; start < MLDSA_N; start += 2 * len) {
            int32_t zeta = -mldsa_zetas[--k];
            for (unsigned int j = start; j < start + len; j++) {
                int32_t t = a->coeffs[j];
                a->coeffs[j] = t + a->coeffs[j + len];
                a->coeffs[j + len] = t - a->coeffs[j + len];
                a->coeffs[j + len] = montgomery_reduce((int64_t)zeta * a->coeffs[j + len]);
            }
        }
    }
    for (unsigned int j = 0; j < MLDSA_N; j++) {
        a->coeffs[j] = montgomery_reduce((int64_t)f * a->coeffs[j]);
    }
}

static void poly_pointwise_mont(poly_t *c, const poly_t *a, const poly_t *b)
{
    for (int i = 0; i < MLDSA_N; i++) {
        c->coeffs[i] = montgomery_reduce((int64_t)a->coeffs[i] * b->coeffs[i]);
    }
}

static void poly_add(poly_t *c, const poly_t *a, const poly_t *b)
{
    for (int i = 0; i < MLDSA_N; i++) c->coeffs[i] = a->coeffs[i] + b->coeffs[i];
}

static void poly_sub(poly_t *c, const poly_t *a, const poly_t *b)
{
    for (int i = 0; i < MLDSA_N; i++) c->coeffs[i] = a->coeffs[i] - b->coeffs[i];
}

static void poly_reduce(poly_t *a)
{
    for (int i = 0; i < MLDSA_N; i++) a->coeffs[i] = reduce32(a->coeffs[i]);
}

static void poly_caddq(poly_t *a)
{
    for (int i = 0; i < MLDSA_N; i++) a->coeffs[i] = caddq(a->coeffs[i]);
}

static void poly_shiftl(poly_t *a)
{
    for (int i = 0; i < MLDSA_N; i++) a->coeffs[i] <<= MLDSA_D;
}

static int poly_chknorm(const poly_t *a, int32_t B)
{
    if (B > (MLDSA_Q - 1) / 8) return 1;
    for (int i = 0; i < MLDSA_N; i++) {
        int32_t t = a->coeffs[i];
        t = t >= 0 ? t : -t;
        if (t >= B) return 1;
    }
    return 0;
}

/* =========================================================================
 * Rounding & Hints (FIPS 204 Algorithms 35-40)
 * ========================================================================= */

static int32_t power2round(int32_t *a0, int32_t a)
{
    int32_t a1 = (a + (1 << (MLDSA_D - 1)) - 1) >> MLDSA_D;
    *a0 = a - (a1 << MLDSA_D);
    return a1;
}

static int32_t decompose(int32_t *a0, int32_t a)
{
    /* gamma2 = (q - 1) / 32 = 261888, 2*gamma2 = 523776 */
    int32_t a1 = (a + 127) >> 7;
    a1 = (a1 * 1025 + (1 << 21)) >> 22;
    a1 &= 15;
    *a0 = a - a1 * 2 * MLDSA_GAMMA2;
    *a0 -= (((MLDSA_Q - 1) / 2 - *a0) >> 31) & MLDSA_Q;
    return a1;
}

static unsigned int make_hint(int32_t a0, int32_t a1)
{
    if (a0 > MLDSA_GAMMA2 || a0 < -MLDSA_GAMMA2 || (a0 == -MLDSA_GAMMA2 && a1 != 0)) {
        return 1;
    }
    return 0;
}

static int32_t use_hint(int32_t a, unsigned int hint)
{
    int32_t a0;
    int32_t a1 = decompose(&a0, a);
    if (hint == 0) return a1;
    if (a0 > 0) return (a1 + 1) & 15;
    return (a1 - 1) & 15;
}

/* =========================================================================
 * Sampling (FIPS 204 Algorithms 29-34)
 * ========================================================================= */

static void poly_uniform(poly_t *a, const uint8_t rho[32], uint16_t nonce)
{
    shake_ctx_t ctx;
    uint8_t nbuf[2] = { (uint8_t)(nonce & 0xff), (uint8_t)(nonce >> 8) };
    shake_init(&ctx, SHAKE128_RATE);
    shake_absorb(&ctx, rho, 32);
    shake_absorb(&ctx, nbuf, 2);

    uint8_t buf[SHAKE128_RATE];
    int ctr = 0;
    while (ctr < MLDSA_N) {
        shake_squeeze(&ctx, buf, SHAKE128_RATE);
        for (size_t pos = 0; pos + 3 <= SHAKE128_RATE && ctr < MLDSA_N; pos += 3) {
            uint32_t t = (uint32_t)buf[pos] | ((uint32_t)buf[pos + 1] << 8) |
                         ((uint32_t)(buf[pos + 2] & 0x7f) << 16);
            if (t < (uint32_t)MLDSA_Q) {
                a->coeffs[ctr++] = (int32_t)t;
            }
        }
    }
}

static void poly_uniform_eta(poly_t *a, const uint8_t rhop[64], uint16_t nonce, int eta)
{
    shake_ctx_t ctx;
    uint8_t nbuf[2] = { (uint8_t)(nonce & 0xff), (uint8_t)(nonce >> 8) };
    shake_init(&ctx, SHAKE256_RATE);
    shake_absorb(&ctx, rhop, 64);
    shake_absorb(&ctx, nbuf, 2);

    uint8_t buf[SHAKE256_RATE];
    int ctr = 0;
    while (ctr < MLDSA_N) {
        shake_squeeze(&ctx, buf, SHAKE256_RATE);
        for (size_t pos = 0; pos < SHAKE256_RATE && ctr < MLDSA_N; pos++) {
            uint32_t t0 = buf[pos] & 0x0f;
            uint32_t t1 = buf[pos] >> 4;
            if (eta == 2) {
                if (t0 < 15) {
                    t0 = t0 - (205 * t0 >> 10) * 5;
                    a->coeffs[ctr++] = 2 - (int32_t)t0;
                }
                if (t1 < 15 && ctr < MLDSA_N) {
                    t1 = t1 - (205 * t1 >> 10) * 5;
                    a->coeffs[ctr++] = 2 - (int32_t)t1;
                }
            } else { /* eta == 4 */
                if (t0 < 9) {
                    a->coeffs[ctr++] = 4 - (int32_t)t0;
                }
                if (t1 < 9 && ctr < MLDSA_N) {
                    a->coeffs[ctr++] = 4 - (int32_t)t1;
                }
            }
        }
    }
}

static void polyz_unpack(poly_t *r, const uint8_t *a)
{
    /* gamma1 = 2^19 -> 20 bits per coefficient (5 bytes per 2 coeffs) */
    for (int i = 0; i < MLDSA_N / 2; i++) {
        uint32_t c0 = (uint32_t)a[5 * i + 0] | ((uint32_t)a[5 * i + 1] << 8) |
                      ((uint32_t)(a[5 * i + 2] & 0x0f) << 16);
        uint32_t c1 = ((uint32_t)a[5 * i + 2] >> 4) | ((uint32_t)a[5 * i + 3] << 4) |
                      ((uint32_t)a[5 * i + 4] << 12);
        r->coeffs[2 * i + 0] = MLDSA_GAMMA1 - (int32_t)c0;
        r->coeffs[2 * i + 1] = MLDSA_GAMMA1 - (int32_t)c1;
    }
}

static void polyz_pack(uint8_t *r, const poly_t *a)
{
    for (int i = 0; i < MLDSA_N / 2; i++) {
        uint32_t t0 = (uint32_t)(MLDSA_GAMMA1 - a->coeffs[2 * i + 0]);
        uint32_t t1 = (uint32_t)(MLDSA_GAMMA1 - a->coeffs[2 * i + 1]);
        r[5 * i + 0] = (uint8_t)t0;
        r[5 * i + 1] = (uint8_t)(t0 >> 8);
        r[5 * i + 2] = (uint8_t)((t0 >> 16) | (t1 << 4));
        r[5 * i + 3] = (uint8_t)(t1 >> 4);
        r[5 * i + 4] = (uint8_t)(t1 >> 12);
    }
}

static void poly_uniform_gamma1(poly_t *a, const uint8_t rhopp[64], uint16_t nonce)
{
    shake_ctx_t ctx;
    uint8_t nbuf[2] = { (uint8_t)(nonce & 0xff), (uint8_t)(nonce >> 8) };
    uint8_t buf[640];
    shake_init(&ctx, SHAKE256_RATE);
    shake_absorb(&ctx, rhopp, 64);
    shake_absorb(&ctx, nbuf, 2);
    shake_squeeze(&ctx, buf, sizeof(buf));
    polyz_unpack(a, buf);
}

static void poly_challenge(poly_t *c, const uint8_t *seed, size_t seed_len, int tau)
{
    shake_ctx_t ctx;
    uint8_t buf[SHAKE256_RATE];
    shake_init(&ctx, SHAKE256_RATE);
    shake_absorb(&ctx, seed, seed_len);
    shake_squeeze(&ctx, buf, SHAKE256_RATE);

    uint64_t signs = 0;
    for (int i = 0; i < 8; i++) {
        signs |= (uint64_t)buf[i] << (8 * i);
    }
    size_t pos = 8;

    memset(c, 0, sizeof(*c));
    for (int i = MLDSA_N - tau; i < MLDSA_N; i++) {
        int b;
        do {
            if (pos >= SHAKE256_RATE) {
                shake_squeeze(&ctx, buf, SHAKE256_RATE);
                pos = 0;
            }
            b = buf[pos++];
        } while (b > i);
        c->coeffs[i] = c->coeffs[b];
        c->coeffs[b] = 1 - 2 * (int32_t)(signs & 1);
        signs >>= 1;
    }
}

/* =========================================================================
 * Bit Packing / Unpacking (FIPS 204 Algorithms 16-28)
 * ========================================================================= */

static void polyt1_pack(uint8_t *r, const poly_t *a)
{
    for (int i = 0; i < MLDSA_N / 4; i++) {
        uint32_t c0 = (uint32_t)a->coeffs[4 * i + 0];
        uint32_t c1 = (uint32_t)a->coeffs[4 * i + 1];
        uint32_t c2 = (uint32_t)a->coeffs[4 * i + 2];
        uint32_t c3 = (uint32_t)a->coeffs[4 * i + 3];
        r[5 * i + 0] = (uint8_t)c0;
        r[5 * i + 1] = (uint8_t)((c0 >> 8) | (c1 << 2));
        r[5 * i + 2] = (uint8_t)((c1 >> 6) | (c2 << 4));
        r[5 * i + 3] = (uint8_t)((c2 >> 4) | (c3 << 6));
        r[5 * i + 4] = (uint8_t)(c3 >> 2);
    }
}

static void polyt1_unpack(poly_t *r, const uint8_t *a)
{
    for (int i = 0; i < MLDSA_N / 4; i++) {
        r->coeffs[4 * i + 0] = (int32_t)(((uint32_t)a[5 * i + 0] | ((uint32_t)a[5 * i + 1] << 8)) & 0x3ff);
        r->coeffs[4 * i + 1] = (int32_t)((((uint32_t)a[5 * i + 1] >> 2) | ((uint32_t)a[5 * i + 2] << 6)) & 0x3ff);
        r->coeffs[4 * i + 2] = (int32_t)((((uint32_t)a[5 * i + 2] >> 4) | ((uint32_t)a[5 * i + 3] << 4)) & 0x3ff);
        r->coeffs[4 * i + 3] = (int32_t)((((uint32_t)a[5 * i + 3] >> 6) | ((uint32_t)a[5 * i + 4] << 2)) & 0x3ff);
    }
}

static void polyt0_pack(uint8_t *r, const poly_t *a)
{
    for (int i = 0; i < MLDSA_N / 8; i++) {
        uint32_t t[8];
        for (int j = 0; j < 8; j++) {
            t[j] = (uint32_t)((1 << (MLDSA_D - 1)) - a->coeffs[8 * i + j]);
        }
        r[13 * i + 0]  = (uint8_t)t[0];
        r[13 * i + 1]  = (uint8_t)((t[0] >> 8) | (t[1] << 5));
        r[13 * i + 2]  = (uint8_t)(t[1] >> 3);
        r[13 * i + 3]  = (uint8_t)((t[1] >> 11) | (t[2] << 2));
        r[13 * i + 4]  = (uint8_t)((t[2] >> 6) | (t[3] << 7));
        r[13 * i + 5]  = (uint8_t)(t[3] >> 1);
        r[13 * i + 6]  = (uint8_t)((t[3] >> 9) | (t[4] << 4));
        r[13 * i + 7]  = (uint8_t)(t[4] >> 4);
        r[13 * i + 8]  = (uint8_t)((t[4] >> 12) | (t[5] << 1));
        r[13 * i + 9]  = (uint8_t)((t[5] >> 7) | (t[6] << 6));
        r[13 * i + 10] = (uint8_t)(t[6] >> 2);
        r[13 * i + 11] = (uint8_t)((t[6] >> 10) | (t[7] << 3));
        r[13 * i + 12] = (uint8_t)(t[7] >> 5);
    }
}

static void polyt0_unpack(poly_t *r, const uint8_t *a)
{
    for (int i = 0; i < MLDSA_N / 8; i++) {
        uint32_t t[8];
        t[0] = ((uint32_t)a[13 * i + 0] | ((uint32_t)a[13 * i + 1] << 8)) & 0x1fff;
        t[1] = (((uint32_t)a[13 * i + 1] >> 5) | ((uint32_t)a[13 * i + 2] << 3) | ((uint32_t)a[13 * i + 3] << 11)) & 0x1fff;
        t[2] = (((uint32_t)a[13 * i + 3] >> 2) | ((uint32_t)a[13 * i + 4] << 6)) & 0x1fff;
        t[3] = (((uint32_t)a[13 * i + 4] >> 7) | ((uint32_t)a[13 * i + 5] << 1) | ((uint32_t)a[13 * i + 6] << 9)) & 0x1fff;
        t[4] = (((uint32_t)a[13 * i + 6] >> 4) | ((uint32_t)a[13 * i + 7] << 4) | ((uint32_t)a[13 * i + 8] << 12)) & 0x1fff;
        t[5] = (((uint32_t)a[13 * i + 8] >> 1) | ((uint32_t)a[13 * i + 9] << 7)) & 0x1fff;
        t[6] = (((uint32_t)a[13 * i + 9] >> 6) | ((uint32_t)a[13 * i + 10] << 2) | ((uint32_t)a[13 * i + 11] << 10)) & 0x1fff;
        t[7] = (((uint32_t)a[13 * i + 11] >> 3) | ((uint32_t)a[13 * i + 12] << 5)) & 0x1fff;
        for (int j = 0; j < 8; j++) {
            r->coeffs[8 * i + j] = (1 << (MLDSA_D - 1)) - (int32_t)t[j];
        }
    }
}

static void polyeta_pack(uint8_t *r, const poly_t *a, int eta)
{
    if (eta == 2) {
        for (int i = 0; i < MLDSA_N / 8; i++) {
            uint8_t t[8];
            for (int j = 0; j < 8; j++) t[j] = (uint8_t)(eta - a->coeffs[8 * i + j]);
            r[3 * i + 0] = (uint8_t)((t[0] >> 0) | (t[1] << 3) | (t[2] << 6));
            r[3 * i + 1] = (uint8_t)((t[2] >> 2) | (t[3] << 1) | (t[4] << 4) | (t[5] << 7));
            r[3 * i + 2] = (uint8_t)((t[5] >> 1) | (t[6] << 2) | (t[7] << 5));
        }
    } else { /* eta == 4 */
        for (int i = 0; i < MLDSA_N / 2; i++) {
            uint8_t t0 = (uint8_t)(eta - a->coeffs[2 * i + 0]);
            uint8_t t1 = (uint8_t)(eta - a->coeffs[2 * i + 1]);
            r[i] = (uint8_t)(t0 | (t1 << 4));
        }
    }
}

static void polyeta_unpack(poly_t *r, const uint8_t *a, int eta)
{
    if (eta == 2) {
        for (int i = 0; i < MLDSA_N / 8; i++) {
            r->coeffs[8 * i + 0] = eta - (int32_t)((a[3 * i + 0] >> 0) & 7);
            r->coeffs[8 * i + 1] = eta - (int32_t)((a[3 * i + 0] >> 3) & 7);
            r->coeffs[8 * i + 2] = eta - (int32_t)(((a[3 * i + 0] >> 6) | (a[3 * i + 1] << 2)) & 7);
            r->coeffs[8 * i + 3] = eta - (int32_t)((a[3 * i + 1] >> 1) & 7);
            r->coeffs[8 * i + 4] = eta - (int32_t)((a[3 * i + 1] >> 4) & 7);
            r->coeffs[8 * i + 5] = eta - (int32_t)(((a[3 * i + 1] >> 7) | (a[3 * i + 2] << 1)) & 7);
            r->coeffs[8 * i + 6] = eta - (int32_t)((a[3 * i + 2] >> 2) & 7);
            r->coeffs[8 * i + 7] = eta - (int32_t)((a[3 * i + 2] >> 5) & 7);
        }
    } else { /* eta == 4 */
        for (int i = 0; i < MLDSA_N / 2; i++) {
            r->coeffs[2 * i + 0] = eta - (int32_t)(a[i] & 0x0f);
            r->coeffs[2 * i + 1] = eta - (int32_t)(a[i] >> 4);
        }
    }
}

static void polyw1_pack(uint8_t *r, const poly_t *a)
{
    /* gamma2 = (q-1)/32 -> 4 bits per coeff -> 128 bytes per poly */
    for (int i = 0; i < MLDSA_N / 2; i++) {
        r[i] = (uint8_t)(a->coeffs[2 * i + 0] | (a->coeffs[2 * i + 1] << 4));
    }
}

/* =========================================================================
 * Matrix / Vector Helpers
 * ========================================================================= */

static void expand_a(poly_t mat[MLDSA_MAX_K][MLDSA_MAX_L], const uint8_t rho[32], int k, int l)
{
    for (int i = 0; i < k; i++) {
        for (int j = 0; j < l; j++) {
            poly_uniform(&mat[i][j], rho, (uint16_t)((i << 8) + j));
        }
    }
}

static void mat_vec_mul(poly_t out[MLDSA_MAX_K],
                        const poly_t mat[MLDSA_MAX_K][MLDSA_MAX_L],
                        const poly_t v[MLDSA_MAX_L],
                        int k, int l)
{
    for (int i = 0; i < k; i++) {
        poly_t acc, prod;
        poly_pointwise_mont(&acc, &mat[i][0], &v[0]);
        for (int j = 1; j < l; j++) {
            poly_pointwise_mont(&prod, &mat[i][j], &v[j]);
            poly_add(&acc, &acc, &prod);
        }
        poly_reduce(&acc);
        out[i] = acc;
    }
}

/* =========================================================================
 * Public API
 * ========================================================================= */

int mldsa_keygen_from_seed(mldsa_level_t level,
                           uint8_t *pk, uint8_t *sk,
                           const uint8_t seed[MLDSA_SEED_BYTES])
{
    mldsa_params_t p;
    if (!pk || !sk || !seed || get_params(level, &p) != 0) return -1;
    init_zetas();

    uint8_t seedbuf[128];
    uint8_t dom[2] = { (uint8_t)p.k, (uint8_t)p.l };
    shake_ctx_t ctx;
    shake_init(&ctx, SHAKE256_RATE);
    shake_absorb(&ctx, seed, MLDSA_SEED_BYTES);
    shake_absorb(&ctx, dom, 2);
    shake_squeeze(&ctx, seedbuf, 128);

    const uint8_t *rho = seedbuf;
    const uint8_t *rhop = seedbuf + 32;
    const uint8_t *key = seedbuf + 96;

    poly_t (*mat)[MLDSA_MAX_L] = malloc(sizeof(poly_t) * MLDSA_MAX_K * MLDSA_MAX_L);
    if (!mat) return -1;
    expand_a(mat, rho, p.k, p.l);

    poly_t s1[MLDSA_MAX_L], s1hat[MLDSA_MAX_L];
    poly_t s2[MLDSA_MAX_K], t[MLDSA_MAX_K], t1[MLDSA_MAX_K], t0[MLDSA_MAX_K];

    for (int i = 0; i < p.l; i++) {
        poly_uniform_eta(&s1[i], rhop, (uint16_t)i, p.eta);
        s1hat[i] = s1[i];
        poly_ntt(&s1hat[i]);
    }
    for (int i = 0; i < p.k; i++) {
        poly_uniform_eta(&s2[i], rhop, (uint16_t)(p.l + i), p.eta);
    }

    mat_vec_mul(t, mat, s1hat, p.k, p.l);
    free(mat);

    for (int i = 0; i < p.k; i++) {
        poly_invntt_tomont(&t[i]);
        poly_add(&t[i], &t[i], &s2[i]);
        poly_caddq(&t[i]);
        for (int j = 0; j < MLDSA_N; j++) {
            t1[i].coeffs[j] = power2round(&t0[i].coeffs[j], freeze(t[i].coeffs[j]));
        }
    }

    /* Pack pk = rho || t1 */
    memcpy(pk, rho, 32);
    for (int i = 0; i < p.k; i++) {
        polyt1_pack(pk + 32 + (size_t)i * 320, &t1[i]);
    }

    /* tr = SHAKE256(pk, 64) */
    uint8_t tr[MLDSA_TR_BYTES];
    shake_init(&ctx, SHAKE256_RATE);
    shake_absorb(&ctx, pk, p.pk_bytes);
    shake_squeeze(&ctx, tr, MLDSA_TR_BYTES);

    /* Pack sk = rho || K || tr || s1 || s2 || t0 */
    uint8_t *sp = sk;
    memcpy(sp, rho, 32); sp += 32;
    memcpy(sp, key, 32); sp += 32;
    memcpy(sp, tr, 64);  sp += 64;
    for (int i = 0; i < p.l; i++) {
        polyeta_pack(sp, &s1[i], p.eta);
        sp += p.poly_eta_bytes;
    }
    for (int i = 0; i < p.k; i++) {
        polyeta_pack(sp, &s2[i], p.eta);
        sp += p.poly_eta_bytes;
    }
    for (int i = 0; i < p.k; i++) {
        polyt0_pack(sp, &t0[i]);
        sp += 416;
    }

    return 0;
}

int mldsa_pk_from_sk(mldsa_level_t level, uint8_t *pk, const uint8_t *sk)
{
    mldsa_params_t p;
    if (!pk || !sk || get_params(level, &p) != 0) return -1;
    init_zetas();

    const uint8_t *rho = sk;
    const uint8_t *sp = sk + 32 + 32 + 64;

    poly_t (*mat)[MLDSA_MAX_L] = malloc(sizeof(poly_t) * MLDSA_MAX_K * MLDSA_MAX_L);
    if (!mat) return -1;
    expand_a(mat, rho, p.k, p.l);

    poly_t s1[MLDSA_MAX_L], s2[MLDSA_MAX_K], t[MLDSA_MAX_K], t1[MLDSA_MAX_K];
    for (int i = 0; i < p.l; i++) {
        polyeta_unpack(&s1[i], sp, p.eta);
        poly_ntt(&s1[i]);
        sp += p.poly_eta_bytes;
    }
    for (int i = 0; i < p.k; i++) {
        polyeta_unpack(&s2[i], sp, p.eta);
        sp += p.poly_eta_bytes;
    }

    mat_vec_mul(t, mat, s1, p.k, p.l);
    free(mat);

    memcpy(pk, rho, 32);
    for (int i = 0; i < p.k; i++) {
        poly_invntt_tomont(&t[i]);
        poly_add(&t[i], &t[i], &s2[i]);
        poly_caddq(&t[i]);
        for (int j = 0; j < MLDSA_N; j++) {
            int32_t dummy0;
            t1[i].coeffs[j] = power2round(&dummy0, freeze(t[i].coeffs[j]));
        }
        polyt1_pack(pk + 32 + (size_t)i * 320, &t1[i]);
    }
    return 0;
}

int mldsa_compute_mu_parts(mldsa_level_t level,
                           const uint8_t *pk,
                           const uint8_t *ctx, size_t ctx_len,
                           const uint8_t *m1, size_t m1_len,
                           const uint8_t *m2, size_t m2_len,
                           uint8_t mu_out[MLDSA_MU_BYTES])
{
    mldsa_params_t p;
    if (!pk || !mu_out || ctx_len > 255 || get_params(level, &p) != 0) return -1;

    uint8_t tr[MLDSA_TR_BYTES];
    shake_ctx_t st;
    shake_init(&st, SHAKE256_RATE);
    shake_absorb(&st, pk, p.pk_bytes);
    shake_squeeze(&st, tr, MLDSA_TR_BYTES);

    uint8_t pre[2] = { 0x00, (uint8_t)ctx_len };
    shake_init(&st, SHAKE256_RATE);
    shake_absorb(&st, tr, MLDSA_TR_BYTES);
    shake_absorb(&st, pre, 2);
    if (ctx && ctx_len > 0) shake_absorb(&st, ctx, ctx_len);
    if (m1 && m1_len > 0) shake_absorb(&st, m1, m1_len);
    if (m2 && m2_len > 0) shake_absorb(&st, m2, m2_len);
    shake_squeeze(&st, mu_out, MLDSA_MU_BYTES);
    return 0;
}

int mldsa_sign_mu(mldsa_level_t level,
                  uint8_t *sig, size_t *sig_len,
                  const uint8_t mu[MLDSA_MU_BYTES],
                  const uint8_t *sk,
                  const uint8_t rnd[MLDSA_RNDBYTES])
{
    mldsa_params_t p;
    if (!sig || !sig_len || !mu || !sk || !rnd || get_params(level, &p) != 0) return -1;
    init_zetas();

    const uint8_t *rho = sk;
    const uint8_t *key = sk + 32;
    const uint8_t *sp = sk + 32 + 32 + 64;

    poly_t s1[MLDSA_MAX_L], s2[MLDSA_MAX_K], t0[MLDSA_MAX_K];
    for (int i = 0; i < p.l; i++) {
        polyeta_unpack(&s1[i], sp, p.eta);
        poly_ntt(&s1[i]);
        sp += p.poly_eta_bytes;
    }
    for (int i = 0; i < p.k; i++) {
        polyeta_unpack(&s2[i], sp, p.eta);
        poly_ntt(&s2[i]);
        sp += p.poly_eta_bytes;
    }
    for (int i = 0; i < p.k; i++) {
        polyt0_unpack(&t0[i], sp);
        poly_ntt(&t0[i]);
        sp += 416;
    }

    poly_t (*mat)[MLDSA_MAX_L] = malloc(sizeof(poly_t) * MLDSA_MAX_K * MLDSA_MAX_L);
    if (!mat) return -1;
    expand_a(mat, rho, p.k, p.l);

    /* rho'' = SHAKE256(K || rnd || mu, 64) */
    uint8_t rhopp[64];
    shake_ctx_t st;
    shake_init(&st, SHAKE256_RATE);
    shake_absorb(&st, key, 32);
    shake_absorb(&st, rnd, MLDSA_RNDBYTES);
    shake_absorb(&st, mu, MLDSA_MU_BYTES);
    shake_squeeze(&st, rhopp, 64);

    poly_t y[MLDSA_MAX_L], z[MLDSA_MAX_L], w[MLDSA_MAX_K], w1[MLDSA_MAX_K], w0[MLDSA_MAX_K], h[MLDSA_MAX_K];
    uint8_t w1_packed[MLDSA_MAX_K * 128];
    uint8_t c_tilde[64];

    for (uint32_t kappa = 0; kappa < 65536; kappa += (uint32_t)p.l) {
        for (int i = 0; i < p.l; i++) {
            poly_uniform_gamma1(&y[i], rhopp, (uint16_t)(kappa + (uint32_t)i));
            z[i] = y[i];
            poly_ntt(&z[i]);
        }

        mat_vec_mul(w, mat, z, p.k, p.l);
        for (int i = 0; i < p.k; i++) {
            poly_invntt_tomont(&w[i]);
            poly_caddq(&w[i]);
            for (int j = 0; j < MLDSA_N; j++) {
                w1[i].coeffs[j] = decompose(&w0[i].coeffs[j], freeze(w[i].coeffs[j]));
            }
            polyw1_pack(w1_packed + (size_t)i * 128, &w1[i]);
        }

        shake_init(&st, SHAKE256_RATE);
        shake_absorb(&st, mu, MLDSA_MU_BYTES);
        shake_absorb(&st, w1_packed, (size_t)p.k * 128);
        shake_squeeze(&st, c_tilde, p.c_tilde_bytes);

        poly_t cp;
        poly_challenge(&cp, c_tilde, p.c_tilde_bytes, p.tau);
        poly_ntt(&cp);

        /* z = y + c * s1 */
        int reject = 0;
        for (int i = 0; i < p.l; i++) {
            poly_pointwise_mont(&z[i], &cp, &s1[i]);
            poly_invntt_tomont(&z[i]);
            poly_add(&z[i], &z[i], &y[i]);
            poly_reduce(&z[i]);
            if (poly_chknorm(&z[i], MLDSA_GAMMA1 - p.beta)) {
                reject = 1;
                break;
            }
        }
        if (reject) continue;

        /* Check ||w0 - c*s2||_inf < gamma2 - beta */
        for (int i = 0; i < p.k; i++) {
            poly_pointwise_mont(&h[i], &cp, &s2[i]);
            poly_invntt_tomont(&h[i]);
            poly_sub(&w0[i], &w0[i], &h[i]);
            poly_reduce(&w0[i]);
            if (poly_chknorm(&w0[i], MLDSA_GAMMA2 - p.beta)) {
                reject = 1;
                break;
            }
        }
        if (reject) continue;

        /* Compute hints: ct0 = c * t0; check ||ct0||_inf < gamma2 and wt(h) <= omega */
        int hint_count = 0;
        for (int i = 0; i < p.k; i++) {
            poly_pointwise_mont(&h[i], &cp, &t0[i]);
            poly_invntt_tomont(&h[i]);
            poly_reduce(&h[i]);
            if (poly_chknorm(&h[i], MLDSA_GAMMA2)) {
                reject = 1;
                break;
            }
            poly_add(&w0[i], &w0[i], &h[i]);
            for (int j = 0; j < MLDSA_N; j++) {
                unsigned int bit = make_hint(w0[i].coeffs[j], w1[i].coeffs[j]);
                h[i].coeffs[j] = (int32_t)bit;
                hint_count += (int)bit;
            }
        }
        if (reject || hint_count > p.omega) continue;

        /* Pack signature: c_tilde || z || hint */
        uint8_t *out = sig;
        memcpy(out, c_tilde, p.c_tilde_bytes);
        out += p.c_tilde_bytes;
        for (int i = 0; i < p.l; i++) {
            polyz_pack(out, &z[i]);
            out += 640;
        }
        memset(out, 0, (size_t)(p.omega + p.k));
        int k_idx = 0;
        for (int i = 0; i < p.k; i++) {
            for (int j = 0; j < MLDSA_N; j++) {
                if (h[i].coeffs[j] != 0) {
                    out[k_idx++] = (uint8_t)j;
                }
            }
            out[p.omega + i] = (uint8_t)k_idx;
        }

        *sig_len = p.sig_bytes;
        free(mat);
        return 0;
    }

    free(mat);
    return -1;
}

int mldsa_sign_parts(mldsa_level_t level,
                     uint8_t *sig, size_t *sig_len,
                     const uint8_t *m1, size_t m1_len,
                     const uint8_t *m2, size_t m2_len,
                     const uint8_t *ctx, size_t ctx_len,
                     const uint8_t *sk,
                     const uint8_t rnd[MLDSA_RNDBYTES])
{
    mldsa_params_t p;
    if (!sk || ctx_len > 255 || get_params(level, &p) != 0) return -1;

    /* tr is already stored in sk[64..128) */
    const uint8_t *tr = sk + 64;
    uint8_t pre[2] = { 0x00, (uint8_t)ctx_len };
    uint8_t mu[MLDSA_MU_BYTES];
    shake_ctx_t st;
    shake_init(&st, SHAKE256_RATE);
    shake_absorb(&st, tr, MLDSA_TR_BYTES);
    shake_absorb(&st, pre, 2);
    if (ctx && ctx_len > 0) shake_absorb(&st, ctx, ctx_len);
    if (m1 && m1_len > 0) shake_absorb(&st, m1, m1_len);
    if (m2 && m2_len > 0) shake_absorb(&st, m2, m2_len);
    shake_squeeze(&st, mu, MLDSA_MU_BYTES);

    return mldsa_sign_mu(level, sig, sig_len, mu, sk, rnd);
}

int mldsa_verify_mu(mldsa_level_t level,
                    const uint8_t *sig, size_t sig_len,
                    const uint8_t mu[MLDSA_MU_BYTES],
                    const uint8_t *pk)
{
    mldsa_params_t p;
    if (!sig || !mu || !pk || get_params(level, &p) != 0) return -1;
    if (sig_len != p.sig_bytes) return -1;
    init_zetas();

    const uint8_t *rho = pk;
    poly_t t1[MLDSA_MAX_K];
    for (int i = 0; i < p.k; i++) {
        polyt1_unpack(&t1[i], pk + 32 + (size_t)i * 320);
    }

    /* Unpack signature: c_tilde || z || h */
    const uint8_t *c_tilde = sig;
    const uint8_t *sp = sig + p.c_tilde_bytes;

    poly_t z[MLDSA_MAX_L];
    for (int i = 0; i < p.l; i++) {
        polyz_unpack(&z[i], sp);
        sp += 640;
        if (poly_chknorm(&z[i], MLDSA_GAMMA1 - p.beta)) return -1;
    }

    poly_t h[MLDSA_MAX_K];
    int k_idx = 0;
    for (int i = 0; i < p.k; i++) {
        memset(&h[i], 0, sizeof(h[i]));
        int limit = sp[p.omega + i];
        if (limit < k_idx || limit > p.omega) return -1;
        for (int j = k_idx; j < limit; j++) {
            if (j > k_idx && sp[j] <= sp[j - 1]) return -1;
            h[i].coeffs[sp[j]] = 1;
        }
        k_idx = limit;
    }
    for (int j = k_idx; j < p.omega; j++) {
        if (sp[j] != 0) return -1;
    }

    poly_t cp;
    poly_challenge(&cp, c_tilde, p.c_tilde_bytes, p.tau);
    poly_ntt(&cp);

    poly_t (*mat)[MLDSA_MAX_L] = malloc(sizeof(poly_t) * MLDSA_MAX_K * MLDSA_MAX_L);
    if (!mat) return -1;
    expand_a(mat, rho, p.k, p.l);

    for (int i = 0; i < p.l; i++) {
        poly_ntt(&z[i]);
    }
    poly_t w1[MLDSA_MAX_K];
    mat_vec_mul(w1, mat, z, p.k, p.l);
    free(mat);

    uint8_t w1_packed[MLDSA_MAX_K * 128];
    for (int i = 0; i < p.k; i++) {
        poly_shiftl(&t1[i]);
        poly_ntt(&t1[i]);
        poly_pointwise_mont(&t1[i], &cp, &t1[i]);
        poly_sub(&w1[i], &w1[i], &t1[i]);
        poly_reduce(&w1[i]);
        poly_invntt_tomont(&w1[i]);
        poly_caddq(&w1[i]);
        for (int j = 0; j < MLDSA_N; j++) {
            w1[i].coeffs[j] = use_hint(freeze(w1[i].coeffs[j]), (unsigned int)h[i].coeffs[j]);
        }
        polyw1_pack(w1_packed + (size_t)i * 128, &w1[i]);
    }

    uint8_t c_tilde_check[64];
    shake_ctx_t st;
    shake_init(&st, SHAKE256_RATE);
    shake_absorb(&st, mu, MLDSA_MU_BYTES);
    shake_absorb(&st, w1_packed, (size_t)p.k * 128);
    shake_squeeze(&st, c_tilde_check, p.c_tilde_bytes);

    uint8_t diff = 0;
    for (size_t i = 0; i < p.c_tilde_bytes; i++) {
        diff |= c_tilde[i] ^ c_tilde_check[i];
    }
    return diff == 0 ? 0 : -1;
}

int mldsa_verify_parts(mldsa_level_t level,
                       const uint8_t *sig, size_t sig_len,
                       const uint8_t *m1, size_t m1_len,
                       const uint8_t *m2, size_t m2_len,
                       const uint8_t *ctx, size_t ctx_len,
                       const uint8_t *pk)
{
    uint8_t mu[MLDSA_MU_BYTES];
    if (mldsa_compute_mu_parts(level, pk, ctx, ctx_len, m1, m1_len, m2, m2_len, mu) != 0) {
        return -1;
    }
    return mldsa_verify_mu(level, sig, sig_len, mu, pk);
}
