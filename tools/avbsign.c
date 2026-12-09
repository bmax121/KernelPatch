/* SPDX-License-Identifier: GPL-2.0-or-later */
/*
 * Android Verified Boot 2.0 (libavb 1.0 - 1.4) signer & verifier.
 * Pure C11: uses BearSSL for SHA-256/SHA-512/PEM decoding, internal big-int CRT
 * for RSA-2048/4096/8192, and tools/lib/mldsa for FIPS 204 ML-DSA-65/87.
 */

#include "avbsign.h"
#include "bootimg.h"
#include "common.h"
#include "lib/bearssl/bearssl_hash.h"
#include "lib/bearssl/bearssl_pem.h"
#include "lib/mldsa/mldsa.h"

#include <ctype.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#ifdef _WIN32
#include <windows.h>
#endif

/* =========================================================================
 * Constants & Endian Helpers
 * ========================================================================= */

#define AVB_VBMETA_HDR_SIZE          256
#define AVB_DESC_TAG_PROPERTY        0ULL
#define AVB_DESC_TAG_HASHTREE        1ULL
#define AVB_DESC_TAG_HASH            2ULL
#define AVB_DESC_TAG_KERNEL_CMDLINE  3ULL
#define AVB_DESC_TAG_CHAIN_PARTITION 4ULL

#define AVB_RELEASE_STRING           "avbtool 1.4.0"

static inline uint32_t rd_be32(const uint8_t *p)
{
    return ((uint32_t)p[0] << 24) | ((uint32_t)p[1] << 16) | ((uint32_t)p[2] << 8) | (uint32_t)p[3];
}

static inline uint64_t rd_be64(const uint8_t *p)
{
    return ((uint64_t)rd_be32(p) << 32) | (uint64_t)rd_be32(p + 4);
}

static inline void wr_be32(uint8_t *p, uint32_t v)
{
    p[0] = (uint8_t)(v >> 24);
    p[1] = (uint8_t)(v >> 16);
    p[2] = (uint8_t)(v >> 8);
    p[3] = (uint8_t)v;
}

static inline void wr_be64(uint8_t *p, uint64_t v)
{
    wr_be32(p, (uint32_t)(v >> 32));
    wr_be32(p + 4, (uint32_t)v);
}

static inline size_t align_up(size_t v, size_t a)
{
    return (v + a - 1) & ~(a - 1);
}

static int ci_eq(const char *a, const char *b)
{
    while (*a && *b) {
        if (tolower((unsigned char)*a) != tolower((unsigned char)*b)) return 0;
        a++;
        b++;
    }
    return *a == '\0' && *b == '\0';
}

static int fill_random(uint8_t *buf, size_t len)
{
#ifdef _WIN32
    typedef BOOLEAN (WINAPI *rtl_gen_random_fn)(PVOID, ULONG);
    HMODULE mod = LoadLibraryA("advapi32.dll");
    if (!mod) return -1;
    rtl_gen_random_fn fn = (rtl_gen_random_fn)(void *)GetProcAddress(mod, "SystemFunction036");
    int rc = (fn && fn(buf, (ULONG)len)) ? 0 : -1;
    FreeLibrary(mod);
    return rc;
#else
    FILE *fp = fopen("/dev/urandom", "rb");
    if (!fp) return -1;
    size_t got = fread(buf, 1, len, fp);
    fclose(fp);
    return got == len ? 0 : -1;
#endif
}

/* =========================================================================
 * Algorithm Table (AVB 1.0 - 1.4)
 * ========================================================================= */

typedef struct {
    avb_algo_t algo;
    const char *name;
    size_t hash_bytes;
    size_t sig_bytes;
    size_t pk_bytes;
    size_t rsa_bits; /* 0 if non-RSA */
    int is_sha512;
    int is_mldsa;
    uint32_t min_avb_minor;
} avb_algo_info_t;

static const avb_algo_info_t g_algos[] = {
    { AVB_ALGO_NONE,          "NONE",          0,  0,    0,        0,    0, 0, 0 },
    { AVB_ALGO_SHA256_RSA2048,"SHA256_RSA2048",32, 256,  8 + 512,  2048, 0, 0, 0 },
    { AVB_ALGO_SHA256_RSA4096,"SHA256_RSA4096",32, 512,  8 + 1024, 4096, 0, 0, 0 },
    { AVB_ALGO_SHA256_RSA8192,"SHA256_RSA8192",32, 1024, 8 + 2048, 8192, 0, 0, 0 },
    { AVB_ALGO_SHA512_RSA2048,"SHA512_RSA2048",64, 256,  8 + 512,  2048, 1, 0, 0 },
    { AVB_ALGO_SHA512_RSA4096,"SHA512_RSA4096",64, 512,  8 + 1024, 4096, 1, 0, 0 },
    { AVB_ALGO_SHA512_RSA8192,"SHA512_RSA8192",64, 1024, 8 + 2048, 8192, 1, 0, 0 },
    { AVB_ALGO_MLDSA65,       "MLDSA65",       0,  MLDSA65_SIG_BYTES, 4 + MLDSA65_PK_BYTES, 0, 0, 1, 4 },
    { AVB_ALGO_MLDSA87,       "MLDSA87",       0,  MLDSA87_SIG_BYTES, 4 + MLDSA87_PK_BYTES, 0, 0, 1, 4 },
};

static const avb_algo_info_t *get_algo_info(avb_algo_t algo)
{
    for (size_t i = 0; i < sizeof(g_algos) / sizeof(g_algos[0]); i++) {
        if (g_algos[i].algo == algo) return &g_algos[i];
    }
    return NULL;
}

int avbsign_parse_algo(const char *name)
{
    if (!name || !name[0]) return -2;
    if (ci_eq(name, "AUTO")) return AVB_ALGO_AUTO;
    if (ci_eq(name, "ML-DSA-65") || ci_eq(name, "ML_DSA_65")) return AVB_ALGO_MLDSA65;
    if (ci_eq(name, "ML-DSA-87") || ci_eq(name, "ML_DSA_87")) return AVB_ALGO_MLDSA87;
    for (size_t i = 0; i < sizeof(g_algos) / sizeof(g_algos[0]); i++) {
        if (ci_eq(name, g_algos[i].name)) return (int)g_algos[i].algo;
    }
    return -2;
}

const char *avbsign_algo_name(avb_algo_t algo)
{
    const avb_algo_info_t *info = get_algo_info(algo);
    return info ? info->name : "UNKNOWN";
}

/* =========================================================================
 * Big-Integer Arithmetic (32-bit limbs, up to 8192+ bits for RSA-2048/4096/8192)
 * ========================================================================= */

#define BN_MAX_LIMBS 264 /* 8448 bits */

typedef struct {
    uint32_t d[BN_MAX_LIMBS]; /* little-endian 32-bit limbs */
    size_t n;                 /* number of active limbs */
} bn_t;

static void bn_trim(bn_t *a)
{
    while (a->n > 0 && a->d[a->n - 1] == 0) a->n--;
}

static void bn_zero(bn_t *a)
{
    memset(a, 0, sizeof(*a));
}

static int bn_from_be(bn_t *a, const uint8_t *buf, size_t len)
{
    while (len > 0 && *buf == 0) {
        buf++;
        len--;
    }
    size_t limbs = (len + 3) / 4;
    if (limbs > BN_MAX_LIMBS) return -1;
    bn_zero(a);
    a->n = limbs;
    for (size_t i = 0; i < len; i++) {
        size_t pos = len - 1 - i;
        a->d[pos >> 2] |= (uint32_t)buf[i] << ((pos & 3) << 3);
    }
    bn_trim(a);
    return 0;
}

static void bn_to_be(const bn_t *a, uint8_t *out, size_t out_len)
{
    memset(out, 0, out_len);
    for (size_t i = 0; i < out_len; i++) {
        size_t limb = i >> 2;
        uint32_t v = limb < a->n ? a->d[limb] : 0;
        out[out_len - 1 - i] = (uint8_t)(v >> ((i & 3) << 3));
    }
}

static size_t bn_bitlen(const bn_t *a)
{
    if (a->n == 0) return 0;
    uint32_t top = a->d[a->n - 1];
    size_t bits = (a->n - 1) * 32;
    while (top) {
        bits++;
        top >>= 1;
    }
    return bits;
}

static int bn_cmp(const bn_t *a, const bn_t *b)
{
    if (a->n != b->n) return a->n > b->n ? 1 : -1;
    for (size_t i = a->n; i > 0; i--) {
        if (a->d[i - 1] != b->d[i - 1]) return a->d[i - 1] > b->d[i - 1] ? 1 : -1;
    }
    return 0;
}

static void bn_add(bn_t *r, const bn_t *a, const bn_t *b)
{
    size_t m = a->n > b->n ? a->n : b->n;
    uint64_t carry = 0;
    for (size_t i = 0; i < m; i++) {
        uint64_t sum = carry + (i < a->n ? a->d[i] : 0) + (i < b->n ? b->d[i] : 0);
        r->d[i] = (uint32_t)sum;
        carry = sum >> 32;
    }
    if (carry && m < BN_MAX_LIMBS) {
        r->d[m++] = (uint32_t)carry;
    }
    r->n = m;
    bn_trim(r);
}

static void bn_sub(bn_t *r, const bn_t *a, const bn_t *b)
{
    /* Assumes a >= b */
    int64_t borrow = 0;
    for (size_t i = 0; i < a->n; i++) {
        int64_t diff = (int64_t)a->d[i] - (i < b->n ? (int64_t)b->d[i] : 0) - borrow;
        if (diff < 0) {
            diff += (1LL << 32);
            borrow = 1;
        } else {
            borrow = 0;
        }
        r->d[i] = (uint32_t)diff;
    }
    r->n = a->n;
    bn_trim(r);
}

static void bn_shl1_mod(bn_t *a, const bn_t *m)
{
    uint32_t carry = 0;
    for (size_t i = 0; i < a->n; i++) {
        uint32_t next = a->d[i] >> 31;
        a->d[i] = (a->d[i] << 1) | carry;
        carry = next;
    }
    if (carry && a->n < BN_MAX_LIMBS) {
        a->d[a->n++] = carry;
    }
    if (bn_cmp(a, m) >= 0) {
        bn_sub(a, a, m);
    }
}

/* Compute (-1 / n0) mod 2^32 (exact AvbRSAPublicKeyHeader.n0inv). */
static uint32_t compute_n0inv(uint32_t n0)
{
    /* Newton iteration for inverse mod 2^32 */
    uint32_t x = 1;
    for (int i = 0; i < 5; i++) {
        x *= 2U - n0 * x;
    }
    return 0U - x;
}

/* Compute r = (2^shift_bits) mod m */
static void bn_pow2_mod(bn_t *r, size_t shift_bits, const bn_t *m)
{
    bn_zero(r);
    r->d[0] = 1;
    r->n = 1;
    for (size_t i = 0; i < shift_bits; i++) {
        bn_shl1_mod(r, m);
    }
}

/* Compute r = a mod m (simple bit-shift reduction, used once per RSA op). */
static void bn_mod(bn_t *r, const bn_t *a, const bn_t *m)
{
    bn_zero(r);
    size_t bits = bn_bitlen(a);
    for (size_t i = bits; i > 0; i--) {
        size_t idx = i - 1;
        uint32_t bit = (a->d[idx >> 5] >> (idx & 31)) & 1U;
        uint32_t carry = bit;
        for (size_t j = 0; j < r->n; j++) {
            uint32_t next = r->d[j] >> 31;
            r->d[j] = (r->d[j] << 1) | carry;
            carry = next;
        }
        if (carry && r->n < BN_MAX_LIMBS) r->d[r->n++] = carry;
        bn_trim(r);
        if (bn_cmp(r, m) >= 0) bn_sub(r, r, m);
    }
}

/* Montgomery multiplication: out = a * b * R^(-1) mod m, where R = 2^(32 * k), k = m->n */
static void bn_mont_mul(bn_t *out, const bn_t *a, const bn_t *b, const bn_t *m, uint32_t n0inv)
{
    size_t k = m->n;
    uint32_t t[BN_MAX_LIMBS + 2];
    memset(t, 0, sizeof(uint32_t) * (k + 2));

    for (size_t i = 0; i < k; i++) {
        uint64_t ai = i < a->n ? a->d[i] : 0;
        uint64_t carry = 0;
        for (size_t j = 0; j < k; j++) {
            uint64_t bj = j < b->n ? b->d[j] : 0;
            uint64_t uv = (uint64_t)t[j] + ai * bj + carry;
            t[j] = (uint32_t)uv;
            carry = uv >> 32;
        }
        uint64_t sum = (uint64_t)t[k] + carry;
        t[k] = (uint32_t)sum;
        t[k + 1] = (uint32_t)(sum >> 32);

        uint32_t u = t[0] * n0inv;
        carry = ((uint64_t)t[0] + (uint64_t)u * m->d[0]) >> 32;
        for (size_t j = 1; j < k; j++) {
            uint64_t uv = (uint64_t)t[j] + (uint64_t)u * m->d[j] + carry;
            t[j - 1] = (uint32_t)uv;
            carry = uv >> 32;
        }
        sum = (uint64_t)t[k] + carry;
        t[k - 1] = (uint32_t)sum;
        t[k] = t[k + 1] + (uint32_t)(sum >> 32);
        t[k + 1] = 0;
    }

    bn_zero(out);
    memcpy(out->d, t, sizeof(uint32_t) * (k + 1));
    out->n = k + 1;
    bn_trim(out);
    if (bn_cmp(out, m) >= 0) {
        bn_sub(out, out, m);
    }
}

/* Compute out = base^exp mod m (odd modulus m). */
static void bn_modexp(bn_t *out, const bn_t *base, const bn_t *exp, const bn_t *m)
{
    uint32_t n0inv = compute_n0inv(m->d[0]);
    bn_t r2, b_mod, b_mont, acc, one;
    bn_pow2_mod(&r2, m->n * 64, m);
    bn_mod(&b_mod, base, m);
    bn_mont_mul(&b_mont, &b_mod, &r2, m, n0inv);

    bn_zero(&one);
    one.d[0] = 1;
    one.n = 1;
    bn_mont_mul(&acc, &one, &r2, m, n0inv);

    size_t ebits = bn_bitlen(exp);
    for (size_t i = ebits; i > 0; i--) {
        size_t idx = i - 1;
        bn_mont_mul(&acc, &acc, &acc, m, n0inv);
        if ((exp->d[idx >> 5] >> (idx & 31)) & 1U) {
            bn_mont_mul(&acc, &acc, &b_mont, m, n0inv);
        }
    }
    bn_mont_mul(out, &acc, &one, m, n0inv);
}

/* =========================================================================
 * Minimal ASN.1 DER Reader & Key Loader (RSA 2048/4096/8192 & ML-DSA-65/87)
 * ========================================================================= */

typedef struct {
    const uint8_t *p;
    size_t len;
} der_slice_t;

static int der_read_tlv(der_slice_t *s, uint8_t *tag, der_slice_t *val)
{
    if (s->len < 2) return -1;
    *tag = s->p[0];
    uint8_t b = s->p[1];
    size_t hdr = 2;
    size_t vlen = 0;
    if ((b & 0x80) == 0) {
        vlen = b;
    } else {
        size_t n = b & 0x7f;
        if (n == 0 || n > 4 || s->len < 2 + n) return -1;
        for (size_t i = 0; i < n; i++) {
            vlen = (vlen << 8) | s->p[2 + i];
        }
        hdr = 2 + n;
    }
    if (vlen > s->len - hdr) return -1;
    val->p = s->p + hdr;
    val->len = vlen;
    s->p += hdr + vlen;
    s->len -= hdr + vlen;
    return 0;
}

static int der_read_int_bn(der_slice_t *s, bn_t *out)
{
    uint8_t tag;
    der_slice_t v;
    if (der_read_tlv(s, &tag, &v) != 0 || tag != 0x02 || v.len == 0) return -1;
    if (v.p[0] & 0x80) return -1; /* negative integer unexpected */
    return bn_from_be(out, v.p, v.len);
}

static int read_entire_file(const char *path, uint8_t **out_buf, size_t *out_len)
{
    FILE *fp = fopen(path, "rb");
    if (!fp) return -1;
    if (fseek(fp, 0, SEEK_END) != 0) {
        fclose(fp);
        return -1;
    }
    long sz = ftell(fp);
    if (sz <= 0 || sz > 16 * 1024 * 1024) {
        fclose(fp);
        return -1;
    }
    rewind(fp);
    uint8_t *buf = malloc((size_t)sz);
    if (!buf) {
        fclose(fp);
        return -1;
    }
    if (fread(buf, 1, (size_t)sz, fp) != (size_t)sz) {
        free(buf);
        fclose(fp);
        return -1;
    }
    fclose(fp);
    *out_buf = buf;
    *out_len = (size_t)sz;
    return 0;
}

typedef struct {
    uint8_t *data;
    size_t len;
    size_t cap;
} vec_t;

static void vec_append_cb(void *ctx, const void *src, size_t len)
{
    vec_t *v = (vec_t *)ctx;
    if (v->len + len > v->cap) {
        size_t ncap = v->cap ? v->cap * 2 : 4096;
        while (ncap < v->len + len) ncap *= 2;
        uint8_t *nd = realloc(v->data, ncap);
        if (!nd) return;
        v->data = nd;
        v->cap = ncap;
    }
    memcpy(v->data + v->len, src, len);
    v->len += len;
}

static int maybe_decode_pem(const uint8_t *in, size_t in_len, uint8_t **out_der, size_t *out_len)
{
    /* Detect PEM header */
    int is_pem = 0;
    for (size_t i = 0; i + 11 <= in_len; i++) {
        if (memcmp(in + i, "-----BEGIN ", 11) == 0) {
            is_pem = 1;
            break;
        }
    }
    if (!is_pem) {
        uint8_t *cp = malloc(in_len);
        if (!cp) return -1;
        memcpy(cp, in, in_len);
        *out_der = cp;
        *out_len = in_len;
        return 0;
    }

    br_pem_decoder_context pc;
    br_pem_decoder_init(&pc);
    vec_t v = { 0 };
    int in_obj = 0, got_obj = 0;
    const uint8_t *p = in;
    size_t rem = in_len;

    while (rem > 0) {
        size_t pushed = br_pem_decoder_push(&pc, p, rem);
        p += pushed;
        rem -= pushed;
        int ev = br_pem_decoder_event(&pc);
        if (ev == BR_PEM_BEGIN_OBJ) {
            in_obj = 1;
            v.len = 0;
            br_pem_decoder_setdest(&pc, vec_append_cb, &v);
        } else if (ev == BR_PEM_END_OBJ) {
            if (in_obj && v.len > 0) {
                got_obj = 1;
                break;
            }
            in_obj = 0;
        } else if (ev == BR_PEM_ERROR) {
            free(v.data);
            return -1;
        }
    }
    if (!got_obj) {
        free(v.data);
        return -1;
    }
    *out_der = v.data;
    *out_len = v.len;
    return 0;
}

/* OIDs (DER value bytes only, without 0x06 tag and length) */
static const uint8_t OID_RSA_ENC[] = { 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x01 };
static const uint8_t OID_MLDSA65[] = { 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x03, 0x12 };
static const uint8_t OID_MLDSA87[] = { 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x03, 0x13 };

struct avbsign_key {
    avb_algo_t algo;
    int is_rsa;
    int is_mldsa;
    /* RSA fields */
    size_t rsa_bits;
    bn_t n, e, d, p, q, dp, dq, qinv;
    int has_crt;
    /* ML-DSA fields */
    mldsa_level_t mldsa_level;
    uint8_t mldsa_pk[MLDSA_MAX_PK_BYTES];
    uint8_t mldsa_sk[MLDSA_MAX_SK_BYTES];
};

static int parse_rsa_pkcs1(const uint8_t *der, size_t len, avbsign_key_t *k)
{
    der_slice_t s = { der, len }, seq;
    uint8_t tag;
    if (der_read_tlv(&s, &tag, &seq) != 0 || tag != 0x30) return -1;

    bn_t ver;
    if (der_read_int_bn(&seq, &ver) != 0) return -1;
    if (der_read_int_bn(&seq, &k->n) != 0) return -1;
    if (der_read_int_bn(&seq, &k->e) != 0) return -1;
    if (der_read_int_bn(&seq, &k->d) != 0) return -1;

    k->has_crt = 0;
    if (seq.len > 0) {
        if (der_read_int_bn(&seq, &k->p) == 0 &&
            der_read_int_bn(&seq, &k->q) == 0 &&
            der_read_int_bn(&seq, &k->dp) == 0 &&
            der_read_int_bn(&seq, &k->dq) == 0 &&
            der_read_int_bn(&seq, &k->qinv) == 0) {
            k->has_crt = 1;
        }
    }

    size_t bits = bn_bitlen(&k->n);
    if (bits != 2048 && bits != 4096 && bits != 8192) {
        tools_loge("AVB RSA key must be 2048, 4096, or 8192 bits (got %zu)\n", bits);
        return -1;
    }
    if (k->e.n != 1 || k->e.d[0] != 65537U) {
        tools_loge("AVB RSA key must use public exponent e=65537\n");
        return -1;
    }
    k->is_rsa = 1;
    k->rsa_bits = bits;
    return 0;
}

static int parse_mldsa_priv_octets(mldsa_level_t level, const uint8_t *buf, size_t len, avbsign_key_t *k)
{
    size_t sk_sz = mldsa_sk_bytes(level);
    k->is_mldsa = 1;
    k->mldsa_level = level;

    /* Case 1: raw 32-byte seed */
    if (len == MLDSA_SEED_BYTES) {
        return mldsa_keygen_from_seed(level, k->mldsa_pk, k->mldsa_sk, buf);
    }
    /* Case 2: raw expanded secret key */
    if (len == sk_sz) {
        memcpy(k->mldsa_sk, buf, sk_sz);
        return mldsa_pk_from_sk(level, k->mldsa_pk, k->mldsa_sk);
    }
    /* Case 3: RFC 9881 inner ASN.1 encoding inside PKCS#8 privateKey OCTET STRING:
     *   [0] IMPLICIT OCTET STRING (seed, 32B)
     *   OCTET STRING (expandedKey or seed)
     *   SEQUENCE { OCTET STRING seed (32B), OCTET STRING expandedKey } */
    der_slice_t s = { buf, len }, inner;
    uint8_t tag;
    if (der_read_tlv(&s, &tag, &inner) != 0) return -1;

    if (tag == 0x80 && inner.len == MLDSA_SEED_BYTES) {
        return mldsa_keygen_from_seed(level, k->mldsa_pk, k->mldsa_sk, inner.p);
    }
    if (tag == 0x04) {
        if (inner.len == MLDSA_SEED_BYTES) {
            return mldsa_keygen_from_seed(level, k->mldsa_pk, k->mldsa_sk, inner.p);
        }
        if (inner.len == sk_sz) {
            memcpy(k->mldsa_sk, inner.p, sk_sz);
            return mldsa_pk_from_sk(level, k->mldsa_pk, k->mldsa_sk);
        }
    }
    if (tag == 0x30) {
        der_slice_t part1, part2;
        uint8_t t1, t2;
        if (der_read_tlv(&inner, &t1, &part1) == 0 && t1 == 0x04 && part1.len == MLDSA_SEED_BYTES) {
            if (inner.len > 0 && der_read_tlv(&inner, &t2, &part2) == 0 && t2 == 0x04 && part2.len == sk_sz) {
                memcpy(k->mldsa_sk, part2.p, sk_sz);
                return mldsa_pk_from_sk(level, k->mldsa_pk, k->mldsa_sk);
            }
            return mldsa_keygen_from_seed(level, k->mldsa_pk, k->mldsa_sk, part1.p);
        }
    }
    return -1;
}

static int parse_pkcs8(const uint8_t *der, size_t len, avbsign_key_t *k)
{
    der_slice_t s = { der, len }, seq, alg, oid, priv;
    uint8_t tag;
    if (der_read_tlv(&s, &tag, &seq) != 0 || tag != 0x30) return -1;

    bn_t ver;
    if (der_read_int_bn(&seq, &ver) != 0) return -1;
    if (der_read_tlv(&seq, &tag, &alg) != 0 || tag != 0x30) return -1;
    if (der_read_tlv(&alg, &tag, &oid) != 0 || tag != 0x06) return -1;
    if (der_read_tlv(&seq, &tag, &priv) != 0 || tag != 0x04) return -1;

    if (oid.len == sizeof(OID_RSA_ENC) && memcmp(oid.p, OID_RSA_ENC, sizeof(OID_RSA_ENC)) == 0) {
        return parse_rsa_pkcs1(priv.p, priv.len, k);
    }
    if (oid.len == sizeof(OID_MLDSA65) && memcmp(oid.p, OID_MLDSA65, sizeof(OID_MLDSA65)) == 0) {
        return parse_mldsa_priv_octets(MLDSA_LEVEL_65, priv.p, priv.len, k);
    }
    if (oid.len == sizeof(OID_MLDSA87) && memcmp(oid.p, OID_MLDSA87, sizeof(OID_MLDSA87)) == 0) {
        return parse_mldsa_priv_octets(MLDSA_LEVEL_87, priv.p, priv.len, k);
    }
    return -1;
}

int avbsign_load_key(const avbsign_opts_t *opts, avb_algo_t orig_algo, avbsign_key_t **out_key)
{
    if (!opts || !out_key) return -1;
    avbsign_key_t *k = calloc(1, sizeof(*k));
    if (!k) return -1;

    if (opts->algo == AVB_ALGO_NONE ||
        (opts->algo == AVB_ALGO_AUTO && (!opts->key_path || !opts->key_path[0]) && orig_algo == AVB_ALGO_NONE)) {
        if (opts->key_path && opts->key_path[0]) {
            tools_logw("AVB algorithm is NONE; ignoring key %s\n", opts->key_path);
        }
        k->algo = AVB_ALGO_NONE;
        *out_key = k;
        return 0;
    }

    if (!opts->key_path || !opts->key_path[0]) {
        tools_loge("AVB signing requires a private key (or --avb-algo NONE)\n");
        free(k);
        return -1;
    }

    uint8_t *raw = NULL;
    size_t raw_len = 0;
    if (read_entire_file(opts->key_path, &raw, &raw_len) != 0) {
        tools_loge("Cannot read AVB private key: %s\n", opts->key_path);
        free(k);
        return -1;
    }

    uint8_t *der = NULL;
    size_t der_len = 0;
    if (maybe_decode_pem(raw, raw_len, &der, &der_len) != 0) {
        free(raw);
        tools_loge("Invalid PEM/DER key file: %s\n", opts->key_path);
        free(k);
        return -1;
    }
    free(raw);

    int ok = -1;
    /* Try PKCS#8 first (handles RSA & ML-DSA-65 & ML-DSA-87) */
    ok = parse_pkcs8(der, der_len, k);
    /* Try PKCS#1 RSA */
    if (ok != 0) {
        memset(k, 0, sizeof(*k));
        ok = parse_rsa_pkcs1(der, der_len, k);
    }
    /* Try raw ML-DSA seed (32B) or expanded key (4032B / 4896B) */
    if (ok != 0) {
        memset(k, 0, sizeof(*k));
        if (der_len == MLDSA65_SK_BYTES) {
            ok = parse_mldsa_priv_octets(MLDSA_LEVEL_65, der, der_len, k);
        } else if (der_len == MLDSA87_SK_BYTES) {
            ok = parse_mldsa_priv_octets(MLDSA_LEVEL_87, der, der_len, k);
        } else if (der_len == MLDSA_SEED_BYTES && (opts->algo == AVB_ALGO_MLDSA65 || opts->algo == AVB_ALGO_MLDSA87)) {
            mldsa_level_t lv = (opts->algo == AVB_ALGO_MLDSA87) ? MLDSA_LEVEL_87 : MLDSA_LEVEL_65;
            ok = parse_mldsa_priv_octets(lv, der, der_len, k);
        }
    }
    free(der);

    if (ok != 0) {
        tools_loge("Unsupported or corrupt AVB private key: %s (expected RSA-2048/4096/8192 or ML-DSA-65/87)\n",
                   opts->key_path);
        free(k);
        return -1;
    }

    /* Resolve & validate algorithm compatibility with key (preserving orig SHA-256 vs SHA-512 in AUTO mode) */
    if (k->is_rsa) {
        avb_algo_t req = opts->algo;
        if (req == AVB_ALGO_AUTO) {
            const avb_algo_info_t *orig_info = get_algo_info(orig_algo);
            int prefer_sha512 = (orig_info && orig_info->is_sha512) ? 1 : 0;
            if (k->rsa_bits == 2048) req = prefer_sha512 ? AVB_ALGO_SHA512_RSA2048 : AVB_ALGO_SHA256_RSA2048;
            else if (k->rsa_bits == 4096) req = prefer_sha512 ? AVB_ALGO_SHA512_RSA4096 : AVB_ALGO_SHA256_RSA4096;
            else req = prefer_sha512 ? AVB_ALGO_SHA512_RSA8192 : AVB_ALGO_SHA256_RSA8192;
        }
        const avb_algo_info_t *info = get_algo_info(req);
        if (!info || info->rsa_bits != k->rsa_bits) {
            tools_loge("AVB algorithm %s does not match RSA-%zu private key\n",
                       avbsign_algo_name(req), k->rsa_bits);
            free(k);
            return -1;
        }
        k->algo = req;
    } else if (k->is_mldsa) {
        avb_algo_t expected = (k->mldsa_level == MLDSA_LEVEL_87) ? AVB_ALGO_MLDSA87 : AVB_ALGO_MLDSA65;
        if (opts->algo != AVB_ALGO_AUTO && opts->algo != expected) {
            tools_loge("AVB algorithm %s does not match %s private key\n",
                       avbsign_algo_name(opts->algo), avbsign_algo_name(expected));
            free(k);
            return -1;
        }
        k->algo = expected;
    }

    *out_key = k;
    return 0;
}

void avbsign_free_key(avbsign_key_t *key)
{
    if (!key) return;
    memset(key, 0, sizeof(*key));
    free(key);
}

/* =========================================================================
 * RSA PKCS#1 v1.5 Sign / Verify & AVB Public Key Serialization
 * ========================================================================= */

static const uint8_t DIGESTINFO_SHA256[] = {
    0x30, 0x31, 0x30, 0x0d, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01,
    0x65, 0x03, 0x04, 0x02, 0x01, 0x05, 0x00, 0x04, 0x20
};

static const uint8_t DIGESTINFO_SHA512[] = {
    0x30, 0x51, 0x30, 0x0d, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01,
    0x65, 0x03, 0x04, 0x02, 0x03, 0x05, 0x00, 0x04, 0x40
};

static void build_pkcs1_em(uint8_t *em, size_t nbytes, const uint8_t *hash, int is_sha512)
{
    const uint8_t *di = is_sha512 ? DIGESTINFO_SHA512 : DIGESTINFO_SHA256;
    size_t di_len = is_sha512 ? sizeof(DIGESTINFO_SHA512) : sizeof(DIGESTINFO_SHA256);
    size_t h_len = is_sha512 ? 64 : 32;
    size_t ps_len = nbytes - 3 - di_len - h_len;

    em[0] = 0x00;
    em[1] = 0x01;
    memset(em + 2, 0xff, ps_len);
    em[2 + ps_len] = 0x00;
    memcpy(em + 3 + ps_len, di, di_len);
    memcpy(em + 3 + ps_len + di_len, hash, h_len);
}

static int avb_rsa_encode_pubkey(const avbsign_key_t *k, uint8_t *out, size_t out_len)
{
    size_t nbytes = k->rsa_bits / 8;
    if (out_len != 8 + 2 * nbytes) return -1;

    uint32_t n0inv = compute_n0inv(k->n.d[0]);
    bn_t rr;
    bn_pow2_mod(&rr, k->rsa_bits * 2, &k->n);

    wr_be32(out, (uint32_t)k->rsa_bits);
    wr_be32(out + 4, n0inv);
    bn_to_be(&k->n, out + 8, nbytes);
    bn_to_be(&rr, out + 8 + nbytes, nbytes);
    return 0;
}

static int avb_rsa_sign_hash(const avbsign_key_t *k, const uint8_t *hash, int is_sha512,
                             uint8_t *sig_out, size_t sig_len)
{
    size_t nbytes = k->rsa_bits / 8;
    if (sig_len != nbytes || nbytes > 1024) return -1;

    uint8_t em[1024];
    build_pkcs1_em(em, nbytes, hash, is_sha512);

    bn_t m, s;
    if (bn_from_be(&m, em, nbytes) != 0) return -1;

    if (k->has_crt) {
        bn_t s1, s2, diff, h, q_mod_p, tmp;
        bn_modexp(&s1, &m, &k->dp, &k->p);
        bn_modexp(&s2, &m, &k->dq, &k->q);

        /* diff = (s1 - (s2 mod p)) mod p */
        bn_mod(&tmp, &s2, &k->p);
        if (bn_cmp(&s1, &tmp) >= 0) {
            bn_sub(&diff, &s1, &tmp);
        } else {
            bn_t s1p;
            bn_add(&s1p, &s1, &k->p);
            bn_sub(&diff, &s1p, &tmp);
        }

        /* h = (diff * qinv) mod p using Montgomery mul */
        uint32_t p0inv = compute_n0inv(k->p.d[0]);
        bn_t r2p, diff_m;
        bn_pow2_mod(&r2p, k->p.n * 64, &k->p);
        bn_mont_mul(&diff_m, &diff, &r2p, &k->p, p0inv);
        bn_mod(&q_mod_p, &k->qinv, &k->p);
        bn_mont_mul(&h, &diff_m, &q_mod_p, &k->p, p0inv);

        /* s = s2 + h * q (schoolbook multiply of two half-size bignums) */
        bn_t hq;
        bn_zero(&hq);
        for (size_t i = 0; i < h.n; i++) {
            uint64_t carry = 0;
            for (size_t j = 0; j < k->q.n; j++) {
                uint64_t uv = (uint64_t)hq.d[i + j] + (uint64_t)h.d[i] * k->q.d[j] + carry;
                hq.d[i + j] = (uint32_t)uv;
                carry = uv >> 32;
            }
            size_t pos = i + k->q.n;
            while (carry && pos < BN_MAX_LIMBS) {
                uint64_t uv = (uint64_t)hq.d[pos] + carry;
                hq.d[pos] = (uint32_t)uv;
                carry = uv >> 32;
                pos++;
            }
        }
        hq.n = h.n + k->q.n + 1;
        if (hq.n > BN_MAX_LIMBS) hq.n = BN_MAX_LIMBS;
        bn_trim(&hq);
        bn_add(&s, &s2, &hq);
    } else {
        bn_modexp(&s, &m, &k->d, &k->n);
    }

    bn_to_be(&s, sig_out, nbytes);
    return 0;
}

static int avb_rsa_verify_raw_pk(const uint8_t *pk_blob, size_t pk_len,
                                 const uint8_t *sig, size_t sig_len,
                                 const uint8_t *hash, int is_sha512)
{
    if (pk_len < 8) return -1;
    uint32_t nbits = rd_be32(pk_blob);
    if (nbits != 2048 && nbits != 4096 && nbits != 8192) return -1;
    size_t nbytes = nbits / 8;
    if (pk_len != 8 + 2 * nbytes || sig_len != nbytes) return -1;

    bn_t n, s, e, dec;
    if (bn_from_be(&n, pk_blob + 8, nbytes) != 0) return -1;
    if (bn_from_be(&s, sig, sig_len) != 0) return -1;
    if (bn_cmp(&s, &n) >= 0) return -1;

    /* Check n0inv matches n */
    uint32_t stored_n0inv = rd_be32(pk_blob + 4);
    if (stored_n0inv != compute_n0inv(n.d[0])) return -1;

    bn_zero(&e);
    e.d[0] = 65537U;
    e.n = 1;
    bn_modexp(&dec, &s, &e, &n);

    uint8_t got_em[1024], exp_em[1024];
    bn_to_be(&dec, got_em, nbytes);
    build_pkcs1_em(exp_em, nbytes, hash, is_sha512);
    return memcmp(got_em, exp_em, nbytes) == 0 ? 0 : -1;
}

/* =========================================================================
 * Hash Helpers (SHA-256 / SHA-512 over file payload or buffers)
 * ========================================================================= */

static int hash_file_with_salt(const char *file_path, uint64_t payload_size,
                               const uint8_t *salt, size_t salt_len,
                               int is_sha512, uint8_t *digest_out)
{
    FILE *fp = fopen(file_path, "rb");
    if (!fp) return -1;

    br_sha256_context c256;
    br_sha512_context c512;
    if (is_sha512) {
        br_sha512_init(&c512);
        if (salt && salt_len > 0) br_sha512_update(&c512, salt, salt_len);
    } else {
        br_sha256_init(&c256);
        if (salt && salt_len > 0) br_sha256_update(&c256, salt, salt_len);
    }

    uint8_t *buf = malloc(65536);
    if (!buf) {
        fclose(fp);
        return -1;
    }

    uint64_t rem = payload_size;
    while (rem > 0) {
        size_t chunk = rem > 65536 ? 65536 : (size_t)rem;
        if (fread(buf, 1, chunk, fp) != chunk) {
            free(buf);
            fclose(fp);
            return -1;
        }
        if (is_sha512) br_sha512_update(&c512, buf, chunk);
        else br_sha256_update(&c256, buf, chunk);
        rem -= chunk;
    }

    free(buf);
    fclose(fp);

    if (is_sha512) br_sha512_out(&c512, digest_out);
    else br_sha256_out(&c256, digest_out);
    return 0;
}

static void hash_two_parts(const uint8_t *a, size_t a_len,
                           const uint8_t *b, size_t b_len,
                           int is_sha512, uint8_t *out)
{
    if (is_sha512) {
        br_sha512_context ctx;
        br_sha512_init(&ctx);
        br_sha512_update(&ctx, a, a_len);
        br_sha512_update(&ctx, b, b_len);
        br_sha512_out(&ctx, out);
    } else {
        br_sha256_context ctx;
        br_sha256_init(&ctx);
        br_sha256_update(&ctx, a, a_len);
        br_sha256_update(&ctx, b, b_len);
        br_sha256_out(&ctx, out);
    }
}

/* =========================================================================
 * Descriptor Building & Preservation (AVB 1.0 - 1.3)
 * ========================================================================= */

static int vec_push(vec_t *v, const void *src, size_t len)
{
    if (v->len + len > v->cap) {
        size_t ncap = v->cap ? v->cap * 2 : 1024;
        while (ncap < v->len + len) ncap *= 2;
        uint8_t *nd = realloc(v->data, ncap);
        if (!nd) return -1;
        v->data = nd;
        v->cap = ncap;
    }
    if (src && len > 0) memcpy(v->data + v->len, src, len);
    else if (len > 0) memset(v->data + v->len, 0, len);
    v->len += len;
    return 0;
}

/* Build one AvbHashDescriptor (tag=2):
 *   0..7:    tag = 2
 *   8..15:   num_bytes_following (multiple of 8)
 *   16..23:  image_size
 *   24..55:  hash_algorithm[32]
 *   56..59:  partition_name_len
 *   60..63:  salt_len
 *   64..67:  digest_len
 *   68..71:  flags (AVB 1.1)
 *   72..131: reserved[60]
 *   132..:   partition_name || salt || digest || zero-pad to 8B */
static int append_hash_descriptor(vec_t *descs,
                                  const char *file_path,
                                  uint64_t payload_size,
                                  const char *hash_algo_str,
                                  const char *part_name, size_t part_name_len,
                                  const uint8_t *salt, size_t salt_len,
                                  uint32_t hash_flags)
{
    int is_sha512 = ci_eq(hash_algo_str, "sha512");
    if (!is_sha512 && !ci_eq(hash_algo_str, "sha256")) {
        tools_loge("Unsupported AVB hash descriptor algorithm: %s (expected sha256 or sha512)\n", hash_algo_str);
        return -1;
    }
    size_t digest_len = is_sha512 ? 64 : 32;
    uint8_t digest[64];
    if (hash_file_with_salt(file_path, payload_size, salt, salt_len, is_sha512, digest) != 0) {
        tools_loge("Failed to hash %s (%llu bytes)\n", file_path, (unsigned long long)payload_size);
        return -1;
    }

    size_t body_raw = 116 + part_name_len + salt_len + digest_len;
    size_t body_aligned = align_up(body_raw, 8);
    size_t pad = body_aligned - body_raw;

    uint8_t hdr[132];
    memset(hdr, 0, sizeof(hdr));
    wr_be64(hdr + 0, AVB_DESC_TAG_HASH);
    wr_be64(hdr + 8, (uint64_t)body_aligned);
    wr_be64(hdr + 16, payload_size);
    snprintf((char *)(hdr + 24), 32, "%s", is_sha512 ? "sha512" : "sha256");
    wr_be32(hdr + 56, (uint32_t)part_name_len);
    wr_be32(hdr + 60, (uint32_t)salt_len);
    wr_be32(hdr + 64, (uint32_t)digest_len);
    wr_be32(hdr + 68, hash_flags);

    if (vec_push(descs, hdr, sizeof(hdr)) != 0 ||
        vec_push(descs, part_name, part_name_len) != 0 ||
        vec_push(descs, salt, salt_len) != 0 ||
        vec_push(descs, digest, digest_len) != 0 ||
        vec_push(descs, NULL, pad) != 0) {
        return -1;
    }
    return 0;
}

/* =========================================================================
 * VBMeta Verification Helper (shared by self-verify & avbsign_verify_bootimg)
 * ========================================================================= */

static int verify_vbmeta_blob(const uint8_t *vb, size_t vb_len,
                              const char *file_path, int verbose)
{
    if (!vb || vb_len < AVB_VBMETA_HDR_SIZE || memcmp(vb, "AVB0", 4) != 0) {
        tools_loge("AVB verify: invalid AVB0 header\n");
        return -1;
    }

    uint32_t req_maj = rd_be32(vb + 4);
    uint32_t req_min = rd_be32(vb + 8);
    uint64_t auth_sz = rd_be64(vb + 12);
    uint64_t aux_sz = rd_be64(vb + 20);
    uint32_t algo_u = rd_be32(vb + 28);
    uint64_t hash_off = rd_be64(vb + 32);
    uint64_t hash_sz = rd_be64(vb + 40);
    uint64_t sig_off = rd_be64(vb + 48);
    uint64_t sig_sz = rd_be64(vb + 56);
    uint64_t pk_off = rd_be64(vb + 64);
    uint64_t pk_sz = rd_be64(vb + 72);
    uint64_t desc_off = rd_be64(vb + 96);
    uint64_t desc_sz = rd_be64(vb + 104);
    uint64_t rbi = rd_be64(vb + 112);
    uint32_t flags = rd_be32(vb + 120);
    uint32_t rbi_loc = rd_be32(vb + 124);
    char rel[49];
    memcpy(rel, vb + 128, 48);
    rel[48] = '\0';

    if ((uint64_t)AVB_VBMETA_HDR_SIZE + auth_sz + aux_sz > vb_len) {
        tools_loge("AVB verify: truncated VBMeta block\n");
        return -1;
    }

    const avb_algo_info_t *info = get_algo_info((avb_algo_t)algo_u);
    if (!info) {
        tools_loge("AVB verify: unknown algorithm_type %u\n", algo_u);
        return -1;
    }

    const uint8_t *auth = vb + AVB_VBMETA_HDR_SIZE;
    const uint8_t *aux = auth + auth_sz;

    if (verbose) {
        tools_logi("AVB0 VBMeta: required_libavb=%u.%u, release='%s', algo=%s (%u)\n",
                   req_maj, req_min, rel, info->name, algo_u);
        tools_logi("  rollback_index=%llu, rollback_index_location=%u, flags=0x%x\n",
                   (unsigned long long)rbi, rbi_loc, flags);
        tools_logi("  auth_size=%llu, aux_size=%llu, pk_size=%llu, sig_size=%llu\n",
                   (unsigned long long)auth_sz, (unsigned long long)aux_sz,
                   (unsigned long long)pk_sz, (unsigned long long)sig_sz);
    }

    /* Verify VBMeta signature */
    if (info->algo == AVB_ALGO_NONE) {
        if (verbose) tools_logi("  VBMeta signature: NONE (unsigned hash-only VBMeta)\n");
    } else if (info->rsa_bits > 0) {
        if (hash_sz != info->hash_bytes || sig_sz != info->sig_bytes || pk_sz != info->pk_bytes ||
            hash_off + hash_sz > auth_sz || sig_off + sig_sz > auth_sz || pk_off + pk_sz > aux_sz) {
            tools_loge("AVB verify: invalid RSA auth/aux offsets or sizes\n");
            return -1;
        }
        uint8_t calc_hash[64];
        hash_two_parts(vb, AVB_VBMETA_HDR_SIZE, aux, (size_t)aux_sz, info->is_sha512, calc_hash);
        if (memcmp(calc_hash, auth + hash_off, info->hash_bytes) != 0) {
            tools_loge("AVB verify: VBMeta header+aux hash MISMATCH\n");
            return -1;
        }
        if (avb_rsa_verify_raw_pk(aux + pk_off, (size_t)pk_sz,
                                  auth + sig_off, (size_t)sig_sz,
                                  calc_hash, info->is_sha512) != 0) {
            tools_loge("AVB verify: %s signature INVALID\n", info->name);
            return -1;
        }
        if (verbose) tools_logi("  VBMeta signature: %s VALID\n", info->name);
    } else if (info->is_mldsa) {
        if (hash_sz != 0 || sig_sz != info->sig_bytes || pk_sz != info->pk_bytes ||
            sig_off + sig_sz > auth_sz || pk_off + pk_sz > aux_sz) {
            tools_loge("AVB verify: invalid ML-DSA auth/aux offsets or sizes\n");
            return -1;
        }
        const uint8_t *pk_blob = aux + pk_off;
        uint32_t key_num_bytes = rd_be32(pk_blob);
        mldsa_level_t lv = (info->algo == AVB_ALGO_MLDSA87) ? MLDSA_LEVEL_87 : MLDSA_LEVEL_65;
        if (key_num_bytes != mldsa_pk_bytes(lv)) {
            tools_loge("AVB verify: AvbMLDSAPublicKeyHeader.key_num_bytes=%u invalid\n", key_num_bytes);
            return -1;
        }
        if (mldsa_verify_parts(lv, auth + sig_off, (size_t)sig_sz,
                               vb, AVB_VBMETA_HDR_SIZE, aux, (size_t)aux_sz,
                               NULL, 0, pk_blob + 4) != 0) {
            tools_loge("AVB verify: %s signature INVALID\n", info->name);
            return -1;
        }
        if (verbose) tools_logi("  VBMeta signature: %s VALID\n", info->name);
    }

    /* Verify descriptors (HashDescriptor against file_path) */
    if (desc_off + desc_sz > aux_sz) {
        tools_loge("AVB verify: descriptors out of bounds\n");
        return -1;
    }
    const uint8_t *descs = aux + desc_off;
    size_t pos = 0;
    while (pos + 16 <= desc_sz) {
        uint64_t tag = rd_be64(descs + pos);
        uint64_t nbytes = rd_be64(descs + pos + 8);
        if (nbytes > desc_sz - pos - 16) {
            tools_loge("AVB verify: corrupt descriptor length\n");
            return -1;
        }
        const uint8_t *body = descs + pos + 16;
        if (tag == AVB_DESC_TAG_HASH && nbytes >= 116) {
            uint64_t img_sz = rd_be64(body + 0);
            char halg[33];
            memcpy(halg, body + 8, 32);
            halg[32] = '\0';
            uint32_t plen = rd_be32(body + 40);
            uint32_t slen = rd_be32(body + 44);
            uint32_t dlen = rd_be32(body + 48);
            uint32_t hflg = rd_be32(body + 52);
            if ((uint64_t)116 + plen + slen + dlen > nbytes) {
                tools_loge("AVB verify: corrupt HashDescriptor sizes\n");
                return -1;
            }
            const uint8_t *pname = body + 116;
            const uint8_t *salt = pname + plen;
            const uint8_t *dig = salt + slen;
            if (file_path) {
                int is512 = ci_eq(halg, "sha512");
                if ((is512 && dlen != 64) || (!is512 && dlen != 32)) {
                    tools_loge("AVB verify: unexpected HashDescriptor digest length %u for %s\n", dlen, halg);
                    return -1;
                }
                uint8_t calc[64];
                if (hash_file_with_salt(file_path, img_sz, salt, slen, is512, calc) != 0) {
                    tools_loge("AVB verify: failed hashing payload (%llu bytes)\n", (unsigned long long)img_sz);
                    return -1;
                }
                if (memcmp(calc, dig, dlen) != 0) {
                    tools_loge("AVB verify: HashDescriptor digest MISMATCH for '%.*s'\n", (int)plen, (const char *)pname);
                    return -1;
                }
                if (verbose) {
                    tools_logi("  HashDescriptor: part='%.*s', image_size=%llu, algo=%s, flags=0x%x -> DIGEST VALID\n",
                               (int)plen, (const char *)pname, (unsigned long long)img_sz, halg, hflg);
                }
            }
        } else if (verbose && tag == AVB_DESC_TAG_PROPERTY && nbytes >= 16) {
            uint64_t klen = rd_be64(body + 0);
            uint64_t vlen = rd_be64(body + 8);
            if (16 + klen + 1 + vlen <= nbytes) {
                tools_logi("  Prop: %.*s = %.*s\n",
                           (int)klen, (const char *)(body + 16),
                           (int)vlen, (const char *)(body + 16 + klen + 1));
            }
        }
        pos += 16 + (size_t)nbytes;
    }

    return 0;
}

/* =========================================================================
 * Build & Sign AVB0 VBMeta Blob (AVB 1.0 - 1.4)
 * ========================================================================= */

int avbsign_build_vbmeta(const avbsign_key_t *key,
                         const avbsign_opts_t *opts,
                         const char *file_path,
                         uint64_t payload_size,
                         const uint8_t *orig_vbmeta,
                         size_t orig_vbmeta_size,
                         uint8_t **out_vbmeta,
                         size_t *out_vbmeta_size)
{
    if (!key || !opts || !file_path || !out_vbmeta || !out_vbmeta_size) return -1;

    const avb_algo_info_t *info = get_algo_info(key->algo);
    if (!info) return -1;

    uint64_t rollback_index = 0;
    uint32_t vb_flags = 0;
    uint32_t rollback_loc = 0;
    const uint8_t *orig_pkmd = NULL;
    size_t orig_pkmd_len = 0;

    vec_t descs = { 0 };
    int has_hash_desc = 0;
    uint32_t req_minor = info->min_avb_minor;

    /* Preserve original VBMeta fields & descriptors if present */
    if (orig_vbmeta && orig_vbmeta_size >= AVB_VBMETA_HDR_SIZE && memcmp(orig_vbmeta, "AVB0", 4) == 0) {
        uint64_t o_auth = rd_be64(orig_vbmeta + 12);
        uint64_t o_aux = rd_be64(orig_vbmeta + 20);
        uint64_t o_pkmd_off = rd_be64(orig_vbmeta + 80);
        uint64_t o_pkmd_sz = rd_be64(orig_vbmeta + 88);
        uint64_t o_desc_off = rd_be64(orig_vbmeta + 96);
        uint64_t o_desc_sz = rd_be64(orig_vbmeta + 104);
        rollback_index = rd_be64(orig_vbmeta + 112);
        vb_flags = rd_be32(orig_vbmeta + 120);
        rollback_loc = rd_be32(orig_vbmeta + 124);

        if ((uint64_t)AVB_VBMETA_HDR_SIZE + o_auth + o_aux <= orig_vbmeta_size) {
            const uint8_t *o_aux_ptr = orig_vbmeta + AVB_VBMETA_HDR_SIZE + o_auth;
            if (o_pkmd_sz > 0 && o_pkmd_off + o_pkmd_sz <= o_aux) {
                orig_pkmd = o_aux_ptr + o_pkmd_off;
                orig_pkmd_len = (size_t)o_pkmd_sz;
            }
            if (o_desc_off + o_desc_sz <= o_aux) {
                const uint8_t *od = o_aux_ptr + o_desc_off;
                size_t pos = 0;
                while (pos + 16 <= o_desc_sz) {
                    uint64_t tag = rd_be64(od + pos);
                    uint64_t nbytes = rd_be64(od + pos + 8);
                    if (nbytes > o_desc_sz - pos - 16) break;
                    const uint8_t *body = od + pos + 16;

                    if (tag == AVB_DESC_TAG_HASH && nbytes >= 116 && !has_hash_desc) {
                        char o_halg[33];
                        memcpy(o_halg, body + 8, 32);
                        o_halg[32] = '\0';
                        uint32_t plen = rd_be32(body + 40);
                        uint32_t slen = rd_be32(body + 44);
                        uint32_t dlen = rd_be32(body + 48);
                        uint32_t o_hflags = rd_be32(body + 52);
                        if ((uint64_t)116 + plen + slen + dlen <= nbytes) {
                            const char *use_halg = (opts->hash_algo && opts->hash_algo[0]) ? opts->hash_algo : o_halg;
                            const char *use_part = (opts->partition_name && opts->partition_name[0])
                                                       ? opts->partition_name
                                                       : (const char *)(body + 116);
                            size_t use_plen = (opts->partition_name && opts->partition_name[0])
                                                  ? strlen(opts->partition_name)
                                                  : (size_t)plen;
                            const uint8_t *use_salt = body + 116 + plen;
                            uint32_t use_hflags = opts->has_hash_flags ? opts->hash_flags : o_hflags;
                            if (use_hflags != 0 && req_minor < 1) req_minor = 1;

                            if (append_hash_descriptor(&descs, file_path, payload_size, use_halg,
                                                       use_part, use_plen, use_salt, slen, use_hflags) != 0) {
                                free(descs.data);
                                return -1;
                            }
                            has_hash_desc = 1;
                        }
                    } else {
                        /* Preserve Hashtree (1.0/1.1), Property, Cmdline, Chain (1.0/1.3), etc. */
                        if (tag == AVB_DESC_TAG_HASHTREE && nbytes >= 164) {
                            uint32_t ht_flags = rd_be32(body + 100);
                            if (ht_flags != 0 && req_minor < 1) req_minor = 1;
                        } else if (tag == AVB_DESC_TAG_CHAIN_PARTITION && nbytes >= 76) {
                            uint32_t cp_flags = rd_be32(body + 12);
                            if (cp_flags != 0 && req_minor < 3) req_minor = 3;
                        }
                        if (vec_push(&descs, od + pos, 16 + (size_t)nbytes) != 0) {
                            free(descs.data);
                            return -1;
                        }
                    }
                    pos += 16 + (size_t)nbytes;
                }
            }
        }
    }

    if (opts->has_rollback_index) rollback_index = opts->rollback_index;
    if (opts->has_flags) vb_flags = opts->flags;
    if (opts->has_rollback_loc) rollback_loc = opts->rollback_index_loc;
    if (rollback_loc != 0 && req_minor < 2) req_minor = 2; /* AVB 1.2 */

    /* If original had no HashDescriptor, create one from scratch */
    if (!has_hash_desc) {
        const char *use_halg = (opts->hash_algo && opts->hash_algo[0]) ? opts->hash_algo : "sha256";
        const char *use_part = (opts->partition_name && opts->partition_name[0]) ? opts->partition_name : "boot";
        uint32_t use_hflags = opts->has_hash_flags ? opts->hash_flags : 0;
        if (use_hflags != 0 && req_minor < 1) req_minor = 1;

        uint8_t salt[32];
        if (fill_random(salt, sizeof(salt)) != 0) {
            memset(salt, 0x5a, sizeof(salt));
        }
        if (append_hash_descriptor(&descs, file_path, payload_size, use_halg,
                                   use_part, strlen(use_part), salt, sizeof(salt), use_hflags) != 0) {
            free(descs.data);
            return -1;
        }
    }

    /* Encode public key into auxiliary block */
    size_t pk_size = info->pk_bytes;
    size_t auth_size = align_up(info->hash_bytes + info->sig_bytes, 64);
    size_t aux_size = align_up(descs.len + pk_size + orig_pkmd_len, 64);
    size_t total_vb_size = AVB_VBMETA_HDR_SIZE + auth_size + aux_size;

    uint8_t *vb = calloc(1, total_vb_size);
    if (!vb) {
        free(descs.data);
        return -1;
    }

    /* Populate 256-byte AvbVBMetaImageHeader */
    memcpy(vb + 0, "AVB0", 4);
    wr_be32(vb + 4, 1); /* required_libavb_version_major */
    wr_be32(vb + 8, req_minor);
    wr_be64(vb + 12, (uint64_t)auth_size);
    wr_be64(vb + 20, (uint64_t)aux_size);
    wr_be32(vb + 28, (uint32_t)info->algo);
    wr_be64(vb + 32, 0); /* hash_offset */
    wr_be64(vb + 40, (uint64_t)info->hash_bytes);
    wr_be64(vb + 48, (uint64_t)info->hash_bytes); /* signature_offset */
    wr_be64(vb + 56, (uint64_t)info->sig_bytes);
    wr_be64(vb + 64, (uint64_t)descs.len); /* public_key_offset */
    wr_be64(vb + 72, (uint64_t)pk_size);
    wr_be64(vb + 80, (uint64_t)(descs.len + pk_size)); /* public_key_metadata_offset */
    wr_be64(vb + 88, (uint64_t)orig_pkmd_len);
    wr_be64(vb + 96, 0); /* descriptors_offset */
    wr_be64(vb + 104, (uint64_t)descs.len);
    wr_be64(vb + 112, rollback_index);
    wr_be32(vb + 120, vb_flags);
    wr_be32(vb + 124, rollback_loc);
    snprintf((char *)(vb + 128), 48, "%s", AVB_RELEASE_STRING);

    /* Populate auxiliary data block: descriptors || public_key || public_key_metadata */
    uint8_t *auth = vb + AVB_VBMETA_HDR_SIZE;
    uint8_t *aux = auth + auth_size;
    if (descs.len > 0) memcpy(aux, descs.data, descs.len);
    free(descs.data);

    if (key->is_rsa) {
        if (avb_rsa_encode_pubkey(key, aux + descs.len, pk_size) != 0) {
            free(vb);
            return -1;
        }
    } else if (key->is_mldsa) {
        size_t raw_pk_len = mldsa_pk_bytes(key->mldsa_level);
        wr_be32(aux + descs.len, (uint32_t)raw_pk_len);
        memcpy(aux + descs.len + 4, key->mldsa_pk, raw_pk_len);
    }
    if (orig_pkmd && orig_pkmd_len > 0) {
        memcpy(aux + descs.len + pk_size, orig_pkmd, orig_pkmd_len);
    }

    /* Sign header[0..256) || aux[0..aux_size) */
    if (key->is_rsa) {
        uint8_t h[64];
        hash_two_parts(vb, AVB_VBMETA_HDR_SIZE, aux, aux_size, info->is_sha512, h);
        memcpy(auth, h, info->hash_bytes);
        if (avb_rsa_sign_hash(key, h, info->is_sha512, auth + info->hash_bytes, info->sig_bytes) != 0) {
            free(vb);
            tools_loge("AVB RSA signing failed\n");
            return -1;
        }
    } else if (key->is_mldsa) {
        uint8_t rnd[MLDSA_RNDBYTES];
        if (fill_random(rnd, sizeof(rnd)) != 0) {
            memset(rnd, 0, sizeof(rnd));
        }
        size_t sig_len = 0;
        if (mldsa_sign_parts(key->mldsa_level, auth, &sig_len,
                             vb, AVB_VBMETA_HDR_SIZE, aux, aux_size,
                             NULL, 0, key->mldsa_sk, rnd) != 0 ||
            sig_len != info->sig_bytes) {
            free(vb);
            tools_loge("AVB ML-DSA signing failed\n");
            return -1;
        }
    }

    /* Self-verify the generated VBMeta signature and HashDescriptor */
    if (verify_vbmeta_blob(vb, total_vb_size, file_path, 0) != 0) {
        free(vb);
        tools_loge("AVB self-verification failed\n");
        return -1;
    }

    *out_vbmeta = vb;
    *out_vbmeta_size = total_vb_size;
    return 0;
}

int avbsign_verify_bootimg(const char *file_path)
{
    FILE *fp = fopen(file_path, "rb");
    if (!fp) {
        tools_loge("Cannot open %s\n", file_path);
        return -1;
    }
    if (fseek(fp, 0, SEEK_END) != 0) {
        fclose(fp);
        return -1;
    }
    long total = ftell(fp);
    if (total < AVB_FOOTER_SIZE) {
        fclose(fp);
        tools_loge("File too small for AVB footer: %s\n", file_path);
        return -1;
    }

    struct avb_footer ft;
    if (fseek(fp, total - AVB_FOOTER_SIZE, SEEK_SET) != 0 || fread(&ft, sizeof(ft), 1, fp) != 1) {
        fclose(fp);
        return -1;
    }
    if (memcmp(ft.magic, AVB_FOOTER_MAGIC, 4) != 0) {
        fclose(fp);
        tools_loge("No AVBf footer found in %s\n", file_path);
        return -1;
    }

    uint32_t fver_maj = rd_be32(ft.version);
    uint32_t fver_min = rd_be32(ft.reserved0);
    uint64_t orig_sz = rd_be64(ft.image_size);
    uint64_t vb_off = rd_be64(ft.vbmeta_offset);
    uint64_t vb_sz = rd_be64(ft.vbmeta_size);
    tools_logi("AVB Footer: v%u.%u, original_image_size=%llu, vbmeta_offset=%llu, vbmeta_size=%llu\n",
               fver_maj, fver_min, (unsigned long long)orig_sz,
               (unsigned long long)vb_off, (unsigned long long)vb_sz);

    if (vb_off + vb_sz > (uint64_t)(total - AVB_FOOTER_SIZE) || vb_sz < AVB_VBMETA_HDR_SIZE) {
        fclose(fp);
        tools_loge("AVB footer points outside file bounds\n");
        return -1;
    }

    uint8_t *vb = malloc((size_t)vb_sz);
    if (!vb) {
        fclose(fp);
        return -1;
    }
    if (fseek(fp, (long)vb_off, SEEK_SET) != 0 || fread(vb, 1, (size_t)vb_sz, fp) != (size_t)vb_sz) {
        free(vb);
        fclose(fp);
        return -1;
    }
    fclose(fp);

    int rc = verify_vbmeta_blob(vb, (size_t)vb_sz, file_path, 1);
    free(vb);
    return rc;
}

/* =========================================================================
 * ML-DSA-65 / ML-DSA-87 PKCS#8 PEM Key Generator (RFC 9881 seed encoding)
 * ========================================================================= */

static void b64_encode_pem(FILE *fp, const uint8_t *in, size_t len)
{
    static const char T[] = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    size_t col = 0;
    for (size_t i = 0; i < len; i += 3) {
        uint32_t v = (uint32_t)in[i] << 16;
        if (i + 1 < len) v |= (uint32_t)in[i + 1] << 8;
        if (i + 2 < len) v |= (uint32_t)in[i + 2];
        char out[4];
        out[0] = T[(v >> 18) & 63];
        out[1] = T[(v >> 12) & 63];
        out[2] = (i + 1 < len) ? T[(v >> 6) & 63] : '=';
        out[3] = (i + 2 < len) ? T[v & 63] : '=';
        for (int j = 0; j < 4; j++) {
            fputc(out[j], fp);
            if (++col == 64) {
                fputc('\n', fp);
                col = 0;
            }
        }
    }
    if (col > 0) fputc('\n', fp);
}

int avbsign_generate_mldsa_pem(avb_algo_t algo, const char *out_pem_path)
{
    if (!out_pem_path || (algo != AVB_ALGO_MLDSA65 && algo != AVB_ALGO_MLDSA87)) return -1;
    uint8_t seed[MLDSA_SEED_BYTES];
    if (fill_random(seed, sizeof(seed)) != 0) return -1;

    const uint8_t *oid = (algo == AVB_ALGO_MLDSA87) ? OID_MLDSA87 : OID_MLDSA65;
    /* RFC 9881 PKCS#8 PrivateKeyInfo with [0] IMPLICIT OCTET STRING seed (32B):
     *   30 34                      SEQUENCE (52 bytes)
     *     02 01 00                 INTEGER 0
     *     30 0b                    SEQUENCE (11 bytes)
     *       06 09 <oid 9B>         OBJECT IDENTIFIER
     *     04 22                    OCTET STRING (34 bytes)
     *       80 20 <seed 32B>       [0] IMPLICIT OCTET STRING (32 bytes) */
    uint8_t der[54];
    der[0] = 0x30; der[1] = 52;
    der[2] = 0x02; der[3] = 0x01; der[4] = 0x00;
    der[5] = 0x30; der[6] = 11;
    der[7] = 0x06; der[8] = 9;
    memcpy(der + 9, oid, 9);
    der[18] = 0x04; der[19] = 34;
    der[20] = 0x80; der[21] = 32;
    memcpy(der + 22, seed, 32);

    FILE *fp = fopen(out_pem_path, "wb");
    if (!fp) return -1;
    fprintf(fp, "-----BEGIN PRIVATE KEY-----\n");
    b64_encode_pem(fp, der, sizeof(der));
    fprintf(fp, "-----END PRIVATE KEY-----\n");
    fclose(fp);
    return 0;
}
