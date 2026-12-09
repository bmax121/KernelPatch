/* SPDX-License-Identifier: GPL-2.0-or-later */
/*
 * Pure-C11 FIPS 204 ML-DSA-65 and ML-DSA-87 implementation (with Keccak/SHAKE).
 */

#ifndef _KP_TOOL_MLDSA_H_
#define _KP_TOOL_MLDSA_H_

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#define MLDSA_SEED_BYTES        32
#define MLDSA_RNDBYTES          32
#define MLDSA_TR_BYTES          64
#define MLDSA_MU_BYTES          64

#define MLDSA65_PK_BYTES        1952
#define MLDSA65_SK_BYTES        4032
#define MLDSA65_SIG_BYTES       3309

#define MLDSA87_PK_BYTES        2592
#define MLDSA87_SK_BYTES        4896
#define MLDSA87_SIG_BYTES       4627

#define MLDSA_MAX_PK_BYTES      MLDSA87_PK_BYTES
#define MLDSA_MAX_SK_BYTES      MLDSA87_SK_BYTES
#define MLDSA_MAX_SIG_BYTES     MLDSA87_SIG_BYTES

typedef enum {
    MLDSA_LEVEL_65 = 65,
    MLDSA_LEVEL_87 = 87,
} mldsa_level_t;

size_t mldsa_pk_bytes(mldsa_level_t level);
size_t mldsa_sk_bytes(mldsa_level_t level);
size_t mldsa_sig_bytes(mldsa_level_t level);

/* FIPS 204 Algorithm 6: ML-DSA.KeyGen_internal(xi) */
int mldsa_keygen_from_seed(mldsa_level_t level,
                           uint8_t *pk, uint8_t *sk,
                           const uint8_t seed[MLDSA_SEED_BYTES]);

/* Extract pk (FIPS 204 pkEncode) directly from an expanded sk (skEncode).
 * Recomputes t1 = Power2Round(A*s1 + s2) so it works even without a seed. */
int mldsa_pk_from_sk(mldsa_level_t level, uint8_t *pk, const uint8_t *sk);

/* Compute FIPS 204 pure ML-DSA message representative:
 *   tr = SHAKE256(pk, 64)
 *   mu = SHAKE256(tr || 0x00 || len(ctx) || ctx || m1 || m2, 64) */
int mldsa_compute_mu_parts(mldsa_level_t level,
                           const uint8_t *pk,
                           const uint8_t *ctx, size_t ctx_len,
                           const uint8_t *m1, size_t m1_len,
                           const uint8_t *m2, size_t m2_len,
                           uint8_t mu_out[MLDSA_MU_BYTES]);

/* FIPS 204 Algorithm 7 (precomputed mu): sign mu using expanded sk and 32-byte rnd.
 * Pass 32 zero bytes in rnd for deterministic signing, or fresh randomness for hedged signing. */
int mldsa_sign_mu(mldsa_level_t level,
                  uint8_t *sig, size_t *sig_len,
                  const uint8_t mu[MLDSA_MU_BYTES],
                  const uint8_t *sk,
                  const uint8_t rnd[MLDSA_RNDBYTES]);

/* FIPS 204 Algorithm 2: Pure ML-DSA.Sign over two contiguous message parts (m1 || m2). */
int mldsa_sign_parts(mldsa_level_t level,
                     uint8_t *sig, size_t *sig_len,
                     const uint8_t *m1, size_t m1_len,
                     const uint8_t *m2, size_t m2_len,
                     const uint8_t *ctx, size_t ctx_len,
                     const uint8_t *sk,
                     const uint8_t rnd[MLDSA_RNDBYTES]);

/* FIPS 204 Algorithm 8 (precomputed mu): verify sig against mu and pk. Returns 0 if valid. */
int mldsa_verify_mu(mldsa_level_t level,
                    const uint8_t *sig, size_t sig_len,
                    const uint8_t mu[MLDSA_MU_BYTES],
                    const uint8_t *pk);

/* FIPS 204 Algorithm 3: Pure ML-DSA.Verify over two contiguous message parts (m1 || m2). Returns 0 if valid. */
int mldsa_verify_parts(mldsa_level_t level,
                       const uint8_t *sig, size_t sig_len,
                       const uint8_t *m1, size_t m1_len,
                       const uint8_t *m2, size_t m2_len,
                       const uint8_t *ctx, size_t ctx_len,
                       const uint8_t *pk);

#endif
