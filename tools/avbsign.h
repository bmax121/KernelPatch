/* SPDX-License-Identifier: GPL-2.0-or-later */
/*
 * Android Verified Boot 2.0 (libavb 1.0 - 1.4) signer & verifier.
 * Supports:
 *   - AVB 1.0: VBMeta, Hash/Hashtree/Property/Cmdline/Chain descriptors,
 *              NONE, SHA256_RSA2048/4096/8192, SHA512_RSA2048/4096/8192
 *   - AVB 1.1: Hash/Hashtree descriptor flags & persistent digest preservation
 *   - AVB 1.2: rollback_index_location
 *   - AVB 1.3: Non-A/B Chain Partition descriptor flags
 *   - AVB 1.4: MLDSA65 & MLDSA87 (FIPS 204) post-quantum signatures
 */

#ifndef _KP_TOOL_AVBSIGN_H_
#define _KP_TOOL_AVBSIGN_H_

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

typedef enum {
    AVB_ALGO_AUTO = -1,
    AVB_ALGO_NONE = 0,
    AVB_ALGO_SHA256_RSA2048 = 1,
    AVB_ALGO_SHA256_RSA4096 = 2,
    AVB_ALGO_SHA256_RSA8192 = 3,
    AVB_ALGO_SHA512_RSA2048 = 4,
    AVB_ALGO_SHA512_RSA4096 = 5,
    AVB_ALGO_SHA512_RSA8192 = 6,
    AVB_ALGO_MLDSA65 = 7,
    AVB_ALGO_MLDSA87 = 8,
} avb_algo_t;

typedef struct {
    const char *key_path;        /* Private key path (PEM/DER/raw); NULL allowed when algo == AVB_ALGO_NONE */
    avb_algo_t algo;             /* AVB_ALGO_AUTO to detect from key (or keep original algo if NONE) */
    const char *hash_algo;       /* Optional override: "sha256" or "sha512" (NULL = preserve or sha256) */
    const char *partition_name;  /* Optional override (NULL = preserve or "boot") */
    bool has_rollback_index;
    uint64_t rollback_index;
    bool has_rollback_loc;
    uint32_t rollback_index_loc; /* AVB 1.2 */
    bool has_flags;
    uint32_t flags;
    bool has_hash_flags;
    uint32_t hash_flags;         /* AVB 1.1 */
} avbsign_opts_t;

typedef struct avbsign_key avbsign_key_t;

/* Parse algorithm name (case-insensitive): NONE, AUTO, SHA256_RSA2048/4096/8192,
 * SHA512_RSA2048/4096/8192, MLDSA65, ML-DSA-65, MLDSA87, ML-DSA-87.
 * Returns -2 on unknown name. */
int avbsign_parse_algo(const char *name);
const char *avbsign_algo_name(avb_algo_t algo);

/* Load and validate an AVB signing key (RSA 2048/4096/8192 or ML-DSA-65/87).
 * orig_algo hints the original AVB0 algorithm_type (or AVB_ALGO_AUTO if unknown)
 * so AUTO mode preserves SHA-256 vs SHA-512 from the original boot image.
 * If resolved algo is AVB_ALGO_NONE and !opts->key_path, returns an unsigned key handle. */
int avbsign_load_key(const avbsign_opts_t *opts, avb_algo_t orig_algo, avbsign_key_t **out_key);
void avbsign_free_key(avbsign_key_t *key);

/* Build a complete AVB0 VBMeta blob for payload file_path[0..payload_size).
 * If orig_vbmeta != NULL, preserves all descriptors/properties/salt/flags/rollback fields
 * and updates/recomputes the HashDescriptor over file_path[0..payload_size).
 * Self-verifies the resulting VBMeta signature before returning.
 * Caller frees *out_vbmeta with free(). */
int avbsign_build_vbmeta(const avbsign_key_t *key,
                         const avbsign_opts_t *opts,
                         const char *file_path,
                         uint64_t payload_size,
                         const uint8_t *orig_vbmeta,
                         size_t orig_vbmeta_size,
                         uint8_t **out_vbmeta,
                         size_t *out_vbmeta_size);

/* Verify an AVB0 VBMeta blob (header, digest, and RSA/ML-DSA signature) and its HashDescriptor
 * against file_path. Returns 0 if completely valid. */
int avbsign_verify_bootimg(const char *file_path);

/* Generate a PKCS#8 PEM private key for ML-DSA-65 or ML-DSA-87 (for testing/convenience). */
int avbsign_generate_mldsa_pem(avb_algo_t algo, const char *out_pem_path);

#endif
