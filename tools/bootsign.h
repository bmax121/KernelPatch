/* SPDX-License-Identifier: GPL-2.0-or-later */
/*
 * Android Verified Boot v1 (BootSignature) signing helper using BearSSL.
 */

#ifndef _KP_TOOL_BOOTSIGN_H_
#define _KP_TOOL_BOOTSIGN_H_

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "avbsign.h"

typedef struct {
    /* BootSignature v1 (X.509 cert + private key) */
    const char *cert_path;
    const char *key_path;
    const char *target_name; /* default: "/boot" */
    bool force_v1;           /* force BootSignature v1 even if orig boot.img uses AVB 2.0 */
    /* AVB 2.0 (libavb 1.0 - 1.4: VBMeta AVB0 + Footer AVBf) */
    bool avb_sign;           /* explicitly requested AVB 2.0 via --avb-* */
    avbsign_opts_t avb;
} bootsign_opts_t;

typedef struct bootsign_material bootsign_material_t;

/* Load and validate an X.509 certificate (PEM or DER) and matching private key
 * (PEM or DER, PKCS#1/SEC1/PKCS#8, RSA or ECDSA). */
int bootsign_load(const bootsign_opts_t *opts, bootsign_material_t **out_mat);
void bootsign_free(bootsign_material_t *mat);

/* Detect an AndroidVerifiedBootSignature DER blob at buf[0..len).
 * If valid, stores its total DER byte length in *sig_len_out and returns true. */
bool bootsign_v1_detect(const uint8_t *buf, size_t len, size_t *sig_len_out);

/* Compute an AndroidVerifiedBootSignature (AVBv1) DER blob over
 * file_path[0..payload_len) and self-verify it against the certificate's public key.
 * Caller frees *out_der with free(). */
int bootsign_v1_sign_file(const bootsign_material_t *mat, const char *file_path,
                          uint64_t payload_len, uint8_t **out_der, size_t *out_der_len);

#endif
