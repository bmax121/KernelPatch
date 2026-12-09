/* SPDX-License-Identifier: GPL-2.0-or-later */
/*
 * Android Verified Boot v1 (BootSignature) signing helper using BearSSL.
 *
 * Produces a standard DER-encoded AndroidVerifiedBootSignature:
 *
 *   AndroidVerifiedBootSignature ::= SEQUENCE {
 *       formatVersion           INTEGER (1),
 *       certificate             Certificate,
 *       algorithmIdentifier     SEQUENCE { OBJECT IDENTIFIER },
 *       authenticatedAttributes SEQUENCE {
 *           target              PrintableString,
 *           length              INTEGER
 *       },
 *       signature               OCTET STRING
 *   }
 *
 * The signature is computed over (boot_image[0..payload_len) || DER(authenticatedAttributes)).
 */

#include "bootsign.h"
#include "common.h"
#include "lib/bearssl/bearssl.h"

#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define BOOTSIGN_MAX_FILE_SIZE (1024u * 1024u)
#define BOOTSIGN_DEFAULT_TARGET "/boot"

typedef struct {
    uint8_t *data;
    size_t len;
    size_t cap;
    bool oom;
} bs_vec_t;

struct bootsign_material {
    uint8_t *cert_der;
    size_t cert_der_len;
    br_x509_decoder_context x509_dc;
    br_x509_pkey pubkey;
    br_skey_decoder_context skey_dc;
    int key_type; /* BR_KEYTYPE_RSA or BR_KEYTYPE_EC */
    char target[128];
};

static void bs_vec_append(void *ctx, const void *src, size_t len)
{
    bs_vec_t *v = (bs_vec_t *)ctx;
    if (v->oom || len == 0) return;
    if (len > SIZE_MAX - v->len) {
        v->oom = true;
        return;
    }
    if (v->len + len > v->cap) {
        size_t ncap = v->cap ? v->cap * 2 : 512;
        while (ncap < v->len + len) {
            if (ncap > SIZE_MAX / 2) {
                ncap = v->len + len;
                break;
            }
            ncap *= 2;
        }
        uint8_t *nbuf = (uint8_t *)realloc(v->data, ncap);
        if (!nbuf) {
            v->oom = true;
            return;
        }
        v->data = nbuf;
        v->cap = ncap;
    }
    memcpy(v->data + v->len, src, len);
    v->len += len;
}

static int read_small_file(const char *path, uint8_t **out_buf, size_t *out_len)
{
    FILE *fp = fopen(path, "rb");
    if (!fp) {
        tools_loge("cannot open %s: %s\n", path, strerror(errno));
        return -1;
    }
    if (fseek(fp, 0, SEEK_END) != 0) {
        fclose(fp);
        return -1;
    }
    long sz = ftell(fp);
    if (sz <= 0 || (size_t)sz > BOOTSIGN_MAX_FILE_SIZE || fseek(fp, 0, SEEK_SET) != 0) {
        tools_loge("invalid file size for %s\n", path);
        fclose(fp);
        return -1;
    }
    uint8_t *buf = (uint8_t *)malloc((size_t)sz);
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

static bool pem_name_matches(const char *name, const char *const *allowed, size_t n_allowed)
{
    for (size_t i = 0; i < n_allowed; i++) {
        if (strcmp(name, allowed[i]) == 0) return true;
    }
    return false;
}

/* Decode the first matching PEM object from raw[0..raw_len), or accept raw DER directly. */
static int load_pem_or_der(const char *path, const char *const *pem_names, size_t n_pem_names,
                           uint8_t **out_der, size_t *out_len)
{
    uint8_t *raw = NULL;
    size_t raw_len = 0;
    if (read_small_file(path, &raw, &raw_len) != 0) return -1;

    br_pem_decoder_context pc;
    bs_vec_t obj = { 0 };
    bool capturing = false;
    bool found_pem = false;

    br_pem_decoder_init(&pc);
    size_t off = 0;
    while (off < raw_len) {
        size_t used = br_pem_decoder_push(&pc, raw + off, raw_len - off);
        off += used;
        int ev = br_pem_decoder_event(&pc);
        if (ev == BR_PEM_BEGIN_OBJ) {
            const char *name = br_pem_decoder_name(&pc);
            obj.len = 0;
            obj.oom = false;
            capturing = pem_name_matches(name, pem_names, n_pem_names);
            br_pem_decoder_setdest(&pc, capturing ? bs_vec_append : NULL, &obj);
        } else if (ev == BR_PEM_END_OBJ) {
            if (capturing && !obj.oom && obj.len > 0) {
                found_pem = true;
                break;
            }
            capturing = false;
        } else if (ev == BR_PEM_ERROR) {
            capturing = false;
        } else if (used == 0) {
            break;
        }
    }
    if (!found_pem && capturing) {
        unsigned char nl = '\n';
        br_pem_decoder_push(&pc, &nl, 1);
        if (br_pem_decoder_event(&pc) == BR_PEM_END_OBJ && !obj.oom && obj.len > 0) {
            found_pem = true;
        }
    }

    if (found_pem) {
        free(raw);
        *out_der = obj.data;
        *out_len = obj.len;
        return 0;
    }

    free(obj.data);
    /* Fallback: treat as raw DER ASN.1 SEQUENCE if it begins with 0x30. */
    if (raw_len >= 2 && raw[0] == 0x30) {
        *out_der = raw;
        *out_len = raw_len;
        return 0;
    }

    free(raw);
    tools_loge("unsupported or invalid PEM/DER encoding in %s\n", path);
    return -1;
}

static bool is_valid_printable_string(const char *s)
{
    if (!s || !s[0]) return false;
    for (const unsigned char *p = (const unsigned char *)s; *p; p++) {
        unsigned char c = *p;
        bool ok = (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') ||
                  c == ' ' || c == '\'' || c == '(' || c == ')' || c == '+' || c == ',' ||
                  c == '-' || c == '.' || c == '/' || c == ':' || c == '=' || c == '?';
        if (!ok) return false;
    }
    return true;
}

/* Parse a DER TLV header at buf[0..len). Returns header byte count, or 0 if invalid. */
static size_t der_read_tlv(const uint8_t *buf, size_t len, uint8_t *tag_out, size_t *val_len_out)
{
    if (len < 2) return 0;
    *tag_out = buf[0];
    uint8_t b1 = buf[1];
    if ((b1 & 0x80u) == 0) {
        if (2u + b1 > len) return 0;
        *val_len_out = b1;
        return 2;
    }
    size_t nbytes = b1 & 0x7fu;
    if (nbytes == 0 || nbytes > 4 || 2u + nbytes > len) return 0;
    size_t vlen = 0;
    for (size_t i = 0; i < nbytes; i++) {
        vlen = (vlen << 8) | buf[2u + i];
    }
    if (vlen < 128u || vlen > len - (2u + nbytes)) return 0;
    *val_len_out = vlen;
    return 2u + nbytes;
}

bool bootsign_v1_detect(const uint8_t *buf, size_t len, size_t *sig_len_out)
{
    uint8_t tag = 0;
    size_t outer_vlen = 0;
    size_t outer_hl = der_read_tlv(buf, len, &tag, &outer_vlen);
    if (!outer_hl || tag != 0x30) return false;

    const uint8_t *p = buf + outer_hl;
    size_t rem = outer_vlen;

    /* Field 1: formatVersion INTEGER 1 (02 01 01) */
    if (rem < 3 || p[0] != 0x02 || p[1] != 0x01 || p[2] != 0x01) return false;
    p += 3;
    rem -= 3;

    /* Field 2: certificate SEQUENCE */
    size_t cert_vlen = 0;
    size_t cert_hl = der_read_tlv(p, rem, &tag, &cert_vlen);
    if (!cert_hl || tag != 0x30) return false;
    p += cert_hl + cert_vlen;
    rem -= cert_hl + cert_vlen;

    /* Field 3: algorithmIdentifier SEQUENCE */
    size_t alg_vlen = 0;
    size_t alg_hl = der_read_tlv(p, rem, &tag, &alg_vlen);
    if (!alg_hl || tag != 0x30) return false;
    p += alg_hl + alg_vlen;
    rem -= alg_hl + alg_vlen;

    /* Field 4: authenticatedAttributes SEQUENCE */
    size_t attr_vlen = 0;
    size_t attr_hl = der_read_tlv(p, rem, &tag, &attr_vlen);
    if (!attr_hl || tag != 0x30) return false;
    p += attr_hl + attr_vlen;
    rem -= attr_hl + attr_vlen;

    /* Field 5: signature OCTET STRING */
    size_t sig_vlen = 0;
    size_t sig_hl = der_read_tlv(p, rem, &tag, &sig_vlen);
    if (!sig_hl || tag != 0x04 || sig_vlen == 0) return false;
    rem -= sig_hl + sig_vlen;
    if (rem != 0) return false;

    if (sig_len_out) *sig_len_out = outer_hl + outer_vlen;
    return true;
}

static size_t der_len_size(size_t len)
{
    if (len < 0x80u) return 1;
    if (len <= 0xffu) return 2;
    if (len <= 0xffffu) return 3;
    if (len <= 0xffffffu) return 4;
    return 5;
}

static void der_put_tlv_hdr(bs_vec_t *v, uint8_t tag, size_t len)
{
    uint8_t hdr[6];
    size_t n = 0;
    hdr[n++] = tag;
    if (len < 0x80u) {
        hdr[n++] = (uint8_t)len;
    } else if (len <= 0xffu) {
        hdr[n++] = 0x81;
        hdr[n++] = (uint8_t)len;
    } else if (len <= 0xffffu) {
        hdr[n++] = 0x82;
        hdr[n++] = (uint8_t)(len >> 8);
        hdr[n++] = (uint8_t)(len & 0xffu);
    } else if (len <= 0xffffffu) {
        hdr[n++] = 0x83;
        hdr[n++] = (uint8_t)(len >> 16);
        hdr[n++] = (uint8_t)((len >> 8) & 0xffu);
        hdr[n++] = (uint8_t)(len & 0xffu);
    } else {
        hdr[n++] = 0x84;
        hdr[n++] = (uint8_t)(len >> 24);
        hdr[n++] = (uint8_t)((len >> 16) & 0xffu);
        hdr[n++] = (uint8_t)((len >> 8) & 0xffu);
        hdr[n++] = (uint8_t)(len & 0xffu);
    }
    bs_vec_append(v, hdr, n);
}

static void der_put_uint64(bs_vec_t *v, uint64_t val)
{
    uint8_t tmp[9];
    size_t n = 0;
    uint8_t rev[8];
    size_t rn = 0;

    if (val == 0) {
        tmp[n++] = 0;
    } else {
        while (val > 0) {
            rev[rn++] = (uint8_t)(val & 0xffu);
            val >>= 8;
        }
        if (rev[rn - 1] & 0x80u) {
            tmp[n++] = 0x00;
        }
        while (rn > 0) {
            tmp[n++] = rev[--rn];
        }
    }
    der_put_tlv_hdr(v, 0x02, n);
    bs_vec_append(v, tmp, n);
}

int bootsign_load(const bootsign_opts_t *opts, bootsign_material_t **out_mat)
{
    if (!opts || !opts->cert_path || !opts->key_path || !out_mat) return -1;
    *out_mat = NULL;

    const char *target = (opts->target_name && opts->target_name[0]) ? opts->target_name : BOOTSIGN_DEFAULT_TARGET;
    if (strlen(target) >= sizeof(((bootsign_material_t *)0)->target) || !is_valid_printable_string(target)) {
        tools_loge("invalid BootSignature target name '%s' (must be non-empty PrintableString)\n", target);
        return -1;
    }

    static const char *const cert_pems[] = { "CERTIFICATE", "X509 CERTIFICATE" };
    static const char *const key_pems[] = { "PRIVATE KEY", "RSA PRIVATE KEY", "EC PRIVATE KEY" };

    bootsign_material_t *mat = (bootsign_material_t *)calloc(1, sizeof(*mat));
    if (!mat) return -1;
    snprintf(mat->target, sizeof(mat->target), "%s", target);

    if (load_pem_or_der(opts->cert_path, cert_pems, sizeof(cert_pems) / sizeof(cert_pems[0]),
                        &mat->cert_der, &mat->cert_der_len) != 0) {
        bootsign_free(mat);
        return -1;
    }

    br_x509_decoder_init(&mat->x509_dc, NULL, NULL);
    br_x509_decoder_push(&mat->x509_dc, mat->cert_der, mat->cert_der_len);
    int xerr = br_x509_decoder_last_error(&mat->x509_dc);
    br_x509_pkey *pk = br_x509_decoder_get_pkey(&mat->x509_dc);
    if (xerr != 0 || !pk) {
        tools_loge("invalid X.509 certificate %s (err=%d)\n", opts->cert_path, xerr);
        bootsign_free(mat);
        return -1;
    }
    mat->pubkey = *pk;

    uint8_t *key_der = NULL;
    size_t key_der_len = 0;
    if (load_pem_or_der(opts->key_path, key_pems, sizeof(key_pems) / sizeof(key_pems[0]),
                        &key_der, &key_der_len) != 0) {
        bootsign_free(mat);
        return -1;
    }

    br_skey_decoder_init(&mat->skey_dc);
    br_skey_decoder_push(&mat->skey_dc, key_der, key_der_len);
    /* Zero key DER buffer before freeing. */
    memset(key_der, 0, key_der_len);
    free(key_der);

    int kerr = br_skey_decoder_last_error(&mat->skey_dc);
    int ktype = br_skey_decoder_key_type(&mat->skey_dc);
    if (kerr != 0 || (ktype != BR_KEYTYPE_RSA && ktype != BR_KEYTYPE_EC)) {
        tools_loge("invalid or unsupported private key %s (err=%d, type=%d)\n", opts->key_path, kerr, ktype);
        bootsign_free(mat);
        return -1;
    }
    if ((unsigned)ktype != mat->pubkey.key_type) {
        tools_loge("certificate %s and private key %s key types do not match\n", opts->cert_path, opts->key_path);
        bootsign_free(mat);
        return -1;
    }
    mat->key_type = ktype;

    /* Quick keypair consistency check: sign a probe digest and verify against cert pubkey. */
    uint8_t probe_hash[32];
    memset(probe_hash, 0x5a, sizeof(probe_hash));
    if (ktype == BR_KEYTYPE_RSA) {
        const br_rsa_private_key *sk = br_skey_decoder_get_rsa(&mat->skey_dc);
        size_t sig_len = (sk->n_bitlen + 7u) >> 3;
        if (sig_len == 0 || sig_len > 1024u) {
            tools_loge("unsupported RSA key size (%u bits)\n", sk->n_bitlen);
            bootsign_free(mat);
            return -1;
        }
        uint8_t *sig = (uint8_t *)malloc(sig_len);
        uint8_t vrfy[32];
        if (!sig) {
            bootsign_free(mat);
            return -1;
        }
        uint32_t ok = br_rsa_pkcs1_sign_get_default()(BR_HASH_OID_SHA256, probe_hash, sizeof(probe_hash), sk, sig);
        if (ok) {
            ok = br_rsa_pkcs1_vrfy_get_default()(sig, sig_len, BR_HASH_OID_SHA256, sizeof(vrfy),
                                                 &mat->pubkey.key.rsa, vrfy) &&
                 memcmp(vrfy, probe_hash, sizeof(probe_hash)) == 0;
        }
        free(sig);
        if (!ok) {
            tools_loge("private key %s does not match certificate %s\n", opts->key_path, opts->cert_path);
            bootsign_free(mat);
            return -1;
        }
    } else {
        const br_ec_private_key *sk = br_skey_decoder_get_ec(&mat->skey_dc);
        uint8_t sig[160];
        size_t sig_len = br_ecdsa_sign_asn1_get_default()(br_ec_get_default(), &br_sha256_vtable,
                                                          probe_hash, sk, sig);
        uint32_t ok = sig_len > 0 &&
                      br_ecdsa_vrfy_asn1_get_default()(br_ec_get_default(), probe_hash, sizeof(probe_hash),
                                                       &mat->pubkey.key.ec, sig, sig_len) == 1;
        if (!ok) {
            tools_loge("EC private key %s does not match certificate %s\n", opts->key_path, opts->cert_path);
            bootsign_free(mat);
            return -1;
        }
    }

    *out_mat = mat;
    return 0;
}

void bootsign_free(bootsign_material_t *mat)
{
    if (!mat) return;
    free(mat->cert_der);
    memset(mat, 0, sizeof(*mat));
    free(mat);
}

int bootsign_v1_sign_file(const bootsign_material_t *mat, const char *file_path,
                          uint64_t payload_len, uint8_t **out_der, size_t *out_der_len)
{
    if (!mat || !file_path || !out_der || !out_der_len) return -1;
    *out_der = NULL;
    *out_der_len = 0;

    /* 1. Build DER(authenticatedAttributes) = SEQUENCE { PrintableString(target), INTEGER(payload_len) } */
    bs_vec_t attr_body = { 0 };
    size_t tlen = strlen(mat->target);
    der_put_tlv_hdr(&attr_body, 0x13, tlen);
    bs_vec_append(&attr_body, mat->target, tlen);
    der_put_uint64(&attr_body, payload_len);

    bs_vec_t auth_attrs = { 0 };
    der_put_tlv_hdr(&auth_attrs, 0x30, attr_body.len);
    bs_vec_append(&auth_attrs, attr_body.data, attr_body.len);
    free(attr_body.data);
    if (attr_body.oom || auth_attrs.oom) {
        free(auth_attrs.data);
        return -1;
    }

    /* 2. Hash file_path[0..payload_len) || auth_attrs using SHA-256 */
    FILE *fp = fopen(file_path, "rb");
    if (!fp) {
        tools_loge("cannot open %s for signing\n", file_path);
        free(auth_attrs.data);
        return -1;
    }

    br_sha256_context hc;
    br_sha256_init(&hc);
    uint8_t io_buf[65536];
    uint64_t rem = payload_len;
    while (rem > 0) {
        size_t chunk = rem < sizeof(io_buf) ? (size_t)rem : sizeof(io_buf);
        if (fread(io_buf, 1, chunk, fp) != chunk) {
            tools_loge("unexpected EOF while hashing %s (remaining %llu bytes)\n",
                       file_path, (unsigned long long)rem);
            fclose(fp);
            free(auth_attrs.data);
            return -1;
        }
        br_sha256_update(&hc, io_buf, chunk);
        rem -= chunk;
    }
    fclose(fp);

    br_sha256_update(&hc, auth_attrs.data, auth_attrs.len);
    uint8_t digest[32];
    br_sha256_out(&hc, digest);

    /* 3. Sign digest and self-verify against certificate pubkey */
    uint8_t *sig = NULL;
    size_t sig_len = 0;
    const uint8_t *alg_id = NULL;
    size_t alg_id_len = 0;

    /* Matches AOSP BootSignature.java: SEQUENCE { OID } (no trailing NULL) */
    static const uint8_t alg_rsa_sha256[] = {
        0x30, 0x0b, 0x06, 0x09, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x0b
    };
    static const uint8_t alg_ecdsa_sha256[] = {
        0x30, 0x0a, 0x06, 0x08, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x04, 0x03, 0x02
    };

    if (mat->key_type == BR_KEYTYPE_RSA) {
        const br_rsa_private_key *sk = br_skey_decoder_get_rsa(&mat->skey_dc);
        sig_len = (sk->n_bitlen + 7u) >> 3;
        sig = (uint8_t *)malloc(sig_len);
        if (!sig) {
            free(auth_attrs.data);
            return -1;
        }
        uint8_t vrfy[32];
        uint32_t ok = br_rsa_pkcs1_sign_get_default()(BR_HASH_OID_SHA256, digest, sizeof(digest), sk, sig);
        if (ok) {
            ok = br_rsa_pkcs1_vrfy_get_default()(sig, sig_len, BR_HASH_OID_SHA256, sizeof(vrfy),
                                                 &mat->pubkey.key.rsa, vrfy) &&
                 memcmp(vrfy, digest, sizeof(digest)) == 0;
        }
        if (!ok) {
            tools_loge("RSA BootSignature signing/verification failed\n");
            free(sig);
            free(auth_attrs.data);
            return -1;
        }
        alg_id = alg_rsa_sha256;
        alg_id_len = sizeof(alg_rsa_sha256);
    } else {
        const br_ec_private_key *sk = br_skey_decoder_get_ec(&mat->skey_dc);
        sig = (uint8_t *)malloc(160);
        if (!sig) {
            free(auth_attrs.data);
            return -1;
        }
        sig_len = br_ecdsa_sign_asn1_get_default()(br_ec_get_default(), &br_sha256_vtable, digest, sk, sig);
        uint32_t ok = sig_len > 0 &&
                      br_ecdsa_vrfy_asn1_get_default()(br_ec_get_default(), digest, sizeof(digest),
                                                       &mat->pubkey.key.ec, sig, sig_len) == 1;
        if (!ok) {
            tools_loge("ECDSA BootSignature signing/verification failed\n");
            free(sig);
            free(auth_attrs.data);
            return -1;
        }
        alg_id = alg_ecdsa_sha256;
        alg_id_len = sizeof(alg_ecdsa_sha256);
    }

    /* 4. Assemble outer AndroidVerifiedBootSignature SEQUENCE */
    static const uint8_t format_ver_1[] = { 0x02, 0x01, 0x01 };
    size_t sig_tlv_len = 1u + der_len_size(sig_len) + sig_len;
    size_t body_len = sizeof(format_ver_1) + mat->cert_der_len + alg_id_len + auth_attrs.len + sig_tlv_len;

    bs_vec_t out = { 0 };
    der_put_tlv_hdr(&out, 0x30, body_len);
    bs_vec_append(&out, format_ver_1, sizeof(format_ver_1));
    bs_vec_append(&out, mat->cert_der, mat->cert_der_len);
    bs_vec_append(&out, alg_id, alg_id_len);
    bs_vec_append(&out, auth_attrs.data, auth_attrs.len);
    der_put_tlv_hdr(&out, 0x04, sig_len);
    bs_vec_append(&out, sig, sig_len);

    free(sig);
    free(auth_attrs.data);

    if (out.oom) {
        free(out.data);
        return -1;
    }

    *out_der = out.data;
    *out_der_len = out.len;
    return 0;
}
