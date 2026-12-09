/* SPDX-License-Identifier: GPL-2.0-or-later */
/*
 * Copyright (C) 2026 KernelPatch Contributors.
 */

#if !defined(_WIN32) && !defined(_FILE_OFFSET_BITS)
#define _FILE_OFFSET_BITS 64
#endif
#if !defined(_WIN32) && !defined(_POSIX_C_SOURCE)
#define _POSIX_C_SOURCE 200809L
#endif

#include "payload.h"
#include "common.h"
#include "http_range.h"
#include "lib/bz2/bzlib.h"
#include "lib/sha/sha256.h"
#include "lib/xz/xz.h"
#include "lib/zstd/zstd.h"

#include <ctype.h>
#include <errno.h>
#include <inttypes.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <time.h>

#ifdef _WIN32
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <direct.h>
#define strcasecmp _stricmp
#define strncasecmp _strnicmp
#define file_seek64(f, off, w) _fseeki64((f), (__int64)(off), (w))
#define file_tell64(f) ((int64_t)_ftelli64(f))
#define mkdir_p_one(p) _mkdir(p)
#else
#include <strings.h>
#define file_seek64(f, off, w) fseeko((f), (off_t)(off), (w))
#define file_tell64(f) ((int64_t)ftello(f))
#define mkdir_p_one(p) mkdir((p), 0755)
#endif

/* --- Payload / ZIP constants --- */

#define ZIP_EOCD_SIZE 22u
#define ZIP64_LOCATOR_SIZE 20u
#define ZIP64_EOCD_SIZE 56u
#define ZIP_CDFH_SIZE 46u
#define ZIP_LFH_SIZE 30u
#define ZIP_MAX_COMMENT 65535u
#define ZIP_STORED 0u
#define ZIP_MAX_CD_SIZE (128u * 1024u * 1024u)
#define PAYLOAD_MAX_MANIFEST_SIZE (128u * 1024u * 1024u)
#define PAYLOAD_BATCH_MAX_BYTES (8u * 1024u * 1024u)

enum install_op_type {
    OP_REPLACE = 0,
    OP_REPLACE_BZ = 1,
    OP_MOVE = 2,
    OP_BSDIFF = 3,
    OP_SOURCE_COPY = 4,
    OP_SOURCE_BSDIFF = 5,
    OP_ZERO = 6,
    OP_DISCARD = 7,
    OP_REPLACE_XZ = 8,
    OP_PUFFDIFF = 9,
    OP_BROTLI_BSDIFF = 10,
    OP_ZUCCHINI = 11,
    OP_LZ4DIFF_BSDIFF = 12,
    OP_LZ4DIFF_PUFFDIFF = 13,
    OP_ZSTD = 14,
};

/* --- Endian unaligned readers --- */

static inline uint16_t get_le16(const unsigned char *p)
{
    return (uint16_t)p[0] | ((uint16_t)p[1] << 8);
}

static inline uint32_t get_le32(const unsigned char *p)
{
    return (uint32_t)p[0] | ((uint32_t)p[1] << 8) | ((uint32_t)p[2] << 16) | ((uint32_t)p[3] << 24);
}

static inline uint64_t get_le64(const unsigned char *p)
{
    return (uint64_t)get_le32(p) | ((uint64_t)get_le32(p + 4) << 32);
}

static inline uint32_t get_be32(const unsigned char *p)
{
    return ((uint32_t)p[0] << 24) | ((uint32_t)p[1] << 16) | ((uint32_t)p[2] << 8) | (uint32_t)p[3];
}

static inline uint64_t get_be64(const unsigned char *p)
{
    return ((uint64_t)get_be32(p) << 32) | (uint64_t)get_be32(p + 4);
}

/* --- Seekable source reader (HTTP Range or local file) --- */

typedef struct {
    bool is_http;
    http_range_client_t *http;
    FILE *fp;
    uint64_t size;
} payload_reader_t;

static int reader_open(const payload_dump_opts_t *opts, payload_reader_t *r)
{
    memset(r, 0, sizeof(*r));
    if (strncasecmp(opts->source, "http://", 7) == 0 ||
        strncasecmp(opts->source, "https://", 8) == 0) {
        http_range_opts_t hopts;
        memset(&hopts, 0, sizeof(hopts));
        hopts.proxy_url = opts->proxy_url;
        hopts.ca_cert_path = opts->ca_cert_path;
        hopts.timeout_sec = opts->timeout_sec;
        hopts.insecure = opts->insecure;
        int hdr_cnt = opts->num_headers < HTTP_MAX_EXTRA_HEADERS ? opts->num_headers : HTTP_MAX_EXTRA_HEADERS;
        for (int i = 0; i < hdr_cnt; i++) {
            hopts.extra_headers[i] = opts->headers[i];
        }
        hopts.num_extra_headers = hdr_cnt;

        if (http_range_open(opts->source, &hopts, &r->http) != 0) return -1;
        r->is_http = true;
        r->size = http_range_size(r->http);
        return 0;
    }

    r->fp = fopen(opts->source, "rb");
    if (!r->fp) {
        tools_loge("open input failed: %s (%s)\n", opts->source, strerror(errno));
        return -1;
    }
    if (file_seek64(r->fp, 0, SEEK_END) != 0) {
        fclose(r->fp);
        r->fp = NULL;
        return -1;
    }
    int64_t sz = file_tell64(r->fp);
    if (sz <= 0) {
        fclose(r->fp);
        r->fp = NULL;
        tools_loge("empty or unreadable input file: %s\n", opts->source);
        return -1;
    }
    r->size = (uint64_t)sz;
    return 0;
}

static int reader_read(payload_reader_t *r, uint64_t offset, size_t size, void *buf)
{
    if (size == 0) return 0;
    if (offset >= r->size || size > r->size - offset) return -1;
    if (r->is_http) return http_range_read(r->http, offset, size, buf);

    if (file_seek64(r->fp, (int64_t)offset, SEEK_SET) != 0) return -1;
    size_t n = fread(buf, 1, size, r->fp);
    return n == size ? 0 : -1;
}

static void reader_close(payload_reader_t *r)
{
    if (r->is_http && r->http) http_range_close(r->http);
    if (r->fp) fclose(r->fp);
    memset(r, 0, sizeof(*r));
}

/* --- ZIP / ZIP64 stored entry locator --- */

static bool find_eocd_in_buf(const unsigned char *buf, size_t len, uint64_t buf_start_off,
                             uint64_t total_size, size_t *out_pos_in_buf, uint64_t *out_eocd_off)
{
    if (len < ZIP_EOCD_SIZE) return false;
    for (size_t pos = len - ZIP_EOCD_SIZE + 1; pos > 0; pos--) {
        size_t i = pos - 1;
        if (buf[i] == 'P' && buf[i + 1] == 'K' && buf[i + 2] == 5 && buf[i + 3] == 6) {
            uint16_t clen = get_le16(buf + i + 20);
            if (buf_start_off + (uint64_t)i + ZIP_EOCD_SIZE + clen == total_size) {
                *out_pos_in_buf = i;
                *out_eocd_off = buf_start_off + (uint64_t)i;
                return true;
            }
        }
    }
    return false;
}

static int locate_zip_entry(payload_reader_t *r, const char *target_name,
                            uint64_t *out_data_off, uint64_t *out_data_size)
{
    if (r->size < ZIP_EOCD_SIZE) return -1;

    /* Fast probe: last 4 KiB covers EOCD + typical OTA comments in one network read */
    size_t tail_sz = (size_t)(r->size < 4096u ? r->size : 4096u);
    uint64_t tail_off = r->size - (uint64_t)tail_sz;
    unsigned char *tail = (unsigned char *)malloc(ZIP_MAX_COMMENT + ZIP_EOCD_SIZE);
    if (!tail) return -1;

    size_t eocd_buf_pos = 0;
    uint64_t eocd_off = 0;
    bool found_eocd = false;

    if (reader_read(r, tail_off, tail_sz, tail) == 0) {
        found_eocd = find_eocd_in_buf(tail, tail_sz, tail_off, r->size, &eocd_buf_pos, &eocd_off);
    }
    if (!found_eocd && r->size > tail_sz) {
        size_t full_tail = (size_t)(r->size < (ZIP_MAX_COMMENT + ZIP_EOCD_SIZE)
                                        ? r->size
                                        : (ZIP_MAX_COMMENT + ZIP_EOCD_SIZE));
        uint64_t full_off = r->size - (uint64_t)full_tail;
        if (reader_read(r, full_off, full_tail, tail) == 0) {
            found_eocd = find_eocd_in_buf(tail, full_tail, full_off, r->size, &eocd_buf_pos, &eocd_off);
        }
    }
    if (!found_eocd) {
        free(tail);
        return -1;
    }

    uint64_t cd_num = get_le16(tail + eocd_buf_pos + 10);
    uint64_t cd_sz = get_le32(tail + eocd_buf_pos + 12);
    uint64_t cd_off = get_le32(tail + eocd_buf_pos + 16);
    free(tail);

    bool is_zip64 = (cd_num == 0xffffu || cd_sz == 0xffffffffu || cd_off == 0xffffffffu);
    if (is_zip64) {
        if (eocd_off < ZIP64_LOCATOR_SIZE) return -1;
        unsigned char loc[ZIP64_LOCATOR_SIZE];
        if (reader_read(r, eocd_off - ZIP64_LOCATOR_SIZE, ZIP64_LOCATOR_SIZE, loc) != 0) return -1;
        if (memcmp(loc, "PK\x06\x07", 4) != 0) return -1;
        uint64_t eocd64_off = get_le64(loc + 8);

        unsigned char e64[ZIP64_EOCD_SIZE];
        if (reader_read(r, eocd64_off, ZIP64_EOCD_SIZE, e64) != 0) return -1;
        if (memcmp(e64, "PK\x06\x06", 4) != 0) return -1;
        cd_num = get_le64(e64 + 32);
        cd_sz = get_le64(e64 + 40);
        cd_off = get_le64(e64 + 48);
    }

    if (cd_sz == 0 || cd_sz > ZIP_MAX_CD_SIZE || cd_off >= r->size || cd_sz > r->size - cd_off) {
        tools_loge("invalid ZIP central directory (off=%" PRIu64 ", size=%" PRIu64 ")\n", cd_off, cd_sz);
        return -1;
    }

    unsigned char *cd = (unsigned char *)malloc((size_t)cd_sz);
    if (!cd) return -1;
    if (reader_read(r, cd_off, (size_t)cd_sz, cd) != 0) {
        free(cd);
        return -1;
    }

    size_t target_len = strlen(target_name);
    size_t p = 0;
    uint64_t lfh_off = UINT64_MAX;
    uint64_t entry_size = 0;
    uint16_t method = 0;

    for (uint64_t i = 0; i < cd_num && p + ZIP_CDFH_SIZE <= cd_sz; i++) {
        if (memcmp(cd + p, "PK\x01\x02", 4) != 0) {
            tools_loge("corrupt ZIP central directory header at offset %zu\n", p);
            free(cd);
            return -1;
        }
        uint16_t fn_len = get_le16(cd + p + 28);
        uint16_t ex_len = get_le16(cd + p + 30);
        uint16_t cm_len = get_le16(cd + p + 32);
        size_t ent_sz = ZIP_CDFH_SIZE + fn_len + ex_len + cm_len;
        if (p + ent_sz > cd_sz) break;

        if (fn_len == target_len && memcmp(cd + p + ZIP_CDFH_SIZE, target_name, target_len) == 0) {
            method = get_le16(cd + p + 10);
            uint64_t comp_sz = get_le32(cd + p + 20);
            uint64_t uncomp_sz = get_le32(cd + p + 24);
            uint32_t disk_no = get_le16(cd + p + 34);
            lfh_off = get_le32(cd + p + 42);

            size_t ep = p + ZIP_CDFH_SIZE + fn_len;
            size_t ee = ep + ex_len;
            while (ep + 4 <= ee) {
                uint16_t hid = get_le16(cd + ep);
                uint16_t hsz = get_le16(cd + ep + 2);
                if (ep + 4 + hsz > ee) break;
                if (hid == 0x0001u) {
                    const unsigned char *ex = cd + ep + 4;
                    size_t ex_pos = 0;
                    if (uncomp_sz == 0xffffffffu && ex_pos + 8 <= hsz) {
                        uncomp_sz = get_le64(ex + ex_pos);
                        ex_pos += 8;
                    }
                    if (comp_sz == 0xffffffffu && ex_pos + 8 <= hsz) {
                        comp_sz = get_le64(ex + ex_pos);
                        ex_pos += 8;
                    }
                    if (lfh_off == 0xffffffffu && ex_pos + 8 <= hsz) {
                        lfh_off = get_le64(ex + ex_pos);
                        ex_pos += 8;
                    }
                    if (disk_no == 0xffffu && ex_pos + 4 <= hsz) {
                        ex_pos += 4;
                    }
                }
                ep += 4 + hsz;
            }
            entry_size = uncomp_sz;
            break;
        }
        p += ent_sz;
    }
    free(cd);

    if (lfh_off == UINT64_MAX) {
        tools_loge("entry not found in ZIP: %s\n", target_name);
        return -1;
    }
    if (method != ZIP_STORED) {
        tools_loge("entry %s is compressed (method=%u); only STORED entries support range seek\n",
                   target_name, method);
        return -1;
    }

    unsigned char lfh[ZIP_LFH_SIZE];
    if (reader_read(r, lfh_off, ZIP_LFH_SIZE, lfh) != 0 || memcmp(lfh, "PK\x03\x04", 4) != 0) {
        tools_loge("invalid local file header for %s at %" PRIu64 "\n", target_name, lfh_off);
        return -1;
    }
    uint16_t lfh_fn_len = get_le16(lfh + 26);
    uint16_t lfh_ex_len = get_le16(lfh + 28);
    *out_data_off = lfh_off + ZIP_LFH_SIZE + lfh_fn_len + lfh_ex_len;
    *out_data_size = entry_size;
    return 0;
}

/* --- Minimal Protobuf wire decoder for update_metadata.proto --- */

typedef struct {
    uint64_t start_block;
    uint64_t num_blocks;
} extent_t;

typedef struct {
    uint32_t type;
    uint64_t data_offset;
    uint64_t data_length;
    bool has_sha256;
    uint8_t data_sha256[SHA256_BLOCK_SIZE];
    extent_t *extents;
    size_t num_extents;
    size_t cap_extents;
    uint64_t total_dst_blocks;
} install_op_t;

typedef struct {
    char *name;
    uint64_t new_size;
    bool has_new_hash;
    uint8_t new_hash[SHA256_BLOCK_SIZE];
    install_op_t *ops;
    size_t num_ops;
    size_t cap_ops;
} partition_t;

typedef struct {
    uint32_t block_size;
    uint32_t minor_version;
    char *security_patch_level;
    partition_t *partitions;
    size_t num_partitions;
    size_t cap_partitions;
} manifest_t;

typedef struct {
    const unsigned char *p;
    const unsigned char *end;
} pb_slice_t;

static int pb_read_varint(pb_slice_t *s, uint64_t *out)
{
    uint64_t v = 0;
    int shift = 0;
    while (s->p < s->end) {
        uint8_t b = *s->p++;
        if (shift >= 64) return -1;
        v |= (uint64_t)(b & 0x7fu) << shift;
        if ((b & 0x80u) == 0) {
            *out = v;
            return 0;
        }
        shift += 7;
    }
    return -1;
}

static int pb_read_len_slice(pb_slice_t *s, pb_slice_t *sub)
{
    uint64_t len = 0;
    if (pb_read_varint(s, &len) != 0 || len > (uint64_t)(s->end - s->p)) return -1;
    sub->p = s->p;
    sub->end = s->p + len;
    s->p += len;
    return 0;
}

static int pb_skip_field(pb_slice_t *s, uint32_t wire_type)
{
    uint64_t tmp = 0;
    pb_slice_t dummy;
    switch (wire_type) {
    case 0:
        return pb_read_varint(s, &tmp);
    case 1:
        if (s->end - s->p < 8) return -1;
        s->p += 8;
        return 0;
    case 2:
        return pb_read_len_slice(s, &dummy);
    case 5:
        if (s->end - s->p < 4) return -1;
        s->p += 4;
        return 0;
    default:
        return -1;
    }
}

static char *pb_dup_string(pb_slice_t sub)
{
    size_t len = (size_t)(sub.end - sub.p);
    char *str = (char *)malloc(len + 1);
    if (!str) return NULL;
    memcpy(str, sub.p, len);
    str[len] = '\0';
    return str;
}

static int parse_extent(pb_slice_t s, extent_t *ext)
{
    memset(ext, 0, sizeof(*ext));
    while (s.p < s.end) {
        uint64_t tag = 0;
        if (pb_read_varint(&s, &tag) != 0) return -1;
        uint32_t field = (uint32_t)(tag >> 3);
        uint32_t wtype = (uint32_t)(tag & 7u);
        if (field == 1 && wtype == 0) {
            if (pb_read_varint(&s, &ext->start_block) != 0) return -1;
        } else if (field == 2 && wtype == 0) {
            if (pb_read_varint(&s, &ext->num_blocks) != 0) return -1;
        } else {
            if (pb_skip_field(&s, wtype) != 0) return -1;
        }
    }
    return 0;
}

static int parse_install_op(pb_slice_t s, install_op_t *op)
{
    memset(op, 0, sizeof(*op));
    while (s.p < s.end) {
        uint64_t tag = 0;
        if (pb_read_varint(&s, &tag) != 0) return -1;
        uint32_t field = (uint32_t)(tag >> 3);
        uint32_t wtype = (uint32_t)(tag & 7u);
        if (field == 1 && wtype == 0) {
            uint64_t v = 0;
            if (pb_read_varint(&s, &v) != 0) return -1;
            op->type = (uint32_t)v;
        } else if (field == 2 && wtype == 0) {
            if (pb_read_varint(&s, &op->data_offset) != 0) return -1;
        } else if (field == 3 && wtype == 0) {
            if (pb_read_varint(&s, &op->data_length) != 0) return -1;
        } else if (field == 6 && wtype == 2) {
            pb_slice_t sub;
            extent_t ext;
            if (pb_read_len_slice(&s, &sub) != 0 || parse_extent(sub, &ext) != 0) return -1;
            if (op->num_extents == op->cap_extents) {
                size_t ncap = op->cap_extents ? op->cap_extents * 2 : 4;
                extent_t *arr = (extent_t *)realloc(op->extents, ncap * sizeof(*arr));
                if (!arr) return -1;
                op->extents = arr;
                op->cap_extents = ncap;
            }
            op->extents[op->num_extents++] = ext;
            if (ext.num_blocks > UINT64_MAX - op->total_dst_blocks) return -1;
            op->total_dst_blocks += ext.num_blocks;
        } else if (field == 8 && wtype == 2) {
            pb_slice_t sub;
            if (pb_read_len_slice(&s, &sub) != 0) return -1;
            if ((size_t)(sub.end - sub.p) == SHA256_BLOCK_SIZE) {
                memcpy(op->data_sha256, sub.p, SHA256_BLOCK_SIZE);
                op->has_sha256 = true;
            }
        } else {
            if (pb_skip_field(&s, wtype) != 0) return -1;
        }
    }
    return 0;
}

static int parse_partition_info(pb_slice_t s, uint64_t *out_size, uint8_t out_hash[SHA256_BLOCK_SIZE],
                                bool *out_has_hash)
{
    while (s.p < s.end) {
        uint64_t tag = 0;
        if (pb_read_varint(&s, &tag) != 0) return -1;
        uint32_t field = (uint32_t)(tag >> 3);
        uint32_t wtype = (uint32_t)(tag & 7u);
        if (field == 1 && wtype == 0) {
            if (pb_read_varint(&s, out_size) != 0) return -1;
        } else if (field == 2 && wtype == 2) {
            pb_slice_t sub;
            if (pb_read_len_slice(&s, &sub) != 0) return -1;
            if ((size_t)(sub.end - sub.p) == SHA256_BLOCK_SIZE) {
                memcpy(out_hash, sub.p, SHA256_BLOCK_SIZE);
                *out_has_hash = true;
            }
        } else {
            if (pb_skip_field(&s, wtype) != 0) return -1;
        }
    }
    return 0;
}

static int parse_partition_update(pb_slice_t s, partition_t *part)
{
    memset(part, 0, sizeof(*part));
    while (s.p < s.end) {
        uint64_t tag = 0;
        if (pb_read_varint(&s, &tag) != 0) return -1;
        uint32_t field = (uint32_t)(tag >> 3);
        uint32_t wtype = (uint32_t)(tag & 7u);
        if (field == 1 && wtype == 2) {
            pb_slice_t sub;
            if (pb_read_len_slice(&s, &sub) != 0) return -1;
            free(part->name);
            part->name = pb_dup_string(sub);
            if (!part->name) return -1;
        } else if (field == 7 && wtype == 2) {
            pb_slice_t sub;
            if (pb_read_len_slice(&s, &sub) != 0) return -1;
            if (parse_partition_info(sub, &part->new_size, part->new_hash, &part->has_new_hash) != 0) return -1;
        } else if (field == 8 && wtype == 2) {
            pb_slice_t sub;
            if (pb_read_len_slice(&s, &sub) != 0) return -1;
            if (part->num_ops == part->cap_ops) {
                size_t ncap = part->cap_ops ? part->cap_ops * 2 : 16;
                install_op_t *arr = (install_op_t *)realloc(part->ops, ncap * sizeof(*arr));
                if (!arr) return -1;
                part->ops = arr;
                part->cap_ops = ncap;
            }
            if (parse_install_op(sub, &part->ops[part->num_ops]) != 0) {
                free(part->ops[part->num_ops].extents);
                part->ops[part->num_ops].extents = NULL;
                return -1;
            }
            part->num_ops++;
        } else {
            if (pb_skip_field(&s, wtype) != 0) return -1;
        }
    }
    return part->name ? 0 : -1;
}

static void free_manifest(manifest_t *m)
{
    if (!m) return;
    for (size_t i = 0; i < m->num_partitions; i++) {
        partition_t *pt = &m->partitions[i];
        free(pt->name);
        for (size_t j = 0; j < pt->num_ops; j++) {
            free(pt->ops[j].extents);
        }
        free(pt->ops);
    }
    free(m->partitions);
    free(m->security_patch_level);
    memset(m, 0, sizeof(*m));
}

static int parse_manifest(const unsigned char *buf, size_t len, manifest_t *m)
{
    memset(m, 0, sizeof(*m));
    m->block_size = 4096;

    pb_slice_t s = { buf, buf + len };
    while (s.p < s.end) {
        uint64_t tag = 0;
        if (pb_read_varint(&s, &tag) != 0) goto fail;
        uint32_t field = (uint32_t)(tag >> 3);
        uint32_t wtype = (uint32_t)(tag & 7u);
        if (field == 3 && wtype == 0) {
            uint64_t v = 0;
            if (pb_read_varint(&s, &v) != 0) goto fail;
            m->block_size = (uint32_t)v;
        } else if (field == 12 && wtype == 0) {
            uint64_t v = 0;
            if (pb_read_varint(&s, &v) != 0) goto fail;
            m->minor_version = (uint32_t)v;
        } else if (field == 13 && wtype == 2) {
            pb_slice_t sub;
            if (pb_read_len_slice(&s, &sub) != 0) goto fail;
            if (m->num_partitions == m->cap_partitions) {
                size_t ncap = m->cap_partitions ? m->cap_partitions * 2 : 32;
                partition_t *arr = (partition_t *)realloc(m->partitions, ncap * sizeof(*arr));
                if (!arr) goto fail;
                m->partitions = arr;
                m->cap_partitions = ncap;
            }
            if (parse_partition_update(sub, &m->partitions[m->num_partitions]) != 0) {
                partition_t *pt = &m->partitions[m->num_partitions];
                free(pt->name);
                for (size_t j = 0; j < pt->num_ops; j++) free(pt->ops[j].extents);
                free(pt->ops);
                memset(pt, 0, sizeof(*pt));
                goto fail;
            }
            m->num_partitions++;
        } else if (field == 18 && wtype == 2) {
            pb_slice_t sub;
            if (pb_read_len_slice(&s, &sub) != 0) goto fail;
            free(m->security_patch_level);
            m->security_patch_level = pb_dup_string(sub);
        } else {
            if (pb_skip_field(&s, wtype) != 0) goto fail;
        }
    }
    if (m->block_size == 0 || m->block_size > 64u * 1024u * 1024u) goto fail;
    return 0;

fail:
    free_manifest(m);
    return -1;
}

/* --- Decompression & output writing --- */

static int decompress_xz_exact(const unsigned char *in, size_t in_len, unsigned char *out, size_t out_len)
{
    xz_crc32_init();
    struct xz_dec *dec = xz_dec_init(XZ_SINGLE, 0);
    if (!dec) return -1;

    struct xz_buf b = {
        .in = in,
        .in_pos = 0,
        .in_size = in_len,
        .out = out,
        .out_pos = 0,
        .out_size = out_len,
    };
    enum xz_ret ret = xz_dec_run(dec, &b);
    xz_dec_end(dec);
    if (ret != XZ_STREAM_END || b.out_pos != out_len) {
        tools_loge("XZ decompression failed (ret=%d, got=%zu, expected=%zu)\n", ret, b.out_pos, out_len);
        return -1;
    }
    return 0;
}

static int decompress_bz2_exact(const unsigned char *in, size_t in_len, unsigned char *out, size_t out_len)
{
    unsigned int dst_len = (unsigned int)out_len;
    if ((size_t)dst_len != out_len || in_len > UINT32_MAX) return -1;
    int ret = BZ2_bzBuffToBuffDecompress((char *)out, &dst_len, (char *)in, (unsigned int)in_len, 0, 0);
    if (ret != BZ_OK || (size_t)dst_len != out_len) {
        tools_loge("BZ2 decompression failed (ret=%d, got=%u, expected=%zu)\n", ret, dst_len, out_len);
        return -1;
    }
    return 0;
}

static int decompress_zstd_exact(const unsigned char *in, size_t in_len, unsigned char *out, size_t out_len)
{
    size_t got = ZSTD_decompress(out, out_len, in, in_len);
    if (ZSTD_isError(got) || got != out_len) {
        tools_loge("ZSTD decompression failed (%s, got=%zu, expected=%zu)\n",
                   ZSTD_isError(got) ? ZSTD_getErrorName(got) : "size mismatch", got, out_len);
        return -1;
    }
    return 0;
}

static int write_extents(FILE *fout, const install_op_t *op, uint32_t block_size,
                         const unsigned char *data, size_t data_len)
{
    size_t off = 0;
    for (size_t i = 0; i < op->num_extents; i++) {
        if (op->extents[i].num_blocks > UINT64_MAX / (uint64_t)block_size) return -1;
        if (op->extents[i].start_block > (uint64_t)INT64_MAX / (uint64_t)block_size) return -1;
        uint64_t ext_bytes = op->extents[i].num_blocks * (uint64_t)block_size;
        uint64_t file_off = op->extents[i].start_block * (uint64_t)block_size;
        if (ext_bytes > data_len - off) return -1;
        if (file_seek64(fout, (int64_t)file_off, SEEK_SET) != 0) return -1;
        if (fwrite(data + off, 1, (size_t)ext_bytes, fout) != (size_t)ext_bytes) return -1;
        off += (size_t)ext_bytes;
    }
    return off == data_len ? 0 : -1;
}

static int verify_op_sha256(const install_op_t *op, const unsigned char *blob)
{
    if (!op->has_sha256) return 0;
    SHA256_CTX ctx;
    uint8_t digest[SHA256_BLOCK_SIZE];
    sha256_init(&ctx);
    sha256_update(&ctx, blob, (size_t)op->data_length);
    sha256_final(&ctx, digest);
    if (memcmp(digest, op->data_sha256, SHA256_BLOCK_SIZE) != 0) {
        tools_loge("operation data SHA-256 mismatch at offset %" PRIu64 "\n", op->data_offset);
        return -1;
    }
    return 0;
}

static int apply_op(FILE *fout, uint32_t block_size, const install_op_t *op, const unsigned char *blob)
{
    if (op->total_dst_blocks == 0) return 0;
    if (block_size == 0 || op->total_dst_blocks > (256u * 1024u * 1024u) / (uint64_t)block_size) {
        tools_loge("operation output size too large: %" PRIu64 " blocks (block_size=%u)\n",
                   op->total_dst_blocks, block_size);
        return -1;
    }
    size_t dst_bytes = (size_t)(op->total_dst_blocks * (uint64_t)block_size);

    if (op->type == OP_REPLACE) {
        if (op->data_length > dst_bytes) return -1;
        if (op->data_length == dst_bytes) {
            return write_extents(fout, op, block_size, blob, dst_bytes);
        }
        unsigned char *padded = (unsigned char *)calloc(1, dst_bytes);
        if (!padded) return -1;
        memcpy(padded, blob, (size_t)op->data_length);
        int rc = write_extents(fout, op, block_size, padded, dst_bytes);
        free(padded);
        return rc;
    }

    unsigned char *out = (unsigned char *)calloc(1, dst_bytes);
    if (!out) return -1;
    int rc = 0;

    switch (op->type) {
    case OP_REPLACE_XZ:
        rc = decompress_xz_exact(blob, (size_t)op->data_length, out, dst_bytes);
        break;
    case OP_REPLACE_BZ:
        rc = decompress_bz2_exact(blob, (size_t)op->data_length, out, dst_bytes);
        break;
    case OP_ZSTD:
        rc = decompress_zstd_exact(blob, (size_t)op->data_length, out, dst_bytes);
        break;
    case OP_ZERO:
    case OP_DISCARD:
        rc = 0;
        break;
    default:
        tools_loge("unsupported payload operation type=%u (differential OTA requires --diff?)\n", op->type);
        rc = -1;
        break;
    }

    if (rc == 0) rc = write_extents(fout, op, block_size, out, dst_bytes);
    free(out);
    return rc;
}

static int verify_partition_file_sha256(const char *path, const partition_t *part)
{
    if (!part->has_new_hash || part->new_size == 0) return 0;

    FILE *fp = fopen(path, "rb");
    if (!fp) return -1;

    unsigned char buf[65536];
    SHA256_CTX ctx;
    sha256_init(&ctx);
    uint64_t rem = part->new_size;
    while (rem > 0) {
        size_t chunk = rem < sizeof(buf) ? (size_t)rem : sizeof(buf);
        size_t n = fread(buf, 1, chunk, fp);
        if (n != chunk) {
            fclose(fp);
            return -1;
        }
        sha256_update(&ctx, buf, n);
        rem -= n;
    }
    fclose(fp);

    uint8_t digest[SHA256_BLOCK_SIZE];
    sha256_final(&ctx, digest);
    if (memcmp(digest, part->new_hash, SHA256_BLOCK_SIZE) != 0) {
        tools_loge("partition %s final SHA-256 mismatch!\n", part->name);
        return -1;
    }
    return 0;
}

static bool op_uses_blob(const install_op_t *op)
{
    return op->data_length > 0 && op->type != OP_ZERO && op->type != OP_DISCARD;
}

typedef struct {
    const char *part_name;
    size_t done_ops;
    size_t total_ops;
    uint64_t done_bytes;
    uint64_t total_bytes;
    uint64_t start_ms;
    uint64_t last_print_ms;
} extract_progress_t;

static uint64_t monotonic_ms(void)
{
#ifdef _WIN32
    return (uint64_t)GetTickCount64();
#else
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (uint64_t)ts.tv_sec * 1000ull + (uint64_t)(ts.tv_nsec / 1000000L);
#endif
}

static void print_extract_progress(const extract_progress_t *p, uint64_t now_ms)
{
    if (!log_enable) return;
    uint64_t elapsed_ms = now_ms > p->start_ms ? (now_ms - p->start_ms) : 1;
    double done_mib = (double)p->done_bytes / (1024.0 * 1024.0);
    double total_mib = (double)p->total_bytes / (1024.0 * 1024.0);
    double pct = p->total_bytes ? (100.0 * (double)p->done_bytes / (double)p->total_bytes) : 100.0;
    double speed_mibs = ((double)p->done_bytes / (1024.0 * 1024.0)) / ((double)elapsed_ms / 1000.0);
    fprintf(stdout, "\r[+] %s: %.2f/%.2f MiB (%.1f%%, %.2f MiB/s) [%zu/%zu ops]   ",
            p->part_name, done_mib, total_mib, pct, speed_mibs, p->done_ops, p->total_ops);
    fflush(stdout);
}

static void on_http_progress(size_t bytes_delta, void *ctx)
{
    extract_progress_t *p = (extract_progress_t *)ctx;
    p->done_bytes += bytes_delta;
    uint64_t now_ms = monotonic_ms();
    if (now_ms - p->last_print_ms >= 1000) {
        p->last_print_ms = now_ms;
        print_extract_progress(p, now_ms);
    }
}

static int extract_partition(payload_reader_t *r, uint64_t payload_base, uint64_t payload_sz,
                             uint64_t data_offset, uint32_t block_size, const partition_t *part,
                             const char *out_file, bool verify_hash)
{
    FILE *fout = fopen(out_file, "wb");
    if (!fout) {
        tools_loge("failed to create output file %s (%s)\n", out_file, strerror(errno));
        return -1;
    }

    uint64_t total_blob_bytes = 0;
    for (size_t idx = 0; idx < part->num_ops; idx++) {
        if (op_uses_blob(&part->ops[idx])) total_blob_bytes += part->ops[idx].data_length;
    }

    tools_logi("extracting %s (%zu ops, %" PRIu64 " bytes, download %.2f MiB) -> %s\n",
               part->name, part->num_ops, part->new_size,
               (double)total_blob_bytes / (1024.0 * 1024.0), out_file);

    uint64_t start_ms = monotonic_ms();
    extract_progress_t prog = {
        .part_name = part->name,
        .done_ops = 0,
        .total_ops = part->num_ops,
        .done_bytes = 0,
        .total_bytes = total_blob_bytes,
        .start_ms = start_ms,
        .last_print_ms = start_ms,
    };
    if (r->is_http && r->http) http_range_set_progress_cb(r->http, on_http_progress, &prog);

    unsigned char *batch_buf = NULL;
    size_t batch_cap = 0;
    size_t i = 0;
    int rc = 0;

    while (i < part->num_ops) {
        const install_op_t *first = &part->ops[i];
        if (!op_uses_blob(first)) {
            if (apply_op(fout, block_size, first, NULL) != 0) {
                rc = -1;
                break;
            }
            i++;
            prog.done_ops = i;
            continue;
        }

        /* Coalesce contiguous operations into one multi-MB Range read to cut TLS/HTTP round-trips */
        if (first->data_length > 256u * 1024u * 1024u ||
            first->data_offset > payload_sz - data_offset ||
            first->data_length > payload_sz - data_offset - first->data_offset) {
            tools_loge("\noperation blob out of payload bounds (off=%" PRIu64 ", len=%" PRIu64 ")\n",
                       first->data_offset, first->data_length);
            rc = -1;
            break;
        }
        uint64_t batch_start = first->data_offset;
        uint64_t batch_end = first->data_offset + first->data_length;
        size_t j = i + 1;
        while (j < part->num_ops) {
            const install_op_t *next = &part->ops[j];
            if (!op_uses_blob(next)) break;
            if (next->data_offset != batch_end) break;
            if (next->data_length > PAYLOAD_BATCH_MAX_BYTES ||
                (batch_end - batch_start) > PAYLOAD_BATCH_MAX_BYTES - next->data_length) break;
            if (next->data_length > payload_sz - data_offset - batch_end) break;
            batch_end += next->data_length;
            j++;
        }

        size_t batch_len = (size_t)(batch_end - batch_start);
        if (batch_len > batch_cap) {
            unsigned char *nb = (unsigned char *)realloc(batch_buf, batch_len);
            if (!nb) {
                rc = -1;
                break;
            }
            batch_buf = nb;
            batch_cap = batch_len;
        }

        uint64_t bytes_before = prog.done_bytes;
        if (reader_read(r, payload_base + data_offset + batch_start, batch_len, batch_buf) != 0) {
            tools_loge("\nfailed reading payload data at %" PRIu64 " (+%zu)\n",
                       payload_base + data_offset + batch_start, batch_len);
            rc = -1;
            break;
        }
        /* For local files (no HTTP callback), account batch bytes here; for HTTP keep exact */
        if (!r->is_http) prog.done_bytes = bytes_before + batch_len;

        for (size_t k = i; k < j; k++) {
            const install_op_t *op = &part->ops[k];
            const unsigned char *blob = batch_buf + (size_t)(op->data_offset - batch_start);
            if (verify_op_sha256(op, blob) != 0 || apply_op(fout, block_size, op, blob) != 0) {
                rc = -1;
                break;
            }
        }
        if (rc != 0) break;

        i = j;
        prog.done_ops = i;
        uint64_t now_ms = monotonic_ms();
        if (now_ms - prog.last_print_ms >= 1000 || i == part->num_ops) {
            prog.last_print_ms = now_ms;
            print_extract_progress(&prog, now_ms);
        }
    }

    if (r->is_http && r->http) http_range_set_progress_cb(r->http, NULL, NULL);
    if (log_enable && part->num_ops > 0) fprintf(stdout, "\n");
    free(batch_buf);
    fclose(fout);

    if (rc == 0 && verify_hash) {
        if (verify_partition_file_sha256(out_file, part) != 0) return -1;
        tools_logi("%s SHA-256 verified OK\n", part->name);
    }
    return rc;
}

/* --- Path & selection helpers --- */

static bool is_safe_partition_name(const char *name)
{
    if (!name || !name[0] || strcmp(name, ".") == 0 || strcmp(name, "..") == 0) return false;
    for (const unsigned char *p = (const unsigned char *)name; *p; p++) {
        if (*p == '/' || *p == '\\' || *p < 0x20 || *p == 0x7f) return false;
    }
    return true;
}

static int ensure_dir_exists(const char *path)
{
    if (!path || !path[0]) return 0;
    struct stat st;
    if (stat(path, &st) == 0) return S_ISDIR(st.st_mode) ? 0 : -1;

    char tmp[1024];
    int n = snprintf(tmp, sizeof(tmp), "%s", path);
    if (n <= 0 || (size_t)n >= sizeof(tmp)) return -1;
    size_t len = strlen(tmp);
    for (size_t i = 1; i < len; i++) {
        if (tmp[i] == '/' || tmp[i] == '\\') {
            char saved = tmp[i];
            tmp[i] = '\0';
            if (mkdir_p_one(tmp) != 0 && errno != EEXIST) return -1;
            tmp[i] = saved;
        }
    }
    if (mkdir_p_one(tmp) != 0 && errno != EEXIST) return -1;
    return 0;
}

static bool is_existing_dir(const char *path)
{
    struct stat st;
    return path && path[0] && stat(path, &st) == 0 && S_ISDIR(st.st_mode);
}

static void format_hex(const uint8_t *bytes, size_t len, char *out)
{
    static const char hex[] = "0123456789abcdef";
    for (size_t i = 0; i < len; i++) {
        out[i * 2] = hex[(bytes[i] >> 4) & 0xf];
        out[i * 2 + 1] = hex[bytes[i] & 0xf];
    }
    out[len * 2] = '\0';
}

static void print_partitions_table(const manifest_t *m)
{
    tools_logi("Total %zu partitions (block_size=%u, minor=%u%s%s):\n",
               m->num_partitions, m->block_size, m->minor_version,
               m->security_patch_level ? ", spl=" : "",
               m->security_patch_level ? m->security_patch_level : "");
    for (size_t i = 0; i < m->num_partitions; i++) {
        const partition_t *pt = &m->partitions[i];
        char hex[SHA256_BLOCK_SIZE * 2 + 1] = "-";
        if (pt->has_new_hash) format_hex(pt->new_hash, SHA256_BLOCK_SIZE, hex);
        double mb = (double)pt->new_size / (1024.0 * 1024.0);
        fprintf(stdout, "  %-20s %10" PRIu64 " bytes (%6.2f MiB, %4zu ops) sha256=%s\n",
                pt->name, pt->new_size, mb, pt->num_ops, hex);
    }
}

static int select_partitions(const manifest_t *m, const char *spec, const partition_t ***out_list,
                             size_t *out_count)
{
    const char *effective = (spec && spec[0]) ? spec : "boot";
    if (strcmp(effective, "all") == 0) {
        const partition_t **arr = (const partition_t **)malloc(m->num_partitions * sizeof(*arr));
        if (!arr) return -1;
        for (size_t i = 0; i < m->num_partitions; i++) arr[i] = &m->partitions[i];
        *out_list = arr;
        *out_count = m->num_partitions;
        return 0;
    }

    char *copy = strdup(effective);
    if (!copy) return -1;

    size_t cap = 8, cnt = 0;
    const partition_t **arr = (const partition_t **)malloc(cap * sizeof(*arr));
    if (!arr) {
        free(copy);
        return -1;
    }

    char *tok = copy;
    while (tok && *tok) {
        char *comma = strchr(tok, ',');
        if (comma) *comma = '\0';
        while (*tok && isspace((unsigned char)*tok)) tok++;
        size_t tlen = strlen(tok);
        while (tlen > 0 && isspace((unsigned char)tok[tlen - 1])) tok[--tlen] = '\0';

        if (tlen > 0) {
            const partition_t *match = NULL;
            for (size_t i = 0; i < m->num_partitions; i++) {
                if (strcmp(m->partitions[i].name, tok) == 0) {
                    match = &m->partitions[i];
                    break;
                }
            }
            if (!match) {
                tools_loge("partition '%s' not found in payload manifest\n", tok);
                free(arr);
                free(copy);
                return -1;
            }
            if (cnt == cap) {
                cap *= 2;
                const partition_t **narr = (const partition_t **)realloc(arr, cap * sizeof(*arr));
                if (!narr) {
                    free(arr);
                    free(copy);
                    return -1;
                }
                arr = narr;
            }
            arr[cnt++] = match;
        }
        tok = comma ? comma + 1 : NULL;
    }

    free(copy);
    if (cnt == 0) {
        free(arr);
        return -1;
    }
    *out_list = arr;
    *out_count = cnt;
    return 0;
}

/* --- Public entry --- */

int payload_dump(const payload_dump_opts_t *opts)
{
    if (!opts || !opts->source || !opts->source[0]) {
        tools_loge("missing OTA URL or file path\n");
        return -1;
    }

    payload_reader_t reader;
    if (reader_open(opts, &reader) != 0) return -1;

    uint64_t payload_base = 0;
    uint64_t payload_sz = reader.size;
    unsigned char magic[4] = { 0 };
    if (reader_read(&reader, 0, 4, magic) != 0) {
        reader_close(&reader);
        return -1;
    }

    if (memcmp(magic, "CrAU", 4) != 0) {
        if (locate_zip_entry(&reader, "payload.bin", &payload_base, &payload_sz) != 0) {
            reader_close(&reader);
            return -1;
        }
        tools_logi("located payload.bin at offset %" PRIu64 " (size %" PRIu64 ")\n",
                   payload_base, payload_sz);
    }

    unsigned char crau_hdr[24];
    if (reader_read(&reader, payload_base, sizeof(crau_hdr), crau_hdr) != 0) {
        reader_close(&reader);
        return -1;
    }
    if (memcmp(crau_hdr, "CrAU", 4) != 0) {
        tools_loge("invalid payload magic (expected CrAU)\n");
        reader_close(&reader);
        return -1;
    }

    uint64_t fmt_ver = get_be64(crau_hdr + 4);
    uint64_t manifest_sz = get_be64(crau_hdr + 12);
    uint32_t meta_sig_sz = get_be32(crau_hdr + 20);
    if (fmt_ver != 2 || manifest_sz == 0 || manifest_sz > PAYLOAD_MAX_MANIFEST_SIZE) {
        tools_loge("unsupported CrAU payload version=%" PRIu64 " manifest_size=%" PRIu64 "\n",
                   fmt_ver, manifest_sz);
        reader_close(&reader);
        return -1;
    }

    unsigned char *manifest_buf = (unsigned char *)malloc((size_t)manifest_sz);
    if (!manifest_buf) {
        reader_close(&reader);
        return -1;
    }
    if (reader_read(&reader, payload_base + sizeof(crau_hdr), (size_t)manifest_sz, manifest_buf) != 0) {
        free(manifest_buf);
        reader_close(&reader);
        return -1;
    }

    manifest_t manifest;
    int rc = parse_manifest(manifest_buf, (size_t)manifest_sz, &manifest);
    free(manifest_buf);
    if (rc != 0) {
        tools_loge("failed to parse DeltaArchiveManifest protobuf\n");
        reader_close(&reader);
        return -1;
    }

    uint64_t data_offset = (uint64_t)sizeof(crau_hdr) + manifest_sz + (uint64_t)meta_sig_sz;
    if (data_offset > payload_sz) {
        tools_loge("invalid payload header: data_offset %" PRIu64 " exceeds payload size %" PRIu64 "\n",
                   data_offset, payload_sz);
        free_manifest(&manifest);
        reader_close(&reader);
        return -1;
    }
    if (opts->list_only) {
        print_partitions_table(&manifest);
        free_manifest(&manifest);
        reader_close(&reader);
        return 0;
    }

    const partition_t **targets = NULL;
    size_t target_count = 0;
    if (select_partitions(&manifest, opts->partitions, &targets, &target_count) != 0) {
        free_manifest(&manifest);
        reader_close(&reader);
        return -1;
    }

    bool single_file_out = false;
    const char *out_spec = opts->out_path;
    if (target_count == 1) {
        if (out_spec && out_spec[0] && !is_existing_dir(out_spec)) {
            size_t olen = strlen(out_spec);
            if (out_spec[olen - 1] != '/' && out_spec[olen - 1] != '\\') {
                single_file_out = true;
            }
        }
    }

    if (!single_file_out && out_spec && out_spec[0]) {
        if (ensure_dir_exists(out_spec) != 0) {
            tools_loge("failed to create output directory: %s\n", out_spec);
            free((void *)targets);
            free_manifest(&manifest);
            reader_close(&reader);
            return -1;
        }
    }

    for (size_t i = 0; i < target_count; i++) {
        char path_buf[1024];
        int pn;
        if (single_file_out) {
            pn = snprintf(path_buf, sizeof(path_buf), "%s", out_spec);
        } else {
            if (!is_safe_partition_name(targets[i]->name)) {
                tools_loge("refusing unsafe partition name in manifest: '%s'\n", targets[i]->name);
                rc = -1;
                break;
            }
            if (out_spec && out_spec[0]) {
                pn = snprintf(path_buf, sizeof(path_buf), "%s/%s.img", out_spec, targets[i]->name);
            } else {
                pn = snprintf(path_buf, sizeof(path_buf), "%s.img", targets[i]->name);
            }
        }
        if (pn <= 0 || (size_t)pn >= sizeof(path_buf)) {
            tools_loge("output path too long for partition %s\n", targets[i]->name);
            rc = -1;
            break;
        }
        if (extract_partition(&reader, payload_base, payload_sz, data_offset, manifest.block_size,
                              targets[i], path_buf, opts->verify_hash) != 0) {
            rc = -1;
            break;
        }
    }

    if (reader.is_http) {
        tools_logi("total bytes read from network: %" PRIu64 "\n", http_range_transferred(reader.http));
    }

    free((void *)targets);
    free_manifest(&manifest);
    reader_close(&reader);
    return rc;
}
