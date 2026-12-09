/* SPDX-License-Identifier: GPL-2.0-or-later */
/* 
 * Copyright (C) 2026 bmax121. All Rights Reserved.
 */

#include <stdio.h>
#include <stdlib.h>
#include <stdint.h>
#include <string.h>
#include <zlib.h>
#include <sys/stat.h>
#include "bootimg.h"
#include "common.h"
#include "lib/lz4/lz4.h"
#include "lib/lz4/lz4frame.h"
#include "lib/lz4/lz4hc.h"
#include "lib/bz2/bzlib.h"
#include "lib/xz/xz.h"
#include "lib/sha/sha256.h"
#include "lib/sha/sha1.h"
// #include "lib/zstd/zstd.h"

_Static_assert(sizeof(struct avb_footer) == AVB_FOOTER_SIZE, "unexpected AVB footer layout");


static uint64_t XXH_swap64(uint64_t x) {
    return ((x << 56) & 0xff00000000000000ULL) |
           ((x << 40) & 0x00ff000000000000ULL) |
           ((x << 24) & 0x0000ff0000000000ULL) |
           ((x << 8)  & 0x000000ff00000000ULL) |
           ((x >> 8)  & 0x00000000ff000000ULL) |
           ((x >> 24) & 0x0000000000ff0000ULL) |
           ((x >> 40) & 0x000000000000ff00ULL) |
           ((x >> 56) & 0x00000000000000ffULL);
}

static uint32_t XXH_swap32(uint32_t x) {
    return ((x >> 24) & 0x000000FF) |
           ((x >>  8) & 0x0000FF00) |
           ((x <<  8) & 0x00FF0000) |
           ((x << 24) & 0xFF000000);
}

static uint32_t fdt32_to_cpu(uint32_t val) {
    return ((val << 24) & 0xff000000) |
           ((val << 8)  & 0x00ff0000) |
           ((val >> 8)  & 0x0000ff00) |
           ((val >> 24) & 0x000000ff);
}

/* AVB footer fields are big endian and unaligned; the footer struct keeps them
 * as byte arrays, so read and write them explicitly. */
static uint64_t avb_read_be64(const uint8_t *p) {
    uint64_t v;
    memcpy(&v, p, sizeof(v));
    return XXH_swap64(v);
}

static void avb_write_be64(uint8_t *p, uint64_t v) {
    v = XXH_swap64(v);
    memcpy(p, &v, sizeof(v));
}

static uint32_t avb_read_be32(const uint8_t *p) {
    uint32_t v;
    memcpy(&v, p, sizeof(v));
    return XXH_swap32(v);
}

void *memmem(const void *haystack, size_t haystacklen,
                       const void *needle, size_t needlelen) {
    if (needlelen == 0) return (void *)haystack;
    if (haystacklen < needlelen) return NULL;

    const char *h = (const char *)haystack;
    const char *n = (const char *)needle;
    size_t i;

    for (i = 0; i <= haystacklen - needlelen; i++) {
        if (h[i] == n[0] && memcmp(&h[i], n, needlelen) == 0) {
            return (void *)&h[i];
        }
    }
    return NULL;
}

int is_sha256(uint32_t id[8]) {
    if ((id[0] | id[1] | id[2] | id[3] | id[4] | id[5]) == 0) {
        return 1;
    }
    if (id[6] != 0 || id[7] != 0) {
        return 2;
    }
    
    return 0;
}

static int find_dtb_offset(const uint8_t *buf, unsigned int sz) {
    if (!buf || sz < sizeof(struct fdt_header)) return -1;
    const uint8_t *curr = buf;
    const uint8_t *end = buf + sz;

    while (curr < end - sizeof(struct fdt_header)) {
        curr = memmem(curr, end - curr, DTB_MAGIC, 4);
        if (curr == NULL) return -1;

        struct fdt_header *fdt_hdr = (struct fdt_header *)curr;
        uint32_t totalsize = fdt32_to_cpu(fdt_hdr->totalsize);
        uint32_t off_dt_struct = fdt32_to_cpu(fdt_hdr->off_dt_struct);
        if (totalsize > (uint32_t)(end - curr) || totalsize <= 0x48) {
            curr += 4;
            continue;
        }

        //  FDT_BEGIN_NODE (0x00000001)
        if (curr + off_dt_struct + 4 <= end) {
            uint32_t *tag = (uint32_t *)(curr + off_dt_struct);
            if (fdt32_to_cpu(*tag) == 0x00000001) {
                return (int)(curr - buf);
            }
        }
        curr += 4;
    }
    return -1;
}

int write_data_to_file(const char *path, const void *data, size_t size) {
    FILE *fp = fopen(path, "wb");
    if (!fp) return -1;
    fwrite(data, 1, size, fp);
    fclose(fp);
    chmod(path, 0644);
    return 0;
}

int compress_raw_deflate(const uint8_t *in_data, int in_len, uint8_t **out_data, int *out_len) {
    z_stream strm = {0};
    if (deflateInit2(&strm, 9, Z_DEFLATED, -MAX_WBITS, 8, Z_DEFAULT_STRATEGY) != Z_OK)
        return -1;

    uint32_t max_out_size = deflateBound(&strm, in_len);
    *out_data = malloc(max_out_size);
    if (!*out_data) { deflateEnd(&strm); return -1; }

    strm.next_in = (Bytef *)in_data;
    strm.avail_in = in_len;
    strm.next_out = *out_data;
    strm.avail_out = max_out_size;

    int ret = deflate(&strm, Z_FINISH);
    if (ret != Z_STREAM_END) {
        free(*out_data);
        *out_data = NULL;
        deflateEnd(&strm);
        return -2;
    }

    *out_len = strm.total_out;
    deflateEnd(&strm);
    return 0;
}

int compress_gzip(const uint8_t *in_data, size_t in_size, uint8_t **out_data, uint32_t *out_size) {
    z_stream strm = {0};
    if (deflateInit2(&strm, 9, Z_DEFLATED, 16 + MAX_WBITS, 8, Z_DEFAULT_STRATEGY) != Z_OK) 
        return -1;

    uint32_t max_out_size = deflateBound(&strm, in_size);
    *out_data = malloc(max_out_size);
    if (!*out_data) { deflateEnd(&strm); return -1; }

    strm.next_in = (Bytef *)in_data;
    strm.avail_in = in_size;
    strm.next_out = *out_data;
    strm.avail_out = max_out_size;

    int ret = deflate(&strm, Z_FINISH);
    if (ret != Z_STREAM_END) {
        free(*out_data);
        deflateEnd(&strm);
        return -2;
    }

    *out_size = strm.total_out;
    deflateEnd(&strm);
    return 0;
}
int decompress_gzip(const uint8_t *in_data, size_t in_size, const char *out_path) {
    z_stream strm = {0};
    strm.next_in = (Bytef *)in_data;
    strm.avail_in = in_size;

    if (inflateInit2(&strm, 16 + MAX_WBITS) != Z_OK) return -1;

    FILE *out = fopen(out_path, "wb");
    if (!out) { inflateEnd(&strm); return -1; }

    uint8_t out_buf[40960]; // 40KB buffer
    int ret;
    do {
        strm.next_out = out_buf;
        strm.avail_out = sizeof(out_buf);
        ret = inflate(&strm, Z_NO_FLUSH);
        if (ret < 0 && ret != Z_STREAM_END) {
            tools_logi("Error: Gzip inflate failed (err: %d)\n", ret);
            fclose(out);
            inflateEnd(&strm);
            return -2;
        }
        size_t have = sizeof(out_buf) - strm.avail_out;
        fwrite(out_buf, 1, have, out);
    } while (ret != Z_STREAM_END);

    fclose(out);
    chmod(out_path, 0644);
    inflateEnd(&strm);
    return 0;
}

static int decompress_gzip_to_mem(const uint8_t *in_data, size_t in_size, uint8_t **out_data, uint32_t *out_size)
{
    z_stream strm = { 0 };
    strm.next_in = (Bytef *)in_data;
    strm.avail_in = in_size;

    if (inflateInit2(&strm, 16 + MAX_WBITS) != Z_OK) return -1;

    size_t cap = 64 * 1024 * 1024;
    uint8_t *out = malloc(cap);
    if (!out) {
        inflateEnd(&strm);
        return -1;
    }
    size_t out_off = 0;

    uint8_t out_buf[40960]; // 40KB buffer
    int ret;
    do {
        strm.next_out = out_buf;
        strm.avail_out = sizeof(out_buf);
        ret = inflate(&strm, Z_NO_FLUSH);
        if (ret < 0 && ret != Z_STREAM_END) {
            tools_logi("Error: Gzip inflate failed (err: %d)\n", ret);
            free(out);
            inflateEnd(&strm);
            return -2;
        }
        size_t have = sizeof(out_buf) - strm.avail_out;
        if (out_off + have > cap) {
            size_t new_cap = cap * 2;
            while (new_cap < out_off + have) new_cap *= 2;
            uint8_t *tmp = realloc(out, new_cap);
            if (!tmp) {
                free(out);
                inflateEnd(&strm);
                return -1;
            }
            out = tmp;
            cap = new_cap;
        }
        memcpy(out + out_off, out_buf, have);
        out_off += have;
    } while (ret != Z_STREAM_END);

    inflateEnd(&strm);
    *out_data = out;
    *out_size = (uint32_t)out_off;
    return 0;
}

static int parse_lz4_header(const compress_head *head, LZ4F_preferences_t *prefs) {
    uint32_t magic = (head->magic[0] << 0) | (head->magic[1] << 8) | 
                     (head->magic[2] << 16) | (head->magic[3] << 24);
    if (magic != 0x184D2204) {
        return -1;
    }
    LZ4F_preferences_t tmp = LZ4F_INIT_PREFERENCES;
    *prefs = tmp;

    uint8_t flg = head->magic[4];
    prefs->frameInfo.blockMode = (flg & 0x20) ? LZ4F_blockIndependent : LZ4F_blockLinked;
    prefs->frameInfo.blockChecksumFlag = (flg & 0x10) ? 
                                         LZ4F_blockChecksumEnabled : LZ4F_noBlockChecksum;
    prefs->frameInfo.contentChecksumFlag = (flg & 0x08) ? 
                                           LZ4F_contentChecksumEnabled : LZ4F_noContentChecksum;
    

    uint8_t bd = head->magic[5];
    uint8_t block_size_id = (bd >> 4) & 0x07;
    switch (block_size_id) {
        case 4: prefs->frameInfo.blockSizeID = LZ4F_max64KB; break;
        case 5: prefs->frameInfo.blockSizeID = LZ4F_max256KB; break;
        case 6: prefs->frameInfo.blockSizeID = LZ4F_max1MB; break;
        case 7: prefs->frameInfo.blockSizeID = LZ4F_max4MB; break;
        default: return -2;
    }
    
    return 0;
}

int compress_lz4(const uint8_t *in_data, size_t in_size, 
                 uint8_t **out_data, uint32_t *out_size, 
                 compress_head k_head) {
    
    LZ4F_preferences_t prefs;
    int ret = parse_lz4_header(&k_head, &prefs);
    if (ret < 0) {
        return -3; 
    }
    

    size_t max_out_size = LZ4F_compressFrameBound(in_size, &prefs);
    
    *out_data = (uint8_t *)malloc(max_out_size);
    if (!*out_data) {
        return -1;
    }

    size_t compressed_size = LZ4F_compressFrame(*out_data, max_out_size, 
                                                in_data, in_size, &prefs);
    
    if (LZ4F_isError(compressed_size)) {
        free(*out_data);
        return -2;
    }
    
    *out_size = (uint32_t)compressed_size;
    return 0;
}
int compress_lz4_le(
    const uint8_t *in_data,
    size_t in_size,
    uint8_t **out_data,
    uint32_t *out_size,
    compress_head k_head
) {

    size_t max_blocks =
        (in_size + LZ4_BLOCK_SIZE - 1) / LZ4_BLOCK_SIZE;
    // uint32_t max_blocks_1 =
    //   ((uint32_t)k_head.magic[4])
    // | ((uint32_t)k_head.magic[5] << 8)
    // | ((uint32_t)k_head.magic[6] << 16)
    // | ((uint32_t)k_head.magic[7] << 24);
    tools_logi("Calculated max blocks: %zu\n", max_blocks);
    size_t max_out =
        sizeof(uint32_t) +                         // MAGIC
        max_blocks * (sizeof(uint32_t) +           // block header
        LZ4_compressBound(LZ4_BLOCK_SIZE));

    uint8_t *out = malloc(max_out);
    if (!out) {
        tools_loge("Failed to allocate memory for LZ4 compression,size: %zu\n",max_out);
        return -2;
    }

    size_t out_off = 0;

    /* write MAGIC */
    uint32_t magic = LZ4_MAGIC;
    memcpy(out + out_off, &magic, sizeof(magic));
    out_off += sizeof(magic);

    size_t in_off = 0;

    while (in_off < in_size) {
        size_t chunk_size = in_size - in_off;
        if (chunk_size > LZ4_BLOCK_SIZE)
            chunk_size = LZ4_BLOCK_SIZE;

        int max_dst = LZ4_compressBound((int)chunk_size);

        int compressed = LZ4_compress_HC(
            (const char *)(in_data + in_off),
            (char *)(out + out_off + sizeof(uint32_t)),
            (int)chunk_size,
            max_dst,
            LZ4HC_CLEVEL
        );

        if (compressed <= 0) {
            tools_loge("LZ4 compression failed for block at offset %zu\n", in_off);
            free(out);
            return -3;
        }

        /* write compressed block size */
        uint32_t csz = (uint32_t)compressed;
        memcpy(out + out_off, &csz, sizeof(csz));
        out_off += sizeof(uint32_t);

        /* advance over compressed data */
        out_off += compressed;
        in_off += chunk_size;
    }

    *out_data = out;
    *out_size = (uint32_t)out_off;
    return 0;
}

// int compress_zstd(const uint8_t *in_data, size_t in_size, uint8_t **out_data, uint32_t *out_size) {
//     size_t const max_out_size = ZSTD_compressBound(in_size);
//     *out_data = malloc(max_out_size);
//     if (!*out_data) return -1;
//     size_t const cSize = ZSTD_compress(*out_data, max_out_size, in_data, in_size, 3);

//     if (ZSTD_isError(cSize)) {
//         free(*out_data);
//         return -2;
//     }
//     *out_size = (uint32_t)cSize;
//     return 0;
// }
// int decompress_zstd(const uint8_t *src, size_t srcSize, uint8_t **dst, uint32_t *dstSize) {
//     unsigned long long const rSize = ZSTD_getFrameContentSize(src, srcSize);
//     if (rSize == ZSTD_CONTENTSIZE_ERROR) return -1;
//     if (rSize == ZSTD_CONTENTSIZE_UNKNOWN) return -2;

//     *dst = malloc((size_t)rSize);
//     if (!*dst) return -3;

//     size_t const dSize = ZSTD_decompress(*dst, (size_t)rSize, src, srcSize);

//     if (ZSTD_isError(dSize)) {
//         free(*dst);
//         return -4;
//     }
//     *dstSize = (uint32_t)dSize;
//     return 0;
// }

int decompress_xz(const uint8_t *src, size_t srcSize, uint8_t **dst, uint32_t *dstSize) {

    xz_crc32_init();


    struct xz_dec *s = xz_dec_init(XZ_SINGLE, 0);
    if (s == NULL) return -1;


    uint32_t dstCapacity = 128 * 1024 * 1024;
    *dst = (uint8_t *)malloc(dstCapacity);
    if (!*dst) {
        xz_dec_end(s);
        return -1;
    }

    struct xz_buf b;
    b.in = src;
    b.in_pos = 0;
    b.in_size = srcSize;
    b.out = *dst;
    b.out_pos = 0;
    b.out_size = dstCapacity;
    enum xz_ret ret = xz_dec_run(s, &b);

    if (ret != XZ_STREAM_END) {
        tools_loge("XZ Decompression failed: %d\n", ret);
        free(*dst);
        xz_dec_end(s);
        return -1;
    }

    *dstSize = (uint32_t)b.out_pos;
    xz_dec_end(s);
    return 0;
}

int decompress_lzma(const uint8_t *src, size_t srcSize, uint8_t **dst, uint32_t *dstSize) {
    xz_crc32_init();

    struct xz_dec *s = xz_dec_init(XZ_SINGLE, 0);
    if (!s) return -1;

    uint32_t dstCapacity = 128 * 1024 * 1024; 
    *dst = (uint8_t *)malloc(dstCapacity);
    if (!*dst) {
        xz_dec_end(s);
        return -1;
    }

    struct xz_buf b;
    b.in = src;
    b.in_pos = 0;
    b.in_size = srcSize;
    b.out = *dst;
    b.out_pos = 0;
    b.out_size = dstCapacity;

    enum xz_ret ret = xz_dec_run(s, &b);

    if (ret != XZ_STREAM_END) {
        tools_loge("Your xz-embedded version only supports XZ container (Method 6).\n");
        free(*dst);
        xz_dec_end(s);
        return -1;
    }

    *dstSize = (uint32_t)b.out_pos;
    xz_dec_end(s);
    return 0;
}

int auto_depress_to_mem(const uint8_t *data, size_t size, uint8_t **out_data, uint32_t *out_size, int *method_out)
{
    if (size < 4) return -1;
    *out_data = NULL;
    *out_size = 0;

    compress_head k_head;
    memcpy(&k_head, data, sizeof(k_head));
    int method = detect_compress_method(k_head);
    if (method_out) *method_out = method;
    tools_logi("Auto-detect compression method: %d\n", method);

    if (method == 1) { //Gzip
        tools_logi("Detected GZIP compressed kernel.\n");
        if (decompress_gzip_to_mem(data, size, out_data, out_size) == 0) {
            tools_logi(" Decompressed: %u bytes\n", *out_size);
            return 0;
        }
        tools_logi(" Gzip decompression failed.\n");
        return -1;
    }

    if (method == 2) {
        tools_logi(" Detected LZ4 Frame. Decompressing with lz4frame...\n");
        LZ4F_decompressionContext_t dctx;
        LZ4F_createDecompressionContext(&dctx, LZ4F_VERSION);

        size_t dstCapacity = 64 * 1024 * 1024;
        void *dst = malloc(dstCapacity);
        if (!dst) return -1;

        size_t consumedSize = size;
        size_t producedSize = dstCapacity;

        size_t ret = LZ4F_decompress(dctx, dst, &producedSize, data, &consumedSize, NULL);

        if (LZ4F_isError(ret)) {
            tools_loge("LZ4 Decompression failed: %s\n", LZ4F_getErrorName(ret));
            free(dst);
            LZ4F_freeDecompressionContext(dctx);
            return -1;
        }
        tools_logi("Decompressed: %zu bytes\n", producedSize);
        *out_data = dst;
        *out_size = (uint32_t)producedSize;
        LZ4F_freeDecompressionContext(dctx);
        return 0;
    }

    if (method == 3) {
        tools_logi("Probing LZ4 Legacy (block-based)...\n");

        const uint8_t *p   = (const uint8_t *)data;
        const uint8_t *end = p + size;

        if (size < 4)
            goto not_lz4;

        if (*(uint32_t *)p != LZ4_MAGIC)
            goto not_lz4;

        p += 4;

        size_t out_cap = 64 * 1024 * 1024;
        uint8_t *out = malloc(out_cap);
        if (!out)
            goto not_lz4;

        size_t out_off = 0;

        uint8_t *block_out = malloc(LZ4_BLOCK_SIZE);
        if (!block_out) {
            free(out);
            goto not_lz4;
        }

        int decoded_any = 0;
        while (1) {
            uint32_t block_size;

            if (p + 4 > end)
                break;

            memcpy(&block_size, p, 4);
            p += 4;

            if (block_size == 0)
                break;

            if (block_size > LZ4_compressBound(LZ4_BLOCK_SIZE))
                goto fail;

            if (p + block_size > end)
                goto fail;

            int decoded = LZ4_decompress_safe(
                (const char *)p,
                (char *)block_out,
                (int)block_size,
                LZ4_BLOCK_SIZE
            );

            if (decoded < 0)
                goto fail;

            decoded_any = 1;

            if (out_off + (size_t)decoded > out_cap) {
                size_t new_cap = out_cap * 2;
                while (new_cap < out_off + (size_t)decoded)
                    new_cap *= 2;

                uint8_t *tmp = realloc(out, new_cap);
                if (!tmp)
                    goto fail;

                out = tmp;
                out_cap = new_cap;
            }

            memcpy(out + out_off, block_out, (size_t)decoded);
            out_off += (size_t)decoded;

            p += block_size;
        }

        if (!decoded_any)
            goto fail;

        tools_logi("LZ4 block decompressed: %zu bytes\n", out_off);
        *out_data = out;
        *out_size = (uint32_t)out_off;
        free(block_out);
        return 0;

    fail:
        free(block_out);
        free(out);

    not_lz4:
        tools_logi("Not LZ4 block format, fallback.\n");
    }

    // till now no kernel use this
    // if (method == 4) { ... }

    if (method == 5) { // BZIP2
        tools_logi("Detected BZIP2. Decompressing...\n");

        unsigned int dstCapacity = 64 * 1024 * 1024;
        void *dst = malloc(dstCapacity);
        if (!dst) {
            tools_loge("Failed to allocate memory for BZIP2 decompression.\n");
            return -1;
        }

        unsigned int producedSize = dstCapacity;
        unsigned int consumedSize = (unsigned int)size;

        int ret = BZ2_bzBuffToBuffDecompress((char *)dst, &producedSize, (char *)data, consumedSize, 0, 0);

        if (ret != BZ_OK) {
            tools_loge(" BZIP2 Decompression failed with error code: %d\n", ret);
            free(dst);
            return -1;
        }

        tools_logi(" BZIP2 Decompressed: %u bytes\n", producedSize);
        *out_data = dst;
        *out_size = producedSize;
        return 0;
    }

    if (method == 6) { // XZ
        tools_logi(" Detected XZ format. Decompressing...\n");

        uint8_t *xz_dst = NULL;
        uint32_t xz_size = 0;

        if (decompress_xz(data, size, &xz_dst, &xz_size) == 0) {
            tools_logi("XZ Decompressed: %u bytes\n", xz_size);
            *out_data = xz_dst;
            *out_size = xz_size;
            return 0;
        }
        tools_loge(" XZ Decompression failed.\n");
        return -1;
    }

    if (method == 7) { // LZMA Legacy
        tools_logi("Detected Legacy LZMA format. Decompressing...\n");

        uint8_t *lzma_dst = NULL;
        uint32_t lzma_size = 0;

        if (decompress_lzma(data, size, &lzma_dst, &lzma_size) == 0) {
            tools_logi(" LZMA Decompressed: %u bytes\n", lzma_size);
            *out_data = lzma_dst;
            *out_size = lzma_size;
            return 0;
        }
        tools_loge(" LZMA Decompression failed.\n");
        return -1;
    }

    // raw kernel (or unknown format): hand back an owned copy
    tools_logi("Treating as Raw Kernel (or unknown format).\n");
    uint8_t *raw = malloc(size);
    if (!raw) return -1;
    memcpy(raw, data, size);
    *out_data = raw;
    *out_size = (uint32_t)size;
    return 0;
}

int auto_depress(const uint8_t *data, size_t size, const char *out_path) {
    uint8_t *out = NULL;
    uint32_t out_size = 0;
    int rc = auto_depress_to_mem(data, size, &out, &out_size, NULL);
    if (rc) return rc;
    write_data_to_file(out_path, out, out_size);
    free(out);
    return 0;
}

int extract_kernel(const char *bootimg_path) {
    FILE *fp = fopen(bootimg_path, "rb");
    if (!fp) {
        tools_logi("Error: Cannot open %s\n", bootimg_path);
        return -1;
    }
    
    struct boot_img_hdr hdr;
    fread(&hdr, sizeof(hdr), 1, fp);

    if (memcmp(hdr.magic, "ANDROID!", 8) != 0) {
        tools_logi("Error: Invalid boot image magic.\n");
        fclose(fp);
        return -2;
    }

    uint32_t page_size = hdr.page_size;
    uint32_t kernel_offset = page_size; // Kernel starts after the first page
    if (hdr.unused[0] >= 3) {
        kernel_offset = 4096;
    }
    if (hdr.unused[0] > 10) {
        kernel_offset = page_size;
    }

    tools_logi("Kernel size: %d,Header Version: %d, Offset: %d\n", hdr.kernel_size, hdr.unused[0], kernel_offset);

    uint8_t *kernel_data = malloc(hdr.kernel_size);
    if (!kernel_data) {
        fclose(fp);
        return -3;
    }

    fseek(fp, kernel_offset, SEEK_SET);
    fread(kernel_data, 1, hdr.kernel_size, fp);
    fclose(fp);

    int res = auto_depress(kernel_data, hdr.kernel_size, "kernel");

    free(kernel_data);
    return res;
}

int detect_compress_method(compress_head data) {
    // 1. GZIP / ZOPFLI (1F 8B)
    if (data.magic[0] == 0x1F && data.magic[1] == 0x8B) return 1;
    if (data.magic[0] == 0x1F && data.magic[1] == 0x9E) return 1;
    // 2. LZ4 (04 22 4D 18 is Frame )
    if (data.magic[0] == 0x04 && data.magic[1] == 0x22 && 
        data.magic[2] == 0x4D && data.magic[3] == 0x18) return 2;

    if (data.magic[0] == 0x03 && data.magic[1] == 0x21 && 
        data.magic[2] == 0x4C && data.magic[3] == 0x18) return 2;

    // LZ4 Legacy (02 21 4C 18)
    if (data.magic[0] == 0x02 && data.magic[1] == 0x21 && 
        data.magic[2] == 0x4C && data.magic[3] == 0x18) return 3;

    // 3. ZSTD  28 B5 2F FD
    if (data.magic[0] == 0x28 && data.magic[1] == 0xB5 && 
        data.magic[2] == 0x2F && data.magic[3] == 0xFD) return 4;

    // 4. BZIP2 (BZh) - 42 5A 68
    if (data.magic[0] == 0x42 && data.magic[1] == 0x5A && 
        data.magic[2] == 0x68) return 5;

    // 5. XZ - FD 37 7A 58 5A 00
    if (data.magic[0] == 0xFD && data.magic[1] == 0x37 && 
        data.magic[2] == 0x7A && data.magic[3] == 0x58) return 6;

    // 6. LZMA - 5D 00 00
    if (data.magic[0] == 0x5D && data.magic[1] == 0x00 && 
        data.magic[2] == 0x00) return 7;

    return 0; // Raw Kernel
}

/* Compare two equally sized ranges of two files.  Returns 0 when the ranges are
 * byte for byte identical. */
static int file_range_equal(const char *a_path, uint64_t a_offset, const char *b_path, uint64_t b_offset,
                            uint64_t size) {
    enum { chunk = 64 * 1024 };
    int rc = -1;
    uint8_t *a_buf = malloc(chunk);
    uint8_t *b_buf = malloc(chunk);
    FILE *a = fopen(a_path, "rb");
    FILE *b = fopen(b_path, "rb");
    if (!a_buf || !b_buf || !a || !b) goto out;
    if (fseek(a, (long)a_offset, SEEK_SET) != 0 || fseek(b, (long)b_offset, SEEK_SET) != 0) goto out;
    for (uint64_t done = 0; done < size; done += chunk) {
        size_t n = (size - done) < chunk ? (size_t)(size - done) : chunk;
        if (fread(a_buf, 1, n, a) != n || fread(b_buf, 1, n, b) != n) goto out;
        if (memcmp(a_buf, b_buf, n) != 0) goto out;
    }
    rc = 0;
out:
    if (a) fclose(a);
    if (b) fclose(b);
    free(a_buf);
    free(b_buf);
    return rc;
}

/*
 * Point the AVB footer of the repacked image at the metadata blob at its new
 * offset.  The blob must be byte for byte the one the original footer records:
 * a repack that truncated, dropped or rewrote it must not be signed off with a
 * footer that claims otherwise.  All other footer fields - including ones this
 * code does not know about - stay as copied from the original image, which
 * keeps the algorithm, rollback index and device properties untouched.
 */
static int avb_preserve_metadata(const char *orig_path, uint64_t orig_offset, const char *out_path,
                                 uint64_t out_offset, uint64_t size, uint64_t image_size) {
    if (file_range_equal(orig_path, orig_offset, out_path, out_offset, size) != 0) {
        tools_loge("AVB metadata at offset %llu was not preserved, refusing to point the footer at it\n",
                   (unsigned long long)out_offset);
        return -1;
    }

    FILE *out = fopen(out_path, "r+b");
    if (!out) {
        tools_loge("Cannot open %s to update the AVB footer\n", out_path);
        return -1;
    }

    struct avb_footer footer;
    int rc = -1;
    if (fseek(out, -(long)sizeof(footer), SEEK_END) == 0 && fread(&footer, sizeof(footer), 1, out) == 1 &&
        memcmp(footer.magic, AVB_FOOTER_MAGIC, sizeof(footer.magic)) == 0) {
        avb_write_be64(footer.image_size, image_size);
        avb_write_be64(footer.vbmeta_offset, out_offset);
        if (fseek(out, -(long)sizeof(footer), SEEK_END) == 0 && fwrite(&footer, sizeof(footer), 1, out) == 1) {
            rc = 0;
        }
    }
    fclose(out);

    if (rc) {
        tools_loge("Cannot update the AVB footer of %s\n", out_path);
    } else {
        tools_logi("- Preserved original AVB metadata at offset %llu\n", (unsigned long long)out_offset);
    }
    return rc;
}

#define TAIL_SCAN_WINDOW (512u * 1024u)
#define TAIL_ZERO_GAP_MIN (64u * 1024u)

static uint32_t compute_rest_sections_end(const struct boot_img_hdr *hdr, uint32_t header_ver,
                                          uint32_t page_size, uint32_t fmt_size,
                                          uint32_t extracted_size, uint32_t tail_read_size)
{
    uint64_t end = ALIGN((uint64_t)fmt_size, (uint64_t)page_size);
    if (header_ver < 3 && hdr->second_size > 0)
        end += ALIGN((uint64_t)hdr->second_size, (uint64_t)page_size);
    if (extracted_size > 0)
        end += ALIGN((uint64_t)extracted_size, (uint64_t)page_size);
    if (header_ver == 1 || header_ver == 2) {
        if (hdr->recovery_dtbo_size > 0)
            end += ALIGN((uint64_t)hdr->recovery_dtbo_size, (uint64_t)page_size);
    }
    if (header_ver == 2 && hdr->dtb_size > 0)
        end += ALIGN((uint64_t)hdr->dtb_size, (uint64_t)page_size);
    if (header_ver >= 4) {
        /* boot_img_hdr_v4.signature_size sits at header offset 1580
         * (extra_cmdline starts at offset 608 -> 1580 - 608 = 972). */
        uint32_t sig_size = 0;
        memcpy(&sig_size, hdr->extra_cmdline + 972, sizeof(sig_size));
        if (sig_size > 0)
            end += ALIGN((uint64_t)sig_size, (uint64_t)page_size);
    }
    if (end > tail_read_size)
        end = tail_read_size;
    return (uint32_t)end;
}

static uint32_t compute_rest_protected_end(const struct boot_img_hdr *hdr, uint32_t header_ver,
                                           uint32_t page_size, uint32_t fmt_size,
                                           uint32_t extracted_size, uint32_t rest_data_offset,
                                           int has_avb, uint64_t old_vbmeta_offset,
                                           uint64_t old_vbmeta_size, uint32_t tail_read_size)
{
    uint64_t end = compute_rest_sections_end(hdr, header_ver, page_size, fmt_size,
                                             extracted_size, tail_read_size);
    if (has_avb && old_vbmeta_offset >= rest_data_offset) {
        uint64_t avb_end = (old_vbmeta_offset - rest_data_offset) + old_vbmeta_size;
        if (avb_end > end)
            end = avb_end;
    }
    if (end > tail_read_size)
        end = tail_read_size;
    return (uint32_t)end;
}

static void sha256_update_rest(SHA256_CTX *ctx, const uint8_t *rest_buf, uint32_t rest_len,
                               uint64_t offset, uint32_t len)
{
    static const BYTE zeros[4096] = { 0 };
    if (len == 0) return;
    if (rest_buf && offset < rest_len) {
        uint32_t avail = rest_len - (uint32_t)offset;
        uint32_t take = avail < len ? avail : len;
        sha256_update(ctx, (const BYTE *)(rest_buf + offset), take);
        len -= take;
    }
    while (len > 0) {
        uint32_t chunk = len > sizeof(zeros) ? (uint32_t)sizeof(zeros) : len;
        sha256_update(ctx, zeros, chunk);
        len -= chunk;
    }
}

static void sha1_update_rest(SHA1_CTX *ctx, const uint8_t *rest_buf, uint32_t rest_len,
                             uint64_t offset, uint32_t len)
{
    static const BYTE zeros[4096] = { 0 };
    if (len == 0) return;
    if (rest_buf && offset < rest_len) {
        uint32_t avail = rest_len - (uint32_t)offset;
        uint32_t take = avail < len ? avail : len;
        sha1_update(ctx, (const BYTE *)(rest_buf + offset), take);
        len -= take;
    }
    while (len > 0) {
        uint32_t chunk = len > sizeof(zeros) ? (uint32_t)sizeof(zeros) : len;
        sha1_update(ctx, zeros, chunk);
        len -= chunk;
    }
}

/*
 * Scan backwards up to TAIL_SCAN_WINDOW bytes from last_nz looking for trailing
 * non-zero data separated from earlier content by at least TAIL_ZERO_GAP_MIN
 * zero bytes. Pinning that trailer at the end of the image avoids shifting a
 * huge middle zero gap forward when the kernel grows.
 */
static bool find_tail_trailer(const uint8_t *buf, uint32_t tail_read_size, uint32_t last_nz,
                              uint32_t protected_end, uint32_t *trailer_start_out)
{
    if (last_nz <= protected_end || tail_read_size - last_nz > TAIL_SCAN_WINDOW)
        return false;

    uint32_t scan_floor = (last_nz > TAIL_SCAN_WINDOW) ? (last_nz - TAIL_SCAN_WINDOW) : 0;
    if (scan_floor < protected_end)
        scan_floor = protected_end;
    if (last_nz - scan_floor < TAIL_ZERO_GAP_MIN && scan_floor == protected_end)
        return false;

    uint32_t cur_trailer_start = last_nz;
    uint32_t zero_run = 0;
    bool found = false;
    uint32_t trailer_start = 0;

    for (uint32_t i = last_nz; i > scan_floor; i--) {
        if (buf[i - 1] != 0) {
            cur_trailer_start = i - 1;
            zero_run = 0;
        } else {
            zero_run++;
            if (zero_run >= TAIL_ZERO_GAP_MIN && cur_trailer_start < last_nz) {
                found = true;
                trailer_start = cur_trailer_start;
            }
        }
    }

    // If a zero run began inside the window right before cur_trailer_start,
    // check whether zeros continue past scan_floor to reach TAIL_ZERO_GAP_MIN.
    if (zero_run > 0 && zero_run < TAIL_ZERO_GAP_MIN && cur_trailer_start < last_nz) {
        for (uint32_t i = scan_floor; i > protected_end && zero_run < TAIL_ZERO_GAP_MIN; i--) {
            if (buf[i - 1] != 0)
                break;
            zero_run++;
        }
        if (zero_run >= TAIL_ZERO_GAP_MIN) {
            found = true;
            trailer_start = cur_trailer_start;
        }
    }

    if (!found)
        return false;
    *trailer_start_out = trailer_start;
    return true;
}

static int write_zero_bytes(FILE *fp, long count)
{
    static const uint8_t zeros[4096] = { 0 };
    while (count > 0) {
        size_t chunk = (size_t)(count > (long)sizeof(zeros) ? (long)sizeof(zeros) : count);
        if (fwrite(zeros, 1, chunk, fp) != chunk)
            return -1;
        count -= (long)chunk;
    }
    return 0;
}

static int probe_bootimg_avb(const char *path, int *has_avb_out, avb_algo_t *orig_algo_out)
{
    *has_avb_out = 0;
    *orig_algo_out = AVB_ALGO_AUTO;
    FILE *fp = fopen(path, "rb");
    if (!fp) return -1;
    if (fseek(fp, 0, SEEK_END) != 0) {
        fclose(fp);
        return -1;
    }
    long total = ftell(fp);
    struct avb_footer ft;
    if (total >= (long)sizeof(ft) &&
        fseek(fp, total - (long)sizeof(ft), SEEK_SET) == 0 &&
        fread(&ft, sizeof(ft), 1, fp) == 1 &&
        memcmp(ft.magic, AVB_FOOTER_MAGIC, 4) == 0) {
        *has_avb_out = 1;
        uint64_t vb_off = avb_read_be64(ft.vbmeta_offset);
        uint64_t vb_sz = avb_read_be64(ft.vbmeta_size);
        uint8_t hdr32[32];
        if (vb_sz >= AVB_VBMETA_MIN_SIZE &&
            vb_off + 32 <= (uint64_t)(total - (long)sizeof(ft)) &&
            fseek(fp, (long)vb_off, SEEK_SET) == 0 &&
            fread(hdr32, 1, sizeof(hdr32), fp) == sizeof(hdr32) &&
            memcmp(hdr32, "AVB0", 4) == 0) {
            uint32_t a = ((uint32_t)hdr32[28] << 24) | ((uint32_t)hdr32[29] << 16) |
                         ((uint32_t)hdr32[30] << 8) | (uint32_t)hdr32[31];
            *orig_algo_out = (avb_algo_t)a;
        }
    }
    fclose(fp);
    return 0;
}

/* Resolve effective signing mode from orig_boot_path + sign_opts:
 *   - Explicit --avb-*        -> AVB 2.0
 *   - Explicit --sign-v1      -> BootSignature v1
 *   - Otherwise (-c/-k given) -> follow original boot.img (AVB 2.0 if it has AVBf, else BootSignature v1) */
static int load_effective_signer(const char *orig_boot_path,
                                 const bootsign_opts_t *sign_opts,
                                 bootsign_material_t **out_v1,
                                 avbsign_key_t **out_avb,
                                 avbsign_opts_t *out_avb_opts)
{
    *out_v1 = NULL;
    *out_avb = NULL;
    memset(out_avb_opts, 0, sizeof(*out_avb_opts));
    out_avb_opts->algo = AVB_ALGO_AUTO;
    if (!sign_opts) return 0;

    int want_any = (sign_opts->avb_sign || sign_opts->force_v1 || sign_opts->cert_path || sign_opts->key_path);
    if (!want_any) return 0;
    if (sign_opts->avb_sign && sign_opts->force_v1) {
        tools_loge("cannot combine --sign-v1 with AVB 2.0 (--avb-*)\n");
        return -1;
    }

    int orig_has_avb = 0;
    avb_algo_t orig_avb_algo = AVB_ALGO_AUTO;
    if (probe_bootimg_avb(orig_boot_path, &orig_has_avb, &orig_avb_algo) != 0) {
        tools_loge("Cannot open original boot image: %s\n", orig_boot_path);
        return -1;
    }

    int use_avb = 0;
    if (sign_opts->avb_sign) {
        use_avb = 1;
    } else if (sign_opts->force_v1) {
        use_avb = 0;
    } else if (orig_has_avb) {
        use_avb = 1;
        tools_logi("Original boot image uses AVB 2.0 (%s): following original format for re-signing\n",
                   orig_avb_algo == AVB_ALGO_AUTO ? "AVB0" : avbsign_algo_name(orig_avb_algo));
    } else {
        use_avb = 0;
        tools_logi("Original boot image has no AVB 2.0 footer: signing with BootSignature v1\n");
    }

    if (use_avb) {
        *out_avb_opts = sign_opts->avb;
        if (!out_avb_opts->key_path && sign_opts->key_path) {
            out_avb_opts->key_path = sign_opts->key_path;
        }
        if (!out_avb_opts->partition_name && sign_opts->target_name) {
            out_avb_opts->partition_name = sign_opts->target_name;
        }
        if (sign_opts->cert_path) {
            tools_logi("AVB 2.0 re-signing uses private key directly (pass --sign-v1 to replace AVB 2.0 with BootSignature v1)\n");
        }
        return avbsign_load_key(out_avb_opts, orig_avb_algo, out_avb);
    }

    if (!sign_opts->cert_path || !sign_opts->key_path) {
        tools_loge("BootSignature v1 signing requires both -c/--cert and --key\n");
        return -1;
    }
    return bootsign_load(sign_opts, out_v1);
}

int repack_bootimg_mem_signed(const char *orig_boot_path,
                              const uint8_t *new_kernel, uint32_t new_kernel_size,
                              const char *out_boot_path,
                              const bootsign_opts_t *sign_opts) {
    tools_logi(" Starting automatic repack...\n");

    if (!new_kernel || new_kernel_size == 0) {
        tools_loge("repack requires a non-empty kernel image\n");
        return -1;
    }

    bootsign_material_t *sign_mat = NULL;
    avbsign_key_t *avb_key = NULL;
    avbsign_opts_t eff_avb_opts;
    uint8_t *orig_vbmeta = NULL;
    if (load_effective_signer(orig_boot_path, sign_opts, &sign_mat, &avb_key, &eff_avb_opts) != 0) {
        return -1;
    }

    FILE *f_orig = fopen(orig_boot_path, "rb");
    if (!f_orig) {
        bootsign_free(sign_mat);
        avbsign_free_key(avb_key);
        return -1;
    }

    struct boot_img_hdr hdr;
    struct avb_footer avb;
    uint32_t extracted_size = 0;
    fread(&hdr, sizeof(hdr), 1, f_orig);

    if (memcmp(hdr.magic, "ANDROID!", 8) != 0) {
        tools_logi("Not a valid Android Boot Image.\n");
        fclose(f_orig);
        bootsign_free(sign_mat);
        avbsign_free_key(avb_key);
        return -2;
    }

    fseek(f_orig, 0, SEEK_END);
    long total_size = ftell(f_orig);
    long orig_total_size = total_size;

    // The AVB footer is the last sizeof(avb) bytes of the image.  Without its
    // magic the tail is opaque and is only copied back verbatim further down.
    memset(&avb, 0, sizeof(avb));
    int has_avb = 0;
    uint64_t old_vbmeta_offset = 0, old_vbmeta_size = 0;
    uint64_t new_image_size = 0, new_vbmeta_offset = 0;
    if (total_size >= (long)sizeof(avb) &&
        fseek(f_orig, total_size - (long)sizeof(avb), SEEK_SET) == 0 &&
        fread(&avb, sizeof(avb), 1, f_orig) == 1 &&
        memcmp(avb.magic, AVB_FOOTER_MAGIC, sizeof(avb.magic)) == 0) {
        has_avb = 1;
    }
    if (sign_mat && has_avb) {
        tools_logi("Signing with certificate: replacing original AVB footer with BootSignature v1\n");
        has_avb = 0;
    }

    uint32_t header_ver = hdr.unused[0];
    if (header_ver > 10){header_ver = 0;extracted_size = hdr.unused[0];}
    uint32_t page_size = (header_ver >= 3) ? 4096 : hdr.page_size;
    uint32_t fmt_size =  (header_ver >= 3) ? hdr.kernel_addr : hdr.ramdisk_size;

    tools_logi("Header Version: %u, Page Size: %u, fmt_size: %u\n", header_ver, page_size,fmt_size);

    uint8_t *old_k_full = malloc(hdr.kernel_size);
    fseek(f_orig, page_size, SEEK_SET);
    fread(old_k_full, 1, hdr.kernel_size, f_orig);

    uint8_t *extracted_dtb = NULL;
    uint32_t dtb_size = 0;
    uint8_t *final_k_buf = NULL;
    uint32_t final_k_size = 0;
    uint8_t *compressed_buf = NULL;

    if (!new_kernel) {
        /* Re-sign existing boot image without modifying the kernel payload */
        tools_logi("Reusing original kernel (%u bytes) without recompression\n", hdr.kernel_size);
        compressed_buf = old_k_full;
        final_k_buf = old_k_full;
        final_k_size = hdr.kernel_size;
        old_k_full = NULL;
    } else {
        compress_head k_head;
        memcpy(&k_head, old_k_full, sizeof(k_head));
        int method = detect_compress_method(k_head);

        //  DTB (v1/v2)
        if (header_ver < 3) {
            int dtb_off = find_dtb_offset(old_k_full, hdr.kernel_size);
            if (dtb_off > 0) {
                dtb_size = hdr.kernel_size - dtb_off;
                extracted_dtb = malloc(dtb_size);
                memcpy(extracted_dtb, old_k_full + dtb_off, dtb_size);
                tools_logi("Detected DTB appended to kernel. Size: %u\n", dtb_size);
            }
        }
        free(old_k_full);
        old_k_full = NULL;

        uint8_t *raw_k_buf = (uint8_t *)new_kernel;
        uint32_t raw_k_size = new_kernel_size;

        final_k_buf = raw_k_buf;
        final_k_size = raw_k_size;

        if (method == 1) {
            tools_logi("Compressing new kernel with GZIP...\n");
            if (compress_gzip(raw_k_buf, raw_k_size, &compressed_buf, &final_k_size) == 0) {
                final_k_buf = compressed_buf;
            }
        }
        if (method == 2) {
            tools_logi("Compressing new kernel with LZ4...\n");
            if (compress_lz4(raw_k_buf, raw_k_size, &compressed_buf, &final_k_size, k_head) == 0) {
                final_k_buf = compressed_buf;
            }
        }
        if (method == 3) {
            tools_logi("Compressing new kernel with LZ4 Legacy...\n");
            if (compress_lz4_le(raw_k_buf, raw_k_size, &compressed_buf, &final_k_size, k_head) == 0) {
                final_k_buf = compressed_buf;
            }
        }
        if (method == 4) {
            tools_logi(" Kernel uses zstd, we have not supported it yet, please report to dev\n");
            if (extracted_dtb) free(extracted_dtb);
            fclose(f_orig);
            bootsign_free(sign_mat);
            avbsign_free_key(avb_key);
            return -1;
        }

        if (method == 5) { // BZIP2
            tools_logi(" Compressing new kernel with BZIP2 (Level 9)...\n");

            unsigned int max_out_size = (unsigned int)(raw_k_size * 1.01) + 600;
            compressed_buf = (uint8_t *)malloc(max_out_size);
            if (!compressed_buf) {
                if (extracted_dtb) free(extracted_dtb);
                fclose(f_orig);
                bootsign_free(sign_mat);
                avbsign_free_key(avb_key);
                return -1;
            }

            unsigned int final_size = max_out_size;
            unsigned int source_size = (unsigned int)raw_k_size;

            int ret = BZ2_bzBuffToBuffCompress((char*)compressed_buf, &final_size, (char*)raw_k_buf, source_size, 9, 0, 30);

            if (ret == BZ_OK) {
                final_k_buf = compressed_buf;
                final_k_size = final_size;
                tools_logi("BZIP2 compression complete. Size: %u bytes\n", final_k_size);
            } else {
                tools_loge("BZIP2 compression failed: %d\n", ret);
                free(compressed_buf);
                compressed_buf = NULL;
                if (extracted_dtb) free(extracted_dtb);
                fclose(f_orig);
                bootsign_free(sign_mat);
                avbsign_free_key(avb_key);
                return -1;
            }
        }
        if (method == 6 || method == 7) {
            tools_logi(" Original was XZ/LZMA. Repacking as GZIP for compatibility...\n");
            if (compress_gzip(raw_k_buf, raw_k_size, &compressed_buf, &final_k_size) == 0) {
                final_k_buf = compressed_buf;
                method = 1;
                tools_logi("Repacked as GZIP. New Size: %u bytes\n", final_k_size);
            } else {
                tools_loge("GZIP compression failed during XZ-to-GZIP conversion.\n");
                if (extracted_dtb) free(extracted_dtb);
                fclose(f_orig);
                bootsign_free(sign_mat);
                avbsign_free_key(avb_key);
                return -1;
            }
        }
    }
    tools_logi("Final kernel size after compression (if applied): %u bytes\n", final_k_size);
    uint32_t old_k_aligned = ALIGN(hdr.kernel_size, page_size);
    uint32_t rest_data_offset = page_size + old_k_aligned;
    uint32_t rest_data_size = (total_size > rest_data_offset) ? (total_size - rest_data_offset) : 0;
    hdr.kernel_size = final_k_size + dtb_size;
    uint32_t new_k_total_aligned = ALIGN(hdr.kernel_size, page_size);
    uint32_t checksum_aligned = ALIGN(fmt_size , page_size);
    uint32_t footer_reserve = has_avb ? (uint32_t)sizeof(avb) : 0;

    /*
     * Repacking only changes the padded kernel size, so everything behind the
     * kernel - the AVB metadata included - moves by that same delta.  Derive the
     * new metadata offset from the footer of the original image instead of
     * searching the image for an "AVB0" header: a boot image can contain more
     * than one (an embedded GKI certificate next to the metadata the device is
     * verified against) and only the footer says which one belongs to this
     * partition.  If the metadata cannot be located, or would not survive the
     * repack, fail before writing anything instead of pointing the output
     * footer at the wrong blob.
     */
    if (has_avb) {
        uint64_t old_image_size = avb_read_be64(avb.image_size);
        old_vbmeta_offset = avb_read_be64(avb.vbmeta_offset);
        old_vbmeta_size = avb_read_be64(avb.vbmeta_size);
        int64_t delta = (int64_t)new_k_total_aligned - (int64_t)old_k_aligned;
        uint64_t orig_footer_offset = (uint64_t)total_size - footer_reserve;
        uint8_t magic[4];
        const char *err = NULL;

        tools_logi("AVB footer: image_size=%llu, vbmeta_offset=%llu, vbmeta_size=%llu, shift=%lld\n",
                   (unsigned long long)old_image_size, (unsigned long long)old_vbmeta_offset,
                   (unsigned long long)old_vbmeta_size, (long long)delta);

        if (avb_read_be32(avb.version) != AVB_FOOTER_VERSION) {
            err = "unsupported AVB footer version";
        } else if (old_image_size < (uint64_t)page_size + old_k_aligned) {
            err = "AVB image_size does not cover the kernel";
        } else if (old_vbmeta_offset < old_image_size || old_vbmeta_offset > orig_footer_offset) {
            err = "AVB vbmeta_offset points outside the image";
        } else if (old_vbmeta_size < AVB_VBMETA_MIN_SIZE ||
                   old_vbmeta_size > orig_footer_offset - old_vbmeta_offset) {
            err = "AVB vbmeta_size does not fit the image";
        } else if (fseek(f_orig, (long)old_vbmeta_offset, SEEK_SET) != 0 ||
                   fread(magic, 1, sizeof(magic), f_orig) != sizeof(magic) ||
                   memcmp(magic, "AVB0", sizeof(magic)) != 0) {
            err = "AVB vbmeta_offset does not point at a vbmeta image";
        } else {
            new_image_size = (uint64_t)((int64_t)old_image_size + delta);
            new_vbmeta_offset = (uint64_t)((int64_t)old_vbmeta_offset + delta);
            if (new_image_size < (uint64_t)page_size + new_k_total_aligned) {
                err = "AVB image_size would not cover the repacked kernel";
            } else if (new_vbmeta_offset < new_image_size) {
                err = "AVB vbmeta_offset would precede the repacked image";
            }
        }

        if (err) {
            tools_loge("%s, refusing to write a broken AVB footer\n", err);
            if (compressed_buf) free(compressed_buf);
            if (extracted_dtb) free(extracted_dtb);
            fclose(f_orig);
            bootsign_free(sign_mat);
            avbsign_free_key(avb_key);
            return -5;
        }

        if (avb_key) {
            orig_vbmeta = malloc((size_t)old_vbmeta_size);
            if (!orig_vbmeta ||
                fseek(f_orig, (long)old_vbmeta_offset, SEEK_SET) != 0 ||
                fread(orig_vbmeta, 1, (size_t)old_vbmeta_size, f_orig) != (size_t)old_vbmeta_size) {
                tools_loge("Failed reading original AVB0 metadata for re-signing\n");
                free(orig_vbmeta);
                if (compressed_buf) free(compressed_buf);
                if (extracted_dtb) free(extracted_dtb);
                fclose(f_orig);
                avbsign_free_key(avb_key);
                return -5;
            }
        }
    }

    uint8_t *rest_buf_tmp = NULL;
    uint8_t *rest_buf = NULL;
    uint8_t *tail_buf = NULL;
    uint32_t tail_data_len = 0;
    uint32_t tail_reserve = 0;
    uint32_t rest_buf_offset = 0;
    uint32_t rest_sections_end = 0;
    size_t old_v1_sig_len = 0;
    if (rest_data_size > footer_reserve) {
        uint32_t tail_read_size = rest_data_size - footer_reserve;
        rest_buf_tmp = calloc(1, tail_read_size);
        if (!rest_buf_tmp) {
            if (compressed_buf) free(compressed_buf);
            if (extracted_dtb) free(extracted_dtb);
            fclose(f_orig);
            bootsign_free(sign_mat);
            return -3;
        }
        fseek(f_orig, rest_data_offset, SEEK_SET);
        if (fread(rest_buf_tmp, 1, tail_read_size, f_orig) != tail_read_size) {
            free(rest_buf_tmp);
            if (compressed_buf) free(compressed_buf);
            if (extracted_dtb) free(extracted_dtb);
            fclose(f_orig);
            bootsign_free(sign_mat);
            return -3;
        }

        rest_sections_end = compute_rest_sections_end(
            &hdr, header_ver, page_size, fmt_size, extracted_size, tail_read_size);

        if (sign_mat) {
            if (rest_sections_end < tail_read_size &&
                bootsign_v1_detect(rest_buf_tmp + rest_sections_end,
                                   tail_read_size - rest_sections_end, &old_v1_sig_len)) {
                tools_logi("Stripping previous BootSignature v1 (%zu bytes) before re-signing\n", old_v1_sig_len);
            }
            for (uint32_t i = rest_sections_end; i > 0; i--) {
                if (rest_buf_tmp[i - 1] != 0) {
                    rest_buf_offset = i;
                    break;
                }
            }
        } else if (avb_key) {
            /* Exclude the old AVB0 block (if any) so we can overwrite it cleanly with the new signature */
            uint32_t payload_rest_limit = rest_sections_end;
            if (has_avb && old_vbmeta_offset >= rest_data_offset) {
                uint64_t rel_vb = old_vbmeta_offset - rest_data_offset;
                payload_rest_limit = rel_vb < tail_read_size ? (uint32_t)rel_vb : tail_read_size;
            } else if (!has_avb && rest_sections_end < tail_read_size &&
                       bootsign_v1_detect(rest_buf_tmp + rest_sections_end,
                                          tail_read_size - rest_sections_end, &old_v1_sig_len)) {
                tools_logi("Stripping previous BootSignature v1 (%zu bytes) before AVB 2.0 signing\n", old_v1_sig_len);
            }
            for (uint32_t i = payload_rest_limit; i > 0; i--) {
                if (rest_buf_tmp[i - 1] != 0) {
                    rest_buf_offset = i;
                    break;
                }
            }
        } else {
            for (uint32_t i = tail_read_size; i > 0; i--) {
                if (rest_buf_tmp[i - 1] != 0) {
                    rest_buf_offset = i;
                    break;
                }
            }

            uint32_t trailer_start = 0;
            uint32_t protected_end = compute_rest_protected_end(
                &hdr, header_ver, page_size, fmt_size, extracted_size, rest_data_offset,
                has_avb, old_vbmeta_offset, old_vbmeta_size, tail_read_size);
            if (rest_buf_offset > 0 &&
                find_tail_trailer(rest_buf_tmp, tail_read_size, rest_buf_offset, protected_end, &trailer_start)) {
                tail_data_len = rest_buf_offset - trailer_start;
                tail_reserve = tail_read_size - trailer_start;
                tail_buf = malloc(tail_data_len);
                if (!tail_buf) {
                    free(rest_buf_tmp);
                    if (compressed_buf) free(compressed_buf);
                    if (extracted_dtb) free(extracted_dtb);
                    fclose(f_orig);
                    bootsign_free(sign_mat);
                    return -3;
                }
                memcpy(tail_buf, rest_buf_tmp + trailer_start, tail_data_len);
                tools_logi("Preserving tail trailer separately: offset=%u, size=%u bytes (tail_reserve=%u)\n",
                           rest_data_offset + trailer_start, tail_data_len, tail_reserve);

                rest_buf_offset = 0;
                for (uint32_t i = trailer_start; i > 0; i--) {
                    if (rest_buf_tmp[i - 1] != 0) {
                        rest_buf_offset = i;
                        break;
                    }
                }
            }
        }

        if (rest_buf_offset == 0) {
            free(rest_buf_tmp);
            rest_data_size = 0;
        } else if (rest_buf_offset > rest_data_size / 3 * 2) {
            tools_logi("warning: overload size of rest data, kptools may crash,Rest data size: %u bytes, Actual used size: %u bytes\n", rest_data_size, rest_buf_offset);
            rest_buf = rest_buf_tmp;
            rest_data_size = rest_buf_offset;
        } else {
            rest_buf = malloc(rest_buf_offset);
            if (!rest_buf) {
                free(tail_buf);
                free(rest_buf_tmp);
                if (compressed_buf) free(compressed_buf);
                if (extracted_dtb) free(extracted_dtb);
                fclose(f_orig);
                bootsign_free(sign_mat);
                return -3;
            }
            memcpy(rest_buf, rest_buf_tmp, rest_buf_offset);
            tools_logi("Rest data size: %u bytes, Actual used size: %u bytes\n", rest_data_size, rest_buf_offset);
            rest_data_size = rest_buf_offset;
            free(rest_buf_tmp);
        }
    } else {
        rest_data_size = 0;
    }
    fclose(f_orig);

    // Keep the original image size unless the repacked kernel, non-zero tail,
    // full AVB metadata (including trailing zeros), pinned trailer, or AVB footer needs more room.
    uint64_t min_content_end = (uint64_t)page_size + (uint64_t)new_k_total_aligned + (uint64_t)rest_data_size;
    if (has_avb && new_vbmeta_offset + old_vbmeta_size > min_content_end) {
        min_content_end = new_vbmeta_offset + old_vbmeta_size;
    }
    uint64_t min_total_size = min_content_end + (uint64_t)tail_reserve + (uint64_t)footer_reserve;
    if (min_total_size > (uint64_t)total_size) {
        total_size = (long)ALIGN(min_total_size, (uint64_t)page_size);
        tools_logi("Tail no longer fits, growing image to %ld bytes\n", total_size);
    }

    /* Only boot image header versions 0..2 carry an id[8] digest field.
     * On v3/v4 offset 576..607 lies inside cmdline[1536] and must never be overwritten. */
    uint32_t use_sha256 = is_sha256(hdr.id);
    if (header_ver < 3 && use_sha256 != 1) {
        BYTE buf[SHA256_BLOCK_SIZE];
        uint64_t rest_off = (uint64_t)checksum_aligned;

        if (use_sha256) {
            SHA256_CTX ctx;
            sha256_init(&ctx);
            sha256_update(&ctx, (const BYTE *)final_k_buf, final_k_size);
            if (extracted_dtb && dtb_size > 0) {
                sha256_update(&ctx, (const BYTE *)extracted_dtb, dtb_size);
            }
            sha256_update(&ctx, (const BYTE *)&hdr.kernel_size, 4);
            sha256_update_rest(&ctx, rest_buf, rest_data_size, 0, fmt_size);
            sha256_update(&ctx, (const BYTE *)&fmt_size, sizeof(fmt_size));

            sha256_update_rest(&ctx, rest_buf, rest_data_size, rest_off, hdr.second_size);
            sha256_update(&ctx, (const BYTE *)&hdr.second_size, 4);
            tools_logi("second_size=%u\n", hdr.second_size);
            if (hdr.second_size > 0) {
                rest_off += ALIGN((uint64_t)hdr.second_size, (uint64_t)page_size);
            }
            if (extracted_size) {
                tools_logi("extracted_size=%u\n", extracted_size);
                sha256_update_rest(&ctx, rest_buf, rest_data_size, rest_off, extracted_size);
                sha256_update(&ctx, (const BYTE *)&extracted_size, 4);
                rest_off += ALIGN((uint64_t)extracted_size, (uint64_t)page_size);
            }
            if (header_ver == 1 || header_ver == 2) {
                tools_logi("recovery_dtbo_size=%u\n", hdr.recovery_dtbo_size);
                sha256_update_rest(&ctx, rest_buf, rest_data_size, rest_off, hdr.recovery_dtbo_size);
                sha256_update(&ctx, (const BYTE *)&hdr.recovery_dtbo_size, 4);
                rest_off += ALIGN((uint64_t)hdr.recovery_dtbo_size, (uint64_t)page_size);
            }
            if (header_ver == 2) {
                tools_logi("dtb_size=%u\n", hdr.dtb_size);
                sha256_update_rest(&ctx, rest_buf, rest_data_size, rest_off, hdr.dtb_size);
                sha256_update(&ctx, (const BYTE *)&hdr.dtb_size, 4);
            }

            sha256_final(&ctx, buf);
            memcpy(hdr.id, buf, 32);
        } else {
            SHA1_CTX ctx;
            sha1_init(&ctx);
            sha1_update(&ctx, (const BYTE *)final_k_buf, final_k_size);
            if (extracted_dtb && dtb_size > 0) {
                sha1_update(&ctx, (const BYTE *)extracted_dtb, dtb_size);
            }
            sha1_update(&ctx, (const BYTE *)&hdr.kernel_size, 4);
            sha1_update_rest(&ctx, rest_buf, rest_data_size, 0, fmt_size);
            sha1_update(&ctx, (const BYTE *)&fmt_size, sizeof(fmt_size));

            sha1_update_rest(&ctx, rest_buf, rest_data_size, rest_off, hdr.second_size);
            sha1_update(&ctx, (const BYTE *)&hdr.second_size, 4);
            if (hdr.second_size > 0) {
                rest_off += ALIGN((uint64_t)hdr.second_size, (uint64_t)page_size);
            }
            tools_logi("second_size=%u,offset=%llu\n", hdr.second_size,
                       (unsigned long long)(rest_off + rest_data_offset));
            if (extracted_size) {
                tools_logi("extracted_size=%u,offset=%llu\n", extracted_size,
                           (unsigned long long)(rest_off + rest_data_offset));
                sha1_update_rest(&ctx, rest_buf, rest_data_size, rest_off, extracted_size);
                sha1_update(&ctx, (const BYTE *)&extracted_size, 4);
                rest_off += ALIGN((uint64_t)extracted_size, (uint64_t)page_size);
            }

            if (header_ver == 1 || header_ver == 2) {
                tools_logi("recovery_dtbo_size=%u,offset=%llu\n", hdr.recovery_dtbo_size,
                           (unsigned long long)(rest_off + rest_data_offset));
                sha1_update_rest(&ctx, rest_buf, rest_data_size, rest_off, hdr.recovery_dtbo_size);
                sha1_update(&ctx, (const BYTE *)&hdr.recovery_dtbo_size, 4);
                rest_off += ALIGN((uint64_t)hdr.recovery_dtbo_size, (uint64_t)page_size);
            }

            if (header_ver == 2) {
                tools_logi("dtb_size=%u,dtb_addr=%llu\n", hdr.dtb_size, (unsigned long long)hdr.dtb_addr);
                sha1_update_rest(&ctx, rest_buf, rest_data_size, rest_off, hdr.dtb_size);
                sha1_update(&ctx, (const BYTE *)&hdr.dtb_size, 4);
            }

            sha1_final(&ctx, buf);
            memcpy(hdr.id, buf, 20);
        }
    }
    FILE *f_out = fopen(out_boot_path, "wb");
    if (!f_out) {
        if (compressed_buf) free(compressed_buf);
        if (extracted_dtb) free(extracted_dtb);
        if (rest_buf) free(rest_buf);
        if (tail_buf) free(tail_buf);
        bootsign_free(sign_mat);
        return -4;
    }

    fwrite(&hdr, sizeof(hdr), 1, f_out);
    fseek(f_out, page_size, SEEK_SET);

    fwrite(final_k_buf, 1, final_k_size, f_out);
    if (extracted_dtb) {
        fwrite(extracted_dtb, 1, dtb_size, f_out);
    }
    tools_logi("dtb_size=%d\n",dtb_size);

    // A seek alone does not extend the file when nothing follows the kernel.
    if (new_k_total_aligned > hdr.kernel_size) {
        fseek(f_out, page_size + new_k_total_aligned - 1, SEEK_SET);
        fputc(0, f_out);
    }

    if (rest_buf) {
        // write exactly the rest data; any slack up to total_size is zero-padded below
        fwrite(rest_buf, 1, rest_data_size, f_out);
    }

    int footer_written = 0;
    uint64_t signed_payload_end = (uint64_t)page_size + (uint64_t)new_k_total_aligned + (uint64_t)rest_sections_end;
    if (avb_key && !has_avb) {
        new_image_size = ALIGN(signed_payload_end, (uint64_t)page_size);
        new_vbmeta_offset = new_image_size;
    }

    if (sign_mat) {
        long current_pos = ftell(f_out);
        if ((uint64_t)current_pos < signed_payload_end) {
            if (write_zero_bytes(f_out, (long)(signed_payload_end - (uint64_t)current_pos)) != 0) {
                fclose(f_out);
                if (compressed_buf) free(compressed_buf);
                if (extracted_dtb) free(extracted_dtb);
                if (rest_buf) free(rest_buf);
                if (tail_buf) free(tail_buf);
                free(orig_vbmeta);
                bootsign_free(sign_mat);
                avbsign_free_key(avb_key);
                return -4;
            }
        }
    } else if (avb_key) {
        /* Pad payload cleanly up to new_vbmeta_offset before hashing & writing new AVB0 */
        long current_pos = ftell(f_out);
        if ((uint64_t)current_pos > new_image_size) {
            tools_loge("Repacked payload (%ld) exceeds AVB image_size (%llu)\n",
                       current_pos, (unsigned long long)new_image_size);
            fclose(f_out);
            if (compressed_buf) free(compressed_buf);
            if (extracted_dtb) free(extracted_dtb);
            if (rest_buf) free(rest_buf);
            if (tail_buf) free(tail_buf);
            free(orig_vbmeta);
            avbsign_free_key(avb_key);
            return -6;
        }
        if ((uint64_t)current_pos < new_vbmeta_offset) {
            if (write_zero_bytes(f_out, (long)(new_vbmeta_offset - (uint64_t)current_pos)) != 0) {
                fclose(f_out);
                if (compressed_buf) free(compressed_buf);
                if (extracted_dtb) free(extracted_dtb);
                if (rest_buf) free(rest_buf);
                if (tail_buf) free(tail_buf);
                free(orig_vbmeta);
                avbsign_free_key(avb_key);
                return -4;
            }
        }
    } else {
        long current_pos = ftell(f_out);
        long footer_pos = total_size - (long)footer_reserve;
        long tail_pos = footer_pos - (long)tail_reserve;
        if (current_pos <= tail_pos) {
            if (write_zero_bytes(f_out, tail_pos - current_pos) != 0) {
                fclose(f_out);
                if (compressed_buf) free(compressed_buf);
                if (extracted_dtb) free(extracted_dtb);
                if (rest_buf) free(rest_buf);
                if (tail_buf) free(tail_buf);
                return -4;
            }
            if (tail_buf && tail_data_len > 0) {
                fwrite(tail_buf, 1, tail_data_len, f_out);
            }
            long post_tail_pos = ftell(f_out);
            if (post_tail_pos < footer_pos && write_zero_bytes(f_out, footer_pos - post_tail_pos) != 0) {
                fclose(f_out);
                if (compressed_buf) free(compressed_buf);
                if (extracted_dtb) free(extracted_dtb);
                if (rest_buf) free(rest_buf);
                if (tail_buf) free(tail_buf);
                return -4;
            }
            if (has_avb) {
                // Footer of the original image, copied byte for byte.  Its pointers are
                // rewritten below, once the metadata is confirmed to be intact at its
                // new offset.
                fwrite(&avb, 1, sizeof(avb), f_out);
                footer_written = 1;
            }
        } else {
            tools_loge("Repacked image ends at %ld, no room for %s at %ld\n",
                       current_pos, tail_buf ? "tail trailer" : (has_avb ? "the AVB footer" : "tail padding"),
                       tail_pos);
        }
    }

    fclose(f_out);
    if (compressed_buf) free(compressed_buf);
    if (extracted_dtb) free(extracted_dtb);
    if (rest_buf) free(rest_buf);
    if (tail_buf) free(tail_buf);

    if (sign_mat) {
        uint8_t *sig_der = NULL;
        size_t sig_der_len = 0;
        int src = bootsign_v1_sign_file(sign_mat, out_boot_path, signed_payload_end, &sig_der, &sig_der_len);
        bootsign_free(sign_mat);
        if (src != 0) {
            return -7;
        }
        FILE *f_sig = fopen(out_boot_path, "r+b");
        if (!f_sig || fseek(f_sig, (long)signed_payload_end, SEEK_SET) != 0 ||
            fwrite(sig_der, 1, sig_der_len, f_sig) != sig_der_len) {
            if (f_sig) fclose(f_sig);
            free(sig_der);
            tools_loge("Cannot append BootSignature to %s\n", out_boot_path);
            return -7;
        }
        uint64_t old_signed_end = (uint64_t)rest_data_offset + (uint64_t)rest_sections_end + (uint64_t)old_v1_sig_len;
        uint64_t new_signed_end = signed_payload_end + (uint64_t)sig_der_len;
        if ((uint64_t)orig_total_size > old_signed_end && (uint64_t)orig_total_size > new_signed_end) {
            if (write_zero_bytes(f_sig, (long)((uint64_t)orig_total_size - new_signed_end)) != 0) {
                fclose(f_sig);
                free(sig_der);
                tools_loge("Cannot pad signed boot image %s\n", out_boot_path);
                return -7;
            }
        }
        fclose(f_sig);
        free(sig_der);
        tools_logi("- Signed boot image with BootSignature v1 at offset %llu (%zu bytes)\n",
                   (unsigned long long)signed_payload_end, sig_der_len);
    } else if (avb_key) {
        uint8_t *new_vbmeta = NULL;
        size_t new_vbmeta_size = 0;
        int avb_rc = avbsign_build_vbmeta(avb_key, &eff_avb_opts, out_boot_path, new_image_size,
                                          orig_vbmeta, (size_t)old_vbmeta_size,
                                          &new_vbmeta, &new_vbmeta_size);
        free(orig_vbmeta);
        orig_vbmeta = NULL;
        avbsign_free_key(avb_key);
        avb_key = NULL;
        if (avb_rc != 0) {
            return -7;
        }

        uint64_t min_final = ALIGN(new_vbmeta_offset + (uint64_t)new_vbmeta_size + AVB_FOOTER_SIZE, (uint64_t)page_size);
        uint64_t final_total = (uint64_t)orig_total_size;
        if (has_avb) {
            if (new_vbmeta_offset + (uint64_t)new_vbmeta_size + AVB_FOOTER_SIZE > final_total) {
                tools_loge("New AVB0 (%zu bytes at %llu) does not fit in partition image (%llu bytes)\n",
                           new_vbmeta_size, (unsigned long long)new_vbmeta_offset,
                           (unsigned long long)final_total);
                free(new_vbmeta);
                return -6;
            }
        } else if (min_final > final_total) {
            final_total = min_final;
        }

        FILE *f_avb = fopen(out_boot_path, "r+b");
        if (!f_avb || fseek(f_avb, (long)new_vbmeta_offset, SEEK_SET) != 0 ||
            fwrite(new_vbmeta, 1, new_vbmeta_size, f_avb) != new_vbmeta_size) {
            if (f_avb) fclose(f_avb);
            free(new_vbmeta);
            tools_loge("Cannot write AVB0 VBMeta to %s\n", out_boot_path);
            return -7;
        }
        uint64_t footer_off = final_total - AVB_FOOTER_SIZE;
        uint64_t after_vb = new_vbmeta_offset + (uint64_t)new_vbmeta_size;
        if (after_vb < footer_off && write_zero_bytes(f_avb, (long)(footer_off - after_vb)) != 0) {
            fclose(f_avb);
            free(new_vbmeta);
            tools_loge("Cannot zero-pad AVB image %s\n", out_boot_path);
            return -7;
        }

        struct avb_footer new_ft;
        memset(&new_ft, 0, sizeof(new_ft));
        memcpy(new_ft.magic, AVB_FOOTER_MAGIC, 4);
        new_ft.version[3] = AVB_FOOTER_VERSION; /* BE32(1) */
        avb_write_be64(new_ft.image_size, new_image_size);
        avb_write_be64(new_ft.vbmeta_offset, new_vbmeta_offset);
        avb_write_be64(new_ft.vbmeta_size, (uint64_t)new_vbmeta_size);
        if (fwrite(&new_ft, sizeof(new_ft), 1, f_avb) != 1) {
            fclose(f_avb);
            free(new_vbmeta);
            tools_loge("Cannot write AVBf footer to %s\n", out_boot_path);
            return -7;
        }
        fclose(f_avb);
        tools_logi("- Signed boot image with AVB 2.0 at offset %llu (%zu bytes, footer at %llu)\n",
                   (unsigned long long)new_vbmeta_offset, new_vbmeta_size, (unsigned long long)footer_off);
        free(new_vbmeta);
    } else if (has_avb) {
        if (!footer_written) return -6;
        // Fail rather than point the footer at a metadata blob that the repack
        // did not preserve: an image with a wrong footer is rejected by AVB, and
        // a flashed one would be unusable.
        int rc = avb_preserve_metadata(orig_boot_path, old_vbmeta_offset, out_boot_path, new_vbmeta_offset,
                                       old_vbmeta_size, new_image_size);
        if (rc) return rc;
    }

    tools_logi("Repack completed: %s\n", out_boot_path);
    return 0;
}

int repack_bootimg_mem(const char *orig_boot_path,
                       const uint8_t *new_kernel, uint32_t new_kernel_size,
                       const char *out_boot_path) {
    return repack_bootimg_mem_signed(orig_boot_path, new_kernel, new_kernel_size, out_boot_path, NULL);
}

int repack_bootimg_signed(const char *orig_boot_path,
                          const char *new_kernel_path,
                          const char *out_boot_path,
                          const bootsign_opts_t *sign_opts) {
    if (!new_kernel_path) {
        tools_loge("repack requires a kernel path (-i/--kernel)\n");
        return -3;
    }
    struct stat kst;
    if (stat(new_kernel_path, &kst) != 0 || !S_ISREG(kst.st_mode)) {
        tools_loge("New kernel path is not a regular file: %s\n", new_kernel_path);
        return -3;
    }
    FILE *f_new_k = fopen(new_kernel_path, "rb");
    if (!f_new_k) {
        tools_loge("Cannot open new kernel %s\n", new_kernel_path);
        return -3;
    }
    fseek(f_new_k, 0, SEEK_END);
    long raw_k_size = ftell(f_new_k);
    fseek(f_new_k, 0, SEEK_SET);
    uint8_t *raw_k_buf = malloc(raw_k_size);
    if (!raw_k_buf) {
        fclose(f_new_k);
        return -3;
    }
    fread(raw_k_buf, 1, raw_k_size, f_new_k);
    fclose(f_new_k);

    int rc = repack_bootimg_mem_signed(orig_boot_path, raw_k_buf, (uint32_t)raw_k_size, out_boot_path, sign_opts);
    free(raw_k_buf);
    return rc;
}

int repack_bootimg(const char *orig_boot_path,
                   const char *new_kernel_path,
                   const char *out_boot_path) {
    return repack_bootimg_signed(orig_boot_path, new_kernel_path, out_boot_path, NULL);
}

int is_bootimg(const char *path)
{
    FILE *fp = fopen(path, "rb");
    if (!fp) return 0;
    char magic[8];
    size_t n = fread(magic, 1, sizeof(magic), fp);
    fclose(fp);
    return n == sizeof(magic) && !memcmp(magic, "ANDROID!", 8);
}

int patch_bootimg_signed(const char *bootimg_path, const char *kpimg_path, const char *out_boot_path,
                         const char *superkey, bool root_key, const char **additional,
                         extra_config_t *extra_configs, int extra_config_num,
                         const bootsign_opts_t *sign_opts)
{
    set_log_enable(true);
    tools_logi("patch boot image: %s\n", bootimg_path);

    if (!kpimg_path) tools_loge_exit("empty kpimg\n");
    if (!out_boot_path) tools_loge_exit("empty out image path\n");
    if (!superkey && !root_key) tools_loge_exit("empty superkey\n");

    if (sign_opts) {
        bootsign_material_t *probe_v1 = NULL;
        avbsign_key_t *probe_avb = NULL;
        avbsign_opts_t probe_opts;
        if (load_effective_signer(bootimg_path, sign_opts, &probe_v1, &probe_avb, &probe_opts) != 0) {
            set_log_enable(false);
            return -1;
        }
        bootsign_free(probe_v1);
        avbsign_free_key(probe_avb);
    }

    // read the compressed kernel segment from the boot image
    FILE *fp = fopen(bootimg_path, "rb");
    if (!fp) {
        tools_loge("Cannot open %s\n", bootimg_path);
        return -1;
    }

    struct boot_img_hdr hdr;
    fread(&hdr, sizeof(hdr), 1, fp);

    if (memcmp(hdr.magic, "ANDROID!", 8) != 0) {
        tools_loge("Invalid boot image magic.\n");
        fclose(fp);
        return -2;
    }

    uint32_t page_size = hdr.page_size;
    uint32_t kernel_offset = page_size; // Kernel starts after the first page
    if (hdr.unused[0] >= 3) {
        kernel_offset = 4096;
    }
    if (hdr.unused[0] > 10) {
        kernel_offset = page_size;
    }

    tools_logi("Kernel size: %u, Header Version: %u, Offset: %u\n", hdr.kernel_size, hdr.unused[0], kernel_offset);

    uint8_t *compressed = malloc(hdr.kernel_size);
    if (!compressed) {
        fclose(fp);
        return -3;
    }
    fseek(fp, kernel_offset, SEEK_SET);
    fread(compressed, 1, hdr.kernel_size, fp);
    fclose(fp);

    // decompress the kernel into memory
    uint8_t *raw = NULL;
    uint32_t raw_size = 0;
    int rc = auto_depress_to_mem(compressed, hdr.kernel_size, &raw, &raw_size, NULL);
    free(compressed);
    if (rc) {
        tools_loge("decompress kernel failed\n");
        return -4;
    }

    // patch the kernel in memory (patch_update_img_buf owns nothing of the input)
    char *patched = NULL;
    int patched_len = 0;
    rc = patch_update_img_buf((const char *)raw, (int)raw_size, kpimg_path, superkey, root_key,
                              additional, extra_configs, extra_config_num, &patched, &patched_len);
    free(raw);
    if (rc) {
        tools_loge("patch kernel failed\n");
        return -5;
    }

    // recompress with the original method, write the new boot image, and optionally sign it
    rc = repack_bootimg_mem_signed(bootimg_path, (const uint8_t *)patched, (uint32_t)patched_len,
                                   out_boot_path, sign_opts);

    free(patched);
    set_log_enable(false);
    return rc;
}

int patch_bootimg(const char *bootimg_path, const char *kpimg_path, const char *out_boot_path,
                  const char *superkey, bool root_key, const char **additional,
                  extra_config_t *extra_configs, int extra_config_num)
{
    return patch_bootimg_signed(bootimg_path, kpimg_path, out_boot_path, superkey, root_key,
                                additional, extra_configs, extra_config_num, NULL);
}

int cacluate_sha1(const char *file) {
    FILE *fp = fopen(file, "rb");
    if (!fp) {
        return -1;
    }
    SHA1_CTX ctx;
    sha1_init(&ctx);

    uint8_t *buffer = malloc(409600);
    size_t bytesRead;
    while ((bytesRead = fread(buffer, 1, sizeof(buffer), fp)) > 0) {
        sha1_update(&ctx, buffer, bytesRead);
    }
    fclose(fp);
    uint8_t hash[SHA1_BLOCK_SIZE];
    sha1_final(&ctx, hash);
    free(buffer);
    for (int i = 0; i < 20; i++) { 
        printf("%02x", hash[i]);
    }
    return 0;
}
