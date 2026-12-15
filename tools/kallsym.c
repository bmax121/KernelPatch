/* SPDX-License-Identifier: GPL-2.0-or-later */
/* 
 * Copyright (C) 2023 bmax121. All Rights Reserved.
 */

#define _GNU_SOURCE
#define __USE_GNU

#include <ctype.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <inttypes.h>

#include "bootimg.h"
#include "kallsym.h"
#include "order.h"
#include "insn.h"
#include "common.h"
#include "preset.h"

#define IKCFG_ST "IKCFG_ST"
#define IKCFG_ED "IKCFG_ED"
#include "zlib.h"

int find_ikconfig_blob(char *img, int32_t imglen, size_t *start, size_t *size)
{
    char *pos_start = memmem(img, imglen, IKCFG_ST, strlen(IKCFG_ST));
    if (!pos_start) return 1;

    size_t kcfg_start = pos_start - img + strlen(IKCFG_ST);
    char *pos_end = memmem(img + kcfg_start, imglen - kcfg_start, IKCFG_ED, strlen(IKCFG_ED));
    if (!pos_end) return 2;

    while (kcfg_start < (size_t)imglen && (img[kcfg_start] == '\0' || img[kcfg_start] == '\n')) {
        kcfg_start++;
    }

    size_t kcfg_bytes = pos_end - (img + kcfg_start);
    if (!kcfg_bytes) return 3;

    *start = kcfg_start;
    *size = kcfg_bytes;
    return 0;
}

// BTF blob (CONFIG_DEBUG_INFO_BTF) located by header magic, validated to reject
// false positives. Does not rely on __start_BTF/__stop_BTF symbols.
int find_btf_blob(char *img, int32_t imglen, size_t *start, size_t *size)
{
    const uint8_t magic[4] = { 0x9f, 0xeb, 0x01, 0x00 }; // magic 0xeb9f (LE) + version 1
    size_t off = 0;
    while (off + 24 <= (size_t)imglen) {
        char *p = memmem(img + off, imglen - off, magic, sizeof(magic));
        if (!p) break;
        size_t o = p - img;

        const uint8_t *h = (const uint8_t *)p;
        uint32_t hdr_len = h[4] | (h[5] << 8) | (h[6] << 16) | ((uint32_t)h[7] << 24);
        uint32_t type_off = h[8] | (h[9] << 8) | (h[10] << 16) | ((uint32_t)h[11] << 24);
        uint32_t type_len = h[12] | (h[13] << 8) | (h[14] << 16) | ((uint32_t)h[15] << 24);
        uint32_t str_off = h[16] | (h[17] << 8) | (h[18] << 16) | ((uint32_t)h[19] << 24);
        uint32_t str_len = h[20] | (h[21] << 8) | (h[22] << 16) | ((uint32_t)h[23] << 24);

        // offsets are relative to the end of the header
        uint64_t str_end = (uint64_t)hdr_len + str_off + str_len;
        int ok = hdr_len >= 24 && type_off == 0 && type_len > 0 && str_len > 0 &&
                 (uint64_t)type_off + type_len <= str_off && o + str_end <= (size_t)imglen &&
                 p[hdr_len + str_off] == '\0'; // BTF string section starts with a NUL

        if (ok) {
            *start = o;
            *size = (size_t)str_end;
            return 0;
        }
        off = o + sizeof(magic);
    }
    return 1;
}

int find_linux_banner(kallsym_t *info, char *img, int32_t imglen, void *opt)
{
    /*
	// todo: linux_proc_banner
  const char linux_banner[] =
        "Linux version " UTS_RELEASE " (" LINUX_COMPILE_BY "@"
        LINUX_COMPILE_HOST ") (" LINUX_COMPILER ") " UTS_VERSION "\n";
  Linux version 4.9.270-g862f51bac900-ab7613625 (android-build@abfarm-east4-101)
  (Android (7284624, based on r416183b) clang version 12.0.5
  (https://android.googlesource.com/toolchain/llvm-project
  c935d99d7cf2016289302412d708641d52d2f7ee)) #0 SMP PREEMPT Thu Aug 5 07:04:42
  UTC 2021
  */
    int32_t *kver = (int32_t *)opt;
    char linux_banner_prefix[] = "Linux version ";
    size_t prefix_len = strlen(linux_banner_prefix);

    char *imgend = img + imglen;
    char *banner = (char *)img;
    info->banner_num = 0;
    while ((banner = (char *)memmem(banner + 1, imgend - banner - 1, linux_banner_prefix, prefix_len)) != NULL) {
        if (isdigit(*(banner + prefix_len)) && *(banner + prefix_len + 1) == '.') {
            info->linux_banner_offset[info->banner_num++] = (int32_t)(banner - img);
            if (!kver){
                tools_logi("linux_banner %d: %s", info->banner_num, banner);
                tools_logi("linux_banner offset: 0x%lx\n", banner - img);
            }
        }
    }
    banner = img + info->linux_banner_offset[info->banner_num - 1];

    char *uts_release_start = banner + prefix_len;
    char *space = strchr(banner + prefix_len, ' ');

    char *dot = NULL;

    // VERSION
    info->version.major = (uint8_t)strtoul(uts_release_start, &dot, 10);
    // PATCHLEVEL
    info->version.minor = (uint8_t)strtoul(dot + 1, &dot, 10);
    // SUBLEVEL
    int32_t patch = (int32_t)strtoul(dot + 1, &dot, 10);
    info->version.patch = patch <= 256 ? patch : 255;
    if (kver) *kver = (info->version.major << 16) + (info->version.minor << 8) + info->version.patch;

    if(!kver)tools_logi("kernel version major: %d, minor: %d, patch: %d\n", info->version.major, info->version.minor,
               info->version.patch);
    return 0;
}


static int dump_kernel_config(kallsym_t *info, char *img, int32_t imglen)
{
    // todo:
    /*
  kernel configuration
  when CONFIG_IKCONFIG is enabled
  archived in GZip format between the magic string 'IKCFG_ST' and 'IKCFG_ED' in
  the built kernel.
  */
    tools_logw("not implemented\n");
    return 0;
}

static int find_token_table(kallsym_t *info, char *img, int32_t imglen, void *opt)
{
    char nums_syms[20] = { '\0' };
    for (int32_t i = 0; i < 10; i++)
        nums_syms[i * 2] = '0' + i;

    // We just check first 10 letters, not all letters are guaranteed to appear,
    // In fact, the previous numbers may not always appear too.
    char letters_syms[20] = { '\0' };
    for (int32_t i = 0; i < 10; i++)
        letters_syms[i * 2] = 'a' + i;

    char *pos = img;
    char *num_start = NULL;
    char *imgend = img + imglen;
    for (; pos < imgend; pos = num_start + 1) {
        num_start = (char *)memmem(pos, imgend - pos, nums_syms, sizeof(nums_syms));
        if (!num_start) {
            tools_loge("find token_table error\n");
            return -1;
        }
        char *num_end = num_start + sizeof(nums_syms);
        if (!*num_end || !*(num_end + 1)) continue;

        char *letter = num_end;
        for (int32_t i = 0; letter < imgend && i < 'a' - '9' - 1; letter++) {
            if (!*letter) i++;
        }
        if (letter != (char *)memmem(letter, sizeof(letters_syms), letters_syms, sizeof(letters_syms))) continue;
        break;
    }

    // backward to start
    pos = num_start;
    for (int32_t i = 0; pos > img && i < '0' + 1; pos--) {
        if (!*pos) i++;
    }
    int32_t offset = pos + 2 - img;

    // align
    offset = align_ceil(offset, 4);

    info->kallsyms_token_table_offset = offset;

    tools_logi("kallsyms_token_table offset: 0x%08x\n", offset);

    // rebuild token_table
    pos = img + info->kallsyms_token_table_offset;
    for (int32_t i = 0; i < KSYM_TOKEN_NUMS; i++) {
        info->kallsyms_token_table[i] = pos;
        while (*(pos++)) {
        };
    }
    // tools_logi("token table: ");
    // for (int32_t i = 0; i < KSYM_TOKEN_NUMS; i++) {
    //   printf("%s ", info->kallsyms_token_table[i]);
    // }
    // printf("\n");
    return 0;
}

static int find_token_index(kallsym_t *info, char *img, int32_t imglen, void *opt)
{
    uint16_t le_index[KSYM_TOKEN_NUMS] = { 0 };
    uint16_t be_index[KSYM_TOKEN_NUMS] = { 0 };

    int32_t start = info->kallsyms_token_table_offset;
    int32_t offset = start;

    // build kallsyms_token_index according to kallsyms_token_table
    for (int32_t i = 0; i < KSYM_TOKEN_NUMS; i++) {
        uint16_t token_index = offset - start;
        le_index[i] = u16le(token_index);
        be_index[i] = u16be(token_index);
        while (img[offset++]) {
        };
    }
    // find kallsyms_token_index
    char *lepos = (char *)memmem(img, imglen, le_index, sizeof(le_index));
    char *bepos = (char *)memmem(img, imglen, be_index, sizeof(be_index));

    if (!lepos && !bepos) {
        tools_loge("kallsyms_token_index error\n");
        return -1;
    }
    tools_logi("endian: %s\n", lepos ? "little" : "big");

    char *pos = lepos ? lepos : bepos;
    info->is_be = lepos ? 0 : 1;

    info->kallsyms_token_index_offset = pos - img;

    tools_logi("kallsyms_token_index offset: 0x%08x\n", info->kallsyms_token_index_offset);
    return 0;
}

static int get_markers_elem_size(kallsym_t *info)
{
    if (info->kallsyms_markers_elem_size) return info->kallsyms_markers_elem_size;

    int32_t elem_size = info->asm_long_size;
    if (info->version.major < 4 || (info->version.major == 4 && info->version.minor < 20))
        elem_size = info->asm_PTR_size;

    return elem_size;
}

static int get_num_syms_elem_size(kallsym_t *info)
{
    // the same as kallsyms_markers
    int32_t elem_size = info->asm_long_size;
    if (info->version.major < 4 || (info->version.major == 4 && info->version.minor < 20))
        elem_size = info->asm_PTR_size;
    return elem_size;
}

static inline int get_addresses_elem_size(kallsym_t *info)
{
    return info->asm_PTR_size;
}

static inline int get_offsets_elem_size(kallsym_t *info)
{
    return info->asm_long_size;
}

static int32_t decode_relative_symbol_offset(kallsym_t *info, const char *entry)
{
    int32_t raw = (int32_t)int_unpack((void *)entry, get_offsets_elem_size(info), info->is_be);

    if (info->arch == X86_64 && info->has_absolute_percpu) {
        if (raw >= 0) return raw;
        return -1 - raw;
    }

    return (uint32_t)raw;
}

static int try_find_arm64_relo_table(kallsym_t *info, char *img, int32_t imglen)
{
    if (!info->try_relo) return 0;

    uint64_t min_va = ELF64_KERNEL_MIN_VA;
    uint64_t max_va = ELF64_KERNEL_MAX_VA;
    uint64_t kernel_va = max_va;
    int32_t cand = 0;
    int rela_num = 0;
    while (cand < imglen - 24) {
        uint64_t r_offset = uint_unpack(img + cand, 8, info->is_be);
        uint64_t r_info = uint_unpack(img + cand + 8, 8, info->is_be);
        uint64_t r_addend = uint_unpack(img + cand + 16, 8, info->is_be);
        uint32_t r_type = r_info & 0xffffffff;
        if ((r_offset & 0xffff000000000000) == 0xffff000000000000 && (r_type == 0x101 || r_type == 0x403)) {
            if (!(r_addend & 0xfff) && r_addend >= min_va && r_addend < kernel_va) kernel_va = r_addend;
            cand += 24;
            rela_num++;
        } else if (rela_num && !r_offset && !r_info && !r_addend) {
            cand += 24;
            rela_num++;
        } else {
            if (rela_num >= ARM64_RELO_MIN_NUM) break;
            cand += 8;
            rela_num = 0;
            kernel_va = max_va;
        }
    }

    int32_t cand_start = cand - 24 * rela_num;
    int32_t cand_end = cand - 24;
    while (1) {
        if (*(uint64_t *)(img + cand_end) && *(uint64_t *)(img + cand_end + 8) && *(uint64_t *)(img + cand_end + 16))
            break;
        cand_end -= 24;
    }
    cand_end += 24;

    rela_num = (cand_end - cand_start) / 24;
    if (rela_num < ARM64_RELO_MIN_NUM) {
        tools_logw("can't find arm64 relocation table\n");
        return 0;
    }

    if (!info->kernel_base && imglen >= 64 && uint_unpack(img + 56, 4, 0) == 0x644d5241) {
        /* An aligned addend can be the 2 MB base below the Image, rather than
         * the Image VA. Use the arm64 Image header's text_offset to form a
         * second candidate, but only if every relocation target fits it. */
        uint64_t text_offset = uint_unpack(img + 8, 8, 0);
        if (text_offset < 0x200000) {
            uint64_t first_target = UINT64_MAX;
            uint64_t last_target = 0;
            for (int32_t pos = cand_start; pos < cand_end; pos += 24) {
                uint64_t target = uint_unpack(img + pos, 8, info->is_be);
                if (!target) continue;
                if (target < first_target) first_target = target;
                if (target > last_target) last_target = target;
            }
            if (first_target != UINT64_MAX) {
                uint64_t image_va = (first_target & ~(uint64_t)(0x200000 - 1)) + text_offset;
                uint64_t last_file_offset = (uint64_t)imglen - 8;
                int guessed_base_outside = first_target < kernel_va || last_target < kernel_va ||
                                           last_target - kernel_va > last_file_offset;
                if (image_va <= first_target && image_va != kernel_va && guessed_base_outside &&
                    last_target - image_va <= last_file_offset) {
                    tools_logi("arm64 relocation base adjusted from 0x%" PRIx64 " using Image text_offset\n",
                               kernel_va);
                    kernel_va = image_va;
                }
            }
        }
    }

    if (info->kernel_base) {
        tools_logi("arm64 relocation kernel_va: 0x%" PRIx64 ", try: %" PRIx64 "\n", kernel_va, info->kernel_base);
        kernel_va = info->kernel_base;
    } else {
        info->kernel_base = kernel_va;
        tools_logi("arm64 relocation kernel_va: 0x%" PRIx64 "\n", kernel_va);
    }

    tools_logi("arm64 relocation table range: [0x%08x, 0x%08x), count: 0x%08x\n", cand_start, cand_end, rela_num);

    // apply relocations
    int32_t max_offset = imglen - 8;
    int32_t apply_num = 0;
    for (cand = cand_start; cand < cand_end; cand += 24) {
        uint64_t r_offset = uint_unpack(img + cand, 8, info->is_be);
        uint64_t r_info = uint_unpack(img + cand + 8, 8, info->is_be);
        uint64_t r_addend = uint_unpack(img + cand + 16, 8, info->is_be);
        if (!r_offset && !r_info && !r_addend) continue;
        if (r_offset <= kernel_va || r_offset >= max_va - imglen) {
            // tools_logw("warn ignore arm64 relocation r_offset: 0x%08lx at 0x%08x\n", r_offset, cand);
            continue;
        }

        int32_t offset = r_offset - kernel_va;
        if (offset < 0 || offset >= max_offset) {
            /*
             * Some vendor kernels (e.g. 5.4 qgki) carry a relocation whose target lies
             * just past the loaded image (init/bss tail). Skipping it and continuing lets
             * later relocations overwrite the kallsyms_offsets table with pointer values,
             * which corrupts the monotonic offset sequence and truncates symbol resolution
             * (memblock_phys_alloc_try_nid & co then cannot be found). Abort so the caller
             * retries with a pristine image, as before 47a5014.
             */
            info->try_relo = 0;
            return -1;
        }

        uint32_t r_type = r_info & 0xffffffff;
        if (r_type == 0x101) {
            r_addend += kernel_va;
        }

        uint64_t value = uint_unpack(img + offset, 8, info->is_be);
        if (value == r_addend) continue;
        *(uint64_t *)(img + offset) = value + r_addend;
        apply_num++;
    }
    if (apply_num) apply_num--;
    tools_logi("apply 0x%08x relocation entries\n", apply_num);

    if (apply_num) info->relo_applied = 1;

#if 0
#include <stdio.h>
    FILE *frelo = fopen("./kernel.relo", "wb+");
    int w_len = fwrite(img, 1, imglen, frelo);
    tools_logi("===== write relo kernel image: %d ====\n", w_len);
    fclose(frelo);
#endif

    return 0;
}

static int find_approx_addresses(kallsym_t *info, char *img, int32_t imglen)
{
    int32_t sym_num = 0;
    int32_t elem_size = info->asm_PTR_size;
    uint64_t prev_offset = 0;
    int32_t cand = 0;

    for (; cand < imglen - KSYM_MIN_NEQ_SYMS * elem_size; cand += elem_size) {
        uint64_t address = uint_unpack(img + cand, elem_size, info->is_be);
        if (!sym_num) { // first address
            if (address & 0xff) continue;
            if (elem_size == 4 && (address & 0xff800000) != 0xff800000) continue;
            if (elem_size == 8 && (address & 0xffff000000000000) != 0xffff000000000000) continue;
            prev_offset = address;
            sym_num++;
            continue;
        }
        if (address >= prev_offset) {
            prev_offset = address;
            if (sym_num++ >= KSYM_MIN_NEQ_SYMS) break;
        } else {
            prev_offset = 0;
            sym_num = 0;
        }
    }
    if (sym_num < KSYM_MIN_NEQ_SYMS) {
        tools_loge("find approximate kallsyms_addresses error\n");
        return -1;
    }

    cand -= KSYM_MIN_NEQ_SYMS * elem_size;
    int32_t approx_offset = cand;
    info->_approx_addresses_or_offsets_offset = approx_offset;

    // approximate kallsyms_addresses end
    prev_offset = 0;
    for (; cand < imglen; cand += elem_size) {
        uint64_t offset = uint_unpack(img + cand, elem_size, info->is_be);
        if (offset < prev_offset) break;
        prev_offset = offset;
    }
    // end is not include
    info->_approx_addresses_or_offsets_end = cand;
    info->has_relative_base = 0;
    int32_t approx_num_syms = (cand - approx_offset) / elem_size;
    info->_approx_addresses_or_offsets_num = approx_num_syms;
    tools_logi("approximate kallsyms_addresses range: [0x%08x, 0x%08x) "
               "count: 0x%08x\n",
               approx_offset, cand, approx_num_syms);

    //
    if (info->relo_applied) {
        tools_logw("mismatch relo applied, subsequent operations may be undefined\n");
    }

    return 0;
}

static int find_approx_offsets(kallsym_t *info, char *img, int32_t imglen)
{
    int32_t sym_num = 0;
    int32_t elem_size = info->asm_long_size;
    uint64_t prev_offset = 0;
    int32_t cand = 0;
    int32_t MAX_ZERO_OFFSET_NUM = 10;
    int32_t zero_offset_num = 0;
    for (; cand < imglen - KSYM_MIN_NEQ_SYMS * elem_size; cand += elem_size) {
        int64_t raw_offset = int_unpack(img + cand, elem_size, info->is_be);
        uint64_t offset = raw_offset < 0 ? (1ull << 32) + (uint32_t)(-raw_offset) : (uint32_t)raw_offset;
        if (!sym_num) {
            if (!raw_offset) continue;
            prev_offset = offset;
            sym_num++;
            continue;
        }
        if (offset == prev_offset) {
            continue;
        } else if (offset > prev_offset) {
            prev_offset = offset;
            if (sym_num++ >= KSYM_MIN_NEQ_SYMS) break;
        } else {
            prev_offset = 0;
            sym_num = 0;
        }
    }
    if (sym_num < KSYM_MIN_NEQ_SYMS) {
        tools_logw("find approximate kallsyms_offsets error\n");
        return -1;
    }
    cand -= KSYM_MIN_NEQ_SYMS * elem_size;
    for (;; cand -= elem_size)
        if (!int_unpack(img + cand, elem_size, info->is_be)) break;
    for (;; cand -= elem_size) {
        if (int_unpack(img + cand, elem_size, info->is_be)) break;
        if (zero_offset_num++ >= MAX_ZERO_OFFSET_NUM) break;
    }
    cand += elem_size;
    int32_t approx_offset = cand;
    info->_approx_addresses_or_offsets_offset = approx_offset;

    // approximate kallsyms_offsets end
    prev_offset = 0;
    for (; cand < imglen; cand += elem_size) {
        int64_t raw_offset = int_unpack(img + cand, elem_size, info->is_be);
        uint64_t offset = raw_offset < 0 ? (1ull << 32) + (uint32_t)(-raw_offset) : (uint32_t)raw_offset;
        if (offset < prev_offset) break;
        prev_offset = offset;
    }
    // the last symbol may not 4k alinged
    // end is not include
    int32_t end = cand;
    info->_approx_addresses_or_offsets_end = end;
    info->has_relative_base = 1;
    int32_t approx_num_syms = (end - approx_offset) / elem_size;
    info->_approx_addresses_or_offsets_num = approx_num_syms;
    // The real interval is contained in this approximate interval
    tools_logi("approximate kallsyms_offsets range: [0x%08x, 0x%08x) "
               "count: 0x%08x\n",
               approx_offset, end, approx_num_syms);
    return 0;
}

static int32_t find_approx_addresses_or_offset(kallsym_t *info, char *img, int32_t imglen)
{
    int32_t ret = 0;
    if ((info->arch == ARM64 || info->arch == X86_64) && info->is_64) {
        /*
         * Vendor arm64 kernels can carry kallsyms_offsets even on older
         * version strings such as 4.4, so don't gate the relative-base path
         * purely on the reported kernel version.
         */
        tools_logi("try kallsyms_offsets first for 64-bit relative-base kernel\n");
        ret = find_approx_offsets(info, img, imglen);
        if (!ret) return 0;
    }
    tools_logi("fallback to kallsyms_addresses scan\n");
    ret = find_approx_addresses(info, img, imglen);
    return ret;
}

/*
 * The first entry of kallsyms_addresses[] is normally the address the image is
 * loaded at, and kptools uses it as the base when it turns an entry into an
 * offset inside the image. Some kernels keep a run of zero entries (absolute
 * or stub symbols whose relocation was dropped) at the head of the table; the
 * base is then the first non-zero entry after that run. find_num_syms() only
 * records the prefix and never rewrites the image, so every reader of the
 * table head has to go through this helper.
 */
static uint64_t get_addresses_table_base(kallsym_t *info, char *img, int32_t imglen, int32_t pos, int32_t elem_size)
{
    int64_t base_pos = pos;
    /*
     * Any position inside the zero prefix behaves like the position that
     * follows it: the base is the first non-zero entry. This keeps the
     * candidate walk identical to the previous back-fill, without writing
     * to the image.
     */
    if (!info->has_relative_base && info->_zero_prefix_bytes > 0 && pos >= info->_approx_addresses_or_offsets_offset &&
        pos < (int64_t)info->_approx_addresses_or_offsets_offset + info->_zero_prefix_bytes) {
        base_pos = (int64_t)info->_approx_addresses_or_offsets_offset + info->_zero_prefix_bytes;
    }
    if (base_pos < 0 || base_pos + elem_size > imglen) return 0;
    return uint_unpack(img + (int32_t)base_pos, elem_size, info->is_be);
}

static int find_num_syms(kallsym_t *info, char *img, int32_t imglen)
{
#define NSYMS_MAX_GAP 10

    int32_t approx_end = info->kallsyms_names_offset;
    // int32_t num_syms_elem_size = get_num_syms_elem_size(info);
    int32_t num_syms_elem_size = 4;

    int32_t approx_num_syms = info->_approx_addresses_or_offsets_num;
    // retry_relo() can call this on the same kallsym_t more than once. Do not
    // carry a prefix or kallsyms_num_syms location from a failed earlier attempt.
    info->_zero_prefix_bytes = 0;
    info->kallsyms_num_syms = 0;
    info->kallsyms_num_syms_offset = 0;
    int32_t num_syms_offset = 0;
    int32_t num_syms = 0;

    int64_t candidate_start = (int64_t)approx_end - 4096;

    /*
     * Pass 1: the count in kallsyms_names and the one in kallsyms_addresses[]
     * agree. Walk backwards from the end of kallsyms_names and take the first
     * matching candidate; anything else is a stray integer.
     */
    for (int64_t cand = approx_end; cand >= 0 && cand > candidate_start; cand -= num_syms_elem_size) {
        if (cand + num_syms_elem_size > imglen) continue;
        int64_t val = int_unpack(img + cand, num_syms_elem_size, info->is_be);
        if (val <= 0) continue;
        int64_t diff = (int64_t)approx_num_syms - val;
        if (diff < 0) diff = -diff;
        if (diff > NSYMS_MAX_GAP) continue;
        num_syms_offset = (int32_t)cand;
        num_syms = (int32_t)val;
        break;
    }

    /*
     * Pass 2: some images keep a short run of zero entries at the head of
     * kallsyms_addresses[]: absolute/stub symbols whose relocation was dropped.
     * The monotonic scan above then starts past them, so the counted entries
     * are short by that run, the real kallsyms_num_syms is rejected, and every
     * later index is shifted. Recover the real table head from the table end
     * plus the candidate num_syms, but only record the prefix: the image is
     * left untouched, so the repacked kernel keeps the stubs exactly as the
     * vendor built them (/proc/kallsyms shows them at address 0, not _text).
     *
     * Pass 2 only runs when pass 1 found nothing, and only for
     * kallsyms_addresses[]: in kallsyms_offsets[] a zero entry is a valid
     * relative offset, not a dropped relocation.
     */
    int32_t elem_size = get_addresses_elem_size(info);
    if (!num_syms_offset && !info->has_relative_base && elem_size == 8) {
        for (int64_t cand = approx_end; cand >= 0 && cand > candidate_start; cand -= num_syms_elem_size) {
            if (cand + num_syms_elem_size > imglen) continue;
            int64_t val = int_unpack(img + cand, num_syms_elem_size, info->is_be);
            if (val <= 0x100) continue;

            int64_t implied = (int64_t)info->_approx_addresses_or_offsets_end - val * elem_size;
            int64_t delta = implied - (int64_t)info->_approx_addresses_or_offsets_offset;
            // the recovered head must sit a little before the scanned start
            if (delta > 0 || delta < -0x1000) continue;
            int64_t prefix_bytes = -delta;
            if (prefix_bytes <= 0 || (prefix_bytes % elem_size) != 0) continue;
            if (implied < 0 || implied + prefix_bytes > imglen) continue;

            /*
             * Only accept candidates whose prefix really is a run of zero
             * entries. Some kernels instead stop the scan early on a zero tail
             * (e.g. ZTE 4.14: 495 zero entries after the last symbol, followed
             * by .rodata strings); there the scanned head is already correct
             * and the bytes in front of it belong to the previous table.
             */
            int all_zero = 1;
            for (int64_t off = 0; off < prefix_bytes; off += elem_size) {
                if (uint_unpack(img + implied + off, elem_size, info->is_be)) {
                    all_zero = 0;
                    break;
                }
            }
            if (!all_zero) continue;

            num_syms_offset = (int32_t)cand;
            num_syms = (int32_t)val;
            info->_zero_prefix_bytes = (int32_t)prefix_bytes;
            info->_approx_addresses_or_offsets_offset = (int32_t)implied;
            info->_approx_addresses_or_offsets_num = num_syms;
            tools_logi("kallsyms_addresses has a 0x%x byte zero prefix, table head 0x%08x (kept as-is)\n",
                       info->_zero_prefix_bytes, (int32_t)implied);
            break;
        }
    }

    if (num_syms_offset) {
        info->kallsyms_num_syms = num_syms;
        info->kallsyms_num_syms_offset = num_syms_offset;
        tools_logi("kallsyms_num_syms offset: 0x%08x, value: 0x%08x\n", num_syms_offset, num_syms);
    } else {
        info->kallsyms_num_syms = approx_num_syms - NSYMS_MAX_GAP;
        tools_logw("can't find kallsyms_num_syms, try: 0x%08x\n", info->kallsyms_num_syms);
    }

    if (info->arch == X86_64 && info->has_relative_base) {
        int32_t begin = info->kallsyms_num_syms_offset - 32;
        if (begin < 0) begin = 0;
        for (int32_t pos = info->kallsyms_num_syms_offset - 8; pos >= begin; pos -= 8) {
            uint64_t value = uint_unpack(img + pos, 8, info->is_be);
            if ((value & 0xffff000000000000ull) == 0xffff000000000000ull) {
                info->kallsyms_relative_base = value;
                info->kernel_base = value;
                tools_logi("kallsyms_relative_base offset: 0x%08x, value: 0x%llx\n", pos,
                           (unsigned long long)value);
                break;
            }
        }
    }
    return 0;
}

static int find_markers_internal(kallsym_t *info, char *img, int32_t imglen, int32_t elem_size)
{
    int32_t cand = info->kallsyms_token_table_offset;

    int64_t marker, last_marker = imglen;
    int count = 0;
    while (cand > 0x10000) {
        marker = int_unpack(img + cand, elem_size, info->is_be);
        if (last_marker > marker) {
            count++;
            if (!marker && count > KSYM_MIN_MARKER) break;
        } else {
            count = 0;
            last_marker = imglen;
        }

        last_marker = marker;
        cand -= elem_size;
    }

    if (count < KSYM_MIN_MARKER) {
        tools_logw("find kallsyms_markers error\n");
        return -1;
    }

    int32_t marker_end = cand + count * elem_size + elem_size;

    // Validate marker values read forward. Each marker is a byte offset into
    // kallsyms_names, which ends at markers_offset (== cand), so every value
    // must be non-negative, strictly less than cand, and the sequence must be
    // non-decreasing. A wrong elem_size (e.g. reading 4-byte markers as 8-byte
    // on a vendor 4.19 kernel that uses unsigned int markers) merges adjacent
    // entries into huge values that still pass the backward decreasing scan
    // above but are nonsense here; reject so find_markers() falls back to the
    // other elem_size instead of trusting a false positive.
    int64_t prev = -1;
    for (int i = 0; i < count; i++) {
        int64_t v = int_unpack(img + cand + i * elem_size, elem_size, info->is_be);
        if (v < 0 || v >= cand || v < prev) {
            tools_logw("kallsyms_markers elem_size %d rejected at [%d] (val 0x%llx)\n", elem_size, i,
                       (unsigned long long)v);
            return -1;
        }
        prev = v;
    }

    info->kallsyms_markers_offset = cand;
    info->_marker_num = count;
    info->kallsyms_markers_elem_size = elem_size;

    tools_logi("kallsyms_markers range: [0x%08x, 0x%08x), count: 0x%08x\n", cand, marker_end, count);
    return 0;
}

static int find_markers(kallsym_t *info, char *img, int32_t imglen)
{
    int32_t elem_size = get_markers_elem_size(info);
    int rc = find_markers_internal(info, img, imglen, elem_size);
    if (rc && elem_size == 8) {
        return find_markers_internal(info, img, imglen, 4);
    }
    return rc;
}

static int decompress_symbol_name(kallsym_t *info, char *img, int32_t *pos_to_next, char *out_type, char *out_symbol)
{
    int32_t pos = *pos_to_next;
    int32_t len = *(uint8_t *)(img + pos++);
    if (len > 0x7F) len = (len & 0x7F) + (*(uint8_t *)(img + pos++) << 7);
    if (!len || len >= KSYM_SYMBOL_LEN) return -1;

    *pos_to_next = pos + len;
    for (int32_t i = 0; i < len; i++) {
        int32_t tokidx = *(uint8_t *)(img + pos + i);
        char *token = info->kallsyms_token_table[tokidx];
        if (!i) { // first character, symbol type
            if (out_type) *out_type = *token;
            token++;
        }
        if (out_symbol) strcat(out_symbol, token);
    }
    return 0;
}

static int is_symbol_name_pos(kallsym_t *info, char *img, int32_t pos, char *symbol)
{
    int32_t len = *(uint8_t *)(img + pos++);
    if (len > 0x7F) len = (len & 0x7F) + (*(uint8_t *)(img + pos++) << 7);
    if (!len || len >= KSYM_SYMBOL_LEN) return 0;
    int32_t symidx = 0;
    for (int32_t i = 0; i < len; i++) {
        int32_t tokidx = *(uint8_t *)(img + pos + i);
        char *token = info->kallsyms_token_table[tokidx];
        if (!i) token++; // ignore symbol type
        int32_t toklen = strlen(token);
        if (strncmp(symbol + symidx, token, toklen)) break;
        symidx += toklen;
    }
    return (int32_t)strlen(symbol) == symidx;
}

static int verify_names_candidate(kallsym_t *info, char *img, int32_t marker_elem_size, int32_t cand)
{
    int32_t pos = cand;
    int32_t test_marker_num = KSYM_FIND_NAMES_USED_MARKER; // check n * 256 symbols

    for (int32_t i = 0;; i++) {
        int32_t len;
         if (pos >= info->kallsyms_markers_offset) return -1;
         len = *(uint8_t *)(img + pos++);
         if (len > 0x7F) {
             if (pos >= info->kallsyms_markers_offset) return -1;
             len = (len & 0x7F) + (*(uint8_t *)(img + pos++) << 7);
         }
        if (!len || len >= KSYM_SYMBOL_LEN) return -1;
        if (pos + len > info->kallsyms_markers_offset) return -1;
        pos += len;
        if (pos >= info->kallsyms_markers_offset) return -1;

        if (i && (i & 0xFF) == 0xFF) { // every 256 symbols
            int32_t marker_index = (i >> 8) + 1;
            int32_t marker_offset = marker_index * marker_elem_size;
            int32_t marker_table_size = info->_marker_num * marker_elem_size;

            if (marker_index >= info->_marker_num) return -1;
            if (marker_offset < 0 || marker_offset > marker_table_size - marker_elem_size) return -1;

            int32_t mark_len = int_unpack(img + info->kallsyms_markers_offset + marker_offset, marker_elem_size,
                                          info->is_be);
            if (pos - cand != mark_len) return -1;
            if (!--test_marker_num) return 0;
        }
    }
}

static int find_names(kallsym_t *info, char *img, int32_t imglen)
{
    int32_t marker_elem_size = get_markers_elem_size(info);

    if (info->_marker_num > KSYM_FIND_NAMES_USED_MARKER) {
        int32_t last_marker =
            (int32_t)int_unpack(img + info->kallsyms_markers_offset + (info->_marker_num - 1) * marker_elem_size,
                                marker_elem_size, info->is_be);
        int32_t guess = info->kallsyms_markers_offset - last_marker;
        int32_t guess_start = guess - 0x10000;
        int32_t guess_end = guess + 0x1000;
        if (guess_start < 0x4000) guess_start = 0x4000;
        if (guess_end > info->kallsyms_markers_offset) guess_end = info->kallsyms_markers_offset;
        for (int32_t cand = guess_start; cand < guess_end; cand++) {
            if (!verify_names_candidate(info, img, marker_elem_size, cand)) {
                info->kallsyms_names_offset = cand;
                tools_logi("kallsyms_names offset: 0x%08x\n", cand);
                return 0;
            }
        }
    }

    // int32_t cand = info->_approx_addresses_or_offsets_offset;
    for (int32_t cand = 0x4000; cand < info->kallsyms_markers_offset; cand++) {
        if (!verify_names_candidate(info, img, marker_elem_size, cand)) {
            info->kallsyms_names_offset = cand;
            tools_logi("kallsyms_names offset: 0x%08x\n", cand);
            return 0;
        }
    }
    tools_loge("find kallsyms_names error\n");
    return -1;

#if 0
    // print all symbol for test
    // if CONFIG_KALLSYMS=y and CONFIG_KALLSYMS_ALL=n
    // kallsyms_names table in kernel image will be truncated, and only functions exported
    int32_t pos = info->kallsyms_names_offset;
    int32_t index = 0;
    char symbol[KSYM_SYMBOL_LEN] = { '\0' };
    while (pos < info->kallsyms_markers_offset) {
        memset(symbol, 0, sizeof(symbol));
        int32_t ret = decompress_symbol_name(info, img, &pos, NULL, symbol);
        if (ret) break;
        tools_logi("index: %d, %08x, symbol: %s\n", index, pos, symbol);
        index++;
    }
#endif
    return 0;
}

static int arm64_verify_pid_vnr_window(kallsym_t *info, char *img, int32_t imglen, int32_t offset, int back, int fwd,
                                       int generic_sp)
{
    for (int i = -back; i < fwd; i++) {
        int32_t insn_offset = offset + i * 4;
        if (insn_offset < 0 || insn_offset + 4 > imglen) continue;
        uint32_t insn = uint_unpack(img + insn_offset, 4, 0);
        enum aarch64_insn_encoding_class enc = aarch64_get_insn_class(insn);
        if (enc == AARCH64_INSN_CLS_BR_SYS) {
            if (aarch64_insn_extract_system_reg(insn) == AARCH64_INSN_SPCLREG_SP_EL0) {
                tools_logi("pid_vnr verfied sp_el0, insn: 0x%x (off %+d)\n", insn, i);
                info->current_type = SP_EL0;
                return 0;
            }
        }
        if (generic_sp && i >= 0) {
            if (enc == AARCH64_INSN_CLS_DP_IMM) {
                u32 rn = aarch64_insn_decode_register(AARCH64_INSN_REGTYPE_RN, insn);
                if (rn == AARCH64_INSN_REG_SP) {
                    tools_logi("pid_vnr verfied sp, insn: 0x%x\n", insn);
                    info->current_type = SP;
                    return 0;
                }
            }
        }
    }
    return -1;
}

static int arm64_verify_pid_vnr(kallsym_t *info, char *img, int32_t imglen, int32_t offset, int wide)
{
    // strict pass: 'current' loaded in the first instructions of the entry
    if (!wide) return arm64_verify_pid_vnr_window(info, img, imglen, offset, 0, 6, 1);
    // wide pass: LTO/ICF folded kernels may point the kallsyms entry into
    // the middle of the surviving function, so 'current' (mrs sp_el0) can
    // sit right before the entry or further in; only the sp_el0 system
    // register read is a strong enough signal to scan a wider window with
    return arm64_verify_pid_vnr_window(info, img, imglen, offset, 4, 12, 0);
}

static int correct_addresses_or_offsets_by_vectors(kallsym_t *info, char *img, int32_t imglen)
{
    // vectors .align 11
    // todo: tramp_vectors .align 11
    int32_t pos = info->kallsyms_names_offset;
    int32_t index = 0, vector_index = 0, pid_vnr_index = 0;
    char symbol[KSYM_SYMBOL_LEN] = { '\0' };
    while (pos < info->kallsyms_markers_offset) {
        memset(symbol, 0, sizeof(symbol));
        int32_t ret = decompress_symbol_name(info, img, &pos, NULL, symbol);
        if (ret) return ret;

        if (!vector_index && !strcmp(symbol, "vectors")) {
            vector_index = index;
        } else if (!pid_vnr_index && !strcmp(symbol, "pid_vnr")) {
            pid_vnr_index = index;
        }
        if (vector_index && pid_vnr_index) {
            tools_logi("names table vector index: 0x%08x, pid_vnr index: 0x%08x\n", vector_index, pid_vnr_index);
            break;
        }
        index++;
    }

    if (pos >= info->kallsyms_markers_offset) {
        tools_loge("no verify symbol in names table\n");
        return -1;
    }

    int32_t elem_size = info->has_relative_base ? get_offsets_elem_size(info) : get_addresses_elem_size(info);

    uint64_t base_cand[3] = { 0 };
    int base_cand_num = 1;

    if (!info->has_relative_base) {
        uint64_t base = get_addresses_table_base(info, img, imglen, info->_approx_addresses_or_offsets_offset, elem_size);
        base_cand[0] = base;
        if (info->kernel_base) {
            base_cand[base_cand_num++] = info->kernel_base;
        }
        if (info->kernel_base != ELF64_KERNEL_MIN_VA) {
            base_cand[base_cand_num++] = ELF64_KERNEL_MIN_VA;
        }
    }

    int32_t search_start = info->_approx_addresses_or_offsets_offset;
    int32_t max_shift = info->_approx_addresses_or_offsets_num - info->kallsyms_num_syms;
    if (max_shift < 0) max_shift = 0;
    int32_t search_end = search_start + (max_shift + 1) * elem_size;
    int32_t pid_vnr_limit = info->_approx_addresses_or_offsets_end - pid_vnr_index * elem_size;
    if (search_end > pid_vnr_limit) search_end = pid_vnr_limit;

    int break_flag = 0;
    // pass 0 verifies pid_vnr strictly within its first instructions; pass 1
    // widens the window for LTO/ICF folded kernels whose pid_vnr entry is
    // mid-function, only matching the strong sp_el0 system register read
    for (int pass = 0; pass < 2 && !break_flag; pass++) {
    for (int i = 0; i < base_cand_num; i++) {
        uint64_t base = base_cand[i];

        for (pos = search_start; pos < search_end; pos += elem_size) {
            int32_t vector_offset = uint_unpack(img + pos + vector_index * elem_size, elem_size, info->is_be) - base;
            int32_t vector_next_offset =
                uint_unpack(img + pos + vector_index * elem_size + elem_size, elem_size, info->is_be) - base;
            if (vector_next_offset - vector_offset >= 0x600 && (vector_offset & ((1 << 11) - 1)) == 0) {
                int32_t pid_vnr_offset =
                    uint_unpack(img + pos + pid_vnr_index * elem_size, elem_size, info->is_be) - base;
                if (!arm64_verify_pid_vnr(info, img, imglen, pid_vnr_offset, pass)) {
                    tools_logi("vectors index: %d, offset: 0x%08x\n", vector_index, vector_offset);
                    tools_logi("pid_vnr offset: 0x%08x\n", pid_vnr_offset);
                    info->kernel_base = base;
                    break_flag = 1;
                    break;
                }
            }
        }

        if (break_flag) break;
    }
    }

    if (pos >= search_end) {
        tools_loge("can't locate vectors\n");
        return -1;
    }

    if (info->has_relative_base) {
        info->kallsyms_offsets_offset = pos;
        tools_logi("kallsyms_offsets offset: 0x%08x\n", pos);
    } else {
        info->kallsyms_addresses_offset = pos;
        tools_logi("kallsyms_addresses offset: 0x%08x\n", pos);
        tools_logi("kernel base address: 0x%08llx\n", info->kernel_base);
    }

    return 0;
}

static int correct_addresses_or_offsets_by_banner(kallsym_t *info, char *img, int32_t imglen)
{
    int32_t pos = info->kallsyms_names_offset;
    int32_t index = 0;
    char symbol[KSYM_SYMBOL_LEN] = { '\0' };

    while (pos < info->kallsyms_markers_offset) {
        memset(symbol, 0, sizeof(symbol));
        int32_t ret = decompress_symbol_name(info, img, &pos, NULL, symbol);
        if (ret) return ret;

        if (!strcmp(symbol, "linux_banner")) {
            tools_logi("names table linux_banner index: 0x%08x\n", index);
            break;
        }
        if (!strcmp(symbol, "pid_vnr")) {
        }
        index++;
    }

    if (pos >= info->kallsyms_markers_offset) {
        tools_loge("no linux_banner in names table\n");
        return -1;
    }
    info->symbol_banner_idx = -1;

    // find correct addresses or offsets
    for (int i = 0; i < info->banner_num; i++) {
        int32_t target_offset = info->linux_banner_offset[i];

        int32_t elem_size = info->has_relative_base ? get_offsets_elem_size(info) : get_addresses_elem_size(info);
        pos = info->_approx_addresses_or_offsets_offset;

        /* Keep the candidate base and indexed banner entry inside the image.
         * end is exclusive; last_candidate is inclusive. */
        int64_t last_candidate = (int64_t)imglen - ((int64_t)index + 1) * elem_size;
        int64_t end64 = (int64_t)pos + 4096 + elem_size;
        if (end64 > last_candidate + 1) end64 = last_candidate + 1;
        if (end64 <= pos) continue;
        int32_t end = (int32_t)end64;
        for (; pos < end; pos += elem_size) {
            if (info->arch == X86_64 && info->has_relative_base) {
                int32_t raw = (int32_t)int_unpack(img + pos + index * elem_size, elem_size, info->is_be);
                if ((uint32_t)raw == (uint32_t)target_offset) {
                    info->has_absolute_percpu = 0;
                    break;
                }
                if (raw < 0 && -1 - raw == target_offset) {
                    info->has_absolute_percpu = 1;
                    tools_logi("x86 kallsyms uses absolute percpu offsets\n");
                    break;
                }
                continue;
            }
            uint64_t base = get_addresses_table_base(info, img, imglen, pos, elem_size);
            int32_t offset = uint_unpack(img + pos + index * elem_size, elem_size, info->is_be) - base;
            if (offset == target_offset) break;
        }
        if (pos < end) {
            info->symbol_banner_idx = i;
            tools_logi("linux_banner index: %d\n", i);
            break;
        }
    }
    if (info->symbol_banner_idx < 0) {
        tools_loge("correct address or offsets error\n");
        return -1;
    }

    int32_t elem_size = info->has_relative_base ? get_offsets_elem_size(info) : get_addresses_elem_size(info);

    if (info->has_relative_base) {
        info->kallsyms_offsets_offset = pos;
        tools_logi("kallsyms_offsets offset: 0x%08x\n", pos);
    } else {
        info->kallsyms_addresses_offset = pos;
        tools_logi("kallsyms_addresses offset: 0x%08x\n", pos);
        info->kernel_base = get_addresses_table_base(info, img, imglen, info->kallsyms_addresses_offset, elem_size);
        tools_logi("kernel base address: 0x%llx\n", info->kernel_base);
    }

    if (info->arch == ARM64) {
        int32_t pid_vnr_offset = get_symbol_offset(info, img, "pid_vnr");
        if (arm64_verify_pid_vnr(info, img, imglen, pid_vnr_offset, 0)) {
            tools_logw("pid_vnr verification failed\n");
        }
    }

    return 0;
}

static int correct_addresses_or_offsets(kallsym_t *info, char *img, int32_t imglen)
{
    int rc = 0;
#if 1
    rc = correct_addresses_or_offsets_by_banner(info, img, imglen);
    info->is_kallsysms_all_yes = 1;
#endif
    if (rc) {
        info->is_kallsysms_all_yes = 0;
        tools_logw("no linux_banner, CONFIG_KALLSYMS_ALL=n\n");
    }
    if (rc) rc = correct_addresses_or_offsets_by_vectors(info, img, imglen);
    if (rc) return rc;

    int32_t elem_size = info->has_relative_base ? get_offsets_elem_size(info) : get_addresses_elem_size(info);
    int32_t start = info->has_relative_base ? info->kallsyms_offsets_offset : info->kallsyms_addresses_offset;
    int64_t table_bytes = (int64_t)info->kallsyms_num_syms * elem_size;
    if (start < 0 || table_bytes <= 0 || (int64_t)start + table_bytes > imglen) {
        tools_logw("resolved symbol table exceeds image bounds (start=0x%08x, nsyms=0x%08x)\n",
                   start, info->kallsyms_num_syms);
        return -1;
    }
    int32_t coverage = (info->_approx_addresses_or_offsets_end - start) / elem_size;
    if (coverage + NSYMS_MAX_GAP < info->kallsyms_num_syms) {
        tools_logw("resolved symbol table only covers 0x%08x entries, but names table has 0x%08x entries\n",
                   coverage, info->kallsyms_num_syms);
        return -1;
    }
    return rc;
}

void init_arm64_kallsym_t(kallsym_t *info)
{
    memset(info, 0, sizeof(kallsym_t));
    info->is_64 = 1;
    info->asm_long_size = 4;
    info->asm_PTR_size = 8;
    info->try_relo = 1;
}

void init_not_tested_arch_kallsym_t(kallsym_t *info, int32_t is_64)
{
    memset(info, 0, sizeof(kallsym_t));
    info->is_64 = is_64;
    info->asm_long_size = 4;
    info->asm_PTR_size = 4;
    info->try_relo = 0;
    if (is_64) info->asm_PTR_size = 8;
}

static int retry_relo(kallsym_t *info, char *img, int32_t imglen)
{
    int rc = -1;
    static int32_t (*funcs[])(kallsym_t *, char *, int32_t) = {
        try_find_arm64_relo_table,   find_markers, find_approx_addresses_or_offset, find_names, find_num_syms,
        correct_addresses_or_offsets
    };

    for (int i = 0; i < (int)(sizeof(funcs) / sizeof(funcs[0])); i++) {
        if ((rc = funcs[i](info, img, imglen))) break;
    }

    return rc;
}

/*
R kallsyms_offsets
R kallsyms_relative_base
R kallsyms_num_syms
R kallsyms_names
R kallsyms_markers
R kallsyms_token_table
R kallsyms_token_index
*/
int analyze_kallsym_info(kallsym_t *info, char *img, int32_t imglen, enum arch_type arch, int32_t is_64)
{
    memset(info, 0, sizeof(kallsym_t));
    info->arch = arch;
    info->is_64 = is_64;
    info->asm_long_size = 4;
    info->asm_PTR_size = 4;
    if (arch == ARM64) info->try_relo = 1;
    if (is_64) info->asm_PTR_size = 8;

    int rc = -1;
    static int32_t (*base_funcs[])(kallsym_t *, char *, int32_t, void *) = {
        find_linux_banner,
        find_token_table,
        find_token_index,
    };
    for (int i = 0; i < (int)(sizeof(base_funcs) / sizeof(base_funcs[0])); i++) {
        if ((rc = base_funcs[i](info, img, imglen, NULL))) return rc;
    }

    kallsym_t raw_layout = *info;
    int raw_layout_ready = 0;
    if (!find_markers(&raw_layout, img, imglen) && !find_names(&raw_layout, img, imglen)) {
        raw_layout_ready = 1;
    }

    char *copied_img = (char *)malloc(imglen);
    memcpy(copied_img, img, imglen);

    // 1st
    rc = retry_relo(info, copied_img, imglen);
    if (!rc) goto out;

    if (raw_layout_ready) {
        memcpy(copied_img, img, imglen);
        *info = raw_layout;
        rc = try_find_arm64_relo_table(info, copied_img, imglen);
        if (!rc) {
            int32_t restore_start = info->kallsyms_names_offset;
            int32_t restore_end = info->kallsyms_token_index_offset + KSYM_TOKEN_NUMS * 2;
            if (restore_start < 0) restore_start = 0;
            if (restore_end > imglen) restore_end = imglen;
            if (restore_start < restore_end) {
                memcpy(copied_img + restore_start, img + restore_start, restore_end - restore_start);
            }

            rc = find_approx_addresses_or_offset(info, copied_img, imglen);
            if (!rc) rc = find_num_syms(info, copied_img, imglen);
            if (!rc) rc = correct_addresses_or_offsets(info, copied_img, imglen);
            if (!rc) goto out;
        }
    }

    // 2nd
    if (!info->try_relo) {
        memcpy(copied_img, img, imglen);
        rc = retry_relo(info, copied_img, imglen);
        if (!rc) goto out;
    }

    // 3rd
    if (info->kernel_base != ELF64_KERNEL_MIN_VA) {
        info->kernel_base = ELF64_KERNEL_MIN_VA;
        memcpy(copied_img, img, imglen);
        rc = retry_relo(info, copied_img, imglen);
    }

out:
    memcpy(img, copied_img, imglen);
    free(copied_img);
    return rc;
}

int32_t get_symbol_index_offset(kallsym_t *info, char *img, int32_t index)
{
    int32_t elem_size;
    int32_t pos;
    if (index < 0 || index >= info->kallsyms_num_syms) return -1;
    if (info->has_relative_base) {
        elem_size = get_offsets_elem_size(info);
        pos = info->kallsyms_offsets_offset;
    } else {
        elem_size = get_addresses_elem_size(info);
        pos = info->kallsyms_addresses_offset;
    }
    int64_t entry_pos = (int64_t)pos + (int64_t)index * elem_size;
    if (entry_pos < 0 || entry_pos + elem_size > INT32_MAX) return -1;
    if (info->has_relative_base) return decode_relative_symbol_offset(info, img + (int32_t)entry_pos);
    uint64_t target = uint_unpack(img + (int32_t)entry_pos, elem_size, info->is_be);
    // A zero-prefix stub has no resolved address. Preserve the original zero
    // value in the image and report a neutral offset to callers instead of
    // wrapping 0 - kernel_base into a large, invalid image offset.
    if (!target && info->_zero_prefix_bytes > 0 &&
        (int64_t)index * elem_size < info->_zero_prefix_bytes) {
        return 0;
    }
    return (int32_t)(target - info->kernel_base);
}

int is_symbol_exists(kallsym_t *info, char *img, const char *symbol)
{
    char decomp[KSYM_SYMBOL_LEN] = { '\0' };
    char type = 0;
    int32_t pos = info->kallsyms_names_offset;

    for (int32_t i = 0; i < info->kallsyms_num_syms; i++) {
        memset(decomp, 0, sizeof(decomp));
        if (decompress_symbol_name(info, img, &pos, &type, decomp)) return 0;
        if (!strcmp(decomp, symbol)) return 1;
    }
    return 0;
}

int get_symbol_offset_and_size(kallsym_t *info, char *img, char *symbol, int32_t *size)
{
    char decomp[KSYM_SYMBOL_LEN] = { '\0' };
    char type = 0;
    *size = 0;
    char **tokens = info->kallsyms_token_table;
    int32_t pos = info->kallsyms_names_offset;
    for (int32_t i = 0; i < info->kallsyms_num_syms; i++) {
        memset(decomp, 0, sizeof(decomp));
        decompress_symbol_name(info, img, &pos, &type, decomp);
        if (!strcmp(decomp, symbol)) {
            int32_t offset = get_symbol_index_offset(info, img, i);
            int32_t next_offset = offset;
            for (int32_t j = i + 1; j < info->kallsyms_num_syms; j++) {
                next_offset = get_symbol_index_offset(info, img, j);
                if (next_offset != offset) {
                    *size = next_offset - offset;
                    break;
                }
            }
            tools_logi("%s: type: %c, offset: 0x%08x, size: 0x%x\n", symbol, type, offset, *size);
            return offset;
        }
    }
    tools_logw("no symbol: %s\n", symbol);
    return -1;
}

int get_symbol_offset(kallsym_t *info, char *img, char *symbol)
{
    char decomp[KSYM_SYMBOL_LEN] = { '\0' };
    char type = 0;
    char **tokens = info->kallsyms_token_table;
    int32_t pos = info->kallsyms_names_offset;
    for (int32_t i = 0; i < info->kallsyms_num_syms; i++) {
        memset(decomp, 0, sizeof(decomp));
        decompress_symbol_name(info, img, &pos, &type, decomp);
        if (!strcmp(decomp, symbol)) {
            int32_t offset = get_symbol_index_offset(info, img, i);
            tools_logi("%s: type: %c, offset: 0x%08x\n", symbol, type, offset);
            return offset;
        }
    }
    tools_logw("no symbol: %s\n", symbol);
    return -1;
}

int dump_all_symbols(kallsym_t *info, char *img)
{
    char symbol[KSYM_SYMBOL_LEN] = { '\0' };
    char type = 0;
    char **tokens = info->kallsyms_token_table;
    int32_t pos = info->kallsyms_names_offset;
    for (int32_t i = 0; i < info->kallsyms_num_syms; i++) {
        memset(symbol, 0, sizeof(symbol));
        decompress_symbol_name(info, img, &pos, &type, symbol);
        int32_t offset = get_symbol_index_offset(info, img, i);
        fprintf(stdout, "0x%08x %c %s\n", offset, type, symbol);
    }
    return 0;
}
int decompress_data(const unsigned char *compressed_data, size_t compressed_size)
{
    FILE *temp = fopen("temp.gz", "wb");
    if (!temp) {
        fprintf(stderr, "Failed to create temp file\n");
        return -1;
    }

    fwrite(compressed_data, 1, compressed_size, temp);
    fclose(temp);

    gzFile gz = gzopen("temp.gz", "rb");
    if (!gz) {
        fprintf(stderr, "Failed to open temp file for decompression\n");
        return -1;
    }

    char buffer[1024];
    int bytes_read;
    while ((bytes_read = gzread(gz, buffer, sizeof(buffer))) > 0) {
        fwrite(buffer, 1, bytes_read, stdout);
    }

    gzclose(gz);
    return 0;
}

int dump_all_ikconfig(char *img, int32_t imglen)
{
    size_t kcfg_start = 0;
    size_t kcfg_bytes = 0;
    int rc = find_ikconfig_blob(img, imglen, &kcfg_start, &kcfg_bytes);
    if (rc) {
        fprintf(stderr, "Cannot find kernel config blob, rc=%d.\n", rc);
        return 1;
    }

    printf("Kernel config start: %zu, bytes: %zu\n", kcfg_start, kcfg_bytes);

    unsigned char *extracted_data = (unsigned char *)malloc(kcfg_bytes);
    if (!extracted_data) {
        fprintf(stderr, "Memory allocation for extracted data failed.\n");
        return 1;
    }

    memcpy(extracted_data, img + kcfg_start, kcfg_bytes);

    int ret = decompress_data(extracted_data, kcfg_bytes);

    free(extracted_data);

    return 0;
}

int extract_ikconfig(char *img, int32_t imglen, char **out, int32_t *outlen)
{
    size_t kcfg_start = 0;
    size_t kcfg_bytes = 0;
    int rc = find_ikconfig_blob(img, imglen, &kcfg_start, &kcfg_bytes);
    if (rc) return rc;

    uint64_t cap = 256 * 1024;
    uint8_t *buf = NULL;
    int ret = Z_BUF_ERROR;

    while (cap <= 4 * 1024 * 1024) {
        buf = malloc(cap + 1);
        if (!buf) return -100;

        z_stream strm = { 0 };
        strm.next_in = (Bytef *)(img + kcfg_start);
        strm.avail_in = (uInt)kcfg_bytes;
        strm.next_out = buf;
        strm.avail_out = (uInt)cap;

        if (inflateInit2(&strm, 16 + MAX_WBITS) != Z_OK) {
            free(buf);
            return -101;
        }

        ret = inflate(&strm, Z_FINISH);
        if (ret == Z_STREAM_END) {
            cap = strm.total_out;
            inflateEnd(&strm);
            break;
        }

        inflateEnd(&strm);
        free(buf);
        buf = NULL;

        if (ret != Z_BUF_ERROR) return ret;
        cap *= 2;
    }

    if (!buf) return ret;

    buf[cap] = '\0';
    *outlen = (int32_t)align_ceil((int32_t)cap + 1, EXTRA_ALIGN);
    char *aligned = calloc(1, *outlen);
    if (!aligned) {
        free(buf);
        return -102;
    }
    memcpy(aligned, buf, cap + 1);
    free(buf);

    *out = aligned;
    return 0;
}

int on_each_symbol(kallsym_t *info, char *img, void *userdata,
                   int32_t (*fn)(int32_t index, char type, const char *symbol, int32_t offset, void *userdata))
{
    char symbol[KSYM_SYMBOL_LEN] = { '\0' };
    char type = 0;
    char **tokens = info->kallsyms_token_table;
    int32_t pos = info->kallsyms_names_offset;
    for (int32_t i = 0; i < info->kallsyms_num_syms; i++) {
        memset(symbol, 0, sizeof(symbol));
        decompress_symbol_name(info, img, &pos, &type, symbol);
        int32_t offset = get_symbol_index_offset(info, img, i);
        int rc = fn(i, type, symbol, offset, userdata);
        if (rc) return rc;
    }
    return 0;
}
