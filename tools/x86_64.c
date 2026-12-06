/* SPDX-License-Identifier: GPL-2.0-or-later */

#define _GNU_SOURCE
#include "x86_64.h"

#include <limits.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <zlib.h>

#include "common.h"
#include "elf/elf.h"
#include "kallsym.h"
#include "preset.h"

#define X86_BOOT_FLAG_OFFSET 0x1fe
#define X86_SETUP_SECTS_OFFSET 0x1f1
#define X86_HEADER_MAGIC_OFFSET 0x202
#define X86_PAYLOAD_OFFSET_OFFSET 0x248
#define X86_PAYLOAD_LENGTH_OFFSET 0x24c
#define X86_SYSSIZE_OFFSET 0x1f4

/* Five-byte ftrace NOP at start_kernel, replaced by a call rel32. */
#define CALL_PATCH_SIZE 5
#define TRAMPOLINE_SIZE 16
/* Space reserved behind the blob for its .bss and intra-payload gaps: the blob
 * is NOBITS beyond .kp.data, so the relay must not land on it. */
#define X86_PAYLOAD_RESERVE 0x8000

static uint16_t get_le16(const void *ptr)
{
    const uint8_t *p = ptr;
    return (uint16_t)p[0] | (uint16_t)p[1] << 8;
}

static uint32_t get_le32(const void *ptr)
{
    const uint8_t *p = ptr;
    return (uint32_t)p[0] | (uint32_t)p[1] << 8 | (uint32_t)p[2] << 16 | (uint32_t)p[3] << 24;
}

static void put_le32(void *ptr, uint32_t value)
{
    uint8_t *p = ptr;
    p[0] = value;
    p[1] = value >> 8;
    p[2] = value >> 16;
    p[3] = value >> 24;
}

static int put_rel32(uint8_t *dst, uint8_t opcode, uint64_t source, uint64_t target)
{
    int64_t displacement = (int64_t)target - (int64_t)(source + 5);
    if (displacement < INT32_MIN || displacement > INT32_MAX) return -1;
    dst[0] = opcode;
    put_le32(dst + 1, (uint32_t)(int32_t)displacement);
    return 0;
}

bool is_x86_bzimage(const void *data, size_t size)
{
    const uint8_t *p = data;
    return size > X86_PAYLOAD_LENGTH_OFFSET + 4 && get_le16(p + X86_BOOT_FLAG_OFFSET) == 0xaa55 &&
           !memcmp(p + X86_HEADER_MAGIC_OFFSET, "HdrS", 4);
}

static int gzip_decompress(const uint8_t *src, size_t src_size, char **out, size_t *out_size)
{
    if (src_size < 4) return -1;

    z_stream stream = { 0 };
    if (inflateInit2(&stream, 15 + 16) != Z_OK) return -1;

    /* The gzip ISIZE trailer is unusable here: gzip_pad_to_size() appends zeros
       after the stream, so a repacked image has no valid ISIZE at src_size - 4.
       Grow the output buffer instead until inflate reports the end of stream. */
    size_t capacity = src_size * 4;
    if (capacity < (1u << 20)) capacity = 1u << 20;
    char *buffer = malloc(capacity);
    if (!buffer) {
        inflateEnd(&stream);
        return -1;
    }

    stream.next_in = (Bytef *)src;
    stream.avail_in = src_size > UINT_MAX ? UINT_MAX : (uInt)src_size;

    for (;;) {
        if (stream.total_out == capacity) {
            if (capacity > SIZE_MAX / 2) goto error;
            char *grown = realloc(buffer, capacity * 2);
            if (!grown) goto error;
            buffer = grown;
            capacity *= 2;
        }
        stream.next_out = (Bytef *)buffer + stream.total_out;
        size_t room = capacity - stream.total_out;
        stream.avail_out = room > UINT_MAX ? UINT_MAX : (uInt)room;

        int rc = inflate(&stream, Z_NO_FLUSH);
        if (rc == Z_STREAM_END) break;
        if (rc != Z_OK) {
            tools_loge("decompress x86 payload failed: %d\n", rc);
            goto error;
        }
        /* Z_OK with output room left means inflate ran out of input first. */
        if (stream.avail_out) {
            tools_loge("decompress x86 payload failed: truncated gzip stream\n");
            goto error;
        }
    }

    *out_size = stream.total_out;
    char *shrunk = realloc(buffer, stream.total_out ? stream.total_out : 1);
    *out = shrunk ? shrunk : buffer;
    inflateEnd(&stream);
    return 0;

error:
    free(buffer);
    inflateEnd(&stream);
    return -1;
}

/* /tmp does not exist on Android, where kptools normally runs. */
static void temp_template(char *buf, size_t buf_size, const char *tag)
{
    const char *dir = getenv("TMPDIR");
    if (!dir || !*dir) dir = getenv("TMP");
    if (!dir || !*dir) dir = getenv("TEMP");
    if (!dir || !*dir) dir = ".";
    snprintf(buf, buf_size, "%s/kptools-%s-XXXXXX", dir, tag);
}

static int run_ext_gzip_compress(const uint8_t *src, size_t src_size, char **out, size_t *out_size, int sevenz_mx)
{
    char tmp_in[512];
    char tmp_out[512];
    char tmp_gz[520];
    temp_template(tmp_in, sizeof(tmp_in), "gzin");
    temp_template(tmp_out, sizeof(tmp_out), "gzout");

    {
        int fd = mkstemp(tmp_in);
        if (fd < 0) {
            tools_loge("cannot create a temporary file at %s, set TMPDIR to a writable directory\n", tmp_in);
            return -1;
        }
        FILE *fin = fdopen(fd, "wb");
        if (!fin) { close(fd); unlink(tmp_in); return -1; }
        if (fwrite(src, 1, src_size, fin) != src_size) {
            tools_loge("cannot write the temporary file %s\n", tmp_in);
            fclose(fin);
            unlink(tmp_in);
            return -1;
        }
        fclose(fin);
    }

    {
        int fd = mkstemp(tmp_out);
        if (fd < 0) {
            tools_loge("cannot create a temporary file at %s, set TMPDIR to a writable directory\n", tmp_out);
            unlink(tmp_in);
            return -1;
        }
        close(fd);
    }

    const char *read_path = tmp_out;
    char cmd[1152];
    if (sevenz_mx > 0) {
        snprintf(tmp_gz, sizeof(tmp_gz), "%s.gz", tmp_out);
        unlink(tmp_gz);
        snprintf(cmd, sizeof(cmd), "7z a -tgzip -mx=%d -bd '%s' '%s' >/dev/null 2>&1", sevenz_mx, tmp_gz, tmp_in);
        read_path = tmp_gz;
    } else {
        snprintf(cmd, sizeof(cmd), "gzip -9 -n -c '%s' > '%s'", tmp_in, tmp_out);
    }

    int rc = system(cmd);
    unlink(tmp_in);
    if (rc != 0) {
        if (sevenz_mx <= 0)
            tools_loge("gzip -9 -n failed (rc=%d); the external gzip binary is required to repack a bzImage\n", rc);
        unlink(tmp_out);
        if (sevenz_mx > 0) unlink(tmp_gz);
        return -1;
    }

    int file_len = 0;
    char *buf = NULL;
    read_file(read_path, &buf, &file_len);
    unlink(tmp_out);
    if (sevenz_mx > 0) unlink(tmp_gz);
    if (!buf || file_len <= 0) {
        tools_loge("gzip produced no output\n");
        free(buf);
        return -1;
    }

    *out = buf;
    *out_size = (size_t)file_len;
    return 0;
}

static int gzip_compress(const uint8_t *src, size_t src_size, char **out, size_t *out_size)
{
    return run_ext_gzip_compress(src, src_size, out, out_size, 0);
}

static int sevenz_gzip_compress(const uint8_t *src, size_t src_size, char **out, size_t *out_size, int mx)
{
    return run_ext_gzip_compress(src, src_size, out, out_size, mx);
}

/* In-process gzip, so a repack needs neither a temporary directory nor an
   external binary. */
static int zlib_gzip_compress(const uint8_t *src, size_t src_size, char **out, size_t *out_size)
{
    z_stream stream = { 0 };
    if (deflateInit2(&stream, 9, Z_DEFLATED, 15 + 16, 8, Z_DEFAULT_STRATEGY) != Z_OK) return -1;

    size_t capacity = deflateBound(&stream, src_size);
    char *buffer = malloc(capacity);
    if (!buffer) {
        deflateEnd(&stream);
        return -1;
    }

    stream.next_in = (Bytef *)src;
    stream.next_out = (Bytef *)buffer;
    int rc = Z_OK;
    size_t consumed = 0;
    for (;;) {
        if (!stream.avail_in && consumed < src_size) {
            size_t chunk = src_size - consumed;
            stream.avail_in = chunk > UINT_MAX ? UINT_MAX : (uInt)chunk;
            consumed += stream.avail_in;
        }
        if (!stream.avail_out) {
            size_t room = capacity - stream.total_out;
            stream.avail_out = room > UINT_MAX ? UINT_MAX : (uInt)room;
            if (!stream.avail_out) break; /* deflateBound was wrong */
        }
        rc = deflate(&stream, consumed < src_size ? Z_NO_FLUSH : Z_FINISH);
        if (rc == Z_STREAM_END) break;
        if (rc != Z_OK) break;
    }
    if (rc != Z_STREAM_END) {
        tools_loge("zlib deflate failed: %d\n", rc);
        free(buffer);
        deflateEnd(&stream);
        return -1;
    }

    *out_size = stream.total_out;
    *out = buffer;
    deflateEnd(&stream);
    return 0;
}

static int gzip_pad_to_size(char **payload, size_t *payload_size, size_t target_size)
{
    if (*payload_size > target_size) return -1;
    size_t padding = target_size - *payload_size;
    if (!padding) return 0;

    char *padded = malloc(target_size);
    if (!padded) return -1;

    /* The WSA decompressor accepts bytes after a completed gzip stream but
       rejects optional gzip header fields. Keep the original header intact. */
    memcpy(padded, *payload, *payload_size);
    memset(padded + *payload_size, 0, padding);

    free(*payload);
    *payload = padded;
    *payload_size = target_size;
    return 0;
}

static int map_elf_load_segments(x86_bzimage_t *image)
{
    if (image->elf_size < sizeof(Elf64_Ehdr)) return -1;

    Elf64_Ehdr *ehdr = (Elf64_Ehdr *)image->elf;
    if (memcmp(ehdr->e_ident, ELFMAG, SELFMAG) || ehdr->e_ident[EI_CLASS] != ELFCLASS64 ||
        ehdr->e_ident[EI_DATA] != ELFDATA2LSB || ehdr->e_machine != EM_X86_64 || ehdr->e_phentsize != sizeof(Elf64_Phdr))
        return -1;
    if (ehdr->e_phoff > image->elf_size || (size_t)ehdr->e_phnum * sizeof(Elf64_Phdr) > image->elf_size - ehdr->e_phoff)
        return -1;

    Elf64_Phdr *phdr = (Elf64_Phdr *)(image->elf + ehdr->e_phoff);
    uint64_t phys_base = UINT64_MAX;
    uint64_t phys_end = 0;
    uint64_t virt_base = 0;

    for (int i = 0; i < ehdr->e_phnum; i++) {
        if (phdr[i].p_type != PT_LOAD || !phdr[i].p_filesz) continue;
        if (phdr[i].p_offset > image->elf_size || phdr[i].p_filesz > image->elf_size - phdr[i].p_offset) return -1;
        if (phdr[i].p_paddr < phys_base) {
            phys_base = phdr[i].p_paddr;
            virt_base = phdr[i].p_vaddr;
        }
        /* p_filesz may exceed p_memsz in a malformed image, and the copy loop
           below writes p_filesz bytes, so the span must cover both. */
        uint64_t span = phdr[i].p_memsz > phdr[i].p_filesz ? phdr[i].p_memsz : phdr[i].p_filesz;
        if (phdr[i].p_paddr + span > phys_end) phys_end = phdr[i].p_paddr + span;
    }
    if (phys_base == UINT64_MAX || phys_end <= phys_base || phys_end - phys_base > INT_MAX) return -1;

    image->flat_size = phys_end - phys_base;
    image->flat = calloc(1, image->flat_size);
    if (!image->flat) return -1;
    image->phys_base = phys_base;
    image->virt_base = virt_base;

    for (int i = 0; i < ehdr->e_phnum; i++) {
        if (phdr[i].p_type != PT_LOAD || !phdr[i].p_filesz) continue;
        uint64_t flat_offset = phdr[i].p_paddr - phys_base;
        if (flat_offset > image->flat_size || phdr[i].p_filesz > image->flat_size - flat_offset) return -1;
        memcpy(image->flat + flat_offset, image->elf + phdr[i].p_offset, phdr[i].p_filesz);
    }

    tools_logi("x86 bzImage payload: 0x%zx+0x%zx, ELF: 0x%zx, flat: 0x%zx, phys: 0x%llx, virt: 0x%llx\n",
               image->payload_start, image->payload_size, image->elf_size, image->flat_size,
               (unsigned long long)image->phys_base, (unsigned long long)image->virt_base);
    return 0;
}

int load_x86_bzimage(const char *path, x86_bzimage_t *image)
{
    memset(image, 0, sizeof(*image));

    int file_size = 0;
    read_file(path, &image->bzimage, &file_size);
    image->bzimage_size = file_size;
    if (!is_x86_bzimage(image->bzimage, image->bzimage_size)) goto error;

    uint8_t setup_sects = (uint8_t)image->bzimage[X86_SETUP_SECTS_OFFSET];
    if (!setup_sects) setup_sects = 4;
    size_t protected_start = ((size_t)setup_sects + 1) * 512;
    uint32_t payload_offset = get_le32(image->bzimage + X86_PAYLOAD_OFFSET_OFFSET);
    uint32_t payload_length = get_le32(image->bzimage + X86_PAYLOAD_LENGTH_OFFSET);
    image->payload_start = protected_start + payload_offset;
    image->payload_size = payload_length;
    if (image->payload_start > image->bzimage_size || image->payload_size > image->bzimage_size - image->payload_start)
        goto error;

    if (gzip_decompress((uint8_t *)image->bzimage + image->payload_start, image->payload_size, &image->elf,
                        &image->elf_size))
        goto error;
    if (map_elf_load_segments(image)) goto error;
    return 0;

error:
    free_x86_bzimage(image);
    return -1;
}

int sync_x86_flat_to_elf(x86_bzimage_t *image)
{
    Elf64_Ehdr *ehdr = (Elf64_Ehdr *)image->elf;
    Elf64_Phdr *phdr = (Elf64_Phdr *)(image->elf + ehdr->e_phoff);
    for (int i = 0; i < ehdr->e_phnum; i++) {
        if (phdr[i].p_type != PT_LOAD || !phdr[i].p_filesz) continue;
        if (phdr[i].p_paddr < image->phys_base || phdr[i].p_paddr - image->phys_base > image->flat_size ||
            phdr[i].p_filesz > image->flat_size - (phdr[i].p_paddr - image->phys_base))
            return -1;
        if (phdr[i].p_offset > image->elf_size || phdr[i].p_filesz > image->elf_size - phdr[i].p_offset) return -1;
        memcpy(image->elf + phdr[i].p_offset, image->flat + phdr[i].p_paddr - image->phys_base, phdr[i].p_filesz);
    }
    return 0;
}

/* Kernel virtual address of a flat-image offset.  The vaddr-paddr delta is
   per-segment, so it cannot be derived from virt_base alone. */
static int flat_offset_to_va(const x86_bzimage_t *image, uint64_t flat_offset, uint64_t *va)
{
    Elf64_Ehdr *ehdr = (Elf64_Ehdr *)image->elf;
    Elf64_Phdr *phdr = (Elf64_Phdr *)(image->elf + ehdr->e_phoff);
    for (int i = 0; i < ehdr->e_phnum; i++) {
        if (phdr[i].p_type != PT_LOAD || !phdr[i].p_memsz || phdr[i].p_paddr < image->phys_base) continue;
        uint64_t segment_offset = phdr[i].p_paddr - image->phys_base;
        if (flat_offset < segment_offset || flat_offset - segment_offset >= phdr[i].p_memsz) continue;
        *va = phdr[i].p_vaddr + (flat_offset - segment_offset);
        return 0;
    }
    return -1;
}

static const char *flat_offset_section_name(const x86_bzimage_t *image, uint64_t flat_offset)
{
    Elf64_Ehdr *ehdr = (Elf64_Ehdr *)image->elf;
    uint64_t va;

    if (flat_offset_to_va(image, flat_offset, &va) || !ehdr->e_shoff ||
        ehdr->e_shentsize != sizeof(Elf64_Shdr) || ehdr->e_shstrndx >= ehdr->e_shnum ||
        ehdr->e_shoff > image->elf_size ||
        (size_t)ehdr->e_shnum * sizeof(Elf64_Shdr) > image->elf_size - ehdr->e_shoff)
        return "<unknown>";

    Elf64_Shdr *shdr = (Elf64_Shdr *)(image->elf + ehdr->e_shoff);
    Elf64_Shdr *strtab = &shdr[ehdr->e_shstrndx];
    if (strtab->sh_offset > image->elf_size || strtab->sh_size > image->elf_size - strtab->sh_offset)
        return "<unknown>";
    const char *names = image->elf + strtab->sh_offset;

    for (int i = 0; i < ehdr->e_shnum; i++) {
        if (!(shdr[i].sh_flags & SHF_ALLOC) || !shdr[i].sh_size || va < shdr[i].sh_addr ||
            va - shdr[i].sh_addr >= shdr[i].sh_size || shdr[i].sh_name >= strtab->sh_size)
            continue;
        return names + shdr[i].sh_name;
    }
    return "<gap>";
}

static bool flat_range_ok(const x86_bzimage_t *image, uint64_t offset, uint64_t size)
{
    return offset <= image->flat_size && size <= image->flat_size - offset;
}

/* Payload placement.
 *
 * The blob has to live in memory that is mapped executable, has file contents,
 * is not part of a live section, and is never reclaimed.  A plain "largest zero
 * run" search fails all of that: in this image it picks a hole inside
 * .init.data, which free_initmem() releases and later reuses.
 *
 * Placement is therefore derived from the section table:
 *
 *   - every allocated section that has contents counts as occupied, so a gap can
 *     never land inside one (including .init.data, which is why the init/exit
 *     sections are NOT excluded from occupancy);
 *   - a gap inside [__init_begin, __init_end) is rejected anyway, because that
 *     whole span is freed after boot even where no section covers it — the
 *     padding between .altinstr_aux and .init.data is exactly such a hole;
 *   - the largest surviving gap that fits wins.
 *
 * Note that start_kernel itself lives in .init.text on x86, so "the segment that
 * contains the call site" is the init segment: the blob has to be placed in a
 * different, permanent segment.
 */
static uint64_t x86_section_end(const Elf64_Shdr *sh)
{
    return sh->sh_addr + sh->sh_size;
}

static int find_x86_payload_gap(const x86_bzimage_t *image, uint64_t need, uint64_t *gap_flat_offset,
                                uint64_t *gap_size_out)
{
    Elf64_Ehdr *ehdr = (Elf64_Ehdr *)image->elf;
    Elf64_Phdr *phdr = (Elf64_Phdr *)(image->elf + ehdr->e_phoff);

    if (!ehdr->e_shoff || ehdr->e_shentsize != sizeof(Elf64_Shdr) || ehdr->e_shstrndx >= ehdr->e_shnum ||
        ehdr->e_shoff > image->elf_size ||
        (size_t)ehdr->e_shnum * sizeof(Elf64_Shdr) > image->elf_size - ehdr->e_shoff)
        return -1;

    Elf64_Shdr *shdr = (Elf64_Shdr *)(image->elf + ehdr->e_shoff);
    Elf64_Shdr *strtab = &shdr[ehdr->e_shstrndx];
    if (strtab->sh_offset > image->elf_size || strtab->sh_size > image->elf_size - strtab->sh_offset) return -1;
    const char *names = image->elf + strtab->sh_offset;

    /* Span that free_initmem() releases. */
    uint64_t init_lo = UINT64_MAX;
    uint64_t init_hi = 0;
    for (int i = 0; i < ehdr->e_shnum; i++) {
        if (!(shdr[i].sh_flags & SHF_ALLOC) || shdr[i].sh_name >= strtab->sh_size) continue;
        const char *name = names + shdr[i].sh_name;
        if (strncmp(name, ".init", 5) && strncmp(name, ".exit", 5)) continue;
        if (!shdr[i].sh_size) continue;
        if (shdr[i].sh_addr < init_lo) init_lo = shdr[i].sh_addr;
        if (x86_section_end(&shdr[i]) > init_hi) init_hi = x86_section_end(&shdr[i]);
    }

    typedef struct
    {
        uint64_t start;
        uint64_t end;
    } range_t;
    range_t *ranges = calloc((size_t)ehdr->e_shnum, sizeof(*ranges));
    if (!ranges) return -1;
    int nranges;

    uint64_t best_flat = 0;
    uint64_t best_size = 0;

    for (int pass = 0; pass < 2; pass++) {
        for (int p = 0; p < ehdr->e_phnum; p++) {
            if (phdr[p].p_type != PT_LOAD || !(phdr[p].p_flags & PF_X) || !phdr[p].p_filesz) continue;
            uint64_t seg_flat = phdr[p].p_paddr - image->phys_base;
            uint64_t seg_va = phdr[p].p_vaddr;
            uint64_t seg_end = seg_flat + phdr[p].p_filesz;
            if (!flat_range_ok(image, seg_flat, phdr[p].p_filesz)) continue;

            /* Pass 0 skips segments that touch the reclaimed span entirely: a
             * permanent .text is always preferable to a hole in init memory. */
            if (pass == 0 && init_hi > init_lo && seg_va + phdr[p].p_filesz > init_lo && seg_va < init_hi) continue;

            nranges = 0;
            int has_init_section = 0;
            for (int i = 0; i < ehdr->e_shnum; i++) {
                if (!(shdr[i].sh_flags & SHF_ALLOC) || !shdr[i].sh_size || shdr[i].sh_type == SHT_NOBITS) continue;
                if (shdr[i].sh_name >= strtab->sh_size) continue;
                const char *name = names + shdr[i].sh_name;
                if (!strncmp(name, ".init", 5) || !strncmp(name, ".exit", 5)) has_init_section = 1;

                uint64_t va = shdr[i].sh_addr;
                if (va < seg_va || va >= seg_va + phdr[p].p_filesz) continue;

                uint64_t s = seg_flat + (va - seg_va);
                uint64_t e = s + shdr[i].sh_size;
                if (e > seg_end) e = seg_end;
                if (e <= s) continue;
                ranges[nranges].start = s;
                ranges[nranges].end = e;
                nranges++;
            }
            if (pass == 0 && has_init_section) continue;

            for (int i = 1; i < nranges; i++) {
                range_t key = ranges[i];
                int j = i - 1;
                while (j >= 0 && ranges[j].start > key.start) {
                    ranges[j + 1] = ranges[j];
                    j--;
                }
                ranges[j + 1] = key;
            }

            uint64_t cursor = seg_flat;
            for (int i = 0; i <= nranges; i++) {
                uint64_t gap_end = i < nranges ? ranges[i].start : seg_end;
                if (gap_end > cursor) {
                    uint64_t size = gap_end - cursor;
                    if (size >= need && size > best_size) {
                        /* Reject holes that fall inside the reclaimed span even
                         * when no section covers them. */
                        uint64_t gap_va = seg_va + (cursor - seg_flat);
                        uint64_t gap_va_end = gap_va + size;
                        int in_init = init_hi > init_lo && gap_va_end > init_lo && gap_va < init_hi;
                        if (!in_init) {
                            best_flat = cursor;
                            best_size = size;
                        }
                    }
                }
                if (i < nranges && ranges[i].end > cursor) cursor = ranges[i].end;
            }
        }
        if (best_size) break;
    }

    free(ranges);
    if (!best_size) return -1;
    *gap_flat_offset = best_flat;
    *gap_size_out = best_size;
    return 0;
}

int inject_x86_kpimg(x86_bzimage_t *image, void *kpimg, size_t kpimg_size)
{
    static const uint8_t ftrace_nop[CALL_PATCH_SIZE] = { 0x0f, 0x1f, 0x44, 0x00, 0x00 };

    if (kpimg_size <= KP_X86_ENTRY_OFFSET || kpimg_size < sizeof(preset_t)) return -1;
    preset_t *preset = kpimg;
    char magic[MAGIC_LEN] = KP_MAGIC;
    if (memcmp(preset->header.magic, magic, MAGIC_LEN) ||
        !(preset->header.config_flags & CONFIG_FLAG_X86_64))
        return -1;

    /* The whole kpimg goes in, preset included: the runtime addresses its own
       setup_preset_t relative to the blob base, and unpatch locates the blob by
       scanning for the preset magic. */
    size_t runtime_size = kpimg_size;

    kallsym_t kallsym;
    if (analyze_kallsym_info(&kallsym, image->flat, image->flat_size, X86_64, 1)) {
        tools_loge("cannot resolve x86 start_kernel\n");
        return -1;
    }
    int32_t start_kernel_offset = get_symbol_offset(&kallsym, image->flat, "start_kernel");
    /* HDR_BACKUP_SIZE, not CALL_PATCH_SIZE: unpatch restores the full backup. */
    if (start_kernel_offset < 0 || !flat_range_ok(image, (uint64_t)start_kernel_offset, HDR_BACKUP_SIZE)) {
        tools_loge("x86 start_kernel is unavailable\n");
        return -1;
    }

    uint8_t *call_site = (uint8_t *)image->flat + start_kernel_offset;
    if (memcmp(call_site, ftrace_nop, sizeof(ftrace_nop))) {
        tools_loge("unsupported x86 start_kernel prologue; expected five-byte ftrace NOP\n");
        return -1;
    }

    if (runtime_size > X86_PAYLOAD_RESERVE - 0x4800) {
        tools_loge("x86 kpimg exceeds reserved payload+bss window: 0x%zx (max 0x%x)\n", runtime_size,
                   X86_PAYLOAD_RESERVE - 0x4800);
        return -1;
    }

    /* Placement: the largest permanent gap with file contents, and the relay
     * immediately after the blob. */
    uint64_t payload_flat_offset = 0;
    uint64_t gap_size = 0;
    if (find_x86_payload_gap(image, X86_PAYLOAD_RESERVE + TRAMPOLINE_SIZE, &payload_flat_offset, &gap_size)) {
        tools_loge("no permanent executable gap for kpimg (need 0x%zx)\n", (size_t)(X86_PAYLOAD_RESERVE + TRAMPOLINE_SIZE));
        return -1;
    }
    uint64_t trampoline_flat_offset = payload_flat_offset + X86_PAYLOAD_RESERVE;
    if (!flat_range_ok(image, payload_flat_offset, runtime_size) ||
        !flat_range_ok(image, trampoline_flat_offset, TRAMPOLINE_SIZE)) {
        tools_loge("x86 payload gap is out of range\n");
        return -1;
    }

    uint64_t payload_phys = image->phys_base + payload_flat_offset;
    uint64_t trampoline_phys = image->phys_base + trampoline_flat_offset;

    uint64_t call_site_va = 0;
    uint64_t trampoline_va = 0;
    uint64_t payload_entry = 0;
    if (flat_offset_to_va(image, (uint64_t)start_kernel_offset, &call_site_va) ||
        flat_offset_to_va(image, trampoline_flat_offset, &trampoline_va) ||
        flat_offset_to_va(image, payload_flat_offset + KP_X86_ENTRY_OFFSET, &payload_entry)) {
        tools_loge("cannot map an x86 flat offset back to a kernel virtual address\n");
        return -1;
    }

    /* x86 use of the shared preset fields; remove_x86_kpimg() reads them back:
         setup_offset       flat offset of the injected blob (and of this preset)
         kpimg_size         injected blob size
         paging_init_offset flat offset of the 16-byte trampoline
         map_offset         flat offset of the patched start_kernel call site   */
    setup_preset_t *setup = &preset->setup;
    setup->kimg_size = gap_size;
    setup->kpimg_size = kpimg_size;
    setup->kernel_size = gap_size;
    setup->page_shift = 12;
    setup->setup_offset = payload_flat_offset;
    setup->start_offset = start_kernel_offset;
    setup->extra_size = image->payload_size;
    setup->map_offset = start_kernel_offset;
    setup->map_max_size = 0;
    setup->paging_init_offset = trampoline_flat_offset;
    memcpy(setup->header_backup, call_site, HDR_BACKUP_SIZE);

    /* Populate the architecture-neutral bootstrap symbols used by the first
       x86 runtime stage. They remain flat-image offsets, matching arm64's
       kernel-relative preset convention. Missing optional symbols are zero. */
    int32_t kallsyms_lookup_name_offset =
        get_symbol_offset(&kallsym, image->flat, "kallsyms_lookup_name");
    int32_t printk_offset = get_symbol_offset(&kallsym, image->flat, "printk");
    if (printk_offset < 0) printk_offset = get_symbol_offset(&kallsym, image->flat, "_printk");
    if (kallsyms_lookup_name_offset >= 0) {
        setup->kallsyms_lookup_name_offset = kallsyms_lookup_name_offset;
        setup->patch_config.kallsyms_lookup_name = kallsyms_lookup_name_offset;
    }
    if (printk_offset >= 0) {
        setup->printk_offset = printk_offset;
        setup->patch_config.printk = printk_offset;
    }

    /* Keep both start_kernel->trampoline and trampoline->payload_entry strictly
     * PC-relative so the kernel boots both with nokaslr and under KASLR. */
    uint8_t *trampoline = (uint8_t *)image->flat + trampoline_flat_offset;
    memset(trampoline, 0x90, TRAMPOLINE_SIZE);
    if (put_rel32(trampoline, 0xe9, trampoline_va, payload_entry)) return -1;
    if (put_rel32(call_site, 0xe8, call_site_va, trampoline_va)) return -1;

    /* Written last so that every setup_preset_t field above lands in the image. */
    memcpy(image->flat + payload_flat_offset, kpimg, runtime_size);

    tools_logi("x86 kpimg injected: segment %d, section %s, start_kernel 0x%llx, trampoline 0x%llx, payload 0x%llx+0x%zx, "
               "entry 0x%llx, kallsyms_lookup_name 0x%llx, printk 0x%llx\n",
               0, flat_offset_section_name(image, payload_flat_offset),
               (unsigned long long)call_site_va, (unsigned long long)trampoline_phys,
               (unsigned long long)payload_phys, runtime_size, (unsigned long long)payload_entry,
               (unsigned long long)setup->kallsyms_lookup_name_offset,
               (unsigned long long)setup->printk_offset);
    return 0;
}

int remove_x86_kpimg(x86_bzimage_t *image)
{
    char magic[MAGIC_LEN] = KP_MAGIC;
    preset_t *preset = NULL;
    size_t preset_offset = 0;
    for (size_t offset = 0; offset + sizeof(preset_t) <= image->flat_size; offset++) {
        if (memcmp(image->flat + offset, magic, MAGIC_LEN)) continue;
        preset_t *candidate = (preset_t *)(image->flat + offset);
        if (!(candidate->header.config_flags & CONFIG_FLAG_X86_64)) continue;
        if ((uint64_t)candidate->setup.setup_offset != offset) continue;
        preset = candidate;
        preset_offset = offset;
        break;
    }
    if (!preset) {
        tools_loge("x86 kpimg preset not found\n");
        return -1;
    }

    uint64_t blob_size = (uint64_t)preset->setup.kpimg_size;
    uint64_t trampoline_offset = (uint64_t)preset->setup.paging_init_offset;
    uint64_t entry_offset = (uint64_t)preset->setup.map_offset;
    uint64_t payload_slot_size = (uint64_t)preset->setup.extra_size;
    if (preset->setup.kpimg_size <= 0 || preset->setup.paging_init_offset < 0 || preset->setup.map_offset < 0 ||
        !flat_range_ok(image, preset_offset, blob_size) ||
        !flat_range_ok(image, trampoline_offset, TRAMPOLINE_SIZE) ||
        !flat_range_ok(image, entry_offset, HDR_BACKUP_SIZE)) {
        tools_loge("x86 kpimg preset describes an out-of-range region\n");
        return -1;
    }

    /* Injection writes into an existing zero run and never resizes a segment, so
       undoing it means restoring the call site and zeroing what was written.
       write_x86_bzimage() syncs flat back into the ELF afterwards. */
    uint8_t header_backup[HDR_BACKUP_SIZE];
    memcpy(header_backup, preset->setup.header_backup, HDR_BACKUP_SIZE);
    memset(image->flat + preset_offset, 0, blob_size);
    memset(image->flat + trampoline_offset, 0, TRAMPOLINE_SIZE);
    memcpy(image->flat + entry_offset, header_backup, HDR_BACKUP_SIZE);
    preset = NULL; /* just erased */

    if (payload_slot_size && image->payload_start + payload_slot_size <= image->bzimage_size)
        image->payload_size = payload_slot_size;

    tools_logi("x86 kpimg removed: blob 0x%zx+0x%llx, trampoline 0x%llx, restored call site 0x%llx\n", preset_offset,
               (unsigned long long)blob_size, (unsigned long long)trampoline_offset,
               (unsigned long long)(image->phys_base + entry_offset));
    return 0;
}

int write_x86_bzimage(x86_bzimage_t *image, const char *path)
{
    if (sync_x86_flat_to_elf(image)) return -1;

    /* The payload slot cannot shift the suffix forward because head_64.S before
     * input_data holds hardcoded PC-relative offsets into suffix/.bss, and
     * startup_64 only copies _edata bytes before decompressing vmlinux in-place
     * from z_extract_offset.  Prefer gzip -9 or zlib first; if neither fits,
     * try 7z -mx=5 before higher levels because over-shrinking the stream can
     * let nokaslr in-place decompression overtake unread input at z_extract_offset. */
    char *gzip_payload = 0;
    size_t gzip_size = 0;
    char *zlib_payload = 0;
    size_t zlib_size = 0;

    if (gzip_compress((uint8_t *)image->elf, image->elf_size, &gzip_payload, &gzip_size)) gzip_size = 0;
    if (zlib_gzip_compress((uint8_t *)image->elf, image->elf_size, &zlib_payload, &zlib_size)) zlib_size = 0;
    tools_logi("x86 payload compressed: gzip -9 0x%zx, zlib 0x%zx (slot 0x%zx)\n", gzip_size, zlib_size,
               image->payload_size);

    char *payload;
    size_t payload_size;
    if (!gzip_size && !zlib_size) {
        tools_loge("cannot compress the x86 kernel image\n");
        return -1;
    }
    if (!gzip_size || (zlib_size && zlib_size < gzip_size)) {
        payload = zlib_payload;
        payload_size = zlib_size;
        free(gzip_payload);
    } else {
        payload = gzip_payload;
        payload_size = gzip_size;
        free(zlib_payload);
    }

    if (payload_size > image->payload_size) {
        static const int mx_levels[] = { 5, 7, 9 };
        for (size_t i = 0; i < sizeof(mx_levels) / sizeof(mx_levels[0]); i++) {
            char *sz_payload = NULL;
            size_t sz_size = 0;
            if (sevenz_gzip_compress((uint8_t *)image->elf, image->elf_size, &sz_payload, &sz_size, mx_levels[i]))
                continue;
            tools_logi("x86 payload compressed: 7z -mx=%d 0x%zx (slot 0x%zx)\n", mx_levels[i], sz_size,
                       image->payload_size);
            if (sz_size < payload_size) {
                free(payload);
                payload = sz_payload;
                payload_size = sz_size;
            } else {
                free(sz_payload);
            }
            if (payload_size <= image->payload_size) break;
        }
    }

    if (payload_size > image->payload_size) {
        tools_loge("x86 payload does not fit the bzImage slot: best 0x%zx, slot 0x%zx (over by 0x%zx)\n", payload_size,
                   image->payload_size, payload_size - image->payload_size);
        free(payload);
        return -1;
    }
    /* Pad up to the slot so the stream behind it starts at the same offset. */
    if (payload_size < image->payload_size && gzip_pad_to_size(&payload, &payload_size, image->payload_size)) {
        free(payload);
        return -1;
    }

    size_t suffix_start = image->payload_start + image->payload_size;
    size_t suffix_size = image->bzimage_size - suffix_start;
    if (payload_size > UINT32_MAX || suffix_size < sizeof(uint32_t)) {
        free(payload);
        return -1;
    }

    size_t suffix_data_size = suffix_size - sizeof(uint32_t);
    size_t suffix_padding = image->suffix_payload_size ? (16 - (suffix_data_size & 15)) & 15 : 0;
    size_t output_size = image->payload_start + payload_size + suffix_data_size + suffix_padding +
                         image->suffix_payload_size + sizeof(uint32_t);
    uint32_t new_payload_len = (uint32_t)payload_size;
    char *output = malloc(output_size);
    if (!output) {
        free(payload);
        return -1;
    }

    memcpy(output, image->bzimage, image->payload_start);
    memcpy(output + image->payload_start, payload, payload_size);
    memcpy(output + image->payload_start + new_payload_len, image->bzimage + suffix_start, suffix_data_size);
    if (image->suffix_payload_size) {
        size_t payload_offset = image->payload_start + new_payload_len + suffix_data_size + suffix_padding;
        memset(output + image->payload_start + new_payload_len + suffix_data_size, 0, suffix_padding);
        memcpy(output + payload_offset, image->suffix_payload, image->suffix_payload_size);
    }
    put_le32(output + X86_PAYLOAD_LENGTH_OFFSET, new_payload_len);

    /* syssize: paragraphs (16-byte units) from setup end to image end */
    uint8_t setup_sects = (uint8_t)output[X86_SETUP_SECTS_OFFSET];
    if (!setup_sects) setup_sects = 4;
    size_t prot_size = output_size - ((size_t)setup_sects + 1) * 512;
    put_le32(output + X86_SYSSIZE_OFFSET, (prot_size + 15) / 16);

    /* x86 boot images store the complemented CRC32 in their final word. */
    put_le32(output + output_size - sizeof(uint32_t), ~crc32(0, (Bytef *)output, output_size - sizeof(uint32_t)));

    write_file(path, output, output_size, false);
    tools_logi("x86 bzImage repacked: payload 0x%zx -> 0x%zx, image 0x%zx -> 0x%zx\n", image->payload_size,
               payload_size, image->bzimage_size, output_size);
    free(output);
    free(payload);
    return 0;
}

void free_x86_bzimage(x86_bzimage_t *image)
{
    free(image->suffix_payload);
    free(image->flat);
    free(image->elf);
    free(image->bzimage);
    memset(image, 0, sizeof(*image));
}
