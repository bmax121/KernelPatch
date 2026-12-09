/* SPDX-License-Identifier: GPL-2.0-or-later */
/* 
 * Copyright (C) 2023 bmax121. All Rights Reserved.
 */

#include <common.h>
#include <pgtable.h>
#include <ktypes.h>
#include <kallsyms.h>
#include <compiler.h>
#include <cache.h>
#include <symbol.h>
#include <predata.h>
#include <barrier.h>
#include <stdarg.h>

#include "../banner"
#include "start.h"
#include "hook.h"
#include "tlsf.h"
#include "hmem.h"
#include "setup.h"
#include "symbol_lookup_scan.h"

#define bits(n, high, low) (((n) << (63u - (high))) >> (63u - (high) + (low)))
#define align_floor(x, align) ((uint64_t)(x) & ~((uint64_t)(align) - 1))
#define align_ceil(x, align) (((uint64_t)(x) + (uint64_t)(align) - 1) & ~((uint64_t)(align) - 1))
extern int cfi_bypass;
start_preset_t start_preset __attribute__((section(".start.data")));

setup_header_t *setup_header = 0;
KP_EXPORT_SYMBOL(setup_header);

int (*kallsyms_on_each_symbol)(int (*fn)(void *data, const char *name, struct module *module, unsigned long addr),
                               void *data) = 0;
KP_EXPORT_SYMBOL(kallsyms_on_each_symbol);

typedef int (*kallsyms_on_each_symbol_nomod_t)(int (*fn)(void *, const char *, unsigned long), void *data);
typedef int (*kallsyms_on_each_match_symbol_t)(int (*fn)(void *, unsigned long), const char *name, void *data);
static kallsyms_on_each_match_symbol_t kernel_kallsyms_on_each_match_symbol = 0;

unsigned long (*kallsyms_lookup_name)(const char *name) = 0;
KP_EXPORT_SYMBOL(kallsyms_lookup_name);

void (*printk)(const char *fmt, ...) = 0;
KP_EXPORT_SYMBOL(printk);

int (*vsnprintf)(char *buf, size_t size, const char *fmt, va_list args);

struct suffix_lookup
{
    const char *base;
    unsigned long addr;
};

static struct vm_struct
{
    struct vm_struct *next;
    void *addr;
    unsigned long size;
    unsigned long flags;
    struct page **pages;
#ifdef CONFIG_HAVE_ARCH_HUGE_VMALLOC
    unsigned int page_order;
#endif
    unsigned int nr_pages;
    phys_addr_t phys_addr;
    const void *caller;
} kp_vm = { 0 };

uint32_t kver = 0;
KP_EXPORT_SYMBOL(kver);

uint32_t kpver = 0;
KP_EXPORT_SYMBOL(kpver);

endian_t endian = little;
KP_EXPORT_SYMBOL(endian);

struct kallsyms_match_symbol_context
{
    int (*fn)(void *, unsigned long);
    const char *name;
    void *data;
};

#if 0
static unsigned long resolve_kallsyms_lookup_name_by_backward_symbol_scan(unsigned long anchor_offset)
{
    char buf[256];
    unsigned long addr;
    unsigned long offset;
    unsigned long size;
    unsigned long anchor_addr;
    kernel_sprintf_t kernel_sprintf;

    if (!anchor_offset || !start_preset.sprintf_offset) return 0;

    anchor_addr = kernel_va + anchor_offset;
    if (anchor_addr < kernel_va + 4) return 0;

    kernel_sprintf = (kernel_sprintf_t)(kernel_va + start_preset.sprintf_offset);
    addr = anchor_addr - 4;

    for (int i = 0; i < 4096 && addr > kernel_va; i++) {
        kernel_sprintf(buf, "%pSb", (void *)addr);
        if (!kp_symbol_scan_parse_info(buf, &offset, &size) || !offset || offset > addr - kernel_va) break;
        if (!kp_symbol_scan_strcmp(buf, "kallsyms_lookup_name")) {
            return addr - offset - kernel_va;
        }
        addr -= offset + 4;
    }
    return 0;
}
#endif

static unsigned long resolve_kallsyms_lookup_name_by_symbol_lookup_anchor()
{
    return kp_resolve_symbol_by_lookup_anchor(kernel_va, kernel_size, start_preset.sprintf_offset,
                                              start_preset.symbol_lookup_anchor_offset, "kallsyms_lookup_name");
}

static void log_kallsyms_lookup_name_unresolved()
{
    if (printk) {
        printk("KP failed to resolve kallsyms_lookup_name via symbol scan or preset\n");
    }
}

static int kallsyms_on_each_match_symbol_cb(void *data, const char *name, struct module *unused_mod,
                                            unsigned long addr)
{
    struct kallsyms_match_symbol_context *ctx = data;

    (void)unused_mod;
    if (kp_symbol_scan_strcmp(name, ctx->name)) return 0;
    return ctx->fn(ctx->data, addr);
}

static int kallsyms_on_each_match_symbol_cb_nomod(void *data, const char *name, unsigned long addr)
{
    struct kallsyms_match_symbol_context *ctx = data;

    if (kp_symbol_scan_strcmp(name, ctx->name)) return 0;
    return ctx->fn(ctx->data, addr);
}

int kallsyms_on_each_match_symbol(int (*fn)(void *, unsigned long), const char *name, void *data)
{
    struct kallsyms_match_symbol_context ctx = { .fn = fn, .name = name, .data = data };

    if (unlikely(!fn || !name)) return 0;
    if (likely(kernel_kallsyms_on_each_match_symbol)) {
        return kernel_kallsyms_on_each_match_symbol(fn, name, data);
    }
    if (unlikely(!kallsyms_on_each_symbol)) return 0;
    if (kver < VERSION(6, 2, 0)) {
        return kallsyms_on_each_symbol(kallsyms_on_each_match_symbol_cb, &ctx);
    }
    kallsyms_on_each_symbol_nomod_t kallsyms_on_each_symbol_nomod =
        (kallsyms_on_each_symbol_nomod_t)kallsyms_on_each_symbol;
    return kallsyms_on_each_symbol_nomod(kallsyms_on_each_match_symbol_cb_nomod, &ctx);
}
KP_EXPORT_SYMBOL(kallsyms_on_each_match_symbol);

static bool suffix_has_token(const char *suffix, const char *tok, size_t tok_len)
{
    for (size_t i = 0; suffix[i]; i++) {
        if ((i == 0 || suffix[i - 1] == '.' || suffix[i - 1] == '$')) {
            size_t j = 0;
            while (j < tok_len && suffix[i + j] == tok[j]) j++;
            if (j == tok_len && (!suffix[i + j] || suffix[i + j] == '.' || suffix[i + j] == '$'))
                return true;
        }
    }
    return false;
}

static bool symbol_has_compiler_suffix(const char *name, const char *base)
{
    size_t i;

    for (i = 0; base[i]; i++) {
        if (name[i] != base[i]) return false;
    }
    if (!(name[i] == '.' || name[i] == '$') || !name[i + 1]) return false;
    const char *suffix = name + i + 1;
    /* Reject static data / instrumentation suffixes (._alloc_tag, .__warned,
     * .__key, .__func__, etc.), CFI jump-table stubs, and non-entry split blocks. */
    if (suffix[0] == '_') return false;
    if (suffix_has_token(suffix, "cfi", 3)) return false;
    if (suffix_has_token(suffix, "cold", 4)) return false;
    if (suffix_has_token(suffix, "part", 4)) return false;
    return true;
}

static int lookup_suffix_cb(void *data, const char *name, struct module *module, unsigned long addr)
{
    struct suffix_lookup *lookup = data;

    (void)module;
    if (!lookup || lookup->addr || !addr) return 0;
    if (!symbol_has_compiler_suffix(name, lookup->base)) return 0;
    lookup->addr = addr;
    return 1;
}

static int lookup_suffix_cb_nomod(void *data, const char *name, unsigned long addr)
{
    struct suffix_lookup *lookup = data;

    if (!lookup || lookup->addr || !addr) return 0;
    if (!symbol_has_compiler_suffix(name, lookup->base)) return 0;
    lookup->addr = addr;
    return 1;
}

unsigned long kallsyms_lookup_name_by_suffix(const char *name){


    unsigned long addr = kallsyms_lookup_name(name);
    if (addr) return addr;
    if (!kallsyms_on_each_symbol) return 0;
    if (!cfi_bypass) return 0;
    struct suffix_lookup lookup;

    lookup.base = name;
    lookup.addr = 0;

    if (kver < VERSION(6, 2, 0)) {
        kallsyms_on_each_symbol(lookup_suffix_cb, &lookup);
    } else {
        typedef int (*kallsyms_on_each_symbol_nomod_t)(int (*fn)(void *, const char *, unsigned long), void *data);
        kallsyms_on_each_symbol_nomod_t on_each_symbol =
            (kallsyms_on_each_symbol_nomod_t)kallsyms_on_each_symbol;
        on_each_symbol(lookup_suffix_cb_nomod, &lookup);
    }

    return lookup.addr;

}
KP_EXPORT_SYMBOL(kallsyms_lookup_name_by_suffix);

uint64_t _kp_extra_start = 0;
uint64_t _kp_extra_end = 0;
uint64_t _kp_hook_start = 0;
uint64_t _kp_hook_end = 0;
uint64_t _kp_rox_start = 0;
uint64_t _kp_rox_end = 0;
uint64_t _kp_rw_start = 0;
uint64_t _kp_rw_end = 0;
uint64_t _kp_region_start = 0;
uint64_t _kp_region_end = 0;

uint64_t link_base_addr = (uint64_t)_link_base;
uint64_t runtime_base_addr = 0;

uint64_t kimage_voffset = 0;
uint64_t linear_voffset = 0;
uint64_t kernel_va = 0;
uint64_t kernel_pa = 0;
int64_t kernel_size = 0;
int64_t page_shift = 0;
int64_t page_size = 0;
int64_t va_bits = 0;
int64_t page_level;
uint64_t pgd_pa;
uint64_t pgd_va;
// int64_t pa_bits = 0;

uint64_t kernel_stext_va = 0;

tlsf_t kp_rw_mem = 0;
tlsf_t kp_rox_mem = 0;

#define BOOT_LOG_SIZE 0x2000
static char boot_log[BOOT_LOG_SIZE] = { 0 };
static int boot_log_offset = 0;
static bool boot_log_full = false;

static inline bool hw_dirty()
{
    uint64_t tcr_el1;
    asm volatile("mrs %0, tcr_el1" : "=r"(tcr_el1));
    return tcr_el1 & 0x10000000000;
}

const char *get_boot_log()
{
    return boot_log;
}

void log_boot(const char *fmt, ...)
{
    va_list va;
    int avail = (int)sizeof(boot_log) - boot_log_offset;

    if (avail > 1) {
        va_start(va, fmt);
        int ret = vsnprintf(boot_log + boot_log_offset, avail, fmt, va);
        va_end(va);
        if (ret < 0) return;
        printk("KP %s", boot_log + boot_log_offset);
        // vsnprintf returns the length it would have written, so clamp to what actually fit
        boot_log_offset += ret < avail ? ret : avail - 1;
        return;
    }

    // buffer exhausted, keep feeding the kernel log but stop appending
    if (!boot_log_full) {
        boot_log_full = true;
        printk("KP boot log buffer full, later messages only go to the kernel log\n");
    }
    char line[192];
    va_start(va, fmt);
    vsnprintf(line, sizeof(line), fmt, va);
    va_end(va);
    printk("KP %s", line);
}

uint64_t *pgtable_entry(uint64_t pgd, uint64_t va)
{
    uint64_t pxd_bits = page_shift - 3;
    uint64_t pxd_ptrs = 1u << pxd_bits;
    uint64_t pxd_va = pgd;
    uint64_t pxd_pa = virt_to_phys(pxd_va);
    uint64_t pxd_entry_va = 0;
    uint64_t block_lv = 0;

    // ================
    // Branch to some function (even empty), It can work,
    // I don't know why, if anyone knows, please let me know. thank you very much.
    // ================
    __flush_dcache_area((void *)pxd_va, page_size);

    for (int64_t lv = 4 - page_level; lv < 4; lv++) {
        uint64_t pxd_shift = (page_shift - 3) * (4 - lv) + 3;
        uint64_t pxd_index = (va >> pxd_shift) & (pxd_ptrs - 1);
        pxd_entry_va = pxd_va + pxd_index * 8;
        uint64_t pxd_desc = *((uint64_t *)pxd_entry_va);
        if ((pxd_desc & 0b11) == 0b11) { // table
            pxd_pa = pxd_desc & (((1ul << (48 - page_shift)) - 1) << page_shift);
        } else if ((pxd_desc & 0b11) == 0b01) { // block
            // 4k page: lv1, lv2. 16k and 64k page: only lv2.
            uint64_t block_bits = (3 - lv) * pxd_bits + page_shift;
            pxd_pa = pxd_desc & (((1ul << (48 - block_bits)) - 1) << block_bits);
            block_lv = lv;
        } else { // invalid
            return 0;
        }
        //
        pxd_va = phys_to_virt(pxd_pa);
        if (block_lv) {
            break;
        }
    }
#if 0
    uint64_t left_bit = page_shift + (block_lv ? (3 - block_lv) * pxd_bits : 0);
    uint64_t tpa = pxd_pa + (va & ((1u << left_bit) - 1));
    uint64_t tlva = phys_to_virt(tpa);
    uint64_t tkimg = phys_to_kimg(tpa);
    if (tlva != va && tkimg != va) {
        return 0;
    }
#endif
    return (uint64_t *)pxd_entry_va;
}
KP_EXPORT_SYMBOL(pgtable_entry);

uint64_t pgtable_phys(uint64_t pgd, uint64_t va)
{
    uint64_t pxd_bits = page_shift - 3;
    uint64_t pxd_ptrs = 1u << pxd_bits;
    uint64_t pxd_pa = 0;
    uint64_t pxd_va = pgd;
    __flush_dcache_area((void *)pxd_va, page_size);
    for (int64_t lv = 4 - page_level; lv < 4; ++lv) {
        uint64_t pxd_shift = pxd_bits * (4 - lv) + 3;
        uint64_t pxd_index = (va >> pxd_shift) & (pxd_ptrs - 1);
        uint64_t pxd_desc = ((uint64_t *)pxd_va)[pxd_index];
        uint8_t valid_table = pxd_desc & 0b11;
        if (valid_table == 0b11) {
            pxd_pa = pxd_desc & (((1ul << (48 - page_shift)) - 1) << page_shift);
        } else if (valid_table == 0b01) {
            uint64_t bits = (3 - lv) * pxd_bits;
            uint64_t block_bits = bits + page_shift;
            pxd_pa = (pxd_desc & (((1ul << (48 - block_bits)) - 1) << block_bits)) +
                     (va & (((1ul << bits) - 1) << page_shift));
            break;
        } else {
            return 0;
        }
        pxd_va = phys_to_virt(pxd_pa);
    }
    return pxd_pa ? pxd_pa + (va & (page_size - 1)) : 0;
}
KP_EXPORT_SYMBOL(pgtable_phys);

static void prot_myself()
{
    uint64_t *kpte = pgtable_entry_kernel(kernel_stext_va);
    log_boot("Kernel stext prot: %llx\n", *kpte);

    _kp_region_start = (uint64_t)_kp_text_start;
    _kp_region_end = (uint64_t)_kp_end + align_ceil(start_preset.extra_size, page_size) + HOOK_ALLOC_SIZE +
                     MEMORY_ROX_SIZE + MEMORY_RW_SIZE;
    log_boot("Region: %llx, %llx\n", _kp_region_start, _kp_region_end);

    uint64_t *kppte = pgtable_entry_kernel(_kp_region_start);
    log_boot("KernelPatch start prot: %llx\n", *kppte);

    // text, rodata
    uint64_t text_start = (uint64_t)_kp_text_start;
    uint64_t text_end = (uint64_t)_kp_text_end;
    uint64_t align_text_end = align_ceil(text_end, page_size);
    log_boot("Text: %llx, %llx\n", text_start, text_end);

    for (uint64_t i = text_start; i < align_text_end; i += page_size) {
        uint64_t *pte = pgtable_entry_kernel(i);
        *pte = (*pte | PTE_SHARED) & ~PTE_PXN & ~PTE_GP;
        if (has_vmalloc_area()) {
            *pte = (*pte | PTE_RDONLY) & ~PTE_DBM;
        }
    }
    flush_tlb_kernel_range(text_start, align_text_end);

    // data, bss
    uint64_t data_start = (uint64_t)_kp_data_start;
    uint64_t data_end = (uint64_t)_kp_data_end;
    uint64_t align_data_end = align_ceil(data_end, page_size);
    log_boot("Data: %llx, %llx\n", data_start, data_end);

    for (uint64_t i = data_start; i < align_data_end; i += page_size) {
        uint64_t *pte = pgtable_entry_kernel(i);
        *pte = (*pte | PTE_DBM | PTE_SHARED) & ~PTE_RDONLY;
        if (has_vmalloc_area()) {
            *pte |= PTE_PXN;
        }
    }
    flush_tlb_kernel_range(data_start, align_data_end);

    // extra data
    _kp_extra_start = (uint64_t)_kp_end;
    _kp_extra_end = _kp_extra_start + start_preset.extra_size;
    uint64_t align_extra_end = align_ceil(_kp_extra_end, page_size);
    log_boot("Extra: %llx, %llx\n", _kp_extra_start, _kp_extra_end);

    for (uint64_t i = _kp_extra_start; i < align_extra_end; i += page_size) {
        uint64_t *pte = pgtable_entry_kernel(i);
        *pte = (*pte | PTE_DBM | PTE_SHARED) & ~PTE_RDONLY;
        if (has_vmalloc_area()) {
            *pte |= PTE_PXN;
        }
    }
    flush_tlb_kernel_range(_kp_extra_start, align_extra_end);

    // rwx for hook
    _kp_hook_start = (uint64_t)align_extra_end;
    _kp_hook_end = _kp_hook_start + HOOK_ALLOC_SIZE;
    log_boot("Hook: %llx, %llx\n", _kp_hook_start, _kp_hook_end);

    for (uint64_t i = _kp_hook_start; i < _kp_hook_end; i += page_size) {
        uint64_t *pte = pgtable_entry_kernel(i);
        *pte = (*pte | PTE_DBM | PTE_SHARED) & ~PTE_PXN & ~PTE_RDONLY & ~PTE_GP;
    }
    flush_tlb_kernel_range(_kp_hook_start, _kp_hook_end);
    hook_mem_add(_kp_hook_start, HOOK_ALLOC_SIZE);

    // rw memory
    _kp_rw_start = _kp_hook_end;
    _kp_rw_end = _kp_rw_start + MEMORY_RW_SIZE;
    log_boot("RW: %llx, %llx\n", _kp_rw_start, _kp_rw_end);

    for (uint64_t i = _kp_rw_start; i < _kp_rw_end; i += page_size) {
        uint64_t *pte = pgtable_entry_kernel(i);
        *pte = (*pte | PTE_DBM | PTE_SHARED) & ~PTE_RDONLY;
        if (has_vmalloc_area()) {
            *pte |= PTE_PXN;
        }
    }
    flush_tlb_kernel_range(_kp_rw_start, _kp_rw_end);
    kp_rw_mem = tlsf_create_with_pool((void *)_kp_rw_start, MEMORY_RW_SIZE);

    // rox memory
    kp_rox_mem = tlsf_malloc(kp_rw_mem, tlsf_size());
    tlsf_create(kp_rox_mem);

    _kp_rox_start = _kp_rw_end;
    _kp_rox_end = _kp_rox_start + MEMORY_ROX_SIZE;
    log_boot("ROX: %llx, %llx\n", _kp_rox_start, _kp_rox_end);

    tlsf_add_pool(kp_rox_mem, (void *)_kp_rox_start, MEMORY_ROX_SIZE);

    for (uint64_t i = _kp_rox_start; i < _kp_rox_end; i += page_size) {
        uint64_t *pte = pgtable_entry_kernel(i);
        *pte = (*pte | PTE_SHARED) & ~PTE_PXN & ~PTE_GP;
        // todo: tlsf malloc block_split will write to alloced memory
        // if (has_vmalloc_area()) {
        // *pte |= PTE_RDONLY;
        // *pte &= ~PTE_DBM;
        // }
    }
    flush_tlb_kernel_range(_kp_rox_start, _kp_rox_end);

    // add to vmalloc area
    void (*vm_area_add_early)(struct vm_struct *vm) =
        (typeof(vm_area_add_early))kallsyms_lookup_name("vm_area_add_early");

    if (vm_area_add_early) {
        kp_vm.addr = (void *)_kp_region_start;
        kp_vm.phys_addr = kp_kimg_to_phys(_kp_region_start);
        kp_vm.size = _kp_region_end - _kp_region_start;
        kp_vm.flags = 0x00000044;
        kp_vm.caller = (void *)_kp_region_start;
        vm_area_add_early(&kp_vm);
        log_boot("add vmalloc area: %llx, %llx\n", kp_vm.addr, kp_vm.size);
    }
}

// Restore the map anchor area (a sacrificed kernel function) to its
// original bytes. Idempotent. Always runs inside start(), before
// sched_init: the anchor functions (tcp_init_sock & friends) must be
// restored before any of them can be called again, and the tail return
// below in start() never executes the anchor bytes after this.
static int map_restored = 0;
void restore_map()
{
    if (map_restored) return;
    map_restored = 1;

    uint64_t start = kernel_va + start_preset.map_offset;
    uint64_t end = start + start_preset.map_backup_len;
    log_boot("Restore: %llx, %llx\n", start, end);

    /* The anchor need not be page-aligned. Never write into the next page
     * before making that page writable; GKI 6.18 maps text read-only. */
    for (uint64_t i = align_floor(start, page_size); i < end; i += page_size) {
        uint64_t *pte = pgtable_entry_kernel(i);
        uint64_t orig = *pte;
        *pte = (orig | PTE_DBM) & ~PTE_RDONLY;
        flush_tlb_kernel_page(i);
        uint64_t copy_start = i > start ? i : start;
        uint64_t copy_end = i + page_size < end ? i + page_size : end;
        for (uint64_t j = copy_start; j + 4 <= copy_end; j += 4) {
            *(uint32_t *)j = *(uint32_t *)(start_preset.map_backup + (j - start));
        }
        *pte = orig;
        flush_tlb_kernel_page(i);
    }
    flush_icache_all();
}

#define log_reg(regname)                                                   \
    do {                                                                   \
        uint64_t regname##_val = 0;                                        \
        asm volatile("mrs %[val], " #regname : [val] "+r"(regname##_val)); \
        log_boot("" #regname ": %llx\n", regname##_val);                   \
    } while (0)

static void log_regs()
{
    // log_reg(APDAKey_EL1); //      | R/W [1] | Pointer Authentication Key A for Data (Hi/Lo pair)
    // log_reg(APDBKey_EL1); //      | R/W [1] | Pointer Authentication Key B for Data (Hi/Lo pair)
    // log_reg(APGAKey_EL1); //      | R/W [1] | Pointer Authentication Generic Key (Hi/Lo pair)
    // log_reg(APIAKey_EL1); //      | R/W [1] | Pointer Authentication Key A for Instructions (Hi/Lo pair)
    // log_reg(APIBKey_EL1); //      | R/W [1] | Pointer Authentication Key B for Instructions (Hi/Lo pair)
    // log_reg(CTR_EL0); //          | R   [5] | Cache Type Register
    // log_reg(HCR_EL2); //          | R   [2] | Hypervisor Configuration Register
    log_reg(ID_AA64AFR0_EL1); //  | R       | AArch64 Auxiliary Feature Register 0
    log_reg(ID_AA64AFR1_EL1); //  | R       | AArch64 Auxiliary Feature Register 1
    log_reg(ID_AA64DFR0_EL1); //  | R       | AArch64 Debug Feature Register 0
    log_reg(ID_AA64DFR1_EL1); //  | R       | AArch64 Debug Feature Register 1
    // log_reg(ID_AA64ISAR0_EL1); // | R       | AArch64 Instruction Set Attribute Register 0
    // log_reg(ID_AA64ISAR1_EL1); // | R       | AArch64 Instruction Set Attribute Register 1
    // log_reg(ID_AA64ISAR2_EL1); // | R       | AArch64 Instruction Set Attribute Register 2
    log_reg(ID_AA64MMFR0_EL1); // | R       | AArch64 Memory Model Feature Register 0
    log_reg(ID_AA64MMFR1_EL1); // | R       | AArch64 Memory Model Feature Register 1
    log_reg(ID_AA64MMFR2_EL1); // | R       | AArch64 Memory Model Feature Register 2
    // log_reg(ID_AA64MMFR3_EL1); // | R       | AArch64 Memory Model Feature Register 3
    // log_reg(ID_AA64MMFR4_EL1); // | R       | AArch64 Memory Model Feature Register 4
    log_reg(ID_AA64PFR0_EL1); //  | R       | AArch64 Processor Feature Register 0
    log_reg(ID_AA64PFR1_EL1); //  | R       | AArch64 Processor Feature Register 1
    // log_reg(ID_AA64PFR2_EL1); //  | R       | AArch64 Processor Feature Register 2
    // log_reg(ID_AA64SMFR0_EL1); // | R       | SME Feature ID register 0
    // log_reg(ID_AA64ZFR0_EL1); //  | R       | SVE Feature ID register 0
    log_reg(MAIR_EL1); //         | R       | Memory Attribute Indirection Register (EL1)
    // log_reg(MAIR2_EL1); //        | R       | Extended Memory Attribute Indirection Register (EL1)
    log_reg(MIDR_EL1); //         | R       | Main ID Register
    log_reg(MPIDR_EL1); //        | R       | Multiprocessor Affinity Register
    // log_reg(PIR_EL1); //          | R       | Permission Indirection Register 1 (EL1)
    // log_reg(PIRE0_EL1); //        | R       | Permission Indirection Register 0 (EL1)
    log_reg(REVIDR_EL1); //       | R       | Revision ID Register
    // log_reg(RNDR); //             | R       | Random Number
    // log_reg(RNDRRS); //           | R       | Reseeded Random Number
    // log_reg(SCR_EL3); //          |     [3] | Secure Configuration Register (EL3)
    log_reg(SCTLR_EL1); //        | R/W     | System Control Register (EL1)
    // log_reg(SCTLR2_EL1); //       | R/W     | System Control Register 2 (EL1)
    // log_reg(SCXTNUM_EL0); //      | R/W     | EL0 Read/Write Software Context Number
    // log_reg(SCXTNUM_EL1); //      | R/W     | EL1 Read/Write Software Context Number
    log_reg(TCR_EL1); //          | R       | Translation Control Register (EL1)
    // log_reg(TCR2_EL1); //         | R       | Extended Translation Control Register (EL1)
    // log_reg(TPIDR_EL0); //        | R/W [5] | EL0 Read/Write Software Thread ID Register
    // log_reg(TPIDR_EL1); //        | R/W [5] | EL1 Software Thread ID Register
    // log_reg(TPIDRRO_EL0); //      | R/W [5] | EL0 Read-Only Software Thread ID Register
    // log_reg(TRCDEVARCH); //       | R       | Trace Device Architecture Register
    log_reg(TTBR0_EL1); //        | R       | Translation Table Base Register 0 (EL1)
    log_reg(TTBR1_EL1); //        | R       | Translation Table Base Register 1 (EL1)
    // log_reg(PMMIR_EL1); //        | R       | Performance Monitors Machine Identification Register
    // log_reg(PMSIDR_EL1); //       | R   [4] | Sampling Profiling ID Register
}

static int start_init(uint64_t kimage_voff, uint64_t linear_voff)
{
    unsigned long kallsym_offset = 0;
    const char *kallsyms_resolver = "preset";

    kimage_voffset = kimage_voff;
    linear_voffset = linear_voff;

    kernel_pa = start_preset.kernel_pa;
    kernel_va = kimage_voff + kernel_pa;
    kernel_size = start_preset.kernel_size;
    runtime_base_addr = (uint64_t)_link_base;

    if (start_preset.patch_config.printk) {
        printk = (typeof(printk))(kernel_va + start_preset.patch_config.printk);
    }

#if 0
    kallsym_offset = resolve_kallsyms_lookup_name_by_backward_symbol_scan(start_preset.symbol_lookup_anchor_offset);
    if (kallsym_offset) {
        kallsyms_resolver = "backward_symbol_scan";
    }
#endif
    if (!kallsym_offset) {
        kallsym_offset = resolve_kallsyms_lookup_name_by_symbol_lookup_anchor();
        if (kallsym_offset) {
            kallsyms_resolver = "symbol_lookup_anchor";
        }
    }
    if (!kallsym_offset) {
        kallsym_offset = start_preset.kallsyms_lookup_name_offset;
    }
    if (!kallsym_offset) {
        log_kallsyms_lookup_name_unresolved();
        return -1;
    }

    start_preset.kallsyms_lookup_name_offset = kallsym_offset;
    kallsyms_lookup_name = (typeof(kallsyms_lookup_name))(kernel_va + kallsym_offset);
    if (!kallsyms_lookup_name) {
        log_kallsyms_lookup_name_unresolved();
        return -1;
    }
    kernel_stext_va = kallsyms_lookup_name("_stext");
    printk = (typeof(printk))kallsyms_lookup_name("printk");
    if (!printk) printk = (typeof(printk))kallsyms_lookup_name("_printk");
    if (!printk) {
        return -1;
    }

    vsnprintf = (typeof(vsnprintf))kallsyms_lookup_name("vsnprintf");
    if (!vsnprintf) {
        printk("KP failed to resolve vsnprintf\n");
        return -1;
    }

    log_boot(KERNEL_PATCH_BANNER);

    endian = *(unsigned char *)&(uint16_t){ 1 } ? little : big;
    setup_header = &start_preset.header;
    kver = VERSION(start_preset.kernel_version.major, start_preset.kernel_version.minor,
                   start_preset.kernel_version.patch);
    kpver = VERSION(setup_header->kp_version.major, setup_header->kp_version.minor, setup_header->kp_version.patch);

    log_boot("Kernel pa: %llx\n", kernel_pa);
    log_boot("Kernel va: %llx\n", kernel_va);

    log_boot("Kernel Version: %x\n", kver);
    log_boot("KernelPatch Version: %x\n", kpver);
    log_boot("KernelPatch Config: %llx\n", setup_header->config_flags);
    log_boot("KernelPatch Compile Time: %s\n", setup_header->compile_time);
    log_boot("kallsyms_lookup_name offset: %llx (%s)\n", (uint64_t)start_preset.kallsyms_lookup_name_offset,
             kallsyms_resolver);

    log_boot("KernelPatch link base: %llx, runtime base: %llx\n", link_base_addr, runtime_base_addr);

    kallsyms_on_each_symbol = (typeof(kallsyms_on_each_symbol))kallsyms_lookup_name("kallsyms_on_each_symbol");
    kernel_kallsyms_on_each_match_symbol =
        (typeof(kernel_kallsyms_on_each_match_symbol))kallsyms_lookup_name("kallsyms_on_each_match_symbol");

    uint64_t tcr_el1;
    asm volatile("mrs %0, tcr_el1" : "=r"(tcr_el1));
    uint64_t t1sz = bits(tcr_el1, 21, 16);
    va_bits = 64 - t1sz;
    uint64_t tg1 = bits(tcr_el1, 31, 30);

    page_shift = 12;
    if (tg1 == 1) {
        page_shift = 14;
    } else if (tg1 == 3) {
        page_shift = 16;
    }
    page_size = 1 << page_shift;

    page_level = (va_bits - 4) / (page_shift - 3);

    uint64_t ttbr1_el1;
    asm volatile("mrs %0, ttbr1_el1" : "=r"(ttbr1_el1));
    uint64_t baddr = ttbr1_el1 & 0xFFFFFFFFFFFE;
    uint64_t page_size_mask = ~(page_size - 1);
    pgd_pa = baddr & page_size_mask;
    pgd_va = phys_to_virt(pgd_pa);
    return 0;
}

void symbol_init();
int patch();

int __attribute__((section(".start.text"))) __noinline start(uint64_t kimage_voff, uint64_t linear_voff)
{
    int rc = 0;
    // raw stash for post-mortem debugging: no vsnprintf available yet here
    ((uint64_t *)boot_log)[0] = 0x4b50565354415254ull; // "KPVSTART" marker
    ((uint64_t *)boot_log)[1] = kimage_voff;
    ((uint64_t *)boot_log)[2] = linear_voff;
    rc = start_init(kimage_voff, linear_voff);
    if (rc) return rc;
    prot_myself();
    // restore the map anchor (the sacrificed tcp_init_sock & friends) as
    // soon as KP's regions are up; the tail return below never executes
    // the anchor bytes again, so this is safe for every kernel
    restore_map();
    log_regs();
    predata_init();
    symbol_init();
    rc = patch();
    // Return to the kernel's paging_init caller directly, restoring
    // _paging_init's callee-saved registers from its frame: [our x29] = its
    // x29 (P); its saved x19-x28 at P+16..P+88; the caller's frame pointer
    // at [P]; the kernel's return address at P+8; the caller's sp at
    // P+0x280 (frame 0x290 with x29 = sp + 0x10 — the same layout on the
    // scratch and legacy _paging_init paths, since it is the same compiled
    // function entered via blr in both cases).  x29 must be restored from
    // [P], exactly like _paging_init's own epilogue (ldp x29, x30,
    // [sp, #16]) — returning with x29 = P instead of the caller's FP hangs
    // the 4.9 device kernel in setup_arch's post-paging_init code.  This
    // bypasses _paging_init's epilogue, which lives in the RESTORED map
    // anchor: with the map section (~0xf10, scratch machinery included)
    // larger than the carved hole, the epilogue position can land
    // mid-function inside e.g. do_tcp_getsockopt, and executing those
    // restored native bytes kills 5.10 GKI before the console is up
    // (verified in QEMU).  The historical 4.9 tail-return boot loop was
    // confounded with the scratch path running on 4.x.
    __asm__ volatile(
        "ldr x10, [x29]\n"
        "ldp x19, x20, [x10, #16]\n"
        "ldp x21, x22, [x10, #32]\n"
        "ldp x23, x24, [x10, #48]\n"
        "ldp x25, x26, [x10, #64]\n"
        "ldp x27, x28, [x10, #80]\n"
        "ldr x29, [x10]\n"
        "ldr x30, [x10, #8]\n"
        "add sp, x10, #0x280\n"
        "ret\n"
        : : : "x10", "x19", "x20", "x21", "x22", "x23", "x24", "x25", "x26",
              "x27", "x28", "x29", "x30", "memory");
    __builtin_unreachable();
}
