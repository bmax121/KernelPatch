/* SPDX-License-Identifier: GPL-2.0-or-later */
/*
 * x86-64 runtime support for KernelPatch.
 *
 * Unlike arm64 there is no map/relocation stage: the entry trampoline calls the
 * payload from the very first instruction of start_kernel, which already runs
 * on the final kernel page tables with a live kallsyms table.  Everything is
 * therefore set up in one pass:
 *
 *     start_kernel -> call relay -> kpimg_x86_entry -> kpimg_x86_start()
 *
 * The payload is injected into a zero run of the image's executable segment, so
 * its .data/.bss pages start out writable but are covered by mark_rodata_ro()
 * later.  kp_reprotect_data() re-applies write permission once that has run.
 */

#ifndef _KP_X86_H_
#define _KP_X86_H_

#include <preset.h>
#include <stdarg.h>
#include <stdint.h>

#define X86_SERIAL_PORT 0x3f8

/* __START_KERNEL_map: kernel text is mapped at this + phys_base. */
#define X86_START_KERNEL_MAP 0xffffffff80000000ull

/* Linker-provided layout of the injected blob.  kpimg-x86.lds links it at 0, so
 * a symbol's runtime address is blob_link_base + (symbol - _link_base).  The
 * _kp_*_start/_kp_end symbols themselves are declared by common.h.
 *
 * C code must not take the address of a linker script symbol: GCC emits a
 * GOTPCREL reference for it, and the resulting GOT slot is filled with an
 * absolute link-time address that nothing relocates at run time.  The two
 * helpers below live in entry.S instead, where `lea sym(%rip)` is base-invariant.
 */
extern char _link_base[];
extern char _kp_symbol_start[];
extern char _kp_symbol_end[];

uint64_t kp_x86_here(void);
/* link-time (offset-in-blob) values, resolved by the linker in entry.S */
uint32_t kp_x86_off_here(void);
uint32_t kp_x86_off_hook_pool(void);
uint32_t kp_x86_off_data_start(void);
uint32_t kp_x86_off_bss_end(void);
uint32_t kp_x86_off_blob_start(void);
uint32_t kp_x86_off_supercall(void);
uint32_t kp_x86_off_blob_end(void);
uint32_t kp_x86_off_phase2(void);
uint32_t kp_x86_off_patch_area(void);
uint32_t kp_x86_off_reinit(void);
uint32_t kp_x86_off_transit0(void);
uint32_t kp_x86_off_transit4(void);
uint32_t kp_x86_off_transit8(void);
uint32_t kp_x86_off_transit12(void);
void kpimg_x86_reinit(void);
void kpimg_x86_phase2(void);




extern setup_header_t x86_header;
extern setup_preset_t x86_setup_preset;

/* ---- early console ------------------------------------------------------ */

static inline void x86_outb(uint16_t port, uint8_t value)
{
    __asm__ volatile("outb %b0, %w1" : : "a"(value), "Nd"(port) : "memory");
}

static inline uint8_t x86_inb(uint16_t port)
{
    uint8_t value;
    __asm__ volatile("inb %w1, %b0" : "=a"(value) : "Nd"(port) : "memory");
    return value;
}

void x86_serial_init(void);
void x86_serial_putc(char c);
void x86_serial_puts(const char *s);

/* ---- address helpers ---------------------------------------------------- */

/* VA of flat-image offset 0, derived from the payload's own address so KASLR
 * needs no special case. */
extern uint64_t kp_flat_base_va;
extern uint64_t kp_blob_va;

static inline uint64_t kp_kva(int64_t flat_offset)
{
    return kp_flat_base_va + (uint64_t)flat_offset;
}

/* ---- symbol table ------------------------------------------------------- */

enum x86_sym_id
{
    X86_SYM_SYS_CALL_TABLE = 0,
    X86_SYM_COMMIT_CREDS,
    X86_SYM_PREPARE_KERNEL_CRED,
    X86_SYM_STRNCPY_FROM_USER,
    X86_SYM_SET_MEMORY_X,
    X86_SYM_MODULE_ALLOC,
    X86_SYM_STOP_MACHINE,
    X86_SYM_NR_CPU_IDS,
    X86_SYM_VSNPRINTF,
    X86_SYM_PRINTK,
    X86_SYM_SYS_NI_SYSCALL_X64,
    X86_SYM_COUNT
};

extern uint64_t x86_syms[X86_SYM_COUNT];

extern uint64_t (*kp_kallsyms_lookup_name)(const char *name);

int x86_symbol_init(void);

/* ---- console / log ------------------------------------------------------ */

extern int (*kp_vsnprintf)(char *buf, size_t size, const char *fmt, va_list args);
extern void (*kp_printk)(const char *fmt, ...);

/* Formats to COM1 immediately (no console driver exists yet at
 * start_kernel entry), to printk once it is resolved, and into the boot log
 * that SUPERCALL_BOOTLOG returns. */
void kp_log(const char *fmt, ...);

const char *kp_get_boot_log(void);

/* ---- primitives --------------------------------------------------------- */

/* Writes kernel memory that may be mapped read-only, by clearing CR0.WP for the
 * duration of the store. */
int kp_text_write(void *addr, const void *bytes, unsigned int len);

void kp_sync_core(void);

unsigned long kp_read_cr0(void);
void kp_write_cr0(unsigned long value);
unsigned long kp_read_rflags(void);

/* ---- text patching ------------------------------------------------------ */

/* Maximum number of words hotpatch() applies in one stop_machine window. */
#define KP_HOTPATCH_MAX 16

/* Stores @len bytes at @addr assuming the caller already owns the machine. */
int kp_patch_bytes(void *addr, const void *bytes, uint32_t len);

/* Stores @len bytes at @addr with every other CPU parked. */
int kp_hotpatch_run(void *addr, const void *bytes, uint32_t len);

/* 1 once a patch has gone through stop_machine, 0 if only the direct route ran,
 * -1 before the first patch.  Used by the boot-time self test. */
extern int kp_hotpatch_last_used_stop_machine;

/* ---- memory ------------------------------------------------------------- */

/* The payload relocates itself into module_alloc() memory from rest_init, so
 * nothing here has to defend against mark_rodata_ro(). */

/* ---- entry points ------------------------------------------------------- */

void kpimg_x86_start(void);

/* Swaps sys_call_table[nr]; @orig receives the previous handler. */
int x86_hook_syscall_table(int nr, void *replace, void **orig);
void x86_unhook_syscall_table(int nr, void *orig);

#endif /* _KP_X86_H_ */
