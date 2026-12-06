/* SPDX-License-Identifier: GPL-2.0-or-later */

#include <baselib.h>
#include <compiler.h>
#include <stdarg.h>
#include <stdint.h>

#include <common.h>

#include "x86.h"

/* Resolved from the preset by kpimg_x86_start() before anything else runs. */
uint64_t (*kp_kallsyms_lookup_name)(const char *name);
int (*kp_vsnprintf)(char *buf, size_t size, const char *fmt, va_list args);
void (*kp_printk)(const char *fmt, ...);

/* Shared-code globals that arm64 defines in base/start.c. */
uint32_t kver;
uint32_t kpver;
endian_t endian = little;
unsigned long link_base_addr;
unsigned long runtime_base_addr;

/* log.h exposes printk as a function pointer; several shared modules (tlsf,
 * KPM support) call it directly. */
void (*printk)(const char *fmt, ...);

uint64_t kp_flat_base_va;
uint64_t kp_blob_va;

/* ---- symbols ------------------------------------------------------------ */

/* Names are stored as an inline character table, not as an array of pointers:
 * a pointer initialiser would be an absolute link-time address (the blob is
 * linked at 0) that no one relocates at load time. */
#define KP_SYM_NAME_LEN 21

static const char x86_sym_names[X86_SYM_COUNT][KP_SYM_NAME_LEN] = {
    [X86_SYM_SYS_CALL_TABLE] = "sys_call_table",
    [X86_SYM_COMMIT_CREDS] = "commit_creds",
    [X86_SYM_PREPARE_KERNEL_CRED] = "prepare_kernel_cred",
    [X86_SYM_STRNCPY_FROM_USER] = "strncpy_from_user",
    [X86_SYM_SET_MEMORY_X] = "set_memory_x",
    [X86_SYM_MODULE_ALLOC] = "module_alloc",
    [X86_SYM_STOP_MACHINE] = "stop_machine",
    [X86_SYM_NR_CPU_IDS] = "nr_cpu_ids",
    [X86_SYM_VSNPRINTF] = "vsnprintf",
    [X86_SYM_PRINTK] = "_printk",
    [X86_SYM_SYS_NI_SYSCALL_X64] = "__x64_sys_ni_syscall",
};

uint64_t x86_syms[X86_SYM_COUNT];

int x86_symbol_init(void)
{
    if (!kp_kallsyms_lookup_name) return -1;

    for (int i = 0; i < X86_SYM_COUNT; i++) {
        if (!x86_sym_names[i][0]) continue;
        x86_syms[i] = kp_kallsyms_lookup_name(x86_sym_names[i]);
    }
    /* printk is only exported as _printk on some builds. */
    if (!x86_syms[X86_SYM_PRINTK]) {
        x86_syms[X86_SYM_PRINTK] = kp_kallsyms_lookup_name("printk");
    }
    return x86_syms[X86_SYM_SYS_CALL_TABLE] ? 0 : -1;
}

/* ---- console ------------------------------------------------------------ */

void x86_serial_init(void)
{
    /* 115200 8N1.  The kernel programs the same UART later; doing it here keeps
     * early markers readable before the console driver exists. */
    x86_outb(X86_SERIAL_PORT + 1, 0x00);
    x86_outb(X86_SERIAL_PORT + 3, 0x80);
    x86_outb(X86_SERIAL_PORT + 0, 0x01);
    x86_outb(X86_SERIAL_PORT + 1, 0x00);
    x86_outb(X86_SERIAL_PORT + 3, 0x03);
    x86_outb(X86_SERIAL_PORT + 2, 0x07);
}

void x86_serial_putc(char c)
{
    /* Bounded spin: at start_kernel entry the UART may not be ready, and a
     * hang here would be worse than a lost character. */
    for (int spin = 0; spin < 100000; spin++) {
        if (x86_inb(X86_SERIAL_PORT + 5) & 0x20) break;
    }
    if (c == '\n') x86_outb(X86_SERIAL_PORT, '\r');
    x86_outb(X86_SERIAL_PORT, (uint8_t)c);
}

void x86_serial_puts(const char *s)
{
    while (s && *s) x86_serial_putc(*s++);
}

void x86_serial_hex64(uint64_t value)
{
    static const char digits[] = "0123456789abcdef";
    int started = 0;

    x86_serial_puts("0x");
    for (int shift = 60; shift >= 0; shift -= 4) {
        uint8_t nibble = (value >> shift) & 0xf;
        if (nibble || started || shift == 0) {
            x86_serial_putc(digits[nibble]);
            started = 1;
        }
    }
}

/* ---- boot log ----------------------------------------------------------- */

#define KP_BOOT_LOG_SIZE 0x2000

static char kp_boot_log[KP_BOOT_LOG_SIZE];
static int kp_boot_log_len;
static int kp_boot_log_full;

static void boot_log_append(const char *line)
{
    int n;

    if (kp_boot_log_full) return;
    for (n = 0; line[n]; n++) {
        if (kp_boot_log_len >= KP_BOOT_LOG_SIZE - 1) {
            kp_boot_log_full = 1;
            break;
        }
        kp_boot_log[kp_boot_log_len++] = line[n];
    }
    kp_boot_log[kp_boot_log_len] = '\0';
}

const char *kp_get_boot_log(void)
{
    return kp_boot_log;
}

/* Used by the shared symbol/KPM code, which logs through log.h. */
void log_boot(const char *fmt, ...)
{
    char line[256];
    va_list args;

    va_start(args, fmt);
    int n = kp_vsnprintf ? kp_vsnprintf(line, sizeof(line), fmt, args) : 0;
    va_end(args);
    if (n <= 0) return;
    if ((size_t)n >= sizeof(line)) line[sizeof(line) - 1] = '\0';
    boot_log_append(line);
}

void kp_log(const char *fmt, ...)
{
    char line[256];
    va_list args;

    va_start(args, fmt);
    int n = kp_vsnprintf ? kp_vsnprintf(line, sizeof(line), fmt, args) : 0;
    va_end(args);
    if (n <= 0) return;
    if ((size_t)n >= sizeof(line)) line[sizeof(line) - 1] = '\0';

    x86_serial_puts(line);
    /* Both the shared printk pointer (used by tlsf and the KPM loader) and the
     * direct call go through the same function once it is resolved. */
    if (printk) printk("KP %s", line);
    boot_log_append(line);
}

/* ---- primitives --------------------------------------------------------- */

unsigned long kp_read_cr0(void)
{
    unsigned long value;
    __asm__ volatile("mov %%cr0, %0" : "=r"(value));
    return value;
}

void kp_write_cr0(unsigned long value)
{
    __asm__ volatile("mov %0, %%cr0" : : "r"(value) : "memory");
}

unsigned long kp_read_rflags(void)
{
    unsigned long flags;
    __asm__ volatile("pushfq\n\tpopq %0" : "=r"(flags) : : "memory");
    return flags;
}

void kp_sync_core(void)
{
    /* x86 has coherent I/D caches; a serialising instruction retires the store
     * before the next fetch.  cpuid clobbers eax/ebx/ecx/edx, so rax has to be
     * preserved by hand — leaving the CPUID max-leaf value in eax would become
     * the caller's return value. */
    __asm__ volatile("pushq %%rax\n\t"
                     "xorl %%eax, %%eax\n\t"
                     "cpuid\n\t"
                     "popq %%rax"
                     :
                     :
                     : "rbx", "rcx", "rdx", "memory");
}

#define X86_CR0_WP (1ul << 16)
#define X86_RFLAGS_IF (1ul << 9)

int kp_text_write(void *addr, const void *bytes, unsigned int len)
{
    unsigned long flags;
    unsigned long cr0;

    if (!addr || !bytes || !len) return -1;

    /* Keep CR0.WP cleared only with local interrupts masked so an IRQ or
     * task migration cannot observe or run with WP=0 on another CPU. */
    flags = kp_read_rflags();
    __asm__ volatile("cli" : : : "memory");
    cr0 = kp_read_cr0();
    kp_write_cr0(cr0 & ~X86_CR0_WP);
    lib_memcpy(addr, bytes, len);
    kp_write_cr0(cr0);
    kp_sync_core();
    if (flags & X86_RFLAGS_IF) __asm__ volatile("sti" : : : "memory");
    return 0;
}

/* ---- memory ------------------------------------------------------------- */

/* The payload relocates itself into module_alloc() memory from rest_init (see
 * x86_start.c), which is what makes mark_rodata_ro() a non-event for it: nothing
 * here has to undo the kernel's own read-only marking. */

/* ---- x86 syscall hook --------------------------------------------------- */

/* A sys_call_table entry is a plain function pointer; swapping it needs no code
 * patching and no trampoline.  @orig receives the previous handler so a wrapper
 * can chain to it. */
int x86_hook_syscall_table(int nr, void *replace, void **orig)
{
    uint64_t table = x86_syms[X86_SYM_SYS_CALL_TABLE];

    if (!table) return -1;
    if (!replace || nr < 0) return -1;

    uint64_t *slot = (uint64_t *)(table + (uint64_t)nr * 8);
    if (orig) *orig = (void *)*slot;

    uint64_t value = (uint64_t)replace;
    return kp_text_write(slot, &value, sizeof(value));
}

void x86_unhook_syscall_table(int nr, void *orig)
{
    uint64_t table = x86_syms[X86_SYM_SYS_CALL_TABLE];
    if (!table || nr < 0 || !orig) return;
    uint64_t *slot = (uint64_t *)(table + (uint64_t)nr * 8);
    uint64_t value = (uint64_t)orig;
    kp_text_write(slot, &value, sizeof(value));
}
