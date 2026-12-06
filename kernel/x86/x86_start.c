/* SPDX-License-Identifier: GPL-2.0-or-later */
/*
 * x86-64 payload bootstrap.
 *
 * Two phases, for one reason: the place a bzImage can host extra code is a hole
 * of the image's executable segment, and mark_rodata_ro() later marks exactly
 * that range non-executable.  Code that has to run after that point must not
 * live there.
 *
 * Phase 1 runs from start_kernel's first instruction and does only what cannot
 * wait: validate the preset, resolve kallsyms/printk/vsnprintf, print the banner
 * and redirect rest_init.  All of it executes before the image is locked down.
 *
 * Phase 2 runs from rest_init — after mm_init, cgroup_init and sched_init, i.e.
 * as soon as the allocator and vmalloc exist — copies the whole payload into
 * module_alloc() memory (executable, outside the image, untouched by
 * mark_rodata_ro), and re-enters there.  Everything long-lived (hook chains,
 * relocated prologues, the supercall handler, the boot log) lives in that copy.
 */

#include <baselib.h>
#include <common.h>
#include <hook.h>
#include <hotpatch.h>
#include <kallsyms.h>
#include <sha256.h>
#include <stdarg.h>
#include <stdint.h>
#include <symbol.h>
#include <uapi/asm-generic/errno.h>
#include <uapi/scdefs.h>

#include "../banner"
#include "../base/hmem.h"
#include "../version"
#include "x86.h"

/* Pool backing every hook record; it lives in the payload's .bss and is
 * registered with the hook allocator once the payload is running. */
#define KP_X86_HOOK_POOL_SIZE 0x2000

uint8_t kp_x86_hook_pool[KP_X86_HOOK_POOL_SIZE] __attribute__((aligned(16)));

/* Address execution returns to after rest_init's prologue has been consumed. */
uint64_t kp_phase2_resume;

/* True once the payload is running from its relocated copy. */
static int kp_relocated;

/* ---- helpers ------------------------------------------------------------ */

/* Defined in entry.S: runtime address of that function. */
extern uint64_t kp_x86_here(void);

/* Runtime address of a blob symbol.  The blob is linked at 0, so the link-time
 * value of a symbol is its offset within the payload: `sym_off` is folded at
 * compile time, and the load base is added here. */
static uint64_t blob_addr(uint64_t sym_off)
{
    return kp_blob_va + sym_off;
}

static uint64_t ksym(const char *name)
{
    return kp_kallsyms_lookup_name ? kp_kallsyms_lookup_name(name) : 0;
}

static uint64_t ksym_addr(int id)
{
    return x86_syms[id];
}

/* Runtime address of a function that lives in the payload.  A C function pointer
 * cannot be used directly: the compiler folds `&fn` to a link-time constant, so
 * the offset has to come from assembly. */
static uint64_t kp_x86_supercall_va(void)
{
    return blob_addr(kp_x86_off_supercall());
}

/* ---- magic syscall ------------------------------------------------------ */

/* The dispatch number is chosen at runtime: the first sys_call_table slot that
 * still points at the shared "__x64_sys_ni_syscall" stub.  Those numbers are
 * reserved but unassigned on every x86-64 kernel, so taking one over cannot
 * shadow a working syscall. */
#define KP_SUPERCALL_SCAN_LO 174
#define KP_SUPERCALL_SCAN_HI 400

static int kp_supercall_nr = -1;
static void *kp_supercall_orig;

/* struct pt_regs on x86-64, in declaration order:
 *   r15 r14 r13 r12 rbp rbx r11 r10 r9 r8 rax rcx rdx rsi rdi orig_ax ...
 * so the syscall arguments (di, si, dx, r10, r8, r9) live at these indices. */
static uint64_t ptreg(const void *regs, int index)
{
    static const int slots[6] = { 14, 13, 12, 7, 9, 8 };
    const uint64_t *r = (const uint64_t *)regs;
    return r[slots[index]];
}

/* Root: give the calling task init's credentials.  commit_creds() applies to
 * current, so no task walk is needed. */
static long kp_grant_root(void)
{
    typedef void *(*prepare_cred_fn)(void *);
    typedef int (*commit_creds_fn)(void *);
    prepare_cred_fn prepare = (prepare_cred_fn)ksym_addr(X86_SYM_PREPARE_KERNEL_CRED);
    commit_creds_fn commit = (commit_creds_fn)ksym_addr(X86_SYM_COMMIT_CREDS);

    if (!prepare || !commit) return -1;
    void *cred = prepare(0);
    if (!cred) return -1;
    return commit(cred);
}

/* Accepts either key form the tools can embed:
 *   -s KEY  plaintext superkey  -> direct compare
 *   -S KEY  root superkey       -> compare SHA-256(key) against the stored digest,
 *                                  which is what lets the key be rotated later. */
static int kp_check_key(uint64_t user_ptr)
{
    typedef long (*strncpy_user_fn)(char *, const void *, long);
    strncpy_user_fn copy = (strncpy_user_fn)ksym_addr(X86_SYM_STRNCPY_FROM_USER);
    char key[SUPER_KEY_LEN];
    const char *plain = (const char *)x86_setup_preset.superkey;
    int user_len;

    if (!user_ptr || !copy) return -1;
    user_len = (int)copy(key, (const void *)user_ptr, sizeof(key));
    if (user_len <= 0 || user_len >= (int)sizeof(key)) return -1;
    key[user_len] = '\0';

    size_t configured_len = lib_strnlen(plain, SUPER_KEY_LEN);
    if (configured_len > 0 && configured_len < SUPER_KEY_LEN) {
        if ((size_t)user_len == configured_len && !lib_memcmp(key, plain, configured_len)) return 0;
    }

    uint8_t has_root_hash = 0;
    for (int i = 0; i < ROOT_SUPER_KEY_HASH_LEN; i++) has_root_hash |= x86_setup_preset.root_superkey[i];
    if (has_root_hash) {
        BYTE digest[SHA256_BLOCK_SIZE];
        SHA256_CTX ctx;
        sha256_init(&ctx);
        sha256_update(&ctx, (const BYTE *)key, (size_t)user_len);
        sha256_final(&ctx, digest);
        int len = SHA256_BLOCK_SIZE > ROOT_SUPER_KEY_HASH_LEN ? ROOT_SUPER_KEY_HASH_LEN : SHA256_BLOCK_SIZE;
        if (!lib_memcmp(x86_setup_preset.root_superkey, digest, len)) return 0;
    }
    return -1;
}

long kp_x86_supercall(const void *regs)
{
    uint64_t key = ptreg(regs, 0);
    long cmd = (long)ptreg(regs, 1);

    if (kp_check_key(key)) return -EPERM;

    switch (cmd) {
    case SUPERCALL_HELLO:
        return SUPERCALL_HELLO_MAGIC;
    case SUPERCALL_KERNEL_VER:
        return kver;
    case SUPERCALL_KERNELPATCH_VER:
        return kpver;
    case SUPERCALL_SU:
        return kp_grant_root();
    case SUPERCALL_BOOTLOG:
        kp_printk("KP boot log:\n%s", kp_get_boot_log());
        return 0;
    default:
        return -ENOSYS;
    }
}

static void kp_install_supercall(void)
{
    uint64_t table = ksym_addr(X86_SYM_SYS_CALL_TABLE);
    uint64_t ni_stub = ksym_addr(X86_SYM_SYS_NI_SYSCALL_X64);
    uint64_t *entries = (uint64_t *)table;

    if (!table || !ni_stub) {
        kp_log("no sys_call_table/ni_syscall\n");
        return;
    }

    for (int nr = KP_SUPERCALL_SCAN_LO; nr < KP_SUPERCALL_SCAN_HI; nr++) {
        if (entries[nr] != ni_stub) continue;
        if (x86_hook_syscall_table(nr, (void *)kp_x86_supercall_va(), &kp_supercall_orig)) break;
        kp_supercall_nr = nr;
        kp_log("supercall on %d\n", nr);
        return;
    }
    kp_log("no free syscall slot\n");
}

/* ---- self test ---------------------------------------------------------- */

/* Proves the inline engine end to end from userspace: getuid() keeps reporting 0
 * once the hook is in place. */
static void before_getuid(hook_fargs1_t *args, void *udata)
{
    (void)udata;
    args->skip_origin = 1;
    args->ret = 0;
}

static void after_getuid_late_hotpatch(hook_fargs1_t *args, void *udata);

static void kp_install_selftest_hook(void)
{
    uint64_t addr = ksym("__x64_sys_getuid");

    if (!addr) return;
    if (hook_wrap((void *)addr, 1, before_getuid, after_getuid_late_hotpatch, 0)) {
        kp_log("getuid hook failed\n");
        return;
    }
    kp_log("getuid hooked @ %llx\n", addr);
}

/* Exercises hotpatch() on a byte range nobody else uses.
 *
 * Two things are being proven, and they are different:
 *   - the store itself reaches kernel text (read back and compared), and
 *   - the SMP path works.  Called from phase 2 there is one CPU online, so
 *     hotpatch() takes its direct route; that is not enough.  The late variant
 *     below runs from a syscall chain on a fully booted machine, where
 *     stop_machine really has to park the other CPUs.
 *
 * The target is 16 bytes of int3 inside the payload: nothing jumps there, so
 * patching it is inert, but it is mapped exactly like a hook site. */
static void kp_hotpatch_selftest_at(uint64_t area)
{
    uint32_t want[4] = { 0x90909090u, 0xc3c3c3c3u, 0x11223344u, 0x55667788u };
    void *addrs[4];

    if (!area) return;
    for (int i = 0; i < 4; i++) addrs[i] = (void *)(area + (uint64_t)i * 4);

    if (hotpatch(addrs, want, 4) || lib_memcmp((const void *)area, want, sizeof(want)))
        kp_log("hotpatch FAILED\n");
    else
        kp_log("hotpatch ok smp=%d\n", kp_hotpatch_last_used_stop_machine);
}

/* Runs once, from the getuid chain, i.e. on a live SMP machine after userspace
 * starts.  Same verification, but through stop_machine. */
static int kp_hotpatch_late_done;

static void after_getuid_late_hotpatch(hook_fargs1_t *args, void *udata)
{
    (void)args;
    (void)udata;
    if (kp_hotpatch_late_done) return;
    kp_hotpatch_late_done = 1;
    kp_hotpatch_selftest_at(blob_addr(kp_x86_off_patch_area()));
}

/* ---- relocation --------------------------------------------------------- */

/* Moves the payload into module memory and re-enters it there.
 *
 * module_alloc() returns executable kernel memory outside the image, which
 * mark_rodata_ro() never touches, so the copy keeps both write and execute
 * permission for the whole life of the kernel.  The copy is byte-identical and
 * every reference inside the payload is relative, so it runs unchanged at the
 * new address; the re-entered kpimg_x86_start() recomputes kp_blob_va from its
 * own address and then sets up the hooks from there.
 *
 * Returns the entry point to call, or 0 when relocation is not possible (in
 * which case the runtime stays where the injector put it). */
static uint64_t kp_relocate_payload(void)
{
    typedef void *(*module_alloc_fn)(unsigned long size);
    typedef int (*set_memory_x_fn)(unsigned long addr, int numpages);
    module_alloc_fn alloc = (module_alloc_fn)ksym_addr(X86_SYM_MODULE_ALLOC);
    set_memory_x_fn set_x = (set_memory_x_fn)ksym_addr(X86_SYM_SET_MEMORY_X);
    uint64_t blob_start = kp_blob_va;
    uint64_t blob_size;
    uint64_t alloc_size;
    void *copy;

    if (!alloc) return 0;

    /* .bss is not part of the injected file, so the copy is sized to cover it
     * too; module_alloc() memory is zeroed, which is what .bss needs. */
    blob_size = (uint64_t)kp_x86_off_bss_end();
    if (!blob_size || blob_size > (1u << 20)) return 0;
    alloc_size = ((blob_size + 0xfff) & ~0xfffull) + 0x1000;

    copy = alloc(alloc_size);
    if (!copy) return 0;

    lib_memcpy(copy, (const void *)blob_start, blob_size);

    /* module_alloc() hands back pages that are mapped executable only after the
     * module loader marks them so; with STRICT_MODULE_RWX the fresh vmalloc area
     * is NX, and executing the copy would fault.  set_memory_x() is what the
     * loader itself uses. */
    if (set_x && set_x((unsigned long)copy, (int)(alloc_size >> 12))) {
        kp_log("cannot set_memory_x\n");
        return 0;
    }

    kp_log("relocated %llx -> %llx (%llx)\n", blob_start, (uint64_t)copy, blob_size);
    return (uint64_t)copy + (uint64_t)kp_x86_off_reinit();
}

static void kp_x86_activate(void)
{
    hook_mem_add(blob_addr(kp_x86_off_hook_pool()), KP_X86_HOOK_POOL_SIZE);
    kp_install_supercall();
    kp_install_selftest_hook();
}

/* ---- phase 1 ------------------------------------------------------------ */

void __attribute__((section(".text.start"))) kpimg_x86_start(void)
{
    setup_header_t *header;
    setup_preset_t *preset;
    /* KP_MAGIC is a 6-character literal while MAGIC_LEN is 8, so the comparison
     * has to run against a zero-padded copy. */
    char magic[MAGIC_LEN] = KP_MAGIC;
    uint64_t rest_init;

    x86_serial_init();
    x86_serial_puts("bootstrap\n");

    kp_blob_va = kp_x86_here() - (uint64_t)kp_x86_off_here();
    header = (setup_header_t *)blob_addr(0);
    preset = (setup_preset_t *)blob_addr(sizeof(setup_header_t));

    if (lib_memcmp(header->magic, magic, MAGIC_LEN) || !(header->config_flags & CONFIG_FLAG_X86_64)) goto bad;
    if (preset->kallsyms_lookup_name_offset <= 0) goto bad;

    kp_flat_base_va = kp_blob_va - (uint64_t)preset->setup_offset;
    kp_kallsyms_lookup_name = (void *)(kp_flat_base_va + (uint64_t)preset->kallsyms_lookup_name_offset);

    if (x86_symbol_init()) goto bad;
    if (ksym_addr(X86_SYM_VSNPRINTF)) kp_vsnprintf = (void *)ksym_addr(X86_SYM_VSNPRINTF);
    if (ksym_addr(X86_SYM_PRINTK)) kp_printk = (void *)ksym_addr(X86_SYM_PRINTK);
    printk = kp_printk;

    link_base_addr = kp_blob_va;
    runtime_base_addr = kp_blob_va;
    kpver = VERSION(header->kp_version.major, header->kp_version.minor, header->kp_version.patch);
    kver = VERSION(preset->kernel_version.major, preset->kernel_version.minor, preset->kernel_version.patch);

    kp_log("blob=%llx flat=%llx ksym=%llx\n", kp_blob_va, kp_flat_base_va,
           (uint64_t)kp_kallsyms_lookup_name);
    kp_log("kver %x.%x.%x kp %x.%x.%x\n", preset->kernel_version.major, preset->kernel_version.minor,
           preset->kernel_version.patch, header->kp_version.major, header->kp_version.minor,
           header->kp_version.patch);

    /* Phase 2: redirect rest_init.  Its first five bytes are the ftrace NOP, so
     * the entry can be overwritten with a jmp without relocating anything, and
     * execution resumes at rest_init+5 afterwards. */
    rest_init = ksym("rest_init");
    if (!rest_init) {
        kp_log("no rest_init\n");
        goto live_now;
    }
    {
        uint64_t entry = blob_addr(kp_x86_off_phase2());
        int64_t disp = (int64_t)entry - (int64_t)(rest_init + 5);
        uint8_t patch[5];

        if (disp < -2147483647 - 1 || disp > 2147483647) {
            kp_log("rest_init out of reach\n");
            goto live_now;
        }
        patch[0] = 0xe9;
        for (int i = 0; i < 4; i++) patch[1 + i] = (uint8_t)((uint64_t)disp >> (8 * i));
        if (kp_text_write((void *)rest_init, patch, sizeof(patch))) {
            kp_log("cannot patch rest_init\n");
            goto live_now;
        }
        kp_phase2_resume = rest_init + 5;
        kp_log("rest_init %llx -> %llx\n", rest_init, entry);
    }
    return;

live_now:
    /* No rest_init: run the runtime from where the payload already is.  Hooks
     * still work until mark_rodata_ro(), which is enough for the boot log. */
    kp_log("phase 1 only\n");
    kp_x86_activate();
    return;

bad:
    x86_serial_puts("bad preset\n");
}

/* ---- phase 2 ------------------------------------------------------------ */

/* Entry used when the payload has just been copied to its permanent home.  It
 * re-establishes kp_blob_va for the copy and then runs the normal init, which
 * installs every hook from there. */
void kpimg_x86_reinit(void)
{
    uint64_t saved_kallsyms = (uint64_t)kp_kallsyms_lookup_name;
    uint64_t saved_vsnprintf = (uint64_t)kp_vsnprintf;
    uint64_t saved_printk = (uint64_t)kp_printk;

    kp_blob_va = kp_x86_here() - (uint64_t)kp_x86_off_here();
    kp_relocated = 1;

    /* The resolved pointers are absolute kernel addresses and stay valid; only
     * the payload's own globals moved. */
    kp_kallsyms_lookup_name = (void *)saved_kallsyms;
    kp_vsnprintf = (void *)saved_vsnprintf;
    kp_printk = (void *)saved_printk;
    printk = kp_printk;

    link_base_addr = kp_blob_va;
    runtime_base_addr = kp_blob_va;

    kp_log("runtime at %llx\n", kp_blob_va);

    kp_x86_activate();

    kp_log("ready\n");
}

void kpimg_x86_phase2(void)
{
    uint64_t entry;

    if (kp_relocated) return;

    kp_log("phase2 %llx\n", kp_phase2_resume - 5);
    kp_log(KERNEL_PATCH_BANNER);

    /* From here on everything is installed from the relocated copy, because the
     * original location stops being executable at mark_rodata_ro(). */
    entry = kp_relocate_payload();
    if (entry) {
        ((void (*)(void))entry)();
        return;
    }

    kp_log("no relocation\n");
    kp_x86_activate();
}
