/* SPDX-License-Identifier: GPL-2.0-or-later */
/*
 * x86-64 inline hook engine.
 *
 * The first whole instructions of a function are overwritten with a jump to the
 * replacement, and a callable backup is produced by copying those instructions
 * into executable memory and appending a jump back:
 *
 *   func:     jmp replacement              (5-byte E9 rel32)
 *   backup:   <relocated prologue>
 *             jmp func + patch_len
 *
 * Relative branches inside the stolen region are converted to absolute jumps and
 * RIP-relative memory operands are rebased against the backup copy.  When the
 * 5-byte form cannot reach (a replacement in module space is typically far from
 * kernel text) a 12-byte `movabs rax, imm64; jmp rax` patch is used and the
 * stolen region grows accordingly.
 *
 * Writes go through kp_text_write(), which clears CR0.WP for the duration of the
 * store: that is what makes a present-but-read-only kernel text page writable,
 * and it works both before and after mark_rodata_ro().
 *
 * The public contract matches the arm64 engine exactly (hook_prepare /
 * hook_install / hook_uninstall, hook(), hook_wrap(), the transit-relay chain),
 * so callers and KPMs are source compatible.
 */

#include <baselib.h>
#include <hook.h>
#include <hotpatch.h>
#include <kpmalloc.h>

#include "../base/hmem.h"
#include "x86.h"
#include "x86_insn.h"

#define KP_I32_MIN (-2147483647 - 1)
#define KP_I32_MAX 2147483647

/* ---- emit helpers ------------------------------------------------------- */

static int emit_movabs_r11(uint8_t *buf, uint64_t value)
{
    buf[0] = 0x49;
    buf[1] = 0xbb;
    for (int i = 0; i < 8; i++) buf[2 + i] = (uint8_t)(value >> (8 * i));
    return 10;
}

/* jmp target: rel32 when in range, otherwise movabs + jmp *r11. */
static int emit_jmp(uint8_t *buf, uint64_t src, uint64_t target)
{
    int64_t disp = (int64_t)target - (int64_t)(src + 5);

    if (disp >= KP_I32_MIN && disp <= KP_I32_MAX) {
        buf[0] = 0xe9;
        for (int i = 0; i < 4; i++) buf[1 + i] = (uint8_t)((uint64_t)disp >> (8 * i));
        return 5;
    }
    int n = emit_movabs_r11(buf, target);
    buf[n++] = 0x41;
    buf[n++] = 0xff;
    buf[n++] = 0xe3;
    return n;
}

static int emit_call(uint8_t *buf, uint64_t target)
{
    int n = emit_movabs_r11(buf, target);
    buf[n++] = 0x41;
    buf[n++] = 0xff;
    buf[n++] = 0xd3;
    return n;
}

/* ---- prologue measurement ----------------------------------------------- */

/* Walks instructions until at least @need bytes are covered and returns the whole
 * instruction prefix (which may be longer than @need), or -1. */
static int measure_patch_len(const uint8_t *code, int need)
{
    int covered = 0;

    if (need <= 0 || need > X86_STOLEN_MAX) return -1;
    while (covered < need) {
        x86_insn_t insn;
        if (x86_insn_decode(code + covered, &insn)) return -1;
        if (insn.len <= 0) return -1;
        covered += insn.len;
        if (covered > X86_STOLEN_MAX) return -1;
    }
    return covered;
}

/* ---- prologue relocation ------------------------------------------------ */

static int relocate_prologue(hook_t *hook, int patch_len)
{
    uint8_t *out = hook->relo_insts;
    int emitted = 0;
    int pos = 0;

    while (pos < patch_len) {
        const uint8_t *src = (const uint8_t *)(hook->origin_addr + pos);
        uint64_t insn_va = hook->origin_addr + pos;
        uint64_t out_va = hook->relo_addr + emitted;
        x86_insn_t insn;

        if (x86_insn_decode(src, &insn)) return -1;
        if (insn.len <= 0 || emitted + insn.len + 24 > X86_RELO_MAX) return -1;

        uint8_t op = src[insn.op_off];

        /* A return in the stolen region (including repz ret) would exit before the appended jump. */
        if (op == 0xc2 || op == 0xc3 || op == 0xca || op == 0xcb || op == 0xcf) return -1;

        if (insn.rel != X86_REL_NONE) {
            int64_t disp;
            uint64_t target;

            if (insn.rel == X86_REL_8) {
                disp = (int8_t)src[insn.rel_off];
            } else {
                int32_t d32;
                lib_memcpy(&d32, src + insn.rel_off, 4);
                disp = d32;
            }
            target = insn_va + insn.len + disp;

            /* A branch into the stolen region must land on the copy. */
            if (target >= hook->origin_addr && target < hook->origin_addr + patch_len)
                target = hook->relo_addr + (target - hook->origin_addr);

            if (op == 0xe8) {
                emitted += emit_call(out + emitted, target);
                pos += insn.len;
                continue;
            }
            if (op == 0xe9 || op == 0xeb) {
                emitted += emit_jmp(out + emitted, out_va, target);
                pos += insn.len;
                continue;
            }
            if (op >= 0x70 && op <= 0x7f) {
                /* jcc rel8 -> inverted jcc over an absolute/rel32 jmp. */
                uint8_t inv = (uint8_t)((op - 0x70) ^ 1);
                out[emitted++] = (uint8_t)(0x70 + inv);
                int skip_at = emitted;
                out[emitted++] = 0;
                int jmp_len = emit_jmp(out + emitted, out_va + emitted, target);
                if (jmp_len <= 0 || jmp_len > 127) return -1;
                out[skip_at] = (uint8_t)jmp_len;
                emitted += jmp_len;
                pos += insn.len;
                continue;
            }
            if (op == 0x0f) {
                /* jcc rel32 -> inverted jcc over an absolute/rel32 jmp. */
                uint8_t op2 = src[insn.op_off + 1];
                uint8_t inv = (uint8_t)((op2 - 0x80) ^ 1);
                out[emitted++] = 0x0f;
                out[emitted++] = (uint8_t)(0x80 + inv);
                int skip_at = emitted;
                out[emitted++] = 0;
                out[emitted++] = 0;
                out[emitted++] = 0;
                out[emitted++] = 0;
                int jmp_len = emit_jmp(out + emitted, out_va + emitted, target);
                int32_t skip = jmp_len;
                lib_memcpy(out + skip_at, &skip, 4);
                emitted += jmp_len;
                pos += insn.len;
                continue;
            }
            /* loop/jrcxz: their target must stay in place. */
            return -1;
        }

        /* RIP-relative operand: rebase the displacement on the copy. */
        if (insn.rip) {
            int32_t disp;
            int64_t new_disp;
            uint64_t target;

            lib_memcpy(&disp, src + insn.rip_off, 4);
            target = insn_va + insn.len + (int64_t)disp;
            new_disp = (int64_t)target - (int64_t)(out_va + insn.len);
            if (new_disp < KP_I32_MIN || new_disp > KP_I32_MAX) return -1;

            lib_memcpy(out + emitted, src, insn.len);
            int32_t nd = (int32_t)new_disp;
            lib_memcpy(out + emitted + insn.rip_off, &nd, 4);
            emitted += insn.len;
            pos += insn.len;
            continue;
        }

        lib_memcpy(out + emitted, src, insn.len);
        emitted += insn.len;
        pos += insn.len;
    }

    if (emitted + 16 > X86_RELO_MAX) return -1;
    emitted += emit_jmp(out + emitted, hook->relo_addr + emitted, hook->origin_addr + patch_len);
    return emitted;
}

/* ---- public API --------------------------------------------------------- */

hook_err_t hook_prepare(hook_t *hook)
{
    const uint8_t *origin = (const uint8_t *)hook->origin_addr;
    int need;
    int patch_len;
    int tramp_len;
    int relo_len;

    if (is_bad_address((void *)hook->origin_addr) || is_bad_address((void *)hook->replace_addr) ||
        is_bad_address((void *)hook->func_addr) || !hook->relo_addr)
        return -HOOK_BAD_ADDRESS;

    /* 5-byte jump when the replacement is in range, 13-byte absolute otherwise. */
    {
        int64_t disp = (int64_t)hook->replace_addr - (int64_t)(hook->origin_addr + 5);
        need = (disp >= KP_I32_MIN && disp <= KP_I32_MAX) ? X86_PATCH_LEN : X86_PATCH_LEN_ABS;
    }

    patch_len = measure_patch_len(origin, need);
    if (patch_len < 0) return -HOOK_BAD_RELO;

    hook->patch_len = patch_len;
    lib_memcpy(hook->origin_insts, origin, patch_len);

    lib_memset(hook->tramp_insts, 0xcc, sizeof(hook->tramp_insts));
    tramp_len = emit_jmp(hook->tramp_insts, hook->origin_addr, hook->replace_addr);
    if (tramp_len <= 0 || tramp_len > patch_len) return -HOOK_BAD_RELO;
    hook->tramp_insts_num = tramp_len;

    lib_memset(hook->relo_insts, 0xcc, sizeof(hook->relo_insts));
    relo_len = relocate_prologue(hook, patch_len);
    if (relo_len < 0) return -HOOK_BAD_RELO;
    hook->relo_insts_num = relo_len;

    return HOOK_NO_ERR;
}

void hook_install(hook_t *hook)
{
    kp_hotpatch_run((void *)hook->origin_addr, hook->tramp_insts, (uint32_t)hook->patch_len);
}

void hook_uninstall(hook_t *hook)
{
    kp_hotpatch_run((void *)hook->origin_addr, hook->origin_insts, (uint32_t)hook->patch_len);
}

/* ======================================================================== */
/* Hook chains                                                              */
/*                                                                          */
/* Same contract as the arm64 engine: one inline hook per function, with the  */
/* callbacks multiplexed out of a chain record.  The per-chain relay stub      */
/* publishes the chain in r11 and jumps to the shared transit body for that    */
/* arity; r11 is pinned with -ffixed-r11 so the compiler never allocates it.   */
/* ======================================================================== */

typedef uint64_t (*transit0_func_t)(void);
typedef uint64_t (*transit4_func_t)(uint64_t, uint64_t, uint64_t, uint64_t);
typedef uint64_t (*transit8_func_t)(uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, uint64_t);
typedef uint64_t (*transit12_func_t)(uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, uint64_t,
                                     uint64_t, uint64_t, uint64_t, uint64_t);

static hook_chain_t *__attribute__((noinline)) x86_transit_before(hook_fargs0_t *fargs)
{
    hook_chain_t *chain = (hook_chain_t *)kp_current_chain();
    if (!chain) return 0;

    fargs->skip_origin = 0;
    fargs->chain = chain;
    fargs->ret = 0;
    for (int32_t i = 0; i < chain->chain_items_max; i++) {
        if (chain->states[i] != CHAIN_ITEM_STATE_READY) continue;
        hook_chain0_callback fn = (hook_chain0_callback)chain->befores[i];
        if (fn) fn(fargs, chain->udata[i]);
    }
    return chain;
}

static uint64_t __attribute__((noinline)) x86_transit_after(hook_chain_t *chain, hook_fargs0_t *fargs)
{
    for (int32_t i = chain->chain_items_max - 1; i >= 0; i--) {
        if (chain->states[i] != CHAIN_ITEM_STATE_READY) continue;
        hook_chain0_callback fn = (hook_chain0_callback)chain->afters[i];
        if (fn) fn(fargs, chain->udata[i]);
    }
    return fargs->ret;
}

uint64_t __attribute__((__noinline__)) _x86_transit0(void)
{
    hook_fargs0_t fargs;
    hook_chain_t *chain = x86_transit_before(&fargs);
    if (!chain) return 0;
    if (!fargs.skip_origin) fargs.ret = ((transit0_func_t)chain->hook.relo_addr)();
    return x86_transit_after(chain, &fargs);
}

uint64_t __attribute__((__noinline__)) _x86_transit4(uint64_t a0, uint64_t a1, uint64_t a2, uint64_t a3)
{
    hook_fargs4_t fargs;
    hook_chain_t *chain = x86_transit_before((hook_fargs0_t *)&fargs);
    if (!chain) return 0;
    fargs.arg0 = a0;
    fargs.arg1 = a1;
    fargs.arg2 = a2;
    fargs.arg3 = a3;
    if (!fargs.skip_origin)
        fargs.ret = ((transit4_func_t)chain->hook.relo_addr)(fargs.arg0, fargs.arg1, fargs.arg2, fargs.arg3);
    return x86_transit_after(chain, (hook_fargs0_t *)&fargs);
}

uint64_t __attribute__((__noinline__))
_x86_transit8(uint64_t a0, uint64_t a1, uint64_t a2, uint64_t a3, uint64_t a4, uint64_t a5, uint64_t a6, uint64_t a7)
{
    hook_fargs8_t fargs;
    hook_chain_t *chain = x86_transit_before((hook_fargs0_t *)&fargs);
    if (!chain) return 0;
    fargs.arg0 = a0;
    fargs.arg1 = a1;
    fargs.arg2 = a2;
    fargs.arg3 = a3;
    fargs.arg4 = a4;
    fargs.arg5 = a5;
    fargs.arg6 = a6;
    fargs.arg7 = a7;
    if (!fargs.skip_origin)
        fargs.ret = ((transit8_func_t)chain->hook.relo_addr)(fargs.arg0, fargs.arg1, fargs.arg2, fargs.arg3, fargs.arg4,
                                                             fargs.arg5, fargs.arg6, fargs.arg7);
    return x86_transit_after(chain, (hook_fargs0_t *)&fargs);
}

uint64_t __attribute__((__noinline__))
_x86_transit12(uint64_t a0, uint64_t a1, uint64_t a2, uint64_t a3, uint64_t a4, uint64_t a5, uint64_t a6, uint64_t a7,
               uint64_t a8, uint64_t a9, uint64_t a10, uint64_t a11)
{
    hook_fargs12_t fargs;
    hook_chain_t *chain = x86_transit_before((hook_fargs0_t *)&fargs);
    if (!chain) return 0;
    fargs.arg0 = a0;
    fargs.arg1 = a1;
    fargs.arg2 = a2;
    fargs.arg3 = a3;
    fargs.arg4 = a4;
    fargs.arg5 = a5;
    fargs.arg6 = a6;
    fargs.arg7 = a7;
    fargs.arg8 = a8;
    fargs.arg9 = a9;
    fargs.arg10 = a10;
    fargs.arg11 = a11;
    if (!fargs.skip_origin)
        fargs.ret = ((transit12_func_t)chain->hook.relo_addr)(fargs.arg0, fargs.arg1, fargs.arg2, fargs.arg3,
                                                              fargs.arg4, fargs.arg5, fargs.arg6, fargs.arg7,
                                                              fargs.arg8, fargs.arg9, fargs.arg10, fargs.arg11);
    return x86_transit_after(chain, (hook_fargs0_t *)&fargs);
}

/* Emits, into the chain record:
 *     mov r11, <chain>          (runtime address, known here)
 *     jmp <body>                (rel32, location independent)
 * r10 is deliberately not used: whatever is live in it must survive.
 *
 * The jmp is relative because a C function pointer would be folded to its
 * link-time address, which means nothing once the payload runs elsewhere.  The
 * *difference* between two link-time addresses, however, equals the difference
 * between their runtime addresses, because both are in the same relocated image
 * — so the displacement is exact. */
static hook_err_t hook_chain_prepare(hook_chain_t *chain, int32_t argno)
{
    uint32_t body_off;
    uint8_t *relay = (uint8_t *)chain->transit;
    int64_t disp;
    int32_t rel;

    switch (argno) {
    case 0: body_off = kp_x86_off_transit0(); break;
    case 1: case 2: case 3: case 4: body_off = kp_x86_off_transit4(); break;
    case 5: case 6: case 7: case 8: body_off = kp_x86_off_transit8(); break;
    default: body_off = kp_x86_off_transit12(); break;
    }

    if (sizeof(chain->transit) < 15) return -HOOK_TRANSIT_NO_MEM;
    lib_memset(relay, 0xcc, sizeof(chain->transit));

    relay[0] = 0x49;
    relay[1] = 0xbb; /* mov r11, imm64 — the chain's runtime address */
    for (int i = 0; i < 8; i++) relay[2 + i] = (uint8_t)((uint64_t)chain >> (8 * i));

    /* rel32 from the end of the 5-byte jmp to the transit body.  The body offset
     * comes from assembly, so it is the true offset within the payload; the chain
     * record is already a runtime pointer. */
    disp = (int64_t)(kp_blob_va + body_off) - (int64_t)((uint64_t)(uintptr_t)relay + 15);
    if (disp < KP_I32_MIN || disp > KP_I32_MAX) return -HOOK_TRANSIT_NO_MEM;
    rel = (int32_t)disp;

    relay[10] = 0xe9;
    relay[11] = (uint8_t)rel;
    relay[12] = (uint8_t)(rel >> 8);
    relay[13] = (uint8_t)(rel >> 16);
    relay[14] = (uint8_t)(rel >> 24);

    kp_sync_core();
    return HOOK_NO_ERR;
}

hook_err_t hook_chain_add(hook_chain_t *chain, void *before, void *after, void *udata)
{
    int empty = -1;

    for (int i = 0; i < HOOK_CHAIN_NUM; i++) {
        if (chain->states[i] == CHAIN_ITEM_STATE_EMPTY) {
            if (empty < 0) empty = i;
            continue;
        }
        if ((before && chain->befores[i] == before) || (after && chain->afters[i] == after))
            return -HOOK_DUPLICATED;
    }
    if (empty < 0) return -HOOK_CHAIN_FULL;

    chain->states[empty] = CHAIN_ITEM_STATE_BUSY;
    __atomic_thread_fence(__ATOMIC_SEQ_CST);
    chain->udata[empty] = udata;
    chain->befores[empty] = before;
    chain->afters[empty] = after;
    if (empty + 1 > chain->chain_items_max) chain->chain_items_max = empty + 1;
    __atomic_thread_fence(__ATOMIC_SEQ_CST);
    chain->states[empty] = CHAIN_ITEM_STATE_READY;
    return HOOK_NO_ERR;
}

void hook_chain_remove(hook_chain_t *chain, void *before, void *after)
{
    for (int i = 0; i < HOOK_CHAIN_NUM; i++) {
        if (chain->states[i] != CHAIN_ITEM_STATE_READY) continue;
        if ((before && chain->befores[i] == before) || (after && chain->afters[i] == after)) {
            chain->states[i] = CHAIN_ITEM_STATE_BUSY;
            __atomic_thread_fence(__ATOMIC_SEQ_CST);
            chain->udata[i] = 0;
            chain->befores[i] = 0;
            chain->afters[i] = 0;
            __atomic_thread_fence(__ATOMIC_SEQ_CST);
            chain->states[i] = CHAIN_ITEM_STATE_EMPTY;
            break;
        }
    }
}

hook_err_t hook(void *func, void *replace, void **backup)
{
    hook_err_t err;
    hook_t *h;

    if (!func || !replace || !backup || is_bad_address(func)) return -HOOK_BAD_ADDRESS;

    h = (hook_t *)hook_mem_zalloc((uintptr_t)func, INLINE);
    if (!h) return -HOOK_NO_MEM;

    h->func_addr = (uint64_t)func;
    h->origin_addr = (uint64_t)func;
    h->replace_addr = (uint64_t)replace;
    h->relo_addr = (uint64_t)h->relo_insts;
    *backup = (void *)h->relo_addr;

    err = hook_prepare(h);
    if (err) {
        hook_mem_free(h);
        return err;
    }
    hook_install(h);
    return HOOK_NO_ERR;
}

void unhook(void *func)
{
    hook_t *h;

    if (!func || is_bad_address(func)) return;
    h = (hook_t *)hook_get_mem_from_origin((uint64_t)func);
    if (!h) return;
    hook_uninstall(h);
    hook_mem_free(h);
}

hook_err_t hook_wrap(void *func, int32_t argno, void *before, void *after, void *udata)
{
    hook_chain_t *chain;
    hook_err_t err;

    if (!func || is_bad_address(func)) return -HOOK_BAD_ADDRESS;

    chain = (hook_chain_t *)hook_get_mem_from_origin((uint64_t)func);
    if (chain) return hook_chain_add(chain, before, after, udata);

    chain = (hook_chain_t *)hook_mem_zalloc((uintptr_t)func, INLINE_CHAIN);
    if (!chain) return -HOOK_NO_MEM;

    chain->chain_items_max = 0;
    chain->hook.func_addr = (uint64_t)func;
    chain->hook.origin_addr = (uint64_t)func;
    chain->hook.replace_addr = (uint64_t)chain->transit;
    chain->hook.relo_addr = (uint64_t)chain->hook.relo_insts;

    err = hook_prepare(&chain->hook);
    if (err) goto fail;
    err = hook_chain_prepare(chain, argno);
    if (err) goto fail;
    err = hook_chain_add(chain, before, after, udata);
    if (err) goto fail;

    hook_install(&chain->hook);
    return HOOK_NO_ERR;

fail:
    hook_mem_free(chain);
    return err;
}

void hook_unwrap_remove(void *func, void *before, void *after, int remove)
{
    hook_chain_t *chain;

    if (!func || is_bad_address(func)) return;
    chain = (hook_chain_t *)hook_get_mem_from_origin((uint64_t)func);
    if (!chain) return;

    hook_chain_remove(chain, before, after);
    if (!remove) return;

    for (int i = 0; i < HOOK_CHAIN_NUM; i++) {
        if (chain->states[i] != CHAIN_ITEM_STATE_EMPTY) return;
    }
    hook_uninstall(&chain->hook);
    hook_mem_free(chain);
}
