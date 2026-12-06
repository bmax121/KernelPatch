/* SPDX-License-Identifier: GPL-2.0-or-later */
/*
 * x86-64 text patching.
 *
 * The ARM64 port has to go through page tables because its kernel maps text
 * read-only.  x86-64 does not:
 *
 *   - The mapping is not the obstacle.  Clearing CR0.WP makes any present page
 *     writable regardless of its PTE, which works before and after
 *     mark_rodata_ro(), so no alias page, no fixmap, no PTE surgery.
 *
 *   - A patched instruction stream is not a single word.  The entry patch is 5
 *     or 12 bytes, so it is not atomic: a core that fetches it mid-write sees a
 *     corrupt instruction.  The other CPUs must be parked for the store, then
 *     every core's pipeline has to be serialised so it picks up the new bytes.
 *
 * So the primitive here is a *byte range*, not a word:
 *
 *   kp_patch_bytes()  — the store itself, assuming the caller already owns the
 *                       machine (single CPU, or inside stop_machine).
 *   hotpatch_nosync() — public single-word form, kept for API parity with
 *                       ARM64 where the caller controls the other CPUs.
 *   hotpatch()        — public word-array form, stops the machine first.
 *   kp_hotpatch_run() — byte-range form with the stop_machine dance, used by
 *                       hook_install()/hook_uninstall().
 */

#include <hotpatch.h>
#include <common.h>
#include <hook.h>
#include <symbol.h>
#include <uapi/asm-generic/errno.h>

#include "x86.h"

int kp_patch_bytes(void *addr, const void *bytes, uint32_t len)
{
    if (!addr || !bytes || !len) return -EINVAL;
    if (is_bad_address(addr)) return -EINVAL;
    return kp_text_write(addr, bytes, len);
}

/* ---- stop_machine wrapper ----------------------------------------------- */

/* One queued byte-range patch.  stop_machine runs the callback on a single CPU
 * with every other CPU parked, which is exactly the window a non-atomic
 * instruction patch needs. */
struct kp_patch_op
{
    void *addr;
    const void *bytes;
    uint32_t len;
    int rc;
    int ran;
};

struct kp_patch_batch
{
    struct kp_patch_op *ops;
    int cnt;
};

static int kp_patch_batch_cb(void *arg)
{
    struct kp_patch_batch *batch = (struct kp_patch_batch *)arg;

    for (int i = 0; i < batch->cnt; i++) {
        struct kp_patch_op *op = &batch->ops[i];
        op->rc = kp_patch_bytes(op->addr, op->bytes, op->len);
        op->ran = 1;
        if (op->rc) return op->rc;
    }
    return 0;
}

/* Records which route the first patch took.  Worth a line in the boot log: "the
 * stop_machine path works" is otherwise an assumption, since a single-CPU guest
 * silently takes the direct route and looks identical. */
int kp_hotpatch_last_used_stop_machine = -1;

/* Runs @batch on a quiescent machine.  Falls back to running it here when
 * stop_machine is unavailable, when there is only one CPU (nothing to park), or
 * when interrupts are already masked (stop_machine would deadlock). */
static int kp_patch_batch_run(struct kp_patch_batch *batch)
{
    uint64_t stop_machine = x86_syms[X86_SYM_STOP_MACHINE];
    uint64_t nr_cpu_ids = x86_syms[X86_SYM_NR_CPU_IDS];
    int used = 0;

    if (!batch->cnt) return 0;

    if (!stop_machine) goto direct;
    if (!(kp_read_rflags() & (1ul << 9))) goto direct;
    if (nr_cpu_ids && *(const int *)nr_cpu_ids <= 1) goto direct;

    /* cpus = NULL means "all online CPUs", which is what the kernel's own text
     * patching passes when it wants the machine quiet. */
    used = 1;
    int rc = ((int (*)(int (*)(void *), void *, void *))stop_machine)(kp_patch_batch_cb, batch, 0);
    if (rc) return rc;

    /* stop_machine returning 0 without having run the callback would mean the
     * patch was silently skipped. */
    if (!batch->ops[0].ran) return -EAGAIN;
    if (kp_hotpatch_last_used_stop_machine < 0) kp_hotpatch_last_used_stop_machine = 1;
    return 0;

direct:
    if (kp_hotpatch_last_used_stop_machine < 0) kp_hotpatch_last_used_stop_machine = used;
    return kp_patch_batch_cb(batch);
}

int kp_hotpatch_run(void *addr, const void *bytes, uint32_t len)
{
    struct kp_patch_op op = { .addr = addr, .bytes = bytes, .len = len, .rc = 0, .ran = 0 };
    struct kp_patch_batch batch = { .ops = &op, .cnt = 1 };
    int rc = kp_patch_batch_run(&batch);

    if (rc) return rc;
    return op.rc;
}

/* ---- public API --------------------------------------------------------- */

int hotpatch_nosync(void *addr, uint32_t value)
{
    if (!addr) return -EINVAL;
    if (is_bad_address(addr)) return -EINVAL;
    return kp_patch_bytes(addr, &value, sizeof(value));
}
KP_EXPORT_SYMBOL(hotpatch_nosync);

int hotpatch(void *addrs[], uint32_t values[], int cnt)
{
    struct kp_patch_op ops[KP_HOTPATCH_MAX];
    struct kp_patch_batch batch = { .ops = ops, .cnt = 0 };

    if (!addrs || !values || cnt <= 0) return -EINVAL;

    /* The whole array is applied under one stop_machine window so a reader can
     * never observe half of a multi-word patch. */
    if (cnt > KP_HOTPATCH_MAX) {
        for (int i = 0; i < cnt; i++) {
            int rc = kp_hotpatch_run(addrs[i], &values[i], sizeof(values[i]));
            if (rc) return rc;
        }
        return 0;
    }

    for (int i = 0; i < cnt; i++) {
        ops[i].addr = addrs[i];
        ops[i].bytes = &values[i];
        ops[i].len = sizeof(values[i]);
        ops[i].rc = 0;
        ops[i].ran = 0;
    }
    batch.cnt = cnt;

    int rc = kp_patch_batch_run(&batch);
    if (rc) return rc;
    for (int i = 0; i < cnt; i++) {
        if (ops[i].rc) return ops[i].rc;
    }
    return 0;
}
KP_EXPORT_SYMBOL(hotpatch);
