/* SPDX-License-Identifier: GPL-2.0-or-later */
/* 
 * Copyright (C) 2023 bmax121. All Rights Reserved.
 */

#include "accctl.h"

#include <pgtable.h>
#include <ksyms.h>
#include <taskext.h>
#include <uapi/scdefs.h>
#include <linux/spinlock.h>
#include <linux/capability.h>
#include <linux/security.h>
#include <asm/current.h>
#include <linux/pid.h>
#include <linux/sched/task.h>
#include <linux/sched.h>
#include <linux/seccomp.h>
#include <asm/thread_info.h>
#include <uapi/asm-generic/errno.h>
#include <hook.h>
#include <linux/string.h>
#include <security/selinux/include/avc.h>
#include <security/selinux/include/security.h>
#include <predata.h>
#include <linux/slab.h>
#include <linux/fs.h>
#include <linux/err.h>
#include <baselib.h>
#include <log.h>
#include <kbtf.h>
#include <selinux_hide.h>
#include <avc_compat.h>
#include <avc_policy.h>

extern void kp_debug_write(const char *fmt, ...);

char all_allow_sctx[SUPERCALL_SCONTEXT_LEN] = { '\0' };
uint32_t all_allow_sid = SECSID_NULL;
static bool avc_mode_enabled = false;
static int16_t kp_task_parent_offset = -1;
static int16_t kp_task_ptracer_cred_offset = -1;
static int16_t kp_inode_i_security_offset = -1;
static int16_t kp_inode_i_mode_offset = -1;
static int16_t kp_isec_sid_offset = -1;
static int16_t kp_isec_sclass_offset = -1;
static int16_t kp_isec_initialized_offset = -1;
static int kp_lbs_inode_val = 0;

static inline bool kp_is_ws(char c)
{
    return c == ' ' || c == '\t' || c == '\r' || c == '\n';
}

enum kp_selinux_mode kp_read_selinux_mode(void)
{
    struct file *filp = filp_open(KP_AP_CONFIG_FILE, 0, 0);
    if (!IS_ERR(filp)) {
        char buf[1024];
        loff_t pos = 0;
        ssize_t n = kernel_read(filp, buf, sizeof(buf) - 1, &pos);
        filp_close(filp, 0);
        if (n > 0) {
            buf[n] = '\0';
            char *p = buf;
            while (*p) {
                char *line = p;
                while (*p && *p != '\n') p++;
                if (*p == '\n') *p++ = '\0';

                while (*line && kp_is_ws(*line)) line++;
                if (*line == '\0' || *line == '#') continue;

                char *eq = line;
                while (*eq && *eq != '=') eq++;
                if (*eq != '=') continue;

                char *k_end = eq;
                while (k_end > line && kp_is_ws(k_end[-1])) k_end--;
                size_t klen = (size_t)(k_end - line);
                if (klen != 12 || lib_strncmp(line, "selinux_mode", 12) != 0) continue;

                char *val = eq + 1;
                while (*val && kp_is_ws(*val)) val++;
                char *v_end = val;
                while (*v_end) v_end++;
                while (v_end > val && kp_is_ws(v_end[-1])) v_end--;
                *v_end = '\0';

                if (lib_strcmp(val, "avc_mode") == 0) return KP_SELINUX_MODE_AVC;
                if (lib_strcmp(val, "selinux_hide") == 0) return KP_SELINUX_MODE_HIDE;
                return KP_SELINUX_MODE_MAGISKPOLICY;
            }
        }
    }

    return KP_SELINUX_MODE_MAGISKPOLICY;
}

static void su_cred(struct cred *cred, uid_t uid)
{
    *(kernel_cap_t *)((uintptr_t)cred + cred_offset.cap_inheritable_offset) = full_cap;
    *(kernel_cap_t *)((uintptr_t)cred + cred_offset.cap_permitted_offset) = full_cap;
    *(kernel_cap_t *)((uintptr_t)cred + cred_offset.cap_effective_offset) = full_cap;
    *(kernel_cap_t *)((uintptr_t)cred + cred_offset.cap_bset_offset) = full_cap;
    *(kernel_cap_t *)((uintptr_t)cred + cred_offset.cap_ambient_offset) = full_cap;

    *(uid_t *)((uintptr_t)cred + cred_offset.uid_offset) = uid;
    *(uid_t *)((uintptr_t)cred + cred_offset.euid_offset) = uid;
    *(uid_t *)((uintptr_t)cred + cred_offset.fsuid_offset) = uid;
    *(uid_t *)((uintptr_t)cred + cred_offset.suid_offset) = uid;

    *(uid_t *)((uintptr_t)cred + cred_offset.gid_offset) = uid;
    *(uid_t *)((uintptr_t)cred + cred_offset.egid_offset) = uid;
    *(uid_t *)((uintptr_t)cred + cred_offset.fsgid_offset) = uid;
    *(uid_t *)((uintptr_t)cred + cred_offset.sgid_offset) = uid;
}

int set_all_allow_sctx(const char *sctx)
{
    if (!sctx || !sctx[0]) {
        all_allow_sctx[0] = 0;
        all_allow_sid = SECSID_NULL;
        dsb(ish);
        logkfd("clear all allow sconetxt\n");
        return 0;
    }

    int rc = security_secctx_to_secid(sctx, strlen(sctx), &all_allow_sid);
    if (!rc && all_allow_sid != SECSID_NULL) {
        strncpy(all_allow_sctx, sctx, sizeof(all_allow_sctx) - 1);
        all_allow_sctx[sizeof(all_allow_sctx) - 1] = '\0';
        dsb(ish);
        logkfd("set all allow sconetxt: %s, sid: %d\n", all_allow_sctx, all_allow_sid);
    }
    return rc;
}

int commit_kernel_su()
{
    struct cred *new = prepare_kernel_cred(0);
    if (!new) return -ENOMEM;
    set_security_override(new, all_allow_sid);
    return commit_creds(new);
}

int commit_common_su(uid_t to_uid, const char *sctx)
{
    int rc = 0;
    struct task_struct *task = current;
    struct task_ext *ext = kf_task_ext_ensure(task);
    int ext_ok = ext && task_ext_valid(ext);
    logkfi("commit_common_su: task=%llx ext=%llx ok=%d pid=%d\n", (uint64_t)task, (uint64_t)ext, ext_ok,
           ext_ok ? ext->pid : -1);
    if (unlikely(!ext_ok)) {
        logkfe("task_ext ensure failed, pid(maybe dirty): %d\n", ext ? ext->pid : -1);
        rc = -ENOMEM;
        goto out;
    }

    struct cred *new = prepare_creds();
    if (!new) {
        rc = -ENOMEM;
        goto out;
    }

    struct thread_info *thi = current_thread_info();
    thi->flags &= ~(_TIF_SECCOMP);

    if (task_struct_offset.seccomp_offset > 0) {
        struct seccomp *seccomp = (struct seccomp *)((uintptr_t)task + task_struct_offset.seccomp_offset);
        seccomp->mode = SECCOMP_MODE_DISABLED;
        // only be called when the task is exiting, so no barriers
        // todo: WARN_ON(tsk->sighand != NULL);
        // seccomp_filter_release(task);
    }

    ext->sel_allow = 1;
    su_cred(new, to_uid);

    struct group_info *group_info = groups_alloc(0);
    if (group_info) set_groups(new, group_info);

    if (sctx && sctx[0]) {
        int ov = set_security_override_from_ctx(new, sctx);
        if (avc_mode_enabled && ov != 0) {
            set_security_override_from_ctx(new, "u:r:init:s0");
        }
        ext->sel_allow = avc_mode_enabled ? 1 : !!ov;
    } else if (avc_mode_enabled) {
        set_security_override_from_ctx(new, "u:r:init:s0");
    }
    commit_creds(new);

out:
    logkfi("pid: %d, tgid: %d, to_uid: %d, sctx: %s, via_hook: %d\n", ext ? ext->pid : -1, ext ? ext->tgid : -1,
           to_uid, sctx, ext ? ext->sel_allow : 0);
    return rc;
}

int commit_su(uid_t to_uid, const char *sctx)
{
    if (all_allow_sid != SECSID_NULL && !to_uid) {
        return commit_kernel_su();
    } else {
        return commit_common_su(to_uid, sctx);
    }
}

// todo: rcu
int task_su(pid_t pid, uid_t to_uid, const char *sctx)
{
    int rc = 0;
    int scontext_changed = 0;
    struct task_struct *task = find_get_task_by_vpid(pid);
    if (!task) {
        logkfe("no such pid: %d\n", pid);
        return -ESRCH;
    }
    struct task_ext *ext = kf_task_ext_ensure(task);

    if (unlikely(!ext || !task_ext_valid(ext))) {
        logkfe("task_ext ensure failed, pid(maybe dirty): %d\n", ext ? ext->pid : -1);
        rc = -ENOMEM;
        goto out;
    }

    struct thread_info *thi = get_task_thread_info(task);
    thi->flags &= ~(_TIF_SECCOMP);

    if (task_struct_offset.seccomp_offset > 0) {
        struct seccomp *seccomp = (struct seccomp *)((uintptr_t)task + task_struct_offset.seccomp_offset);
        seccomp->mode = SECCOMP_MODE_DISABLED;
        // only be called when the task is exiting, so no barriers
        // todo: WARN_ON(tsk->sighand != NULL);
        // seccomp_filter_release(task);
    }

    struct cred *cred = *(struct cred **)((uintptr_t)task + task_struct_offset.cred_offset);
    su_cred(cred, to_uid);
    if (sctx && sctx[0]) {
        int ov = set_security_override_from_ctx(cred, sctx);
        if (avc_mode_enabled && ov != 0) {
            set_security_override_from_ctx(cred, "u:r:init:s0");
        }
        scontext_changed = !ov;
    }

    struct cred *real_cred = *(struct cred **)((uintptr_t)task + task_struct_offset.real_cred_offset);
    if (cred != real_cred) {
        su_cred(real_cred, to_uid);
        if (sctx && sctx[0]) {
            int ov = set_security_override_from_ctx(real_cred, sctx);
            if (avc_mode_enabled && ov != 0) {
                set_security_override_from_ctx(real_cred, "u:r:init:s0");
            }
            scontext_changed = scontext_changed && !ov;
        }
    }
    ext->priv_sel_allow = avc_mode_enabled ? 1 : !scontext_changed;

    logkfi("pid: %d, tgid: %d, to_uid: %d, sctx: %s, via_hook: %d\n", ext->pid, ext->tgid, to_uid, sctx,
           ext->priv_sel_allow);
out:
    return rc;
}

static inline bool kp_avc_is_current_privileged(void)
{
    struct task_ext *ext = get_task_ext(current);
    return unlikely(task_ext_valid(ext) && (ext->sel_allow || ext->priv_sel_allow));
}

static inline bool kp_avc_should_allow(u32 ssid)
{
    if (all_allow_sid != SECSID_NULL && ssid == all_allow_sid) {
        return true;
    }
    struct task_struct *task = current;
    struct task_ext *ext = get_task_ext(task);
    if (unlikely(task_ext_valid(ext) && (ext->sel_allow || ext->priv_sel_allow))) {
        return true;
    }
    /* In avc_mode, when a privileged tracer (e.g. zygiskd/zn-daemon with
     * sel_allow) traces a child across execve (such as init -> installd or
     * init -> zygote), selinux_bprm_creds_for_exec() checks ptrace permission
     * in the tracee's context using current->ptracer_cred. Allow if current's
     * active ptrace tracer (current->parent) has sel_allow/priv_sel_allow. */
    if (avc_mode_enabled && kp_task_parent_offset >= 0 && kp_task_ptracer_cred_offset >= 0) {
        void *pcred = *(void **)((uintptr_t)task + kp_task_ptracer_cred_offset);
        if (unlikely(pcred && !is_bad_address(pcred))) {
            struct task_struct *tracer = *(struct task_struct **)((uintptr_t)task + kp_task_parent_offset);
            if (tracer && !is_bad_address(tracer)) {
                struct task_ext *text = get_task_ext(tracer);
                if (unlikely(task_ext_valid(text) && (text->sel_allow || text->priv_sel_allow))) {
                    return true;
                }
            }
        }
    }
    return false;
}

static inline void kp_avc_fill_allow(struct av_decision *avd)
{
    if (avd && !is_bad_address(avd)) {
        avd->allowed = 0xffffffff;
        avd->auditallow = 0;
        avd->auditdeny = 0;
        avd->seqno = 0;
        avd->flags = 0;
    }
}

static int (*avc_has_perm_noaudit_backup)(void *arg0, void *arg1, void *arg2, void *arg3, void *arg4, void *arg5,
                                          void *arg6) = 0;
static unsigned long avc_has_perm_noaudit_addr = 0;

static int avc_has_perm_noaudit_replace(void *_arg0, void *_arg1, void *_arg2, void *_arg3, void *_arg4, void *_arg5,
                                        void *_arg6)
{
    if (avc_mode_enabled) {
        u32 ssid = kp_avc_noaudit_ssid(_arg0, _arg1);
        if (kp_avc_should_allow(ssid)) {
            struct av_decision *avd = (struct av_decision *)kp_avc_noaudit_avd(_arg0, _arg5, _arg6);
            kp_avc_fill_allow(avd);
            return 0;
        }
    }
    return avc_has_perm_noaudit_backup(_arg0, _arg1, _arg2, _arg3, _arg4, _arg5, _arg6);
}

static int (*selinux_inode_setsecurity_backup)(struct inode *inode, const char *name, const void *value, size_t size,
                                               int flags) = 0;
static unsigned long selinux_inode_setsecurity_addr = 0;

static int selinux_inode_setsecurity_replace(struct inode *inode, const char *name, const void *value, size_t size,
                                             int flags)
{
    int rc = selinux_inode_setsecurity_backup(inode, name, value, size, flags);
    if (unlikely(rc == -EINVAL && avc_mode_enabled && kp_avc_policy_has_vtypes() && kp_avc_is_current_privileged() &&
                 kp_inode_i_security_offset >= 0 && kp_isec_sid_offset >= 0 && kp_isec_initialized_offset >= 0)) {
        if (inode && !is_bad_address(inode) && name && !is_bad_address((void *)name) &&
            lib_strcmp(name, "selinux") == 0 && value && size > 0 && !is_bad_address((void *)value) &&
            kp_avc_policy_is_vtype_ctx((const char *)value, (u32)size)) {
            u32 newsid = SECSID_NULL;
            int frc = kp_avc_security_context_to_sid_force((const char *)value, (u32)size, &newsid);
            if (frc == 0 && newsid != SECSID_NULL) {
                void *blob = *(void **)((uintptr_t)inode + kp_inode_i_security_offset);
                if (blob && !is_bad_address(blob)) {
                    void *isec = (void *)((uintptr_t)blob + (uintptr_t)kp_lbs_inode_val);
                    if (kp_isec_sclass_offset >= 0 && kp_inode_i_mode_offset >= 0) {
                        u16 imode = *(u16 *)((uintptr_t)inode + kp_inode_i_mode_offset);
                        u16 sc = kp_avc_policy_inode_mode_to_sclass(imode);
                        if (sc) *(u16 *)((uintptr_t)isec + kp_isec_sclass_offset) = sc;
                    }
                    *(u32 *)((uintptr_t)isec + kp_isec_sid_offset) = newsid;
                    dsb(ish);
                    *(u8 *)((uintptr_t)isec + kp_isec_initialized_offset) = 1; /* LABEL_INITIALIZED */
                    dsb(ish);
                    return 0;
                }
            }
        }
    }
    return rc;
}

static int (*security_compute_sid_backup)(void *a0, void *a1, void *a2, void *a3, void *a4, void *a5, void *a6,
                                          void *a7) = 0;
static unsigned long security_compute_sid_addr = 0;

static int security_compute_sid_replace(void *a0, void *a1, void *a2, void *a3, void *a4, void *a5, void *a6, void *a7)
{
    if (unlikely(avc_mode_enabled && kp_avc_is_current_privileged())) {
        bool has_state = (kver >= VERSION(4, 18, 0) && kver < VERSION(6, 4, 0));
        u32 ssid = has_state ? (u32)(uintptr_t)a1 : (u32)(uintptr_t)a0;
        u16 orig_tclass = has_state ? (u16)(uintptr_t)a3 : (u16)(uintptr_t)a2;
        u32 specified = has_state ? (u32)(uintptr_t)a4 : (u32)(uintptr_t)a3;
        u32 *out_sid = has_state ? (u32 *)a6 : (u32 *)a5;
        bool kern = has_state ? ((uintptr_t)a7 != 0) : ((uintptr_t)a6 != 0);
        /* AVTAB_TRANSITION == 0x10: keep privileged task's own SID across execve */
        if (kern && specified == 0x10u && orig_tclass == kp_avc_policy_process_tclass() &&
            out_sid && !is_bad_address(out_sid)) {
            *out_sid = ssid;
            return 0;
        }
    }
    return security_compute_sid_backup(a0, a1, a2, a3, a4, a5, a6, a7);
}

static void (*security_compute_av_user_backup)(void *a0, void *a1, void *a2, void *a3, void *a4) = 0;
static unsigned long security_compute_av_user_addr = 0;

static void security_compute_av_user_replace(void *a0, void *a1, void *a2, void *a3, void *a4)
{
    security_compute_av_user_backup(a0, a1, a2, a3, a4);
    if (unlikely(avc_mode_enabled)) {
        bool has_state = (kver >= VERSION(4, 18, 0) && kver < VERSION(6, 4, 0));
        u32 ssid = has_state ? (u32)(uintptr_t)a1 : (u32)(uintptr_t)a0;
        u32 tsid = has_state ? (u32)(uintptr_t)a2 : (u32)(uintptr_t)a1;
        u16 tclass = has_state ? (u16)(uintptr_t)a3 : (u16)(uintptr_t)a2;
        struct av_decision *avd = has_state ? (struct av_decision *)a4 : (struct av_decision *)a3;
        if (!avd || is_bad_address(avd)) {
            return;
        }
        u32 isid = kp_avc_policy_init_sid();
        if (isid != SECSID_NULL && ssid == isid && kp_avc_policy_is_trusted_enforcer()) {
            avd->allowed = 0xffffffff;
            avd->auditallow = 0;
            avd->auditdeny = 0;
            avd->flags |= AVD_FLAGS_PERMISSIVE;
            return;
        }
        if (kp_avc_is_current_privileged() && kp_avc_policy_has_rules()) {
            u32 extra = kp_avc_policy_match(ssid, tsid, tclass, false);
            if (extra) {
                avd->allowed |= extra;
                avd->auditdeny &= ~extra;
            }
        }
    }
}

static int (*avc_denied_backup)(struct selinux_state *state, void *ssid, void *tsid, void *tclass, void *requested,
                                void *driver, void *xperm, void *flags, struct av_decision *avd) = 0;

static int avc_denied_replace(struct selinux_state *_state, void *_ssid, void *_tsid, void *_tclass, void *_requested,
                              void *_driver, void *_xperm, void *_flags, struct av_decision *_avd)
{
    u32 ssid, tsid, requested, flags;
    u16 tclass;
    struct av_decision *avd = (struct av_decision *)kp_avc_denied_avd(_state, _flags, _avd);
    kp_avc_denied_args(_state, _ssid, _tsid, _tclass, _requested, _xperm, _flags,
                       &ssid, &tsid, &tclass, &requested, &flags);

    if (kp_avc_should_allow(ssid)) {
        kp_avc_fill_allow(avd);
        return 0;
    }

    if (avc_mode_enabled && kp_avc_policy_has_rules()) {
        u32 needed = requested;
        if (avd && !is_bad_address(avd)) {
            needed = requested & ~(avd->allowed);
        }
        if (needed) {
            u32 extra = kp_avc_policy_match(ssid, tsid, tclass, (flags & AVC_NONBLOCKING) != 0);
            if ((needed & ~extra) == 0) {
                if (avd && !is_bad_address(avd)) {
                    avd->allowed |= extra;
                    avd->auditdeny &= ~extra;
                }
                return 0;
            }
        }
    }

    int rc = avc_denied_backup(_state, _ssid, _tsid, _tclass, _requested, _driver, _xperm, _flags, _avd);
    return rc;
}

static int (*slow_avc_audit_backup)(struct selinux_state *_state, void *_ssid, void *_tsid, void *_tclass,
                                    void *_requested, void *_audited, void *_denied, void *_result,
                                    struct common_audit_data *_a) = 0;

static int slow_avc_audit_replace(struct selinux_state *_state, void *_ssid, void *_tsid, void *_tclass,
                                  void *_requested, void *_audited, void *_denied, void *_result,
                                  struct common_audit_data *_a)
{
    u32 ssid = (u32)(u64)_ssid;
    if ((uint64_t)_state <= 0xffffffffL) {
        ssid = (u32)(u64)_state;
    }
    if (kp_avc_should_allow(ssid)) {
        return 0;
    }

    int rc = slow_avc_audit_backup(_state, _ssid, _tsid, _tclass, _requested, _audited, _denied, _result, _a);
    return rc;
}

bool avc_mode_is_enabled(void)
{
    return avc_mode_enabled;
}

int avc_mode_enable(void)
{
    if (avc_mode_enabled) return 0;

    /* avc_mode leaves the stock SELinux policy unmodified, so selinux_hide must
     * not stay active alongside it. */
    if (selinux_hide_is_enabled()) {
        selinux_hide_disable();
    }

    if (!avc_denied_backup) {
        unsigned long addr = patch_config->avc_denied;
        if (!addr) addr = kallsyms_lookup_name_by_suffix("avc_denied");
        if (addr) {
            hook_err_t err = hook((void *)addr, (void *)avc_denied_replace, (void **)&avc_denied_backup);
            if (err == HOOK_NO_ERR) {
                log_boot("avc_mode: hooked avc_denied @ %llx\n", addr);
            } else {
                log_boot("avc_mode: hook avc_denied @ %llx failed: %d\n", addr, err);
            }
        }
    }

    if (!avc_has_perm_noaudit_backup) {
        unsigned long addr = kallsyms_lookup_name_by_suffix("avc_has_perm_noaudit");
        if (!addr) {
            log_boot("avc_mode: avc_has_perm_noaudit symbol not found\n");
        } else {
            hook_err_t err =
                hook((void *)addr, (void *)avc_has_perm_noaudit_replace, (void **)&avc_has_perm_noaudit_backup);
            if (err == HOOK_NO_ERR) {
                avc_has_perm_noaudit_addr = addr;
                log_boot("avc_mode: hooked avc_has_perm_noaudit @ %llx\n", addr);
            } else {
                log_boot("avc_mode: hook avc_has_perm_noaudit @ %llx failed: %d\n", addr, err);
                return -EFAULT;
            }
        }
    }

    if (!avc_has_perm_noaudit_backup && !avc_denied_backup) {
        return -ENOENT;
    }

    kp_avc_policy_enable();

    if (kp_btf_available()) {
        long po = kp_btf_member_offset("task_struct", "parent");
        long pco = kp_btf_member_offset("task_struct", "ptracer_cred");
        long isec_off = kp_btf_member_offset("inode", "i_security");
        long imode_off = kp_btf_member_offset("inode", "i_mode");
        long sid_off = kp_btf_member_offset("inode_security_struct", "sid");
        long sclass_off = kp_btf_member_offset("inode_security_struct", "sclass");
        long init_off = kp_btf_member_offset("inode_security_struct", "initialized");
        if (po >= 0 && po <= 0x7fff) kp_task_parent_offset = (int16_t)po;
        if (pco >= 0 && pco <= 0x7fff) kp_task_ptracer_cred_offset = (int16_t)pco;
        if (isec_off >= 0 && isec_off <= 0x7fff) kp_inode_i_security_offset = (int16_t)isec_off;
        if (imode_off >= 0 && imode_off <= 0x7fff) kp_inode_i_mode_offset = (int16_t)imode_off;
        if (sid_off >= 0 && sid_off <= 0x7fff) kp_isec_sid_offset = (int16_t)sid_off;
        if (sclass_off >= 0 && sclass_off <= 0x7fff) kp_isec_sclass_offset = (int16_t)sclass_off;
        if (init_off >= 0 && init_off <= 0x7fff) kp_isec_initialized_offset = (int16_t)init_off;

        unsigned long blob_sizes = kallsyms_lookup_name_by_suffix("selinux_blob_sizes");
        if (blob_sizes) {
            long lbs_off = kp_btf_member_offset("lsm_blob_sizes", "lbs_inode");
            if (lbs_off >= 0) {
                kp_lbs_inode_val = *(int *)(blob_sizes + (unsigned long)lbs_off);
            } else {
                kp_inode_i_security_offset = -1;
            }
        } else {
            kp_lbs_inode_val = 0;
        }
    }
    if (kp_task_ptracer_cred_offset < 0 && task_struct_offset.real_cred_offset >= (int16_t)sizeof(void *)) {
        kp_task_ptracer_cred_offset = task_struct_offset.real_cred_offset - (int16_t)sizeof(void *);
    }

    if (!selinux_inode_setsecurity_backup && kp_inode_i_security_offset >= 0 && kp_isec_sid_offset >= 0 &&
        kp_isec_initialized_offset >= 0) {
        unsigned long addr = kallsyms_lookup_name_by_suffix("selinux_inode_setsecurity");
        if (addr) {
            hook_err_t err = hook((void *)addr, (void *)selinux_inode_setsecurity_replace,
                                  (void **)&selinux_inode_setsecurity_backup);
            if (err == HOOK_NO_ERR) {
                selinux_inode_setsecurity_addr = addr;
                log_boot("avc_mode: hooked selinux_inode_setsecurity @ %llx (i_sec=%d lbs=%d sid=%d init=%d)\n",
                         addr, kp_inode_i_security_offset, kp_lbs_inode_val, kp_isec_sid_offset,
                         kp_isec_initialized_offset);
            } else {
                log_boot("avc_mode: hook selinux_inode_setsecurity @ %llx failed: %d\n", addr, err);
            }
        }
    }

    if (!security_compute_sid_backup) {
        unsigned long addr = kallsyms_lookup_name_by_suffix("security_compute_sid");
        if (addr) {
            hook_err_t err = hook((void *)addr, (void *)security_compute_sid_replace,
                                  (void **)&security_compute_sid_backup);
            if (err == HOOK_NO_ERR) {
                security_compute_sid_addr = addr;
                log_boot("avc_mode: hooked security_compute_sid @ %llx\n", addr);
            } else {
                log_boot("avc_mode: hook security_compute_sid @ %llx failed: %d\n", addr, err);
            }
        }
    }

    if (!security_compute_av_user_backup) {
        unsigned long addr = kallsyms_lookup_name_by_suffix("security_compute_av_user");
        if (addr) {
            hook_err_t err = hook((void *)addr, (void *)security_compute_av_user_replace,
                                  (void **)&security_compute_av_user_backup);
            if (err == HOOK_NO_ERR) {
                security_compute_av_user_addr = addr;
                log_boot("avc_mode: hooked security_compute_av_user @ %llx\n", addr);
            } else {
                log_boot("avc_mode: hook security_compute_av_user @ %llx failed: %d\n", addr, err);
            }
        }
    }

    avc_mode_enabled = true;
    dsb(ish);
    log_boot("avc_mode: enabled (noaudit=%d denied=%d setsec=%d csid=%d avuser=%d parent=%d ptracer_cred=%d)\n",
             avc_has_perm_noaudit_backup != 0, avc_denied_backup != 0, selinux_inode_setsecurity_backup != 0,
             security_compute_sid_backup != 0, security_compute_av_user_backup != 0,
             kp_task_parent_offset, kp_task_ptracer_cred_offset);
    return 0;
}

int avc_mode_disable(void)
{
    if (!avc_mode_enabled) return 0;
    avc_mode_enabled = false;
    dsb(ish);
    kp_avc_policy_disable();
    if (security_compute_av_user_addr) {
        unhook((void *)security_compute_av_user_addr);
        security_compute_av_user_addr = 0;
        security_compute_av_user_backup = 0;
    }
    if (security_compute_sid_addr) {
        unhook((void *)security_compute_sid_addr);
        security_compute_sid_addr = 0;
        security_compute_sid_backup = 0;
    }
    if (selinux_inode_setsecurity_addr) {
        unhook((void *)selinux_inode_setsecurity_addr);
        selinux_inode_setsecurity_addr = 0;
        selinux_inode_setsecurity_backup = 0;
    }
    if (avc_has_perm_noaudit_addr) {
        unhook((void *)avc_has_perm_noaudit_addr);
        avc_has_perm_noaudit_addr = 0;
        avc_has_perm_noaudit_backup = 0;
    }
    logkfi("avc_mode: disabled\n");
    return 0;
}

long avc_mode_control(int state)
{
    if (state < 0) return avc_mode_enabled ? 1 : 0;
    if (state) return avc_mode_enable();
    return avc_mode_disable();
}

int avc_mode_post_fs_data(const char *args)
{
    if (lib_strcmp(args, "before") == 0 || args[0] == '\0') {
        if (kp_read_selinux_mode() == KP_SELINUX_MODE_AVC) {
            log_boot("avc_mode: enabled by config\n");
            return avc_mode_enable();
        }
    }
    return 0;
}

int bypass_selinux()
{
    unsigned long avc_denied_addr = patch_config->avc_denied;
    if (avc_denied_addr) {
        hook_err_t err = hook((void *)avc_denied_addr, (void *)avc_denied_replace, (void **)&avc_denied_backup);
        if (err != HOOK_NO_ERR) {
            log_boot("hook avc_denied_addr: %llx, error: %d\n", avc_denied_addr, err);
        }
    }

    unsigned long slow_avc_audit_addr = patch_config->slow_avc_audit;
    if (slow_avc_audit_addr) {
        hook_err_t err =
            hook((void *)slow_avc_audit_addr, (void *)slow_avc_audit_replace, (void **)&slow_avc_audit_backup);
        if (err != HOOK_NO_ERR) {
            log_boot("hook slow_avc_audit: %llx, error: %d\n", slow_avc_audit_addr, err);
        }
    }

    return 0;
}
