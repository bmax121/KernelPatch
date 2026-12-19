/* SPDX-License-Identifier: GPL-2.0-or-later */
/* 
 * Copyright (C) 2023 bmax121. All Rights Reserved.
 */

#ifndef _KP_ACCCTL_H_
#define _KP_ACCCTL_H_

#include <ktypes.h>
#include <linux/cred.h>
#include <linux/spinlock.h>
#include <linux/sched.h>
#include <uapi/scdefs.h>
#include <pgtable.h>
#include <taskext.h>
#include <asm/current.h>

extern char all_allow_sctx[SUPERCALL_SCONTEXT_LEN];
extern uint32_t all_allow_sid;

int set_all_allow_sctx(const char *sctx);
int commit_kernel_su();
int commit_common_su(uid_t to_uid, const char *sctx);
int commit_su(uid_t uid, const char *sctx);
int task_su(pid_t pid, uid_t to_uid, const char *sctx);

#define KP_AP_CONFIG_FILE "/data/adb/ap/config"
#define KP_AVC_MODE_FILE "/data/adb/ap/avc_mode"

enum kp_selinux_mode {
    KP_SELINUX_MODE_MAGISKPOLICY = 0,
    KP_SELINUX_MODE_HIDE = 1,
    KP_SELINUX_MODE_AVC = 2,
};

enum kp_selinux_mode kp_read_selinux_mode(void);

bool avc_mode_is_enabled(void);
int avc_mode_enable(void);
int avc_mode_disable(void);
long avc_mode_control(int state);
int avc_mode_post_fs_data(const char *args);

/**
 * @brief Whether to make the current task bypass all selinux permission checks.
 * 
 * @param task 
 * @param val 
 */
static inline void set_priv_sel_allow(struct task_struct *task, bool val)
{
    struct task_ext *ext = kf_task_ext_ensure(task);
    if (!ext) return;
    ext->priv_sel_allow = val;
    dsb(ish);
}

#endif