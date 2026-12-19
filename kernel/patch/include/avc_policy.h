/* SPDX-License-Identifier: GPL-2.0-or-later */
#ifndef _KP_AVC_POLICY_H_
#define _KP_AVC_POLICY_H_

#include <ktypes.h>
#include <stdbool.h>

int kp_avc_policy_enable(void);
void kp_avc_policy_disable(void);

bool kp_avc_policy_has_rules(void);
bool kp_avc_policy_has_vtypes(void);
bool kp_avc_policy_is_vtype_ctx(const char *ctx, u32 len);

u32 kp_avc_policy_match(u32 ssid, u32 tsid, u16 tclass, bool nonblocking);
int kp_avc_security_context_to_sid_force(const char *ctx, u32 len, u32 *out_sid);
u32 kp_avc_policy_init_sid(void);
u16 kp_avc_policy_process_tclass(void);
u16 kp_avc_policy_inode_mode_to_sclass(u16 i_mode);
bool kp_avc_policy_is_trusted_enforcer(void);

long kp_avc_policy_sc(long op, long arg2, long arg3, long arg4);

#endif
