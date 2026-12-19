/* SPDX-License-Identifier: GPL-2.0-or-later */
#ifndef _KP_AVC_COMPAT_H_
#define _KP_AVC_COMPAT_H_

#include <stdint.h>

/* Three ARM64 avc_denied ABIs are in use:
 *   state, ssid, tsid, tclass, requested, driver, xperm, flags, avd
 *   ssid, tsid, tclass, requested, driver, xperm, flags, avd
 *   ssid, tsid, tclass, requested, driver, base_perm, xperm, flags, avd
 * The state-less form alone no longer identifies the eight-argument ABI.
 * In that ABI arg7 is a kernel pointer; in both nine-argument forms it is
 * an unsigned 32-bit flags value. Never interpret that flags value as avd.
 */
static inline void *kp_avc_denied_avd(void *arg0, void *arg7, void *arg8)
{
    if ((uintptr_t)arg0 <= 0xffffffffUL && (uintptr_t)arg7 >= 0xffff000000000000UL)
        return arg7;
    return arg8;
}

static inline void kp_avc_denied_args(void *arg0, void *arg1, void *arg2, void *arg3, void *arg4,
                                      void *arg6, void *arg7,
                                      uint32_t *ssid, uint32_t *tsid, uint16_t *tclass,
                                      uint32_t *requested, uint32_t *flags)
{
    if ((uintptr_t)arg0 <= 0xffffffffUL) {
        *ssid = (uint32_t)(uintptr_t)arg0;
        *tsid = (uint32_t)(uintptr_t)arg1;
        *tclass = (uint16_t)(uintptr_t)arg2;
        *requested = (uint32_t)(uintptr_t)arg3;
        if ((uintptr_t)arg7 >= 0xffff000000000000UL) {
            *flags = (uint32_t)(uintptr_t)arg6;
        } else {
            *flags = (uint32_t)(uintptr_t)arg7;
        }
    } else {
        *ssid = (uint32_t)(uintptr_t)arg1;
        *tsid = (uint32_t)(uintptr_t)arg2;
        *tclass = (uint16_t)(uintptr_t)arg3;
        *requested = (uint32_t)(uintptr_t)arg4;
        *flags = (uint32_t)(uintptr_t)arg7;
    }
}

/* Two ARM64 avc_has_perm_noaudit ABIs:
 *   < 4.18 and >= 6.4 (6 args): ssid, tsid, tclass, requested, flags, avd
 *   4.18 .. 6.3       (7 args): state, ssid, tsid, tclass, requested, flags, avd
 * In the 7-arg form, arg0 is &selinux_state (> 0xffffffffUL) and avd is arg6.
 * In the 6-arg form, arg0 is u32 ssid (<= 0xffffffffUL) and avd is arg5.
 */
static inline uint32_t kp_avc_noaudit_ssid(void *arg0, void *arg1)
{
    if ((uintptr_t)arg0 <= 0xffffffffUL)
        return (uint32_t)(uintptr_t)arg0;
    return (uint32_t)(uintptr_t)arg1;
}

static inline void *kp_avc_noaudit_avd(void *arg0, void *arg5, void *arg6)
{
    if ((uintptr_t)arg0 <= 0xffffffffUL)
        return arg5;
    return arg6;
}

#endif
