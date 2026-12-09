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

#endif
