/* SPDX-License-Identifier: GPL-2.0-or-later */
#include <assert.h>
#include <stdint.h>
#include "../kernel/patch/include/avc_compat.h"

_Static_assert(sizeof(uintptr_t) == 8, "These ARM64 ABI tests need a 64-bit host");

int main(void)
{
    void *state = (void *)(uintptr_t)0xffffffc080000000UL;
    void *avd = (void *)(uintptr_t)0xffffffc080012340UL;
    void *poison = (void *)(uintptr_t)0xbadUL;

    /* Legacy stateful, nine arguments. */
    assert(kp_avc_denied_avd(state, (void *)0, avd) == avd);
    assert(kp_avc_denied_avd(state, (void *)1, avd) == avd);
    /* Stateless, eight arguments: arg8 must not be consumed. */
    assert(kp_avc_denied_avd((void *)4, avd, poison) == avd);
    /* Stateless with base_perm, nine arguments: arg7 is flags. */
    assert(kp_avc_denied_avd((void *)4, (void *)0, avd) == avd);
    assert(kp_avc_denied_avd((void *)4, (void *)1, avd) == avd);
    assert(kp_avc_denied_avd((void *)0xffffffffUL, (void *)0xffffffffUL, avd) == avd);
    return 0;
}
