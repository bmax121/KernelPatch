/* SPDX-License-Identifier: GPL-2.0-or-later */
/*
 * x86-64 instruction length decoder used by the inline hook engine.
 *
 * Only what a function prologue can contain needs to be understood, but the
 * length must be exact for every instruction that is copied into the trampoline:
 * a wrong length would splice the instruction stream at a non-boundary.  Any
 * encoding the decoder does not recognise makes the hook fail with
 * HOOK_BAD_RELO instead of guessing.
 */

#ifndef _KP_X86_INSN_H_
#define _KP_X86_INSN_H_

#include <stdint.h>

#define X86_REL_NONE 0
#define X86_REL_8 1
#define X86_REL_32 2

typedef struct
{
    int len;     /* total instruction length in bytes */
    int op_off;  /* offset of the primary opcode byte (after prefixes) */
    int rel;     /* X86_REL_* when the instruction is PC-relative */
    int rel_off; /* offset of the relative displacement field */
    int rip;     /* non-zero when the instruction has a RIP-relative disp32 */
    int rip_off; /* offset of that displacement field */
} x86_insn_t;

/* Returns 0 on success, -1 when the encoding is unsupported. */
int x86_insn_decode(const uint8_t *code, x86_insn_t *out);

#endif /* _KP_X86_INSN_H_ */
