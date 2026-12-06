/* SPDX-License-Identifier: GPL-2.0-or-later */

#include "x86_insn.h"

/* Packed per-opcode table, 256 entries indexed by the primary opcode byte:
 *   OP_VALID: valid 1-byte opcode in 64-bit mode
 *   OP_MODRM: a ModRM byte follows
 *   low nibble: default trailing immediate width in bytes (refined after
 *               reading ModRM for group opcodes and 0x66/REX/0x67 overrides).
 *
 * The decoder never needs to interpret operands, only to measure them, so every
 * unsupported encoding is rejected explicitly.
 */

#define OP_VALID 0x40
#define OP_MODRM 0x80
#define OP_IMM_MASK 0x0f
#define OP_NM(imm) (OP_VALID | (imm))
#define OP_MRM(imm) (OP_VALID | OP_MODRM | (imm))

static const uint8_t op1_info[256] = {
    [0x00 ... 0x03] = OP_MRM(0), [0x04] = OP_NM(1), [0x05] = OP_NM(4),
    [0x08 ... 0x0b] = OP_MRM(0), [0x0c] = OP_NM(1), [0x0d] = OP_NM(4),
    [0x10 ... 0x13] = OP_MRM(0), [0x14] = OP_NM(1), [0x15] = OP_NM(4),
    [0x18 ... 0x1b] = OP_MRM(0), [0x1c] = OP_NM(1), [0x1d] = OP_NM(4),
    [0x20 ... 0x23] = OP_MRM(0), [0x24] = OP_NM(1), [0x25] = OP_NM(4),
    [0x28 ... 0x2b] = OP_MRM(0), [0x2c] = OP_NM(1), [0x2d] = OP_NM(4),
    [0x30 ... 0x33] = OP_MRM(0), [0x34] = OP_NM(1), [0x35] = OP_NM(4),
    [0x38 ... 0x3b] = OP_MRM(0), [0x3c] = OP_NM(1), [0x3d] = OP_NM(4),
    [0x50 ... 0x5f] = OP_NM(0),
    [0x63] = OP_MRM(0),
    [0x68] = OP_NM(4), [0x69] = OP_MRM(4), [0x6a] = OP_NM(1), [0x6b] = OP_MRM(1),
    [0x6c ... 0x6f] = OP_NM(0),
    [0x80] = OP_MRM(1), [0x81] = OP_MRM(4), [0x83] = OP_MRM(1), [0x84 ... 0x8f] = OP_MRM(0),
    [0x90 ... 0x99] = OP_NM(0), [0x9b ... 0x9f] = OP_NM(0),
    [0xa0 ... 0xa3] = OP_NM(8),
    [0xa4 ... 0xa7] = OP_NM(0), [0xa8] = OP_NM(1), [0xa9] = OP_NM(4), [0xaa ... 0xaf] = OP_NM(0),
    [0xb0 ... 0xb7] = OP_NM(1), [0xb8 ... 0xbf] = OP_NM(4),
    [0xc0 ... 0xc1] = OP_MRM(1), [0xc2] = OP_NM(2), [0xc3] = OP_NM(0),
    [0xc6] = OP_MRM(1), [0xc7] = OP_MRM(4), [0xc8] = OP_NM(3), [0xc9] = OP_NM(0),
    [0xca] = OP_NM(2), [0xcb ... 0xcc] = OP_NM(0), [0xcd] = OP_NM(1), [0xce ... 0xcf] = OP_NM(0),
    [0xd0 ... 0xd3] = OP_MRM(0), [0xd7] = OP_NM(0), [0xd8 ... 0xdf] = OP_MRM(0),
    [0xe4 ... 0xe7] = OP_NM(1), [0xec ... 0xef] = OP_NM(0),
    [0xf1] = OP_NM(0), [0xf4 ... 0xf5] = OP_NM(0),
    [0xf6] = OP_MRM(1), [0xf7] = OP_MRM(4), [0xf8 ... 0xfd] = OP_NM(0),
    [0xfe ... 0xff] = OP_MRM(0),
};

/* 0F xx: -1 means "reject" (three-byte escapes and invalid opcodes),
 * 0 means no ModRM, 1 means ModRM follows. */
static int map2_modrm(uint8_t op)
{
    switch (op) {
    case 0x05: /* syscall */
    case 0x06: case 0x07: case 0x08: case 0x09:
    case 0x0b: /* ud2 */
    case 0x0e:
    case 0x30: case 0x31: case 0x32: case 0x33: case 0x34: case 0x35: case 0x37:
    case 0x77: /* emms */
    case 0xa0: case 0xa1: /* push/pop fs */
    case 0xa2: /* cpuid */
    case 0xa8: case 0xa9: /* push/pop gs */
    case 0xaa: /* rsm */
    case 0xc8 ... 0xcf: /* bswap */
        return 0;
    case 0x04:
    case 0x0a: case 0x0c: case 0x0f:
    case 0x24 ... 0x27:
    case 0x36: case 0x38 ... 0x3f:
    case 0x7a ... 0x7b:
    case 0xa6 ... 0xa7:
        return -1;
    default:
        return 1;
    }
}

static int map2_imm(uint8_t op)
{
    switch (op) {
    case 0x70: case 0x71: case 0x72: case 0x73: /* pshufw/psrlw style, imm8 */
    case 0xa4: case 0xac: case 0xba: /* shld/shrd/bt imm8 */
    case 0xc2: /* cmpps imm8 */
    case 0xc4: /* pinsrw imm8 */
    case 0xc5: /* pextrw imm8 */
    case 0xc6: /* shufps imm8 */
        return 1;
    default:
        return 0;
    }
}

/* Length of ModRM + SIB + displacement.  Sets *rip_off to the displacement
 * offset when the operand is RIP-relative. */
static int decode_modrm(const uint8_t *code, int pos, int *rip_off)
{
    uint8_t modrm = code[pos];
    int len = 1;
    int mod = modrm >> 6;
    int rm = modrm & 7;

    *rip_off = -1;
    if (mod == 3) return len;

    if (rm == 4) {
        uint8_t sib = code[pos + 1];
        len++;
        if (mod == 0 && (sib & 7) == 5) {
            len += 4;
        } else if (mod == 1) {
            len += 1;
        } else if (mod == 2) {
            len += 4;
        }
        return len;
    }
    if (mod == 0 && rm == 5) {
        *rip_off = pos + 1;
        return len + 4;
    }
    if (mod == 1) return len + 1;
    if (mod == 2) return len + 4;
    return len;
}

int x86_insn_decode(const uint8_t *code, x86_insn_t *out)
{
    int i = 0;
    int opsize = 4;
    int addrsize = 8;
    int rex = 0;
    uint8_t op;
    int rip_off = -1;

    out->op_off = 0;
    out->rel = X86_REL_NONE;
    out->rel_off = 0;
    out->rip = 0;
    out->rip_off = 0;

    /* Legacy prefixes: 0x66 flips operand size, 0x67 flips address size,
     * everything else is length-neutral except that REX must come last. */
    for (;;) {
        uint8_t p = code[i];
        if (p == 0x66) {
            opsize = 2;
            i++;
        } else if (p == 0x67) {
            addrsize = 4;
            i++;
        } else if (p == 0xf0 || p == 0xf2 || p == 0xf3 || p == 0x2e || p == 0x36 || p == 0x3e || p == 0x26 ||
                   p == 0x64 || p == 0x65) {
            i++;
        } else {
            break;
        }
        if (i > 13) return -1; /* beyond the architectural limit */
    }

    if ((code[i] & 0xf0) == 0x40) {
        rex = code[i];
        i++;
    }
    if (rex & 8) opsize = 8;

    out->op_off = i;
    op = code[i++];

    /* ---- 0F map ---- */
    if (op == 0x0f) {
        uint8_t op2 = code[i++];
        int has = map2_modrm(op2);

        if (has < 0) return -1;
        if (!has) {
            if (i > 15) return -1;
            out->len = i;
            return 0;
        }
        /* 0F 8x: jcc rel32 (reject 16-bit rel16 forms) */
        if (op2 >= 0x80 && op2 <= 0x8f) {
            if (opsize == 2 || i + 4 > 15) return -1;
            out->len = i + 4;
            out->rel = X86_REL_32;
            out->rel_off = i;
            return 0;
        }
        i += decode_modrm(code, i, &rip_off);
        i += map2_imm(op2);
        if (i > 15) return -1;
        out->len = i;
        out->rip = rip_off >= 0;
        out->rip_off = rip_off >= 0 ? rip_off : 0;
        return 0;
    }

    /* ---- branch family ---- */
    if ((op >= 0x70 && op <= 0x7f) || (op >= 0xe0 && op <= 0xe3) || op == 0xeb) {
        if (i + 1 > 15) return -1;
        out->len = i + 1;
        out->rel = X86_REL_8;
        out->rel_off = i;
        return 0;
    }
    if (op == 0xe8 || op == 0xe9) {
        if (opsize == 2 || i + 4 > 15) return -1;
        out->len = i + 4;
        out->rel = X86_REL_32;
        out->rel_off = i;
        return 0;
    }

    /* ---- no-ModRM & ModRM forms ---- */
    uint8_t info = op1_info[op];
    if (!(info & OP_VALID)) return -1;
    int imm = info & OP_IMM_MASK;
    if (!(info & OP_MODRM)) {
        if (op >= 0xa0 && op <= 0xa3) {
            imm = addrsize;
        } else if (op >= 0xb8 && op <= 0xbf) {
            imm = opsize == 8 ? 8 : (opsize == 2 ? 2 : 4);
        } else if (opsize == 2 && (op == 0x68 || op == 0xa9 || (op >= 0x04 && op <= 0x3d))) {
            imm = 2;
        }
        if (i + imm > 15) return -1;
        out->len = i + imm;
        return 0;
    }

    {
        uint8_t modrm = code[i];
        uint8_t reg = (modrm >> 3) & 7;

        i += decode_modrm(code, i, &rip_off);

        /* Group opcodes: the immediate width depends on the extension. */
        if (op == 0x81 || op == 0xc7 || op == 0x69) imm = opsize == 2 ? 2 : 4;
        if (op == 0xf6 && (reg == 0 || reg == 1)) imm = 1;
        if (op == 0xf7 && (reg == 0 || reg == 1)) imm = opsize == 2 ? 2 : 4;

        if (i + imm > 15) return -1;
        out->len = i + imm;
        out->rip = rip_off >= 0;
        out->rip_off = rip_off >= 0 ? rip_off : 0;
        return 0;
    }
}
