/* SPDX-License-Identifier: GPL-2.0-or-later */

.section .entry.text, "ax"

/* ---------------------------------------------------------------- entry --- */
/* Entered from the relay placed at start_kernel's first instruction through a
 * normal `call`.  The kernel expects every GPR and RFLAGS to survive and the
 * stack to balance, so save the full register file.  No red zone is used: the
 * kernel may be on an interrupt stack. */
.globl kpimg_x86_entry
.type kpimg_x86_entry, @function
kpimg_x86_entry:
    pushfq
    cld
    pushq %rax
    pushq %rbx
    pushq %rcx
    pushq %rdx
    pushq %rsi
    pushq %rdi
    pushq %rbp
    pushq %r8
    pushq %r9
    pushq %r10
    pushq %r11
    pushq %r12
    pushq %r13
    pushq %r14
    pushq %r15

    movq %rsp, %rbp
    andq $-16, %rsp

    /* Marker: an early hang stays attributable to the payload. */
    movw $0x3f8, %dx
    movb $'K', %al
    outb %al, %dx
    movb $'P', %al
    outb %al, %dx

    call kpimg_x86_start

    movq %rbp, %rsp
    popq %r15
    popq %r14
    popq %r13
    popq %r12
    popq %r11
    popq %r10
    popq %r9
    popq %r8
    popq %rbp
    popq %rdi
    popq %rsi
    popq %rdx
    popq %rcx
    popq %rbx
    popq %rax
    popfq
    ret
.size kpimg_x86_entry, .-kpimg_x86_entry

/* --------------------------------------------------------------- phase 2 --- */
/* Entered by the jump written over rest_init's leading five-byte NOP, i.e. after
 * mm_init, cgroup_init and sched_init.  All registers are saved because
 * rest_init's caller still relies on them, and control resumes at rest_init+5
 * when the runtime has moved itself. */
.globl kpimg_x86_phase2_entry
.type kpimg_x86_phase2_entry, @function
kpimg_x86_phase2_entry:
    pushfq
    cld
    pushq %rax
    pushq %rbx
    pushq %rcx
    pushq %rdx
    pushq %rsi
    pushq %rdi
    pushq %rbp
    pushq %r8
    pushq %r9
    pushq %r10
    pushq %r11
    pushq %r12
    pushq %r13
    pushq %r14
    pushq %r15

    movq %rsp, %rbp
    andq $-16, %rsp

    call kpimg_x86_phase2

    movq %rbp, %rsp
    popq %r15
    popq %r14
    popq %r13
    popq %r12
    popq %r11
    popq %r10
    popq %r9
    popq %r8
    popq %rbp
    popq %rdi
    popq %rsi
    popq %rdx
    popq %rcx
    popq %rbx
    popq %rax
    popfq

    jmp *kp_phase2_resume(%rip)
.size kpimg_x86_phase2_entry, .-kpimg_x86_phase2_entry

/* Scratch range for the hotpatch self test: 16 bytes of int3 inside the
 * payload's own text.  Nothing jumps here, so patching it is inert — but it is
 * real kernel text, mapped the same way as a hook site, which is what makes it a
 * meaningful target for the store. */
.globl kp_patch_selftest_area
.type kp_patch_selftest_area, @object
kp_patch_selftest_area:
    .fill 16, 1, 0xcc
.size kp_patch_selftest_area, 16

/* Link-time (i.e. offset-in-blob) value of any blob symbol.
 *
 * A C reference to a blob symbol produces either a folded constant (the image
 * base is 0) or a signed 32-bit immediate, and neither survives relocation: the
 * blob is linked at 0 but loaded wherever the injector put it.  The linker
 * resolves the immediate here to the link-time address, which *is* the offset
 * within the payload, so callers just add the load base. */
.macro kp_blob_offset name, target
.globl \name
.type \name, @function
\name:
    movl $\target, %eax
    ret
.size \name, .-\name
.endm

kp_blob_offset kp_x86_off_here, kp_x86_here
kp_blob_offset kp_x86_off_hook_pool, kp_x86_hook_pool
kp_blob_offset kp_x86_off_bss_end, _kp_bss_end
kp_blob_offset kp_x86_off_supercall, kp_x86_supercall
kp_blob_offset kp_x86_off_phase2, kpimg_x86_phase2_entry
kp_blob_offset kp_x86_off_patch_area, kp_patch_selftest_area
kp_blob_offset kp_x86_off_reinit, kpimg_x86_reinit
kp_blob_offset kp_x86_off_transit0, _x86_transit0
kp_blob_offset kp_x86_off_transit4, _x86_transit4
kp_blob_offset kp_x86_off_transit8, _x86_transit8
kp_blob_offset kp_x86_off_transit12, _x86_transit12

/* Returns its own runtime address.  A `lea sym(%rip)` in hand-written assembly
 * cannot be constant-folded and stays base-invariant, so this is the reliable way
 * to learn the load address.  `call` uses a rel32 displacement and is therefore
 * base-invariant as well. */
.globl kp_x86_here
.type kp_x86_here, @function
kp_x86_here:
    leaq kp_x86_here(%rip), %rax
    ret
.size kp_x86_here, .-kp_x86_here

.section .note.GNU-stack, "", @progbits
