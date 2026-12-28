/* SPDX-License-Identifier: BSD-2-Clause */
/* Copyright (c) 2026, James R Kane */
/*
 * Why assembly: kernel context switch and initial thread trampoline must save
 * and restore callee-saved registers and SP directly without compiler framing.
 */

.section .text.switch, "ax", %progbits
.globl arch_context_switch
.type arch_context_switch, %function
arch_context_switch:
    sub sp, sp, #96
    stp x19, x20, [sp, #0]
    stp x21, x22, [sp, #16]
    stp x23, x24, [sp, #32]
    stp x25, x26, [sp, #48]
    stp x27, x28, [sp, #64]
    stp x29, x30, [sp, #80]
    mov x3, sp
    str x3, [x0]
    mov sp, x1
    ldp x19, x20, [sp, #0]
    ldp x21, x22, [sp, #16]
    ldp x23, x24, [sp, #32]
    ldp x25, x26, [sp, #48]
    ldp x27, x28, [sp, #64]
    ldp x29, x30, [sp, #80]
    add sp, sp, #96
    mov x0, x2
    ret
.size arch_context_switch, . - arch_context_switch

.type arm64_thread_trampoline, %function
arm64_thread_trampoline:
    /* x0 = left_thread, x19 = entry, x20 = arg */
    mov x1, x20
    mov x29, xzr
    mov x30, xzr
    blr x19
1:
    msr daifset, #0xf
    wfi
    b 1b
.size arm64_thread_trampoline, . - arm64_thread_trampoline

.globl arch_thread_prepare
.type arch_thread_prepare, %function
arch_thread_prepare:
    /* x0 = stack_top, x1 = entry, x2 = arg */
    and x0, x0, #~15
    sub x0, x0, #96
    adr x3, arm64_thread_trampoline
    stp x1, x2, [x0, #0]        /* x19 = entry, x20 = arg */
    stp xzr, xzr, [x0, #16]
    stp xzr, xzr, [x0, #32]
    stp xzr, xzr, [x0, #48]
    stp xzr, xzr, [x0, #64]
    stp xzr, x3, [x0, #80]      /* x29 = 0, x30 = trampoline */
    ret
.size arch_thread_prepare, . - arch_thread_prepare
