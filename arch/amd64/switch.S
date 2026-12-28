/* SPDX-License-Identifier: BSD-2-Clause */
/* Copyright (c) 2026, James R Kane */
/*
 * Why assembly: kernel context switch, initial thread trampoline, and CR3
 * table switch must directly manipulate callee-saved registers, RSP, and CR3.
 */

.section .text.switch, "ax", @progbits
.globl arch_context_switch
.type arch_context_switch, @function
arch_context_switch:
    pushq %rbp
    pushq %rbx
    pushq %r12
    pushq %r13
    pushq %r14
    pushq %r15
    movq %rsp, (%rdi)
    movq %rsi, %rsp
    popq %r15
    popq %r14
    popq %r13
    popq %r12
    popq %rbx
    popq %rbp
    movq %rdx, %rax
    ret
.size arch_context_switch, . - arch_context_switch

.type amd64_thread_trampoline, @function
amd64_thread_trampoline:
    /* arch_context_switch returns left_thread in %rax; r12=entry, r13=arg. */
    movq %rax, %rdi
    movq %r13, %rsi
    xorl %ebp, %ebp
    call *%r12
1:
    cli
    hlt
    jmp 1b
.size amd64_thread_trampoline, . - amd64_thread_trampoline

.globl arch_thread_prepare
.type arch_thread_prepare, @function
arch_thread_prepare:
    /* %rdi = stack_top, %rsi = entry, %rdx = arg */
    andq $-16, %rdi
    subq $64, %rdi
    leaq amd64_thread_trampoline(%rip), %rax
    movq %rax, 48(%rdi)     /* return RIP for arch_context_switch's ret */
    movq $0, 40(%rdi)       /* rbp */
    movq $0, 32(%rdi)       /* rbx */
    movq %rsi, 24(%rdi)     /* r12 = entry */
    movq %rdx, 16(%rdi)     /* r13 = arg */
    movq $0, 8(%rdi)        /* r14 */
    movq $0, 0(%rdi)        /* r15 */
    movq %rdi, %rax
    ret
.size arch_thread_prepare, . - arch_thread_prepare

.globl arch_table_switch
.type arch_table_switch, @function
arch_table_switch:
    movq %rdi, %cr3
    ret
.size arch_table_switch, . - arch_table_switch

.globl arch_fpu_save
.type arch_fpu_save, @function
arch_fpu_save:
    movq %cr0, %rax
    andq $~((1 << 2) | (1 << 3)), %rax
    orq $(1 << 1), %rax
    movq %rax, %cr0
    movq %cr4, %rax
    orq $((1 << 9) | (1 << 10)), %rax
    movq %rax, %cr4
    fxsave64 (%rdi)
    ret
.size arch_fpu_save, . - arch_fpu_save

.globl arch_fpu_restore
.type arch_fpu_restore, @function
arch_fpu_restore:
    movq %cr0, %rax
    andq $~((1 << 2) | (1 << 3)), %rax
    orq $(1 << 1), %rax
    movq %rax, %cr0
    movq %cr4, %rax
    orq $((1 << 9) | (1 << 10)), %rax
    movq %rax, %cr4
    fxrstor64 (%rdi)
    ret
.size arch_fpu_restore, . - arch_fpu_restore
