/* SPDX-License-Identifier: BSD-2-Clause */
/* Copyright (c) 2026, James R Kane */
/*
 * Why assembly: x86-64 IDT vector stubs, common trapframe save/restore, and
 * GDT/CS/TSS/IDT reload must execute exact privileged instructions without
 * compiler prologue interference.
 */

.section .text.trap, "ax", @progbits

.macro TRAP_NOERR num
.balign 16
trap_stub_\num:
    pushq $0
    pushq $\num
    jmp amd64_trap_common
.endm

.macro TRAP_ERR num
.balign 16
trap_stub_\num:
    pushq $\num
    jmp amd64_trap_common
.endm

TRAP_NOERR 0
TRAP_NOERR 1
TRAP_NOERR 2
TRAP_NOERR 3
TRAP_NOERR 4
TRAP_NOERR 5
TRAP_NOERR 6
TRAP_NOERR 7
TRAP_ERR   8
TRAP_NOERR 9
TRAP_ERR   10
TRAP_ERR   11
TRAP_ERR   12
TRAP_ERR   13
TRAP_ERR   14
TRAP_NOERR 15
TRAP_NOERR 16
TRAP_ERR   17
TRAP_NOERR 18
TRAP_NOERR 19
TRAP_NOERR 20
TRAP_ERR   21
.irp v,22,23,24,25,26,27,28,29,30,31
TRAP_NOERR \v
.endr

.altmacro
.macro GEN_IRQ_STUB n
TRAP_NOERR \n
.endm

.set irq_n, 32
.rept 224
GEN_IRQ_STUB %irq_n
.set irq_n, irq_n + 1
.endr

.balign 16
amd64_trap_common:
    pushq %rax
    pushq %rcx
    pushq %rdx
    pushq %rbx
    pushq %rbp
    pushq %rsi
    pushq %rdi
    pushq %r8
    pushq %r9
    pushq %r10
    pushq %r11
    pushq %r12
    pushq %r13
    pushq %r14
    pushq %r15
    cld
    movq %rsp, %rdi
    call arch_trap_enter
    popq %r15
    popq %r14
    popq %r13
    popq %r12
    popq %r11
    popq %r10
    popq %r9
    popq %r8
    popq %rdi
    popq %rsi
    popq %rbp
    popq %rbx
    popq %rdx
    popq %rcx
    popq %rax
    addq $16, %rsp
    iretq

.section .rodata.trap_stubs, "a", @progbits
.balign 8
.globl amd64_trap_stub_table
amd64_trap_stub_table:
.macro EMIT_STUB_PTR n
    .quad trap_stub_\n
.endm
.set tbl_n, 0
.rept 256
EMIT_STUB_PTR %tbl_n
.set tbl_n, tbl_n + 1
.endr

.section .text.trap, "ax", @progbits
/* void amd64_load_cpu_tables(const void *gdtr [%rdi], uint16_t tss_sel [%rsi],
 *                            uint64_t gs_base [%rdx]); */
.globl amd64_load_cpu_tables
.type amd64_load_cpu_tables, @function
amd64_load_cpu_tables:
    lgdt (%rdi)
    pushq $0x08
    leaq 1f(%rip), %rax
    pushq %rax
    lretq
1:
    movl $0x10, %eax
    movw %ax, %ds
    movw %ax, %es
    movw %ax, %ss
    xorl %eax, %eax
    movw %ax, %fs
    movw %ax, %gs
    ltr %si
    /* Write MSR_GS_BASE (0xc0000101) = gs_base, KERNEL_GS_BASE (0xc0000102) = 0 */
    movq %rdx, %rax
    shrq $32, %rdx
    movl $0xc0000101, %ecx
    wrmsr
    movl $0xc0000102, %ecx
    xorl %eax, %eax
    xorl %edx, %edx
    wrmsr
    ret
.size amd64_load_cpu_tables, . - amd64_load_cpu_tables

.globl amd64_lidt
.type amd64_lidt, @function
amd64_lidt:
    lidt (%rdi)
    ret
.size amd64_lidt, . - amd64_lidt
