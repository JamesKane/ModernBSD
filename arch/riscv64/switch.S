/* SPDX-License-Identifier: BSD-2-Clause */
/* Copyright (c) 2026, James R Kane */
/*
 * Why assembly: kernel context switch, initial thread trampoline, and Sv39
 * satp page-table switch must directly manipulate callee-saved registers and CSRs.
 */

.section .text.switch, "ax", @progbits
.globl arch_context_switch
.type arch_context_switch, @function
arch_context_switch:
    addi sp, sp, -112
    sd ra, 0(sp)
    sd s0, 8(sp)
    sd s1, 16(sp)
    sd s2, 24(sp)
    sd s3, 32(sp)
    sd s4, 40(sp)
    sd s5, 48(sp)
    sd s6, 56(sp)
    sd s7, 64(sp)
    sd s8, 72(sp)
    sd s9, 80(sp)
    sd s10, 88(sp)
    sd s11, 96(sp)
    sd sp, 0(a0)
    mv sp, a1
    ld ra, 0(sp)
    ld s0, 8(sp)
    ld s1, 16(sp)
    ld s2, 24(sp)
    ld s3, 32(sp)
    ld s4, 40(sp)
    ld s5, 48(sp)
    ld s6, 56(sp)
    ld s7, 64(sp)
    ld s8, 72(sp)
    ld s9, 80(sp)
    ld s10, 88(sp)
    ld s11, 96(sp)
    addi sp, sp, 112
    mv a0, a2
    ret
.size arch_context_switch, . - arch_context_switch

.type riscv_thread_trampoline, @function
riscv_thread_trampoline:
    /* a0 = left_thread, s0 = entry, s1 = arg */
    mv a1, s1
    mv t0, s0
    mv fp, zero
    mv ra, zero
    jalr t0
1:
    csrci sstatus, 2
    wfi
    j 1b
.size riscv_thread_trampoline, . - riscv_thread_trampoline

.globl arch_thread_prepare
.type arch_thread_prepare, @function
arch_thread_prepare:
    /* a0 = stack_top, a1 = entry, a2 = arg */
    andi a0, a0, -16
    addi a0, a0, -112
    lla t0, riscv_thread_trampoline
    sd t0, 0(a0)        /* ra = trampoline */
    sd a1, 8(a0)        /* s0 = entry */
    sd a2, 16(a0)       /* s1 = arg */
    sd zero, 24(a0)
    sd zero, 32(a0)
    sd zero, 40(a0)
    sd zero, 48(a0)
    sd zero, 56(a0)
    sd zero, 64(a0)
    sd zero, 72(a0)
    sd zero, 80(a0)
    sd zero, 88(a0)
    sd zero, 96(a0)
    ret
.size arch_thread_prepare, . - arch_thread_prepare

.globl arch_table_switch
.type arch_table_switch, @function
arch_table_switch:
    srli a0, a0, 12
    li t0, 8
    slli t0, t0, 60
    or a0, a0, t0
    sfence.vma
    csrw satp, a0
    sfence.vma
    ret
.size arch_table_switch, . - arch_table_switch
