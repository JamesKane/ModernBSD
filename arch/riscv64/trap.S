/* SPDX-License-Identifier: BSD-2-Clause */
/* Copyright (c) 2026, James R Kane */
/*
 * Why assembly: RISC-V S-mode trap entry vector, bit-14 kernel stack overflow
 * check, trapframe save/restore preserving current hart's tp across migration.
 */

#include <arch/percpu.h>

.section .text.trap, "ax", @progbits
.balign 4
.globl riscv_trap_vector
.type riscv_trap_vector, @function
riscv_trap_vector:
    /* Save t0 into per-CPU scratch to test bit 14 of (sp - 288). */
    sd t0, MB_PERCPU_SCRATCH0(tp)
    addi t0, sp, -288
    srli t0, t0, 14
    andi t0, t0, 1
    bnez t0, 1f
    /* Bit 14 clear => kernel stack overflow! Switch to emergency stack. */
    ld t0, MB_PERCPU_ON_ESTACK(tp)
    bnez t0, 99f
    li t0, 1
    sd t0, MB_PERCPU_ON_ESTACK(tp)
    sd sp, MB_PERCPU_SCRATCH1(tp)
    ld sp, MB_PERCPU_ESTACK_TOP(tp)
    addi sp, sp, -288
    ld t0, MB_PERCPU_SCRATCH1(tp)
    sd t0, 8(sp)
    j 2f
1:
    addi sp, sp, -288
    addi t0, sp, 288
    sd t0, 8(sp)
2:
    sd ra, 0(sp)
    sd gp, 16(sp)
    sd tp, 24(sp)
    ld t0, MB_PERCPU_SCRATCH0(tp)
    sd t0, 32(sp)
    sd t1, 40(sp)
    sd t2, 48(sp)
    sd t3, 56(sp)
    sd t4, 64(sp)
    sd t5, 72(sp)
    sd t6, 80(sp)
    sd s0, 88(sp)
    sd s1, 96(sp)
    sd s2, 104(sp)
    sd s3, 112(sp)
    sd s4, 120(sp)
    sd s5, 128(sp)
    sd s6, 136(sp)
    sd s7, 144(sp)
    sd s8, 152(sp)
    sd s9, 160(sp)
    sd s10, 168(sp)
    sd s11, 176(sp)
    sd a0, 184(sp)
    sd a1, 192(sp)
    sd a2, 200(sp)
    sd a3, 208(sp)
    sd a4, 216(sp)
    sd a5, 224(sp)
    sd a6, 232(sp)
    sd a7, 240(sp)
    csrr t0, sepc
    csrr t1, sstatus
    csrr t2, stval
    csrr t3, scause
    sd t0, 248(sp)
    sd t1, 256(sp)
    sd t2, 264(sp)
    sd t3, 272(sp)

    mv a0, sp
    call arch_trap_enter

    ld t0, 248(sp)
    ld t1, 256(sp)
    csrw sepc, t0
    csrw sstatus, t1
    ld ra, 0(sp)
    ld gp, 16(sp)
    /* Do NOT restore tp on return to kernel: thread may have migrated to another hart. */
    ld t0, 32(sp)
    ld t1, 40(sp)
    ld t2, 48(sp)
    ld t3, 56(sp)
    ld t4, 64(sp)
    ld t5, 72(sp)
    ld t6, 80(sp)
    ld s0, 88(sp)
    ld s1, 96(sp)
    ld s2, 104(sp)
    ld s3, 112(sp)
    ld s4, 120(sp)
    ld s5, 128(sp)
    ld s6, 136(sp)
    ld s7, 144(sp)
    ld s8, 152(sp)
    ld s9, 160(sp)
    ld s10, 168(sp)
    ld s11, 176(sp)
    ld a0, 184(sp)
    ld a1, 192(sp)
    ld a2, 200(sp)
    ld a3, 208(sp)
    ld a4, 216(sp)
    ld a5, 224(sp)
    ld a6, 232(sp)
    ld a7, 240(sp)
    addi sp, sp, 288
    sret
99:
    csrci sstatus, 2
    wfi
    j 99b
.size riscv_trap_vector, . - riscv_trap_vector
