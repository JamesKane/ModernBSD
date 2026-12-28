/* SPDX-License-Identifier: BSD-2-Clause */
/* Copyright (c) 2026, James R Kane */
/*
 * Why assembly: RISC-V S-mode trap entry vector with U-mode sscratch/tp/sp
 * swapping, bit-14 kernel stack overflow check, trapframe save/restore, and
 * user-mode entry via sret.
 */

#include <arch/percpu.h>

.section .text.trap, "ax", @progbits
.balign 4
.globl riscv_trap_vector
.type riscv_trap_vector, @function
riscv_trap_vector:
    /* Swap tp with sscratch:
     *   From S-mode: sscratch == 0 -> tp becomes 0, swap back.
     *   From U-mode: sscratch == mb_percpu_t* -> tp becomes percpu, sscratch holds user tp! */
    csrrw tp, sscratch, tp
    bnez tp, .Lfrom_user

    /* Came from S-mode: restore kernel tp and keep sscratch == 0. */
    csrrw tp, sscratch, tp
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
    j .Lsave_common_kern
1:
    addi sp, sp, -288
    addi t0, sp, 288
    sd t0, 8(sp)
.Lsave_common_kern:
    sd tp, 24(sp)
    ld t0, MB_PERCPU_SCRATCH0(tp)
    sd t0, 32(sp)
    j .Lsave_rest

.Lfrom_user:
    /* tp = mb_percpu_t*, sscratch = user tp, sp = user sp. */
    sd sp, MB_PERCPU_SCRATCH0(tp)
    sd t0, MB_PERCPU_SCRATCH1(tp)
    ld sp, MB_PERCPU_KSTACK_TOP(tp)
    addi sp, sp, -288
    ld t0, MB_PERCPU_SCRATCH0(tp)
    sd t0, 8(sp)                     /* save user sp */
    csrrw t0, sscratch, zero         /* read user tp and reset sscratch = 0 for S-mode */
    sd t0, 24(sp)                    /* save user tp */
    ld t0, MB_PERCPU_SCRATCH1(tp)
    sd t0, 32(sp)                    /* save user t0 */

.Lsave_rest:
    sd ra, 0(sp)
    sd gp, 16(sp)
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
    csrci sstatus, 2

riscv_trap_return:
    ld t0, 248(sp)
    ld t1, 256(sp)
    csrw sepc, t0
    csrw sstatus, t1
    ld ra, 0(sp)
    ld gp, 16(sp)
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

    /* Check SSTATUS.SPP (bit 8): 0 => returning to U-mode, 1 => returning to S-mode. */
    andi t0, t1, 256
    bnez t0, .Lret_kern

    /* Returning to U-mode: park current hart's percpu in sscratch, restore user tp & sp! */
    csrw sscratch, tp
    ld tp, 24(sp)
    ld t0, 32(sp)
    ld t1, 40(sp)
    ld sp, 8(sp)
    sret

.Lret_kern:
    /* Returning to S-mode: keep current hart's tp (thread may have migrated). */
    ld t0, 32(sp)
    ld t1, 40(sp)
    addi sp, sp, 288
    sret

99:
    csrci sstatus, 2
    wfi
    j 99b
.size riscv_trap_vector, . - riscv_trap_vector

/* [[noreturn]] void arch_user_enter(const mb_trapframe_t *tf [a0]); */
.globl arch_user_enter
.type arch_user_enter, @function
arch_user_enter:
    csrci sstatus, 2
    ld sp, MB_PERCPU_KSTACK_TOP(tp)
    addi sp, sp, -288
    /* Copy backwards (memmove-safe when tf lives on this thread's kernel stack <= sp). */
    addi a0, a0, 288
    addi t0, sp, 288
    li t1, 36                        /* 36 * 8 = 288 bytes */
1:
    addi a0, a0, -8
    addi t0, t0, -8
    ld t2, 0(a0)
    sd t2, 0(t0)
    addi t1, t1, -1
    bnez t1, 1b
    j riscv_trap_return
.size arch_user_enter, . - arch_user_enter
