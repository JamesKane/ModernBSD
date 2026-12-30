/* SPDX-License-Identifier: BSD-2-Clause */
/* Copyright (c) 2026, James R Kane */
/*
 * Why assembly: fault-recovering memory probe and user copyin/copyout require
 * exact load/store PCs in .fixups and SSTATUS.SUM toggle around user accesses.
 */

.section .text.probe, "ax", @progbits
.globl arch_probe_read64
.type arch_probe_read64, @function
arch_probe_read64:
.Lprobe_load:
    ld t0, 0(a0)
    sd t0, 0(a1)
    li a0, 1
    ret
.Lprobe_fail:
    li a0, 0
    ret
.size arch_probe_read64, . - arch_probe_read64

/* bool arch_copy_raw(void *dst [a0], const void *src [a1], size_t len [a2]); */
.globl arch_copy_raw
.type arch_copy_raw, @function
arch_copy_raw:
    beqz a2, .Lcopy_ok_nosum
    li t1, (1 << 18)                 /* SSTATUS.SUM */
    csrs sstatus, t1
    li t2, 8
    bltu a2, t2, .Lcopy_loop
    or t3, a0, a1
    andi t3, t3, 7
    bnez t3, .Lcopy_loop
.Lcopy8_loop:
.Lcopy8_ld:
    ld t0, 0(a1)
.Lcopy8_st:
    sd t0, 0(a0)
    addi a1, a1, 8
    addi a0, a0, 8
    addi a2, a2, -8
    bgeu a2, t2, .Lcopy8_loop
    beqz a2, .Lcopy_done
.Lcopy_loop:
.Lcopy_ld:
    lbu t0, 0(a1)
.Lcopy_st:
    sb t0, 0(a0)
    addi a1, a1, 1
    addi a0, a0, 1
    addi a2, a2, -1
    bnez a2, .Lcopy_loop
.Lcopy_done:
    csrc sstatus, t1
.Lcopy_ok_nosum:
    li a0, 1
    ret
.Lcopy_fail:
    li t1, (1 << 18)
    csrc sstatus, t1
    li a0, 0
    ret
.size arch_copy_raw, . - arch_copy_raw

/* int arch_cas32_raw(uint32_t *uptr [a0], uint32_t *expected [a1], uint32_t desired [a2]); */
.globl arch_cas32_raw
.type arch_cas32_raw, @function
arch_cas32_raw:
    lw t0, 0(a1)
    li t1, (1 << 18)                 /* SSTATUS.SUM */
    csrs sstatus, t1
.Lcas32_loop:
.Lcas32_ld:
    lr.w.aqrl t2, (a0)
    bne t2, t0, .Lcas32_mismatch
.Lcas32_st:
    sc.w.aqrl t3, a2, (a0)
    bnez t3, .Lcas32_loop
    csrc sstatus, t1
    li a0, 0
    ret
.Lcas32_mismatch:
    csrc sstatus, t1
    sw t2, 0(a1)
    li a0, 1
    ret
.Lcas32_fail:
    li t1, (1 << 18)
    csrc sstatus, t1
    li a0, -1
    ret
.size arch_cas32_raw, . - arch_cas32_raw

.section .fixups, "a", @progbits
.balign 8
    .quad .Lprobe_load
    .quad .Lprobe_fail
    .quad .Lcopy8_ld
    .quad .Lcopy_fail
    .quad .Lcopy8_st
    .quad .Lcopy_fail
    .quad .Lcopy_ld
    .quad .Lcopy_fail
    .quad .Lcopy_st
    .quad .Lcopy_fail
    .quad .Lcas32_ld
    .quad .Lcas32_fail
    .quad .Lcas32_st
    .quad .Lcas32_fail
