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
.Lcopy_loop:
.Lcopy_ld:
    lbu t0, 0(a1)
.Lcopy_st:
    sb t0, 0(a0)
    addi a1, a1, 1
    addi a0, a0, 1
    addi a2, a2, -1
    bnez a2, .Lcopy_loop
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

.section .fixups, "a", @progbits
.balign 8
    .quad .Lprobe_load
    .quad .Lprobe_fail
    .quad .Lcopy_ld
    .quad .Lcopy_fail
    .quad .Lcopy_st
    .quad .Lcopy_fail
