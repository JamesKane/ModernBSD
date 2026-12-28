/* SPDX-License-Identifier: BSD-2-Clause */
/* Copyright (c) 2026, James R Kane */
/*
 * Why assembly: fault-recovering memory probe requires exact load PC recorded
 * in the .fixups linker section for trap-time recovery.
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

.section .fixups, "a", @progbits
.balign 8
    .quad .Lprobe_load
    .quad .Lprobe_fail
