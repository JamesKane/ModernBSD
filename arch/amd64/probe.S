/* SPDX-License-Identifier: BSD-2-Clause */
/* Copyright (c) 2026, James R Kane */
/*
 * Why assembly: fault-recovering memory probe requires exact instruction PC
 * recorded in the .fixups linker section for trap-time recovery.
 */

.section .text.probe, "ax", @progbits
.globl arch_probe_read64
.type arch_probe_read64, @function
arch_probe_read64:
.Lprobe_load:
    movq (%rdi), %rax
    movq %rax, (%rsi)
    movl $1, %eax
    ret
.Lprobe_fail:
    xorl %eax, %eax
    ret
.size arch_probe_read64, . - arch_probe_read64

.section .fixups, "a", @progbits
.balign 8
    .quad .Lprobe_load
    .quad .Lprobe_fail
