/* SPDX-License-Identifier: BSD-2-Clause */
/* Copyright (c) 2026, James R Kane */
/*
 * Why assembly: fault-recovering memory probe and user copyin/copyout require
 * exact instruction PCs recorded in the .fixups linker section for trap-time recovery.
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

/* bool arch_copy_raw(void *dst [%rdi], const void *src [%rsi], size_t len [%rdx]); */
.globl arch_copy_raw
.type arch_copy_raw, @function
arch_copy_raw:
    testq %rdx, %rdx
    jz .Lcopy_ok
.Lcopy_loop:
.Lcopy_ld:
    movb (%rsi), %al
.Lcopy_st:
    movb %al, (%rdi)
    incq %rsi
    incq %rdi
    decq %rdx
    jnz .Lcopy_loop
.Lcopy_ok:
    movl $1, %eax
    ret
.Lcopy_fail:
    xorl %eax, %eax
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
