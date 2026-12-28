/* SPDX-License-Identifier: BSD-2-Clause */
/* Copyright (c) 2026, James R Kane */
/*
 * Why assembly: fault-recovering memory probe and user copyin/copyout require
 * exact load/store PCs recorded in the .fixups linker section for trap-time recovery.
 */

.section .text.probe, "ax", %progbits
.globl arch_probe_read64
.type arch_probe_read64, %function
arch_probe_read64:
.Lprobe_load:
    ldr x2, [x0]
    str x2, [x1]
    mov w0, #1
    ret
.Lprobe_fail:
    mov w0, #0
    ret
.size arch_probe_read64, . - arch_probe_read64

/* bool arch_copy_raw(void *dst [x0], const void *src [x1], size_t len [x2]); */
.globl arch_copy_raw
.type arch_copy_raw, %function
arch_copy_raw:
    cbz x2, .Lcopy_ok
.Lcopy_loop:
.Lcopy_ld:
    ldrb w3, [x1], #1
.Lcopy_st:
    strb w3, [x0], #1
    subs x2, x2, #1
    b.ne .Lcopy_loop
.Lcopy_ok:
    mov w0, #1
    ret
.Lcopy_fail:
    mov w0, #0
    ret
.size arch_copy_raw, . - arch_copy_raw

.section .fixups, "a", %progbits
.balign 8
    .quad .Lprobe_load
    .quad .Lprobe_fail
    .quad .Lcopy_ld
    .quad .Lcopy_fail
    .quad .Lcopy_st
    .quad .Lcopy_fail
