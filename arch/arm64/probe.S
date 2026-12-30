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
    cmp x2, #16
    b.lo .Lcopy_tail_chk
.Lcopy16_loop:
.Lcopy16_ld:
    ldp x3, x4, [x1], #16
.Lcopy16_st:
    stp x3, x4, [x0], #16
    sub x2, x2, #16
    cmp x2, #16
    b.hs .Lcopy16_loop
.Lcopy_tail_chk:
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

/* int arch_cas32_raw(uint32_t *uptr [x0], uint32_t *expected [x1], uint32_t desired [w2]); */
.globl arch_cas32_raw
.type arch_cas32_raw, %function
arch_cas32_raw:
    ldr w3, [x1]
.Lcas32_loop:
.Lcas32_ld:
    ldaxr w4, [x0]
    cmp w4, w3
    b.ne .Lcas32_mismatch
.Lcas32_st:
    stlxr w5, w2, [x0]
    cbnz w5, .Lcas32_loop
    mov w0, #0
    ret
.Lcas32_mismatch:
    clrex
    str w4, [x1]
    mov w0, #1
    ret
.Lcas32_fail:
    clrex
    mov w0, #-1
    ret
.size arch_cas32_raw, . - arch_cas32_raw

.section .fixups, "a", %progbits
.balign 8
    .quad .Lprobe_load
    .quad .Lprobe_fail
    .quad .Lcopy16_ld
    .quad .Lcopy_fail
    .quad .Lcopy16_st
    .quad .Lcopy_fail
    .quad .Lcopy_ld
    .quad .Lcopy_fail
    .quad .Lcopy_st
    .quad .Lcopy_fail
    .quad .Lcas32_ld
    .quad .Lcas32_fail
    .quad .Lcas32_st
    .quad .Lcas32_fail
