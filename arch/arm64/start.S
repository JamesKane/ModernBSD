/* SPDX-License-Identifier: BSD-2-Clause */
/* Copyright (c) 2026, James R Kane */
/*
 * Why assembly: kernel ELF entry symbol (_start) called directly by FreeBSD's
 * loader.efi on arm64; must mask interrupts, establish a known-good stack, and
 * transfer control to C23 kernel_main.
 */

.section .text.boot, "ax", @progbits
.global _start
.type _start, @function
_start:
    msr daifset, #0xf
    adrp x1, boot_stack_top
    add x1, x1, :lo12:boot_stack_top
    mov sp, x1
    bl kernel_main
1:
    wfe
    b 1b
.size _start, . - _start

.section .bss.boot, "aw", @nobits
.align 16
boot_stack:
    .space 16384
boot_stack_top:
