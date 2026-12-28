/* SPDX-License-Identifier: BSD-2-Clause */
/* Copyright (c) 2026, James R Kane */
/*
 * Why assembly: kernel ELF entry symbol (_start) called directly by FreeBSD's
 * loader.efi on riscv64; must disable supervisor interrupts, establish a known
 * boot stack, and call C23 kernel_main.
 */

.section .text.boot, "ax", @progbits
.global _start
.type _start, @function
_start:
    csrw sie, zero
    la sp, boot_stack_top
    call kernel_main
1:
    wfi
    j 1b
.size _start, . - _start

.section .bss.boot, "aw", @nobits
.align 16
boot_stack:
    .space 16384
boot_stack_top:
