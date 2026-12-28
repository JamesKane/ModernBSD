/* SPDX-License-Identifier: BSD-2-Clause */
/* Copyright (c) 2026, James R Kane */
/*
 * Why assembly: kernel ELF entry symbol (_start) called directly by FreeBSD's
 * loader.efi on amd64; must disable interrupts, establish a known-good stack,
 * export kernphys for loader.efi relocation handling, and jump into C23.
 */

.section .text.boot, "ax", @progbits
.global _start
.type _start, @function
_start:
    cli
    movl 4(%rsp), %edi
    leaq boot_stack_top(%rip), %rsp
    andq $-16, %rsp
    call kernel_main
1:
    hlt
    jmp 1b
.size _start, . - _start

.section .bss.boot, "aw", @nobits
.align 16
.global kernphys
kernphys:
    .quad 0
.align 16
boot_stack:
    .space 16384
boot_stack_top:
