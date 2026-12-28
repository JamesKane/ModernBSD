/* SPDX-License-Identifier: BSD-2-Clause */
/* Copyright (c) 2026, James R Kane */
/*
 * Why assembly: kernel ELF entry symbol (_start) called directly by FreeBSD's
 * loader.efi on amd64 in long mode at linked KERNBASE + 2 MiB; must mask
 * interrupts, reconstruct 64-bit metadata/kernend addresses from 32-bit stack
 * arguments, read physical load base from loader's CR3, export kernphys, set
 * up our own boot stack, and enter C23 kernel_main.
 */

.set KERNBASE, 0xffffffff80000000

.section .text.boot, "ax", @progbits
.globl _start
.type _start, @function
_start:
    cli
    cld
    /* loader.efi passes 32-bit offsets from KERNBASE at 4(%rsp) and 8(%rsp). */
    movl 4(%rsp), %edi
    movl 8(%rsp), %esi
    movq $KERNBASE, %rax
    addq %rax, %rdi
    addq %rax, %rsi

    /* Walk loader's identity-mapped page tables to find physical base of KERNBASE + 2 MiB. */
    movabsq $0x000ffffffffff000, %rcx
    movq %cr3, %rdx
    andq %rcx, %rdx
    movq 511 * 8(%rdx), %rdx
    andq %rcx, %rdx
    movq 510 * 8(%rdx), %rdx
    andq %rcx, %rdx
    movq 1 * 8(%rdx), %rdx
    andq %rcx, %rdx
    andq $-0x200000, %rdx

    leaq boot_stack_top - 16(%rip), %rsp
    xorl %ebp, %ebp
    call kernel_main
1:
    cli
    hlt
    jmp 1b
.size _start, . - _start

/* Exported so loader.efi keeps the kernel at its chosen 2 MiB-aligned physical address. */
.section .data.kernphys, "awR", @progbits
.globl kernphys
.type kernphys, @object
.size kernphys, 8
.balign 8
kernphys:
    .quad 0

.section .bss.boot, "aw", @nobits
.balign 32768
.skip 16384
boot_stack_bottom:
.skip 16384
boot_stack_top:
