/* SPDX-License-Identifier: BSD-2-Clause */
/* Copyright (c) 2026, James R Kane */
/*
 * Why assembly: x86-64 secondary AP startup begins in 16-bit real mode at
 * physical address 0x8000 (SIPI vector 0x08) and must transition 16->32->64
 * bit long mode before entering C23 on its assigned kernel stack.
 */

.section .rodata.ap_trampoline, "a", @progbits
.balign 16
.globl amd64_ap_trampoline_start
.globl amd64_ap_trampoline_end

/* Data mailbox sits at fixed offset 0x100 from 0x8000 (phys 0x8100):
 *   +0x00: uint32_t boot_pml4_pa  (identity + high-half PML4 < 4 GiB)
 *   +0x04: uint32_t cpu_id
 *   +0x08: uint64_t final_cr3     (final W^X kernel PML4)
 *   +0x10: uint64_t stack_top
 *   +0x18: uint64_t entry_va      (C23 ap_entry(uint32_t cpu_id))
 */
.set TRAMP_BASE, 0x8000
.set MAILBOX,    0x8100

amd64_ap_trampoline_start:
.code16
    cli
    cld
    xorw %ax, %ax
    movw %ax, %ds
    movw %ax, %es
    movw %ax, %ss

    lgdt (TRAMP_BASE + (tramp_gdtr - amd64_ap_trampoline_start))

    /* Enable Protected Mode (CR0.PE = 1). */
    movl %cr0, %eax
    orl $1, %eax
    movl %eax, %cr0
    ljmpl $0x08, $(TRAMP_BASE + (tramp_pm32 - amd64_ap_trampoline_start))

.code32
.balign 8
tramp_pm32:
    movw $0x10, %ax
    movw %ax, %ds
    movw %ax, %es
    movw %ax, %ss

    /* Enable PAE (CR4.PAE = bit 5). */
    movl %cr4, %eax
    orl $(1 << 5), %eax
    movl %eax, %cr4

    /* Load 32-bit boot PML4 physical address. */
    movl (MAILBOX + 0), %eax
    movl %eax, %cr3

    /* Enable Long Mode (LME = bit 8) + NXE (bit 11) in IA32_EFER (0xc0000080). */
    movl $0xc0000080, %ecx
    rdmsr
    orl $((1 << 8) | (1 << 11)), %eax
    wrmsr

    /* Enable Paging (CR0.PG = bit 31) and Write Protect (CR0.WP = bit 16). */
    movl %cr0, %eax
    orl $((1 << 31) | (1 << 16)), %eax
    movl %eax, %cr0

    ljmpl $0x18, $(TRAMP_BASE + (tramp_lm64 - amd64_ap_trampoline_start))

.code64
.balign 8
tramp_lm64:
    movw $0x20, %ax
    movw %ax, %ds
    movw %ax, %es
    movw %ax, %ss
    xorl %eax, %eax
    movw %ax, %fs
    movw %ax, %gs

    movl (MAILBOX + 4), %edi      /* arg0 = cpu_id */
    movq (MAILBOX + 8), %rcx      /* final_cr3 */
    movq (MAILBOX + 16), %rsp     /* kernel stack top */
    movq (MAILBOX + 24), %rax     /* entry_va */
    andq $-16, %rsp
    xorl %ebp, %ebp
    movq (MAILBOX + 32), %rdx     /* amd64_ap_high VA */
    jmp *%rdx

.balign 8
tramp_gdt:
    .quad 0x0000000000000000      /* 0x00: null */
    .quad 0x00cf9a000000ffff      /* 0x08: 32-bit code */
    .quad 0x00cf92000000ffff      /* 0x10: 32-bit data */
    .quad 0x00af9a000000ffff      /* 0x18: 64-bit code */
    .quad 0x00cf92000000ffff      /* 0x20: 64-bit data */
tramp_gdtr:
    .word (5 * 8 - 1)
    .long (TRAMP_BASE + (tramp_gdt - amd64_ap_trampoline_start))

amd64_ap_trampoline_end:

.section .text.boot, "ax", @progbits
.globl amd64_ap_high
.type amd64_ap_high, @function
amd64_ap_high:
    movq %rcx, %cr3
    call *%rax
1:
    cli
    hlt
    jmp 1b
.size amd64_ap_high, . - amd64_ap_high
