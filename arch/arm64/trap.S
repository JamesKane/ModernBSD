/* SPDX-License-Identifier: BSD-2-Clause */
/* Copyright (c) 2026, James R Kane */
/*
 * Why assembly: ARM64 2 KiB-aligned exception vector table, EL0/EL1 trapframe
 * save/restore with SP_EL0 preservation and bit-14 kernel stack overflow check,
 * user-mode entry, and break-before-make TTBR1 switch.
 */

#include <arch/percpu.h>

.section .text.trap, "ax", %progbits
.balign 2048
.globl arm64_vectors
arm64_vectors:
    /* EL1t */
    .balign 128
    b arm64_sync_el1
    .balign 128
    b arm64_irq_el1
    .balign 128
    b arm64_irq_el1
    .balign 128
    b arm64_sync_el1
    /* EL1h (kernel) */
    .balign 128
    b arm64_sync_el1
    .balign 128
    b arm64_irq_el1
    .balign 128
    b arm64_irq_el1
    .balign 128
    b arm64_sync_el1
    /* EL0 64-bit (user) */
    .balign 128
    b arm64_sync_el0
    .balign 128
    b arm64_irq_el0
    .balign 128
    b arm64_irq_el0
    .balign 128
    b arm64_sync_el0
    /* EL0 32-bit */
    .balign 128
    b arm64_sync_el0
    .balign 128
    b arm64_irq_el0
    .balign 128
    b arm64_irq_el0
    .balign 128
    b arm64_sync_el0

.macro ARM64_SAVE_FRAME is_irq, from_el0
    .if \from_el0
        sub sp, sp, #288
        stp x0, x1, [sp, #0]
    .else
        msr tpidrro_el0, x0
        sub sp, sp, #288
        mov x0, sp
        tbnz x0, #14, 1f
        mrs x0, tpidr_el1
        cbz x0, 99f
        str x1, [x0, #MB_PERCPU_SCRATCH0]
        ldr x1, [x0, #MB_PERCPU_ON_ESTACK]
        cbnz x1, 99f
        mov x1, #1
        str x1, [x0, #MB_PERCPU_ON_ESTACK]
        ldr x1, [x0, #MB_PERCPU_ESTACK_TOP]
        sub x1, x1, #288
        mov sp, x1
        mrs x0, tpidrro_el0
        msr tpidrro_el0, xzr
        str x0, [sp, #0]
        mrs x0, tpidr_el1
        ldr x1, [x0, #MB_PERCPU_SCRATCH0]
        str x1, [sp, #8]
        b 2f
    1:
        mrs x0, tpidrro_el0
        msr tpidrro_el0, xzr
        stp x0, x1, [sp, #0]
    2:
    .endif
    stp x2, x3, [sp, #16]
    stp x4, x5, [sp, #32]
    stp x6, x7, [sp, #48]
    stp x8, x9, [sp, #64]
    stp x10, x11, [sp, #80]
    stp x12, x13, [sp, #96]
    stp x14, x15, [sp, #112]
    stp x16, x17, [sp, #128]
    stp x18, x19, [sp, #144]
    stp x20, x21, [sp, #160]
    stp x22, x23, [sp, #176]
    stp x24, x25, [sp, #192]
    stp x26, x27, [sp, #208]
    stp x28, x29, [sp, #224]
    .if \from_el0
        mrs x0, sp_el0
    .else
        add x0, sp, #288
    .endif
    stp x30, x0, [sp, #240]
    mrs x0, elr_el1
    mrs x1, spsr_el1
    stp x0, x1, [sp, #256]
    .if \is_irq
        mov x0, #0xdead0000
        orr x0, x0, #1
        mov x1, xzr
    .else
        mrs x0, esr_el1
        mrs x1, far_el1
    .endif
    stp x0, x1, [sp, #272]
    mov x0, sp
    bl arch_trap_enter
    msr daifset, #3
    b arm64_trap_return
99:
    msr daifset, #0xf
    wfi
    b 99b
.endm

arm64_sync_el1:
    ARM64_SAVE_FRAME 0, 0

arm64_irq_el1:
    ARM64_SAVE_FRAME 1, 0

arm64_sync_el0:
    ARM64_SAVE_FRAME 0, 1

arm64_irq_el0:
    ARM64_SAVE_FRAME 1, 1

arm64_trap_return:
    ldp x0, x1, [sp, #256]
    msr elr_el1, x0
    msr spsr_el1, x1
    /* If returning to EL0 (spsr_el1[3:0] == 0), restore SP_EL0 from tf->sp. */
    tst x1, #0xf
    b.ne 1f
    ldr x0, [sp, #248]
    msr sp_el0, x0
1:
    ldr x30, [sp, #240]
    ldp x28, x29, [sp, #224]
    ldp x26, x27, [sp, #208]
    ldp x24, x25, [sp, #192]
    ldp x22, x23, [sp, #176]
    ldp x20, x21, [sp, #160]
    ldp x18, x19, [sp, #144]
    ldp x16, x17, [sp, #128]
    ldp x14, x15, [sp, #112]
    ldp x12, x13, [sp, #96]
    ldp x10, x11, [sp, #80]
    ldp x8, x9, [sp, #64]
    ldp x6, x7, [sp, #48]
    ldp x4, x5, [sp, #32]
    ldp x2, x3, [sp, #16]
    ldp x0, x1, [sp, #0]
    add sp, sp, #288
    eret

/* [[noreturn]] void arch_user_enter(const mb_trapframe_t *tf [x0]); */
.globl arch_user_enter
.type arch_user_enter, @function
arch_user_enter:
    msr daifset, #3
    mrs x1, tpidr_el1
    ldr x2, [x1, #MB_PERCPU_KSTACK_TOP]
    sub sp, x2, #288
    /* Copy backwards (memmove-safe when tf lives on this thread's kernel stack <= sp). */
    mov x3, sp
    mov x4, #288
1:
    sub x4, x4, #8
    ldr x5, [x0, x4]
    str x5, [x3, x4]
    cbnz x4, 1b
    b arm64_trap_return
.size arch_user_enter, . - arch_user_enter

/* Break-before-make TTBR1 switch on its own page (docs/lld/kernel-layout.md). */
.section .text.start_page, "ax", %progbits
.balign 4096
.globl arm64_start_page
arm64_start_page:
.globl arch_table_switch
.type arch_table_switch, %function
arch_table_switch:
    mrs x5, daif
    msr daifset, #0xf
    dsb ish
    ldr x1, =arm64_empty_table
    at s1e1r, x1
    isb
    mrs x1, par_el1
    and x1, x1, #0x0000fffffffff000
    adr x2, 1f
    at s1e1r, x2
    isb
    mrs x3, par_el1
    and x3, x3, #0x0000fffffffff000
    and x4, x2, #0xfff
    orr x3, x3, x4
    ldr x4, =2f
    br x3
1:
    msr ttbr1_el1, x1
    isb
    tlbi vmalle1
    dsb nsh
    isb
    msr ttbr1_el1, x0
    isb
    br x4
2:
    msr ttbr0_el1, x1
    isb
    tlbi vmalle1
    dsb nsh
    isb
    msr daif, x5
    ret
.size arch_table_switch, . - arch_table_switch
.ltorg

.section .bss.empty_table, "aw", %nobits
.balign 4096
.globl arm64_empty_table
arm64_empty_table:
    .skip 4096
