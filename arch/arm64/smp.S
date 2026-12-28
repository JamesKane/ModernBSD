/* SPDX-License-Identifier: BSD-2-Clause */
/* Copyright (c) 2026, James R Kane */
/*
 * Why assembly: ARM64 secondary CPUs enter from PSCI CPU_ON with the MMU off
 * and must configure VHE/MAIR/TCR/TTBR0/TTBR1 and enable the MMU before
 * entering C23 at linked high-half addresses.
 */

#define SCTLR_OFF_EL1  0x30d00800
#define SCTLR_OFF_EL2  0x30c50830
#define SCTLR_ON       0x34d5d99d
#define HCR_VHE        ((1 << 40) | (1 << 41) | (1 << 34) | (1 << 31) | (1 << 27))
#define MAIR_VALUE     ((0xffUL << 0) | (0x00UL << 8) | (0x44UL << 16))
#define TCR_VALUE      (16 | (1 << 8) | (1 << 10) | (3 << 12) | (16 << 16) | (1 << 24) | (1 << 26) | (3 << 28) | (2 << 30))

/* Place in .text.boot so boot_tables (from start.S) already identity-maps us in TTBR0! */
.section .text.boot, "ax", %progbits
.balign 16
.globl arm64_ap_entry
.type arm64_ap_entry, %function
arm64_ap_entry:
    /* x0 = physical address of ap_boot_mailbox:
     *   [0]  boot_ttbr0_pa
     *   [8]  final_ttbr1_pa
     *   [16] empty_ttbr0_pa
     *   [24] stack_top
     *   [32] entry_va
     *   [40] cpu_id
     */
    msr daifset, #0xf
    msr spsel, #1
    mov x19, x0

    mrs x2, CurrentEL
    cmp x2, #(2 << 2)
    b.eq 1f
    ldr x2, =SCTLR_OFF_EL1
    msr sctlr_el1, x2
    isb
    b 2f
1:
    ldr x2, =SCTLR_OFF_EL2
    msr sctlr_el2, x2
    isb
    ldr x2, =HCR_VHE
    msr hcr_el2, x2
    isb
    msr cptr_el2, xzr
    mov x2, #0xc03
    msr cnthctl_el2, x2
    msr cntvoff_el2, xzr
    msr hstr_el2, xzr
    msr vttbr_el2, xzr
2:
    mov x2, #(3 << 20)
    msr cpacr_el1, x2
    .inst 0xd500409f                  /* msr pan, #0 (allow EL1 copyin/copyout to EL0 pages) */
    isb

    ldr x1, [x19, #0]     /* boot_ttbr0_pa */
    ldr x2, [x19, #8]     /* final_ttbr1_pa */
    ldr x20, [x19, #16]   /* empty_ttbr0_pa */
    ldr x21, [x19, #24]   /* stack_top */
    ldr x22, [x19, #32]   /* entry_va */
    ldr x23, [x19, #40]   /* cpu_id */

    msr ttbr0_el1, x1
    msr ttbr1_el1, x2
    ldr x3, =MAIR_VALUE
    msr mair_el1, x3
    ldr x3, =TCR_VALUE
    mrs x4, id_aa64mmfr0_el1
    and x4, x4, #0xf
    mov x5, #5
    cmp x4, x5
    csel x4, x4, x5, lo
    bfi x3, x4, #32, #3
    msr tcr_el1, x3
    isb
    tlbi vmalle1
    dsb nsh
    ic iallu
    dsb nsh
    isb
    ldr x3, =SCTLR_ON
    msr sctlr_el1, x3
    isb

    ldr x3, =arm64_ap_high
    br x3

arm64_ap_high:
    /* Drop identity TTBR0 cleanly now that we are executing in TTBR1. */
    msr ttbr0_el1, x20
    isb
    tlbi vmalle1
    dsb nsh
    isb

    sub sp, x21, #16
    mov x29, xzr
    mov x30, xzr
    mov x0, x23
    blr x22
99:
    msr daifset, #0xf
    wfi
    b 99b
.ltorg
.size arm64_ap_entry, . - arm64_ap_entry
