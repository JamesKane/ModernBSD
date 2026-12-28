/* SPDX-License-Identifier: BSD-2-Clause */
/* Copyright (c) 2026, James R Kane */
/*
 * Why assembly: RISC-V secondary harts enter from SBI HSM hart_start with
 * satp=0 (MMU off) and must enable bootstrap paging, jump to high half, and
 * switch to the final W^X Sv39 page table before entering C23.
 */

/* Place in .text.boot so boot_l2 (from start.S) already identity-maps us! */
.section .text.boot, "ax", @progbits
.balign 16
.globl riscv_ap_entry
.type riscv_ap_entry, %function
riscv_ap_entry:
    /* a0 = hartid, a1 = physical address of ap_boot_mailbox:
     *   [0]  boot_satp_val
     *   [8]  final_satp_val
     *   [16] stack_top
     *   [24] entry_va
     *   [32] cpu_id
     */
    csrci sstatus, 2
    csrw sie, zero

    ld t0, 0(a1)       /* boot_satp_val */
    ld s1, 8(a1)       /* final_satp_val */
    ld s2, 16(a1)      /* stack_top */
    ld s3, 24(a1)      /* entry_va */
    ld s4, 32(a1)      /* cpu_id */

    sfence.vma
    csrw satp, t0
    sfence.vma

    la t1, riscv_ap_high
    jr t1

riscv_ap_high:
    sfence.vma
    csrw satp, s1
    sfence.vma

    addi sp, s2, -16
    mv fp, zero
    mv ra, zero
    mv a0, s4
    jalr s3
99:
    csrci sstatus, 2
    wfi
    j 99b
.size riscv_ap_entry, . - riscv_ap_entry
