/* SPDX-License-Identifier: BSD-2-Clause */
/* Copyright (c) 2026, James R Kane */
/*
 * Why assembly: FreeBSD's loader.efi enters arm64 at the physical load address
 * (at EL1 or EL2) while passing x0 as a linked high-half metadata address.
 * Bootstrap paging must establish high-half TTBR1 mappings and identity-mapped
 * trampoline + early device mappings before C23 can run at linked addresses.
 */

#define SCTLR_OFF_EL1  0x30d00800
#define SCTLR_OFF_EL2  0x30c50830
#define SCTLR_ON       0x34d5d99d
#define HCR_VHE        ((1 << 40) | (1 << 41) | (1 << 34) | (1 << 31) | (1 << 27))
#define MAIR_NORMAL    0
#define MAIR_DEVICE    1
#define MAIR_WC        2
#define MAIR_VALUE     ((0xffUL << (MAIR_NORMAL * 8)) | (0x00UL << (MAIR_DEVICE * 8)) | (0x44UL << (MAIR_WC * 8)))
#define TCR_VALUE      (16 | (1 << 8) | (1 << 10) | (3 << 12) | (16 << 16) | (1 << 24) | (1 << 26) | (3 << 28) | (2 << 30))

#define PTE_TABLE      3
#define PTE_NORMAL_BLK ((1 << 10) | (3 << 8) | (MAIR_NORMAL << 2) | 1)
#define PTE_DEVICE_BLK ((1 << 10) | (MAIR_DEVICE << 2) | 1)
#define PTE_NO_EXEC    0x60

#define USER_L1        0x1000
#define USER_L2        0x2000
#define KERNEL_L0      0x3000
#define KERNEL_L1      0x4000
#define KERNEL_L2      0x5000
#define TABLES_SIZE    0x6000

.section .text.boot, "ax", %progbits
.globl _start
.type _start, %function
_start:
    msr daifset, #0xf
    msr spsel, #1
    adrp x2, arm64_early_vectors
    add x2, x2, :lo12:arm64_early_vectors
    mrs x23, CurrentEL
    cmp x23, #(2 << 2)
    b.eq 1f
    msr vbar_el1, x2
    ldr x2, =SCTLR_OFF_EL1
    msr sctlr_el1, x2
    isb
    b 2f
1:
    msr vbar_el2, x2
    ldr x2, =SCTLR_OFF_EL2
    msr sctlr_el2, x2
    isb
    mrs x2, id_aa64mmfr1_el1
    ubfx x2, x2, #8, #4
    cbz x2, stop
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

    adrp x5, kernel_base
    adrp x6, boot_tables
    adrp x4, _start

    /* Count 2 MiB blocks from kernel_base through metadata (x0) + 1 extra block. */
    ldr x3, =kernel_base
    sub x3, x0, x3
    lsr x3, x3, #21
    add x3, x3, #2
    cmp x3, #512
    b.hi stop
    lsr x9, x4, #39
    cbnz x9, stop

    /* TTBR0: identity map 0..1 GiB as device (QEMU virt PL011 UART @ 0x09000000),
     * plus the 2 MiB block containing _start as normal memory. */
    add x7, x6, #USER_L1
    orr x8, x7, #PTE_TABLE
    str x8, [x6]
    mov x8, #PTE_DEVICE_BLK
    movk x8, #PTE_NO_EXEC, lsl #48
    str x8, [x7]
    add x8, x6, #USER_L2
    orr x8, x8, #PTE_TABLE
    lsr x9, x4, #30
    str x8, [x7, x9, lsl #3]
    add x7, x6, #USER_L2
    mov x11, #PTE_NORMAL_BLK
    ubfx x9, x4, #21, #9
    and x8, x4, #~0x1fffff
    orr x8, x8, x11
    str x8, [x7, x9, lsl #3]
    /* Also identity-map the 2 MiB block containing arm64_start_page for arch_table_switch. */
    adrp x4, arm64_start_page
    ubfx x9, x4, #21, #9
    and x8, x4, #~0x1fffff
    orr x8, x8, x11
    str x8, [x7, x9, lsl #3]

    /* TTBR1: map kernel_base + [0 .. x3 * 2 MiB) to physical x5. */
    add x7, x6, #KERNEL_L0
    add x8, x6, #KERNEL_L1
    orr x8, x8, #PTE_TABLE
    str x8, [x7]
    add x7, x6, #KERNEL_L1
    add x8, x6, #KERNEL_L2
    orr x8, x8, #PTE_TABLE
    str x8, [x7]
    add x7, x6, #KERNEL_L2
    orr x8, x5, x11
3:
    str x8, [x7], #8
    add x8, x8, #0x200000
    subs x3, x3, #1
    b.ne 3b

    /* Push bootstrap tables out past stale cache lines before enabling MMU. */
    dsb sy
    mrs x8, ctr_el0
    ubfx x8, x8, #16, #4
    mov x9, #4
    lsl x9, x9, x8
    mov x7, x6
    add x8, x6, #TABLES_SIZE
4:
    dc civac, x7
    add x7, x7, x9
    cmp x7, x8
    b.lo 4b
    dsb sy

    add x8, x6, #KERNEL_L0
    msr ttbr0_el1, x6
    msr ttbr1_el1, x8
    ldr x2, =MAIR_VALUE
    msr mair_el1, x2
    ldr x2, =TCR_VALUE
    mrs x3, id_aa64mmfr0_el1
    and x3, x3, #0xf
    mov x7, #5
    cmp x3, x7
    csel x3, x3, x7, lo
    bfi x2, x3, #32, #3
    msr tcr_el1, x2
    isb
    tlbi vmalle1
    dsb nsh
    ic iallu
    dsb nsh
    isb
    ldr x2, =SCTLR_ON
    msr sctlr_el1, x2
    isb

    ldr x2, =linked
    br x2

linked:
    ldr x2, =boot_stack_top
    sub sp, x2, #16
    mov x29, xzr
    mov x30, xzr
    mov x1, xzr
    mov x2, x5
    bl kernel_main
stop:
    wfi
    b stop
.ltorg
.size _start, . - _start

.balign 2048
arm64_early_vectors:
.rept 16
    .balign 128
    b .
.endr

.section .bss.boot, "aw", %nobits
.balign 4096
.globl arm64_boot_tables
boot_tables:
arm64_boot_tables:
    .skip TABLES_SIZE

.balign 32768
.skip 16384
boot_stack_bottom:
.skip 16384
boot_stack_top:
