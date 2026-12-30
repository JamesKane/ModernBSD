/* SPDX-License-Identifier: BSD-2-Clause */
/* Copyright (c) 2026, James R Kane */
/*
 * Why assembly: x86-64 IDT vector stubs, SYSCALL/LSTAR entry, SWAPGS ring-3
 * discipline, common trapframe save/restore, user-mode entry, and GDT/TSS/IDT
 * reload must execute exact privileged instructions without compiler prologues.
 */

#include <arch/percpu.h>

.section .text.trap, "ax", @progbits

.macro TRAP_NOERR num
.balign 16
trap_stub_\num:
    pushq $0
    pushq $\num
    jmp amd64_trap_common
.endm

.macro TRAP_ERR num
.balign 16
trap_stub_\num:
    pushq $\num
    jmp amd64_trap_common
.endm

TRAP_NOERR 0
TRAP_NOERR 1
TRAP_NOERR 2
TRAP_NOERR 3
TRAP_NOERR 4
TRAP_NOERR 5
TRAP_NOERR 6
TRAP_NOERR 7
TRAP_ERR   8
TRAP_NOERR 9
TRAP_ERR   10
TRAP_ERR   11
TRAP_ERR   12
TRAP_ERR   13
TRAP_ERR   14
TRAP_NOERR 15
TRAP_NOERR 16
TRAP_ERR   17
TRAP_NOERR 18
TRAP_NOERR 19
TRAP_NOERR 20
TRAP_ERR   21
.irp v,22,23,24,25,26,27,28,29,30,31
TRAP_NOERR \v
.endr

.altmacro
.macro GEN_IRQ_STUB n
TRAP_NOERR \n
.endm

.set irq_n, 32
.rept 224
GEN_IRQ_STUB %irq_n
.set irq_n, irq_n + 1
.endr

.balign 16
amd64_trap_common:
    /* Stack layout at entry: 0=trapno, 8=err, 16=rip, 24=cs */
    testb $3, 24(%rsp)
    jz 1f
    swapgs
1:
    pushq %rax
    pushq %rcx
    pushq %rdx
    pushq %rbx
    pushq %rbp
    pushq %rsi
    pushq %rdi
    pushq %r8
    pushq %r9
    pushq %r10
    pushq %r11
    pushq %r12
    pushq %r13
    pushq %r14
    pushq %r15
    cld
    movq %rsp, %rdi
    call arch_trap_enter
amd64_trap_return:
    popq %r15
    popq %r14
    popq %r13
    popq %r12
    popq %r11
    popq %r10
    popq %r9
    popq %r8
    popq %rdi
    popq %rsi
    popq %rbp
    popq %rbx
    popq %rdx
    popq %rcx
    popq %rax
    addq $16, %rsp
    /* Stack layout now: 0=rip, 8=cs, 16=rflags, 24=rsp, 32=ss */
    testb $3, 8(%rsp)
    jz 2f
    swapgs
2:
    iretq

/* Fast ring-3 SYSCALL entry (MSR_LSTAR): builds exact 176-byte mb_trapframe_t. */
.balign 16
.globl amd64_syscall_entry
.type amd64_syscall_entry, @function
amd64_syscall_entry:
    swapgs
    movq %rsp, %gs:MB_PERCPU_SCRATCH0
    movq %gs:MB_PERCPU_KSTACK_TOP, %rsp
    pushq $0x1b                      /* ss (user data | 3) */
    pushq %gs:MB_PERCPU_SCRATCH0     /* rsp (user rsp) */
    pushq %r11                       /* rflags */
    pushq $0x23                      /* cs (user code | 3) */
    pushq %rcx                       /* rip (user return pc) */
    pushq $0                         /* err */
    pushq $0x80                      /* trapno */
    pushq %rax
    pushq %rcx
    pushq %rdx
    pushq %rbx
    pushq %rbp
    pushq %rsi
    pushq %rdi
    pushq %r8
    pushq %r9
    pushq %r10
    pushq %r11
    pushq %r12
    pushq %r13
    pushq %r14
    pushq %r15
    cld
    movq %rsp, %rdi
    call arch_syscall_enter
    cli
    /* Fast SYSRETQ path when returning cleanly to canonical ring-3 userland.
     * Frame offsets from %rsp:
     *   0=r15 8=r14 16=r13 24=r12 32=r11 40=r10 48=r9 56=r8
     *   64=rdi 72=rsi 80=rbp 88=rbx 96=rdx 104=rcx 112=rax
     *   120=trapno 128=err 136=rip 144=cs 152=rflags 160=rsp 168=ss */
    cmpq $0x80, 120(%rsp)            /* execve/sigreturn clear trapno -> iretq */
    jne amd64_trap_return
    cmpq $0x23, 144(%rsp)
    jne amd64_trap_return
    movq 136(%rsp), %rcx             /* user RIP for sysretq */
    movq %rcx, %rax
    shrq $47, %rax
    jnz amd64_trap_return            /* non-canonical RIP -> iretq */
    movq 152(%rsp), %r11             /* user RFLAGS for sysretq */
    testq $0x100, %r11               /* TF (single-step) -> iretq */
    jnz amd64_trap_return
    popq %r15
    popq %r14
    popq %r13
    popq %r12
    addq $8, %rsp                    /* skip saved r11 (loaded into %r11 above) */
    popq %r10
    popq %r9
    popq %r8
    popq %rdi
    popq %rsi
    popq %rbp
    popq %rbx
    popq %rdx
    addq $8, %rsp                    /* skip saved rcx (loaded into %rcx above) */
    popq %rax
    movq 40(%rsp), %rsp              /* restore user RSP (offset 160 - 120 = 40) */
    swapgs
    sysretq
.size amd64_syscall_entry, . - amd64_syscall_entry

/* [[noreturn]] void arch_user_enter(const mb_trapframe_t *tf [%rdi]); */
.balign 16
.globl arch_user_enter
.type arch_user_enter, @function
arch_user_enter:
    cli
    movq %gs:MB_PERCPU_KSTACK_TOP, %rsp
    subq $176, %rsp
    /* Copy backwards (memmove-safe when tf lives on this thread's kernel stack <= %rsp). */
    movl $22, %ecx
1:
    decl %ecx
    movq (%rdi, %rcx, 8), %rax
    movq %rax, (%rsp, %rcx, 8)
    testl %ecx, %ecx
    jnz 1b
    jmp amd64_trap_return
.size arch_user_enter, . - arch_user_enter

.section .rodata.trap_stubs, "a", @progbits
.balign 8
.globl amd64_trap_stub_table
amd64_trap_stub_table:
.macro EMIT_STUB_PTR n
    .quad trap_stub_\n
.endm
.set tbl_n, 0
.rept 256
EMIT_STUB_PTR %tbl_n
.set tbl_n, tbl_n + 1
.endr

.section .text.trap, "ax", @progbits
/* void amd64_load_cpu_tables(const void *gdtr [%rdi], uint16_t tss_sel [%rsi],
 *                            uint64_t gs_base [%rdx]); */
.globl amd64_load_cpu_tables
.type amd64_load_cpu_tables, @function
amd64_load_cpu_tables:
    lgdt (%rdi)
    pushq $0x08
    leaq 1f(%rip), %rax
    pushq %rax
    lretq
1:
    movl $0x10, %eax
    movw %ax, %ds
    movw %ax, %es
    movw %ax, %ss
    xorl %eax, %eax
    movw %ax, %fs
    movw %ax, %gs
    ltr %si
    /* Write MSR_GS_BASE (0xc0000101) = gs_base, KERNEL_GS_BASE (0xc0000102) = 0 */
    movq %rdx, %rax
    shrq $32, %rdx
    movl $0xc0000101, %ecx
    wrmsr
    movl $0xc0000102, %ecx
    xorl %eax, %eax
    xorl %edx, %edx
    wrmsr

    /* Enable SSE/FPU for ring-3 userland (CR0.EM=0, CR0.TS=0, CR0.MP=1; CR4.OSFXSR|OSXMMEXCPT). */
    movq %cr0, %rax
    andq $~((1 << 2) | (1 << 3)), %rax
    orq $(1 << 1), %rax
    movq %rax, %cr0
    movq %cr4, %rax
    orq $((1 << 9) | (1 << 10)), %rax
    movq %rax, %cr4

    /* Enable SYSCALL/SYSRET: EFER.SCE (bit 0), STAR, LSTAR, SFMASK. */
    movl $0xc0000080, %ecx
    rdmsr
    orl $1, %eax
    wrmsr
    movl $0xc0000081, %ecx
    xorl %eax, %eax
    movl $0x00130008, %edx           /* kernel CS=0x08, user base=0x13 (RPL=3 -> SS=0x1b, CS=0x23) */
    wrmsr
    leaq amd64_syscall_entry(%rip), %rax
    movq %rax, %rdx
    shrq $32, %rdx
    movl $0xc0000082, %ecx
    wrmsr
    movl $0xc0000084, %ecx
    movl $0x700, %eax                /* mask IF | DF | TF on syscall entry */
    xorl %edx, %edx
    wrmsr
    ret
.size amd64_load_cpu_tables, . - amd64_load_cpu_tables

.globl amd64_lidt
.type amd64_lidt, @function
amd64_lidt:
    lidt (%rdi)
    ret
.size amd64_lidt, . - amd64_lidt
