/* SPDX-License-Identifier: BSD-2-Clause */
/* Copyright (c) 2026, James R Kane */
/*
 * ISA-neutral trap decode, saved trapframe interface, and .fixups fault recovery.
 */

#ifndef MB_ARCH_TRAP_H
#define MB_ARCH_TRAP_H

#include <mb/types.h>

typedef struct mb_trapframe {
#if defined(__x86_64__)
    uint64_t r15, r14, r13, r12, r11, r10, r9, r8;
    uint64_t rdi, rsi, rbp, rbx, rdx, rcx, rax;
    uint64_t trapno, err;
    uint64_t rip, cs, rflags, rsp, ss;
#elif defined(__aarch64__)
    uint64_t x[30];
    uint64_t lr;
    uint64_t sp;
    uint64_t elr;
    uint64_t spsr;
    uint64_t esr;
    uint64_t far;
#elif defined(__riscv)
    uint64_t ra, sp, gp, tp;
    uint64_t t[7];
    uint64_t s[12];
    uint64_t a[8];
    uint64_t sepc, sstatus, stval, scause;
#else
    uint64_t pc, sp, fp;
#endif
} mb_trapframe_t;

enum mb_trap_kind : uint8_t {
    MB_TRAP_PAGE_FAULT = 0,
    MB_TRAP_IRQ,
    MB_TRAP_BREAKPOINT,
    MB_TRAP_ILLEGAL,
    MB_TRAP_ARITHMETIC,
    MB_TRAP_ALIGNMENT,
    MB_TRAP_STACK_OVERFLOW,
    MB_TRAP_DOUBLE_FAULT,
    MB_TRAP_NMI,
    MB_TRAP_SYSCALL,
    MB_TRAP_UNKNOWN,
};

typedef struct {
    enum mb_trap_kind kind;
    uint64_t pc;
    uint64_t fault_addr;
    uint64_t raw_cause;
    uint32_t vector;
    bool is_write;
    bool is_exec;
    bool from_user;
} mb_trap_info_t;

enum mb_trap_disp : uint8_t {
    MB_TRAP_HANDLED = 0,
    MB_TRAP_UNHANDLED = 1,
};

typedef struct {
    void (*MB_NONNULL on_irq)(uint32_t vector, mb_trapframe_t *MB_NONNULL tf);
    enum mb_trap_disp (*MB_NONNULL on_trap)(const mb_trap_info_t *MB_NONNULL info,
                                            mb_trapframe_t *MB_NONNULL tf);
    void (*MB_NULLABLE on_syscall)(mb_trapframe_t *MB_NONNULL tf);
    void (*MB_NULLABLE on_nmi)(mb_trapframe_t *MB_NONNULL tf);
    void (*MB_NULLABLE before_return)(mb_trapframe_t *MB_NONNULL tf);
    void (*MB_NULLABLE before_user_return)(mb_trapframe_t *MB_NONNULL tf);
} mb_trap_handlers_t;

void arch_set_trap_handlers(const mb_trap_handlers_t *MB_NONNULL handlers);

/* Called from arch/<isa>/trap.S with interrupts masked. */
void arch_trap_enter(mb_trapframe_t *MB_NONNULL tf);
void arch_syscall_enter(mb_trapframe_t *MB_NONNULL tf);

/* Safe fault-recovering 64-bit read backed by linker section .fixups. */
[[nodiscard]] bool arch_probe_read64(uint64_t addr, uint64_t *MB_NONNULL out);

/* Frame register helpers for backtrace, panic report, and serial debugger. */
uint64_t arch_tf_pc(const mb_trapframe_t *MB_NONNULL tf);
uint64_t arch_tf_sp(const mb_trapframe_t *MB_NONNULL tf);
uint64_t arch_tf_fp(const mb_trapframe_t *MB_NONNULL tf);
bool arch_tf_irq_was_enabled(const mb_trapframe_t *MB_NONNULL tf);

#endif /* MB_ARCH_TRAP_H */
