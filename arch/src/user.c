/* SPDX-License-Identifier: BSD-2-Clause */
/* Copyright (c) 2026, James R Kane */
/*
 * L1 User-Mode support: user page-table switching, TLS registers, safe .fixups
 * copyin/copyout/copyinstr, FreeBSD syscall register codec, and shared-page sigcode.
 */

#include <arch/address_map.h>
#include <arch/mmu.h>
#include <arch/user.h>
#include <mb/mem.h>

extern bool arch_copy_raw(void *MB_NONNULL dst, const void *MB_NONNULL src, size_t len);
extern int arch_cas32_raw(uint32_t *MB_NONNULL uptr, uint32_t *MB_NONNULL expected,
                          uint32_t desired);

#if defined(__aarch64__)
extern char arm64_empty_table[];
#endif

static inline bool user_range_valid(uint64_t uaddr, size_t len) {
    if (len == 0U) {
        return true;
    }
    uint64_t end = 0ULL;
    if (ckd_add(&end, uaddr, len)) {
        return false;
    }
    return uaddr >= 0x1000ULL && end <= MB_USER_MAX_VA;
}

mb_errno_t arch_copyin(uint64_t uaddr, void *MB_NONNULL kdst, size_t len) {
    if (len == 0U) {
        return MB_OK;
    }
    if (!user_range_valid(uaddr, len)) {
        return MB_EFAULT;
    }
    /* Sound: user_range_valid verified [uaddr, uaddr+len) < MB_USER_MAX_VA; arch_copy_raw uses .fixups. */
    const void *src = MB_RAW_PTR_FROM_ADDR(const void *, uaddr);
    return arch_copy_raw(kdst, src, len) ? MB_OK : MB_EFAULT;
}

mb_errno_t arch_copyout(const void *MB_NONNULL ksrc, uint64_t uaddr, size_t len) {
    if (len == 0U) {
        return MB_OK;
    }
    if (!user_range_valid(uaddr, len)) {
        return MB_EFAULT;
    }
    /* Sound: user_range_valid verified [uaddr, uaddr+len) < MB_USER_MAX_VA; arch_copy_raw uses .fixups. */
    void *dst = MB_RAW_PTR_FROM_ADDR(void *, uaddr);
    return arch_copy_raw(dst, ksrc, len) ? MB_OK : MB_EFAULT;
}

mb_errno_t arch_copyinstr(uint64_t uaddr, char *MB_NONNULL kdst, size_t cap,
                          size_t *MB_NULLABLE out_len) {
    if (cap == 0U) {
        return MB_EINVAL;
    }
    for (size_t i = 0U; i < cap; i++) {
        uint8_t ch = 0U;
        mb_errno_t err = arch_copyin(uaddr + i, &ch, 1U);
        if (mb_is_err(err)) {
            kdst[0] = '\0';
            return err;
        }
        kdst[i] = (char)ch;
        if (ch == 0U) {
            if (out_len != nullptr) {
                *out_len = i;
            }
            return MB_OK;
        }
    }
    kdst[cap - 1U] = '\0';
    return MB_ENAMETOOLONG;
}

mb_errno_t arch_user_cas32(uint64_t uaddr, uint32_t *MB_NONNULL expected, uint32_t desired,
                           bool *MB_NONNULL out_swapped) {
    *out_swapped = false;
    if ((uaddr & 3ULL) != 0ULL || !user_range_valid(uaddr, sizeof(uint32_t))) {
        return MB_EFAULT;
    }
    /* Sound: 4-byte alignment and user VA bounds verified; arch_cas32_raw uses .fixups. */
    uint32_t *uptr = MB_RAW_PTR_FROM_ADDR(uint32_t *, uaddr);
    int rc = arch_cas32_raw(uptr, expected, desired);
    if (rc < 0) {
        return MB_EFAULT;
    }
    *out_swapped = (rc == 0);
    return MB_OK;
}

void arch_user_table_switch(uint64_t user_root_pa) {
#if defined(__x86_64__)
    if (user_root_pa != 0ULL) {
        arch_table_switch(user_root_pa);
    }
#elif defined(__aarch64__)
    uint64_t pa = user_root_pa;
    if (pa == 0ULL) {
        /* Sound: translate arm64_empty_table VA to PA via AT S1E1R for TTBR0 clearing. */
        __asm__ volatile("at s1e1r, %1; isb; mrs %0, par_el1"
                         : "=r"(pa)
                         : "r"(arm64_empty_table)
                         : "memory");
        pa &= 0x0000fffffffff000ULL;
    }
    /* Sound: switch EL0 user page table root in TTBR0_EL1 and flush EL0/local TLB. */
    __asm__ volatile("msr ttbr0_el1, %0; isb; tlbi vmalle1; dsb nsh; isb"
                     :
                     : "r"(pa)
                     : "memory");
#elif defined(__riscv)
    if (user_root_pa != 0ULL) {
        arch_table_switch(user_root_pa);
    }
#endif
}

void arch_user_set_tls(uint64_t tls_base) {
#if defined(__x86_64__)
    uint32_t lo = (uint32_t)tls_base;
    uint32_t hi = (uint32_t)(tls_base >> 32);
    /* Sound: write MSR_FS_BASE (0xc0000100) for x86-64 user TLS pointer. */
    __asm__ volatile("wrmsr" : : "c"((uint32_t)0xc0000100U), "a"(lo), "d"(hi) : "memory");
#elif defined(__aarch64__)
    /* Sound: write TPIDR_EL0 for ARM64 user TLS pointer. */
    __asm__ volatile("msr tpidr_el0, %0" : : "r"(tls_base) : "memory");
#elif defined(__riscv)
    (void)tls_base;
#endif
}

uint64_t arch_user_get_tls(void) {
#if defined(__x86_64__)
    uint32_t lo = 0U, hi = 0U;
    /* Sound: read MSR_FS_BASE (0xc0000100) for x86-64 user TLS pointer. */
    __asm__ volatile("rdmsr" : "=a"(lo), "=d"(hi) : "c"((uint32_t)0xc0000100U));
    return ((uint64_t)hi << 32) | lo;
#elif defined(__aarch64__)
    uint64_t v = 0ULL;
    /* Sound: read TPIDR_EL0 for ARM64 user TLS pointer. */
    __asm__ volatile("mrs %0, tpidr_el0" : "=r"(v));
    return v;
#elif defined(__riscv)
    return 0ULL;
#endif
}

void arch_user_init_frame(mb_trapframe_t *MB_NONNULL tf, uint64_t entry_pc, uint64_t user_sp,
                          uint64_t arg0) {
    memset(tf, 0, sizeof(*tf));
#if defined(__x86_64__)
    tf->rip = entry_pc;
    tf->cs = 0x23ULL;     /* user 64-bit code | RPL 3 */
    tf->rflags = 0x202ULL; /* IF=1, reserved bit 1=1 */
    /* FreeBSD crt1 _start is compiled as a C function (expects rsp % 16 == 8, rdi = sp_args). */
    tf->rsp = (user_sp & ~15ULL) - 8ULL;
    tf->ss = 0x1bULL;     /* user data | RPL 3 */
    tf->rdi = arg0;
#elif defined(__aarch64__)
    tf->elr = entry_pc;
    tf->spsr = 0ULL;      /* EL0t, DAIF all unmasked */
    tf->sp = user_sp;
    tf->x[0] = arg0;
#elif defined(__riscv)
    tf->sepc = entry_pc;
    tf->sstatus = (1ULL << 5) | (1ULL << 13); /* SPP=0 (U-mode), SPIE=1, FS=Initial */
    tf->sp = user_sp;
    tf->a[0] = arg0;
#endif
}

void arch_tf_set_tls(mb_trapframe_t *MB_NONNULL tf, uint64_t tls_base) {
#if defined(__riscv)
    /* FreeBSD riscv cpu_set_user_tls: tp = tls_base + TP_OFFSET (sizeof(struct tcb) == 16). */
    tf->tp = tls_base + 16ULL;
#else
    (void)tf;
    (void)tls_base;
#endif
}

mb_errno_t arch_tf_get_syscall(const mb_trapframe_t *MB_NONNULL tf, uint32_t *MB_NONNULL out_num,
                               uint64_t out_args[MB_NONNULL static 8]) {
    memset(out_args, 0, 8U * sizeof(uint64_t));
#if defined(__x86_64__)
    uint64_t num = tf->rax;
    uint64_t regs[6] = { tf->rdi, tf->rsi, tf->rdx, tf->r10, tf->r8, tf->r9 };
    uint64_t stk[2] = { 0ULL, 0ULL };
    if (num == 0ULL || num == 198ULL) {
        /* Indirect syscall / __syscall: real number in rdi, shift remaining args down. */
        uint64_t real_num = regs[0];
        for (size_t i = 0U; i < 5U; i++) {
            out_args[i] = regs[i + 1U];
        }
        /* Best-effort stack args 5..6 (only needed for 6-7 arg indirect calls like mmap). */
        (void)arch_copyin(tf->rsp + 8ULL, stk, sizeof(stk));
        out_args[5] = stk[0];
        out_args[6] = stk[1];
        *out_num = (uint32_t)real_num;
        return MB_OK;
    }
    for (size_t i = 0U; i < 6U; i++) {
        out_args[i] = regs[i];
    }
    *out_num = (uint32_t)num;
    return MB_OK;
#elif defined(__aarch64__)
    uint64_t num = tf->x[8];
    if (num == 0ULL || num == 198ULL) {
        *out_num = (uint32_t)tf->x[0];
        for (size_t i = 0U; i < 7U; i++) {
            out_args[i] = tf->x[i + 1U];
        }
        return MB_OK;
    }
    *out_num = (uint32_t)num;
    for (size_t i = 0U; i < 8U; i++) {
        out_args[i] = tf->x[i];
    }
    return MB_OK;
#elif defined(__riscv)
    uint64_t num = tf->t[0];
    if (num == 0ULL || num == 198ULL) {
        *out_num = (uint32_t)tf->a[0];
        for (size_t i = 0U; i < 7U; i++) {
            out_args[i] = tf->a[i + 1U];
        }
        return MB_OK;
    }
    *out_num = (uint32_t)num;
    for (size_t i = 0U; i < 8U; i++) {
        out_args[i] = tf->a[i];
    }
    return MB_OK;
#endif
}

void arch_tf_set_syscall_ok(mb_trapframe_t *MB_NONNULL tf, uint64_t r0, uint64_t r1, bool has_r1) {
#if defined(__x86_64__)
    tf->rflags &= ~1ULL; /* Clear Carry Flag */
    tf->rax = r0;
    if (has_r1) {
        tf->rdx = r1;
    }
#elif defined(__aarch64__)
    tf->spsr &= ~(1ULL << 29); /* Clear C flag (NZCV bit 29) */
    tf->x[0] = r0;
    tf->x[1] = has_r1 ? r1 : 0ULL;
#elif defined(__riscv)
    tf->t[0] = 0ULL;
    tf->a[0] = r0;
    tf->a[1] = has_r1 ? r1 : 0ULL;
#endif
}

void arch_tf_set_syscall_err(mb_trapframe_t *MB_NONNULL tf, int err_code) {
#if defined(__x86_64__)
    tf->rflags |= 1ULL; /* Set Carry Flag */
    tf->rax = (uint64_t)(uint32_t)err_code;
#elif defined(__aarch64__)
    tf->spsr |= (1ULL << 29); /* Set C flag */
    tf->x[0] = (uint64_t)(uint32_t)err_code;
#elif defined(__riscv)
    tf->t[0] = 1ULL;
    tf->a[0] = (uint64_t)(uint32_t)err_code;
#endif
}

void arch_tf_set_syscall_restart(mb_trapframe_t *MB_NONNULL tf) {
#if defined(__x86_64__)
    tf->rip -= 2ULL; /* rewind over 2-byte `syscall` instruction */
#elif defined(__aarch64__)
    tf->elr -= 4ULL; /* rewind over 4-byte `svc #0` */
#elif defined(__riscv)
    tf->sepc -= 4ULL; /* rewind over 4-byte `ecall` */
#endif
}

void arch_tf_set_fork_child(mb_trapframe_t *MB_NONNULL tf) {
    /* FreeBSD libc fork() checks r1 (rdx/x1/a1) == 1 to identify the child! */
    arch_tf_set_syscall_ok(tf, 0ULL, 1ULL, true);
}

void arch_tf_set_signal_call(mb_trapframe_t *MB_NONNULL tf, uint64_t handler, uint64_t sigcode_va,
                             uint64_t new_sp, int signo, uint64_t siginfo_ua, uint64_t uctx_ua) {
#if defined(__x86_64__)
    tf->rip = handler;
    tf->rsp = new_sp; /* [new_sp] holds sigcode_va return address, followed by ucontext_t */
    tf->rdi = (uint64_t)signo;
    tf->rsi = siginfo_ua;
    tf->rdx = uctx_ua;
    (void)sigcode_va;
#elif defined(__aarch64__)
    tf->elr = handler;
    tf->lr = sigcode_va;
    tf->sp = new_sp; /* new_sp points directly at ucontext_t */
    tf->x[0] = (uint64_t)signo;
    tf->x[1] = siginfo_ua;
    tf->x[2] = uctx_ua;
#elif defined(__riscv)
    tf->sepc = handler;
    tf->ra = sigcode_va;
    tf->sp = new_sp; /* new_sp points directly at ucontext_t */
    tf->a[0] = (uint64_t)signo;
    tf->a[1] = siginfo_ua;
    tf->a[2] = uctx_ua;
#endif
}

void arch_tf_to_mcontext_regs(const mb_trapframe_t *MB_NONNULL tf, uint64_t *MB_NONNULL dst_regs,
                              size_t max_u64) {
#if defined(__x86_64__)
    if (max_u64 >= 28U) {
        /* Exact FreeBSD amd64 struct __mcontext layout (sys/x86/include/ucontext.h). */
        dst_regs[0] = 0ULL; /* mc_onstack */
        dst_regs[1] = tf->rdi;
        dst_regs[2] = tf->rsi;
        dst_regs[3] = tf->rdx;
        dst_regs[4] = tf->rcx;
        dst_regs[5] = tf->r8;
        dst_regs[6] = tf->r9;
        dst_regs[7] = tf->rax;
        dst_regs[8] = tf->rbx;
        dst_regs[9] = tf->rbp;
        dst_regs[10] = tf->r10;
        dst_regs[11] = tf->r11;
        dst_regs[12] = tf->r12;
        dst_regs[13] = tf->r13;
        dst_regs[14] = tf->r14;
        dst_regs[15] = tf->r15;
        dst_regs[16] = (uint32_t)tf->trapno; /* mc_trapno | mc_fs | mc_gs */
        dst_regs[17] = 0ULL;                 /* mc_addr */
        dst_regs[18] = 0ULL;                 /* mc_flags | mc_es | mc_ds */
        dst_regs[19] = tf->err;              /* mc_err */
        dst_regs[20] = tf->rip;              /* mc_rip */
        dst_regs[21] = tf->cs;               /* mc_cs */
        dst_regs[22] = tf->rflags;           /* mc_rflags */
        dst_regs[23] = tf->rsp;              /* mc_rsp */
        dst_regs[24] = tf->ss;               /* mc_ss */
        dst_regs[25] = 800ULL;               /* mc_len = sizeof(mcontext_t) */
        dst_regs[26] = 0x10000ULL;           /* _MC_FPFMT_NODEV */
        dst_regs[27] = 0x20000ULL;           /* _MC_FPOWNED_NONE */
        return;
    }
#endif
    size_t n = sizeof(*tf) / sizeof(uint64_t);
    if (n > max_u64) {
        n = max_u64;
    }
    memcpy(dst_regs, tf, n * sizeof(uint64_t));
}

void arch_mcontext_regs_to_tf(mb_trapframe_t *MB_NONNULL tf, const uint64_t *MB_NONNULL src_regs,
                              size_t count_u64) {
    mb_trapframe_t saved = {};
#if defined(__x86_64__)
    if (count_u64 >= 25U) {
        /* Exact FreeBSD amd64 struct __mcontext layout (sys/x86/include/ucontext.h). */
        saved.rdi = src_regs[1];
        saved.rsi = src_regs[2];
        saved.rdx = src_regs[3];
        saved.rcx = src_regs[4];
        saved.r8 = src_regs[5];
        saved.r9 = src_regs[6];
        saved.rax = src_regs[7];
        saved.rbx = src_regs[8];
        saved.rbp = src_regs[9];
        saved.r10 = src_regs[10];
        saved.r11 = src_regs[11];
        saved.r12 = src_regs[12];
        saved.r13 = src_regs[13];
        saved.r14 = src_regs[14];
        saved.r15 = src_regs[15];
        saved.err = src_regs[19];
        saved.rip = src_regs[20];
        saved.rflags = src_regs[22];
        saved.rsp = src_regs[23];
    } else {
        size_t n = sizeof(*tf) / sizeof(uint64_t);
        if (n > count_u64) {
            n = count_u64;
        }
        memcpy(&saved, src_regs, n * sizeof(uint64_t));
    }
    /* Sanitize privilege/flag bits so user sigreturn/setcontext cannot escalate privilege! */
    saved.trapno = 0ULL; /* force iretq on sigreturn/setcontext so rcx/r11 are preserved */
    saved.cs = 0x23ULL;
    saved.ss = 0x1bULL;
    saved.rflags = (saved.rflags & 0x0000000000000dd5ULL) | 0x202ULL;
#else
    size_t n = sizeof(*tf) / sizeof(uint64_t);
    if (n > count_u64) {
        n = count_u64;
    }
    memcpy(&saved, src_regs, n * sizeof(uint64_t));
    /* Sanitize privilege/flag bits so user sigreturn/setcontext cannot escalate privilege! */
#if defined(__aarch64__)
    saved.spsr &= 0xf0000000ULL; /* keep NZCV only, force EL0t unmasked */
#elif defined(__riscv)
    saved.sstatus = (1ULL << 5) | (1ULL << 13); /* force U-mode, SPIE=1 */
#endif
#endif
    *tf = saved;
}

uint16_t arch_elf_machine(void) {
#if defined(__x86_64__)
    return 62U;
#elif defined(__aarch64__)
    return 183U;
#elif defined(__riscv)
    return 243U;
#endif
}

const char *MB_NONNULL arch_freebsd_machine(void) {
#if defined(__x86_64__)
    return "amd64";
#elif defined(__aarch64__)
    return "arm64";
#elif defined(__riscv)
    return "riscv";
#endif
}

mb_span_t arch_sigcode_bytes(void) {
#if defined(__x86_64__)
    /* mov %rsp, %rdi; mov $417, %eax (SYS_sigreturn); syscall; ud2 */
    static const uint8_t k_code[] = {
        0x48, 0x89, 0xe7, 0xb8, 0xa1, 0x01, 0x00, 0x00, 0x0f, 0x05, 0x0f, 0x0b,
    };
#elif defined(__aarch64__)
    /* mov x0, sp; movz x8, #417; svc #0; brk #0 */
    static const uint8_t k_code[] = {
        0xe0, 0x03, 0x00, 0x91, 0x28, 0x34, 0x80, 0xd2,
        0x01, 0x00, 0x00, 0xd4, 0x00, 0x00, 0x20, 0xd4,
    };
#elif defined(__riscv)
    /* addi a0, sp, 0; addi t0, zero, 417; ecall; ebreak */
    static const uint8_t k_code[] = {
        0x13, 0x05, 0x01, 0x00, 0x93, 0x02, 0x10, 0x1a,
        0x73, 0x00, 0x00, 0x00, 0x73, 0x00, 0x10, 0x00,
    };
#endif
    return (mb_span_t){ .ptr = k_code, .len = sizeof(k_code) };
}

void arch_fpu_init_state(uint8_t state[MB_NONNULL static 544]) {
    memset(state, 0, 544U);
#if defined(__x86_64__)
    uint16_t fcw = 0x037fU;
    uint32_t mxcsr = 0x1f80U;
    memcpy(state + 0U, &fcw, sizeof(fcw));
    memcpy(state + 24U, &mxcsr, sizeof(mxcsr));
#endif
}
