/* SPDX-License-Identifier: BSD-2-Clause */
/* Copyright (c) 2026, James R Kane */
/*
 * ISA-neutral trap dispatch, .fixups fault recovery, and trapframe accessors.
 */

#include <arch/address_map.h>
#include <arch/boot.h>
#include <arch/percpu.h>
#include <arch/platform.h>
#include <arch/trap.h>
#include <mb/log.h>
#include <mb/sync.h>

struct fixup_pair {
    uint64_t fault_pc;
    uint64_t resume_pc;
};

extern const struct fixup_pair mb_fixups_start[];
extern const struct fixup_pair mb_fixups_end[];

static mb_trap_handlers_t g_handlers = {};
static bool g_handlers_ready = false;

void arch_set_trap_handlers(const mb_trap_handlers_t *MB_NONNULL handlers) {
    g_handlers = *handlers;
    g_handlers_ready = true;
}

static uint64_t lookup_fixup(uint64_t pc) {
    for (const struct fixup_pair *p = mb_fixups_start; p < mb_fixups_end; p++) {
        if (p->fault_pc == pc) {
            return p->resume_pc;
        }
    }
    return 0ULL;
}

uint64_t arch_tf_pc(const mb_trapframe_t *MB_NONNULL tf) {
#if defined(__x86_64__)
    return tf->rip;
#elif defined(__aarch64__)
    return tf->elr;
#elif defined(__riscv)
    return tf->sepc;
#endif
}

uint64_t arch_tf_sp(const mb_trapframe_t *MB_NONNULL tf) {
#if defined(__x86_64__)
    return tf->rsp;
#elif defined(__aarch64__)
    return tf->sp;
#elif defined(__riscv)
    return tf->sp;
#endif
}

uint64_t arch_tf_fp(const mb_trapframe_t *MB_NONNULL tf) {
#if defined(__x86_64__)
    return tf->rbp;
#elif defined(__aarch64__)
    return tf->x[29];
#elif defined(__riscv)
    return tf->s[0];
#endif
}

bool arch_tf_irq_was_enabled(const mb_trapframe_t *MB_NONNULL tf) {
#if defined(__x86_64__)
    return (tf->rflags & (1ULL << 9)) != 0ULL;
#elif defined(__aarch64__)
    return (tf->spsr & (1ULL << 7)) == 0ULL;
#elif defined(__riscv)
    return (tf->sstatus & (1ULL << 5)) != 0ULL;
#endif
}

static void set_tf_pc(mb_trapframe_t *MB_NONNULL tf, uint64_t pc) {
#if defined(__x86_64__)
    tf->rip = pc;
#elif defined(__aarch64__)
    tf->elr = pc;
#elif defined(__riscv)
    tf->sepc = pc;
#endif
}

static mb_trap_info_t decode_trap(const mb_trapframe_t *MB_NONNULL tf) {
    mb_trap_info_t info = {
        .kind = MB_TRAP_UNKNOWN,
        .pc = arch_tf_pc(tf),
    };

#if defined(__x86_64__)
    info.raw_cause = tf->trapno;
    info.from_user = (tf->cs & 3ULL) == 3ULL;
    if (tf->trapno >= 32ULL) {
        info.kind = MB_TRAP_IRQ;
        info.vector = (uint32_t)tf->trapno;
    } else if (tf->trapno == 14ULL) {
        info.kind = MB_TRAP_PAGE_FAULT;
        uint64_t cr2 = 0;
        /* Sound: CR2 holds the faulting linear address on x86-64 #PF. */
        __asm__ volatile("movq %%cr2, %0" : "=r"(cr2));
        info.fault_addr = cr2;
        info.is_write = (tf->err & 2ULL) != 0ULL;
        info.is_exec = (tf->err & 16ULL) != 0ULL;
    } else if (tf->trapno == 2ULL) {
        info.kind = MB_TRAP_NMI;
    } else if (tf->trapno == 3ULL) {
        info.kind = MB_TRAP_BREAKPOINT;
    } else if (tf->trapno == 6ULL) {
        info.kind = MB_TRAP_ILLEGAL;
    } else if (tf->trapno == 8ULL) {
        info.kind = MB_TRAP_DOUBLE_FAULT;
    } else if (tf->trapno == 0ULL) {
        info.kind = MB_TRAP_ARITHMETIC;
    }
#elif defined(__aarch64__)
    info.raw_cause = tf->esr;
    info.fault_addr = tf->far;
    info.from_user = (tf->spsr & 0xfULL) == 0ULL;
    if (tf->esr == 0xdead0001ULL) {
        info.kind = MB_TRAP_IRQ;
        info.vector = 0U;
    } else {
        uint32_t ec = (uint32_t)((tf->esr >> 26) & 0x3fU);
        if (ec == 0x24U || ec == 0x25U || ec == 0x20U || ec == 0x21U) {
            info.kind = MB_TRAP_PAGE_FAULT;
            info.is_write = (tf->esr & (1ULL << 6)) != 0ULL;
            info.is_exec = (ec == 0x20U || ec == 0x21U);
        } else if (ec == 0x3cU) {
            info.kind = MB_TRAP_BREAKPOINT;
        } else if (ec == 0x15U) {
            info.kind = MB_TRAP_SYSCALL;
        } else {
            info.kind = MB_TRAP_ILLEGAL;
        }
    }
#elif defined(__riscv)
    info.raw_cause = tf->scause;
    info.fault_addr = tf->stval;
    info.from_user = (tf->sstatus & (1ULL << 8)) == 0ULL;
    if ((tf->scause >> 63) != 0ULL) {
        info.kind = MB_TRAP_IRQ;
        info.vector = (uint32_t)(tf->scause & 0x7fffffffffffffffULL);
    } else {
        uint64_t code = tf->scause;
        if (code == 12ULL || code == 13ULL || code == 15ULL) {
            info.kind = MB_TRAP_PAGE_FAULT;
            info.is_write = (code == 15ULL);
            info.is_exec = (code == 12ULL);
        } else if (code == 3ULL) {
            info.kind = MB_TRAP_BREAKPOINT;
        } else if (code == 2ULL) {
            info.kind = MB_TRAP_ILLEGAL;
        } else if (code == 8ULL) {
            info.kind = MB_TRAP_SYSCALL;
        }
    }
#endif

    if (arch_percpu()->on_emergency_stack != 0ULL && info.kind != MB_TRAP_NMI &&
        info.kind != MB_TRAP_IRQ) {
        info.kind = MB_TRAP_STACK_OVERFLOW;
    }
    return info;
}

void arch_syscall_enter(mb_trapframe_t *MB_NONNULL tf) {
    arch_irq_enable();
    if (g_handlers_ready && g_handlers.on_syscall != nullptr) {
        g_handlers.on_syscall(tf);
    }
    if (g_handlers_ready && g_handlers.before_user_return != nullptr) {
        g_handlers.before_user_return(tf);
    }
    arch_irq_disable();
}

void arch_trap_enter(mb_trapframe_t *MB_NONNULL tf) {
    mb_trap_info_t info = decode_trap(tf);

    if (info.kind == MB_TRAP_NMI) {
        if (g_handlers_ready && g_handlers.on_nmi != nullptr) {
            g_handlers.on_nmi(tf);
        }
        return;
    }

    if (info.kind == MB_TRAP_IRQ) {
        if (g_handlers_ready) {
            g_handlers.on_irq(info.vector, tf);
            if (g_handlers.before_return != nullptr && arch_tf_irq_was_enabled(tf) &&
                arch_percpu()->on_emergency_stack == 0ULL) {
                g_handlers.before_return(tf);
            }
            if (info.from_user && g_handlers.before_user_return != nullptr) {
                arch_irq_enable();
                g_handlers.before_user_return(tf);
                arch_irq_disable();
            }
        }
        return;
    }

    if (info.kind == MB_TRAP_SYSCALL && info.from_user) {
#if defined(__riscv)
        tf->sepc += 4ULL; /* RISC-V sepc points at ecall; advance past 4-byte instruction. */
#endif
        arch_syscall_enter(tf);
        return;
    }

    /* Kernel page fault at a .fixups PC:
     * If faulting on a user address, try demand-paging/COW via on_trap first! */
    if (info.kind == MB_TRAP_PAGE_FAULT && !info.from_user) {
        uint64_t resume = lookup_fixup(info.pc);
        if (resume != 0ULL) {
            if (info.fault_addr < MB_USER_MAX_VA && g_handlers_ready &&
                g_handlers.on_trap(&info, tf) == MB_TRAP_HANDLED) {
                return;
            }
            set_tf_pc(tf, resume);
            return;
        }
    }

    if (g_handlers_ready && g_handlers.on_trap(&info, tf) == MB_TRAP_HANDLED) {
        if (g_handlers.before_return != nullptr && arch_tf_irq_was_enabled(tf) &&
            arch_percpu()->on_emergency_stack == 0ULL) {
            g_handlers.before_return(tf);
        }
        if (info.from_user && g_handlers.before_user_return != nullptr) {
            arch_irq_enable();
            g_handlers.before_user_return(tf);
            arch_irq_disable();
        }
        return;
    }

    mb_logf("UNHANDLED TRAP kind=%u cause=0x%llx pc=0x%llx addr=0x%llx sp=0x%llx\n",
            (unsigned int)info.kind, (unsigned long long)info.raw_cause,
            (unsigned long long)info.pc, (unsigned long long)info.fault_addr,
            (unsigned long long)arch_tf_sp(tf));
    mb_platform_panic("unhandled kernel trap");
}
