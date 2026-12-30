/* SPDX-License-Identifier: BSD-2-Clause */
/* Copyright (c) 2026, James R Kane */
/*
 * Signal delivery on user return, sigfastblock deferral, job-control
 * stop/continue, user exception -> signal mapping, and sigreturn(2) frame
 * restoration (docs/lld/signals-and-terminals.md). Zero raw-boundary lines.
 */

#include <arch/address_map.h>
#include <arch/user.h>
#include <mb/log.h>
#include <services/proc.h>

constexpr uint32_t MB_SIGFASTBLOCK_PEND = 0x01U;
constexpr uint32_t MB_SIGFASTBLOCK_INC = 0x10U;

static mb_sig_abi_ops_t g_sig_abi = {};
static bool g_sig_abi_ready = false;

void mb_proc_set_sig_abi(const mb_sig_abi_ops_t *MB_NONNULL ops) {
    g_sig_abi = *ops;
    g_sig_abi_ready = true;
}

void mb_proc_before_user_return(mb_trapframe_t *MB_NONNULL tf) {
    mb_proc_t *p = mb_current_proc();
    if (p == nullptr) {
        return;
    }
    if ((atomic_load_explicit(&p->fast_flags, memory_order_acquire) & MB_PFLAG_SIGPEND) == 0U) {
        return;
    }
    mb_proc_thread_t *pt = mb_current_proc_thread();
    if (pt != nullptr) {
        pt->last_tf = *tf;
    }

    for (;;) {
        /* Check sigfastblock before dequeuing asynchronous signals. */
        mb_spin_lock(&p->lock);
        uint64_t sfb_ua = (pt != nullptr && pt->sigfastblock_ua != 0ULL) ? pt->sigfastblock_ua
                                                                         : p->sigfastblock_ua;
        bool has_deliv = mb_sigstate_has_deliverable(&p->sigs);
        if (!has_deliv && !p->sigsuspend_active) {
            atomic_fetch_and_explicit(&p->fast_flags, ~MB_PFLAG_SIGPEND, memory_order_release);
            mb_spin_unlock(&p->lock);
            return;
        }
        mb_spin_unlock(&p->lock);

        if (has_deliv && sfb_ua != 0ULL) {
            uint32_t word = 0U;
            if (mb_is_ok(arch_copyin(sfb_ua, &word, sizeof(word))) &&
                word >= MB_SIGFASTBLOCK_INC) {
                uint32_t marked = word | MB_SIGFASTBLOCK_PEND;
                (void)arch_copyout(&marked, sfb_ua, sizeof(marked));
                return;
            }
        }

        mb_sig_delivery_t del = {};
        mb_spin_lock(&p->lock);
        bool has = mb_sigstate_dequeue(&p->sigs, &del);
        if (p->sigsuspend_active) {
            if (has) {
                del.old_mask = p->sigsuspend_saved_mask;
            }
            for (size_t i = 0U; i < 4U; i++) {
                p->sigs.blocked.bits[i] |= p->sigsuspend_saved_mask.bits[i];
            }
            if (!has) {
                p->sigs.blocked = p->sigsuspend_saved_mask;
            }
            p->sigsuspend_active = false;
        }
        if (!has && !mb_sigstate_has_deliverable(&p->sigs)) {
            atomic_fetch_and_explicit(&p->fast_flags, ~MB_PFLAG_SIGPEND, memory_order_release);
        }
        mb_spin_unlock(&p->lock);
        if (!has) {
            return;
        }

        if (del.disp == MB_SIGDISP_IGNORE || del.disp == MB_SIGDISP_CONT) {
            continue;
        }
        if (del.disp == MB_SIGDISP_TERM || del.disp == MB_SIGDISP_CORE) {
            mb_proc_exit(p, 0, del.signo);
        }
        if (del.disp == MB_SIGDISP_STOP) {
            /* Job-control / ptrace stop: sleep until SIGCONT or PT_CONTINUE. */
            mb_sleepable_t can_sleep = {};
            mb_sleepable_acquire(&can_sleep);
            mb_spin_lock(&p->lock);
            p->state = MB_PROC_STOPPED;
            p->stop_sig = del.signo;
            p->stop_reported = false;
            mb_spin_unlock(&p->lock);

            if (p->parent != nullptr) {
                mb_proc_post_signal(p->parent, MB_SIGCHLD);
            }

            mb_spin_lock(&p->lock);
            while (p->state == MB_PROC_STOPPED) {
                mb_wait_sleep(&p->lock, &p->stop_waiters, 0ULL, &can_sleep);
            }
            mb_spin_unlock(&p->lock);
            mb_sleepable_release(&can_sleep);
            if (pt != nullptr) {
                *tf = pt->last_tf;
            }
            continue;
        }
        if (del.disp == MB_SIGDISP_CATCH) {
            if (!g_sig_abi_ready) {
                mb_proc_exit(p, 0, del.signo);
            }
            uint64_t new_sp = 0ULL;
            uint64_t si_ua = 0ULL;
            uint64_t uc_ua = 0ULL;
            mb_errno_t err = g_sig_abi.build_sigframe(tf, del.signo, del.handler, &del.old_mask,
                                                      &new_sp, &si_ua, &uc_ua);
            if (mb_is_err(err)) {
                mb_proc_exit(p, 0, MB_SIGSEGV);
            }
            arch_tf_set_signal_call(tf, del.handler, MB_SHARED_PAGE_VA, new_sp, del.signo, si_ua,
                                    uc_ua);
            return;
        }
    }
}

void mb_proc_on_user_exception(const mb_trap_info_t *MB_NONNULL info,
                               mb_trapframe_t *MB_NONNULL tf) {
    (void)tf;
    mb_proc_t *p = mb_current_proc();
    if (p == nullptr) {
        mb_platform_panic("user exception without current process");
    }
    int sig = MB_SIGSEGV;
    switch (info->kind) {
    case MB_TRAP_PAGE_FAULT:
        sig = MB_SIGSEGV;
        break;
    case MB_TRAP_ILLEGAL:
        sig = MB_SIGILL;
        break;
    case MB_TRAP_ARITHMETIC:
        sig = MB_SIGFPE;
        break;
    case MB_TRAP_BREAKPOINT:
        sig = MB_SIGTRAP;
        break;
    case MB_TRAP_ALIGNMENT:
        sig = MB_SIGBUS;
        break;
    case MB_TRAP_UNKNOWN:
    case MB_TRAP_IRQ:
    case MB_TRAP_NMI:
    case MB_TRAP_SYSCALL:
    case MB_TRAP_DOUBLE_FAULT:
    case MB_TRAP_STACK_OVERFLOW:
        sig = MB_SIGSEGV;
        break;
    }
    uint64_t usp = arch_tf_sp(tf);
    uint64_t uret = 0ULL;
    (void)arch_copyin(usp, &uret, sizeof(uret));
    mb_logf("user fault pid=%d (%s) kind=%u w=%u x=%u pc=0x%llx addr=0x%llx sp=0x%llx ret=0x%llx -> sig=%d\n",
            (int)p->pid, p->comm, (unsigned int)info->kind, info->is_write ? 1U : 0U,
            info->is_exec ? 1U : 0U, (unsigned long long)info->pc,
            (unsigned long long)info->fault_addr, (unsigned long long)usp,
            (unsigned long long)uret, sig);
    mb_proc_post_signal(p, sig);
}

mb_errno_t mb_proc_sigreturn(mb_proc_t *MB_NONNULL p, uint64_t uctx_ua,
                             mb_trapframe_t *MB_NONNULL tf) {
    if (!g_sig_abi_ready) {
        return MB_ENOSYS;
    }
    mb_sigset_t restored_mask = {};
    mb_errno_t err = g_sig_abi.restore_sigframe(uctx_ua, tf, &restored_mask);
    if (mb_is_err(err)) {
        return err;
    }
    mb_spin_lock(&p->lock);
    (void)mb_sigstate_procmask(&p->sigs, MB_SIG_SETMASK, &restored_mask, nullptr);
    mb_spin_unlock(&p->lock);
    return MB_OK;
}
