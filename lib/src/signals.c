/* SPDX-License-Identifier: BSD-2-Clause */
/* Copyright (c) 2026, James R Kane */
/*
 * Pure C23 FreeBSD 128-signal state machine (docs/lld/process-lifecycle.md).
 * Zero raw-boundary lines, host-testable.
 */

#include <lib/signals.h>
#include <mb/mem.h>

static inline bool sig_valid(int sig) {
    return sig >= 1 && sig <= MB_NSIG;
}

static inline bool sig_uncatchable(int sig) {
    return sig == MB_SIGKILL || sig == MB_SIGSTOP;
}

void mb_sigset_empty(mb_sigset_t *MB_NONNULL s) {
    memset(s, 0, sizeof(*s));
}

void mb_sigset_add(mb_sigset_t *MB_NONNULL s, int sig) {
    if (!sig_valid(sig)) {
        return;
    }
    uint32_t idx = (uint32_t)(sig - 1);
    s->bits[idx / 32U] |= (1U << (idx % 32U));
}

void mb_sigset_del(mb_sigset_t *MB_NONNULL s, int sig) {
    if (!sig_valid(sig)) {
        return;
    }
    uint32_t idx = (uint32_t)(sig - 1);
    s->bits[idx / 32U] &= ~(1U << (idx % 32U));
}

bool mb_sigset_has(const mb_sigset_t *MB_NONNULL s, int sig) {
    if (!sig_valid(sig)) {
        return false;
    }
    uint32_t idx = (uint32_t)(sig - 1);
    return (s->bits[idx / 32U] & (1U << (idx % 32U))) != 0U;
}

enum mb_sig_disp mb_sig_default_disp(int sig) {
    switch (sig) {
    case MB_SIGCHLD:
    case MB_SIGURG:
    case MB_SIGWINCH:
    case MB_SIGINFO:
        return MB_SIGDISP_IGNORE;
    case MB_SIGSTOP:
    case MB_SIGTSTP:
    case MB_SIGTTIN:
    case MB_SIGTTOU:
        return MB_SIGDISP_STOP;
    case MB_SIGCONT:
        return MB_SIGDISP_CONT;
    case MB_SIGQUIT:
    case MB_SIGILL:
    case MB_SIGTRAP:
    case MB_SIGABRT:
    case MB_SIGFPE:
    case MB_SIGBUS:
    case MB_SIGSEGV:
    case MB_SIGSYS:
        return MB_SIGDISP_CORE;
    default:
        return MB_SIGDISP_TERM;
    }
}

void mb_sigstate_init(mb_sigstate_t *MB_NONNULL st) {
    memset(st, 0, sizeof(*st));
}

void mb_sigstate_on_exec(mb_sigstate_t *MB_NONNULL st) {
    /* On execve: caught signals reset to SIG_DFL; SIG_IGN remains ignored. */
    for (int i = 0; i < MB_NSIG; i++) {
        if (st->actions[i].handler != MB_SIG_DFL && st->actions[i].handler != MB_SIG_IGN) {
            st->actions[i].handler = MB_SIG_DFL;
            st->actions[i].flags = 0U;
            mb_sigset_empty(&st->actions[i].mask);
        }
    }
}

mb_errno_t mb_sigstate_set_action(mb_sigstate_t *MB_NONNULL st, int sig,
                                  const mb_sigact_t *MB_NULLABLE act,
                                  mb_sigact_t *MB_NULLABLE old_out) {
    if (!sig_valid(sig)) {
        return MB_EINVAL;
    }
    if (old_out != nullptr) {
        *old_out = st->actions[sig - 1];
    }
    if (act == nullptr) {
        return MB_OK;
    }
    if (sig_uncatchable(sig)) {
        return MB_EINVAL;
    }
    mb_sigact_t clean = *act;
    mb_sigset_del(&clean.mask, MB_SIGKILL);
    mb_sigset_del(&clean.mask, MB_SIGSTOP);
    st->actions[sig - 1] = clean;

    /* Setting SIG_IGN (or SIG_DFL for default-ignored signal) discards pending instances. */
    if (clean.handler == MB_SIG_IGN ||
        (clean.handler == MB_SIG_DFL && mb_sig_default_disp(sig) == MB_SIGDISP_IGNORE)) {
        mb_sigset_del(&st->pending, sig);
    }
    return MB_OK;
}

mb_errno_t mb_sigstate_procmask(mb_sigstate_t *MB_NONNULL st, int how,
                                const mb_sigset_t *MB_NULLABLE set,
                                mb_sigset_t *MB_NULLABLE old_out) {
    if (old_out != nullptr) {
        *old_out = st->blocked;
    }
    if (set == nullptr) {
        return MB_OK;
    }
    if (how == MB_SIG_BLOCK) {
        for (size_t i = 0U; i < 4U; i++) {
            st->blocked.bits[i] |= set->bits[i];
        }
    } else if (how == MB_SIG_UNBLOCK) {
        for (size_t i = 0U; i < 4U; i++) {
            st->blocked.bits[i] &= ~set->bits[i];
        }
    } else if (how == MB_SIG_SETMASK) {
        st->blocked = *set;
    } else {
        return MB_EINVAL;
    }
    mb_sigset_del(&st->blocked, MB_SIGKILL);
    mb_sigset_del(&st->blocked, MB_SIGSTOP);
    return MB_OK;
}

bool mb_sigstate_post(mb_sigstate_t *MB_NONNULL st, int sig) {
    if (!sig_valid(sig)) {
        return false;
    }
    const mb_sigact_t *act = &st->actions[sig - 1];
    if (!sig_uncatchable(sig)) {
        if (act->handler == MB_SIG_IGN) {
            return false;
        }
        if (act->handler == MB_SIG_DFL && mb_sig_default_disp(sig) == MB_SIGDISP_IGNORE) {
            return false;
        }
    }
    mb_sigset_add(&st->pending, sig);
    return !mb_sigset_has(&st->blocked, sig);
}

bool mb_sigstate_has_deliverable(const mb_sigstate_t *MB_NONNULL st) {
    for (size_t i = 0U; i < 4U; i++) {
        if ((st->pending.bits[i] & ~st->blocked.bits[i]) != 0U) {
            return true;
        }
    }
    return false;
}

bool mb_sigstate_dequeue(mb_sigstate_t *MB_NONNULL st, mb_sig_delivery_t *MB_NONNULL out) {
    for (int sig = 1; sig <= MB_NSIG; sig++) {
        if (!mb_sigset_has(&st->pending, sig) || mb_sigset_has(&st->blocked, sig)) {
            continue;
        }
        mb_sigset_del(&st->pending, sig);
        mb_sigact_t *act = &st->actions[sig - 1];
        memset(out, 0, sizeof(*out));
        out->signo = sig;
        out->old_mask = st->blocked;

        if (sig_uncatchable(sig) || act->handler == MB_SIG_DFL) {
            out->disp = mb_sig_default_disp(sig);
            return true;
        }
        if (act->handler == MB_SIG_IGN) {
            out->disp = MB_SIGDISP_IGNORE;
            return true;
        }
        out->disp = MB_SIGDISP_CATCH;
        out->handler = act->handler;
        out->flags = act->flags;

        /* Apply handler's sa_mask (+ self unless SA_NODEFER). */
        for (size_t i = 0U; i < 4U; i++) {
            st->blocked.bits[i] |= act->mask.bits[i];
        }
        if ((act->flags & MB_SA_NODEFER) == 0U) {
            mb_sigset_add(&st->blocked, sig);
        }
        mb_sigset_del(&st->blocked, MB_SIGKILL);
        mb_sigset_del(&st->blocked, MB_SIGSTOP);

        if ((act->flags & MB_SA_RESETHAND) != 0U) {
            act->handler = MB_SIG_DFL;
            act->flags &= ~MB_SA_RESETHAND;
        }
        return true;
    }
    return false;
}
