/* SPDX-License-Identifier: BSD-2-Clause */
/* Copyright (c) 2026, James R Kane */
/*
 * Pure C23 FreeBSD 128-signal state machine (masks, pending sets, sigaction,
 * default actions, SA_RESTART / SA_RESETHAND / SA_NOCLDWAIT).
 * Zero raw-boundary lines, host-testable (docs/lld/process-lifecycle.md).
 */

#ifndef MB_LIB_SIGNALS_H
#define MB_LIB_SIGNALS_H

#include <mb/types.h>

constexpr int MB_NSIG = 128;

/* Standard FreeBSD signal numbers (matching sys/signal.h). */
constexpr int MB_SIGHUP = 1;
constexpr int MB_SIGINT = 2;
constexpr int MB_SIGQUIT = 3;
constexpr int MB_SIGILL = 4;
constexpr int MB_SIGTRAP = 5;
constexpr int MB_SIGABRT = 6;
constexpr int MB_SIGFPE = 8;
constexpr int MB_SIGKILL = 9;
constexpr int MB_SIGBUS = 10;
constexpr int MB_SIGSEGV = 11;
constexpr int MB_SIGSYS = 12;
constexpr int MB_SIGPIPE = 13;
constexpr int MB_SIGALRM = 14;
constexpr int MB_SIGTERM = 15;
constexpr int MB_SIGURG = 16;
constexpr int MB_SIGSTOP = 17;
constexpr int MB_SIGTSTP = 18;
constexpr int MB_SIGCONT = 19;
constexpr int MB_SIGCHLD = 20;
constexpr int MB_SIGTTIN = 21;
constexpr int MB_SIGTTOU = 22;
constexpr int MB_SIGIO = 23;
constexpr int MB_SIGWINCH = 28;
constexpr int MB_SIGINFO = 29;
constexpr int MB_SIGUSR1 = 30;
constexpr int MB_SIGUSR2 = 31;

/* Matches FreeBSD sigset_t (4 x uint32_t = 128 signals). */
typedef struct {
    uint32_t bits[4];
} mb_sigset_t;

constexpr uint64_t MB_SIG_DFL = 0ULL;
constexpr uint64_t MB_SIG_IGN = 1ULL;

/* Matches FreeBSD SA_* flags. */
constexpr uint32_t MB_SA_ONSTACK = 0x0001U;
constexpr uint32_t MB_SA_RESTART = 0x0002U;
constexpr uint32_t MB_SA_RESETHAND = 0x0004U;
constexpr uint32_t MB_SA_NOCLDSTOP = 0x0008U;
constexpr uint32_t MB_SA_NODEFER = 0x0010U;
constexpr uint32_t MB_SA_NOCLDWAIT = 0x0020U;
constexpr uint32_t MB_SA_SIGINFO = 0x0040U;

/* Matches FreeBSD SIG_BLOCK/SIG_UNBLOCK/SIG_SETMASK. */
constexpr int MB_SIG_BLOCK = 1;
constexpr int MB_SIG_UNBLOCK = 2;
constexpr int MB_SIG_SETMASK = 3;

enum mb_sig_disp : uint8_t {
    MB_SIGDISP_IGNORE = 0,
    MB_SIGDISP_TERM,
    MB_SIGDISP_CORE,
    MB_SIGDISP_STOP,
    MB_SIGDISP_CONT,
    MB_SIGDISP_CATCH,
};

typedef struct {
    uint64_t handler; /* MB_SIG_DFL, MB_SIG_IGN, or user handler VA */
    uint32_t flags;
    mb_sigset_t mask;
} mb_sigact_t;

typedef struct {
    mb_sigact_t actions[128];
    mb_sigset_t pending;
    mb_sigset_t blocked;
} mb_sigstate_t;

typedef struct {
    int signo;
    enum mb_sig_disp disp;
    uint64_t handler;
    uint32_t flags;
    mb_sigset_t old_mask;
} mb_sig_delivery_t;

void mb_sigset_empty(mb_sigset_t *MB_NONNULL s);
void mb_sigset_add(mb_sigset_t *MB_NONNULL s, int sig);
void mb_sigset_del(mb_sigset_t *MB_NONNULL s, int sig);
bool mb_sigset_has(const mb_sigset_t *MB_NONNULL s, int sig);

void mb_sigstate_init(mb_sigstate_t *MB_NONNULL st);
void mb_sigstate_on_exec(mb_sigstate_t *MB_NONNULL st);
enum mb_sig_disp mb_sig_default_disp(int sig);

[[nodiscard]] mb_errno_t mb_sigstate_set_action(mb_sigstate_t *MB_NONNULL st, int sig,
                                                const mb_sigact_t *MB_NULLABLE act,
                                                mb_sigact_t *MB_NULLABLE old_out);
[[nodiscard]] mb_errno_t mb_sigstate_procmask(mb_sigstate_t *MB_NONNULL st, int how,
                                              const mb_sigset_t *MB_NULLABLE set,
                                              mb_sigset_t *MB_NULLABLE old_out);
bool mb_sigstate_post(mb_sigstate_t *MB_NONNULL st, int sig);
bool mb_sigstate_has_deliverable(const mb_sigstate_t *MB_NONNULL st);
bool mb_sigstate_dequeue(mb_sigstate_t *MB_NONNULL st, mb_sig_delivery_t *MB_NONNULL out);

#endif /* MB_LIB_SIGNALS_H */
