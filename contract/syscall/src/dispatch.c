/* SPDX-License-Identifier: BSD-2-Clause */
/* Copyright (c) 2026, James R Kane */
/*
 * Layer 6 FreeBSD syscall entry, Capsicum capability-mode gating, domain
 * dispatch, and log-once ENOSYS reporting (docs/lld/syscall-path.md).
 */

#include "syscall_priv.h"
#include <contract/syscall.h>
#include <mb/log.h>
#include <mb/mem.h>
#include "syscalls.h"

const mb_boot_info_t *MB_NULLABLE g_syscall_boot_info = nullptr;
const mb_graph_t *MB_NULLABLE g_syscall_machine_graph = nullptr;
static atomic_uint_least8_t g_enosys_logged[MB_SYSCALL_MAX];

void mb_syscall_set_graph(const mb_graph_t *MB_NONNULL graph) {
    g_syscall_machine_graph = graph;
}

static void syscall_on_timer_tick(void) {
    mb_tty_poll_rx();
    mb_proc_itimer_tick();
}

void mb_syscall_init(const mb_boot_info_t *MB_NONNULL boot_info) {
    g_syscall_boot_info = boot_info;
    for (size_t i = 0U; i < MB_SYSCALL_MAX; i++) {
        atomic_init(&g_enosys_logged[i], 0U);
    }
    mb_proc_set_sig_abi(&g_freebsd_sig_abi);
    mb_user_hooks_t hooks = {
        .on_syscall = mb_syscall_dispatch,
        .on_user_exception = mb_proc_on_user_exception,
        .before_user_return = mb_proc_before_user_return,
        .on_timer_tick = syscall_on_timer_tick,
    };
    mb_exec_set_user_hooks(&hooks);
}

void mb_syscall_dispatch(mb_trapframe_t *MB_NONNULL tf) {
    mb_proc_t *p = mb_current_proc();
    if (p == nullptr) {
        arch_tf_set_syscall_err(tf, ENOSYS);
        return;
    }

    uint32_t num = 0U;
    uint64_t args[8] = {};
    mb_errno_t dec_err = arch_tf_get_syscall(tf, &num, args);
    if (mb_is_err(dec_err)) {
        arch_tf_set_syscall_err(tf, dec_err.code);
        return;
    }

    uint32_t fflags = atomic_load_explicit(&p->fast_flags, memory_order_relaxed);
    if ((fflags & MB_PFLAG_KTRACE) == 0U) {
        if (num == SYS_getpid) {
            arch_tf_set_syscall_ok(tf, (uint64_t)(uint32_t)p->pid, (uint64_t)(uint32_t)p->ppid,
                                   true);
            return;
        }
        if (num == SYS_getppid) {
            arch_tf_set_syscall_ok(tf, (uint64_t)(uint32_t)p->ppid, 0ULL, false);
            return;
        }
    }

    const mb_syscall_desc_t *desc =
        (num < MB_SYSCALL_MAX) ? mb_syscall_lookup((uint16_t)num) : nullptr;
    if (desc == nullptr) {
        mb_logf("syscall: unknown number %u from pid=%d (%s) -> SIGSYS\n", (unsigned int)num,
                (int)p->pid, p->comm);
        mb_proc_post_signal(p, MB_SIGSYS);
        arch_tf_set_syscall_err(tf, ENOSYS);
        return;
    }

    if ((fflags & MB_PFLAG_CAPMODE) != 0U && !desc->cap_enabled) {
        arch_tf_set_syscall_err(tf, ECAPMODE);
        return;
    }

    mb_sysret_t ret = {};
    mb_errno_t err = MB_OK;
    mb_sleepable_t can_sleep = {};
    mb_sleepable_acquire(&can_sleep);

    bool trace_sc = false;
    if ((fflags & MB_PFLAG_KTRACE) != 0U) {
        mb_spin_lock(&p->lock);
        trace_sc = (p->ktrace_file != nullptr) && ((p->ktrace_facs & KTRFAC_SYSCALL) != 0);
        mb_spin_unlock(&p->lock);
    }
    if (trace_sc) {
        struct {
            int16_t code;
            int16_t narg;
            uint64_t args[4];
        } ktr_sc = {
            .code = (int16_t)num,
            .narg = 4,
            .args = { args[0], args[1], args[2], args[3] },
        };
        mb_proc_ktrace_emit(p, KTR_SYSCALL, &ktr_sc, sizeof(ktr_sc), &can_sleep);
    }

    bool handled = mb_sys_dispatch_proc(p, num, args, tf, &ret, &err, &can_sleep) ||
                   mb_sys_dispatch_vfs(p, num, args, &ret, &err, &can_sleep) ||
                   mb_sys_dispatch_mem(p, num, args, &ret, &err, &can_sleep) ||
                   mb_sys_dispatch_event(p, num, args, &ret, &err, &can_sleep) ||
                   mb_sys_dispatch_net(p, num, args, &ret, &err, &can_sleep) ||
                   mb_sys_dispatch_ipc(p, num, args, &ret, &err, &can_sleep) ||
                   mb_sys_dispatch_jail(p, num, args, &ret, &err, &can_sleep) ||
                   mb_sys_dispatch_security(p, num, args, tf, &ret, &err, &can_sleep) ||
                   mb_sys_dispatch_sysctl(p, num, args, &ret, &err, &can_sleep);

    if (handled && !ret.skip_ret) {
        mb_sys_audit_hook(p, num, args, err, ret.r0, &can_sleep);
    }

    if (trace_sc) {
        struct {
            int16_t code;
            int16_t error;
            uint64_t retval;
        } ktr_ret = {
            .code = (int16_t)num,
            .error = (int16_t)err.code,
            .retval = ret.r0,
        };
        mb_proc_ktrace_emit(p, KTR_SYSRET, &ktr_ret, sizeof(ktr_ret), &can_sleep);
    }

    mb_sleepable_release(&can_sleep);

    if (!handled) {
        uint8_t prev = atomic_exchange_explicit(&g_enosys_logged[num], 1U, memory_order_relaxed);
        if (prev == 0U) {
            mb_logf("syscall: ENOSYS #%u (%s) from pid=%d (%s)\n", (unsigned int)num, desc->symbol,
                    (int)p->pid, p->comm);
        }
        arch_tf_set_syscall_err(tf, ENOSYS);
        return;
    }

    if (ret.skip_ret) {
        return;
    }
    if (err.code == ERESTART) {
        arch_tf_set_syscall_restart(tf);
        return;
    }
    if (mb_is_err(err)) {
        arch_tf_set_syscall_err(tf, err.code);
    } else {
        arch_tf_set_syscall_ok(tf, ret.r0, ret.r1, ret.has_r1);
    }
}
