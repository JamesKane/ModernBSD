/* SPDX-License-Identifier: BSD-2-Clause */
/* Copyright (c) 2026, James R Kane */
/*
 * FreeBSD process, signal, credential, rlimit, Capsicum, and sysarch syscalls,
 * plus FreeBSD siginfo_t/ucontext_t signal-frame marshaling. Zero raw lines.
 */

#include "syscall_priv.h"
#include <arch/address_map.h>
#include <arch/boot.h>
#include <core/mem.h>
#include <mb/log.h>
#include <mb/mem.h>

/* ---------------- FreeBSD Signal Frame ABI Marshalers ---------------- */

static mb_errno_t freebsd_build_sigframe(const mb_trapframe_t *MB_NONNULL tf, int signo,
                                         uint64_t handler, const mb_sigset_t *MB_NONNULL oldmask,
                                         uint64_t *MB_NONNULL out_new_sp,
                                         uint64_t *MB_NONNULL out_siginfo_ua,
                                         uint64_t *MB_NONNULL out_uctx_ua) {
    (void)handler;
    ucontext_t *uc = (ucontext_t *)mb_kmalloc(sizeof(*uc), alignof(ucontext_t));
    siginfo_t *si = (siginfo_t *)mb_kmalloc(sizeof(*si), alignof(siginfo_t));
    if (uc == nullptr || si == nullptr) {
        if (uc != nullptr) {
            mb_kfree(uc, sizeof(*uc), alignof(ucontext_t));
        }
        if (si != nullptr) {
            mb_kfree(si, sizeof(*si), alignof(siginfo_t));
        }
        return MB_ENOMEM;
    }
    memset(uc, 0, sizeof(*uc));
    memset(si, 0, sizeof(*si));

    si->si_signo = signo;
    memcpy(uc->uc_sigmask.__bits, oldmask->bits, sizeof(oldmask->bits));

    /* Store sanitized architectural trapframe into ucontext_t.uc_mcontext. */
    uint64_t mregs[sizeof(ucontext_t) / sizeof(uint64_t)];
    memset(mregs, 0, sizeof(mregs));
    size_t cap_u64 = sizeof(uc->uc_mcontext) / sizeof(uint64_t);
    arch_tf_to_mcontext_regs(tf, mregs, cap_u64);
    memcpy(&uc->uc_mcontext, mregs, cap_u64 * sizeof(uint64_t));

    uint64_t sp = arch_tf_sp(tf);
#if defined(__x86_64__)
    sp -= 128ULL; /* Respect x86-64 System V 128-byte red zone */
#endif
    uint64_t si_ua = (sp - sizeof(siginfo_t)) & ~15ULL;
    uint64_t uc_ua = (si_ua - sizeof(ucontext_t)) & ~15ULL;

    mb_errno_t err = arch_copyout(si, si_ua, sizeof(*si));
    if (!mb_is_err(err)) {
        err = arch_copyout(uc, uc_ua, sizeof(*uc));
    }

    uint64_t new_sp = uc_ua;
#if defined(__x86_64__)
    /* Push sigcode return address right below ucontext_t so ret pops into sigcode with rsp == uc_ua. */
    if (!mb_is_err(err)) {
        new_sp = uc_ua - 8ULL;
        uint64_t ret_addr = MB_SHARED_PAGE_VA;
        err = arch_copyout(&ret_addr, new_sp, sizeof(ret_addr));
    }
#endif

    mb_kfree(uc, sizeof(*uc), alignof(ucontext_t));
    mb_kfree(si, sizeof(*si), alignof(siginfo_t));
    if (mb_is_err(err)) {
        return err;
    }

    *out_new_sp = new_sp;
    *out_siginfo_ua = si_ua;
    *out_uctx_ua = uc_ua;
    return MB_OK;
}

static mb_errno_t freebsd_restore_sigframe(uint64_t uctx_ua, mb_trapframe_t *MB_NONNULL tf,
                                           mb_sigset_t *MB_NONNULL out_mask) {
    ucontext_t *uc = (ucontext_t *)mb_kmalloc(sizeof(*uc), alignof(ucontext_t));
    if (uc == nullptr) {
        return MB_ENOMEM;
    }
    mb_errno_t err = arch_copyin(uctx_ua, uc, sizeof(*uc));
    if (!mb_is_err(err)) {
        memcpy(out_mask->bits, uc->uc_sigmask.__bits, sizeof(out_mask->bits));
        uint64_t mregs[sizeof(ucontext_t) / sizeof(uint64_t)];
        size_t cap_u64 = sizeof(uc->uc_mcontext) / sizeof(uint64_t);
        memcpy(mregs, &uc->uc_mcontext, cap_u64 * sizeof(uint64_t));
        arch_mcontext_regs_to_tf(tf, mregs, cap_u64);
    }
    mb_kfree(uc, sizeof(*uc), alignof(ucontext_t));
    return err;
}

const mb_sig_abi_ops_t g_freebsd_sig_abi = {
    .build_sigframe = freebsd_build_sigframe,
    .restore_sigframe = freebsd_restore_sigframe,
};

/* ---------------- execve Argument Copy Scratch ---------------- */

constexpr size_t SYS_EXEC_MAX_VEC = 64U;
constexpr size_t SYS_EXEC_STR_POOL = 8192U;

typedef struct {
    char path[256];
    const char *MB_NULLABLE argv[SYS_EXEC_MAX_VEC + 1U];
    const char *MB_NULLABLE envp[SYS_EXEC_MAX_VEC + 1U];
    char pool[SYS_EXEC_STR_POOL];
} exec_copy_buf_t;

static mb_errno_t copy_user_strvec(uint64_t vec_ua, const char *MB_NULLABLE *MB_NONNULL out_vec,
                                   size_t max_entries, char *MB_NONNULL pool, size_t pool_cap,
                                   size_t *MB_NONNULL pool_used) {
    size_t n = 0U;
    if (vec_ua == 0ULL) {
        out_vec[0] = nullptr;
        return MB_OK;
    }
    while (n < max_entries) {
        uint64_t str_ua = 0ULL;
        mb_errno_t err = arch_copyin(vec_ua + n * sizeof(uint64_t), &str_ua, sizeof(str_ua));
        if (mb_is_err(err)) {
            return err;
        }
        if (str_ua == 0ULL) {
            break;
        }
        size_t avail = pool_cap - *pool_used;
        if (avail < 2U) {
            return (mb_errno_t){ E2BIG };
        }
        size_t slen = 0U;
        err = arch_copyinstr(str_ua, pool + *pool_used, avail, &slen);
        if (mb_is_err(err)) {
            return err;
        }
        out_vec[n++] = pool + *pool_used;
        *pool_used += slen + 1U;
    }
    out_vec[n] = nullptr;
    return MB_OK;
}

/* ---------------- Process & Signal Syscalls ---------------- */

bool mb_sys_dispatch_proc(mb_proc_t *MB_NONNULL p, uint32_t num,
                          const uint64_t args[MB_NONNULL static 8], mb_trapframe_t *MB_NONNULL tf,
                          mb_sysret_t *MB_NONNULL ret, mb_errno_t *MB_NONNULL out_err,
                          mb_sleepable_t *MB_NONNULL ctx) MB_REQUIRES(ctx) {
    switch (num) {
    case SYS_exit:
        mb_proc_exit(p, (int)args[0], 0);

    case SYS_fork:
    case SYS_vfork: {
        int32_t cpid = 0;
        mb_errno_t err = mb_proc_fork(p, tf, &cpid, ctx);
        *out_err = err;
        ret->r0 = (uint64_t)(uint32_t)cpid;
        ret->r1 = 0ULL;
        ret->has_r1 = true;
        return true;
    }

    case SYS_execve: {
        exec_copy_buf_t *eb =
            (exec_copy_buf_t *)mb_kmalloc(sizeof(*eb), alignof(exec_copy_buf_t));
        if (eb == nullptr) {
            *out_err = MB_ENOMEM;
            return true;
        }
        memset(eb, 0, sizeof(*eb));
        size_t pool_used = 0U;
        mb_errno_t err = arch_copyinstr(args[0], eb->path, sizeof(eb->path), nullptr);
        if (!mb_is_err(err)) {
            err = copy_user_strvec(args[1], eb->argv, SYS_EXEC_MAX_VEC, eb->pool, sizeof(eb->pool),
                                   &pool_used);
        }
        if (!mb_is_err(err)) {
            err = copy_user_strvec(args[2], eb->envp, SYS_EXEC_MAX_VEC, eb->pool, sizeof(eb->pool),
                                   &pool_used);
        }
        if (!mb_is_err(err)) {
            err = mb_proc_execve(p, eb->path, eb->argv, eb->envp, tf, ctx);
        }
        mb_kfree(eb, sizeof(*eb), alignof(exec_copy_buf_t));
        *out_err = err;
        if (!mb_is_err(err)) {
            ret->skip_ret = true;
        }
        return true;
    }

    case SYS_wait4: {
        int32_t wpid = (int32_t)args[0];
        uint64_t status_ua = args[1];
        uint32_t options = (uint32_t)args[2];
        uint64_t rusage_ua = args[3];

        int32_t got_pid = 0;
        int32_t got_status = 0;
        mb_errno_t err = mb_proc_wait(p, MB_ID_PID, wpid, options, &got_pid, &got_status, ctx);
        if (!mb_is_err(err) && got_pid > 0) {
            if (status_ua != 0ULL) {
                err = arch_copyout(&got_status, status_ua, sizeof(got_status));
            }
            if (!mb_is_err(err) && rusage_ua != 0ULL) {
                struct rusage ru = {};
                err = arch_copyout(&ru, rusage_ua, sizeof(ru));
            }
        }
        *out_err = err;
        ret->r0 = (uint64_t)(uint32_t)got_pid;
        return true;
    }

    case SYS_wait6: {
        idtype_t idtype = (idtype_t)args[0];
        int32_t id = (int32_t)args[1];
        uint64_t status_ua = args[2];
        uint32_t options = (uint32_t)args[3];
        uint64_t wrusage_ua = args[4];
        uint64_t siginfo_ua = args[5];

        enum mb_idtype mit = MB_ID_ALL;
        if (idtype == P_PID) {
            mit = MB_ID_PID;
        } else if (idtype == P_PGID) {
            mit = MB_ID_PGID;
        }

        int32_t got_pid = 0;
        int32_t got_status = 0;
        mb_errno_t err = mb_proc_wait(p, mit, id, options, &got_pid, &got_status, ctx);
        if (!mb_is_err(err) && got_pid > 0) {
            if (status_ua != 0ULL) {
                err = arch_copyout(&got_status, status_ua, sizeof(got_status));
            }
            if (!mb_is_err(err) && wrusage_ua != 0ULL) {
                struct __wrusage wru = {};
                err = arch_copyout(&wru, wrusage_ua, sizeof(wru));
            }
            if (!mb_is_err(err) && siginfo_ua != 0ULL) {
                siginfo_t si = {};
                si.si_signo = SIGCHLD;
                si.si_pid = got_pid;
                if ((got_status & 0x7f) == 0) {
                    si.si_code = CLD_EXITED;
                    si.si_status = (got_status >> 8) & 0xff;
                } else {
                    si.si_code = CLD_KILLED;
                    si.si_status = got_status & 0x7f;
                }
                err = arch_copyout(&si, siginfo_ua, sizeof(si));
            }
        }
        *out_err = err;
        ret->r0 = (uint64_t)(uint32_t)got_pid;
        return true;
    }

    case SYS_getpid:
        ret->r0 = (uint64_t)(uint32_t)p->pid;
        ret->r1 = (uint64_t)(uint32_t)p->ppid;
        ret->has_r1 = true;
        return true;

    case SYS_getppid:
        ret->r0 = (uint64_t)(uint32_t)p->ppid;
        return true;

    case SYS_getpgrp:
        ret->r0 = (uint64_t)(uint32_t)p->pgrp;
        return true;

    case SYS_getpgid: {
        int32_t pg = 0;
        *out_err = mb_proc_getpgid(p, (int32_t)args[0], &pg);
        ret->r0 = (uint64_t)(uint32_t)pg;
        return true;
    }

    case SYS_setpgid:
        *out_err = mb_proc_setpgid(p, (int32_t)args[0], (int32_t)args[1]);
        ret->r0 = 0ULL;
        return true;

    case SYS_setsid: {
        int32_t sid = 0;
        *out_err = mb_proc_setsid(p, &sid);
        ret->r0 = (uint64_t)(uint32_t)sid;
        return true;
    }

    case SYS_getsid: {
        int32_t sid = 0;
        *out_err = mb_proc_getsid(p, (int32_t)args[0], &sid);
        ret->r0 = (uint64_t)(uint32_t)sid;
        return true;
    }

    case SYS_kill:
        *out_err = mb_proc_kill(p, (int32_t)args[0], (int)args[1]);
        ret->r0 = 0ULL;
        return true;

    case SYS_sigaction: {
        int sig = (int)args[0];
        uint64_t act_ua = args[1];
        uint64_t oact_ua = args[2];
        mb_sigact_t new_act = {};
        mb_sigact_t old_act = {};

        if (act_ua != 0ULL) {
            struct sigaction sa = {};
            mb_errno_t err = arch_copyin(act_ua, &sa, sizeof(sa));
            if (mb_is_err(err)) {
                *out_err = err;
                return true;
            }
            new_act.handler = (uint64_t)(uintptr_t)sa.sa_handler;
            new_act.flags = (uint32_t)sa.sa_flags;
            memcpy(new_act.mask.bits, sa.sa_mask.__bits, sizeof(new_act.mask.bits));
        }

        mb_spin_lock(&p->lock);
        mb_errno_t err = mb_sigstate_set_action(&p->sigs, sig, act_ua != 0ULL ? &new_act : nullptr,
                                                oact_ua != 0ULL ? &old_act : nullptr);
        mb_spin_unlock(&p->lock);

        if (!mb_is_err(err) && oact_ua != 0ULL) {
            struct sigaction osa = {};
            osa.sa_handler = (__sighandler_t *)(uintptr_t)old_act.handler;
            osa.sa_flags = (int)old_act.flags;
            memcpy(osa.sa_mask.__bits, old_act.mask.bits, sizeof(old_act.mask.bits));
            err = arch_copyout(&osa, oact_ua, sizeof(osa));
        }
        *out_err = err;
        ret->r0 = 0ULL;
        return true;
    }

    case SYS_sigprocmask: {
        int how = (int)args[0];
        uint64_t set_ua = args[1];
        uint64_t oset_ua = args[2];
        mb_sigset_t in_set = {};
        mb_sigset_t old_set = {};

        if (set_ua != 0ULL) {
            sigset_t us = {};
            mb_errno_t err = arch_copyin(set_ua, &us, sizeof(us));
            if (mb_is_err(err)) {
                *out_err = err;
                return true;
            }
            memcpy(in_set.bits, us.__bits, sizeof(in_set.bits));
        }

        mb_spin_lock(&p->lock);
        mb_errno_t err = mb_sigstate_procmask(&p->sigs, how, set_ua != 0ULL ? &in_set : nullptr,
                                              oset_ua != 0ULL ? &old_set : nullptr);
        mb_spin_unlock(&p->lock);

        if (!mb_is_err(err) && oset_ua != 0ULL) {
            sigset_t ous = {};
            memcpy(ous.__bits, old_set.bits, sizeof(old_set.bits));
            err = arch_copyout(&ous, oset_ua, sizeof(ous));
        }
        *out_err = err;
        ret->r0 = 0ULL;
        return true;
    }

    case SYS_sigpending: {
        sigset_t pend = {};
        mb_spin_lock(&p->lock);
        memcpy(pend.__bits, p->sigs.pending.bits, sizeof(p->sigs.pending.bits));
        mb_spin_unlock(&p->lock);
        *out_err = arch_copyout(&pend, args[0], sizeof(pend));
        ret->r0 = 0ULL;
        return true;
    }

    case SYS_sigsuspend: {
        sigset_t us = {};
        mb_errno_t err = arch_copyin(args[0], &us, sizeof(us));
        if (mb_is_err(err)) {
            *out_err = err;
            return true;
        }
        mb_sigset_t temp_mask = {};
        memcpy(temp_mask.bits, us.__bits, sizeof(temp_mask.bits));
        mb_sigset_t old_mask = {};

        mb_spin_lock(&p->lock);
        (void)mb_sigstate_procmask(&p->sigs, MB_SIG_SETMASK, &temp_mask, &old_mask);
        p->sigsuspend_saved_mask = old_mask;
        p->sigsuspend_active = true;
        mb_spin_unlock(&p->lock);

        for (;;) {
            mb_spin_lock(&p->lock);
            bool ready = mb_sigstate_has_deliverable(&p->sigs);
            mb_spin_unlock(&p->lock);
            if (ready) {
                break;
            }
            mb_sleep_ms(2ULL, ctx);
        }

        *out_err = MB_EINTR;
        return true;
    }

    case SYS_sigreturn: {
        mb_errno_t err = mb_proc_sigreturn(p, args[0], tf);
        *out_err = err;
        if (!mb_is_err(err)) {
            ret->skip_ret = true;
        }
        return true;
    }

    case SYS_sigaltstack: {
        if (args[1] != 0ULL) {
            stack_t oss = {};
            oss.ss_flags = SS_DISABLE;
            *out_err = arch_copyout(&oss, args[1], sizeof(oss));
        }
        ret->r0 = 0ULL;
        return true;
    }

    case SYS_sigfastblock: {
        int cmd = (int)args[0];
        mb_spin_lock(&p->lock);
        if (cmd == SIGFASTBLOCK_SETPTR) {
            p->sigfastblock_ua = args[1];
        } else if (cmd == SIGFASTBLOCK_UNSETPTR) {
            p->sigfastblock_ua = 0ULL;
        }
        mb_spin_unlock(&p->lock);
        ret->r0 = 0ULL;
        return true;
    }

    case SYS_issetugid:
        ret->r0 = 0ULL;
        return true;

    case SYS_getuid:
    case SYS_geteuid:
    case SYS_getgid:
    case SYS_getegid: {
        mb_cred_t *c = mb_proc_get_cred(p);
        if (num == SYS_getuid) {
            ret->r0 = c->uid;
        } else if (num == SYS_geteuid) {
            ret->r0 = c->euid;
        } else if (num == SYS_getgid) {
            ret->r0 = c->gid;
        } else {
            ret->r0 = c->egid;
        }
        mb_cred_release(c);
        return true;
    }

    case SYS_setuid:
    case SYS_seteuid:
    case SYS_setgid:
    case SYS_setegid:
        ret->r0 = 0ULL;
        return true;

    case SYS_getgroups: {
        int gidsetsize = (int)args[0];
        uint64_t gids_ua = args[1];
        mb_cred_t *c = mb_proc_get_cred(p);
        if (gidsetsize == 0) {
            ret->r0 = c->ngroups;
        } else if (gidsetsize < (int)c->ngroups) {
            *out_err = MB_EINVAL;
        } else {
            gid_t out_g[MB_MAX_GROUPS] = {};
            for (size_t i = 0U; i < c->ngroups; i++) {
                out_g[i] = c->groups[i];
            }
            *out_err = arch_copyout(out_g, gids_ua, c->ngroups * sizeof(gid_t));
            ret->r0 = c->ngroups;
        }
        mb_cred_release(c);
        return true;
    }

    case SYS_getlogin: {
        uint64_t name_ua = args[0];
        size_t namelen = (size_t)args[1];
        mb_cred_t *c = mb_proc_get_cred(p);
        size_t l = strnlen(c->login, sizeof(c->login) - 1U) + 1U;
        if (namelen < l) {
            *out_err = MB_ERANGE;
        } else {
            *out_err = arch_copyout(c->login, name_ua, l);
        }
        mb_cred_release(c);
        ret->r0 = 0ULL;
        return true;
    }

    case SYS_setlogin: {
        char buf[32] = {};
        mb_errno_t err = arch_copyinstr(args[0], buf, sizeof(buf), nullptr);
        if (!mb_is_err(err)) {
            mb_spin_lock(&p->lock);
            mb_cred_t *nc = mb_cred_clone(p->cred);
            mb_cred_t *old = nullptr;
            if (nc != nullptr) {
                memcpy(nc->login, buf, sizeof(nc->login));
                old = p->cred;
                p->cred = nc;
            }
            mb_spin_unlock(&p->lock);
            if (old != nullptr) {
                mb_cred_release(old);
            }
        }
        *out_err = err;
        ret->r0 = 0ULL;
        return true;
    }

    case SYS_getrlimit: {
        uint32_t which = (uint32_t)args[0];
        if (which >= MB_RLIM_NLIMITS) {
            *out_err = MB_EINVAL;
            return true;
        }
        struct rlimit rl = {};
        mb_spin_lock(&p->lock);
        rl.rlim_cur = (rlim_t)p->rlimits[which].rlim_cur;
        rl.rlim_max = (rlim_t)p->rlimits[which].rlim_max;
        mb_spin_unlock(&p->lock);
        *out_err = arch_copyout(&rl, args[1], sizeof(rl));
        ret->r0 = 0ULL;
        return true;
    }

    case SYS_setrlimit: {
        uint32_t which = (uint32_t)args[0];
        if (which >= MB_RLIM_NLIMITS) {
            *out_err = MB_EINVAL;
            return true;
        }
        struct rlimit rl = {};
        mb_errno_t err = arch_copyin(args[1], &rl, sizeof(rl));
        if (!mb_is_err(err)) {
            mb_spin_lock(&p->lock);
            p->rlimits[which].rlim_cur = (uint64_t)rl.rlim_cur;
            p->rlimits[which].rlim_max = (uint64_t)rl.rlim_max;
            mb_spin_unlock(&p->lock);
        }
        *out_err = err;
        ret->r0 = 0ULL;
        return true;
    }

    case SYS_umask: {
        uint32_t new_m = (uint32_t)args[0] & 0777U;
        mb_spin_lock(&p->lock);
        uint32_t old_m = p->umask;
        p->umask = new_m;
        mb_spin_unlock(&p->lock);
        ret->r0 = old_m;
        return true;
    }

    case SYS_cpuset_getaffinity: {
        size_t sz = (size_t)args[3];
        uint64_t mask_ua = args[4];
        if (sz == 0U || sz > 128U) {
            *out_err = MB_ERANGE;
            return true;
        }
        uint8_t mask[128] = {};
        uint32_t ncpu = mb_online_cpu_count();
        for (uint32_t c = 0U; c < ncpu && c < sz * 8U; c++) {
            mask[c / 8U] |= (uint8_t)(1U << (c % 8U));
        }
        *out_err = arch_copyout(mask, mask_ua, sz);
        ret->r0 = 0ULL;
        return true;
    }

    case SYS_exterrctl:
        ret->r0 = 0ULL;
        return true;

    case SYS_cap_enter:
        mb_proc_enter_cap_mode(p);
        ret->r0 = 0ULL;
        return true;

    case SYS_cap_getmode: {
        unsigned int mode = mb_proc_in_cap_mode(p) ? 1U : 0U;
        *out_err = arch_copyout(&mode, args[0], sizeof(mode));
        ret->r0 = 0ULL;
        return true;
    }

    case SYS_cap_rights_limit: {
        int fd = (int)args[0];
        cap_rights_t cr = {};
        mb_errno_t err = arch_copyin(args[1], &cr, sizeof(cr));
        if (!mb_is_err(err) && p->fds != nullptr) {
            /* Map FreeBSD cap_rights_t onto our 64-bit rights mask conservatively. */
            mb_cap_rights_t nr = 0ULL;
            if ((cr.cr_rights[0] & CAP_READ) == CAP_READ) {
                nr |= MB_CAP_READ;
            }
            if ((cr.cr_rights[0] & CAP_WRITE) == CAP_WRITE) {
                nr |= MB_CAP_WRITE;
            }
            if ((cr.cr_rights[0] & CAP_SEEK) == CAP_SEEK) {
                nr |= MB_CAP_SEEK;
            }
            if ((cr.cr_rights[0] & CAP_FSTAT) == CAP_FSTAT) {
                nr |= MB_CAP_FSTAT;
            }
            if ((cr.cr_rights[0] & CAP_IOCTL) == CAP_IOCTL) {
                nr |= MB_CAP_IOCTL;
            }
            if ((cr.cr_rights[0] & CAP_FCNTL) == CAP_FCNTL) {
                nr |= MB_CAP_FCNTL;
            }
            if ((cr.cr_rights[0] & CAP_LOOKUP) == CAP_LOOKUP) {
                nr |= MB_CAP_LOOKUP;
            }
            if ((cr.cr_rights[0] & CAP_EVENT) == CAP_EVENT) {
                nr |= MB_CAP_EVENT;
            }
            err = mb_fd_limit_rights(p->fds, fd, nr);
        }
        *out_err = err;
        ret->r0 = 0ULL;
        return true;
    }

    case SYS_cap_ioctls_limit:
    case SYS_cap_fcntls_limit:
        ret->r0 = 0ULL;
        return true;

    case SYS_sysarch: {
#if defined(__x86_64__)
        int op = (int)args[0];
        uint64_t param_ua = args[1];
        if (op == AMD64_SET_FSBASE || op == AMD64_SET_TLSBASE) {
            uint64_t base = 0ULL;
            mb_errno_t err = arch_copyin(param_ua, &base, sizeof(base));
            if (!mb_is_err(err)) {
                mb_current_thread()->user_tls = base;
                arch_user_set_tls(base);
            }
            *out_err = err;
            ret->r0 = 0ULL;
            return true;
        }
        if (op == AMD64_GET_FSBASE || op == AMD64_GET_TLSBASE) {
            uint64_t base = arch_user_get_tls();
            *out_err = arch_copyout(&base, param_ua, sizeof(base));
            ret->r0 = 0ULL;
            return true;
        }
#endif
        *out_err = MB_EINVAL;
        return true;
    }

    case SYS_getrusage: {
        struct rusage ru = {};
        *out_err = arch_copyout(&ru, args[1], sizeof(ru));
        ret->r0 = 0ULL;
        return true;
    }

    case SYS_getdtablesize:
        ret->r0 = MB_MAX_FDS;
        return true;

    case SYS_thr_self: {
        long tid = (long)mb_current_thread()->tid;
        *out_err = arch_copyout(&tid, args[0], sizeof(tid));
        ret->r0 = 0ULL;
        return true;
    }

    case SYS_thr_kill:
        *out_err = mb_proc_kill(p, p->pid, (int)args[1]);
        ret->r0 = 0ULL;
        return true;

    case SYS_reboot:
        mb_vfs_shutdown_clean(ctx);
        mb_logf("MB_BOOT_OK\n");
        mb_stop_other_cpus();
        arch_halt_forever();

    default:
        return false;
    }
}
