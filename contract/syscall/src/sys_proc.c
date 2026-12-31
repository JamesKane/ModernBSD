/* SPDX-License-Identifier: BSD-2-Clause */
/* Copyright (c) 2026, James R Kane */
/*
 * FreeBSD process, 1:1 libthr threading, umtx, signal, credential, rlimit,
 * Capsicum, procdesc, procctl, ptrace, ktrace, and sysarch syscalls, plus
 * FreeBSD siginfo_t/ucontext_t signal-frame marshaling. Zero raw lines.
 */

#include "syscall_priv.h"
#include <arch/address_map.h>
#include <arch/boot.h>
#include <arch/platform.h>
#include <core/mem.h>
#include <core/power.h>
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

/* ---------------- Helpers ---------------- */

static uint64_t proc_mono_ns(void) {
    uint64_t t = arch_ticks_now();
    uint64_t f = arch_ticks_freq();
    if (f == 0ULL) {
        return t * 1000ULL;
    }
    return (t / f) * 1000000000ULL + ((t % f) * 1000000000ULL) / f;
}

static mb_cap_rights_t freebsd_cap_to_mb(const cap_rights_t *MB_NONNULL cr) {
    uint64_t r0 = cr->cr_rights[0];
    uint64_t r1 = cr->cr_rights[1];
    mb_cap_rights_t nr = 0ULL;
    if ((r0 & CAP_READ) == CAP_READ) {
        nr |= MB_CAP_READ;
    }
    if ((r0 & CAP_WRITE) == CAP_WRITE) {
        nr |= MB_CAP_WRITE;
    }
    if ((r0 & CAP_SEEK) == CAP_SEEK) {
        nr |= MB_CAP_SEEK;
    }
    if ((r0 & CAP_FSTAT) == CAP_FSTAT) {
        nr |= MB_CAP_FSTAT;
    }
    if ((r0 & CAP_FCNTL) == CAP_FCNTL) {
        nr |= MB_CAP_FCNTL;
    }
    if ((r0 & CAP_MMAP_R) == CAP_MMAP_R) {
        nr |= MB_CAP_MMAP_R;
    }
    if ((r0 & CAP_MMAP_W) == CAP_MMAP_W) {
        nr |= MB_CAP_MMAP_W;
    }
    if ((r0 & CAP_MMAP_X) == CAP_MMAP_X) {
        nr |= MB_CAP_MMAP_X;
    }
    if ((r0 & CAP_LOOKUP) == CAP_LOOKUP) {
        nr |= MB_CAP_LOOKUP;
    }
    if ((r0 & CAP_CREATE) == CAP_CREATE) {
        nr |= MB_CAP_CREATE;
    }
    if ((r0 & CAP_UNLINKAT) == CAP_UNLINKAT) {
        nr |= MB_CAP_UNLINKAT;
    }
    if ((r0 & CAP_MKDIRAT) == CAP_MKDIRAT) {
        nr |= MB_CAP_MKDIRAT;
    }
    if ((r0 & CAP_RENAMEAT_SOURCE) == CAP_RENAMEAT_SOURCE) {
        nr |= MB_CAP_RENAMEAT;
    }
    if ((r0 & CAP_SYMLINKAT) == CAP_SYMLINKAT) {
        nr |= MB_CAP_SYMLINKAT;
    }
    if ((r0 & CAP_FCHDIR) == CAP_FCHDIR) {
        nr |= MB_CAP_FCHDIR;
    }
    if ((r0 & CAP_FCHMOD) == CAP_FCHMOD) {
        nr |= MB_CAP_FCHMOD;
    }
    if ((r0 & CAP_FTRUNCATE) == CAP_FTRUNCATE) {
        nr |= MB_CAP_FTRUNCATE;
    }
    if ((r0 & CAP_FSYNC) == CAP_FSYNC) {
        nr |= MB_CAP_FSYNC;
    }
    if ((r0 & CAP_FSTATFS) == CAP_FSTATFS) {
        nr |= MB_CAP_FSTATFS;
    }
    if ((r0 & CAP_CONNECT) == CAP_CONNECT) {
        nr |= MB_CAP_CONNECT;
    }
    if ((r0 & CAP_ACCEPT) == CAP_ACCEPT) {
        nr |= MB_CAP_ACCEPT;
    }
    if ((r0 & CAP_BIND) == CAP_BIND) {
        nr |= MB_CAP_BIND;
    }
    if ((r0 & CAP_LISTEN) == CAP_LISTEN) {
        nr |= MB_CAP_LISTEN;
    }
    if ((r0 & CAP_FLOCK) == CAP_FLOCK) {
        nr |= MB_CAP_FLOCK;
    }
    if ((r0 & CAP_GETPEERNAME) == CAP_GETPEERNAME) {
        nr |= MB_CAP_GETPEERNAME;
    }
    if ((r0 & CAP_GETSOCKNAME) == CAP_GETSOCKNAME) {
        nr |= MB_CAP_GETSOCKNAME;
    }
    if ((r0 & CAP_GETSOCKOPT) == CAP_GETSOCKOPT) {
        nr |= MB_CAP_GETSOCKOPT;
    }
    if ((r0 & CAP_SETSOCKOPT) == CAP_SETSOCKOPT) {
        nr |= MB_CAP_SETSOCKOPT;
    }
    if ((r0 & CAP_SHUTDOWN) == CAP_SHUTDOWN) {
        nr |= MB_CAP_SHUTDOWN;
    }
    if ((r1 & CAP_IOCTL) == CAP_IOCTL) {
        nr |= MB_CAP_IOCTL;
    }
    if ((r1 & CAP_EVENT) == CAP_EVENT || (r1 & CAP_KQUEUE) == CAP_KQUEUE) {
        nr |= MB_CAP_EVENT;
    }
    if ((r1 & CAP_PDGETPID) == CAP_PDGETPID) {
        nr |= MB_CAP_PDGETPID;
    }
    if ((r1 & CAP_PDKILL) == CAP_PDKILL) {
        nr |= MB_CAP_PDKILL;
    }
    return nr;
}

static void mb_cap_to_freebsd(mb_cap_rights_t r, cap_rights_t *MB_NONNULL cr) {
    memset(cr, 0, sizeof(*cr));
    cr->cr_rights[0] = CAPRIGHT(0, 0ULL);
    cr->cr_rights[1] = CAPRIGHT(1, 0ULL);
    if ((r & MB_CAP_READ) != 0ULL) {
        cr->cr_rights[0] |= CAP_READ;
    }
    if ((r & MB_CAP_WRITE) != 0ULL) {
        cr->cr_rights[0] |= CAP_WRITE;
    }
    if ((r & MB_CAP_SEEK) != 0ULL) {
        cr->cr_rights[0] |= CAP_SEEK;
    }
    if ((r & MB_CAP_FSTAT) != 0ULL) {
        cr->cr_rights[0] |= CAP_FSTAT;
    }
    if ((r & MB_CAP_FCNTL) != 0ULL) {
        cr->cr_rights[0] |= CAP_FCNTL;
    }
    if ((r & MB_CAP_MMAP_R) != 0ULL) {
        cr->cr_rights[0] |= CAP_MMAP_R;
    }
    if ((r & MB_CAP_MMAP_W) != 0ULL) {
        cr->cr_rights[0] |= CAP_MMAP_W;
    }
    if ((r & MB_CAP_MMAP_X) != 0ULL) {
        cr->cr_rights[0] |= CAP_MMAP_X;
    }
    if ((r & MB_CAP_LOOKUP) != 0ULL) {
        cr->cr_rights[0] |= CAP_LOOKUP;
    }
    if ((r & MB_CAP_CREATE) != 0ULL) {
        cr->cr_rights[0] |= CAP_CREATE;
    }
    if ((r & MB_CAP_UNLINKAT) != 0ULL) {
        cr->cr_rights[0] |= CAP_UNLINKAT;
    }
    if ((r & MB_CAP_MKDIRAT) != 0ULL) {
        cr->cr_rights[0] |= CAP_MKDIRAT;
    }
    if ((r & MB_CAP_RENAMEAT) != 0ULL) {
        cr->cr_rights[0] |= CAP_RENAMEAT_SOURCE;
    }
    if ((r & MB_CAP_SYMLINKAT) != 0ULL) {
        cr->cr_rights[0] |= CAP_SYMLINKAT;
    }
    if ((r & MB_CAP_FCHDIR) != 0ULL) {
        cr->cr_rights[0] |= CAP_FCHDIR;
    }
    if ((r & MB_CAP_FCHMOD) != 0ULL) {
        cr->cr_rights[0] |= CAP_FCHMOD;
    }
    if ((r & MB_CAP_FTRUNCATE) != 0ULL) {
        cr->cr_rights[0] |= CAP_FTRUNCATE;
    }
    if ((r & MB_CAP_FSYNC) != 0ULL) {
        cr->cr_rights[0] |= CAP_FSYNC;
    }
    if ((r & MB_CAP_FSTATFS) != 0ULL) {
        cr->cr_rights[0] |= CAP_FSTATFS;
    }
    if ((r & MB_CAP_CONNECT) != 0ULL) {
        cr->cr_rights[0] |= CAP_CONNECT;
    }
    if ((r & MB_CAP_ACCEPT) != 0ULL) {
        cr->cr_rights[0] |= CAP_ACCEPT;
    }
    if ((r & MB_CAP_BIND) != 0ULL) {
        cr->cr_rights[0] |= CAP_BIND;
    }
    if ((r & MB_CAP_LISTEN) != 0ULL) {
        cr->cr_rights[0] |= CAP_LISTEN;
    }
    if ((r & MB_CAP_FLOCK) != 0ULL) {
        cr->cr_rights[0] |= CAP_FLOCK;
    }
    if ((r & MB_CAP_GETPEERNAME) != 0ULL) {
        cr->cr_rights[0] |= CAP_GETPEERNAME;
    }
    if ((r & MB_CAP_GETSOCKNAME) != 0ULL) {
        cr->cr_rights[0] |= CAP_GETSOCKNAME;
    }
    if ((r & MB_CAP_GETSOCKOPT) != 0ULL) {
        cr->cr_rights[0] |= CAP_GETSOCKOPT;
    }
    if ((r & MB_CAP_SETSOCKOPT) != 0ULL) {
        cr->cr_rights[0] |= CAP_SETSOCKOPT;
    }
    if ((r & MB_CAP_SHUTDOWN) != 0ULL) {
        cr->cr_rights[0] |= CAP_SHUTDOWN;
    }
    if ((r & MB_CAP_IOCTL) != 0ULL) {
        cr->cr_rights[1] |= CAP_IOCTL;
    }
    if ((r & MB_CAP_EVENT) != 0ULL) {
        cr->cr_rights[1] |= CAP_EVENT | CAP_KQUEUE;
    }
    if ((r & MB_CAP_PDGETPID) != 0ULL) {
        cr->cr_rights[1] |= CAP_PDGETPID;
    }
    if ((r & MB_CAP_PDKILL) != 0ULL) {
        cr->cr_rights[1] |= CAP_PDKILL;
    }
}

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

[[gnu::noinline]] static mb_errno_t do_sigwait_common(mb_proc_t *MB_NONNULL p, uint64_t set_ua,
                                                      bool has_timeout, uint64_t timeout_ua,
                                                      int *MB_NONNULL out_sig,
                                                      mb_sleepable_t *MB_NONNULL ctx)
    MB_REQUIRES(ctx) {
    sigset_t us = {};
    mb_errno_t err = arch_copyin(set_ua, &us, sizeof(us));
    if (mb_is_err(err)) {
        return err;
    }
    uint64_t deadline = 0ULL;
    if (has_timeout && timeout_ua != 0ULL) {
        struct timespec ts = {};
        err = arch_copyin(timeout_ua, &ts, sizeof(ts));
        if (mb_is_err(err)) {
            return err;
        }
        if (ts.tv_sec < 0 || ts.tv_nsec < 0 || ts.tv_nsec >= 1000000000L) {
            return MB_EINVAL;
        }
        deadline = proc_mono_ns() + (uint64_t)ts.tv_sec * 1000000000ULL + (uint64_t)ts.tv_nsec;
    }

    for (;;) {
        int found = 0;
        mb_spin_lock(&p->lock);
        for (int s = 1; s <= MB_NSIG; s++) {
            uint32_t w = (uint32_t)(s - 1) / 32U;
            uint32_t b = 1U << ((uint32_t)(s - 1) % 32U);
            if ((us.__bits[w] & b) != 0U && (p->sigs.pending.bits[w] & b) != 0U) {
                p->sigs.pending.bits[w] &= ~b;
                found = s;
                break;
            }
        }
        mb_spin_unlock(&p->lock);
        if (found != 0) {
            *out_sig = found;
            return MB_OK;
        }
        if (has_timeout && timeout_ua != 0ULL && proc_mono_ns() >= deadline) {
            return MB_EAGAIN;
        }
        mb_sleep_ms(2ULL, ctx);
    }
}

/* ---------------- Process, Thread, umtx, Signal & Cred Syscalls ---------------- */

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

    case SYS_rfork: {
        int flags = (int)args[0];
        if ((flags & RFPROC) != 0) {
            int32_t cpid = 0;
            mb_errno_t err = mb_proc_fork(p, tf, &cpid, ctx);
            *out_err = err;
            ret->r0 = (uint64_t)(uint32_t)cpid;
            ret->r1 = 0ULL;
            ret->has_r1 = true;
            return true;
        }
        *out_err = MB_OK;
        ret->r0 = 0ULL;
        return true;
    }

    case SYS_pdfork: {
        uint64_t fdp_ua = args[0];
        int flags = (int)args[1];
        if (p->fds == nullptr) {
            *out_err = MB_EBADF;
            return true;
        }
        int32_t cpid = 0;
        mb_errno_t err = mb_proc_fork(p, tf, &cpid, ctx);
        if (mb_is_ok(err)) {
            mb_file_t *pf = mb_file_alloc_procdesc(cpid, (flags & PD_DAEMON) != 0, MB_O_RDWR);
            if (pf == nullptr) {
                err = MB_ENOMEM;
            } else {
                int pfd = -1;
                uint32_t fdf = ((flags & PD_CLOEXEC) != 0) ? MB_FD_CLOEXEC : 0U;
                err = mb_fd_install(p->fds, pf, fdf, MB_CAP_ALL, 0, &pfd);
                mb_file_release(pf);
                if (mb_is_ok(err) && fdp_ua != 0ULL) {
                    err = arch_copyout(&pfd, fdp_ua, sizeof(pfd));
                }
            }
        }
        *out_err = err;
        ret->r0 = (uint64_t)(uint32_t)cpid;
        ret->r1 = 0ULL;
        ret->has_r1 = true;
        return true;
    }

    case SYS_pdgetpid: {
        if (p->fds == nullptr) {
            *out_err = MB_EBADF;
            return true;
        }
        mb_file_t *f = nullptr;
        mb_errno_t err = mb_fd_lookup(p->fds, (int)args[0], MB_CAP_PDGETPID, &f);
        if (mb_is_err(err) || f == nullptr) {
            *out_err = mb_is_err(err) ? err : MB_EBADF;
            return true;
        }
        if (f->kind != MB_FILE_PROCDESC) {
            mb_file_release(f);
            *out_err = MB_EBADF;
            return true;
        }
        pid_t pid = f->procdesc_pid;
        mb_file_release(f);
        *out_err = arch_copyout(&pid, args[1], sizeof(pid));
        ret->r0 = 0ULL;
        return true;
    }

    case SYS_pdkill: {
        if (p->fds == nullptr) {
            *out_err = MB_EBADF;
            return true;
        }
        mb_file_t *f = nullptr;
        mb_errno_t err = mb_fd_lookup(p->fds, (int)args[0], MB_CAP_PDKILL, &f);
        if (mb_is_err(err) || f == nullptr) {
            *out_err = mb_is_err(err) ? err : MB_EBADF;
            return true;
        }
        if (f->kind != MB_FILE_PROCDESC) {
            mb_file_release(f);
            *out_err = MB_EBADF;
            return true;
        }
        int32_t target_pid = f->procdesc_pid;
        mb_file_release(f);
        *out_err = mb_proc_kill(p, target_pid, (int)args[1]);
        ret->r0 = 0ULL;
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
                if (got_status == 0x13) {
                    si.si_code = CLD_CONTINUED;
                    si.si_status = SIGCONT;
                } else if ((got_status & 0xff) == 0x7f) {
                    si.si_code = CLD_STOPPED;
                    si.si_status = (got_status >> 8) & 0xff;
                } else if ((got_status & 0x7f) == 0) {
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

    /* ---------------- 1:1 libthr & umtx ---------------- */

    case SYS__umtx_op: {
        *out_err = mb_umtx_op(p, mb_current_proc_thread(), args[0], (int)args[1], args[2], args[3],
                              args[4], ctx);
        ret->r0 = 0ULL;
        return true;
    }

    case SYS_thr_new: {
        uint64_t param_ua = args[0];
        int param_sz = (int)args[1];
        if (param_sz <= 0 || (size_t)param_sz > sizeof(struct thr_param)) {
            *out_err = MB_EINVAL;
            return true;
        }
        struct thr_param tp = {};
        mb_errno_t err = arch_copyin(param_ua, &tp, (size_t)param_sz);
        if (mb_is_err(err)) {
            *out_err = err;
            return true;
        }
        mb_thr_new_args_t ta = {
            .start_func = (uint64_t)(uintptr_t)tp.start_func,
            .arg = (uint64_t)(uintptr_t)tp.arg,
            .stack_base = (uint64_t)(uintptr_t)tp.stack_base,
            .stack_size = tp.stack_size,
            .tls_base = (uint64_t)(uintptr_t)tp.tls_base,
            .child_tid_ua = (uint64_t)(uintptr_t)tp.child_tid,
            .parent_tid_ua = (uint64_t)(uintptr_t)tp.parent_tid,
        };
        int64_t lwpid = 0;
        *out_err = mb_proc_thr_new(p, &ta, &lwpid);
        ret->r0 = 0ULL;
        return true;
    }

    case SYS_thr_exit:
        mb_proc_thr_exit(p, args[0]);

    case SYS_thr_self: {
        long tid = (long)mb_proc_thr_self(p);
        *out_err = arch_copyout(&tid, args[0], sizeof(tid));
        ret->r0 = 0ULL;
        return true;
    }

    case SYS_thr_kill:
        *out_err = mb_proc_thr_kill(p, (int64_t)args[0], (int)args[1]);
        ret->r0 = 0ULL;
        return true;

    case SYS_thr_kill2: {
        mb_cred_t *c = mb_proc_get_cred(p);
        mb_proc_t *t = mb_proc_find_visible(c, (int32_t)args[0]);
        mb_cred_release(c);
        if (t == nullptr) {
            *out_err = MB_ESRCH;
            return true;
        }
        *out_err = mb_proc_thr_kill(t, (int64_t)args[1], (int)args[2]);
        mb_proc_release(t);
        ret->r0 = 0ULL;
        return true;
    }

    case SYS_thr_wake:
        *out_err = mb_proc_thr_wake(p, (int64_t)args[0]);
        ret->r0 = 0ULL;
        return true;

    case SYS_thr_suspend: {
        bool has_to = (args[0] != 0ULL);
        uint64_t ns = 0ULL;
        if (has_to) {
            struct timespec ts = {};
            mb_errno_t err = arch_copyin(args[0], &ts, sizeof(ts));
            if (mb_is_err(err)) {
                *out_err = err;
                return true;
            }
            if (ts.tv_sec < 0 || ts.tv_nsec < 0) {
                *out_err = MB_EINVAL;
                return true;
            }
            ns = (uint64_t)ts.tv_sec * 1000000000ULL + (uint64_t)ts.tv_nsec;
        }
        *out_err = mb_proc_thr_suspend(p, has_to, ns, ctx);
        ret->r0 = 0ULL;
        return true;
    }

    case SYS_thr_set_name: {
        char name[32] = {};
        if (args[1] != 0ULL) {
            (void)arch_copyinstr(args[1], name, sizeof(name), nullptr);
        }
        mb_proc_thr_set_name(p, (int64_t)args[0], name);
        ret->r0 = 0ULL;
        return true;
    }

    case SYS_rtprio:
    case SYS_rtprio_thread: {
        int func = (int)args[0];
        uint64_t rtp_ua = args[2];
        if (func == RTP_LOOKUP && rtp_ua != 0ULL) {
            struct rtprio rtp = { .type = RTP_PRIO_NORMAL, .prio = 0 };
            *out_err = arch_copyout(&rtp, rtp_ua, sizeof(rtp));
        } else {
            *out_err = MB_OK;
        }
        ret->r0 = 0ULL;
        return true;
    }

    /* ---------------- Process IDs, Groups, Sessions ---------------- */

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

    /* ---------------- Signals & Contexts ---------------- */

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
        if (mb_sigstate_has_deliverable(&p->sigs)) {
            atomic_fetch_or_explicit(&p->fast_flags, MB_PFLAG_SIGPEND, memory_order_release);
        }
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
        atomic_fetch_or_explicit(&p->fast_flags, MB_PFLAG_SIGPEND, memory_order_release);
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

    case SYS_sigwait: {
        int sig = 0;
        mb_errno_t err = do_sigwait_common(p, args[0], false, 0ULL, &sig, ctx);
        if (mb_is_ok(err) && args[1] != 0ULL) {
            err = arch_copyout(&sig, args[1], sizeof(sig));
        }
        *out_err = err;
        ret->r0 = 0ULL;
        return true;
    }

    case SYS_sigtimedwait:
    case SYS_sigwaitinfo: {
        int sig = 0;
        mb_errno_t err = do_sigwait_common(p, args[0], num == SYS_sigtimedwait, args[2], &sig, ctx);
        if (mb_is_ok(err) && args[1] != 0ULL) {
            siginfo_t si = {};
            si.si_signo = sig;
            err = arch_copyout(&si, args[1], sizeof(si));
        }
        *out_err = err;
        ret->r0 = mb_is_ok(err) ? (uint64_t)(uint32_t)sig : 0ULL;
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
        mb_proc_thread_t *pt = mb_current_proc_thread();
        if (args[1] != 0ULL) {
            stack_t oss = {};
            mb_spin_lock(&p->lock);
            if (pt != nullptr && pt->altstack_size > 0U && (pt->altstack_flags & SS_DISABLE) == 0) {
                oss.ss_sp = (char *)(uintptr_t)pt->altstack_sp;
                oss.ss_size = (size_t)pt->altstack_size;
                oss.ss_flags = pt->altstack_flags;
            } else {
                oss.ss_flags = SS_DISABLE;
            }
            mb_spin_unlock(&p->lock);
            *out_err = arch_copyout(&oss, args[1], sizeof(oss));
            if (mb_is_err(*out_err)) {
                return true;
            }
        }
        if (args[0] != 0ULL) {
            stack_t ss = {};
            mb_errno_t err = arch_copyin(args[0], &ss, sizeof(ss));
            if (mb_is_err(err)) {
                *out_err = err;
                return true;
            }
            if ((ss.ss_flags & SS_DISABLE) == 0 && ss.ss_size < MINSIGSTKSZ) {
                *out_err = MB_ENOMEM;
                return true;
            }
            mb_spin_lock(&p->lock);
            if (pt != nullptr) {
                pt->altstack_sp = (uint64_t)(uintptr_t)ss.ss_sp;
                pt->altstack_size = ss.ss_size;
                pt->altstack_flags = ss.ss_flags;
            }
            mb_spin_unlock(&p->lock);
        }
        ret->r0 = 0ULL;
        return true;
    }

    case SYS_sigfastblock: {
        int cmd = (int)args[0];
        mb_proc_thread_t *pt = mb_current_proc_thread();
        mb_spin_lock(&p->lock);
        if (cmd == SIGFASTBLOCK_SETPTR) {
            p->sigfastblock_ua = args[1];
            if (pt != nullptr) {
                pt->sigfastblock_ua = args[1];
            }
        } else if (cmd == SIGFASTBLOCK_UNSETPTR) {
            p->sigfastblock_ua = 0ULL;
            if (pt != nullptr) {
                pt->sigfastblock_ua = 0ULL;
            }
        }
        mb_spin_unlock(&p->lock);
        ret->r0 = 0ULL;
        return true;
    }

    case SYS_getcontext: {
        ucontext_t *uc = (ucontext_t *)mb_kmalloc(sizeof(*uc), alignof(ucontext_t));
        if (uc == nullptr) {
            *out_err = MB_ENOMEM;
            return true;
        }
        memset(uc, 0, sizeof(*uc));
        mb_spin_lock(&p->lock);
        memcpy(uc->uc_sigmask.__bits, p->sigs.blocked.bits, sizeof(p->sigs.blocked.bits));
        mb_spin_unlock(&p->lock);
        uint64_t mregs[sizeof(ucontext_t) / sizeof(uint64_t)];
        memset(mregs, 0, sizeof(mregs));
        size_t cap_u64 = sizeof(uc->uc_mcontext) / sizeof(uint64_t);
        mb_trapframe_t saved_tf = *tf;
        arch_tf_set_syscall_ok(&saved_tf, 0ULL, 0ULL, false);
        arch_tf_to_mcontext_regs(&saved_tf, mregs, cap_u64);
        memcpy(&uc->uc_mcontext, mregs, cap_u64 * sizeof(uint64_t));
        *out_err = arch_copyout(uc, args[0], sizeof(*uc));
        mb_kfree(uc, sizeof(*uc), alignof(ucontext_t));
        ret->r0 = 0ULL;
        return true;
    }

    case SYS_setcontext: {
        mb_errno_t err = mb_proc_sigreturn(p, args[0], tf);
        *out_err = err;
        if (!mb_is_err(err)) {
            ret->skip_ret = true;
        }
        return true;
    }

    case SYS_swapcontext: {
        ucontext_t *uc = (ucontext_t *)mb_kmalloc(sizeof(*uc), alignof(ucontext_t));
        if (uc == nullptr) {
            *out_err = MB_ENOMEM;
            return true;
        }
        memset(uc, 0, sizeof(*uc));
        mb_spin_lock(&p->lock);
        memcpy(uc->uc_sigmask.__bits, p->sigs.blocked.bits, sizeof(p->sigs.blocked.bits));
        mb_spin_unlock(&p->lock);
        uint64_t mregs[sizeof(ucontext_t) / sizeof(uint64_t)];
        memset(mregs, 0, sizeof(mregs));
        size_t cap_u64 = sizeof(uc->uc_mcontext) / sizeof(uint64_t);
        mb_trapframe_t saved_tf = *tf;
        arch_tf_set_syscall_ok(&saved_tf, 0ULL, 0ULL, false);
        arch_tf_to_mcontext_regs(&saved_tf, mregs, cap_u64);
        memcpy(&uc->uc_mcontext, mregs, cap_u64 * sizeof(uint64_t));
        mb_errno_t err = arch_copyout(uc, args[0], sizeof(*uc));
        mb_kfree(uc, sizeof(*uc), alignof(ucontext_t));
        if (mb_is_ok(err)) {
            err = mb_proc_sigreturn(p, args[1], tf);
            if (mb_is_ok(err)) {
                ret->skip_ret = true;
            }
        }
        *out_err = err;
        return true;
    }

    /* ---------------- Credentials, Priority, Timers, Limits ---------------- */

    case SYS_issetugid: {
        mb_cred_t *c = mb_proc_get_cred(p);
        ret->r0 = c->issetugid ? 1ULL : 0ULL;
        mb_cred_release(c);
        return true;
    }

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

    case SYS_getresuid: {
        mb_cred_t *c = mb_proc_get_cred(p);
        mb_errno_t err = MB_OK;
        if (args[0] != 0ULL) {
            uid_t v = c->uid;
            err = arch_copyout(&v, args[0], sizeof(v));
        }
        if (mb_is_ok(err) && args[1] != 0ULL) {
            uid_t v = c->euid;
            err = arch_copyout(&v, args[1], sizeof(v));
        }
        if (mb_is_ok(err) && args[2] != 0ULL) {
            uid_t v = c->suid;
            err = arch_copyout(&v, args[2], sizeof(v));
        }
        mb_cred_release(c);
        *out_err = err;
        ret->r0 = 0ULL;
        return true;
    }

    case SYS_getresgid: {
        mb_cred_t *c = mb_proc_get_cred(p);
        mb_errno_t err = MB_OK;
        if (args[0] != 0ULL) {
            gid_t v = c->gid;
            err = arch_copyout(&v, args[0], sizeof(v));
        }
        if (mb_is_ok(err) && args[1] != 0ULL) {
            gid_t v = c->egid;
            err = arch_copyout(&v, args[1], sizeof(v));
        }
        if (mb_is_ok(err) && args[2] != 0ULL) {
            gid_t v = c->sgid;
            err = arch_copyout(&v, args[2], sizeof(v));
        }
        mb_cred_release(c);
        *out_err = err;
        ret->r0 = 0ULL;
        return true;
    }

    case SYS_setuid:
        *out_err = mb_proc_set_uids(p, (int64_t)(uint32_t)args[0], (int64_t)(uint32_t)args[0],
                                    (int64_t)(uint32_t)args[0]);
        ret->r0 = 0ULL;
        return true;

    case SYS_seteuid:
        *out_err = mb_proc_set_uids(p, -1, (int64_t)(uint32_t)args[0], -1);
        ret->r0 = 0ULL;
        return true;

    case SYS_setreuid: {
        uid_t r = (uid_t)args[0];
        uid_t e = (uid_t)args[1];
        *out_err = mb_proc_set_uids(p, (r == (uid_t)-1) ? -1 : (int64_t)r,
                                    (e == (uid_t)-1) ? -1 : (int64_t)e, -1);
        ret->r0 = 0ULL;
        return true;
    }

    case SYS_setresuid: {
        uid_t r = (uid_t)args[0];
        uid_t e = (uid_t)args[1];
        uid_t s = (uid_t)args[2];
        *out_err = mb_proc_set_uids(p, (r == (uid_t)-1) ? -1 : (int64_t)r,
                                    (e == (uid_t)-1) ? -1 : (int64_t)e,
                                    (s == (uid_t)-1) ? -1 : (int64_t)s);
        ret->r0 = 0ULL;
        return true;
    }

    case SYS_setgid:
        *out_err = mb_proc_set_gids(p, (int64_t)(uint32_t)args[0], (int64_t)(uint32_t)args[0],
                                    (int64_t)(uint32_t)args[0]);
        ret->r0 = 0ULL;
        return true;

    case SYS_setegid:
        *out_err = mb_proc_set_gids(p, -1, (int64_t)(uint32_t)args[0], -1);
        ret->r0 = 0ULL;
        return true;

    case SYS_setregid: {
        gid_t r = (gid_t)args[0];
        gid_t e = (gid_t)args[1];
        *out_err = mb_proc_set_gids(p, (r == (gid_t)-1) ? -1 : (int64_t)r,
                                    (e == (gid_t)-1) ? -1 : (int64_t)e, -1);
        ret->r0 = 0ULL;
        return true;
    }

    case SYS_setresgid: {
        gid_t r = (gid_t)args[0];
        gid_t e = (gid_t)args[1];
        gid_t s = (gid_t)args[2];
        *out_err = mb_proc_set_gids(p, (r == (gid_t)-1) ? -1 : (int64_t)r,
                                    (e == (gid_t)-1) ? -1 : (int64_t)e,
                                    (s == (gid_t)-1) ? -1 : (int64_t)s);
        ret->r0 = 0ULL;
        return true;
    }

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

    case SYS_setgroups: {
        int ng = (int)args[0];
        if (ng < 0 || (size_t)ng > MB_MAX_GROUPS) {
            *out_err = MB_EINVAL;
            return true;
        }
        uint32_t gbuf[MB_MAX_GROUPS] = {};
        if (ng > 0) {
            mb_errno_t err = arch_copyin(args[1], gbuf, (size_t)ng * sizeof(uint32_t));
            if (mb_is_err(err)) {
                *out_err = err;
                return true;
            }
        }
        *out_err = mb_proc_set_groups(p, ng > 0 ? gbuf : nullptr, (size_t)ng);
        ret->r0 = 0ULL;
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
            err = mb_proc_set_login(p, buf);
        }
        *out_err = err;
        ret->r0 = 0ULL;
        return true;
    }

    case SYS_getloginclass: {
        uint64_t name_ua = args[0];
        size_t namelen = (size_t)args[1];
        mb_cred_t *c = mb_proc_get_cred(p);
        size_t l = strnlen(c->loginclass, sizeof(c->loginclass) - 1U) + 1U;
        if (namelen < l) {
            *out_err = MB_ERANGE;
        } else {
            *out_err = arch_copyout(c->loginclass, name_ua, l);
        }
        mb_cred_release(c);
        ret->r0 = 0ULL;
        return true;
    }

    case SYS_setloginclass: {
        char buf[32] = {};
        mb_errno_t err = arch_copyinstr(args[0], buf, sizeof(buf), nullptr);
        if (!mb_is_err(err)) {
            err = mb_proc_set_loginclass(p, buf);
        }
        *out_err = err;
        ret->r0 = 0ULL;
        return true;
    }

    case SYS_getpriority: {
        mb_spin_lock(&p->lock);
        int32_t nv = p->nice_val;
        mb_spin_unlock(&p->lock);
        ret->r0 = (uint64_t)(int64_t)nv;
        return true;
    }

    case SYS_setpriority: {
        int32_t nv = (int32_t)args[2];
        if (nv < -20) {
            nv = -20;
        }
        if (nv > 20) {
            nv = 20;
        }
        mb_cred_t *c = mb_proc_get_cred(p);
        mb_spin_lock(&p->lock);
        int32_t cur = p->nice_val;
        mb_spin_unlock(&p->lock);
        if (nv < cur) {
            mb_auth_token_t tok = {};
            mb_errno_t err = mb_authorize(MB_PRIV_PROC_PRIORITY, c, 0U, &tok);
            mb_cred_release(c);
            if (mb_is_err(err)) {
                *out_err = err;
                return true;
            }
        } else {
            mb_cred_release(c);
        }
        mb_spin_lock(&p->lock);
        p->nice_val = nv;
        mb_spin_unlock(&p->lock);
        ret->r0 = 0ULL;
        return true;
    }

    case SYS_getitimer: {
        struct itimerval itv = {};
        mb_spin_lock(&p->lock);
        uint64_t dl = p->itimer_deadline_ns;
        uint64_t iv = p->itimer_interval_ns;
        mb_spin_unlock(&p->lock);
        uint64_t now = proc_mono_ns();
        if (dl > now) {
            uint64_t rem = dl - now;
            itv.it_value.tv_sec = (time_t)(rem / 1000000000ULL);
            itv.it_value.tv_usec = (suseconds_t)((rem % 1000000000ULL) / 1000ULL);
        }
        itv.it_interval.tv_sec = (time_t)(iv / 1000000000ULL);
        itv.it_interval.tv_usec = (suseconds_t)((iv % 1000000000ULL) / 1000ULL);
        *out_err = arch_copyout(&itv, args[1], sizeof(itv));
        ret->r0 = 0ULL;
        return true;
    }

    case SYS_setitimer: {
        struct itimerval itv = {};
        mb_errno_t err = arch_copyin(args[1], &itv, sizeof(itv));
        if (mb_is_err(err)) {
            *out_err = err;
            return true;
        }
        if (args[2] != 0ULL) {
            struct itimerval oitv = {};
            (void)arch_copyout(&oitv, args[2], sizeof(oitv));
        }
        uint64_t val_ns = (uint64_t)itv.it_value.tv_sec * 1000000000ULL +
                          (uint64_t)itv.it_value.tv_usec * 1000ULL;
        uint64_t iv_ns = (uint64_t)itv.it_interval.tv_sec * 1000000000ULL +
                         (uint64_t)itv.it_interval.tv_usec * 1000ULL;
        mb_spin_lock(&p->lock);
        p->itimer_deadline_ns = (val_ns > 0ULL) ? (proc_mono_ns() + val_ns) : 0ULL;
        p->itimer_interval_ns = iv_ns;
        mb_spin_unlock(&p->lock);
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

    case SYS_cpuset_setaffinity:
    case SYS_cpuset_setid:
        ret->r0 = 0ULL;
        return true;

    case SYS_cpuset_getid: {
        cpusetid_t id = 1;
        if (args[3] != 0ULL) {
            *out_err = arch_copyout(&id, args[3], sizeof(id));
        }
        ret->r0 = 0ULL;
        return true;
    }

    case SYS_exterrctl:
        ret->r0 = 0ULL;
        return true;

    /* ---------------- Capsicum ---------------- */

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
            err = mb_fd_limit_rights(p->fds, fd, freebsd_cap_to_mb(&cr));
        }
        *out_err = err;
        ret->r0 = 0ULL;
        return true;
    }

    case SYS___cap_rights_get: {
        int fd = (int)args[1];
        if (p->fds == nullptr) {
            *out_err = MB_EBADF;
            return true;
        }
        mb_cap_rights_t r = 0ULL;
        mb_errno_t err = mb_fd_get_rights(p->fds, fd, &r);
        if (mb_is_ok(err)) {
            cap_rights_t cr = {};
            mb_cap_to_freebsd(r, &cr);
            err = arch_copyout(&cr, args[2], sizeof(cr));
        }
        *out_err = err;
        ret->r0 = 0ULL;
        return true;
    }

    case SYS_cap_ioctls_limit: {
        int fd = (int)args[0];
        uint64_t cmds_ua = args[1];
        size_t ncmds = (size_t)args[2];
        if (p->fds == nullptr) {
            *out_err = MB_EBADF;
            return true;
        }
        if (ncmds > MB_CAP_MAX_IOCTLS) {
            *out_err = MB_EINVAL;
            return true;
        }
        uint64_t cmds[MB_CAP_MAX_IOCTLS] = {};
        mb_errno_t err = MB_OK;
        if (ncmds > 0U) {
            err = arch_copyin(cmds_ua, cmds, ncmds * sizeof(uint64_t));
        }
        if (mb_is_ok(err)) {
            err = mb_fd_limit_ioctls(p->fds, fd, cmds, ncmds);
        }
        *out_err = err;
        ret->r0 = 0ULL;
        return true;
    }

    case SYS_cap_ioctls_get: {
        if (p->fds == nullptr) {
            *out_err = MB_EBADF;
            return true;
        }
        mb_file_t *f = nullptr;
        mb_errno_t err = mb_fd_lookup(p->fds, (int)args[0], 0ULL, &f);
        if (mb_is_err(err) || f == nullptr) {
            *out_err = mb_is_err(err) ? err : MB_EBADF;
            return true;
        }
        mb_file_release(f);
        ret->r0 = (uint64_t)CAP_IOCTLS_ALL;
        return true;
    }

    case SYS_cap_fcntls_limit: {
        if (p->fds == nullptr) {
            *out_err = MB_EBADF;
            return true;
        }
        *out_err = mb_fd_limit_fcntls(p->fds, (int)args[0], (uint32_t)args[1]);
        ret->r0 = 0ULL;
        return true;
    }

    case SYS_cap_fcntls_get: {
        if (p->fds == nullptr) {
            *out_err = MB_EBADF;
            return true;
        }
        uint32_t rights = MB_CAP_FCNTL_ALL;
        *out_err = arch_copyout(&rights, args[1], sizeof(rights));
        ret->r0 = 0ULL;
        return true;
    }

    /* ---------------- procctl, ptrace, ktrace ---------------- */

    case SYS_procctl: {
        int cmd = (int)args[2];
        uint64_t data_ua = args[3];
        switch (cmd) {
        case PROC_REAP_ACQUIRE:
            mb_spin_lock(&p->lock);
            p->is_reaper = true;
            mb_spin_unlock(&p->lock);
            ret->r0 = 0ULL;
            return true;
        case PROC_REAP_RELEASE:
            mb_spin_lock(&p->lock);
            p->is_reaper = false;
            mb_spin_unlock(&p->lock);
            ret->r0 = 0ULL;
            return true;
        case PROC_REAP_STATUS: {
            struct procctl_reaper_status st = {};
            mb_spin_lock(&p->lock);
            bool own = p->is_reaper || p->pid == 1;
            mb_spin_unlock(&p->lock);
            st.rs_flags = (own ? REAPER_STATUS_OWNED : 0U) |
                          (p->pid == 1 ? REAPER_STATUS_REALINIT : 0U);
            st.rs_reaper = own ? p->pid : 1;
            st.rs_pid = p->pid;
            *out_err = arch_copyout(&st, data_ua, sizeof(st));
            ret->r0 = 0ULL;
            return true;
        }
        case PROC_SPROTECT: {
            int op = 0;
            if (data_ua != 0ULL) {
                (void)arch_copyin(data_ua, &op, sizeof(op));
            }
            mb_spin_lock(&p->lock);
            p->protected_oom = (op & PPROT_SET) != 0;
            mb_spin_unlock(&p->lock);
            ret->r0 = 0ULL;
            return true;
        }
        case PROC_ASLR_STATUS:
        case PROC_STACKGAP_STATUS:
        case PROC_NO_NEW_PRIVS_STATUS:
        case PROC_WXMAP_STATUS: {
            int val = 0;
            if (data_ua != 0ULL) {
                *out_err = arch_copyout(&val, data_ua, sizeof(val));
            }
            ret->r0 = 0ULL;
            return true;
        }
        default:
            *out_err = MB_OK;
            ret->r0 = 0ULL;
            return true;
        }
    }

    case SYS_ptrace: {
        int pret = 0;
        *out_err = mb_proc_ptrace(p, (int)args[0], (int32_t)args[1], args[2], (int)args[3], &pret,
                                  ctx);
        ret->r0 = (uint64_t)(int64_t)pret;
        return true;
    }

    case SYS_ktrace: {
        uint64_t fname_ua = args[0];
        int ops = (int)args[1];
        int facs = (int)args[2];
        int32_t target_pid = (int32_t)args[3];
        mb_cred_t *c = mb_proc_get_cred(p);
        mb_proc_t *t = (target_pid == 0 || target_pid == p->pid)
                           ? p
                           : mb_proc_find_visible(c, target_pid);
        mb_cred_release(c);
        if (t == nullptr) {
            *out_err = MB_ESRCH;
            return true;
        }
        if (t == p) {
            mb_proc_retain(t);
        }
        mb_errno_t err = MB_OK;
        if (KTROP(ops) == KTROP_CLEAR || KTROP(ops) == KTROP_CLEARFILE) {
            mb_file_t *old = nullptr;
            mb_spin_lock(&t->lock);
            old = t->ktrace_file;
            t->ktrace_file = nullptr;
            t->ktrace_facs = 0;
            atomic_fetch_and_explicit(&t->fast_flags, ~MB_PFLAG_KTRACE, memory_order_release);
            mb_spin_unlock(&t->lock);
            if (old != nullptr) {
                mb_file_release(old);
            }
        } else if (fname_ua != 0ULL) {
            char path[256] = {};
            err = arch_copyinstr(fname_ua, path, sizeof(path), nullptr);
            if (mb_is_ok(err)) {
                mb_vnode_t *start = (path[0] == '/') ? mb_vfs_root() : mb_proc_get_cwd(p);
                mb_file_t *kf = nullptr;
                err = mb_vfs_open_at(start, path, MB_O_WRONLY | MB_O_CREAT | MB_O_APPEND, 0644U,
                                     0U, 0U, &kf);
                if (start != nullptr) {
                    mb_vnode_release(start);
                }
                if (mb_is_ok(err) && kf != nullptr) {
                    mb_file_t *old = nullptr;
                    mb_spin_lock(&t->lock);
                    old = t->ktrace_file;
                    t->ktrace_file = kf;
                    t->ktrace_facs = facs;
                    atomic_fetch_or_explicit(&t->fast_flags, MB_PFLAG_KTRACE, memory_order_release);
                    mb_spin_unlock(&t->lock);
                    if (old != nullptr) {
                        mb_file_release(old);
                    }
                }
            }
        }
        mb_proc_release(t);
        *out_err = err;
        ret->r0 = 0ULL;
        return true;
    }

    /* ---------------- Arch & Misc ---------------- */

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

    case SYS_reboot:
        mb_vfs_shutdown_clean(ctx);
        (void)mb_power_system_shutdown();
        mb_logf("MB_BOOT_OK\n");
        mb_stop_other_cpus();
        arch_halt_forever();

    default:
        return false;
    }
}
