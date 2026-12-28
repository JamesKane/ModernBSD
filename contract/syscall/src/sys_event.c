/* SPDX-License-Identifier: BSD-2-Clause */
/* Copyright (c) 2026, James R Kane */
/*
 * Layer 6 Event, Polling, Select, Inotify, and PTY Syscalls:
 * kqueue, kqueuex, kevent, select, pselect, ppoll, __specialfd (inotify),
 * inotify_add_watch_at, inotify_rm_watch, posix_openpt. Zero raw lines.
 */

#include "syscall_priv.h"
#include <arch/platform.h>
#include <core/mem.h>
#include <mb/mem.h>
#include <services/event.h>

static uint64_t timespec_to_ns(const struct timespec *MB_NONNULL ts) {
    if (ts->tv_sec < 0 || ts->tv_nsec < 0) {
        return 0ULL;
    }
    return (uint64_t)ts->tv_sec * 1000000000ULL + (uint64_t)ts->tv_nsec;
}

static uint64_t timeval_to_ns(const struct timeval *MB_NONNULL tv) {
    if (tv->tv_sec < 0 || tv->tv_usec < 0) {
        return 0ULL;
    }
    return (uint64_t)tv->tv_sec * 1000000000ULL + (uint64_t)tv->tv_usec * 1000ULL;
}

static uint64_t mono_now_ns(void) {
    uint64_t t = arch_ticks_now();
    uint64_t f = arch_ticks_freq();
    if (f == 0ULL) {
        return t * 1000ULL;
    }
    return (t / f) * 1000000000ULL + ((t % f) * 1000000000ULL) / f;
}

static mb_errno_t do_select_common(mb_proc_t *MB_NONNULL p, int nfds, uint64_t rfds_ua,
                                   uint64_t wfds_ua, uint64_t efds_ua, bool has_timeout,
                                   uint64_t timeout_ns, uint32_t *MB_NONNULL out_ready,
                                   mb_sleepable_t *MB_NONNULL ctx) MB_REQUIRES(ctx) {
    if (nfds < 0 || nfds > (int)MB_MAX_FDS) {
        return MB_EINVAL;
    }
    if (p->fds == nullptr) {
        return MB_EBADF;
    }

    uint64_t in_r[4] = {};
    uint64_t in_w[4] = {};
    uint64_t in_e[4] = {};
    size_t words = ((size_t)nfds + 63U) / 64U;
    size_t bytes = words * sizeof(uint64_t);

    if (rfds_ua != 0ULL && bytes > 0U) {
        mb_errno_t err = arch_copyin(rfds_ua, in_r, bytes);
        if (mb_is_err(err)) {
            return err;
        }
    }
    if (wfds_ua != 0ULL && bytes > 0U) {
        mb_errno_t err = arch_copyin(wfds_ua, in_w, bytes);
        if (mb_is_err(err)) {
            return err;
        }
    }
    if (efds_ua != 0ULL && bytes > 0U) {
        mb_errno_t err = arch_copyin(efds_ua, in_e, bytes);
        if (mb_is_err(err)) {
            return err;
        }
    }

    uint64_t deadline = has_timeout ? (mono_now_ns() + timeout_ns) : UINT64_MAX;
    uint64_t out_r[4] = {};
    uint64_t out_w[4] = {};
    uint64_t out_e[4] = {};

    for (;;) {
        memset(out_r, 0, sizeof(out_r));
        memset(out_w, 0, sizeof(out_w));
        memset(out_e, 0, sizeof(out_e));
        uint32_t ready = 0U;

        for (int fd = 0; fd < nfds; fd++) {
            size_t wi = (size_t)fd / 64U;
            uint64_t bit = 1ULL << ((uint32_t)fd & 63U);
            bool wr = (in_r[wi] & bit) != 0ULL;
            bool ww = (in_w[wi] & bit) != 0ULL;
            bool we = (in_e[wi] & bit) != 0ULL;
            if (!wr && !ww && !we) {
                continue;
            }
            mb_file_t *f = nullptr;
            mb_errno_t ferr = mb_fd_lookup(p->fds, fd, MB_CAP_EVENT, &f);
            if (mb_is_err(ferr) || f == nullptr) {
                return MB_EBADF;
            }
            uint16_t ev = (uint16_t)((wr ? MB_POLLIN : 0U) | (ww ? MB_POLLOUT : 0U));
            uint16_t rev = mb_file_poll(f, ev);
            mb_file_release(f);
            if (wr && (rev & (MB_POLLIN | MB_POLLHUP | MB_POLLERR)) != 0U) {
                out_r[wi] |= bit;
                ready++;
            }
            if (ww && (rev & (MB_POLLOUT | MB_POLLERR)) != 0U) {
                out_w[wi] |= bit;
                ready++;
            }
            if (we && (rev & MB_POLLERR) != 0U) {
                out_e[wi] |= bit;
                ready++;
            }
        }

        if (ready > 0U || (has_timeout && mono_now_ns() >= deadline)) {
            if (rfds_ua != 0ULL && bytes > 0U) {
                (void)arch_copyout(out_r, rfds_ua, bytes);
            }
            if (wfds_ua != 0ULL && bytes > 0U) {
                (void)arch_copyout(out_w, wfds_ua, bytes);
            }
            if (efds_ua != 0ULL && bytes > 0U) {
                (void)arch_copyout(out_e, efds_ua, bytes);
            }
            *out_ready = ready;
            return MB_OK;
        }
        if (mb_vfs_has_pending_signal()) {
            return MB_EINTR;
        }
        mb_sleep_ms(5ULL, ctx);
    }
}

static mb_errno_t do_ppoll(mb_proc_t *MB_NONNULL p, uint64_t fds_ua, uint32_t nfds,
                           uint64_t ts_ua, uint64_t sigmask_ua, uint32_t *MB_NONNULL out_ready,
                           mb_sleepable_t *MB_NONNULL ctx) MB_REQUIRES(ctx) {
    if (nfds > 64U) {
        return MB_EINVAL;
    }
    bool has_to = false;
    uint64_t to_ns = 0ULL;
    if (ts_ua != 0ULL) {
        struct timespec ts = {};
        mb_errno_t err = arch_copyin(ts_ua, &ts, sizeof(ts));
        if (mb_is_err(err)) {
            return err;
        }
        has_to = true;
        to_ns = timespec_to_ns(&ts);
    }

    mb_sigset_t old_mask = {};
    bool swapped_mask = false;
    if (sigmask_ua != 0ULL) {
        sigset_t uset = {};
        mb_errno_t err = arch_copyin(sigmask_ua, &uset, sizeof(uset));
        if (mb_is_err(err)) {
            return err;
        }
        mb_sigset_t nmask = {};
        memcpy(nmask.bits, uset.__bits, sizeof(nmask.bits));
        mb_spin_lock(&p->lock);
        (void)mb_sigstate_procmask(&p->sigs, MB_SIG_SETMASK, &nmask, &old_mask);
        mb_spin_unlock(&p->lock);
        swapped_mask = true;
    }

    struct pollfd *pfds = nullptr;
    if (nfds > 0U) {
        pfds = (struct pollfd *)mb_kmalloc(nfds * sizeof(struct pollfd), alignof(struct pollfd));
        if (pfds == nullptr) {
            if (swapped_mask) {
                mb_spin_lock(&p->lock);
                (void)mb_sigstate_procmask(&p->sigs, MB_SIG_SETMASK, &old_mask, nullptr);
                mb_spin_unlock(&p->lock);
            }
            return MB_ENOMEM;
        }
        mb_errno_t err = arch_copyin(fds_ua, pfds, nfds * sizeof(struct pollfd));
        if (mb_is_err(err)) {
            mb_kfree(pfds, nfds * sizeof(struct pollfd), alignof(struct pollfd));
            if (swapped_mask) {
                mb_spin_lock(&p->lock);
                (void)mb_sigstate_procmask(&p->sigs, MB_SIG_SETMASK, &old_mask, nullptr);
                mb_spin_unlock(&p->lock);
            }
            return err;
        }
    }

    uint64_t deadline = has_to ? (mono_now_ns() + to_ns) : UINT64_MAX;
    mb_errno_t ret_err = MB_OK;
    for (;;) {
        uint32_t ready = 0U;
        for (uint32_t i = 0U; i < nfds; i++) {
            pfds[i].revents = 0;
            if (pfds[i].fd < 0) {
                continue;
            }
            mb_file_t *f = nullptr;
            if (mb_is_err(mb_fd_lookup(p->fds, pfds[i].fd, MB_CAP_EVENT, &f)) || f == nullptr) {
                pfds[i].revents = POLLNVAL;
                ready++;
                continue;
            }
            uint16_t want = 0U;
            if ((pfds[i].events & (POLLIN | POLLRDNORM)) != 0) {
                want |= MB_POLLIN;
            }
            if ((pfds[i].events & (POLLOUT | POLLWRNORM)) != 0) {
                want |= MB_POLLOUT;
            }
            if ((pfds[i].events & POLLRDHUP) != 0) {
                want |= MB_POLLRDHUP;
            }
            uint16_t rev = mb_file_poll(f, want);
            mb_file_release(f);
            short out_ev = 0;
            if ((rev & MB_POLLIN) != 0U) {
                out_ev |= (short)(pfds[i].events & (POLLIN | POLLRDNORM));
                if (out_ev == 0) {
                    out_ev |= POLLIN;
                }
            }
            if ((rev & MB_POLLOUT) != 0U) {
                out_ev |= (short)(pfds[i].events & (POLLOUT | POLLWRNORM));
            }
            if ((rev & MB_POLLRDHUP) != 0U && (pfds[i].events & POLLRDHUP) != 0) {
                out_ev |= POLLRDHUP;
            }
            if ((rev & MB_POLLHUP) != 0U) {
                out_ev |= POLLHUP;
            }
            if ((rev & MB_POLLERR) != 0U) {
                out_ev |= POLLERR;
            }
            pfds[i].revents = out_ev;
            if (out_ev != 0) {
                ready++;
            }
        }
        if (ready > 0U || (has_to && mono_now_ns() >= deadline)) {
            if (pfds != nullptr) {
                ret_err = arch_copyout(pfds, fds_ua, nfds * sizeof(struct pollfd));
            }
            *out_ready = ready;
            break;
        }
        if (mb_vfs_has_pending_signal()) {
            ret_err = MB_EINTR;
            break;
        }
        mb_sleep_ms(5ULL, ctx);
    }

    if (pfds != nullptr) {
        mb_kfree(pfds, nfds * sizeof(struct pollfd), alignof(struct pollfd));
    }
    if (swapped_mask) {
        mb_spin_lock(&p->lock);
        (void)mb_sigstate_procmask(&p->sigs, MB_SIG_SETMASK, &old_mask, nullptr);
        mb_spin_unlock(&p->lock);
    }
    return ret_err;
}

bool mb_sys_dispatch_event(mb_proc_t *MB_NONNULL p, uint32_t num,
                           const uint64_t args[MB_NONNULL static 8], mb_sysret_t *MB_NONNULL ret,
                           mb_errno_t *MB_NONNULL out_err, mb_sleepable_t *MB_NONNULL ctx)
    MB_REQUIRES(ctx) {
    switch (num) {
    case SYS_kqueue:
    case SYS_kqueuex: {
        uint32_t fd_flags = 0U;
        if (num == SYS_kqueuex && (args[0] & KQUEUE_CLOEXEC) != 0ULL) {
            fd_flags = MB_FD_CLOEXEC;
        }
        mb_kqueue_t *kq = mb_kq_create();
        if (kq == nullptr) {
            *out_err = MB_ENOMEM;
            return true;
        }
        mb_file_t *f = mb_file_alloc_kqueue(kq, MB_O_RDWR);
        mb_kq_release(kq);
        if (f == nullptr) {
            *out_err = MB_ENOMEM;
            return true;
        }
        int fd = -1;
        mb_errno_t err = mb_fd_install(p->fds, f, fd_flags, MB_CAP_ALL, 0, &fd);
        mb_file_release(f);
        *out_err = err;
        ret->r0 = (uint64_t)(uint32_t)fd;
        return true;
    }

    case SYS_kevent: {
        int kqfd = (int)args[0];
        uint64_t ch_ua = args[1];
        int nch = (int)args[2];
        uint64_t ev_ua = args[3];
        int nev = (int)args[4];
        uint64_t to_ua = args[5];
        if (nch < 0 || nev < 0 || nch > 128 || nev > 128) {
            *out_err = MB_EINVAL;
            return true;
        }
        mb_file_t *kf = nullptr;
        mb_errno_t err = mb_fd_lookup(p->fds, kqfd, MB_CAP_EVENT, &kf);
        if (mb_is_err(err) || kf == nullptr) {
            *out_err = mb_is_err(err) ? err : MB_EBADF;
            return true;
        }
        if (kf->kind != MB_FILE_KQUEUE || kf->kqueue == nullptr) {
            mb_file_release(kf);
            *out_err = MB_EBADF;
            return true;
        }

        bool has_to = false;
        uint64_t to_ns = 0ULL;
        if (to_ua != 0ULL) {
            struct timespec ts = {};
            err = arch_copyin(to_ua, &ts, sizeof(ts));
            if (mb_is_err(err)) {
                mb_file_release(kf);
                *out_err = err;
                return true;
            }
            has_to = true;
            to_ns = timespec_to_ns(&ts);
        }

        mb_kevent_t *ch_buf = nullptr;
        mb_kevent_t *ev_buf = nullptr;
        if (nch > 0) {
            ch_buf = (mb_kevent_t *)mb_kmalloc((size_t)nch * sizeof(mb_kevent_t),
                                               alignof(mb_kevent_t));
            if (ch_buf == nullptr) {
                mb_file_release(kf);
                *out_err = MB_ENOMEM;
                return true;
            }
            for (int i = 0; i < nch; i++) {
                struct kevent ke = {};
                err = arch_copyin(ch_ua + (uint64_t)i * sizeof(ke), &ke, sizeof(ke));
                if (mb_is_err(err)) {
                    mb_kfree(ch_buf, (size_t)nch * sizeof(mb_kevent_t), alignof(mb_kevent_t));
                    mb_file_release(kf);
                    *out_err = err;
                    return true;
                }
                ch_buf[i] = (mb_kevent_t){
                    .ident = ke.ident,
                    .filter = ke.filter,
                    .flags = ke.flags,
                    .fflags = ke.fflags,
                    .data = ke.data,
                    .udata = (uint64_t)(uintptr_t)ke.udata,
                    .ext = { ke.ext[0], ke.ext[1], ke.ext[2], ke.ext[3] },
                };
            }
        }
        if (nev > 0) {
            ev_buf = (mb_kevent_t *)mb_kmalloc((size_t)nev * sizeof(mb_kevent_t),
                                               alignof(mb_kevent_t));
            if (ev_buf == nullptr) {
                if (ch_buf != nullptr) {
                    mb_kfree(ch_buf, (size_t)nch * sizeof(mb_kevent_t), alignof(mb_kevent_t));
                }
                mb_file_release(kf);
                *out_err = MB_ENOMEM;
                return true;
            }
        }

        size_t got = 0U;
        err = mb_kq_kevent(kf->kqueue, p->fds, p->pid, ch_buf, (size_t)nch, ev_buf, (size_t)nev,
                           has_to, to_ns, &got, ctx);
        if (mb_is_ok(err) && got > 0U && ev_buf != nullptr) {
            for (size_t i = 0U; i < got; i++) {
                struct kevent out_ke = {};
                out_ke.ident = ev_buf[i].ident;
                out_ke.filter = ev_buf[i].filter;
                out_ke.flags = ev_buf[i].flags;
                out_ke.fflags = ev_buf[i].fflags;
                out_ke.data = ev_buf[i].data;
                out_ke.udata = (void *)(uintptr_t)ev_buf[i].udata;
                memcpy(out_ke.ext, ev_buf[i].ext, sizeof(out_ke.ext));
                err = arch_copyout(&out_ke, ev_ua + i * sizeof(out_ke), sizeof(out_ke));
                if (mb_is_err(err)) {
                    break;
                }
            }
        }
        if (ch_buf != nullptr) {
            mb_kfree(ch_buf, (size_t)nch * sizeof(mb_kevent_t), alignof(mb_kevent_t));
        }
        if (ev_buf != nullptr) {
            mb_kfree(ev_buf, (size_t)nev * sizeof(mb_kevent_t), alignof(mb_kevent_t));
        }
        mb_file_release(kf);
        *out_err = err;
        ret->r0 = got;
        return true;
    }

    case SYS_select: {
        bool has_to = false;
        uint64_t to_ns = 0ULL;
        if (args[4] != 0ULL) {
            struct timeval tv = {};
            mb_errno_t err = arch_copyin(args[4], &tv, sizeof(tv));
            if (mb_is_err(err)) {
                *out_err = err;
                return true;
            }
            has_to = true;
            to_ns = timeval_to_ns(&tv);
        }
        uint32_t ready = 0U;
        *out_err =
            do_select_common(p, (int)args[0], args[1], args[2], args[3], has_to, to_ns, &ready, ctx);
        ret->r0 = ready;
        return true;
    }

    case SYS_pselect: {
        bool has_to = false;
        uint64_t to_ns = 0ULL;
        if (args[4] != 0ULL) {
            struct timespec ts = {};
            mb_errno_t err = arch_copyin(args[4], &ts, sizeof(ts));
            if (mb_is_err(err)) {
                *out_err = err;
                return true;
            }
            has_to = true;
            to_ns = timespec_to_ns(&ts);
        }
        mb_sigset_t old_mask = {};
        bool swapped = false;
        if (args[5] != 0ULL) {
            sigset_t uset = {};
            mb_errno_t err = arch_copyin(args[5], &uset, sizeof(uset));
            if (mb_is_err(err)) {
                *out_err = err;
                return true;
            }
            mb_sigset_t nmask = {};
            memcpy(nmask.bits, uset.__bits, sizeof(nmask.bits));
            mb_spin_lock(&p->lock);
            (void)mb_sigstate_procmask(&p->sigs, MB_SIG_SETMASK, &nmask, &old_mask);
            mb_spin_unlock(&p->lock);
            swapped = true;
        }
        uint32_t ready = 0U;
        *out_err =
            do_select_common(p, (int)args[0], args[1], args[2], args[3], has_to, to_ns, &ready, ctx);
        if (swapped) {
            mb_spin_lock(&p->lock);
            (void)mb_sigstate_procmask(&p->sigs, MB_SIG_SETMASK, &old_mask, nullptr);
            mb_spin_unlock(&p->lock);
        }
        ret->r0 = ready;
        return true;
    }

    case SYS_ppoll: {
        uint32_t ready = 0U;
        *out_err = do_ppoll(p, args[0], (uint32_t)args[1], args[2], args[3], &ready, ctx);
        ret->r0 = ready;
        return true;
    }

    case SYS___specialfd: {
        int type = (int)args[0];
        if (type == SPECIALFD_INOTIFY) {
            struct specialfd_inotify arg = {};
            if (args[1] != 0ULL && args[2] >= sizeof(arg)) {
                mb_errno_t err = arch_copyin(args[1], &arg, sizeof(arg));
                if (mb_is_err(err)) {
                    *out_err = err;
                    return true;
                }
            }
            uint32_t oflags = MB_O_RDONLY | ((arg.flags & IN_NONBLOCK) != 0 ? MB_O_NONBLOCK : 0U);
            uint32_t fflags = ((arg.flags & IN_CLOEXEC) != 0) ? MB_FD_CLOEXEC : 0U;
            mb_inotify_t *ino = mb_inotify_create();
            if (ino == nullptr) {
                *out_err = MB_ENOMEM;
                return true;
            }
            mb_file_t *f = mb_file_alloc_inotify(ino, oflags);
            mb_inotify_release(ino);
            if (f == nullptr) {
                *out_err = MB_ENOMEM;
                return true;
            }
            int fd = -1;
            mb_errno_t err = mb_fd_install(p->fds, f, fflags, MB_CAP_ALL, 0, &fd);
            mb_file_release(f);
            *out_err = err;
            ret->r0 = (uint64_t)(uint32_t)fd;
            return true;
        }
        *out_err = MB_EINVAL;
        return true;
    }

    case SYS_inotify_add_watch_at: {
        int infd = (int)args[0];
        int dfd = (int)args[1];
        uint64_t path_ua = args[2];
        uint32_t mask = (uint32_t)args[3];

        mb_file_t *inf = nullptr;
        mb_errno_t err = mb_fd_lookup(p->fds, infd, MB_CAP_EVENT, &inf);
        if (mb_is_err(err) || inf == nullptr) {
            *out_err = mb_is_err(err) ? err : MB_EBADF;
            return true;
        }
        if (inf->kind != MB_FILE_INOTIFY || inf->inotify == nullptr) {
            mb_file_release(inf);
            *out_err = MB_EINVAL;
            return true;
        }
        char path[256] = {};
        err = arch_copyinstr(path_ua, path, sizeof(path), nullptr);
        if (mb_is_err(err)) {
            mb_file_release(inf);
            *out_err = err;
            return true;
        }
        mb_vnode_t *base = nullptr;
        if (dfd == AT_FDCWD) {
            base = mb_proc_get_cwd(p);
        } else {
            mb_file_t *df = nullptr;
            err = mb_fd_lookup(p->fds, dfd, MB_CAP_LOOKUP, &df);
            if (mb_is_ok(err) && df != nullptr) {
                base = df->vnode;
                if (base != nullptr) {
                    mb_vnode_retain(base);
                }
                mb_file_release(df);
            }
        }
        mb_vnode_t *target = nullptr;
        if (mb_is_ok(err)) {
            err = mb_vfs_lookup_at_cap(base, path, (mask & IN_DONT_FOLLOW) == 0U,
                                       mb_proc_in_cap_mode(p), &target);
        }
        if (base != nullptr) {
            mb_vnode_release(base);
        }
        int32_t wd = -1;
        if (mb_is_ok(err) && target != nullptr) {
            err = mb_inotify_add_watch(inf->inotify, target, mask, &wd);
            mb_vnode_release(target);
        }
        mb_file_release(inf);
        *out_err = err;
        ret->r0 = (uint64_t)(uint32_t)wd;
        return true;
    }

    case SYS_inotify_rm_watch: {
        int infd = (int)args[0];
        int32_t wd = (int32_t)args[1];
        mb_file_t *inf = nullptr;
        mb_errno_t err = mb_fd_lookup(p->fds, infd, MB_CAP_EVENT, &inf);
        if (mb_is_err(err) || inf == nullptr) {
            *out_err = mb_is_err(err) ? err : MB_EBADF;
            return true;
        }
        if (inf->kind != MB_FILE_INOTIFY || inf->inotify == nullptr) {
            mb_file_release(inf);
            *out_err = MB_EINVAL;
            return true;
        }
        err = mb_inotify_rm_watch(inf->inotify, wd);
        mb_file_release(inf);
        *out_err = err;
        ret->r0 = 0ULL;
        return true;
    }

    case SYS_posix_openpt: {
        int flags = (int)args[0];
        mb_pty_t *pty = nullptr;
        mb_errno_t err = mb_pty_open_master(&pty);
        if (mb_is_err(err) || pty == nullptr) {
            *out_err = mb_is_err(err) ? err : MB_ENOMEM;
            return true;
        }
        uint32_t oflags = MB_O_RDWR | ((flags & O_NONBLOCK) != 0 ? MB_O_NONBLOCK : 0U);
        uint32_t fflags = ((flags & O_CLOEXEC) != 0) ? MB_FD_CLOEXEC : 0U;
        mb_file_t *f = mb_file_alloc_pty_master(pty, oflags);
        mb_pty_release(pty);
        if (f == nullptr) {
            *out_err = MB_ENOMEM;
            return true;
        }
        int fd = -1;
        err = mb_fd_install(p->fds, f, fflags, MB_CAP_ALL, 0, &fd);
        mb_file_release(f);
        *out_err = err;
        ret->r0 = (uint64_t)(uint32_t)fd;
        return true;
    }

    default:
        return false;
    }
}
