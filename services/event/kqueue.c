/* SPDX-License-Identifier: BSD-2-Clause */
/* Copyright (c) 2026, James R Kane */
/*
 * Layer 5 kqueue(2) / kevent(2): EVFILT_READ, EVFILT_WRITE, EVFILT_VNODE,
 * EVFILT_PROC, EVFILT_SIGNAL, EVFILT_TIMER, EVFILT_USER (docs/lld/kqueue.md).
 * Zero raw-boundary lines.
 */

#include <arch/platform.h>
#include <core/mem.h>
#include <mb/mem.h>
#include <services/event.h>
#include <services/proc.h>

constexpr size_t KQ_MAX_INSTANCES = 64U;
constexpr size_t KQ_MAX_NOTES = 128U;

typedef struct {
    bool active;
    bool enabled;
    bool triggered; /* for EVFILT_USER / VNODE / PROC / SIGNAL latched events */
    uint64_t ident;
    int16_t filter;
    uint16_t flags;
    uint32_t fflags;
    uint32_t out_fflags;
    int64_t data;
    int64_t out_data;
    uint64_t udata;
    uint64_t ext[4];
    /* VNODE key */
    const mb_mount_t *MB_NULLABLE vnode_mnt;
    uint64_t vnode_ino;
    /* PROC / SIGNAL target */
    int32_t target_pid;
    /* TIMER state */
    uint64_t timer_period_ns;
    uint64_t timer_next_ns;
    /* Edge-triggered baseline */
    uint16_t last_poll_rev;
} kq_note_t;

struct mb_kqueue {
    mb_refcount_t refs;
    mb_spinlock_t lock;
    mb_wait_list_t waiters MB_GUARDED_BY(lock);
    bool closed MB_GUARDED_BY(lock);
    uint64_t io_gen MB_GUARDED_BY(lock);
    kq_note_t notes[KQ_MAX_NOTES] MB_GUARDED_BY(lock);
};

static mb_spinlock_t g_kq_list_lock = MB_SPINLOCK_INIT_RANK(MB_RANK_KQUEUE);
static mb_kqueue_t *MB_NULLABLE g_kq_list[KQ_MAX_INSTANCES] MB_GUARDED_BY(g_kq_list_lock);
static atomic_uint_least32_t g_kq_active_count = 0U;

static uint64_t monotonic_now_ns(void) {
    uint64_t ticks = arch_ticks_now();
    uint64_t freq = arch_ticks_freq();
    if (freq == 0ULL) {
        return ticks * 1000ULL;
    }
    uint64_t sec = ticks / freq;
    uint64_t rem = ticks % freq;
    return sec * 1000000000ULL + (rem * 1000000000ULL) / freq;
}

static uint64_t ns_to_ticks(uint64_t ns) {
    uint64_t freq = arch_ticks_freq();
    if (freq == 0ULL) {
        return ns / 1000ULL;
    }
    return (ns / 1000000000ULL) * freq + ((ns % 1000000000ULL) * freq) / 1000000000ULL;
}

mb_kqueue_t *MB_NULLABLE mb_kq_create(void) MB_REQUIRES(!&g_kq_list_lock) {
    mb_kqueue_t *kq = (mb_kqueue_t *)mb_kmalloc(sizeof(mb_kqueue_t), alignof(mb_kqueue_t));
    if (kq == nullptr) {
        return nullptr;
    }
    memset(kq, 0, sizeof(*kq));
    mb_ref_init(&kq->refs, 1U);
    mb_spin_init_rank(&kq->lock, MB_RANK_KQUEUE);
    mb_spin_lock(&kq->lock);
    mb_wait_list_init(&kq->waiters);
    mb_spin_unlock(&kq->lock);

    bool added = false;
    mb_spin_lock(&g_kq_list_lock);
    for (size_t i = 0U; i < KQ_MAX_INSTANCES; i++) {
        if (g_kq_list[i] == nullptr) {
            g_kq_list[i] = kq;
            atomic_fetch_add_explicit(&g_kq_active_count, 1U, memory_order_release);
            added = true;
            break;
        }
    }
    mb_spin_unlock(&g_kq_list_lock);
    if (!added) {
        mb_kfree(kq, sizeof(mb_kqueue_t), alignof(mb_kqueue_t));
        return nullptr;
    }
    return kq;
}

void mb_kq_retain(mb_kqueue_t *MB_NONNULL kq) {
    mb_ref_acquire(&kq->refs);
}

void mb_kq_close(mb_kqueue_t *MB_NONNULL kq) {
    mb_spin_lock(&kq->lock);
    kq->closed = true;
    mb_wait_wake_all(&kq->waiters);
    mb_spin_unlock(&kq->lock);
}

void mb_kq_release(mb_kqueue_t *MB_NONNULL kq) MB_REQUIRES(!&g_kq_list_lock) {
    if (!mb_ref_release(&kq->refs)) {
        return;
    }
    mb_spin_lock(&g_kq_list_lock);
    for (size_t i = 0U; i < KQ_MAX_INSTANCES; i++) {
        if (g_kq_list[i] == kq) {
            g_kq_list[i] = nullptr;
            atomic_fetch_sub_explicit(&g_kq_active_count, 1U, memory_order_release);
            break;
        }
    }
    mb_spin_unlock(&g_kq_list_lock);
    mb_kfree(kq, sizeof(mb_kqueue_t), alignof(mb_kqueue_t));
}

void mb_kq_notify_io(void) MB_REQUIRES(!&g_kq_list_lock) {
    if (atomic_load_explicit(&g_kq_active_count, memory_order_acquire) == 0U) {
        return;
    }
    mb_kqueue_t *snap[KQ_MAX_INSTANCES];
    size_t n = 0U;
    mb_spin_lock(&g_kq_list_lock);
    for (size_t i = 0U; i < KQ_MAX_INSTANCES; i++) {
        if (g_kq_list[i] != nullptr && mb_ref_acquire_unless_zero(&g_kq_list[i]->refs)) {
            snap[n++] = g_kq_list[i];
        }
    }
    mb_spin_unlock(&g_kq_list_lock);

    for (size_t i = 0U; i < n; i++) {
        mb_spin_lock(&snap[i]->lock);
        snap[i]->io_gen++;
        mb_wait_wake_all(&snap[i]->waiters);
        mb_spin_unlock(&snap[i]->lock);
        mb_kq_release(snap[i]);
    }
}

void mb_kq_notify_vnode(const mb_mount_t *MB_NONNULL mnt, uint64_t ino, uint32_t note_flags)
    MB_REQUIRES(!&g_kq_list_lock) {
    mb_kqueue_t *snap[KQ_MAX_INSTANCES];
    size_t n = 0U;
    mb_spin_lock(&g_kq_list_lock);
    for (size_t i = 0U; i < KQ_MAX_INSTANCES; i++) {
        if (g_kq_list[i] != nullptr && mb_ref_acquire_unless_zero(&g_kq_list[i]->refs)) {
            snap[n++] = g_kq_list[i];
        }
    }
    mb_spin_unlock(&g_kq_list_lock);

    for (size_t i = 0U; i < n; i++) {
        mb_spin_lock(&snap[i]->lock);
        bool woke = false;
        for (size_t k = 0U; k < KQ_MAX_NOTES; k++) {
            kq_note_t *kn = &snap[i]->notes[k];
            if (kn->active && kn->filter == MB_EVFILT_VNODE && kn->vnode_mnt == mnt &&
                kn->vnode_ino == ino && (kn->fflags & note_flags) != 0U) {
                kn->out_fflags |= (kn->fflags & note_flags);
                kn->triggered = true;
                woke = true;
            }
        }
        if (woke) {
            mb_wait_wake_all(&snap[i]->waiters);
        }
        mb_spin_unlock(&snap[i]->lock);
        mb_kq_release(snap[i]);
    }
}

void mb_kq_notify_proc(int32_t pid, uint32_t note_flags, int64_t data)
    MB_REQUIRES(!&g_kq_list_lock) {
    mb_kqueue_t *snap[KQ_MAX_INSTANCES];
    size_t n = 0U;
    mb_spin_lock(&g_kq_list_lock);
    for (size_t i = 0U; i < KQ_MAX_INSTANCES; i++) {
        if (g_kq_list[i] != nullptr && mb_ref_acquire_unless_zero(&g_kq_list[i]->refs)) {
            snap[n++] = g_kq_list[i];
        }
    }
    mb_spin_unlock(&g_kq_list_lock);

    for (size_t i = 0U; i < n; i++) {
        mb_spin_lock(&snap[i]->lock);
        bool woke = false;
        for (size_t k = 0U; k < KQ_MAX_NOTES; k++) {
            kq_note_t *kn = &snap[i]->notes[k];
            if (kn->active && kn->filter == MB_EVFILT_PROC && kn->target_pid == pid &&
                (kn->fflags & note_flags) != 0U) {
                kn->out_fflags |= (kn->fflags & note_flags);
                kn->out_data = data;
                kn->triggered = true;
                woke = true;
            }
        }
        if (woke) {
            mb_wait_wake_all(&snap[i]->waiters);
        }
        mb_spin_unlock(&snap[i]->lock);
        mb_kq_release(snap[i]);
    }
}

void mb_kq_notify_signal(int32_t pid, int signo) MB_REQUIRES(!&g_kq_list_lock) {
    mb_kqueue_t *snap[KQ_MAX_INSTANCES];
    size_t n = 0U;
    mb_spin_lock(&g_kq_list_lock);
    for (size_t i = 0U; i < KQ_MAX_INSTANCES; i++) {
        if (g_kq_list[i] != nullptr && mb_ref_acquire_unless_zero(&g_kq_list[i]->refs)) {
            snap[n++] = g_kq_list[i];
        }
    }
    mb_spin_unlock(&g_kq_list_lock);

    for (size_t i = 0U; i < n; i++) {
        mb_spin_lock(&snap[i]->lock);
        bool woke = false;
        for (size_t k = 0U; k < KQ_MAX_NOTES; k++) {
            kq_note_t *kn = &snap[i]->notes[k];
            if (kn->active && kn->filter == MB_EVFILT_SIGNAL && kn->target_pid == pid &&
                kn->ident == (uint64_t)signo) {
                kn->out_data++;
                kn->triggered = true;
                woke = true;
            }
        }
        if (woke) {
            mb_wait_wake_all(&snap[i]->waiters);
        }
        mb_spin_unlock(&snap[i]->lock);
        mb_kq_release(snap[i]);
    }
}

static uint64_t timer_data_to_ns(int64_t data, uint32_t fflags) {
    if (data <= 0) {
        return 0ULL;
    }
    uint64_t v = (uint64_t)data;
    if ((fflags & MB_NOTE_SECONDS) != 0U) {
        return v * 1000000000ULL;
    }
    if ((fflags & MB_NOTE_USECONDS) != 0U) {
        return v * 1000ULL;
    }
    if ((fflags & MB_NOTE_NSECONDS) != 0U) {
        return v;
    }
    /* Default unit in FreeBSD EVFILT_TIMER is milliseconds. */
    return v * 1000000ULL;
}

static kq_note_t *MB_NULLABLE kq_find_note_locked(mb_kqueue_t *MB_NONNULL kq, uint64_t ident,
                                                  int16_t filter) MB_REQUIRES(kq->lock) {
    for (size_t i = 0U; i < KQ_MAX_NOTES; i++) {
        if (kq->notes[i].active && kq->notes[i].ident == ident && kq->notes[i].filter == filter) {
            return &kq->notes[i];
        }
    }
    return nullptr;
}

static mb_errno_t kq_apply_change(mb_kqueue_t *MB_NONNULL kq, mb_fdtable_t *MB_NONNULL fds,
                                  int32_t cur_pid, const mb_kevent_t *MB_NONNULL ch) {
    if (ch->filter != MB_EVFILT_READ && ch->filter != MB_EVFILT_WRITE &&
        ch->filter != MB_EVFILT_VNODE && ch->filter != MB_EVFILT_PROC &&
        ch->filter != MB_EVFILT_SIGNAL && ch->filter != MB_EVFILT_TIMER &&
        ch->filter != MB_EVFILT_USER) {
        return MB_EINVAL;
    }

    const mb_mount_t *vnode_mnt = nullptr;
    uint64_t vnode_ino = 0ULL;

    /* Validate fd BEFORE taking kq->lock (keeps MB_RANK_FD < MB_RANK_KQUEUE). */
    if ((ch->flags & MB_EV_ADD) != 0U &&
        (ch->filter == MB_EVFILT_READ || ch->filter == MB_EVFILT_WRITE ||
         ch->filter == MB_EVFILT_VNODE)) {
        mb_file_t *f = nullptr;
        mb_errno_t ferr = mb_fd_lookup(fds, (int)ch->ident, MB_CAP_EVENT, &f);
        if (mb_is_err(ferr) || f == nullptr) {
            return mb_is_err(ferr) ? ferr : MB_EBADF;
        }
        if (ch->filter == MB_EVFILT_VNODE) {
            if (f->vnode == nullptr) {
                mb_file_release(f);
                return MB_EINVAL;
            }
            vnode_mnt = f->vnode->mount;
            vnode_ino = f->vnode->ino;
        }
        mb_file_release(f);
    }
    if ((ch->flags & MB_EV_ADD) != 0U && ch->filter == MB_EVFILT_PROC) {
        bool ok = ((ch->fflags & MB_NOTE_REAP) != 0U)
                      ? mb_proc_exists_pid((int32_t)ch->ident)
                      : mb_proc_is_alive_pid((int32_t)ch->ident, nullptr);
        if (!ok) {
            return MB_ESRCH;
        }
    }

    mb_spin_lock(&kq->lock);
    kq_note_t *kn = kq_find_note_locked(kq, ch->ident, ch->filter);

    if ((ch->flags & MB_EV_DELETE) != 0U) {
        if (kn == nullptr) {
            mb_spin_unlock(&kq->lock);
            return MB_ENOENT;
        }
        kn->active = false;
        mb_spin_unlock(&kq->lock);
        return MB_OK;
    }

    if ((ch->flags & MB_EV_ADD) != 0U) {
        if (kn == nullptr) {
            for (size_t i = 0U; i < KQ_MAX_NOTES; i++) {
                if (!kq->notes[i].active) {
                    kn = &kq->notes[i];
                    memset(kn, 0, sizeof(*kn));
                    kn->active = true;
                    kn->enabled = true;
                    kn->ident = ch->ident;
                    kn->filter = ch->filter;
                    break;
                }
            }
            if (kn == nullptr) {
                mb_spin_unlock(&kq->lock);
                return MB_ENOMEM;
            }
        }
        kn->flags = (uint16_t)(ch->flags &
                               (MB_EV_ONESHOT | MB_EV_CLEAR | MB_EV_DISPATCH));
        kn->udata = ch->udata;
        memcpy(kn->ext, ch->ext, sizeof(kn->ext));
        kn->vnode_mnt = vnode_mnt;
        kn->vnode_ino = vnode_ino;
        kn->target_pid = (ch->filter == MB_EVFILT_PROC) ? (int32_t)ch->ident : cur_pid;
        if (ch->filter == MB_EVFILT_TIMER) {
            uint64_t ns = timer_data_to_ns(ch->data, ch->fflags);
            uint64_t now = monotonic_now_ns();
            kn->fflags = ch->fflags;
            kn->data = ch->data;
            kn->timer_period_ns = ns;
            kn->timer_next_ns = ((ch->fflags & MB_NOTE_ABSTIME) != 0U) ? ns : (now + ns);
        } else if (ch->filter != MB_EVFILT_USER) {
            kn->fflags = ch->fflags;
            kn->data = ch->data;
        }
    }

    if (kn == nullptr) {
        mb_spin_unlock(&kq->lock);
        return MB_ENOENT;
    }

    if ((ch->flags & MB_EV_DISABLE) != 0U) {
        kn->enabled = false;
    } else if ((ch->flags & MB_EV_ENABLE) != 0U) {
        kn->enabled = true;
    }

    if (ch->filter == MB_EVFILT_USER) {
        uint32_t ctrl = ch->fflags & MB_NOTE_FFCTRLMASK;
        uint32_t val = ch->fflags & MB_NOTE_FFLAGSMASK;
        if (ctrl == MB_NOTE_FFAND) {
            kn->out_fflags &= val;
        } else if (ctrl == MB_NOTE_FFOR) {
            kn->out_fflags |= val;
        } else if (ctrl == MB_NOTE_FFCOPY) {
            kn->out_fflags = val;
        }
        if ((ch->fflags & MB_NOTE_TRIGGER) != 0U) {
            kn->triggered = true;
            mb_wait_wake_all(&kq->waiters);
        }
    }

    mb_spin_unlock(&kq->lock);
    return MB_OK;
}

static bool kq_eval_io_note(mb_fdtable_t *MB_NONNULL fds, uint64_t ident, int16_t filter,
                            uint16_t *MB_NONNULL out_flags, int64_t *MB_NONNULL out_data,
                            uint16_t *MB_NONNULL out_rev, bool *MB_NONNULL out_closed) {
    *out_closed = false;
    mb_file_t *f = nullptr;
    if (mb_is_err(mb_fd_lookup(fds, (int)ident, MB_CAP_EVENT, &f)) || f == nullptr) {
        *out_closed = true;
        return false;
    }
    uint16_t want = (filter == MB_EVFILT_READ) ? MB_POLLIN : MB_POLLOUT;
    uint16_t rev = mb_file_poll(f, want);
    bool ready = ((rev & (want | MB_POLLHUP | MB_POLLERR)) != 0U);
    *out_flags = ((rev & MB_POLLHUP) != 0U) ? MB_EV_EOF : 0U;
    *out_data = ready ? 1 : 0;
    if (filter == MB_EVFILT_READ && f->kind == MB_FILE_VNODE && f->vnode != nullptr &&
        f->vnode->vtype == MB_VREG && f->vnode->ops->getattr != nullptr) {
        mb_vattr_t va = {};
        if (mb_is_ok(f->vnode->ops->getattr(f->vnode, &va))) {
            mb_spin_lock(&f->lock);
            uint64_t off = f->offset;
            mb_spin_unlock(&f->lock);
            *out_data = (va.size > off) ? (int64_t)(va.size - off) : 0;
            ready = (*out_data > 0);
        }
    }
    *out_rev = rev;
    mb_file_release(f);
    return ready;
}

uint16_t mb_kq_poll(mb_kqueue_t *MB_NONNULL kq, mb_fdtable_t *MB_NULLABLE fds, uint16_t events) {
    if ((events & MB_POLLIN) == 0U) {
        return 0U;
    }
    uint64_t now = monotonic_now_ns();
    size_t snap_sz = sizeof(kq_note_t) * KQ_MAX_NOTES;
    kq_note_t *snap = (kq_note_t *)mb_kmalloc(snap_sz, alignof(kq_note_t));
    if (snap == nullptr) {
        return 0U;
    }
    mb_spin_lock(&kq->lock);
    memcpy(snap, kq->notes, snap_sz);
    mb_spin_unlock(&kq->lock);

    uint16_t rev_out = 0U;
    for (size_t i = 0U; i < KQ_MAX_NOTES; i++) {
        if (!snap[i].active || !snap[i].enabled) {
            continue;
        }
        if (snap[i].filter == MB_EVFILT_TIMER && now >= snap[i].timer_next_ns) {
            rev_out = MB_POLLIN;
            break;
        }
        if ((snap[i].filter == MB_EVFILT_USER || snap[i].filter == MB_EVFILT_VNODE ||
             snap[i].filter == MB_EVFILT_PROC || snap[i].filter == MB_EVFILT_SIGNAL) &&
            snap[i].triggered) {
            rev_out = MB_POLLIN;
            break;
        }
        if (fds != nullptr &&
            (snap[i].filter == MB_EVFILT_READ || snap[i].filter == MB_EVFILT_WRITE)) {
            uint16_t fl = 0U, rev = 0U;
            int64_t dat = 0;
            bool closed = false;
            if (kq_eval_io_note(fds, snap[i].ident, snap[i].filter, &fl, &dat, &rev, &closed)) {
                rev_out = MB_POLLIN;
                break;
            }
        }
    }
    mb_kfree(snap, snap_sz, alignof(kq_note_t));
    return rev_out;
}

mb_errno_t mb_kq_kevent(mb_kqueue_t *MB_NONNULL kq, mb_fdtable_t *MB_NONNULL fds, int32_t cur_pid,
                        const mb_kevent_t *MB_NULLABLE changes, size_t nchanges,
                        mb_kevent_t *MB_NULLABLE out_events, size_t max_events, bool has_timeout,
                        uint64_t timeout_ns, size_t *MB_NONNULL out_count,
                        mb_sleepable_t *MB_NONNULL ctx) MB_REQUIRES(ctx) {
    size_t produced = 0U;

    /* 1. Apply changelist first (emitting EV_ERROR or EV_RECEIPT results into out_events). */
    for (size_t i = 0U; i < nchanges; i++) {
        mb_errno_t err = kq_apply_change(kq, fds, cur_pid, &changes[i]);
        bool emit_receipt = (mb_is_err(err) || (changes[i].flags & MB_EV_RECEIPT) != 0U);
        if (emit_receipt) {
            if (out_events != nullptr && produced < max_events) {
                out_events[produced] = changes[i];
                out_events[produced].flags |= MB_EV_ERROR;
                out_events[produced].data = (int64_t)err.code;
                produced++;
            } else if (mb_is_err(err)) {
                *out_count = produced;
                return err;
            }
        }
    }

    if (out_events == nullptr || max_events == 0U || produced > 0U) {
        *out_count = produced;
        return MB_OK;
    }

    uint64_t deadline_ns = has_timeout ? (monotonic_now_ns() + timeout_ns) : UINT64_MAX;
    size_t snap_sz = sizeof(kq_note_t) * KQ_MAX_NOTES;
    kq_note_t *snap = (kq_note_t *)mb_kmalloc(snap_sz, alignof(kq_note_t));
    if (snap == nullptr) {
        *out_count = 0U;
        return MB_ENOMEM;
    }

    for (;;) {
        uint64_t now = monotonic_now_ns();
        uint64_t earliest_timer = UINT64_MAX;

        /* Snapshot active notes so I/O polling happens OUTSIDE kq->lock (rank order!). */
        mb_spin_lock(&kq->lock);
        uint64_t gen_before = kq->io_gen;
        memcpy(snap, kq->notes, snap_sz);
        mb_spin_unlock(&kq->lock);

        for (size_t i = 0U; i < KQ_MAX_NOTES && produced < max_events; i++) {
            if (!snap[i].active || !snap[i].enabled) {
                continue;
            }
            bool ready = false;
            uint16_t ev_flags = snap[i].flags;
            uint32_t ev_fflags = 0U;
            int64_t ev_data = 0;
            uint16_t new_rev = snap[i].last_poll_rev;

            if (snap[i].filter == MB_EVFILT_READ || snap[i].filter == MB_EVFILT_WRITE) {
                uint16_t io_fl = 0U;
                bool fd_closed = false;
                bool io_rdy = kq_eval_io_note(fds, snap[i].ident, snap[i].filter, &io_fl, &ev_data,
                                              &new_rev, &fd_closed);
                if (fd_closed) {
                    mb_spin_lock(&kq->lock);
                    if (kq->notes[i].active && kq->notes[i].ident == snap[i].ident &&
                        kq->notes[i].filter == snap[i].filter) {
                        kq->notes[i].active = false;
                    }
                    mb_spin_unlock(&kq->lock);
                    continue;
                }
                if (io_rdy) {
                    if ((snap[i].flags & MB_EV_CLEAR) != 0U) {
                        if (new_rev != snap[i].last_poll_rev || snap[i].last_poll_rev == 0U) {
                            ready = true;
                        }
                    } else {
                        ready = true;
                    }
                    ev_flags |= io_fl;
                }
            } else if (snap[i].filter == MB_EVFILT_TIMER) {
                if (now >= snap[i].timer_next_ns) {
                    ready = true;
                    ev_data = 1;
                } else if (snap[i].timer_next_ns < earliest_timer) {
                    earliest_timer = snap[i].timer_next_ns;
                }
            } else if (snap[i].filter == MB_EVFILT_VNODE) {
                mb_file_t *vf = nullptr;
                if (mb_is_err(mb_fd_lookup(fds, (int)snap[i].ident, MB_CAP_EVENT, &vf)) ||
                    vf == nullptr || vf->vnode == nullptr ||
                    vf->vnode->mount != snap[i].vnode_mnt || vf->vnode->ino != snap[i].vnode_ino) {
                    if (vf != nullptr) {
                        mb_file_release(vf);
                    }
                    mb_spin_lock(&kq->lock);
                    if (kq->notes[i].active && kq->notes[i].ident == snap[i].ident &&
                        kq->notes[i].filter == snap[i].filter) {
                        kq->notes[i].active = false;
                    }
                    mb_spin_unlock(&kq->lock);
                    continue;
                }
                mb_file_release(vf);
                if (snap[i].triggered) {
                    ready = true;
                    ev_fflags = snap[i].out_fflags;
                    ev_data = snap[i].out_data;
                }
            } else if (snap[i].filter == MB_EVFILT_PROC) {
                int32_t exit_st = 0;
                if (snap[i].triggered) {
                    ready = true;
                    ev_fflags = snap[i].out_fflags;
                    ev_data = snap[i].out_data;
                } else if ((snap[i].fflags & MB_NOTE_REAP) != 0U &&
                           !mb_proc_exists_pid(snap[i].target_pid)) {
                    ready = true;
                    ev_fflags = MB_NOTE_REAP;
                    ev_data = 0;
                    ev_flags |= MB_EV_EOF;
                } else if ((snap[i].fflags & MB_NOTE_EXIT) != 0U &&
                           !mb_proc_is_alive_pid(snap[i].target_pid, &exit_st)) {
                    ready = true;
                    ev_fflags = MB_NOTE_EXIT;
                    ev_data = exit_st;
                    ev_flags |= MB_EV_EOF;
                }
            } else if (snap[i].filter == MB_EVFILT_USER || snap[i].filter == MB_EVFILT_SIGNAL) {
                if (snap[i].triggered) {
                    ready = true;
                    ev_fflags = snap[i].out_fflags;
                    ev_data = snap[i].out_data;
                }
            }

            if (ready) {
                mb_spin_lock(&kq->lock);
                kq_note_t *kn = &kq->notes[i];
                if (kn->active && kn->enabled && kn->ident == snap[i].ident &&
                    kn->filter == snap[i].filter) {
                    if (kn->filter == MB_EVFILT_TIMER) {
                        if (kn->timer_period_ns > 0ULL && (kn->flags & MB_EV_ONESHOT) == 0U &&
                            (kn->fflags & MB_NOTE_ABSTIME) == 0U) {
                            kn->timer_next_ns = now + kn->timer_period_ns;
                        } else {
                            kn->enabled = false;
                        }
                    } else if (kn->filter == MB_EVFILT_USER || kn->filter == MB_EVFILT_VNODE ||
                               kn->filter == MB_EVFILT_PROC || kn->filter == MB_EVFILT_SIGNAL) {
                        if (kn->filter == MB_EVFILT_USER && (kn->flags & MB_EV_CLEAR) != 0U) {
                            kn->triggered = false;
                        } else if (kn->filter != MB_EVFILT_USER) {
                            kn->triggered = false;
                            kn->out_fflags = 0U;
                            kn->out_data = 0;
                        }
                    } else {
                        kn->last_poll_rev = new_rev;
                    }
                    if ((kn->flags & MB_EV_ONESHOT) != 0U) {
                        kn->active = false;
                    } else if ((kn->flags & MB_EV_DISPATCH) != 0U) {
                        kn->enabled = false;
                    }
                    out_events[produced++] = (mb_kevent_t){
                        .ident = kn->ident,
                        .filter = kn->filter,
                        .flags = ev_flags,
                        .fflags = ev_fflags,
                        .data = ev_data,
                        .udata = kn->udata,
                        .ext = { kn->ext[0], kn->ext[1], kn->ext[2], kn->ext[3] },
                    };
                }
                mb_spin_unlock(&kq->lock);
            } else if (snap[i].filter == MB_EVFILT_READ || snap[i].filter == MB_EVFILT_WRITE) {
                mb_spin_lock(&kq->lock);
                if (kq->notes[i].active && kq->notes[i].ident == snap[i].ident) {
                    kq->notes[i].last_poll_rev = 0U;
                }
                mb_spin_unlock(&kq->lock);
            }
        }

        if (produced > 0U) {
            mb_kfree(snap, snap_sz, alignof(kq_note_t));
            *out_count = produced;
            return MB_OK;
        }

        now = monotonic_now_ns();
        if (has_timeout && now >= deadline_ns) {
            mb_kfree(snap, snap_sz, alignof(kq_note_t));
            *out_count = 0U;
            return MB_OK;
        }
        if (mb_vfs_has_pending_signal()) {
            mb_kfree(snap, snap_sz, alignof(kq_note_t));
            *out_count = 0U;
            return MB_EINTR;
        }

        uint64_t wake_ns = deadline_ns;
        if (earliest_timer < wake_ns) {
            wake_ns = earliest_timer;
        }
        /* Cap sleep slice to 10 ms so UART / polled sources never stall. */
        uint64_t cap_ns = now + 10000000ULL;
        if (wake_ns > cap_ns) {
            wake_ns = cap_ns;
        }
        uint64_t rem_ns = (wake_ns > now) ? (wake_ns - now) : 0ULL;
        uint64_t wake_tick = arch_ticks_now() + ns_to_ticks(rem_ns);

        mb_spin_lock(&kq->lock);
        if (kq->closed) {
            mb_spin_unlock(&kq->lock);
            mb_kfree(snap, snap_sz, alignof(kq_note_t));
            *out_count = 0U;
            return MB_OK;
        }
        if (kq->io_gen == gen_before) {
            mb_wait_sleep(&kq->lock, &kq->waiters, wake_tick, ctx);
        }
        mb_spin_unlock(&kq->lock);
    }
}
