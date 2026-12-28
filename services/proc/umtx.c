/* SPDX-License-Identifier: BSD-2-Clause */
/* Copyright (c) 2026, James R Kane */
/*
 * Layer 5 FreeBSD _umtx_op(2) synchronization engine: 64-bucket hashed wait
 * queues using the two-step arm-before-load protocol (model-checked in check/
 * Model 14) with hardware atomic user CAS (arch_user_cas32) supporting libthr
 * WAIT/WAKE, MUTEX, CV, RWLOCK, SEM2, NWAKE, and ROBUST LISTS (docs/lld/umtx.md).
 * Zero raw-boundary lines.
 */

#include <arch/platform.h>
#include <arch/user.h>
#include <core/mem.h>
#include <mb/mem.h>
#include <services/proc.h>

/* FreeBSD <sys/umtx.h> opcodes. */
constexpr int MB_UMTX_OP_WAIT = 2;
constexpr int MB_UMTX_OP_WAKE = 3;
constexpr int MB_UMTX_OP_MUTEX_TRYLOCK = 4;
constexpr int MB_UMTX_OP_MUTEX_LOCK = 5;
constexpr int MB_UMTX_OP_MUTEX_UNLOCK = 6;
constexpr int MB_UMTX_OP_SET_CEILING = 7;
constexpr int MB_UMTX_OP_CV_WAIT = 8;
constexpr int MB_UMTX_OP_CV_SIGNAL = 9;
constexpr int MB_UMTX_OP_CV_BROADCAST = 10;
constexpr int MB_UMTX_OP_WAIT_UINT = 11;
constexpr int MB_UMTX_OP_RW_RDLOCK = 12;
constexpr int MB_UMTX_OP_RW_WRLOCK = 13;
constexpr int MB_UMTX_OP_RW_UNLOCK = 14;
constexpr int MB_UMTX_OP_WAIT_UINT_PRIVATE = 15;
constexpr int MB_UMTX_OP_WAKE_PRIVATE = 16;
constexpr int MB_UMTX_OP_MUTEX_WAIT = 17;
constexpr int MB_UMTX_OP_MUTEX_WAKE = 18;
constexpr int MB_UMTX_OP_SEM_WAIT = 19;
constexpr int MB_UMTX_OP_SEM_WAKE = 20;
constexpr int MB_UMTX_OP_NWAKE_PRIVATE = 21;
constexpr int MB_UMTX_OP_MUTEX_WAKE2 = 22;
constexpr int MB_UMTX_OP_SEM2_WAIT = 23;
constexpr int MB_UMTX_OP_SEM2_WAKE = 24;
constexpr int MB_UMTX_OP_ROBUST_LISTS = 26;

constexpr uint32_t MB_UMUTEX_UNOWNED = 0x0U;
constexpr uint32_t MB_UMUTEX_CONTESTED = 0x80000000U;
constexpr uint32_t MB_UMUTEX_RB_OWNERDEAD = MB_UMUTEX_CONTESTED | 0x10U;
constexpr uint32_t MB_UMUTEX_RB_NOTRECOV = MB_UMUTEX_CONTESTED | 0x11U;

constexpr uint32_t MB_URWLOCK_PREFER_READER = 0x0002U;
constexpr uint32_t MB_URWLOCK_WRITE_OWNER = 0x80000000U;
constexpr uint32_t MB_URWLOCK_WRITE_WAITERS = 0x40000000U;
constexpr uint32_t MB_URWLOCK_READ_WAITERS = 0x20000000U;
constexpr uint32_t MB_URWLOCK_MAX_READERS = 0x1fffffffU;

constexpr uint32_t MB_USEM_HAS_WAITERS = 0x80000000U;
constexpr uint32_t MB_USEM_MAX_COUNT = 0x7fffffffU;

constexpr uint32_t MB_UMTX_ABSTIME = 0x01U;
constexpr uint32_t MB_CVWAIT_ABSTIME = 0x02U;
constexpr uint32_t MB_CVWAIT_CLOCKID = 0x04U;
constexpr uint32_t MB_CVWAIT_UMTX_TIME = 0x08U;

/* Matches FreeBSD struct _umtx_time (timespec + flags + clockid). */
typedef struct {
    int64_t tv_sec;
    int64_t tv_nsec;
    uint32_t flags;
    uint32_t clockid;
} mb_umtx_time_t;

typedef struct {
    uint64_t robust_list_offset;
    uint64_t robust_priv_list_offset;
    uint64_t robust_inact_offset;
} mb_umtx_robust_lists_t;

constexpr size_t UMTX_BUCKETS = 64U;

typedef struct umtx_waiter {
    uint64_t space_id;
    uint64_t addr;
    bool woken;
    bool is_rw_writer;
    mb_wait_list_t wq;
    struct umtx_waiter *MB_NULLABLE next;
} umtx_waiter_t;

typedef struct {
    mb_spinlock_t lock;
    umtx_waiter_t *MB_NULLABLE head MB_GUARDED_BY(lock);
} umtx_bucket_t;

static umtx_bucket_t g_umtx_buckets[UMTX_BUCKETS];
static bool g_umtx_ready = false;

static void umtx_ensure_init(void) {
    if (g_umtx_ready) {
        return;
    }
    for (size_t i = 0U; i < UMTX_BUCKETS; i++) {
        mb_spin_init_rank(&g_umtx_buckets[i].lock, MB_RANK_UMTX);
        mb_spin_lock(&g_umtx_buckets[i].lock);
        g_umtx_buckets[i].head = nullptr;
        mb_spin_unlock(&g_umtx_buckets[i].lock);
    }
    g_umtx_ready = true;
}

static size_t umtx_hash(uint64_t space_id, uint64_t addr) {
    uint64_t h = (space_id >> 4) ^ (addr >> 2) ^ (addr >> 12);
    h *= 0x9e3779b97f4a7c15ULL;
    return (size_t)((h >> 58) & (UMTX_BUCKETS - 1U));
}

static uint64_t umtx_space_key(mb_proc_t *MB_NONNULL p) {
    return (uint64_t)(uintptr_t)p->vmspace;
}

static umtx_bucket_t *MB_NONNULL umtx_bucket_for(uint64_t space, uint64_t addr) {
    return &g_umtx_buckets[umtx_hash(space, addr)];
}

static void umtx_remove_locked(umtx_bucket_t *MB_NONNULL b, umtx_waiter_t *MB_NONNULL w)
    MB_REQUIRES(b->lock) {
    umtx_waiter_t **pp = &b->head;
    while (*pp != nullptr) {
        if (*pp == w) {
            *pp = w->next;
            w->next = nullptr;
            return;
        }
        pp = &(*pp)->next;
    }
}

static uint32_t umtx_count_locked(const umtx_bucket_t *MB_NONNULL b, uint64_t space, uint64_t addr)
    MB_REQUIRES(b->lock) {
    uint32_t cnt = 0U;
    for (const umtx_waiter_t *w = b->head; w != nullptr; w = w->next) {
        if (w->space_id == space && w->addr == addr) {
            cnt++;
        }
    }
    return cnt;
}

static uint32_t umtx_count_rw_writers_locked(const umtx_bucket_t *MB_NONNULL b, uint64_t space,
                                             uint64_t addr, const umtx_waiter_t *MB_NULLABLE skip)
    MB_REQUIRES(b->lock) {
    uint32_t cnt = 0U;
    for (const umtx_waiter_t *w = b->head; w != nullptr; w = w->next) {
        if (w != skip && w->space_id == space && w->addr == addr && w->is_rw_writer) {
            cnt++;
        }
    }
    return cnt;
}

static uint32_t umtx_wake_locked(umtx_bucket_t *MB_NONNULL b, uint64_t space, uint64_t addr,
                                 uint32_t count) MB_REQUIRES(b->lock) {
    uint32_t woken = 0U;
    umtx_waiter_t **pp = &b->head;
    while (*pp != nullptr && woken < count) {
        umtx_waiter_t *w = *pp;
        if (w->space_id == space && w->addr == addr) {
            *pp = w->next;
            w->next = nullptr;
            w->woken = true;
            mb_wait_wake_all(&w->wq);
            woken++;
        } else {
            pp = &w->next;
        }
    }
    return woken;
}

static void umtx_arm_waiter(umtx_bucket_t *MB_NONNULL b, umtx_waiter_t *MB_NONNULL w,
                            uint64_t space, uint64_t addr) {
    w->space_id = space;
    w->addr = addr;
    w->woken = false;
    w->next = nullptr;
    mb_wait_list_init(&w->wq);
    mb_spin_lock(&b->lock);
    /* Append FIFO so oldest sleeping waiters are woken before newly arriving callers. */
    umtx_waiter_t **pp = &b->head;
    while (*pp != nullptr) {
        pp = &(*pp)->next;
    }
    *pp = w;
    mb_spin_unlock(&b->lock);
}

static void umtx_disarm_waiter(umtx_bucket_t *MB_NONNULL b, umtx_waiter_t *MB_NONNULL w) {
    mb_spin_lock(&b->lock);
    umtx_remove_locked(b, w);
    if (w->woken) {
        /* Forward consumed wakeup token to next waiter so no wakeup is ever lost. */
        (void)umtx_wake_locked(b, w->space_id, w->addr, 1U);
    }
    mb_spin_unlock(&b->lock);
}

static mb_errno_t umtx_sleep_armed(umtx_bucket_t *MB_NONNULL b, umtx_waiter_t *MB_NONNULL w,
                                   bool has_to, uint64_t deadline, bool *MB_NULLABLE out_woken,
                                   mb_sleepable_t *MB_NONNULL ctx) MB_REQUIRES(ctx) {
    /* Check pending signal outside b->lock (proc->lock rank 19 < b->lock rank 26). */
    bool sig_pending = mb_vfs_has_pending_signal();

    mb_spin_lock(&b->lock);
    if (w->woken) {
        umtx_remove_locked(b, w);
        mb_spin_unlock(&b->lock);
        if (out_woken != nullptr) {
            *out_woken = true;
        }
        return MB_OK;
    }
    if (has_to && arch_ticks_now() >= deadline) {
        umtx_remove_locked(b, w);
        mb_spin_unlock(&b->lock);
        if (out_woken != nullptr) {
            *out_woken = false;
        }
        return MB_ETIMEDOUT;
    }
    if (sig_pending) {
        umtx_remove_locked(b, w);
        mb_spin_unlock(&b->lock);
        if (out_woken != nullptr) {
            *out_woken = false;
        }
        return MB_EINTR;
    }

    mb_wait_sleep(&b->lock, &w->wq, has_to ? deadline : 0ULL, ctx);
    bool was_woken = w->woken;
    umtx_remove_locked(b, w);
    mb_spin_unlock(&b->lock);

    if (out_woken != nullptr) {
        *out_woken = was_woken;
    }
    if (was_woken) {
        return MB_OK;
    }
    if (has_to && arch_ticks_now() >= deadline) {
        return MB_ETIMEDOUT;
    }
    if (mb_vfs_has_pending_signal()) {
        return MB_EINTR;
    }
    return MB_OK;
}

static uint64_t umtx_time_to_deadline(const mb_umtx_time_t *MB_NONNULL ut, bool *MB_NONNULL has_to) {
    *has_to = false;
    if (ut->tv_sec < 0 || ut->tv_nsec < 0 || ut->tv_nsec >= 1000000000LL) {
        return 0ULL;
    }
    uint64_t freq = arch_ticks_freq();
    uint64_t now_ticks = arch_ticks_now();
    uint64_t target_ns = (uint64_t)ut->tv_sec * 1000000000ULL + (uint64_t)ut->tv_nsec;
    uint64_t delta_ns = target_ns;
    if ((ut->flags & MB_UMTX_ABSTIME) != 0U) {
        uint64_t mono_ns =
            (freq > 0ULL) ? ((now_ticks / freq) * 1000000000ULL +
                             ((now_ticks % freq) * 1000000000ULL) / freq)
                          : (now_ticks * 1000ULL);
        uint64_t base_ns = (ut->clockid == 0U /* CLOCK_REALTIME */)
                               ? (1798400000ULL * 1000000000ULL + mono_ns)
                               : mono_ns;
        delta_ns = (target_ns > base_ns) ? (target_ns - base_ns) : 0ULL;
    }
    *has_to = true;
    uint64_t delta_ticks =
        (freq > 0ULL) ? ((delta_ns / 1000000000ULL) * freq +
                         ((delta_ns % 1000000000ULL) * freq) / 1000000000ULL)
                      : (delta_ns / 1000ULL);
    return now_ticks + delta_ticks;
}

static uint64_t umtx_parse_deadline_ticks(uint64_t uaddr1, uint64_t uaddr2, bool *MB_NONNULL has_to) {
    *has_to = false;
    if (uaddr2 == 0ULL) {
        return 0ULL;
    }
    mb_umtx_time_t ut = {};
    if (uaddr1 == sizeof(mb_umtx_time_t)) {
        if (mb_is_err(arch_copyin(uaddr2, &ut, sizeof(ut)))) {
            return 0ULL;
        }
    } else if (uaddr1 == 16ULL || uaddr1 == 0ULL) {
        if (mb_is_err(arch_copyin(uaddr2, &ut, 16U))) {
            return 0ULL;
        }
    } else {
        return 0ULL;
    }
    return umtx_time_to_deadline(&ut, has_to);
}

static uint64_t umtx_parse_cv_deadline(uint64_t cv_ua, uint64_t wflags, uint64_t uaddr2,
                                       bool *MB_NONNULL has_to) {
    *has_to = false;
    if (uaddr2 == 0ULL) {
        return 0ULL;
    }
    mb_umtx_time_t ut = {};
    if ((wflags & MB_CVWAIT_UMTX_TIME) != 0U) {
        if (mb_is_err(arch_copyin(uaddr2, &ut, sizeof(ut)))) {
            return 0ULL;
        }
    } else {
        if (mb_is_err(arch_copyin(uaddr2, &ut, 16U))) {
            return 0ULL;
        }
        if ((wflags & MB_CVWAIT_ABSTIME) != 0U) {
            ut.flags |= MB_UMTX_ABSTIME;
        }
        if ((wflags & MB_CVWAIT_CLOCKID) != 0U) {
            uint32_t cid = 0U;
            if (mb_is_ok(arch_copyin(cv_ua + 8ULL, &cid, sizeof(cid)))) {
                ut.clockid = cid;
            }
        }
    }
    return umtx_time_to_deadline(&ut, has_to);
}

void mb_umtx_wake_addr(mb_proc_t *MB_NONNULL p, uint64_t addr_ua, uint32_t count) {
    umtx_ensure_init();
    if (count == 0U) {
        return;
    }
    uint64_t space = umtx_space_key(p);
    umtx_bucket_t *b = umtx_bucket_for(space, addr_ua);
    mb_spin_lock(&b->lock);
    (void)umtx_wake_locked(b, space, addr_ua, count);
    mb_spin_unlock(&b->lock);
}

/* Two-step arm-before-load wait (verified deadlock & lost-wakeup free in Model 14). */
static mb_errno_t umtx_wait_word(mb_proc_t *MB_NONNULL p, uint64_t obj_ua, uint64_t expected,
                                 bool is_u64, uint64_t uaddr1, uint64_t uaddr2,
                                 mb_sleepable_t *MB_NONNULL ctx) MB_REQUIRES(ctx) {
    umtx_ensure_init();
    bool has_to = false;
    uint64_t deadline = umtx_parse_deadline_ticks(uaddr1, uaddr2, &has_to);
    uint64_t space = umtx_space_key(p);
    umtx_bucket_t *b = umtx_bucket_for(space, obj_ua);

    umtx_waiter_t w = {};
    umtx_arm_waiter(b, &w, space, obj_ua);

    uint64_t cur = 0ULL;
    mb_errno_t err = MB_OK;
    if (is_u64) {
        err = arch_copyin(obj_ua, &cur, sizeof(uint64_t));
    } else {
        uint32_t v32 = 0U;
        err = arch_copyin(obj_ua, &v32, sizeof(uint32_t));
        cur = v32;
    }
    if (mb_is_err(err) || cur != expected) {
        umtx_disarm_waiter(b, &w);
        return err;
    }
    return umtx_sleep_armed(b, &w, has_to, deadline, nullptr, ctx);
}

/* Atomic FreeBSD do_unlock_umutex helper shared by MUTEX_UNLOCK and CV_WAIT. */
static mb_errno_t umtx_unlock_umutex(mb_proc_t *MB_NONNULL p, uint64_t m_ua, uint32_t my_tid) {
    uint64_t space = umtx_space_key(p);
    umtx_bucket_t *b = umtx_bucket_for(space, m_ua);

    for (;;) {
        uint32_t owner = 0U;
        mb_errno_t err = arch_copyin(m_ua, &owner, sizeof(owner));
        if (mb_is_err(err)) {
            return err;
        }
        if ((owner & ~MB_UMUTEX_CONTESTED) != my_tid) {
            return MB_EPERM;
        }
        if ((owner & MB_UMUTEX_CONTESTED) == 0U) {
            bool swapped = false;
            err = arch_user_cas32(m_ua, &owner, MB_UMUTEX_UNOWNED, &swapped);
            if (mb_is_err(err)) {
                return err;
            }
            if (swapped) {
                return MB_OK;
            }
            continue;
        }

        mb_spin_lock(&b->lock);
        uint32_t cnt = umtx_count_locked(b, space, m_ua);
        mb_spin_unlock(&b->lock);

        uint32_t newlock = (cnt > 1U) ? MB_UMUTEX_CONTESTED : MB_UMUTEX_UNOWNED;
        bool swapped = false;
        err = arch_user_cas32(m_ua, &owner, newlock, &swapped);
        if (mb_is_err(err)) {
            return err;
        }
        if (!swapped) {
            continue;
        }
        mb_spin_lock(&b->lock);
        (void)umtx_wake_locked(b, space, m_ua, 1U);
        mb_spin_unlock(&b->lock);
        return MB_OK;
    }
}

mb_errno_t mb_umtx_op(mb_proc_t *MB_NONNULL p, mb_proc_thread_t *MB_NULLABLE pt, uint64_t obj_ua,
                      int op, uint64_t val, uint64_t uaddr1, uint64_t uaddr2,
                      mb_sleepable_t *MB_NONNULL ctx) MB_REQUIRES(ctx) {
    umtx_ensure_init();
    uint32_t my_tid = (uint32_t)mb_proc_thr_self(p);
    uint64_t space = umtx_space_key(p);

    switch (op) {
    case MB_UMTX_OP_WAIT:
        return umtx_wait_word(p, obj_ua, val, true, uaddr1, uaddr2, ctx);

    case MB_UMTX_OP_WAIT_UINT:
    case MB_UMTX_OP_WAIT_UINT_PRIVATE:
        return umtx_wait_word(p, obj_ua, (uint32_t)val, false, uaddr1, uaddr2, ctx);

    case MB_UMTX_OP_WAKE:
    case MB_UMTX_OP_WAKE_PRIVATE: {
        uint32_t cnt = (val > 0x7fffffffULL) ? 0x7fffffffU : (uint32_t)val;
        mb_umtx_wake_addr(p, obj_ua, cnt);
        return MB_OK;
    }

    case MB_UMTX_OP_NWAKE_PRIVATE: {
        /* obj_ua is an array of val user pointers (void **) to wake all waiters on. */
        uint64_t limit = (val > 1024ULL) ? 1024ULL : val;
        for (uint64_t i = 0ULL; i < limit; i++) {
            uint64_t target_ua = 0ULL;
            mb_errno_t err = arch_copyin(obj_ua + i * sizeof(uint64_t), &target_ua, sizeof(target_ua));
            if (mb_is_err(err)) {
                return err;
            }
            if (target_ua != 0ULL) {
                mb_umtx_wake_addr(p, target_ua, 0x7fffffffU);
            }
        }
        return MB_OK;
    }

    case MB_UMTX_OP_MUTEX_WAKE: {
        umtx_bucket_t *b = umtx_bucket_for(space, obj_ua);
        for (;;) {
            uint32_t owner = 0U;
            mb_errno_t err = arch_copyin(obj_ua, &owner, sizeof(owner));
            if (mb_is_err(err)) {
                return err;
            }
            if ((owner & ~MB_UMUTEX_CONTESTED) != 0U && owner != MB_UMUTEX_RB_OWNERDEAD &&
                owner != MB_UMUTEX_RB_NOTRECOV) {
                return MB_OK;
            }
            if (owner == MB_UMUTEX_UNOWNED) {
                return MB_OK;
            }
            mb_spin_lock(&b->lock);
            uint32_t cnt = umtx_count_locked(b, space, obj_ua);
            mb_spin_unlock(&b->lock);
            if (cnt <= 1U && owner == MB_UMUTEX_CONTESTED) {
                bool swapped = false;
                err = arch_user_cas32(obj_ua, &owner, MB_UMUTEX_UNOWNED, &swapped);
                if (mb_is_err(err)) {
                    return err;
                }
                if (!swapped) {
                    continue;
                }
            }
            mb_spin_lock(&b->lock);
            (void)umtx_wake_locked(b, space, obj_ua, 1U);
            mb_spin_unlock(&b->lock);
            return MB_OK;
        }
    }

    case MB_UMTX_OP_MUTEX_WAKE2: {
        /*
         * FreeBSD do_wake2_umutex: userspace already unlocked m_owner to 0
         * (clearing CONTESTED). Repair CONTESTED if >1 waiters remain (or 1
         * waiter remains and another thread already re-acquired m_owner), then
         * wake one waiter.
         */
        umtx_bucket_t *b = umtx_bucket_for(space, obj_ua);
        mb_spin_lock(&b->lock);
        uint32_t cnt = umtx_count_locked(b, space, obj_ua);
        mb_spin_unlock(&b->lock);

        uint32_t owner = 0U;
        mb_errno_t err = arch_copyin(obj_ua, &owner, sizeof(owner));
        if (mb_is_err(err)) {
            mb_spin_lock(&b->lock);
            (void)umtx_wake_locked(b, space, obj_ua, 0x7fffffffU);
            mb_spin_unlock(&b->lock);
            return err;
        }
        while ((owner & MB_UMUTEX_CONTESTED) == 0U &&
               (cnt > 1U || (cnt == 1U && (owner & ~MB_UMUTEX_CONTESTED) != 0U))) {
            bool swapped = false;
            err = arch_user_cas32(obj_ua, &owner, owner | MB_UMUTEX_CONTESTED, &swapped);
            if (mb_is_err(err)) {
                mb_spin_lock(&b->lock);
                (void)umtx_wake_locked(b, space, obj_ua, 0x7fffffffU);
                mb_spin_unlock(&b->lock);
                return err;
            }
            if (swapped) {
                break;
            }
        }
        mb_spin_lock(&b->lock);
        (void)umtx_wake_locked(b, space, obj_ua, 1U);
        uint32_t rem = umtx_count_locked(b, space, obj_ua);
        mb_spin_unlock(&b->lock);
        /*
         * If waiters still remain after waking one, ensure CONTESTED is set
         * (covers a concurrent waiter arriving after the initial count check).
         */
        if (rem > 0U) {
            uint32_t cur = 0U;
            if (mb_is_ok(arch_copyin(obj_ua, &cur, sizeof(cur)))) {
                while ((cur & MB_UMUTEX_CONTESTED) == 0U) {
                    bool swapped = false;
                    if (mb_is_err(arch_user_cas32(obj_ua, &cur, cur | MB_UMUTEX_CONTESTED,
                                                  &swapped)) ||
                        swapped) {
                        break;
                    }
                }
            }
        }
        return MB_OK;
    }

    case MB_UMTX_OP_MUTEX_TRYLOCK: {
        for (;;) {
            uint32_t owner = 0U;
            mb_errno_t err = arch_copyin(obj_ua, &owner, sizeof(owner));
            if (mb_is_err(err)) {
                return err;
            }
            if ((owner & ~MB_UMUTEX_CONTESTED) != MB_UMUTEX_UNOWNED) {
                return MB_EBUSY;
            }
            uint32_t next = my_tid | (owner & MB_UMUTEX_CONTESTED);
            bool swapped = false;
            err = arch_user_cas32(obj_ua, &owner, next, &swapped);
            if (mb_is_err(err)) {
                return err;
            }
            if (swapped) {
                return MB_OK;
            }
        }
    }

    case MB_UMTX_OP_MUTEX_LOCK:
    case MB_UMTX_OP_MUTEX_WAIT: {
        bool has_to = false;
        uint64_t deadline = umtx_parse_deadline_ticks(uaddr1, uaddr2, &has_to);
        umtx_bucket_t *b = umtx_bucket_for(space, obj_ua);

        for (;;) {
            umtx_waiter_t w = {};
            umtx_arm_waiter(b, &w, space, obj_ua);

            uint32_t owner = 0U;
            mb_errno_t err = arch_copyin(obj_ua, &owner, sizeof(owner));
            if (mb_is_err(err)) {
                umtx_disarm_waiter(b, &w);
                return err;
            }
            if ((owner & ~MB_UMUTEX_CONTESTED) == MB_UMUTEX_UNOWNED) {
                if (op == MB_UMTX_OP_MUTEX_WAIT) {
                    umtx_disarm_waiter(b, &w);
                    return MB_OK;
                }
                bool swapped = false;
                uint32_t next = my_tid | (owner & MB_UMUTEX_CONTESTED);
                err = arch_user_cas32(obj_ua, &owner, next, &swapped);
                umtx_disarm_waiter(b, &w);
                if (mb_is_err(err)) {
                    return err;
                }
                if (swapped) {
                    return MB_OK;
                }
                continue;
            }
            if ((owner & MB_UMUTEX_CONTESTED) == 0U) {
                bool swapped = false;
                err = arch_user_cas32(obj_ua, &owner, owner | MB_UMUTEX_CONTESTED, &swapped);
                if (mb_is_err(err)) {
                    umtx_disarm_waiter(b, &w);
                    return err;
                }
                if (!swapped) {
                    umtx_disarm_waiter(b, &w);
                    continue;
                }
            }

            err = umtx_sleep_armed(b, &w, has_to, deadline, nullptr, ctx);
            if (mb_is_err(err)) {
                return err;
            }
            if (op == MB_UMTX_OP_MUTEX_WAIT) {
                return MB_OK;
            }
        }
    }

    case MB_UMTX_OP_MUTEX_UNLOCK:
        return umtx_unlock_umutex(p, obj_ua, my_tid);

    case MB_UMTX_OP_CV_WAIT: {
        /*
         * FreeBSD do_cv_wait:
         * 1. Arm waiter on cv (obj_ua) BEFORE unlocking mutex (uaddr1).
         * 2. Set cv->c_has_waiters = 1 BEFORE unlocking mutex (uaddr1).
         * 3. Atomically unlock mutex (uaddr1) and wake a mutex waiter.
         * 4. Sleep on armed cv waiter (immediate return if already signalled).
         */
        bool has_to = false;
        uint64_t deadline = umtx_parse_cv_deadline(obj_ua, val, uaddr2, &has_to);
        umtx_bucket_t *cv_b = umtx_bucket_for(space, obj_ua);

        umtx_waiter_t w = {};
        umtx_arm_waiter(cv_b, &w, space, obj_ua);

        uint32_t hasw = 0U;
        mb_errno_t err = arch_copyin(obj_ua, &hasw, sizeof(hasw));
        if (mb_is_ok(err) && hasw == 0U) {
            bool swapped = false;
            err = arch_user_cas32(obj_ua, &hasw, 1U, &swapped);
        }
        if (mb_is_err(err)) {
            umtx_disarm_waiter(cv_b, &w);
            return err;
        }

        if (uaddr1 != 0ULL) {
            err = umtx_unlock_umutex(p, uaddr1, my_tid);
            if (mb_is_err(err)) {
                umtx_disarm_waiter(cv_b, &w);
                return err;
            }
        }

        bool was_woken = false;
        err = umtx_sleep_armed(cv_b, &w, has_to, deadline, &was_woken, ctx);
        if (!was_woken) {
            mb_spin_lock(&cv_b->lock);
            uint32_t rem = umtx_count_locked(cv_b, space, obj_ua);
            mb_spin_unlock(&cv_b->lock);
            if (rem == 0U) {
                uint32_t expected = 1U;
                bool swapped = false;
                (void)arch_user_cas32(obj_ua, &expected, 0U, &swapped);
            }
        }
        return err;
    }

    case MB_UMTX_OP_CV_SIGNAL: {
        umtx_bucket_t *cv_b = umtx_bucket_for(space, obj_ua);
        mb_spin_lock(&cv_b->lock);
        uint32_t cnt = umtx_count_locked(cv_b, space, obj_ua);
        uint32_t nw = umtx_wake_locked(cv_b, space, obj_ua, 1U);
        mb_spin_unlock(&cv_b->lock);
        if (cnt <= nw) {
            uint32_t expected = 1U;
            bool swapped = false;
            (void)arch_user_cas32(obj_ua, &expected, 0U, &swapped);
        }
        return MB_OK;
    }

    case MB_UMTX_OP_CV_BROADCAST: {
        umtx_bucket_t *cv_b = umtx_bucket_for(space, obj_ua);
        mb_spin_lock(&cv_b->lock);
        (void)umtx_wake_locked(cv_b, space, obj_ua, 0x7fffffffU);
        mb_spin_unlock(&cv_b->lock);
        uint32_t expected = 1U;
        bool swapped = false;
        (void)arch_user_cas32(obj_ua, &expected, 0U, &swapped);
        return MB_OK;
    }

    case MB_UMTX_OP_RW_RDLOCK:
    case MB_UMTX_OP_RW_WRLOCK: {
        bool has_to = false;
        uint64_t deadline = umtx_parse_deadline_ticks(uaddr1, uaddr2, &has_to);
        uint32_t rw_flags = 0U;
        mb_errno_t err = arch_copyin(obj_ua + 4ULL, &rw_flags, sizeof(rw_flags));
        if (mb_is_err(err)) {
            return err;
        }
        umtx_bucket_t *b = umtx_bucket_for(space, obj_ua);

        for (;;) {
            umtx_waiter_t w = {};
            w.is_rw_writer = (op == MB_UMTX_OP_RW_WRLOCK);
            umtx_arm_waiter(b, &w, space, obj_ua);

            uint32_t st = 0U;
            err = arch_copyin(obj_ua, &st, sizeof(st));
            if (mb_is_err(err)) {
                umtx_disarm_waiter(b, &w);
                return err;
            }

            if (op == MB_UMTX_OP_RW_RDLOCK) {
                bool prefer_rd = ((rw_flags & MB_URWLOCK_PREFER_READER) != 0U) ||
                                 ((val & MB_URWLOCK_PREFER_READER) != 0U);
                bool has_wr_waiter = ((st & MB_URWLOCK_WRITE_WAITERS) != 0U);
                if ((st & MB_URWLOCK_WRITE_OWNER) == 0U && has_wr_waiter && !prefer_rd) {
                    mb_spin_lock(&b->lock);
                    uint32_t nw = umtx_count_rw_writers_locked(b, space, obj_ua, nullptr);
                    mb_spin_unlock(&b->lock);
                    if (nw == 0U) {
                        /* Clear stale WRITE_WAITERS bit when no writers are actually queued. */
                        bool swapped = false;
                        err = arch_user_cas32(obj_ua, &st, st & ~MB_URWLOCK_WRITE_WAITERS,
                                              &swapped);
                        umtx_disarm_waiter(b, &w);
                        if (mb_is_err(err)) {
                            return err;
                        }
                        continue;
                    }
                }
                bool can_rd = ((st & MB_URWLOCK_WRITE_OWNER) == 0U) &&
                              (prefer_rd || !has_wr_waiter);
                if (can_rd) {
                    if ((st & MB_URWLOCK_MAX_READERS) == MB_URWLOCK_MAX_READERS) {
                        umtx_disarm_waiter(b, &w);
                        return MB_EAGAIN;
                    }
                    bool swapped = false;
                    err = arch_user_cas32(obj_ua, &st, st + 1U, &swapped);
                    umtx_disarm_waiter(b, &w);
                    if (mb_is_err(err)) {
                        return err;
                    }
                    if (swapped) {
                        return MB_OK;
                    }
                    continue;
                }
                if ((st & MB_URWLOCK_READ_WAITERS) == 0U) {
                    bool swapped = false;
                    err = arch_user_cas32(obj_ua, &st, st | MB_URWLOCK_READ_WAITERS, &swapped);
                    if (mb_is_err(err)) {
                        umtx_disarm_waiter(b, &w);
                        return err;
                    }
                    if (!swapped) {
                        umtx_disarm_waiter(b, &w);
                        continue;
                    }
                }
            } else {
                if ((st & (MB_URWLOCK_WRITE_OWNER | MB_URWLOCK_MAX_READERS)) == 0U) {
                    mb_spin_lock(&b->lock);
                    uint32_t other_wr = umtx_count_rw_writers_locked(b, space, obj_ua, &w);
                    mb_spin_unlock(&b->lock);
                    uint32_t nst = (other_wr == 0U)
                                       ? ((st & ~MB_URWLOCK_WRITE_WAITERS) | MB_URWLOCK_WRITE_OWNER)
                                       : (st | MB_URWLOCK_WRITE_OWNER);
                    bool swapped = false;
                    err = arch_user_cas32(obj_ua, &st, nst, &swapped);
                    umtx_disarm_waiter(b, &w);
                    if (mb_is_err(err)) {
                        return err;
                    }
                    if (swapped) {
                        return MB_OK;
                    }
                    continue;
                }
                if ((st & MB_URWLOCK_WRITE_WAITERS) == 0U) {
                    bool swapped = false;
                    err = arch_user_cas32(obj_ua, &st, st | MB_URWLOCK_WRITE_WAITERS, &swapped);
                    if (mb_is_err(err)) {
                        umtx_disarm_waiter(b, &w);
                        return err;
                    }
                    if (!swapped) {
                        umtx_disarm_waiter(b, &w);
                        continue;
                    }
                }
            }

            err = umtx_sleep_armed(b, &w, has_to, deadline, nullptr, ctx);
            if (mb_is_err(err)) {
                return err;
            }
        }
    }

    case MB_UMTX_OP_RW_UNLOCK: {
        umtx_bucket_t *b = umtx_bucket_for(space, obj_ua);
        uint32_t old_st = 0U;
        for (;;) {
            uint32_t st = 0U;
            mb_errno_t err = arch_copyin(obj_ua, &st, sizeof(st));
            if (mb_is_err(err)) {
                return err;
            }
            uint32_t nst = 0U;
            if ((st & MB_URWLOCK_WRITE_OWNER) != 0U) {
                nst = st & ~MB_URWLOCK_WRITE_OWNER;
            } else if ((st & MB_URWLOCK_MAX_READERS) != 0U) {
                nst = st - 1U;
            } else {
                return MB_EPERM;
            }
            bool swapped = false;
            err = arch_user_cas32(obj_ua, &st, nst, &swapped);
            if (mb_is_err(err)) {
                return err;
            }
            if (swapped) {
                old_st = st;
                break;
            }
        }

        if ((old_st & (MB_URWLOCK_WRITE_WAITERS | MB_URWLOCK_READ_WAITERS)) != 0U) {
            mb_spin_lock(&b->lock);
            uint32_t woken = umtx_wake_locked(b, space, obj_ua, 0x7fffffffU);
            mb_spin_unlock(&b->lock);
            if (woken == 0U) {
                /* No queued waiters left: clear stale waiter flags so fast-path resumes. */
                for (;;) {
                    uint32_t cur = 0U;
                    if (mb_is_err(arch_copyin(obj_ua, &cur, sizeof(cur)))) {
                        break;
                    }
                    uint32_t cleared = cur & ~(MB_URWLOCK_WRITE_WAITERS | MB_URWLOCK_READ_WAITERS);
                    if (cleared == cur) {
                        break;
                    }
                    bool swapped = false;
                    if (mb_is_err(arch_user_cas32(obj_ua, &cur, cleared, &swapped)) || swapped) {
                        break;
                    }
                }
            }
        }
        return MB_OK;
    }

    case MB_UMTX_OP_SEM_WAIT:
    case MB_UMTX_OP_SEM2_WAIT: {
        bool has_to = false;
        uint64_t deadline = umtx_parse_deadline_ticks(uaddr1, uaddr2, &has_to);
        umtx_bucket_t *b = umtx_bucket_for(space, obj_ua);

        for (;;) {
            umtx_waiter_t w = {};
            umtx_arm_waiter(b, &w, space, obj_ua);

            uint32_t cnt = 0U;
            mb_errno_t err = arch_copyin(obj_ua, &cnt, sizeof(cnt));
            if (mb_is_err(err)) {
                umtx_disarm_waiter(b, &w);
                return err;
            }
            if ((cnt & MB_USEM_MAX_COUNT) > 0U) {
                umtx_disarm_waiter(b, &w);
                return MB_OK;
            }
            if (op == MB_UMTX_OP_SEM2_WAIT && (cnt & MB_USEM_HAS_WAITERS) == 0U) {
                bool swapped = false;
                err = arch_user_cas32(obj_ua, &cnt, cnt | MB_USEM_HAS_WAITERS, &swapped);
                if (mb_is_err(err)) {
                    umtx_disarm_waiter(b, &w);
                    return err;
                }
                if (!swapped) {
                    umtx_disarm_waiter(b, &w);
                    continue;
                }
            }
            return umtx_sleep_armed(b, &w, has_to, deadline, nullptr, ctx);
        }
    }

    case MB_UMTX_OP_SEM_WAKE:
    case MB_UMTX_OP_SEM2_WAKE: {
        umtx_bucket_t *b = umtx_bucket_for(space, obj_ua);
        mb_spin_lock(&b->lock);
        uint32_t cnt = umtx_count_locked(b, space, obj_ua);
        uint32_t nw = umtx_wake_locked(b, space, obj_ua, 1U);
        mb_spin_unlock(&b->lock);
        if (op == MB_UMTX_OP_SEM2_WAKE && cnt <= nw) {
            for (;;) {
                uint32_t cur = 0U;
                if (mb_is_err(arch_copyin(obj_ua, &cur, sizeof(cur)))) {
                    break;
                }
                if ((cur & MB_USEM_HAS_WAITERS) == 0U) {
                    break;
                }
                bool swapped = false;
                if (mb_is_err(arch_user_cas32(obj_ua, &cur, cur & ~MB_USEM_HAS_WAITERS, &swapped)) ||
                    swapped) {
                    break;
                }
            }
        }
        return MB_OK;
    }

    case MB_UMTX_OP_ROBUST_LISTS: {
        mb_umtx_robust_lists_t rl = {};
        if (val >= sizeof(rl) && obj_ua != 0ULL) {
            mb_errno_t err = arch_copyin(obj_ua, &rl, sizeof(rl));
            if (mb_is_err(err)) {
                return err;
            }
            if (pt != nullptr) {
                mb_spin_lock(&p->lock);
                pt->robust_list_ua = rl.robust_list_offset;
                pt->robust_inact_ua = rl.robust_inact_offset;
                mb_spin_unlock(&p->lock);
            }
        }
        return MB_OK;
    }

    case MB_UMTX_OP_SET_CEILING:
        return MB_OK;

    default:
        return MB_EINVAL;
    }
}

void mb_umtx_cleanup_robust(mb_proc_t *MB_NONNULL p, mb_proc_thread_t *MB_NONNULL pt) {
    uint64_t head = pt->robust_list_ua;
    uint32_t my_tid = (uint32_t)pt->lwpid;
    for (uint32_t steps = 0U; head != 0ULL && steps < 1024U; steps++) {
        uint64_t next = 0ULL;
        uint32_t owner = 0U;
        if (mb_is_err(arch_copyin(head, &owner, sizeof(owner)))) {
            break;
        }
        /* FreeBSD umutex has m_rb_lnk at offset 16 (after owner, flags, ceilings[2]). */
        if (mb_is_err(arch_copyin(head + 16ULL, &next, sizeof(next)))) {
            break;
        }
        if ((owner & ~MB_UMUTEX_CONTESTED) == my_tid) {
            bool swapped = false;
            (void)arch_user_cas32(head, &owner, MB_UMUTEX_RB_OWNERDEAD, &swapped);
            mb_umtx_wake_addr(p, head, 1U);
        }
        if (next == head) {
            break;
        }
        head = next;
    }
}
