/* SPDX-License-Identifier: BSD-2-Clause */
/* Copyright (c) 2026, James R Kane */
/*
 * Priority-inheriting sleep lock (mb_sleeplock_t) with single-word fast path,
 * global lending spinlock (rank 60), deadlock cycle detection, and writer-biased
 * shared lock (mb_sharedlock_t) (docs/lld/threads.md).
 */

#include <arch/boot.h>
#include <arch/platform.h>
#include <core/exec.h>
#include <mb/log.h>
#include <mb/mem.h>

constexpr uintptr_t SLOCK_CONTESTED = 1U;

static mb_spinlock_t g_lending_lock = MB_SPINLOCK_INIT_RANK(MB_RANK_LENDING);

static inline mb_thread_t *MB_NULLABLE word_owner(uintptr_t w) {
    return (mb_thread_t *)(w & ~SLOCK_CONTESTED);
}

void mb_sleeplock_init(mb_sleeplock_t *MB_NONNULL lk, const char *MB_NONNULL name, uint8_t rank) {
    atomic_init(&lk->word, 0U);
    mb_list_init(&lk->waiters);
    lk->owner_link.next = nullptr;
    lk->owner_link.prev = nullptr;
    lk->rank = rank;
    lk->name = name;
}

static uint8_t recompute_effective_prio_locked(mb_thread_t *MB_NONNULL t)
    MB_REQUIRES(g_lending_lock) {
    uint8_t best = t->base_priority;
    MB_LIST_FOR_EACH(lpos, &t->owned_locks) {
        mb_sleeplock_t *lk = MB_CONTAINER_OF(lpos, mb_sleeplock_t, owner_link);
        MB_LIST_FOR_EACH(wpos, &lk->waiters) {
            mb_thread_t *w = MB_CONTAINER_OF(wpos, mb_thread_t, lock_wait_link);
            uint8_t wp = atomic_load_explicit(&w->priority, memory_order_relaxed);
            if (wp < best) {
                best = wp;
            }
        }
    }
    return best;
}

/* Propagate priority donation along the lock wait chain and panic on cycle (deadlock). */
static void propagate_lending_locked(mb_thread_t *MB_NONNULL start_owner, uint8_t donated_prio,
                                     const mb_thread_t *MB_NONNULL waiter)
    MB_REQUIRES(g_lending_lock) {
    mb_thread_t *cur = start_owner;
    for (uint32_t hops = 0U; hops < 64U && cur != nullptr; hops++) {
        if (cur == waiter) {
            mb_logf("DEADLOCK DETECTED: thread %u (%s) forms a sleep-lock cycle\n",
                    (unsigned int)waiter->tid, waiter->name);
            mb_platform_panic("sleep-lock priority-inheritance deadlock cycle");
        }
        uint8_t cur_p = atomic_load_explicit(&cur->priority, memory_order_relaxed);
        if (donated_prio < cur_p) {
            mb_thread_set_priority(cur, donated_prio);
        }
        mb_sleeplock_t *next_lk = cur->waiting_lock;
        if (next_lk == nullptr) {
            break;
        }
        cur = word_owner(atomic_load_explicit(&next_lk->word, memory_order_acquire));
    }
}

bool mb_sleeplock_trylock(mb_sleeplock_t *MB_NONNULL lk) MB_NO_THREAD_SAFETY_ANALYSIS {
    uintptr_t expected = 0U;
    uintptr_t me = (uintptr_t)mb_current_thread();
    return atomic_compare_exchange_strong_explicit(&lk->word, &expected, me, memory_order_acquire,
                                                   memory_order_relaxed);
}

void mb_sleeplock_lock(mb_sleeplock_t *MB_NONNULL lk, mb_sleepable_t *MB_NONNULL ctx)
    MB_NO_THREAD_SAFETY_ANALYSIS {
    (void)ctx;
    mb_rank_assert_no_spinlocks("mb_sleeplock_lock");
    mb_thread_t *me = mb_current_thread();
    uintptr_t me_val = (uintptr_t)me;

    /* 1. Uncontested fast path: single acquire CAS. */
    uintptr_t expected = 0U;
    if (atomic_compare_exchange_strong_explicit(&lk->word, &expected, me_val, memory_order_acquire,
                                                memory_order_relaxed)) {
        return;
    }
    if (word_owner(expected) == me) {
        mb_logf("DEADLOCK: recursive mb_sleeplock_lock on '%s' by tid=%u\n", lk->name,
                (unsigned int)me->tid);
        mb_platform_panic("recursive sleep lock acquisition");
    }

    /* 2. Bounded adaptive spin while lock is uncontested (no waiters yet). */
    for (uint32_t spin = 0U; spin < 64U; spin++) {
        uintptr_t cur = atomic_load_explicit(&lk->word, memory_order_relaxed);
        if (cur == 0U) {
            expected = 0U;
            if (atomic_compare_exchange_strong_explicit(&lk->word, &expected, me_val,
                                                        memory_order_acquire,
                                                        memory_order_relaxed)) {
                return;
            }
        }
        if ((cur & SLOCK_CONTESTED) != 0U) {
            break;
        }
        arch_cpu_relax();
    }

    /* 3. Contested slow path under global lending spinlock (rank 60). */
    for (;;) {
        mb_spin_lock(&g_lending_lock);
        uintptr_t cur = atomic_load_explicit(&lk->word, memory_order_acquire);
        if (cur == 0U) {
            if (atomic_compare_exchange_strong_explicit(&lk->word, &cur, me_val,
                                                        memory_order_acquire,
                                                        memory_order_relaxed)) {
                mb_spin_unlock(&g_lending_lock);
                return;
            }
            mb_spin_unlock(&g_lending_lock);
            continue;
        }

        mb_thread_t *owner = word_owner(cur);
        if (owner == me) {
            mb_spin_unlock(&g_lending_lock);
            mb_platform_panic("recursive sleep lock acquisition (contested)");
        }

        /* Mark lock contested so owner must enter g_lending_lock on unlock. */
        if ((cur & SLOCK_CONTESTED) == 0U) {
            if (!atomic_compare_exchange_strong_explicit(&lk->word, &cur, cur | SLOCK_CONTESTED,
                                                         memory_order_acq_rel,
                                                         memory_order_acquire)) {
                mb_spin_unlock(&g_lending_lock);
                continue;
            }
            if (lk->owner_link.next == nullptr && lk->owner_link.prev == nullptr) {
                mb_list_push_back(&owner->owned_locks, &lk->owner_link);
            }
        }

        /* Attach waiter to lock's waiter list and propagate priority inheritance. */
        me->waiting_lock = lk;
        mb_list_push_back(&lk->waiters, &me->lock_wait_link);
        uint8_t my_prio = atomic_load_explicit(&me->priority, memory_order_relaxed);
        propagate_lending_locked(owner, my_prio, me);

        atomic_store_explicit(&me->wait_state, MB_WAIT_WAITING, memory_order_release);
        uint64_t irq = 0ULL;
        mb_spin_unlock_keep_irq(&g_lending_lock, &irq);
        mb_sched_reschedule(MB_SCHED_BLOCK);
        arch_irq_restore(irq);

        /* Direct handoff: unlock already transferred ownership to us! */
        if (word_owner(atomic_load_explicit(&lk->word, memory_order_acquire)) == me) {
            return;
        }
    }
}

void mb_sleeplock_unlock(mb_sleeplock_t *MB_NONNULL lk) MB_NO_THREAD_SAFETY_ANALYSIS {
    mb_thread_t *me = mb_current_thread();
    uintptr_t me_val = (uintptr_t)me;

    /* 1. Uncontested fast path: single release CAS (exact match without CONTESTED bit). */
    uintptr_t expected = me_val;
    if (atomic_compare_exchange_strong_explicit(&lk->word, &expected, 0U, memory_order_release,
                                                memory_order_relaxed)) {
        return;
    }

    /* 2. Contested slow path: direct handoff to highest-priority waiter under g_lending_lock. */
    mb_spin_lock(&g_lending_lock);
    uintptr_t cur = atomic_load_explicit(&lk->word, memory_order_acquire);
    if (word_owner(cur) != me) {
        mb_spin_unlock(&g_lending_lock);
        mb_platform_panic("mb_sleeplock_unlock by non-owner");
    }

    if (lk->owner_link.next != nullptr && lk->owner_link.prev != nullptr) {
        mb_list_remove(&lk->owner_link);
        lk->owner_link.next = nullptr;
        lk->owner_link.prev = nullptr;
    }

    /* Pick highest-priority (lowest numeric) waiter for direct handoff. */
    mb_thread_t *best = nullptr;
    uint8_t best_prio = 255U;
    MB_LIST_FOR_EACH(pos, &lk->waiters) {
        mb_thread_t *w = MB_CONTAINER_OF(pos, mb_thread_t, lock_wait_link);
        uint8_t wp = atomic_load_explicit(&w->priority, memory_order_relaxed);
        if (best == nullptr || wp < best_prio) {
            best = w;
            best_prio = wp;
        }
    }

    if (best == nullptr) {
        atomic_store_explicit(&lk->word, 0U, memory_order_release);
    } else {
        mb_list_remove(&best->lock_wait_link);
        best->lock_wait_link.next = nullptr;
        best->lock_wait_link.prev = nullptr;
        best->waiting_lock = nullptr;

        bool more_waiters = !mb_list_empty(&lk->waiters);
        uintptr_t next_word = (uintptr_t)best | (more_waiters ? SLOCK_CONTESTED : 0U);
        if (more_waiters) {
            mb_list_push_back(&best->owned_locks, &lk->owner_link);
        }
        atomic_store_explicit(&lk->word, next_word, memory_order_release);

        /* Recompute new owner's inherited priority from remaining waiters. */
        uint8_t new_owner_p = recompute_effective_prio_locked(best);
        mb_thread_set_priority(best, new_owner_p);
    }

    /* Restore our own effective priority from any other locks we still hold. */
    uint8_t my_new_p = recompute_effective_prio_locked(me);
    mb_thread_set_priority(me, my_new_p);

    if (best != nullptr) {
        atomic_store_explicit(&best->wait_state, MB_WAIT_WOKEN, memory_order_release);
        mb_sched_make_ready(best);
    }
    mb_spin_unlock(&g_lending_lock);
}

/* ---------------- Shared (Reader/Writer) Sleep Lock ---------------- */

void mb_sharedlock_init(mb_sharedlock_t *MB_NONNULL sl, const char *MB_NONNULL name) {
    mb_sleeplock_init(&sl->gate, name, 2U);
    sl->state_lock = (mb_spinlock_t)MB_SPINLOCK_INIT_RANK(MB_RANK_OBJECT);
    mb_spin_lock(&sl->state_lock);
    sl->readers = 0U;
    sl->writer_waiting = false;
    mb_wait_list_init(&sl->drain_waiters);
    mb_spin_unlock(&sl->state_lock);
}

void mb_sharedlock_rlock(mb_sharedlock_t *MB_NONNULL sl, mb_sleepable_t *MB_NONNULL ctx)
    MB_REQUIRES(ctx) {
    /* Passing through gate blocks new readers behind waiting writers and donates priority. */
    mb_sleeplock_lock(&sl->gate, ctx);
    mb_spin_lock(&sl->state_lock);
    sl->readers++;
    mb_spin_unlock(&sl->state_lock);
    mb_sleeplock_unlock(&sl->gate);
}

void mb_sharedlock_runlock(mb_sharedlock_t *MB_NONNULL sl) {
    mb_spin_lock(&sl->state_lock);
    if (sl->readers == 0U) {
        mb_spin_unlock(&sl->state_lock);
        mb_platform_panic("mb_sharedlock_runlock underflow");
    }
    sl->readers--;
    if (sl->readers == 0U && sl->writer_waiting) {
        mb_wait_wake_all(&sl->drain_waiters);
    }
    mb_spin_unlock(&sl->state_lock);
}

void mb_sharedlock_wlock(mb_sharedlock_t *MB_NONNULL sl, mb_sleepable_t *MB_NONNULL ctx)
    MB_ACQUIRE(sl->gate) MB_REQUIRES(ctx) {
    mb_sleeplock_lock(&sl->gate, ctx);
    mb_spin_lock(&sl->state_lock);
    sl->writer_waiting = true;
    while (sl->readers > 0U) {
        mb_wait_sleep(&sl->state_lock, &sl->drain_waiters, 0ULL, ctx);
    }
    sl->writer_waiting = false;
    mb_spin_unlock(&sl->state_lock);
}

void mb_sharedlock_wunlock(mb_sharedlock_t *MB_NONNULL sl) MB_RELEASE(sl->gate) {
    mb_sleeplock_unlock(&sl->gate);
}
