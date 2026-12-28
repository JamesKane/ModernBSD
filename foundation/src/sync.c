/* SPDX-License-Identifier: BSD-2-Clause */
/* Copyright (c) 2026, James R Kane */
/*
 * L0 spinlocks, saturating atomic reference counts, and explicit boot-time globals.
 */

#include <mb/sync.h>

void mb_spin_lock(mb_spinlock_t *MB_NONNULL lock) MB_NO_THREAD_SAFETY_ANALYSIS {
    uint64_t saved = mb_platform_irq_save();
    mb_platform_lock_check_acquire(lock->rank);
    for (;;) {
        uint32_t expected = 0U;
        if (atomic_compare_exchange_weak_explicit(&lock->locked, &expected, 1U,
                                                  memory_order_acquire, memory_order_relaxed)) {
            lock->saved_irq = saved;
            return;
        }
        while (atomic_load_explicit(&lock->locked, memory_order_relaxed) != 0U) {
            mb_platform_cpu_relax();
        }
    }
}

bool mb_spin_trylock(mb_spinlock_t *MB_NONNULL lock) MB_NO_THREAD_SAFETY_ANALYSIS {
    uint64_t saved = mb_platform_irq_save();
    uint32_t expected = 0U;
    if (atomic_compare_exchange_strong_explicit(&lock->locked, &expected, 1U, memory_order_acquire,
                                                memory_order_relaxed)) {
        mb_platform_lock_check_acquire(lock->rank);
        lock->saved_irq = saved;
        return true;
    }
    mb_platform_irq_restore(saved);
    return false;
}

void mb_spin_unlock(mb_spinlock_t *MB_NONNULL lock) MB_NO_THREAD_SAFETY_ANALYSIS {
    uint64_t saved = lock->saved_irq;
    uint8_t rank = lock->rank;
    lock->saved_irq = 0ULL;
    atomic_store_explicit(&lock->locked, 0U, memory_order_release);
    mb_platform_lock_check_release(rank);
    mb_platform_irq_restore(saved);
    mb_platform_post_irq_enable();
}

void mb_spin_unlock_keep_irq(mb_spinlock_t *MB_NONNULL lock,
                             uint64_t *MB_NONNULL out_saved_irq) MB_NO_THREAD_SAFETY_ANALYSIS {
    *out_saved_irq = lock->saved_irq;
    uint8_t rank = lock->rank;
    lock->saved_irq = 0ULL;
    atomic_store_explicit(&lock->locked, 0U, memory_order_release);
    mb_platform_lock_check_release(rank);
}

void mb_ref_acquire(mb_refcount_t *MB_NONNULL rc) {
    uint32_t old = atomic_fetch_add_explicit(&rc->count, 1U, memory_order_relaxed);
    if (old == 0U) {
        mb_platform_panic("mb_ref_acquire on zero refcount");
    }
    if (old >= MB_REFCOUNT_SATURATED) {
        atomic_store_explicit(&rc->count, MB_REFCOUNT_SATURATED, memory_order_relaxed);
    }
}

bool mb_ref_acquire_unless_zero(mb_refcount_t *MB_NONNULL rc) {
    uint32_t cur = atomic_load_explicit(&rc->count, memory_order_relaxed);
    for (;;) {
        if (cur == 0U) {
            return false;
        }
        if (cur >= MB_REFCOUNT_SATURATED) {
            return true;
        }
        /* Acquire pairs with release if a caller inspects object state after lookup. */
        if (atomic_compare_exchange_weak_explicit(&rc->count, &cur, cur + 1U, memory_order_acquire,
                                                  memory_order_relaxed)) {
            return true;
        }
    }
}

bool mb_ref_release(mb_refcount_t *MB_NONNULL rc) {
    uint32_t cur = atomic_load_explicit(&rc->count, memory_order_relaxed);
    if (cur >= MB_REFCOUNT_SATURATED) {
        return false;
    }
    /* Release pairs with the acquire fence below when the last reference drops. */
    uint32_t old = atomic_fetch_sub_explicit(&rc->count, 1U, memory_order_release);
    if (old == 0U) {
        mb_platform_panic("mb_ref_release underflow");
    }
    if (old == 1U) {
        atomic_thread_fence(memory_order_acquire);
        return true;
    }
    return false;
}

mb_errno_t mb_late_start(mb_late_t *MB_NONNULL slot, void *MB_NONNULL value) {
    uintptr_t expected = 0U;
    uintptr_t desired = (uintptr_t)value;
    if (!atomic_compare_exchange_strong_explicit(&slot->ptr, &expected, desired,
                                                 memory_order_release, memory_order_relaxed)) {
        return MB_EBUSY;
    }
    return MB_OK;
}

void *MB_NONNULL mb_late_get(const mb_late_t *MB_NONNULL slot) {
    uintptr_t p = atomic_load_explicit(&slot->ptr, memory_order_acquire);
    if (p == 0U) {
        mb_platform_panic("mb_late_get called before mb_late_start");
    }
    /* Sound: p was stored from a valid non-null pointer in mb_late_start. */
    return MB_RAW_PTR_FROM_ADDR(void *, p);
}

bool mb_late_is_ready(const mb_late_t *MB_NONNULL slot) {
    return atomic_load_explicit(&slot->ptr, memory_order_acquire) != 0U;
}
