/* SPDX-License-Identifier: BSD-2-Clause */
/* Copyright (c) 2026, James R Kane */
/*
 * Wait lists and per-CPU tickless timer min-heaps resolving the wakeup vs
 * timeout CAS race cleanly (docs/lld/threads.md).
 */

#include <arch/boot.h>
#include <arch/percpu.h>
#include <arch/platform.h>
#include <core/exec.h>
#include <mb/mem.h>

constexpr size_t MAX_CPU_TIMERS = 64U;

typedef struct {
    mb_spinlock_t lock;
    mb_thread_t *MB_NULLABLE heap[MAX_CPU_TIMERS] MB_GUARDED_BY(lock);
    size_t count MB_GUARDED_BY(lock);
} cpu_timer_heap_t;

static alignas(64) cpu_timer_heap_t g_timers[MB_MAX_CPUS];

void mb_timers_init_cpu(uint32_t cpu_id) {
    if (cpu_id >= MB_MAX_CPUS) {
        return;
    }
    cpu_timer_heap_t *th = &g_timers[cpu_id];
    th->lock = (mb_spinlock_t)MB_SPINLOCK_INIT_RANK(MB_RANK_TIMERS);
    mb_spin_lock(&th->lock);
    th->count = 0U;
    mb_spin_unlock(&th->lock);
}

static void rearm_hw_locked(cpu_timer_heap_t *MB_NONNULL th) MB_REQUIRES(th->lock) {
    if (th->count == 0U) {
        /* Keep a periodic 5 ms preemption heartbeat even when no sleepers are pending. */
        uint64_t quantum = arch_ticks_freq() / 200ULL;
        if (quantum == 0ULL) {
            quantum = 1000ULL;
        }
        arch_timer_arm_oneshot(quantum);
        return;
    }
    uint64_t now = arch_ticks_now();
    uint64_t next_dl = th->heap[0]->timer_deadline;
    uint64_t quantum = arch_ticks_freq() / 200ULL;
    uint64_t delta = (next_dl > now) ? (next_dl - now) : 1ULL;
    if (quantum > 0ULL && delta > quantum) {
        delta = quantum;
    }
    arch_timer_arm_oneshot(delta);
}

static void sift_up_locked(cpu_timer_heap_t *MB_NONNULL th, size_t idx) MB_REQUIRES(th->lock) {
    while (idx > 0U) {
        size_t parent = (idx - 1U) / 2U;
        if (th->heap[parent]->timer_deadline <= th->heap[idx]->timer_deadline) {
            break;
        }
        mb_thread_t *tmp = th->heap[parent];
        th->heap[parent] = th->heap[idx];
        th->heap[idx] = tmp;
        idx = parent;
    }
}

static void sift_down_locked(cpu_timer_heap_t *MB_NONNULL th, size_t idx) MB_REQUIRES(th->lock) {
    for (;;) {
        size_t left = idx * 2U + 1U;
        size_t right = idx * 2U + 2U;
        size_t smallest = idx;
        if (left < th->count &&
            th->heap[left]->timer_deadline < th->heap[smallest]->timer_deadline) {
            smallest = left;
        }
        if (right < th->count &&
            th->heap[right]->timer_deadline < th->heap[smallest]->timer_deadline) {
            smallest = right;
        }
        if (smallest == idx) {
            break;
        }
        mb_thread_t *tmp = th->heap[idx];
        th->heap[idx] = th->heap[smallest];
        th->heap[smallest] = tmp;
        idx = smallest;
    }
}

void mb_timer_arm_thread(mb_thread_t *MB_NONNULL t, uint64_t deadline) {
    uint32_t cid = arch_cpu_id();
    cpu_timer_heap_t *th = &g_timers[cid];
    mb_spin_lock(&th->lock);
    if (th->count >= MAX_CPU_TIMERS) {
        mb_spin_unlock(&th->lock);
        mb_platform_panic("per-CPU timer heap overflow");
    }
    t->timer_deadline = deadline;
    t->timer_cpu = cid;
    t->has_timer = true;
    size_t idx = th->count++;
    th->heap[idx] = t;
    sift_up_locked(th, idx);
    rearm_hw_locked(th);
    mb_spin_unlock(&th->lock);
}

void mb_timer_cancel_thread(mb_thread_t *MB_NONNULL t) {
    if (!t->has_timer) {
        return;
    }
    uint32_t cid = t->timer_cpu;
    if (cid >= MB_MAX_CPUS) {
        t->has_timer = false;
        return;
    }
    cpu_timer_heap_t *th = &g_timers[cid];
    mb_spin_lock(&th->lock);
    if (t->has_timer) {
        for (size_t i = 0U; i < th->count; i++) {
            if (th->heap[i] == t) {
                th->count--;
                if (i < th->count) {
                    th->heap[i] = th->heap[th->count];
                    sift_up_locked(th, i);
                    sift_down_locked(th, i);
                }
                break;
            }
        }
        t->has_timer = false;
        if (cid == arch_cpu_id()) {
            rearm_hw_locked(th);
        }
    }
    mb_spin_unlock(&th->lock);
}

void mb_timers_irq(void) {
    arch_timer_ack();
    uint32_t cid = arch_cpu_id();
    cpu_timer_heap_t *th = &g_timers[cid];

    mb_thread_t *expired[MAX_CPU_TIMERS];
    size_t n_exp = 0U;
    uint64_t now = arch_ticks_now();

    mb_spin_lock(&th->lock);
    while (th->count > 0U && th->heap[0]->timer_deadline <= now) {
        mb_thread_t *t = th->heap[0];
        th->count--;
        if (th->count > 0U) {
            th->heap[0] = th->heap[th->count];
            sift_down_locked(th, 0U);
        }
        t->has_timer = false;
        if (n_exp < MAX_CPU_TIMERS) {
            expired[n_exp++] = t;
        }
    }
    rearm_hw_locked(th);
    mb_spin_unlock(&th->lock);

    /* Resolve wakeup vs timeout race with single CAS outside timer lock (rank 70 -> 80). */
    for (size_t i = 0U; i < n_exp; i++) {
        uint32_t exp = MB_WAIT_WAITING;
        if (atomic_compare_exchange_strong_explicit(
                &expired[i]->wait_state, &exp, MB_WAIT_TIMED_OUT, memory_order_acq_rel,
                memory_order_acquire)) {
            mb_sched_make_ready(expired[i]);
        }
    }

    mb_sched_tick_irq();
}

void mb_wait_sleep(mb_spinlock_t *MB_NONNULL lock, mb_wait_list_t *MB_NONNULL wl,
                   uint64_t deadline_ticks, mb_sleepable_t *MB_NONNULL ctx)
    MB_REQUIRES(lock) MB_REQUIRES(ctx) {
    (void)ctx;
    mb_thread_t *cur = mb_current_thread();
    atomic_store_explicit(&cur->wait_state, MB_WAIT_WAITING, memory_order_release);
    mb_list_push_back(&wl->waiters, &cur->wait_link);
    if (deadline_ticks != 0ULL) {
        mb_timer_arm_thread(cur, deadline_ticks);
    }

    uint64_t irq = 0ULL;
    mb_spin_unlock_keep_irq(lock, &irq);
    mb_sched_reschedule(MB_SCHED_BLOCK);
    arch_irq_restore(irq);

    if (deadline_ticks != 0ULL) {
        mb_timer_cancel_thread(cur);
    }

    mb_spin_lock(lock);
    /* If timeout won the CAS, remove ourselves from the caller's wait list cleanly under lock. */
    if (cur->wait_link.next != nullptr && cur->wait_link.prev != nullptr) {
        mb_list_remove(&cur->wait_link);
        cur->wait_link.next = nullptr;
        cur->wait_link.prev = nullptr;
    }
    atomic_store_explicit(&cur->wait_state, MB_WAIT_NONE, memory_order_relaxed);
}

bool mb_wait_wake_one(mb_wait_list_t *MB_NONNULL wl) {
    while (!mb_list_empty(&wl->waiters)) {
        mb_list_t *node = mb_list_pop_front(&wl->waiters);
        if (node == nullptr) {
            return false;
        }
        node->next = nullptr;
        node->prev = nullptr;
        mb_thread_t *t = MB_CONTAINER_OF(node, mb_thread_t, wait_link);
        uint32_t exp = MB_WAIT_WAITING;
        if (atomic_compare_exchange_strong_explicit(&t->wait_state, &exp, MB_WAIT_WOKEN,
                                                    memory_order_acq_rel, memory_order_acquire)) {
            mb_sched_make_ready(t);
            return true;
        }
    }
    return false;
}

void mb_wait_wake_all(mb_wait_list_t *MB_NONNULL wl) {
    while (mb_wait_wake_one(wl)) {
    }
}

void mb_sleep_ticks(uint64_t delta_ticks, mb_sleepable_t *MB_NONNULL ctx) MB_REQUIRES(ctx) {
    (void)ctx;
    mb_rank_assert_no_spinlocks("mb_sleep_ticks");
    if (delta_ticks == 0ULL) {
        mb_yield();
        return;
    }
    uint64_t deadline = arch_ticks_now() + delta_ticks;
    mb_thread_t *cur = mb_current_thread();

    uint64_t irq = arch_irq_save_disable();
    atomic_store_explicit(&cur->wait_state, MB_WAIT_WAITING, memory_order_release);
    mb_timer_arm_thread(cur, deadline);
    mb_sched_reschedule(MB_SCHED_BLOCK);
    arch_irq_restore(irq);

    mb_timer_cancel_thread(cur);
    atomic_store_explicit(&cur->wait_state, MB_WAIT_NONE, memory_order_relaxed);
}

void mb_sleep_ms(uint64_t ms, mb_sleepable_t *MB_NONNULL ctx) MB_REQUIRES(ctx) {
    uint64_t freq = arch_ticks_freq();
    uint64_t ticks = (freq * ms) / 1000ULL;
    if (ms > 0ULL && ticks == 0ULL) {
        ticks = 1ULL;
    }
    mb_sleep_ticks(ticks, ctx);
}

uint64_t mb_now_ns(void) {
    uint64_t f = arch_ticks_freq();
    uint64_t t = arch_ticks_now();
    if (f == 0ULL) {
        return t * 1000ULL;
    }
    return (t / f) * 1000000000ULL + ((t % f) * 1000000000ULL) / f;
}

void mb_delay_us(uint32_t us) {
    if (us == 0U) {
        return;
    }
    uint64_t f = arch_ticks_freq();
    uint64_t delta = (f > 0ULL) ? ((uint64_t)us * f) / 1000000ULL : (uint64_t)us;
    if (delta == 0ULL) {
        delta = 1ULL;
    }
    uint64_t t0 = arch_ticks_now();
    while ((arch_ticks_now() - t0) < delta) {
        mb_platform_cpu_relax();
    }
}
