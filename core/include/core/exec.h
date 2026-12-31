/* SPDX-License-Identifier: BSD-2-Clause */
/* Copyright (c) 2026, James R Kane */
/*
 * Layer 3 Execution Engine: lockless-thread SMP scheduler, wait lists,
 * per-CPU tickless timers, priority-inheriting sleep locks, WITNESS lock ranks,
 * and platform/SMP bringup (docs/lld/threads.md).
 */

#ifndef MB_CORE_EXEC_H
#define MB_CORE_EXEC_H

#include <arch/trap.h>
#include <machine/graph.h>
#include <mb/list.h>
#include <mb/sync.h>
#include <mb/types.h>
#include <stdatomic.h>

/* ---------------- Thread States & Priorities ---------------- */

constexpr uint8_t MB_PRIO_REALTIME = 32U;
constexpr uint8_t MB_PRIO_HIGH = 64U;
constexpr uint8_t MB_PRIO_NORMAL = 128U;
constexpr uint8_t MB_PRIO_LOW = 192U;
constexpr uint8_t MB_PRIO_IDLE = 255U;

enum mb_thread_state : uint8_t {
    MB_TH_NEW = 0,
    MB_TH_RUNNABLE = 1,
    MB_TH_RUNNING = 2,
    MB_TH_BLOCKED = 3,
    MB_TH_DEAD = 4,
};

enum mb_wait_state : uint32_t {
    MB_WAIT_NONE = 0,
    MB_WAIT_WAITING = 1,
    MB_WAIT_WOKEN = 2,
    MB_WAIT_TIMED_OUT = 3,
};

enum mb_sched_reason : uint8_t {
    MB_SCHED_PREEMPT = 0,
    MB_SCHED_YIELD = 1,
    MB_SCHED_BLOCK = 2,
    MB_SCHED_EXIT = 3,
};

typedef void (*mb_thread_fn_t)(void *MB_NULLABLE arg);

typedef struct mb_sleeplock mb_sleeplock_t;
typedef struct mb_vmspace mb_vmspace_t;

typedef struct mb_thread {
    mb_refcount_t refs;
    uint32_t tid;
    char name[20];
    uint64_t stack_top;
    uint64_t saved_sp;
    mb_thread_fn_t MB_NULLABLE entry;
    void *MB_NULLABLE arg;

    /* Lockless-thread concurrency atomics (docs/lld/threads.md). */
    atomic_uint_least32_t on_cpu;     /* MB_CPU_NONE when stack is no longer in use */
    atomic_uint_least32_t wait_state; /* enum mb_wait_state */
    atomic_uint_least32_t queued_on;  /* CPU ID of run queue holding this thread, or MB_CPU_NONE */
    atomic_uint_least8_t priority;    /* effective priority (0..255, lower = higher urgency) */
    uint8_t base_priority;
    enum mb_thread_state state;
    bool is_idle;
    bool exited;
    bool has_timer;

    uint32_t pin_count;
    uint32_t cpu_binding; /* MB_CPU_NONE = any CPU */
    uint32_t last_cpu;
    uint64_t required_isa; /* Per-hart ISA feature bitmask (MB_ISA_RV_*) */
    uint16_t util_avg;     /* 0..1024 EWMA utilization (lib/sched) */
    uint32_t sleep_ticks;
    uint32_t run_ticks;
    uint64_t timer_deadline;
    uint32_t timer_cpu;

    /* Separate intrusive links so timer/wait/runq/lending never alias. */
    mb_list_t rq_link;
    mb_list_t wait_link;
    mb_list_t all_link;
    mb_list_t dead_link;

    /* Priority inheritance (guarded by global lending spinlock, rank 60). */
    mb_sleeplock_t *MB_NULLABLE waiting_lock;
    mb_list_t lock_wait_link; /* waiter node on waiting_lock's waiter list */
    mb_list_t owned_locks;    /* list of contested mb_sleeplock_t owned by this thread */

    /* Joiners waiting for this thread to exit. */
    mb_list_t join_waiters;

    /* User-mode execution state (managed by L5 services/proc). */
    mb_vmspace_t *MB_NULLABLE vmspace;
    void *MB_NULLABLE proc;
    void *MB_NULLABLE proc_thread;
    uint64_t user_tls;
    bool fpu_inited;
    alignas(16) uint8_t fpu_state[544];
} mb_thread_t;

/* ---------------- Wait Lists ---------------- */

typedef struct {
    mb_list_t waiters;
} mb_wait_list_t;

static inline void mb_wait_list_init(mb_wait_list_t *MB_NONNULL wl) {
    mb_list_init(&wl->waiters);
}

/* ---------------- Sleep Locks & Priority Inheritance ---------------- */

struct MB_CAPABILITY("mutex") mb_sleeplock {
    atomic_uintptr_t word; /* owner mb_thread_t* | MB_SLOCK_CONTESTED (bit 0) */
    mb_list_t waiters;     /* guarded by global lending spinlock (rank 60) */
    mb_list_t owner_link;  /* node in owner->owned_locks while contested */
    uint8_t rank;          /* sleep-lock rank (1..9; all < spinlock rank 10) */
    const char *MB_NONNULL name;
};

#define MB_SLEEPLOCK_INIT_NAME(n)                                                                  \
    { .word = 0U, .waiters = { nullptr, nullptr }, .owner_link = { nullptr, nullptr },             \
      .rank = 1U, .name = (n) }

void mb_sleeplock_init(mb_sleeplock_t *MB_NONNULL lk, const char *MB_NONNULL name, uint8_t rank);
void mb_sleeplock_lock(mb_sleeplock_t *MB_NONNULL lk, mb_sleepable_t *MB_NONNULL ctx)
    MB_ACQUIRE(lk) MB_REQUIRES(ctx);
bool mb_sleeplock_trylock(mb_sleeplock_t *MB_NONNULL lk) MB_TRY_ACQUIRE(true, lk);
void mb_sleeplock_unlock(mb_sleeplock_t *MB_NONNULL lk) MB_RELEASE(lk);

/* Shared (reader/writer) sleep lock: writers block new readers and inherit priority. */
typedef struct {
    mb_sleeplock_t gate;
    mb_spinlock_t state_lock;
    uint32_t readers MB_GUARDED_BY(state_lock);
    bool writer_waiting MB_GUARDED_BY(state_lock);
    mb_wait_list_t drain_waiters MB_GUARDED_BY(state_lock);
} mb_sharedlock_t;

void mb_sharedlock_init(mb_sharedlock_t *MB_NONNULL sl, const char *MB_NONNULL name);
void mb_sharedlock_rlock(mb_sharedlock_t *MB_NONNULL sl, mb_sleepable_t *MB_NONNULL ctx)
    MB_REQUIRES(ctx);
void mb_sharedlock_runlock(mb_sharedlock_t *MB_NONNULL sl);
void mb_sharedlock_wlock(mb_sharedlock_t *MB_NONNULL sl, mb_sleepable_t *MB_NONNULL ctx)
    MB_ACQUIRE(sl->gate) MB_REQUIRES(ctx);
void mb_sharedlock_wunlock(mb_sharedlock_t *MB_NONNULL sl) MB_RELEASE(sl->gate);

/* ---------------- Core Execution & SMP API ---------------- */

[[nodiscard]] mb_errno_t mb_exec_init(const mb_graph_t *MB_NONNULL g);
[[nodiscard]] mb_errno_t mb_smp_start_all(const mb_graph_t *MB_NONNULL g);
uint32_t mb_online_cpu_count(void);
uint32_t mb_cpu_hw_id(uint32_t cpu_id);
void mb_send_ipi_to(uint32_t target_cpu, uint8_t ipi_kind);
void mb_stop_other_cpus(void);

mb_thread_t *MB_NONNULL mb_current_thread(void);
[[nodiscard]] mb_errno_t mb_thread_spawn(const char *MB_NONNULL name, mb_thread_fn_t MB_NONNULL fn,
                                         void *MB_NULLABLE arg, uint8_t priority,
                                         uint32_t cpu_binding,
                                         mb_thread_t *MB_NULLABLE *MB_NULLABLE out_handle);
void mb_thread_join(mb_thread_t *MB_NONNULL t, mb_sleepable_t *MB_NONNULL ctx) MB_REQUIRES(ctx);
void mb_thread_release(mb_thread_t *MB_NONNULL t);
[[noreturn]] void mb_thread_exit(void);

void mb_yield(void);
void mb_pin(void);
void mb_unpin(void);
void mb_thread_set_priority(mb_thread_t *MB_NONNULL t, uint8_t new_prio);

/* Random-preemption stress mode (M1 exit criterion). */
void mb_sched_set_random_preempt(bool enabled, uint64_t seed);

/* M6 CPU-class & energy/fairness scheduler topology and telemetry. */
typedef struct {
    uint64_t steals;
    uint64_t migrations;
    uint32_t cpu_classes;
    uint32_t thermal_throttled;
} mb_sched_stats_t;

void mb_sched_init_topology(const mb_graph_t *MB_NONNULL g);
void mb_sched_register_riscv_sysctls(const mb_graph_t *MB_NONNULL g);
void mb_thread_set_required_isa(mb_thread_t *MB_NONNULL t, uint64_t required_isa);
uint64_t mb_sched_cpu_isa_features(uint32_t cpu_id);
void mb_sched_set_thermal_ceiling(uint32_t cpu_id, uint16_t cap);
void mb_sched_get_stats(mb_sched_stats_t *MB_NONNULL out);
void mb_sched_get_cp_time(uint32_t cpu_id, uint64_t out_states[MB_NONNULL static 5]);

/* User-mode hooks registered by L5/L6 (proc/tty/syscall) into L3 platform. */
typedef struct {
    void (*MB_NULLABLE on_syscall)(mb_trapframe_t *MB_NONNULL tf);
    void (*MB_NULLABLE on_user_exception)(const mb_trap_info_t *MB_NONNULL info,
                                          mb_trapframe_t *MB_NONNULL tf);
    void (*MB_NULLABLE before_user_return)(mb_trapframe_t *MB_NONNULL tf);
    void (*MB_NULLABLE on_timer_tick)(void);
} mb_user_hooks_t;

void mb_exec_set_user_hooks(const mb_user_hooks_t *MB_NONNULL hooks);

/* Wait lists & sleep timers. */
void mb_wait_sleep(mb_spinlock_t *MB_NONNULL lock, mb_wait_list_t *MB_NONNULL wl,
                   uint64_t deadline_ticks, mb_sleepable_t *MB_NONNULL ctx)
    MB_REQUIRES(lock) MB_REQUIRES(ctx);
bool mb_wait_wake_one(mb_wait_list_t *MB_NONNULL wl);
void mb_wait_wake_all(mb_wait_list_t *MB_NONNULL wl);
void mb_sleep_ticks(uint64_t delta_ticks, mb_sleepable_t *MB_NONNULL ctx) MB_REQUIRES(ctx);
void mb_sleep_ms(uint64_t ms, mb_sleepable_t *MB_NONNULL ctx) MB_REQUIRES(ctx);
uint64_t mb_now_ns(void);
void mb_delay_us(uint32_t us);

/* Internal scheduler/timer hooks across core/exec files. */
void mb_sched_init_cpu(uint32_t cpu_id, mb_thread_t *MB_NONNULL idle_th);
void mb_sched_make_ready(mb_thread_t *MB_NONNULL t);
void mb_sched_reschedule(enum mb_sched_reason reason);
void mb_sched_finish_switch(mb_thread_t *MB_NULLABLE prev);
void mb_sched_request_resched(uint32_t cpu_id);
bool mb_sched_needs_resched(uint32_t cpu_id);
void mb_sched_tick_irq(void);
[[noreturn]] void mb_sched_idle_loop(void);

void mb_timers_init_cpu(uint32_t cpu_id);
void mb_timer_arm_thread(mb_thread_t *MB_NONNULL t, uint64_t deadline);
void mb_timer_cancel_thread(mb_thread_t *MB_NONNULL t);
void mb_timers_irq(void);

void mb_rank_assert_no_spinlocks(const char *MB_NONNULL where);
uint32_t mb_rank_depth(void);

#endif /* MB_CORE_EXEC_H */
