/* SPDX-License-Identifier: BSD-2-Clause */
/* Copyright (c) 2026, James R Kane */
/*
 * L0 synchronization, reference counting, and explicit boot-time globals
 * (docs/lld/foundation.md).
 */

#ifndef MB_FOUNDATION_SYNC_H
#define MB_FOUNDATION_SYNC_H

#include <mb/types.h>
#include <stdatomic.h>

/* Platform hooks implemented by L1 (arch/) in kernel and test harness on host. */
uint64_t mb_platform_irq_save(void);
void mb_platform_irq_restore(uint64_t saved);
void mb_platform_cpu_relax(void);
[[noreturn]] void mb_platform_panic(const char *MB_NONNULL msg);

/* Optional WITNESS-style runtime lock-rank verification hooks (enabled in MB_DEBUG). */
void mb_platform_lock_check_acquire(uint8_t rank);
void mb_platform_lock_check_release(uint8_t rank);
void mb_platform_post_irq_enable(void);

/* Global spinlock rank hierarchy (docs/lld/threads.md#lock-order-rank-table). */
enum mb_lock_rank : uint8_t {
    MB_RANK_NONE = 0,
    MB_RANK_KSPACE = 10,
    MB_RANK_PROCTREE = 11,
    MB_RANK_LEASE = 12,
    MB_RANK_WW_MUTEX = 13,
    MB_RANK_GEOM = 13,
    MB_RANK_ZFS_TXG = 13,
    MB_RANK_VFS = 14,
    MB_RANK_ZFS_ZBC = 14,
    MB_RANK_FD = 15,
    MB_RANK_PIPE = 16,
    MB_RANK_NAMECACHE = 17,
    MB_RANK_TTY = 18,
    MB_RANK_PROC = 19,
    MB_RANK_JAIL = 20,
    MB_RANK_SECURITY = 20,
    MB_RANK_KPT = 20,
    MB_RANK_UNIX_GC = 21,
    MB_RANK_NET_PCB = 21,
    MB_RANK_SOCKET = 22,
    MB_RANK_INOTIFY = 23,
    MB_RANK_DEVCTL = 24,
    MB_RANK_ACCEL = 24,
    MB_RANK_INPUT = 24,
    MB_RANK_SOUND = 24,
    MB_RANK_KLD = 24,
    MB_RANK_KQUEUE = 25,
    MB_RANK_UMTX = 26,
    MB_RANK_IPC = 27,
    MB_RANK_PTY = 28,
    MB_RANK_THERMAL = 29,
    MB_RANK_OBJECT = 30,
    MB_RANK_BUFFER = 30,
    MB_RANK_NET_STACK = 31,
    MB_RANK_NET_ROUTE = 32,
    MB_RANK_NET_NEIGH = 33,
    MB_RANK_NET_BPF = 34,
    MB_RANK_NET_NIC = 35,
    MB_RANK_NVME = 35,
    MB_RANK_XHCI = 35,
    MB_RANK_SDHCI = 35,
    MB_RANK_PLATFORM = 35,
    MB_RANK_SPACEMIT = 35,
    MB_RANK_AHCI = 35,
    MB_RANK_BGE = 35,
    MB_RANK_JH7110 = 35,
    MB_RANK_GPU = 35,
    MB_RANK_VIRTIO_INPUT = 35,
    MB_RANK_VIRTIO_SND = 35,
    MB_RANK_HDA = 35,
    MB_RANK_NET_PKT = 36,
    MB_RANK_AML = 37,
    MB_RANK_POWER = 38,
    MB_RANK_QCOM = 39,
    MB_RANK_ASMC = 39,
    MB_RANK_B650E = 39,
    MB_RANK_FENCE = 39,
    MB_RANK_ZONE = 40,
    MB_RANK_EPOCH = 45,
    MB_RANK_MAGAZINE = 46,
    MB_RANK_DMA_POLICY = 47,
    MB_RANK_IOMMU = 48,
    MB_RANK_FRAMES = 50,
    MB_RANK_LENDING = 60,
    MB_RANK_TIMERS = 70,
    MB_RANK_RUNQ = 80,
    MB_RANK_THREADS = 90,
    MB_RANK_CONSOLE = 100,
};

/*
 * Test-and-test-and-set spinlock with local IRQ save/restore and rank tracking.
 * Annotated with Clang capability("spinlock") so MB_GUARDED_BY fields are
 * checked at compile time (-Wthread-safety -Werror).
 */
typedef struct MB_CAPABILITY("spinlock") {
    atomic_uint_least32_t locked;
    uint64_t saved_irq;
    uint8_t rank;
} mb_spinlock_t;

#define MB_SPINLOCK_INIT_RANK(r)                                                                   \
    { .locked = 0U, .saved_irq = 0ULL, .rank = (uint8_t)(r) }

#define MB_SPINLOCK_INIT MB_SPINLOCK_INIT_RANK(MB_RANK_OBJECT)

static inline void mb_spin_init_rank(mb_spinlock_t *MB_NONNULL lock, enum mb_lock_rank rank) {
    atomic_init(&lock->locked, 0U);
    lock->saved_irq = 0ULL;
    lock->rank = (uint8_t)rank;
}

static inline void mb_spin_init(mb_spinlock_t *MB_NONNULL lock) {
    mb_spin_init_rank(lock, MB_RANK_OBJECT);
}

void mb_spin_lock(mb_spinlock_t *MB_NONNULL lock) MB_ACQUIRE(lock);
[[nodiscard]] bool mb_spin_trylock(mb_spinlock_t *MB_NONNULL lock) MB_TRY_ACQUIRE(true, lock);
void mb_spin_unlock(mb_spinlock_t *MB_NONNULL lock) MB_RELEASE(lock);
void mb_spin_unlock_keep_irq(mb_spinlock_t *MB_NONNULL lock, uint64_t *MB_NONNULL out_saved_irq)
    MB_RELEASE(lock);

/* Optional RAII-style scoped spinlock guard using MB_CLEANUP. */
typedef struct {
    mb_spinlock_t *MB_NULLABLE lock;
} mb_spin_guard_t;

static inline mb_spin_guard_t mb_spin_guard_enter(mb_spinlock_t *MB_NONNULL lock)
    MB_NO_THREAD_SAFETY_ANALYSIS {
    mb_spin_lock(lock);
    return (mb_spin_guard_t){ .lock = lock };
}

static inline void mb_spin_guard_leave(mb_spin_guard_t *MB_NONNULL guard)
    MB_NO_THREAD_SAFETY_ANALYSIS {
    if (guard->lock != nullptr) {
        mb_spinlock_t *l = guard->lock;
        guard->lock = nullptr;
        mb_spin_unlock(l);
    }
}

#define MB_SPIN_GUARD(var, lock_ptr)                                                               \
    [[maybe_unused]] MB_CLEANUP(mb_spin_guard_leave) mb_spin_guard_t var =                         \
        mb_spin_guard_enter(lock_ptr)

/*
 * 32-bit saturating atomic reference count modeled on FreeBSD refcount(9).
 * Saturation at 0x80000000U prevents wrap-around use-after-free.
 */
constexpr uint32_t MB_REFCOUNT_SATURATED = 0x80000000U;

typedef struct {
    atomic_uint_least32_t count;
} mb_refcount_t;

static inline void mb_ref_init(mb_refcount_t *MB_NONNULL rc, uint32_t initial) {
    atomic_init(&rc->count, initial);
}

static inline uint32_t mb_ref_load(const mb_refcount_t *MB_NONNULL rc) {
    return atomic_load_explicit(&rc->count, memory_order_relaxed);
}

void mb_ref_acquire(mb_refcount_t *MB_NONNULL rc);
[[nodiscard]] bool mb_ref_acquire_unless_zero(mb_refcount_t *MB_NONNULL rc);
[[nodiscard]] bool mb_ref_release(mb_refcount_t *MB_NONNULL rc);

/*
 * Explicit boot-time once-initialized global wrapper (replaces lazy globals).
 */
typedef struct {
    atomic_uintptr_t ptr;
} mb_late_t;

#define MB_LATE_INIT                                                                               \
    { .ptr = 0U }

[[nodiscard]] mb_errno_t mb_late_start(mb_late_t *MB_NONNULL slot, void *MB_NONNULL value);
void *MB_NONNULL mb_late_get(const mb_late_t *MB_NONNULL slot);
bool mb_late_is_ready(const mb_late_t *MB_NONNULL slot);

#endif /* MB_FOUNDATION_SYNC_H */
