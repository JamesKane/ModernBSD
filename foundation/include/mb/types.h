/* SPDX-License-Identifier: BSD-2-Clause */
/* Copyright (c) 2026, James R Kane */
/*
 * Core strongly typed primitives shared across all kernel layers and host tests.
 */

#ifndef MB_FOUNDATION_TYPES_H
#define MB_FOUNDATION_TYPES_H

#include <mb/c23.h>
#include <mb_errno.h>

/* Strongly distinct address spaces: physical, kernel virtual, user virtual, DMA bus. */
typedef struct {
    uint64_t raw;
} mb_paddr_t;

typedef struct {
    uint64_t raw;
} mb_kvaddr_t;

typedef struct {
    uint64_t raw;
} mb_uvaddr_t;

typedef struct {
    uint64_t raw;
} mb_baddr_t;

static_assert(sizeof(mb_paddr_t) == sizeof(uint64_t));
static_assert(sizeof(mb_kvaddr_t) == sizeof(uint64_t));
static_assert(sizeof(mb_uvaddr_t) == sizeof(uint64_t));
static_assert(sizeof(mb_baddr_t) == sizeof(uint64_t));

[[nodiscard]] static inline bool mb_paddr_add(mb_paddr_t base, uint64_t off,
                                              mb_paddr_t *MB_NONNULL out) {
    uint64_t res = 0;
    if (ckd_add(&res, base.raw, off)) {
        return false;
    }
    out->raw = res;
    return true;
}

[[nodiscard]] static inline bool mb_kvaddr_add(mb_kvaddr_t base, uint64_t off,
                                               mb_kvaddr_t *MB_NONNULL out) {
    uint64_t res = 0;
    if (ckd_add(&res, base.raw, off)) {
        return false;
    }
    out->raw = res;
    return true;
}

/* Checked byte slices. */
typedef struct {
    const uint8_t *MB_NULLABLE ptr;
    size_t len;
} mb_span_t;

typedef struct {
    uint8_t *MB_NULLABLE ptr;
    size_t len;
} mb_mut_span_t;

/* Strong graph / lifecycle identifiers. */
typedef struct {
    uint32_t id;
} mb_block_id_t;

typedef struct {
    uint32_t id;
} mb_island_id_t;

typedef struct {
    uint32_t id;
} mb_lease_id_t;

/* CPU set supporting up to 256 CPUs. */
constexpr uint32_t MB_MAX_CPUS = 256U;
constexpr uint32_t MB_CPU_NONE = UINT32_MAX;

typedef struct {
    uint64_t words[4];
} mb_cpu_set_t;

static inline void mb_cpuset_zero(mb_cpu_set_t *MB_NONNULL s) {
    for (size_t i = 0; i < 4U; i++) {
        s->words[i] = 0ULL;
    }
}

static inline void mb_cpuset_set(mb_cpu_set_t *MB_NONNULL s, uint32_t cpu) {
    if (cpu < MB_MAX_CPUS) {
        s->words[cpu / 64U] |= 1ULL << (cpu % 64U);
    }
}

static inline void mb_cpuset_clear(mb_cpu_set_t *MB_NONNULL s, uint32_t cpu) {
    if (cpu < MB_MAX_CPUS) {
        s->words[cpu / 64U] &= ~(1ULL << (cpu % 64U));
    }
}

static inline bool mb_cpuset_has(const mb_cpu_set_t *MB_NONNULL s, uint32_t cpu) {
    if (cpu >= MB_MAX_CPUS) {
        return false;
    }
    return (s->words[cpu / 64U] & (1ULL << (cpu % 64U))) != 0ULL;
}

/* Type-safe 32-bit flag wrapper generator (prevents mixing unrelated flag words). */
#define MB_DEFINE_FLAGS32(name)                                                                    \
    typedef struct {                                                                               \
        uint32_t bits;                                                                             \
    } name##_t;                                                                                    \
    [[maybe_unused]] static inline name##_t name##_or(name##_t a, name##_t b) {                    \
        return (name##_t){ .bits = a.bits | b.bits };                                              \
    }                                                                                              \
    [[maybe_unused]] static inline name##_t name##_and(name##_t a, name##_t b) {                   \
        return (name##_t){ .bits = a.bits & b.bits };                                              \
    }                                                                                              \
    [[maybe_unused]] static inline bool name##_has(name##_t set, name##_t flag) {                  \
        return (set.bits & flag.bits) == flag.bits;                                                \
    }

/*
 * Execution context capability tokens (docs/design/05-execution.md).
 * A function that may sleep requires mb_sleepable_t. Taking a spinlock,
 * entering an IRQ handler, or entering a fence-signalling path excludes it.
 */
typedef struct MB_CAPABILITY("sleepable_context") {
    uint8_t _opaque;
} mb_sleepable_t;

static inline void mb_sleepable_acquire(mb_sleepable_t *MB_NONNULL ctx)
    MB_ACQUIRE(ctx) MB_NO_THREAD_SAFETY_ANALYSIS {
    (void)ctx;
}

static inline void mb_sleepable_release(mb_sleepable_t *MB_NONNULL ctx)
    MB_RELEASE(ctx) MB_NO_THREAD_SAFETY_ANALYSIS {
    (void)ctx;
}

typedef struct MB_CAPABILITY("irq_context") {
    uint8_t _opaque;
} mb_irq_ctx_t;

typedef struct MB_CAPABILITY("spin_context") {
    uint8_t _opaque;
} mb_spin_ctx_t;

typedef struct MB_CAPABILITY("epoch_context") {
    uint8_t _opaque;
} mb_epoch_ctx_t;

typedef struct MB_CAPABILITY("fence_signal_context") {
    uint8_t _opaque;
} mb_fence_signal_ctx_t;

static inline void mb_fence_signal_enter(mb_fence_signal_ctx_t *MB_NONNULL fctx)
    MB_ACQUIRE(fctx) MB_NO_THREAD_SAFETY_ANALYSIS {
    (void)fctx;
}

static inline void mb_fence_signal_leave(mb_fence_signal_ctx_t *MB_NONNULL fctx)
    MB_RELEASE(fctx) MB_NO_THREAD_SAFETY_ANALYSIS {
    (void)fctx;
}

/*
 * Power-gated register window handle (docs/design/04-power.md, 08-drivers.md).
 * Register accessors require this capability, proving the island is powered.
 */
typedef struct MB_CAPABILITY("power") {
    mb_kvaddr_t base;
    size_t size;
} mb_live_regs_t;

static inline void mb_live_regs_acquire(const mb_live_regs_t *MB_NONNULL live)
    MB_ACQUIRE(live) MB_NO_THREAD_SAFETY_ANALYSIS {
    (void)live;
}

static inline void mb_live_regs_release(const mb_live_regs_t *MB_NONNULL live)
    MB_RELEASE(live) MB_NO_THREAD_SAFETY_ANALYSIS {
    (void)live;
}

/* Typed register offset descriptors encoding width and read/write direction. */
typedef struct {
    uint32_t offset;
} mb_reg_ro8_t;

typedef struct {
    uint32_t offset;
} mb_reg_wo8_t;

typedef struct {
    uint32_t offset;
} mb_reg_rw8_t;

typedef struct {
    uint32_t offset;
} mb_reg_ro16_t;

typedef struct {
    uint32_t offset;
} mb_reg_wo16_t;

typedef struct {
    uint32_t offset;
} mb_reg_rw16_t;

typedef struct {
    uint32_t offset;
} mb_reg_ro32_t;

typedef struct {
    uint32_t offset;
} mb_reg_wo32_t;

typedef struct {
    uint32_t offset;
} mb_reg_rw32_t;

typedef struct {
    uint32_t offset;
} mb_reg_ro64_t;

typedef struct {
    uint32_t offset;
} mb_reg_wo64_t;

typedef struct {
    uint32_t offset;
} mb_reg_rw64_t;

#endif /* MB_FOUNDATION_TYPES_H */
