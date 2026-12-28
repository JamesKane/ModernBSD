/* SPDX-License-Identifier: BSD-2-Clause */
/* Copyright (c) 2026, James R Kane */
/*
 * Core strongly typed primitives shared across all kernel layers and host tests.
 */

#ifndef MB_FOUNDATION_TYPES_H
#define MB_FOUNDATION_TYPES_H

#include <mb/c23.h>

/* FreeBSD-compatible error number wrapped in a distinct type so raw ints cannot mix. */
typedef struct {
    int32_t code;
} mb_errno_t;

constexpr mb_errno_t MB_OK = { .code = 0 };
constexpr mb_errno_t MB_EPERM = { .code = 1 };
constexpr mb_errno_t MB_ENOENT = { .code = 2 };
constexpr mb_errno_t MB_EIO = { .code = 5 };
constexpr mb_errno_t MB_ENXIO = { .code = 6 };
constexpr mb_errno_t MB_ENOMEM = { .code = 12 };
constexpr mb_errno_t MB_EACCES = { .code = 13 };
constexpr mb_errno_t MB_EFAULT = { .code = 14 };
constexpr mb_errno_t MB_EBUSY = { .code = 16 };
constexpr mb_errno_t MB_EINVAL = { .code = 22 };
constexpr mb_errno_t MB_ENOSYS = { .code = 78 };

static inline bool mb_is_ok(mb_errno_t err) {
    return err.code == 0;
}

static inline bool mb_is_err(mb_errno_t err) {
    return err.code != 0;
}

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

/*
 * Execution context capability tokens (docs/design/05-execution.md).
 * A function that may sleep requires mb_sleepable_t. Taking a spinlock,
 * entering an IRQ handler, or entering a fence-signalling path excludes it.
 */
typedef struct MB_CAPABILITY("sleepable_context") {
    uint8_t _opaque;
} mb_sleepable_t;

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

/*
 * Power-gated register window handle (docs/design/04-power.md, 08-drivers.md).
 * Register accessors require this capability, proving the island is powered.
 */
typedef struct MB_CAPABILITY("power") {
    mb_kvaddr_t base;
    size_t size;
} mb_live_regs_t;

/* Typed register offset descriptors encoding width and read/write direction. */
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
