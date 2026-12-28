/* SPDX-License-Identifier: BSD-2-Clause */
/* Copyright (c) 2026, James R Kane */
/*
 * Single volatile MMIO primitive header for ModernBSD (docs/design/01-c23.md).
 * Every accessor requires a live powered register-window capability
 * (mb_live_regs_t) and enforces register direction (RO / WO / RW) via C23 _Generic.
 * Drivers in L4 never touch volatile or raw addresses directly.
 */

#ifndef MB_FOUNDATION_MMIO_H
#define MB_FOUNDATION_MMIO_H

#include <mb/types.h>

static inline uint8_t mb_mmio_read8_impl(const mb_live_regs_t *MB_NONNULL live,
                                         uint32_t offset) MB_REQUIRES(live) {
    /* Sound: live proves the power island is on and offset was checked against live->size. */
    const volatile uint8_t *ptr = MB_RAW_PTR_FROM_ADDR(const volatile uint8_t *,
                                                       live->base.raw + offset);
    return *ptr;
}

static inline void mb_mmio_write8_impl(const mb_live_regs_t *MB_NONNULL live, uint32_t offset,
                                       uint8_t value) MB_REQUIRES(live) {
    /* Sound: live proves the power island is on and offset was checked against live->size. */
    volatile uint8_t *ptr = MB_RAW_PTR_FROM_ADDR(volatile uint8_t *, live->base.raw + offset);
    *ptr = value;
}

static inline uint16_t mb_mmio_read16_impl(const mb_live_regs_t *MB_NONNULL live,
                                           uint32_t offset) MB_REQUIRES(live) {
    /* Sound: live proves the power island is on and offset was checked against live->size. */
    const volatile uint16_t *ptr = MB_RAW_PTR_FROM_ADDR(const volatile uint16_t *,
                                                        live->base.raw + offset);
    return *ptr;
}

static inline void mb_mmio_write16_impl(const mb_live_regs_t *MB_NONNULL live, uint32_t offset,
                                        uint16_t value) MB_REQUIRES(live) {
    /* Sound: live proves the power island is on and offset was checked against live->size. */
    volatile uint16_t *ptr = MB_RAW_PTR_FROM_ADDR(volatile uint16_t *, live->base.raw + offset);
    *ptr = value;
}

static inline uint32_t mb_mmio_read32_impl(const mb_live_regs_t *MB_NONNULL live,
                                           uint32_t offset) MB_REQUIRES(live) {
    /* Sound: live proves the power island is on and offset was checked against live->size. */
    const volatile uint32_t *ptr = MB_RAW_PTR_FROM_ADDR(const volatile uint32_t *,
                                                        live->base.raw + offset);
    return *ptr;
}

static inline void mb_mmio_write32_impl(const mb_live_regs_t *MB_NONNULL live, uint32_t offset,
                                        uint32_t value) MB_REQUIRES(live) {
    /* Sound: live proves the power island is on and offset was checked against live->size. */
    volatile uint32_t *ptr = MB_RAW_PTR_FROM_ADDR(volatile uint32_t *, live->base.raw + offset);
    *ptr = value;
}

static inline uint64_t mb_mmio_read64_impl(const mb_live_regs_t *MB_NONNULL live,
                                           uint32_t offset) MB_REQUIRES(live) {
    /* Sound: live proves the power island is on and offset was checked against live->size. */
    const volatile uint64_t *ptr = MB_RAW_PTR_FROM_ADDR(const volatile uint64_t *,
                                                        live->base.raw + offset);
    return *ptr;
}

static inline void mb_mmio_write64_impl(const mb_live_regs_t *MB_NONNULL live, uint32_t offset,
                                        uint64_t value) MB_REQUIRES(live) {
    /* Sound: live proves the power island is on and offset was checked against live->size. */
    volatile uint64_t *ptr = MB_RAW_PTR_FROM_ADDR(volatile uint64_t *, live->base.raw + offset);
    *ptr = value;
}

/* Type-checked register read/write macros: refuse writing RO or reading WO registers. */
#define mb_reg_read8(live, reg)                                                                    \
    _Generic((reg),                                                                                \
        mb_reg_ro8_t: mb_mmio_read8_impl((live), (reg).offset),                                    \
        mb_reg_rw8_t: mb_mmio_read8_impl((live), (reg).offset))

#define mb_reg_write8(live, reg, val)                                                              \
    _Generic((reg),                                                                                \
        mb_reg_wo8_t: mb_mmio_write8_impl((live), (reg).offset, (val)),                            \
        mb_reg_rw8_t: mb_mmio_write8_impl((live), (reg).offset, (val)))

#define mb_reg_read16(live, reg)                                                                   \
    _Generic((reg),                                                                                \
        mb_reg_ro16_t: mb_mmio_read16_impl((live), (reg).offset),                                  \
        mb_reg_rw16_t: mb_mmio_read16_impl((live), (reg).offset))

#define mb_reg_write16(live, reg, val)                                                             \
    _Generic((reg),                                                                                \
        mb_reg_wo16_t: mb_mmio_write16_impl((live), (reg).offset, (val)),                          \
        mb_reg_rw16_t: mb_mmio_write16_impl((live), (reg).offset, (val)))
#define mb_reg_read32(live, reg)                                                                   \
    _Generic((reg),                                                                                \
        mb_reg_ro32_t: mb_mmio_read32_impl((live), (reg).offset),                                  \
        mb_reg_rw32_t: mb_mmio_read32_impl((live), (reg).offset))

#define mb_reg_write32(live, reg, val)                                                             \
    _Generic((reg),                                                                                \
        mb_reg_wo32_t: mb_mmio_write32_impl((live), (reg).offset, (val)),                          \
        mb_reg_rw32_t: mb_mmio_write32_impl((live), (reg).offset, (val)))

#define mb_reg_read64(live, reg)                                                                   \
    _Generic((reg),                                                                                \
        mb_reg_ro64_t: mb_mmio_read64_impl((live), (reg).offset),                                  \
        mb_reg_rw64_t: mb_mmio_read64_impl((live), (reg).offset))

#define mb_reg_write64(live, reg, val)                                                             \
    _Generic((reg),                                                                                \
        mb_reg_wo64_t: mb_mmio_write64_impl((live), (reg).offset, (val)),                          \
        mb_reg_rw64_t: mb_mmio_write64_impl((live), (reg).offset, (val)))

#endif /* MB_FOUNDATION_MMIO_H */
