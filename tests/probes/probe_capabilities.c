/* SPDX-License-Identifier: BSD-2-Clause */
/* Copyright (c) 2026, James R Kane */
/* Positive probe: Clang capability enforcement for locks, contexts, and power-gated MMIO. */

#include <mb/mmio.h>

typedef struct MB_CAPABILITY("mutex") {
    uint32_t state;
} probe_mutex_t;

void probe_lock(probe_mutex_t *MB_NONNULL m) MB_ACQUIRE(m);
void probe_unlock(probe_mutex_t *MB_NONNULL m) MB_RELEASE(m);

void probe_power_on(mb_live_regs_t *MB_NONNULL live, mb_sleepable_t *MB_NONNULL ctx)
    MB_ACQUIRE(live) MB_REQUIRES(ctx);
void probe_power_off(mb_live_regs_t *MB_NONNULL live) MB_RELEASE(live);

struct probe_dev {
    probe_mutex_t lock;
    uint32_t count MB_GUARDED_BY(lock);
    mb_live_regs_t regs;
};

constexpr mb_reg_ro32_t REG_STATUS = { .offset = 0x00 };
constexpr mb_reg_wo32_t REG_DOORBELL = { .offset = 0x04 };
constexpr mb_reg_rw32_t REG_CTRL = { .offset = 0x08 };

uint32_t probe_valid_usage(struct probe_dev *MB_NONNULL d, mb_sleepable_t *MB_NONNULL ctx)
    MB_REQUIRES(ctx);
uint32_t probe_valid_usage(struct probe_dev *MB_NONNULL d, mb_sleepable_t *MB_NONNULL ctx) {
    probe_lock(&d->lock);
    d->count += 1U;
    uint32_t c = d->count;
    probe_unlock(&d->lock);

    probe_power_on(&d->regs, ctx);
    uint32_t st = mb_reg_read32(&d->regs, REG_STATUS);
    uint32_t ctrl = mb_reg_read32(&d->regs, REG_CTRL);
    mb_reg_write32(&d->regs, REG_CTRL, ctrl | 1U);
    mb_reg_write32(&d->regs, REG_DOORBELL, c);
    probe_power_off(&d->regs);
    return st;
}
