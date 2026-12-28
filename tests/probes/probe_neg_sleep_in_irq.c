/* SPDX-License-Identifier: BSD-2-Clause */
/* Copyright (c) 2026, James R Kane */
/* Negative probe: MUST FAIL TO COMPILE — calling a sleepable function from IRQ context. */

#include <mb/types.h>

extern mb_sleepable_t g_sleepable;

void neg_may_sleep(mb_sleepable_t *MB_NONNULL ctx) MB_REQUIRES(ctx);

void neg_irq_handler(mb_irq_ctx_t *MB_NONNULL irq) MB_REQUIRES(irq) MB_EXCLUDES(g_sleepable);
void neg_irq_handler(mb_irq_ctx_t *MB_NONNULL irq) {
    (void)irq;
    neg_may_sleep(&g_sleepable);
}
