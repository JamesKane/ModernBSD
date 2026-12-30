/* SPDX-License-Identifier: BSD-2-Clause */
/* Copyright (c) 2026, James R Kane */
/* Negative probe: MUST FAIL TO COMPILE — calling a sleepable function inside fence-signalling ctx. */

#include <mb/types.h>

extern mb_sleepable_t g_sleepable;

void neg_fence_may_sleep(mb_sleepable_t *MB_NONNULL ctx) MB_REQUIRES(ctx);

void neg_fence_signal_path(mb_fence_signal_ctx_t *MB_NONNULL fctx)
    MB_REQUIRES(fctx) MB_EXCLUDES(g_sleepable);
void neg_fence_signal_path(mb_fence_signal_ctx_t *MB_NONNULL fctx) {
    (void)fctx;
    neg_fence_may_sleep(&g_sleepable);
}
