/* SPDX-License-Identifier: BSD-2-Clause */
/* Copyright (c) 2026, James R Kane */
/*
 * Layer 4 Hardware RNG Interface (virtio-rng). Zero raw-boundary lines.
 */

#ifndef MB_DRIVERS_RNG_H
#define MB_DRIVERS_RNG_H

#include <core/exec.h>
#include <mb/types.h>

[[nodiscard]] mb_errno_t mb_rng_fill(void *MB_NONNULL dst, size_t len,
                                     mb_sleepable_t *MB_NONNULL ctx) MB_REQUIRES(ctx);
bool mb_rng_is_ready(void);

#endif /* MB_DRIVERS_RNG_H */
