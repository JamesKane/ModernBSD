/* SPDX-License-Identifier: BSD-2-Clause */
/* Copyright (c) 2026, James R Kane */
/* Negative probe: MUST FAIL TO COMPILE — reading a guarded field without holding its lock. */

#include <mb/types.h>

typedef struct MB_CAPABILITY("mutex") {
    uint32_t state;
} neg_mutex_t;

struct neg_obj {
    neg_mutex_t lock;
    uint32_t secret MB_GUARDED_BY(lock);
};

uint32_t neg_read_unlocked(const struct neg_obj *MB_NONNULL o);
uint32_t neg_read_unlocked(const struct neg_obj *MB_NONNULL o) {
    return o->secret;
}
