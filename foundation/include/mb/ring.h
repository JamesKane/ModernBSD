/* SPDX-License-Identifier: BSD-2-Clause */
/* Copyright (c) 2026, James R Kane */
/*
 * Fixed-capacity byte ring buffer over caller-owned storage (zero allocation).
 */

#ifndef MB_FOUNDATION_RING_H
#define MB_FOUNDATION_RING_H

#include <mb/types.h>

typedef struct {
    uint8_t *MB_NONNULL buf;
    size_t cap;
    size_t head;
    size_t tail;
    size_t count;
} mb_ring_t;

static inline void mb_ring_init(mb_ring_t *MB_NONNULL r, uint8_t *MB_NONNULL storage, size_t cap) {
    *r = (mb_ring_t){
        .buf = storage,
        .cap = cap,
        .head = 0U,
        .tail = 0U,
        .count = 0U,
    };
}

static inline size_t mb_ring_len(const mb_ring_t *MB_NONNULL r) {
    return r->count;
}

static inline size_t mb_ring_cap(const mb_ring_t *MB_NONNULL r) {
    return r->cap;
}

static inline bool mb_ring_empty(const mb_ring_t *MB_NONNULL r) {
    return r->count == 0U;
}

static inline bool mb_ring_full(const mb_ring_t *MB_NONNULL r) {
    return r->count == r->cap;
}

[[nodiscard]] static inline bool mb_ring_push(mb_ring_t *MB_NONNULL r, uint8_t byte) {
    if (r->count == r->cap || r->cap == 0U) {
        return false;
    }
    r->buf[r->tail] = byte;
    r->tail = (r->tail + 1U) % r->cap;
    r->count++;
    return true;
}

[[nodiscard]] static inline bool mb_ring_pop(mb_ring_t *MB_NONNULL r, uint8_t *MB_NONNULL out) {
    if (r->count == 0U) {
        return false;
    }
    *out = r->buf[r->head];
    r->head = (r->head + 1U) % r->cap;
    r->count--;
    return true;
}

#endif /* MB_FOUNDATION_RING_H */
