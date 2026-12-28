/* SPDX-License-Identifier: BSD-2-Clause */
/* Copyright (c) 2026, James R Kane */
/*
 * Generic order 0..12 binary buddy allocator over caller-supplied node table.
 * Pure C23, host-testable (docs/lld/kernel-memory.md).
 */

#include <core/mem.h>
#include <mb/mem.h>

static void list_push(mb_buddy_t *MB_NONNULL b, uint32_t order, uint32_t idx) {
    mb_buddy_node_t *n = &b->nodes[idx];
    uint32_t old_head = b->heads[order];
    n->prev = MB_BUDDY_NONE;
    n->next = old_head;
    n->order = (uint8_t)order;
    n->is_free = 1U;
    if (old_head != MB_BUDDY_NONE) {
        b->nodes[old_head].prev = idx;
    }
    b->heads[order] = idx;
}

static void list_remove(mb_buddy_t *MB_NONNULL b, uint32_t order, uint32_t idx) {
    mb_buddy_node_t *n = &b->nodes[idx];
    if (n->prev != MB_BUDDY_NONE) {
        b->nodes[n->prev].next = n->next;
    } else {
        b->heads[order] = n->next;
    }
    if (n->next != MB_BUDDY_NONE) {
        b->nodes[n->next].prev = n->prev;
    }
    n->prev = MB_BUDDY_NONE;
    n->next = MB_BUDDY_NONE;
    n->is_free = 0U;
}

void mb_buddy_init(mb_buddy_t *MB_NONNULL b, mb_buddy_node_t *MB_NONNULL nodes, uint32_t capacity) {
    for (uint32_t o = 0U; o <= MB_BUDDY_MAX_ORDER; o++) {
        b->heads[o] = MB_BUDDY_NONE;
    }
    b->nodes = nodes;
    b->capacity = capacity;
    b->free_units = 0U;
    b->total_units = 0U;
    for (uint32_t i = 0U; i < capacity; i++) {
        nodes[i] = (mb_buddy_node_t){
            .next = MB_BUDDY_NONE,
            .prev = MB_BUDDY_NONE,
            .order = 0U,
            .is_free = 0U,
        };
    }
}

void mb_buddy_add_range(mb_buddy_t *MB_NONNULL b, uint32_t start_idx, uint32_t count) {
    uint32_t cur = start_idx;
    uint32_t rem = count;
    if (start_idx >= b->capacity) {
        return;
    }
    if (rem > b->capacity - start_idx) {
        rem = b->capacity - start_idx;
    }
    b->total_units += rem;
    while (rem > 0U) {
        uint32_t order = 0U;
        while (order < MB_BUDDY_MAX_ORDER) {
            uint32_t next_sz = 1U << (order + 1U);
            if (next_sz > rem || (cur & (next_sz - 1U)) != 0U) {
                break;
            }
            order++;
        }
        uint32_t sz = 1U << order;
        mb_buddy_free(b, cur, order);
        cur += sz;
        rem -= sz;
    }
}

bool mb_buddy_alloc(mb_buddy_t *MB_NONNULL b, uint32_t order, uint32_t *MB_NONNULL out_idx) {
    if (order > MB_BUDDY_MAX_ORDER || b->nodes == nullptr) {
        return false;
    }
    uint32_t found = order;
    while (found <= MB_BUDDY_MAX_ORDER && b->heads[found] == MB_BUDDY_NONE) {
        found++;
    }
    if (found > MB_BUDDY_MAX_ORDER) {
        return false;
    }
    uint32_t idx = b->heads[found];
    list_remove(b, found, idx);

    while (found > order) {
        found--;
        uint32_t right = idx + (1U << found);
        list_push(b, found, right);
    }

    b->free_units -= (1U << order);
    *out_idx = idx;
    return true;
}

void mb_buddy_free(mb_buddy_t *MB_NONNULL b, uint32_t idx, uint32_t order) {
    if (order > MB_BUDDY_MAX_ORDER || b->nodes == nullptr || idx >= b->capacity) {
        return;
    }
    uint32_t cur = idx;
    uint32_t ord = order;
    b->free_units += (1U << order);

    while (ord < MB_BUDDY_MAX_ORDER) {
        uint32_t buddy = cur ^ (1U << ord);
        if (buddy >= b->capacity) {
            break;
        }
        mb_buddy_node_t *bn = &b->nodes[buddy];
        if (bn->is_free == 0U || bn->order != ord) {
            break;
        }
        list_remove(b, ord, buddy);
        if (buddy < cur) {
            cur = buddy;
        }
        ord++;
    }
    list_push(b, ord, cur);
}
