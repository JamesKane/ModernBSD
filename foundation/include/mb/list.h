/* SPDX-License-Identifier: BSD-2-Clause */
/* Copyright (c) 2026, James R Kane */
/*
 * Intrusive circular doubly-linked list (zero allocation, host & kernel safe).
 */

#ifndef MB_FOUNDATION_LIST_H
#define MB_FOUNDATION_LIST_H

#include <mb/types.h>

typedef struct mb_list {
    struct mb_list *MB_NONNULL next;
    struct mb_list *MB_NONNULL prev;
} mb_list_t;

static inline void mb_list_init(mb_list_t *MB_NONNULL head) {
    head->next = head;
    head->prev = head;
}

static inline bool mb_list_empty(const mb_list_t *MB_NONNULL head) {
    return head->next == head;
}

static inline void mb_list_insert_between(mb_list_t *MB_NONNULL node, mb_list_t *MB_NONNULL prev,
                                          mb_list_t *MB_NONNULL next) {
    node->prev = prev;
    node->next = next;
    prev->next = node;
    next->prev = node;
}

static inline void mb_list_push_front(mb_list_t *MB_NONNULL head, mb_list_t *MB_NONNULL node) {
    mb_list_insert_between(node, head, head->next);
}

static inline void mb_list_push_back(mb_list_t *MB_NONNULL head, mb_list_t *MB_NONNULL node) {
    mb_list_insert_between(node, head->prev, head);
}

static inline void mb_list_remove(mb_list_t *MB_NONNULL node) {
    node->prev->next = node->next;
    node->next->prev = node->prev;
    node->next = node;
    node->prev = node;
}

static inline mb_list_t *MB_NULLABLE mb_list_pop_front(mb_list_t *MB_NONNULL head) {
    if (mb_list_empty(head)) {
        return nullptr;
    }
    mb_list_t *node = head->next;
    mb_list_remove(node);
    return node;
}

#define MB_CONTAINER_OF(ptr, type, member)                                                         \
    ((type *)((char *)(ptr) - offsetof(type, member)))

#define MB_LIST_FOR_EACH(pos, head)                                                                \
    for (mb_list_t *(pos) = (head)->next; (pos) != (head); (pos) = (pos)->next)

#define MB_LIST_FOR_EACH_SAFE(pos, tmp, head)                                                      \
    for (mb_list_t *(pos) = (head)->next, *(tmp) = (pos)->next; (pos) != (head);                   \
         (pos) = (tmp), (tmp) = (pos)->next)

#endif /* MB_FOUNDATION_LIST_H */
