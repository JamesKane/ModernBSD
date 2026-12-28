/* SPDX-License-Identifier: BSD-2-Clause */
/* Copyright (c) 2026, James R Kane */
/*
 * Pure C23 AVL virtual address range map with subtree max-gap augmentation
 * (docs/lld/address-spaces.md). Zero raw-boundary lines, host-testable.
 */

#ifndef MB_LIB_MAPS_H
#define MB_LIB_MAPS_H

#include <mb/types.h>

constexpr uint8_t MB_VM_PROT_READ = 1U << 0;
constexpr uint8_t MB_VM_PROT_WRITE = 1U << 1;
constexpr uint8_t MB_VM_PROT_EXEC = 1U << 2;

enum mb_vm_inherit : uint8_t {
    MB_VM_INHERIT_SHARE = 0,
    MB_VM_INHERIT_COPY = 1,
    MB_VM_INHERIT_NONE = 2,
    MB_VM_INHERIT_ZERO = 3,
};

typedef struct mb_map_entry {
    uint64_t start;
    uint64_t end; /* exclusive, page-aligned */
    void *MB_NULLABLE object;
    uint64_t offset;
    uint8_t prot;
    uint8_t max_prot;
    enum mb_vm_inherit inherit;
    bool needs_copy;
    bool is_stack;
    bool is_shared_page;
} mb_map_entry_t;

typedef struct mb_map_node {
    mb_map_entry_t entry;
    struct mb_map_node *MB_NULLABLE left;
    struct mb_map_node *MB_NULLABLE right;
    struct mb_map_node *MB_NULLABLE parent;
    int32_t height;
    uint64_t subtree_min;
    uint64_t subtree_max;
    uint64_t max_gap; /* largest free gap strictly between entries inside this subtree */
} mb_map_node_t;

typedef struct {
    void *MB_NULLABLE ctx;
    mb_map_node_t *MB_NULLABLE (*MB_NONNULL alloc_node)(void *MB_NULLABLE ctx);
    void (*MB_NONNULL free_node)(void *MB_NULLABLE ctx, mb_map_node_t *MB_NONNULL node);
    void (*MB_NULLABLE retain_obj)(void *MB_NULLABLE ctx, void *MB_NONNULL obj);
    void (*MB_NULLABLE release_obj)(void *MB_NULLABLE ctx, void *MB_NONNULL obj);
} mb_map_ops_t;

typedef struct {
    mb_map_node_t *MB_NULLABLE root;
    size_t count;
    mb_map_ops_t ops;
} mb_map_t;

void mb_map_init(mb_map_t *MB_NONNULL m, const mb_map_ops_t *MB_NONNULL ops);
void mb_map_clear(mb_map_t *MB_NONNULL m);

mb_map_entry_t *MB_NULLABLE mb_map_find(const mb_map_t *MB_NONNULL m, uint64_t va);
[[nodiscard]] bool mb_map_find_space(const mb_map_t *MB_NONNULL m, uint64_t min_va, uint64_t max_va,
                                     uint64_t len, uint64_t align, uint64_t hint,
                                     uint64_t *MB_NONNULL out_va);
[[nodiscard]] mb_errno_t mb_map_insert(mb_map_t *MB_NONNULL m, const mb_map_entry_t *MB_NONNULL e);

typedef void (*mb_map_removed_cb_t)(uint64_t start, uint64_t end, void *MB_NULLABLE obj,
                                    uint64_t offset, void *MB_NULLABLE cb_ctx);

[[nodiscard]] mb_errno_t mb_map_remove_range(mb_map_t *MB_NONNULL m, uint64_t start, uint64_t end,
                                             mb_map_removed_cb_t MB_NULLABLE cb,
                                             void *MB_NULLABLE cb_ctx);
[[nodiscard]] mb_errno_t mb_map_protect_range(mb_map_t *MB_NONNULL m, uint64_t start, uint64_t end,
                                              uint8_t new_prot);

mb_map_node_t *MB_NULLABLE mb_map_first(const mb_map_t *MB_NONNULL m);
mb_map_node_t *MB_NULLABLE mb_map_next(const mb_map_node_t *MB_NONNULL n);

#endif /* MB_LIB_MAPS_H */
