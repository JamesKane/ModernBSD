/* SPDX-License-Identifier: BSD-2-Clause */
/* Copyright (c) 2026, James R Kane */
/*
 * Layer 3 User Virtual Memory: shadow-chain VM objects with 64-way radix page
 * index, per-slot state machine (EMPTY/CLAIMED/RESIDENT/LEAVING), and user
 * address spaces with AVL range map and COW fork (docs/lld/address-spaces.md).
 */

#ifndef MB_CORE_VM_H
#define MB_CORE_VM_H

#include <core/exec.h>
#include <core/mem.h>
#include <lib/maps.h>
#include <mb/sync.h>
#include <mb/types.h>
#include <stdatomic.h>

/* ---------------- VM Object Slot States ---------------- */

enum mb_slot_state : uint64_t {
    MB_SLOT_EMPTY = 0ULL,
    MB_SLOT_CLAIMED = 1ULL,
    MB_SLOT_RESIDENT = 2ULL,
    MB_SLOT_LEAVING = 3ULL,
};

constexpr uint64_t MB_SLOT_STATE_MASK = 3ULL;
constexpr uint64_t MB_SLOT_DIRTY_BIT = 1ULL << 2;
constexpr uint64_t MB_SLOT_WRITEBACK_BIT = 1ULL << 3;
constexpr uint64_t MB_SLOT_PA_MASK = 0x000ffffffffff000ULL;

static inline enum mb_slot_state mb_slot_get_state(uint64_t word) {
    return (enum mb_slot_state)(word & MB_SLOT_STATE_MASK);
}

static inline bool mb_slot_is_dirty(uint64_t word) {
    return (word & MB_SLOT_DIRTY_BIT) != 0ULL;
}

static inline mb_paddr_t mb_slot_get_pa(uint64_t word) {
    return (mb_paddr_t){ word & MB_SLOT_PA_MASK };
}

static inline uint64_t mb_slot_make_resident(mb_paddr_t pa) {
    return (pa.raw & MB_SLOT_PA_MASK) | (uint64_t)MB_SLOT_RESIDENT;
}

typedef struct {
    [[nodiscard]] mb_errno_t (*MB_NONNULL page_in)(void *MB_NULLABLE ctx, uint64_t pgoff,
                                                   mb_paddr_t dst_pa,
                                                   mb_sleepable_t *MB_NONNULL sleep_ctx)
        MB_REQUIRES(sleep_ctx);
    [[nodiscard]] mb_errno_t (*MB_NULLABLE page_out)(void *MB_NULLABLE ctx, uint64_t pgoff,
                                                     mb_paddr_t src_pa,
                                                     mb_sleepable_t *MB_NONNULL sleep_ctx)
        MB_REQUIRES(sleep_ctx);
    void (*MB_NULLABLE release_ctx)(void *MB_NULLABLE ctx);
} mb_pager_ops_t;

/* ---------------- VM Object ---------------- */

enum mb_vm_obj_kind : uint8_t {
    MB_VMOBJ_ANON = 0,
    MB_VMOBJ_VNODE = 1,
    MB_VMOBJ_PHYS = 2,
};

typedef struct mb_radix_node {
    uint64_t slots[64];
} mb_radix_node_t;

typedef struct mb_vm_object {
    mb_refcount_t refs;
    mb_spinlock_t lock;
    mb_wait_list_t changed MB_GUARDED_BY(lock);
    enum mb_vm_obj_kind kind;
    uint64_t pages MB_GUARDED_BY(lock);
    struct mb_vm_object *MB_NULLABLE backing;
    uint64_t backing_offset;
    atomic_uint_least32_t shadow_children;
    const mb_pager_ops_t *MB_NULLABLE pager;
    void *MB_NULLABLE pager_ctx;
    uint64_t last_read_pgoff MB_GUARDED_BY(lock);
    uint64_t dirty_pages MB_GUARDED_BY(lock);
    mb_errno_t sticky_err MB_GUARDED_BY(lock);
    mb_radix_node_t *MB_NULLABLE root MB_GUARDED_BY(lock);
    uint8_t height MB_GUARDED_BY(lock);
} mb_vm_object_t;

void mb_vm_obj_set_pager(mb_vm_object_t *MB_NONNULL obj, const mb_pager_ops_t *MB_NULLABLE pager,
                         void *MB_NULLABLE ctx);
[[nodiscard]] mb_errno_t mb_vm_obj_sync(mb_vm_object_t *MB_NONNULL obj, uint64_t start_pg,
                                        uint64_t end_pg, mb_sleepable_t *MB_NONNULL ctx)
    MB_REQUIRES(ctx);
mb_errno_t mb_vm_obj_take_error(mb_vm_object_t *MB_NONNULL obj);
void mb_vm_obj_invalidate(mb_vm_object_t *MB_NONNULL obj, uint64_t from_pgoff);
size_t mb_vm_obj_reclaim_clean(mb_vm_object_t *MB_NONNULL obj, size_t target_pages);

[[nodiscard]] mb_errno_t mb_vm_obj_create(uint64_t pages, enum mb_vm_obj_kind kind,
                                          mb_vm_object_t *MB_NULLABLE *MB_NONNULL out);
[[nodiscard]] mb_errno_t mb_vm_obj_create_shadow(mb_vm_object_t *MB_NONNULL backing,
                                                 uint64_t backing_offset, uint64_t pages,
                                                 mb_vm_object_t *MB_NULLABLE *MB_NONNULL out);
void mb_vm_obj_retain(mb_vm_object_t *MB_NONNULL obj);
void mb_vm_obj_release(mb_vm_object_t *MB_NONNULL obj);
void mb_vm_obj_resize(mb_vm_object_t *MB_NONNULL obj, uint64_t new_pages);

[[nodiscard]] mb_errno_t mb_vm_obj_get_page(mb_vm_object_t *MB_NONNULL obj, uint64_t pgoff,
                                            bool for_write, bool shared,
                                            mb_paddr_t *MB_NONNULL out_pa,
                                            bool *MB_NONNULL out_writable,
                                            mb_sleepable_t *MB_NONNULL ctx) MB_REQUIRES(ctx);

[[nodiscard]] mb_errno_t mb_vm_obj_read(mb_vm_object_t *MB_NONNULL obj, uint64_t byte_off,
                                        void *MB_NONNULL dst, size_t len,
                                        mb_sleepable_t *MB_NONNULL ctx) MB_REQUIRES(ctx);
[[nodiscard]] mb_errno_t mb_vm_obj_write(mb_vm_object_t *MB_NONNULL obj, uint64_t byte_off,
                                         const void *MB_NONNULL src, size_t len,
                                         mb_sleepable_t *MB_NONNULL ctx) MB_REQUIRES(ctx);

/* ---------------- User Address Space ---------------- */

constexpr uint8_t MB_VM_PROT_NONE = 0U;

constexpr uint32_t MB_VM_MAP_SHARED = 1U << 0;
constexpr uint32_t MB_VM_MAP_PRIVATE = 1U << 1;
constexpr uint32_t MB_VM_MAP_FIXED = 1U << 2;
constexpr uint32_t MB_VM_MAP_ANON = 1U << 3;
constexpr uint32_t MB_VM_MAP_STACK = 1U << 4;

typedef struct mb_vmspace {
    mb_refcount_t refs;
    mb_sharedlock_t lock;
    mb_map_t map;
    mb_spinlock_t pt_lock;
    mb_paddr_t root_pa;
    uint64_t brk_base;
    uint64_t brk_cur;
} mb_vmspace_t;

void mb_vm_init(void);

[[nodiscard]] mb_errno_t mb_vmspace_create(mb_vmspace_t *MB_NULLABLE *MB_NONNULL out);
void mb_vmspace_retain(mb_vmspace_t *MB_NONNULL vs);
void mb_vmspace_release(mb_vmspace_t *MB_NONNULL vs);
void mb_vmspace_activate(mb_vmspace_t *MB_NULLABLE vs);

[[nodiscard]] mb_errno_t mb_vmspace_map(mb_vmspace_t *MB_NONNULL vs, uint64_t hint_va,
                                        uint64_t len, uint8_t prot, uint8_t max_prot,
                                        uint32_t flags, mb_vm_object_t *MB_NULLABLE obj,
                                        uint64_t obj_off, uint64_t *MB_NONNULL out_va,
                                        mb_sleepable_t *MB_NONNULL ctx) MB_REQUIRES(ctx);

[[nodiscard]] mb_errno_t mb_vmspace_map_aligned(mb_vmspace_t *MB_NONNULL vs, uint64_t hint_va,
                                                uint64_t len, uint64_t align, uint8_t prot,
                                                uint8_t max_prot, uint32_t flags,
                                                mb_vm_object_t *MB_NULLABLE obj, uint64_t obj_off,
                                                uint64_t *MB_NONNULL out_va,
                                                mb_sleepable_t *MB_NONNULL ctx) MB_REQUIRES(ctx);

[[nodiscard]] mb_errno_t mb_vmspace_unmap(mb_vmspace_t *MB_NONNULL vs, uint64_t va, uint64_t len,
                                          mb_sleepable_t *MB_NONNULL ctx) MB_REQUIRES(ctx);

[[nodiscard]] mb_errno_t mb_vmspace_protect(mb_vmspace_t *MB_NONNULL vs, uint64_t va, uint64_t len,
                                            uint8_t new_prot, mb_sleepable_t *MB_NONNULL ctx)
    MB_REQUIRES(ctx);

[[nodiscard]] mb_errno_t mb_vmspace_fault(mb_vmspace_t *MB_NONNULL vs, uint64_t fault_va,
                                          bool is_write, bool is_exec,
                                          mb_sleepable_t *MB_NONNULL ctx) MB_REQUIRES(ctx);

[[nodiscard]] mb_errno_t mb_vmspace_fork(mb_vmspace_t *MB_NONNULL parent,
                                         mb_vmspace_t *MB_NULLABLE *MB_NONNULL out_child,
                                         mb_sleepable_t *MB_NONNULL ctx) MB_REQUIRES(ctx);

/* Populate bytes directly into vs's backing VM objects (used by execve before activation). */
[[nodiscard]] mb_errno_t mb_vmspace_write(mb_vmspace_t *MB_NONNULL vs, uint64_t va,
                                          const void *MB_NONNULL data, size_t len,
                                          mb_sleepable_t *MB_NONNULL ctx) MB_REQUIRES(ctx);

#endif /* MB_CORE_VM_H */
