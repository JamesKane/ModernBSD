/* SPDX-License-Identifier: BSD-2-Clause */
/* Copyright (c) 2026, James R Kane */
/*
 * Shadow-chain VM objects with 64-way radix page tree and per-slot state
 * machine (EMPTY / CLAIMED / RESIDENT / LEAVING). Zero raw-boundary lines.
 */

#include <core/vm.h>
#include <mb/mem.h>

constexpr uint8_t RADIX_MAX_HEIGHT = 4U;
constexpr uint64_t RADIX_MAX_PAGES = 64ULL * 64ULL * 64ULL * 64ULL; /* 16,777,216 pages = 64 GiB */

static mb_zone_t *MB_NULLABLE g_obj_zone = nullptr;
static mb_zone_t *MB_NULLABLE g_radix_zone = nullptr;

void mb_vm_obj_subsys_init(void);
void mb_vm_obj_subsys_init(void) {
    if (g_obj_zone == nullptr) {
        g_obj_zone = mb_zone_create("vm_object", sizeof(mb_vm_object_t), alignof(mb_vm_object_t));
    }
    if (g_radix_zone == nullptr) {
        g_radix_zone =
            mb_zone_create("vm_radix", sizeof(mb_radix_node_t), alignof(mb_radix_node_t));
    }
}

static mb_radix_node_t *MB_NULLABLE radix_alloc_node(void) {
    if (g_radix_zone == nullptr) {
        return nullptr;
    }
    mb_radix_node_t *n = (mb_radix_node_t *)mb_zone_alloc(g_radix_zone);
    if (n != nullptr) {
        memset(n, 0, sizeof(*n));
    }
    return n;
}

static void radix_free_subtree(mb_radix_node_t *MB_NULLABLE node, uint8_t height) {
    if (node == nullptr) {
        return;
    }
    if (height == 0U) {
        for (size_t i = 0U; i < 64U; i++) {
            uint64_t w = node->slots[i];
            if (mb_slot_get_state(w) == MB_SLOT_RESIDENT) {
                mb_frame_free(mb_slot_get_pa(w), MB_USE_USER);
            }
        }
    } else {
        for (size_t i = 0U; i < 64U; i++) {
            mb_radix_node_t *child = (mb_radix_node_t *)(uintptr_t)node->slots[i];
            if (child != nullptr) {
                radix_free_subtree(child, (uint8_t)(height - 1U));
            }
        }
    }
    mb_zone_free(g_radix_zone, node);
}

static uint64_t radix_capacity(uint8_t height) {
    uint64_t cap = 64ULL;
    for (uint8_t h = 0U; h < height; h++) {
        cap *= 64ULL;
    }
    return cap;
}

static uint64_t *MB_NULLABLE radix_slot_ptr(mb_vm_object_t *MB_NONNULL obj, uint64_t idx,
                                            bool create) MB_REQUIRES(obj->lock) {
    if (idx >= RADIX_MAX_PAGES) {
        return nullptr;
    }
    if (obj->root == nullptr) {
        if (!create) {
            return nullptr;
        }
        obj->root = radix_alloc_node();
        if (obj->root == nullptr) {
            return nullptr;
        }
        obj->height = 0U;
    }

    while (idx >= radix_capacity(obj->height)) {
        if (!create) {
            return nullptr;
        }
        if (obj->height + 1U >= RADIX_MAX_HEIGHT) {
            return nullptr;
        }
        mb_radix_node_t *new_root = radix_alloc_node();
        if (new_root == nullptr) {
            return nullptr;
        }
        new_root->slots[0] = (uint64_t)(uintptr_t)obj->root;
        obj->root = new_root;
        obj->height++;
    }

    mb_radix_node_t *cur = obj->root;
    for (int lvl = (int)obj->height; lvl > 0; lvl--) {
        uint32_t shift = (uint32_t)lvl * 6U;
        uint32_t slot = (uint32_t)((idx >> shift) & 63ULL);
        mb_radix_node_t *child = (mb_radix_node_t *)(uintptr_t)cur->slots[slot];
        if (child == nullptr) {
            if (!create) {
                return nullptr;
            }
            child = radix_alloc_node();
            if (child == nullptr) {
                return nullptr;
            }
            cur->slots[slot] = (uint64_t)(uintptr_t)child;
        }
        cur = child;
    }
    return &cur->slots[idx & 63ULL];
}

mb_errno_t mb_vm_obj_create(uint64_t pages, enum mb_vm_obj_kind kind,
                            mb_vm_object_t *MB_NULLABLE *MB_NONNULL out) {
    if (g_obj_zone == nullptr) {
        mb_vm_obj_subsys_init();
    }
    mb_vm_object_t *obj = (mb_vm_object_t *)mb_zone_alloc(g_obj_zone);
    if (obj == nullptr) {
        return MB_ENOMEM;
    }
    memset(obj, 0, sizeof(*obj));
    mb_ref_init(&obj->refs, 1U);
    mb_spin_init_rank(&obj->lock, MB_RANK_OBJECT);
    mb_spin_lock(&obj->lock);
    mb_wait_list_init(&obj->changed);
    obj->pages = pages;
    obj->root = nullptr;
    obj->height = 0U;
    obj->last_read_pgoff = UINT64_MAX;
    obj->dirty_pages = 0ULL;
    obj->sticky_err = MB_OK;
    mb_spin_unlock(&obj->lock);
    obj->kind = kind;
    obj->backing = nullptr;
    obj->backing_offset = 0ULL;
    obj->pager = nullptr;
    obj->pager_ctx = nullptr;
    atomic_init(&obj->shadow_children, 0U);
    *out = obj;
    return MB_OK;
}

void mb_vm_obj_set_pager(mb_vm_object_t *MB_NONNULL obj, const mb_pager_ops_t *MB_NULLABLE pager,
                         void *MB_NULLABLE ctx) {
    mb_spin_lock(&obj->lock);
    obj->pager = pager;
    obj->pager_ctx = ctx;
    mb_spin_unlock(&obj->lock);
}

mb_errno_t mb_vm_obj_create_shadow(mb_vm_object_t *MB_NONNULL backing, uint64_t backing_offset,
                                   uint64_t pages, mb_vm_object_t *MB_NULLABLE *MB_NONNULL out) {
    mb_vm_object_t *sh = nullptr;
    mb_errno_t err = mb_vm_obj_create(pages, MB_VMOBJ_ANON, &sh);
    if (mb_is_err(err)) {
        return err;
    }
    mb_vm_obj_retain(backing);
    atomic_fetch_add_explicit(&backing->shadow_children, 1U, memory_order_acq_rel);
    sh->backing = backing;
    sh->backing_offset = backing_offset;
    *out = sh;
    return MB_OK;
}

void mb_vm_obj_retain(mb_vm_object_t *MB_NONNULL obj) {
    mb_ref_acquire(&obj->refs);
}

void mb_vm_obj_release(mb_vm_object_t *MB_NONNULL obj) {
    while (obj != nullptr) {
        if (!mb_ref_release(&obj->refs)) {
            return;
        }
        mb_vm_object_t *next = obj->backing;
        if (next != nullptr) {
            atomic_fetch_sub_explicit(&next->shadow_children, 1U, memory_order_acq_rel);
        }
        mb_spin_lock(&obj->lock);
        mb_radix_node_t *root = obj->root;
        uint8_t height = obj->height;
        const mb_pager_ops_t *pager = obj->pager;
        void *pager_ctx = obj->pager_ctx;
        obj->root = nullptr;
        obj->pager = nullptr;
        obj->pager_ctx = nullptr;
        mb_spin_unlock(&obj->lock);
        radix_free_subtree(root, height);
        if (pager != nullptr && pager->release_ctx != nullptr) {
            pager->release_ctx(pager_ctx);
        }
        mb_zone_free(g_obj_zone, obj);
        obj = next;
    }
}

void mb_vm_obj_resize(mb_vm_object_t *MB_NONNULL obj, uint64_t new_pages) {
    mb_spin_lock(&obj->lock);
    uint64_t old_pages = obj->pages;
    if (new_pages < old_pages && obj->root != nullptr) {
        for (uint64_t p = new_pages; p < old_pages; p++) {
            uint64_t *slot = radix_slot_ptr(obj, p, false);
            if (slot != nullptr && mb_slot_get_state(*slot) == MB_SLOT_RESIDENT) {
                mb_paddr_t pa = mb_slot_get_pa(*slot);
                *slot = (uint64_t)MB_SLOT_EMPTY;
                mb_frame_free(pa, MB_USE_USER);
            }
        }
    }
    obj->pages = new_pages;
    mb_spin_unlock(&obj->lock);
}

/* Search backing shadow chain for a resident source page (without allocating). */
static bool lookup_shadow_source(mb_vm_object_t *MB_NONNULL obj, uint64_t pgoff,
                                 mb_paddr_t *MB_NONNULL out_pa, mb_sleepable_t *MB_NONNULL ctx)
    MB_REQUIRES(ctx) {
    mb_vm_object_t *cur = obj->backing;
    uint64_t off = pgoff + obj->backing_offset;
    while (cur != nullptr) {
        mb_spin_lock(&cur->lock);
        for (;;) {
            uint64_t *slot = radix_slot_ptr(cur, off, false);
            if (slot == nullptr) {
                const mb_pager_ops_t *p = cur->pager;
                mb_spin_unlock(&cur->lock);
                if (p != nullptr) {
                    bool w = false;
                    if (mb_is_ok(mb_vm_obj_get_page(cur, off, false, false, out_pa, &w, ctx))) {
                        return true;
                    }
                }
                break;
            }
            enum mb_slot_state st = mb_slot_get_state(*slot);
            if (st == MB_SLOT_RESIDENT) {
                *out_pa = mb_slot_get_pa(*slot);
                mb_spin_unlock(&cur->lock);
                return true;
            }
            if (st == MB_SLOT_EMPTY) {
                const mb_pager_ops_t *p = cur->pager;
                mb_spin_unlock(&cur->lock);
                if (p != nullptr) {
                    bool w = false;
                    if (mb_is_ok(mb_vm_obj_get_page(cur, off, false, false, out_pa, &w, ctx))) {
                        return true;
                    }
                }
                break;
            }
            mb_wait_sleep(&cur->lock, &cur->changed, 0ULL, ctx);
        }
        off += cur->backing_offset;
        cur = cur->backing;
    }
    return false;
}

mb_errno_t mb_vm_obj_get_page(mb_vm_object_t *MB_NONNULL obj, uint64_t pgoff, bool for_write,
                              bool shared, mb_paddr_t *MB_NONNULL out_pa,
                              bool *MB_NONNULL out_writable, mb_sleepable_t *MB_NONNULL ctx)
    MB_REQUIRES(ctx) {
    if (pgoff >= RADIX_MAX_PAGES) {
        return MB_EINVAL;
    }

    /* Fast path for pure anonymous demand-zero faults: allocate & zero outside lock,
     * then install directly into radix tree in a single lock + single walk. */
    if (obj->pager == nullptr && obj->backing == nullptr) {
        mb_paddr_t pre_pa = {};
        if (mb_frame_alloc(MB_USE_USER, &pre_pa)) {
            memset(mb_mem_phys_to_va(pre_pa), 0, 4096U);
            mb_spin_lock(&obj->lock);
            uint64_t *slot = radix_slot_ptr(obj, pgoff, true);
            if (slot != nullptr && mb_slot_get_state(*slot) == MB_SLOT_EMPTY) {
                *slot = mb_slot_make_resident(pre_pa);
                if (pgoff >= obj->pages) {
                    obj->pages = pgoff + 1ULL;
                }
                bool can_write =
                    shared ||
                    (atomic_load_explicit(&obj->shadow_children, memory_order_acquire) == 0U);
                mb_spin_unlock(&obj->lock);
                *out_pa = pre_pa;
                *out_writable = can_write;
                return MB_OK;
            }
            if (slot != nullptr && mb_slot_get_state(*slot) == MB_SLOT_RESIDENT) {
                mb_paddr_t pa = mb_slot_get_pa(*slot);
                bool can_write =
                    shared ||
                    (atomic_load_explicit(&obj->shadow_children, memory_order_acquire) == 0U);
                mb_spin_unlock(&obj->lock);
                mb_frame_free(pre_pa, MB_USE_USER);
                *out_pa = pa;
                *out_writable = can_write;
                return MB_OK;
            }
            mb_spin_unlock(&obj->lock);
            mb_frame_free(pre_pa, MB_USE_USER);
        }
    }

    mb_spin_lock(&obj->lock);
    for (;;) {
        uint64_t *slot = radix_slot_ptr(obj, pgoff, false);
        if (slot != nullptr) {
            enum mb_slot_state st = mb_slot_get_state(*slot);
            if (st == MB_SLOT_RESIDENT) {
                mb_paddr_t pa = mb_slot_get_pa(*slot);
                bool can_write =
                    shared ||
                    (atomic_load_explicit(&obj->shadow_children, memory_order_acquire) == 0U);
                mb_spin_unlock(&obj->lock);
                *out_pa = pa;
                *out_writable = can_write;
                return MB_OK;
            }
            if (st == MB_SLOT_CLAIMED || st == MB_SLOT_LEAVING) {
                mb_wait_sleep(&obj->lock, &obj->changed, 0ULL, ctx);
                continue;
            }
        }

        /* Read fault: if a backing shadow has the page, share it read-only without copying! */
        if (!for_write && obj->backing != nullptr) {
            mb_spin_unlock(&obj->lock);
            mb_paddr_t src_pa = {};
            if (lookup_shadow_source(obj, pgoff, &src_pa, ctx)) {
                *out_pa = src_pa;
                *out_writable = false;
                return MB_OK;
            }
            mb_spin_lock(&obj->lock);
            /* Re-check slot after dropping lock. */
            slot = radix_slot_ptr(obj, pgoff, false);
            if (slot != nullptr && mb_slot_get_state(*slot) != MB_SLOT_EMPTY) {
                continue;
            }
        }

        /* Claim slot (EMPTY -> CLAIMED) before allocating/filling physical page. */
        slot = radix_slot_ptr(obj, pgoff, true);
        if (slot == nullptr) {
            mb_spin_unlock(&obj->lock);
            return MB_ENOMEM;
        }
        if (mb_slot_get_state(*slot) != MB_SLOT_EMPTY) {
            continue;
        }
        *slot = (uint64_t)MB_SLOT_CLAIMED;
        if (pgoff >= obj->pages) {
            obj->pages = pgoff + 1ULL;
        }
        mb_spin_unlock(&obj->lock);

        mb_paddr_t new_pa = {};
        if (!mb_frame_alloc(MB_USE_USER, &new_pa)) {
            mb_spin_lock(&obj->lock);
            uint64_t *s2 = radix_slot_ptr(obj, pgoff, false);
            if (s2 != nullptr) {
                *s2 = (uint64_t)MB_SLOT_EMPTY;
            }
            mb_wait_wake_all(&obj->changed);
            mb_spin_unlock(&obj->lock);
            return MB_ENOMEM;
        }

        void *dst_va = mb_mem_phys_to_va(new_pa);
        mb_paddr_t src_pa = {};
        if (obj->pager != nullptr) {
            mb_errno_t perr = obj->pager->page_in(obj->pager_ctx, pgoff, new_pa, ctx);
            if (mb_is_err(perr)) {
                mb_spin_lock(&obj->lock);
                uint64_t *s2 = radix_slot_ptr(obj, pgoff, false);
                if (s2 != nullptr) {
                    *s2 = (uint64_t)MB_SLOT_EMPTY;
                }
                mb_wait_wake_all(&obj->changed);
                mb_spin_unlock(&obj->lock);
                mb_frame_free(new_pa, MB_USE_USER);
                return perr;
            }
        } else if (obj->backing != nullptr && lookup_shadow_source(obj, pgoff, &src_pa, ctx)) {
            memcpy(dst_va, mb_mem_phys_to_va(src_pa), 4096U);
        } else {
            memset(dst_va, 0, 4096U);
        }

        mb_spin_lock(&obj->lock);
        uint64_t *s2 = radix_slot_ptr(obj, pgoff, false);
        if (s2 == nullptr) {
            mb_spin_unlock(&obj->lock);
            mb_frame_free(new_pa, MB_USE_USER);
            return MB_ENOMEM;
        }
        uint64_t w = mb_slot_make_resident(new_pa);
        if (for_write && obj->pager != nullptr) {
            w |= MB_SLOT_DIRTY_BIT;
            obj->dirty_pages++;
        }
        *s2 = w;
        bool can_write =
            shared || (atomic_load_explicit(&obj->shadow_children, memory_order_acquire) == 0U);
        mb_wait_wake_all(&obj->changed);
        mb_spin_unlock(&obj->lock);

        *out_pa = new_pa;
        *out_writable = can_write;
        return MB_OK;
    }
}

mb_errno_t mb_vm_obj_read(mb_vm_object_t *MB_NONNULL obj, uint64_t byte_off, void *MB_NONNULL dst,
                          size_t len, mb_sleepable_t *MB_NONNULL ctx) MB_REQUIRES(ctx) {
    uint8_t *out = (uint8_t *)dst;
    size_t done = 0U;
    while (done < len) {
        uint64_t pos = byte_off + done;
        uint64_t pgoff = pos >> 12;
        size_t in_pg = (size_t)(pos & 4095ULL);
        size_t chunk = 4096U - in_pg;
        if (chunk > len - done) {
            chunk = len - done;
        }

        mb_paddr_t pa = {};
        bool found = false;
        const mb_pager_ops_t *pager = nullptr;
        mb_spin_lock(&obj->lock);
        pager = obj->pager;
        uint64_t *slot = radix_slot_ptr(obj, pgoff, false);
        if (slot != nullptr && mb_slot_get_state(*slot) == MB_SLOT_RESIDENT) {
            pa = mb_slot_get_pa(*slot);
            found = true;
        }
        mb_spin_unlock(&obj->lock);

        if (!found && pager != nullptr) {
            bool w = false;
            mb_errno_t perr = mb_vm_obj_get_page(obj, pgoff, false, false, &pa, &w, ctx);
            if (mb_is_err(perr)) {
                return perr;
            }
            found = true;
        } else if (!found && obj->backing != nullptr) {
            found = lookup_shadow_source(obj, pgoff, &pa, ctx);
        }

        if (found) {
            const uint8_t *src_va = (const uint8_t *)mb_mem_phys_to_va(pa);
            memcpy(out + done, src_va + in_pg, chunk);
        } else {
            memset(out + done, 0, chunk);
        }
        done += chunk;
    }
    return MB_OK;
}

mb_errno_t mb_vm_obj_write(mb_vm_object_t *MB_NONNULL obj, uint64_t byte_off,
                           const void *MB_NONNULL src, size_t len, mb_sleepable_t *MB_NONNULL ctx)
    MB_REQUIRES(ctx) {
    const uint8_t *in = (const uint8_t *)src;
    size_t done = 0U;
    while (done < len) {
        uint64_t pos = byte_off + done;
        uint64_t pgoff = pos >> 12;
        size_t in_pg = (size_t)(pos & 4095ULL);
        size_t chunk = 4096U - in_pg;
        if (chunk > len - done) {
            chunk = len - done;
        }

        mb_paddr_t pa = {};
        bool writable = false;
        mb_errno_t err = mb_vm_obj_get_page(obj, pgoff, true, true, &pa, &writable, ctx);
        if (mb_is_err(err)) {
            return err;
        }
        uint8_t *dst_va = (uint8_t *)mb_mem_phys_to_va(pa);
        memcpy(dst_va + in_pg, in + done, chunk);
        if (obj->pager != nullptr) {
            mb_spin_lock(&obj->lock);
            uint64_t *slot = radix_slot_ptr(obj, pgoff, false);
            if (slot != nullptr && mb_slot_get_state(*slot) == MB_SLOT_RESIDENT &&
                !mb_slot_is_dirty(*slot)) {
                *slot |= MB_SLOT_DIRTY_BIT;
                obj->dirty_pages++;
            }
            mb_spin_unlock(&obj->lock);
        }
        done += chunk;
    }
    return MB_OK;
}

mb_errno_t mb_vm_obj_sync(mb_vm_object_t *MB_NONNULL obj, uint64_t start_pg, uint64_t end_pg,
                          mb_sleepable_t *MB_NONNULL ctx) MB_REQUIRES(ctx) {
    if (obj->pager == nullptr || obj->pager->page_out == nullptr) {
        return MB_OK;
    }
    mb_errno_t first_err = MB_OK;
    mb_spin_lock(&obj->lock);
    uint64_t limit = obj->pages;
    if (end_pg < limit) {
        limit = end_pg;
    }
    mb_spin_unlock(&obj->lock);

    for (uint64_t pg = start_pg; pg < limit; pg++) {
        mb_paddr_t pa = {};
        bool need_io = false;
        mb_spin_lock(&obj->lock);
        uint64_t *slot = radix_slot_ptr(obj, pg, false);
        if (slot != nullptr && mb_slot_get_state(*slot) == MB_SLOT_RESIDENT &&
            mb_slot_is_dirty(*slot)) {
            pa = mb_slot_get_pa(*slot);
            *slot = (*slot & ~MB_SLOT_DIRTY_BIT) | MB_SLOT_WRITEBACK_BIT;
            if (obj->dirty_pages > 0ULL) {
                obj->dirty_pages--;
            }
            need_io = true;
        }
        mb_spin_unlock(&obj->lock);

        if (need_io) {
            mb_errno_t err = obj->pager->page_out(obj->pager_ctx, pg, pa, ctx);
            mb_spin_lock(&obj->lock);
            uint64_t *s2 = radix_slot_ptr(obj, pg, false);
            if (s2 != nullptr && mb_slot_get_state(*s2) == MB_SLOT_RESIDENT) {
                *s2 &= ~MB_SLOT_WRITEBACK_BIT;
                if (mb_is_err(err)) {
                    *s2 |= MB_SLOT_DIRTY_BIT;
                    obj->dirty_pages++;
                }
            }
            if (mb_is_err(err)) {
                if (mb_is_ok(obj->sticky_err)) {
                    obj->sticky_err = err;
                }
                if (mb_is_ok(first_err)) {
                    first_err = err;
                }
            }
            mb_wait_wake_all(&obj->changed);
            mb_spin_unlock(&obj->lock);
        }
    }
    return first_err;
}

mb_errno_t mb_vm_obj_take_error(mb_vm_object_t *MB_NONNULL obj) {
    mb_spin_lock(&obj->lock);
    mb_errno_t err = obj->sticky_err;
    obj->sticky_err = MB_OK;
    mb_spin_unlock(&obj->lock);
    return err;
}

void mb_vm_obj_invalidate(mb_vm_object_t *MB_NONNULL obj, uint64_t from_pgoff) {
    mb_spin_lock(&obj->lock);
    uint64_t limit = obj->pages;
    for (uint64_t pg = from_pgoff; pg < limit; pg++) {
        uint64_t *slot = radix_slot_ptr(obj, pg, false);
        if (slot != nullptr && mb_slot_get_state(*slot) == MB_SLOT_RESIDENT) {
            if (mb_slot_is_dirty(*slot) && obj->dirty_pages > 0ULL) {
                obj->dirty_pages--;
            }
            mb_paddr_t pa = mb_slot_get_pa(*slot);
            *slot = (uint64_t)MB_SLOT_EMPTY;
            mb_frame_free(pa, MB_USE_USER);
        }
    }
    mb_wait_wake_all(&obj->changed);
    mb_spin_unlock(&obj->lock);
}

size_t mb_vm_obj_reclaim_clean(mb_vm_object_t *MB_NONNULL obj, size_t target_pages) {
    if (target_pages == 0U) {
        return 0U;
    }
    if (atomic_load_explicit(&obj->shadow_children, memory_order_acquire) != 0U) {
        return 0U;
    }
    size_t freed = 0U;
    mb_spin_lock(&obj->lock);
    uint64_t limit = obj->pages;
    for (uint64_t pg = 0ULL; pg < limit && freed < target_pages; pg++) {
        uint64_t *slot = radix_slot_ptr(obj, pg, false);
        if (slot != nullptr && mb_slot_get_state(*slot) == MB_SLOT_RESIDENT &&
            !mb_slot_is_dirty(*slot) && ((*slot & MB_SLOT_WRITEBACK_BIT) == 0ULL)) {
            mb_paddr_t pa = mb_slot_get_pa(*slot);
            *slot = (uint64_t)MB_SLOT_EMPTY;
            mb_frame_free(pa, MB_USE_USER);
            freed++;
        }
    }
    mb_spin_unlock(&obj->lock);
    return freed;
}
