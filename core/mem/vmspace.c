/* SPDX-License-Identifier: BSD-2-Clause */
/* Copyright (c) 2026, James R Kane */
/*
 * User address spaces: AVL range map (lib/maps), shared page (sigcode + vDSO
 * timehands fallback), lazy demand paging, W^X PTE installation, and true COW
 * fork via shadow VM objects (docs/lld/address-spaces.md). Zero raw lines.
 */

#include <arch/address_map.h>
#include <arch/mmu.h>
#include <arch/user.h>
#include <core/vm.h>
#include <mb/mem.h>

extern void mb_vm_obj_subsys_init(void);

static mb_zone_t *MB_NULLABLE g_vmspace_zone = nullptr;
static mb_zone_t *MB_NULLABLE g_map_node_zone = nullptr;
static mb_paddr_t g_shared_page_pa = { 0ULL };

static mb_map_node_t *MB_NULLABLE map_alloc_node(void *MB_NULLABLE ctx) {
    (void)ctx;
    if (g_map_node_zone == nullptr) {
        return nullptr;
    }
    return (mb_map_node_t *)mb_zone_alloc(g_map_node_zone);
}

static void map_free_node(void *MB_NULLABLE ctx, mb_map_node_t *MB_NONNULL node) {
    (void)ctx;
    mb_zone_free(g_map_node_zone, node);
}

static void map_retain_obj(void *MB_NULLABLE ctx, void *MB_NONNULL obj) {
    (void)ctx;
    mb_vm_obj_retain((mb_vm_object_t *)obj);
}

static void map_release_obj(void *MB_NULLABLE ctx, void *MB_NONNULL obj) {
    (void)ctx;
    mb_vm_obj_release((mb_vm_object_t *)obj);
}

static const mb_map_ops_t g_map_ops = {
    .ctx = nullptr,
    .alloc_node = map_alloc_node,
    .free_node = map_free_node,
    .retain_obj = map_retain_obj,
    .release_obj = map_release_obj,
};

void mb_vm_init(void) {
    mb_vm_obj_subsys_init();
    if (g_vmspace_zone == nullptr) {
        g_vmspace_zone = mb_zone_create("vmspace", sizeof(mb_vmspace_t), alignof(mb_vmspace_t));
    }
    if (g_map_node_zone == nullptr) {
        g_map_node_zone =
            mb_zone_create("vm_map_node", sizeof(mb_map_node_t), alignof(mb_map_node_t));
    }
    if (g_shared_page_pa.raw == 0ULL) {
        mb_paddr_t pa = {};
        if (mb_frame_alloc(MB_USE_USER, &pa)) {
            uint8_t *pg = (uint8_t *)mb_mem_phys_to_va(pa);
            memset(pg, 0, 4096U);
            /* Offset 0: FreeBSD per-ISA signal trampoline (sigcode). */
            mb_span_t sc = arch_sigcode_bytes();
            if (sc.ptr != nullptr && sc.len > 0U && sc.len <= 256U) {
                memcpy(pg, sc.ptr, sc.len);
            }
            /*
             * Offset 256: FreeBSD vdso_timekeep fallback (tk_ver=1, tk_enabled=0)
             * so libc cleanly uses clock_gettime(2).
             */
            uint32_t tk_ver = 1U;
            memcpy(pg + 256U, &tk_ver, sizeof(tk_ver));
            g_shared_page_pa = pa;
        }
    }
}

static bool vm_prot_to_mmu(uint8_t prot, bool allow_write, enum mb_prot *MB_NONNULL out) {
    if ((prot & MB_VM_PROT_EXEC) != 0U) {
        *out = MB_PROT_RX;
        return true;
    }
    if (allow_write && (prot & MB_VM_PROT_WRITE) != 0U) {
        *out = MB_PROT_RW;
        return true;
    }
    if ((prot & MB_VM_PROT_READ) != 0U) {
        *out = MB_PROT_RO;
        return true;
    }
    return false;
}

static void free_user_pt_subtree(const mb_mmu_layout_t *MB_NONNULL lay, mb_paddr_t tbl_pa,
                                 uint8_t level) {
    if (level == 0U) {
        return;
    }
    uint64_t *tbl = (uint64_t *)mb_mem_phys_to_va(tbl_pa);
    for (size_t i = 0U; i < 512U; i++) {
        uint64_t raw = tbl[i];
        if (raw == 0ULL) {
            continue;
        }
        mb_pte_decoded_t d = lay->decode(raw, level);
        if (d.kind == MB_PTE_TABLE) {
            free_user_pt_subtree(lay, d.pa, (uint8_t)(level - 1U));
            mb_frame_free(d.pa, MB_USE_PAGETABLE);
            tbl[i] = 0ULL;
        }
    }
}

mb_errno_t mb_vmspace_create(mb_vmspace_t *MB_NULLABLE *MB_NONNULL out) {
    if (g_vmspace_zone == nullptr || g_shared_page_pa.raw == 0ULL) {
        mb_vm_init();
    }
    mb_vmspace_t *vs = (mb_vmspace_t *)mb_zone_alloc(g_vmspace_zone);
    if (vs == nullptr) {
        return MB_ENOMEM;
    }
    memset(vs, 0, sizeof(*vs));
    mb_ref_init(&vs->refs, 1U);
    mb_sharedlock_init(&vs->lock, "vmspace");
    mb_spin_init_rank(&vs->pt_lock, MB_RANK_KPT);
    mb_map_init(&vs->map, &g_map_ops);

    if (!mb_frame_alloc(MB_USE_PAGETABLE, &vs->root_pa)) {
        mb_zone_free(g_vmspace_zone, vs);
        return MB_ENOMEM;
    }
    uint64_t *root_va = (uint64_t *)mb_mem_phys_to_va(vs->root_pa);
    memset(root_va, 0, 4096U);

#if !defined(__aarch64__)
    /* Mirror upper kernel half (entries 256..511) from kernel root page table. */
    const uint64_t *kroot = (const uint64_t *)mb_mem_phys_to_va(mb_mem_kernel_root());
    memcpy(&root_va[256], &kroot[256], 256U * sizeof(uint64_t));
#endif

    /* Map the immutable shared page (sigcode + vDSO timekeep) RX at MB_SHARED_PAGE_VA. */
    mb_spin_lock(&vs->pt_lock);
    mb_errno_t err =
        mb_pt_map(mb_mem_layout(), mb_mem_pt_ops(), vs->root_pa, (mb_kvaddr_t){ MB_SHARED_PAGE_VA },
                  g_shared_page_pa, 4096ULL, MB_PROT_RX, MB_MEM_NORMAL, true, false);
    mb_spin_unlock(&vs->pt_lock);
    if (mb_is_err(err)) {
        mb_vmspace_release(vs);
        return err;
    }

    *out = vs;
    return MB_OK;
}

void mb_vmspace_retain(mb_vmspace_t *MB_NONNULL vs) {
    mb_ref_acquire(&vs->refs);
}

void mb_vmspace_release(mb_vmspace_t *MB_NONNULL vs) {
    if (!mb_ref_release(&vs->refs)) {
        return;
    }
    mb_map_clear(&vs->map);

    if (vs->root_pa.raw != 0ULL) {
        const mb_mmu_layout_t *lay = mb_mem_layout();
        uint64_t *root = (uint64_t *)mb_mem_phys_to_va(vs->root_pa);
#if defined(__aarch64__)
        size_t user_entries = 512U;
#else
        size_t user_entries = 256U;
#endif
        for (size_t i = 0U; i < user_entries; i++) {
            uint64_t raw = root[i];
            if (raw == 0ULL) {
                continue;
            }
            mb_pte_decoded_t d = lay->decode(raw, lay->top_level);
            if (d.kind == MB_PTE_TABLE) {
                free_user_pt_subtree(lay, d.pa, (uint8_t)(lay->top_level - 1U));
                mb_frame_free(d.pa, MB_USE_PAGETABLE);
                root[i] = 0ULL;
            }
        }
        mb_frame_free(vs->root_pa, MB_USE_PAGETABLE);
        vs->root_pa.raw = 0ULL;
    }
    mb_zone_free(g_vmspace_zone, vs);
}

void mb_vmspace_activate(mb_vmspace_t *MB_NULLABLE vs) {
    if (vs != nullptr) {
        arch_user_table_switch(vs->root_pa.raw);
    } else {
#if defined(__aarch64__)
        arch_user_table_switch(0ULL);
#else
        arch_user_table_switch(mb_mem_kernel_root().raw);
#endif
    }
}

static uint64_t align_up_pg(uint64_t v) {
    return (v + 4095ULL) & ~4095ULL;
}

static void unmap_pt_range(mb_vmspace_t *MB_NONNULL vs, uint64_t va, uint64_t len) {
    if (len == 0ULL) {
        return;
    }
    mb_spin_lock(&vs->pt_lock);
    mb_pt_unmap(mb_mem_layout(), mb_mem_pt_ops(), vs->root_pa, (mb_kvaddr_t){ va }, len);
    mb_spin_unlock(&vs->pt_lock);
    if (mb_ref_load(&vs->refs) <= 1U) {
        arch_tlb_invl_local((mb_kvaddr_t){ va }, (size_t)(len >> 12));
    } else {
        mb_tlb_shootdown((mb_kvaddr_t){ va }, (size_t)(len >> 12));
    }
}

mb_errno_t mb_vmspace_map_aligned(mb_vmspace_t *MB_NONNULL vs, uint64_t hint_va, uint64_t len,
                                  uint64_t align, uint8_t prot, uint8_t max_prot, uint32_t flags,
                                  mb_vm_object_t *MB_NULLABLE obj, uint64_t obj_off,
                                  uint64_t *MB_NONNULL out_va, mb_sleepable_t *MB_NONNULL ctx)
    MB_REQUIRES(ctx) {
    if (len == 0ULL) {
        return MB_EINVAL;
    }
    if (align < 4096ULL) {
        align = 4096ULL;
    }
    uint64_t alen = align_up_pg(len);
    if (alen == 0ULL || alen > (MB_SHARED_PAGE_VA - MB_USER_MIN_VA)) {
        return MB_EINVAL;
    }
    if ((prot & MB_VM_PROT_WRITE) != 0U && (prot & MB_VM_PROT_EXEC) != 0U) {
        return MB_EACCES;
    }

    mb_vm_object_t *created = nullptr;
    if (obj == nullptr) {
        mb_errno_t err = mb_vm_obj_create(alen >> 12, MB_VMOBJ_ANON, &created);
        if (mb_is_err(err)) {
            return err;
        }
        obj = created;
        obj_off = 0ULL;
    } else if ((flags & MB_VM_MAP_SHARED) == 0U) {
        /* Wrap all MAP_PRIVATE file/object mappings in a lazy COW shadow object. */
        mb_errno_t err = mb_vm_obj_create_shadow(obj, obj_off >> 12, alen >> 12, &created);
        if (mb_is_err(err)) {
            return err;
        }
        obj = created;
        obj_off = 0ULL;
    }

    mb_sharedlock_wlock(&vs->lock, ctx);
    uint64_t start = 0ULL;
    mb_errno_t err = MB_OK;

    if ((flags & MB_VM_MAP_FIXED) != 0U) {
        if ((hint_va & 4095ULL) != 0ULL || hint_va < MB_USER_MIN_VA ||
            hint_va + alen > MB_SHARED_PAGE_VA) {
            err = MB_EINVAL;
            goto done;
        }
        start = hint_va;
        err = mb_map_remove_range(&vs->map, start, start + alen, nullptr, nullptr);
        if (mb_is_err(err)) {
            goto done;
        }
        unmap_pt_range(vs, start, alen);
    } else {
        uint64_t search_hint = (hint_va >= MB_USER_MIN_VA && (hint_va & 4095ULL) == 0ULL)
                                   ? hint_va
                                   : 0x0000000100000000ULL;
        if (!mb_map_find_space(&vs->map, MB_USER_MIN_VA, MB_SHARED_PAGE_VA, alen, align,
                               search_hint, &start)) {
            err = MB_ENOMEM;
            goto done;
        }
    }

    mb_map_entry_t tpl = {
        .start = start,
        .end = start + alen,
        .object = obj,
        .offset = obj_off,
        .prot = prot,
        .max_prot = max_prot,
        .inherit = ((flags & MB_VM_MAP_SHARED) != 0U) ? MB_VM_INHERIT_SHARE : MB_VM_INHERIT_COPY,
        .needs_copy = false,
        .is_stack = (flags & MB_VM_MAP_STACK) != 0U,
        .is_shared_page = false,
    };
    err = mb_map_insert(&vs->map, &tpl);
    if (!mb_is_err(err)) {
        *out_va = start;
    }

done:
    mb_sharedlock_wunlock(&vs->lock);
    /* mb_map_insert retained obj on success; release our temporary creation ref. */
    if (created != nullptr) {
        mb_vm_obj_release(created);
    }
    return err;
}

mb_errno_t mb_vmspace_map(mb_vmspace_t *MB_NONNULL vs, uint64_t hint_va, uint64_t len,
                          uint8_t prot, uint8_t max_prot, uint32_t flags,
                          mb_vm_object_t *MB_NULLABLE obj, uint64_t obj_off,
                          uint64_t *MB_NONNULL out_va, mb_sleepable_t *MB_NONNULL ctx)
    MB_REQUIRES(ctx) {
    return mb_vmspace_map_aligned(vs, hint_va, len, 4096ULL, prot, max_prot, flags, obj, obj_off,
                                  out_va, ctx);
}

mb_errno_t mb_vmspace_unmap(mb_vmspace_t *MB_NONNULL vs, uint64_t va, uint64_t len,
                            mb_sleepable_t *MB_NONNULL ctx) MB_REQUIRES(ctx) {
    if (len == 0ULL || (va & 4095ULL) != 0ULL) {
        return MB_EINVAL;
    }
    uint64_t alen = align_up_pg(len);
    if (va < MB_USER_MIN_VA || va + alen > MB_SHARED_PAGE_VA) {
        return MB_EINVAL;
    }
    mb_sharedlock_wlock(&vs->lock, ctx);
    mb_errno_t err = mb_map_remove_range(&vs->map, va, va + alen, nullptr, nullptr);
    if (!mb_is_err(err)) {
        unmap_pt_range(vs, va, alen);
    }
    mb_sharedlock_wunlock(&vs->lock);
    return err;
}

mb_errno_t mb_vmspace_protect(mb_vmspace_t *MB_NONNULL vs, uint64_t va, uint64_t len,
                              uint8_t new_prot, mb_sleepable_t *MB_NONNULL ctx) MB_REQUIRES(ctx) {
    if (len == 0ULL || (va & 4095ULL) != 0ULL) {
        return MB_EINVAL;
    }
    if ((new_prot & MB_VM_PROT_WRITE) != 0U && (new_prot & MB_VM_PROT_EXEC) != 0U) {
        return MB_EACCES;
    }
    uint64_t alen = align_up_pg(len);
    mb_sharedlock_wlock(&vs->lock, ctx);
    mb_errno_t err = mb_map_protect_range(&vs->map, va, va + alen, new_prot);
    if (!mb_is_err(err)) {
        unmap_pt_range(vs, va, alen);
    }
    mb_sharedlock_wunlock(&vs->lock);
    return err;
}

mb_errno_t mb_vmspace_fault(mb_vmspace_t *MB_NONNULL vs, uint64_t fault_va, bool is_write,
                            bool is_exec, mb_sleepable_t *MB_NONNULL ctx) MB_REQUIRES(ctx) {
    if (fault_va < MB_USER_MIN_VA || fault_va >= MB_SHARED_PAGE_VA) {
        return MB_EFAULT;
    }
    uint64_t page_va = fault_va & ~4095ULL;

    mb_sharedlock_rlock(&vs->lock, ctx);
    mb_map_entry_t *e = mb_map_find(&vs->map, page_va);
    if (e == nullptr || e->object == nullptr) {
        mb_sharedlock_runlock(&vs->lock);
        return MB_EFAULT;
    }

    if (is_exec && (e->prot & MB_VM_PROT_EXEC) == 0U) {
        mb_sharedlock_runlock(&vs->lock);
        return MB_EACCES;
    }
    if (is_write && (e->prot & MB_VM_PROT_WRITE) == 0U) {
        mb_sharedlock_runlock(&vs->lock);
        return MB_EACCES;
    }
    if (!is_write && !is_exec && (e->prot & MB_VM_PROT_READ) == 0U) {
        mb_sharedlock_runlock(&vs->lock);
        return MB_EACCES;
    }

    mb_vm_object_t *obj = (mb_vm_object_t *)e->object;
    uint64_t pgoff = (e->offset + (page_va - e->start)) >> 12;
    uint8_t prot = e->prot;
    bool is_shared = (e->inherit == MB_VM_INHERIT_SHARE);
    mb_vm_obj_retain(obj);
    mb_sharedlock_runlock(&vs->lock);

    mb_paddr_t pa = {};
    bool obj_writable = false;
    mb_errno_t err = mb_vm_obj_get_page(obj, pgoff, is_write, is_shared, &pa, &obj_writable, ctx);
    mb_vm_obj_release(obj);
    if (mb_is_err(err)) {
        return err;
    }

    enum mb_prot mmu_prot = MB_PROT_RO;
    if (!vm_prot_to_mmu(prot, obj_writable && (is_write || is_shared), &mmu_prot)) {
        return MB_EACCES;
    }

    mb_spin_lock(&vs->pt_lock);
    bool was_present = false;
    err = mb_pt_map_page_tracked(mb_mem_layout(), mb_mem_pt_ops(), vs->root_pa,
                                 (mb_kvaddr_t){ page_va }, pa, mmu_prot, MB_MEM_NORMAL, true, false,
                                 &was_present);
    mb_spin_unlock(&vs->pt_lock);
    if (mb_is_err(err)) {
        return err;
    }

    if (was_present) {
        if (mb_ref_load(&vs->refs) <= 1U) {
            arch_tlb_invl_local((mb_kvaddr_t){ page_va }, 1U);
        } else {
            mb_tlb_shootdown((mb_kvaddr_t){ page_va }, 1U);
        }
    } else {
        arch_mmu_publish((mb_kvaddr_t){ page_va }, 1U);
    }
    return MB_OK;
}

static bool downgrade_pt_subtree(const mb_mmu_layout_t *MB_NONNULL lay, mb_paddr_t tbl_pa,
                                 uint8_t level, uint64_t tbl_base, uint64_t start, uint64_t end) {
    uint64_t entry_span = 1ULL << (12U + 9U * (uint32_t)level);
    uint64_t *tbl = (uint64_t *)mb_mem_phys_to_va(tbl_pa);
    size_t i0 = (start > tbl_base) ? (size_t)((start - tbl_base) / entry_span) : 0U;
    uint64_t end_off = (end > tbl_base) ? (end - tbl_base) : 0ULL;
    size_t i1 = (size_t)((end_off + entry_span - 1ULL) / entry_span);
    if (i1 > 512U) {
        i1 = 512U;
    }
    bool changed = false;
    for (size_t i = i0; i < i1; i++) {
        uint64_t raw = tbl[i];
        if (raw == 0ULL) {
            continue;
        }
        mb_pte_decoded_t dec = lay->decode(raw, level);
        uint64_t entry_va = tbl_base + (uint64_t)i * entry_span;
        if (dec.kind == MB_PTE_TABLE && level > 0U) {
            if (downgrade_pt_subtree(lay, dec.pa, (uint8_t)(level - 1U), entry_va, start, end)) {
                changed = true;
            }
        } else if (dec.kind == MB_PTE_LEAF && dec.prot == MB_PROT_RW) {
            uint64_t new_pte = 0ULL;
            if (lay->make_leaf(dec.pa, level, MB_PROT_RO, MB_MEM_NORMAL, true, false, &new_pte)) {
                tbl[i] = new_pte;
                changed = true;
            }
        }
    }
    return changed;
}

static void downgrade_range_ro(mb_vmspace_t *MB_NONNULL vs, uint64_t start, uint64_t end) {
    const mb_mmu_layout_t *lay = mb_mem_layout();

    mb_spin_lock(&vs->pt_lock);
    bool changed = downgrade_pt_subtree(lay, vs->root_pa, lay->top_level, 0ULL, start, end);
    mb_spin_unlock(&vs->pt_lock);

    if (changed) {
        if (mb_ref_load(&vs->refs) <= 1U) {
            arch_tlb_invl_local((mb_kvaddr_t){ start }, (size_t)((end - start) >> 12));
        } else {
            mb_tlb_shootdown((mb_kvaddr_t){ start }, (size_t)((end - start) >> 12));
        }
    }
}

mb_errno_t mb_vmspace_fork(mb_vmspace_t *MB_NONNULL parent,
                           mb_vmspace_t *MB_NULLABLE *MB_NONNULL out_child,
                           mb_sleepable_t *MB_NONNULL ctx) MB_REQUIRES(ctx) {
    mb_vmspace_t *child = nullptr;
    mb_errno_t err = mb_vmspace_create(&child);
    if (mb_is_err(err)) {
        return err;
    }

    mb_sharedlock_wlock(&parent->lock, ctx);
    child->brk_base = parent->brk_base;
    child->brk_cur = parent->brk_cur;

    bool any_downgraded = false;
    uint64_t dg_min = UINT64_MAX;
    uint64_t dg_max = 0ULL;

    for (mb_map_node_t *n = mb_map_first(&parent->map); n != nullptr; n = mb_map_next(n)) {
        mb_map_entry_t *e = &n->entry;
        if (e->inherit == MB_VM_INHERIT_NONE) {
            continue;
        }
        mb_vm_object_t *orig = (mb_vm_object_t *)e->object;
        mb_map_entry_t child_e = *e;
        uint64_t region_pages = (e->end - e->start) >> 12;

        if (orig == nullptr) {
            err = mb_map_insert(&child->map, &child_e);
            if (mb_is_err(err)) {
                break;
            }
            continue;
        }

        if (e->inherit == MB_VM_INHERIT_ZERO) {
            mb_vm_object_t *zobj = nullptr;
            err = mb_vm_obj_create(region_pages, MB_VMOBJ_ANON, &zobj);
            if (mb_is_err(err)) {
                break;
            }
            child_e.object = zobj;
            child_e.offset = 0ULL;
            err = mb_map_insert(&child->map, &child_e);
            mb_vm_obj_release(zobj);
            if (mb_is_err(err)) {
                break;
            }
            continue;
        }

        bool is_private = (e->inherit == MB_VM_INHERIT_COPY);
        bool writable_ever = ((e->prot | e->max_prot) & MB_VM_PROT_WRITE) != 0U;

        if (is_private && writable_ever) {
            /* Collapse empty anonymous shadow layers so repeated fork() never builds deep chains. */
            uint64_t base_off_pages = e->offset >> 12;
            mb_vm_object_t *base = orig;
            while (base->kind == MB_VMOBJ_ANON && base->pager == nullptr && base->backing != nullptr) {
                mb_spin_lock(&base->lock);
                bool empty = (base->root == nullptr);
                mb_spin_unlock(&base->lock);
                if (!empty) {
                    break;
                }
                base_off_pages += base->backing_offset;
                base = base->backing;
            }
            /* Untouched pure anonymous object: skip shadow wrapping altogether. */
            if (base->kind == MB_VMOBJ_ANON && base->pager == nullptr && base->backing == nullptr) {
                mb_spin_lock(&base->lock);
                bool empty = (base->root == nullptr);
                mb_spin_unlock(&base->lock);
                if (empty) {
                    mb_vm_object_t *c_empty = nullptr;
                    err = mb_vm_obj_create(region_pages, MB_VMOBJ_ANON, &c_empty);
                    if (mb_is_err(err)) {
                        break;
                    }
                    child_e.object = c_empty;
                    child_e.offset = 0ULL;
                    err = mb_map_insert(&child->map, &child_e);
                    mb_vm_obj_release(c_empty);
                    if (mb_is_err(err)) {
                        break;
                    }
                    continue;
                }
            }

            mb_vm_object_t *p_shadow = nullptr;
            mb_vm_object_t *c_shadow = nullptr;
            err = mb_vm_obj_create_shadow(base, base_off_pages, region_pages, &p_shadow);
            if (mb_is_err(err)) {
                break;
            }
            err = mb_vm_obj_create_shadow(base, base_off_pages, region_pages, &c_shadow);
            if (mb_is_err(err)) {
                mb_vm_obj_release(p_shadow);
                break;
            }

            e->object = p_shadow;
            e->offset = 0ULL;
            mb_vm_obj_release(orig);
            if ((e->prot & MB_VM_PROT_WRITE) != 0U) {
                if (e->start < dg_min) {
                    dg_min = e->start;
                }
                if (e->end > dg_max) {
                    dg_max = e->end;
                }
                any_downgraded = true;
            }

            child_e.object = c_shadow;
            child_e.offset = 0ULL;
            err = mb_map_insert(&child->map, &child_e);
            mb_vm_obj_release(c_shadow);
            if (mb_is_err(err)) {
                break;
            }
        } else {
            /* Read-only or MAP_SHARED: mb_map_insert retains orig automatically. */
            err = mb_map_insert(&child->map, &child_e);
            if (mb_is_err(err)) {
                break;
            }
        }
    }
    if (mb_is_ok(err) && any_downgraded && dg_min < dg_max) {
        downgrade_range_ro(parent, dg_min, dg_max);
    }
    mb_sharedlock_wunlock(&parent->lock);

    if (mb_is_err(err)) {
        mb_vmspace_release(child);
        return err;
    }

    *out_child = child;
    return MB_OK;
}

mb_errno_t mb_vmspace_write(mb_vmspace_t *MB_NONNULL vs, uint64_t va, const void *MB_NONNULL data,
                            size_t len, mb_sleepable_t *MB_NONNULL ctx) MB_REQUIRES(ctx) {
    const uint8_t *src = (const uint8_t *)data;
    size_t done = 0U;
    while (done < len) {
        uint64_t cur_va = va + done;
        mb_sharedlock_rlock(&vs->lock, ctx);
        mb_map_entry_t *e = mb_map_find(&vs->map, cur_va);
        if (e == nullptr || e->object == nullptr) {
            mb_sharedlock_runlock(&vs->lock);
            return MB_EFAULT;
        }
        uint64_t off_in_entry = cur_va - e->start;
        uint64_t avail = e->end - cur_va;
        size_t chunk = (avail < (uint64_t)(len - done)) ? (size_t)avail : (len - done);
        mb_vm_object_t *obj = (mb_vm_object_t *)e->object;
        uint64_t obj_byte_off = e->offset + off_in_entry;
        mb_vm_obj_retain(obj);
        mb_sharedlock_runlock(&vs->lock);

        mb_errno_t err = mb_vm_obj_write(obj, obj_byte_off, src + done, chunk, ctx);
        mb_vm_obj_release(obj);
        if (mb_is_err(err)) {
            return err;
        }
        done += chunk;
    }
    return MB_OK;
}
