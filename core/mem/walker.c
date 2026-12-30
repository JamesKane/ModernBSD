/* SPDX-License-Identifier: BSD-2-Clause */
/* Copyright (c) 2026, James R Kane */
/*
 * Generic page-table walker over mb_mmu_layout_t (works identically on amd64,
 * arm64, riscv64 Sv39, and host unit tests). Zero raw-boundary lines.
 */

#include <core/mem.h>
#include <mb/mem.h>

static uint32_t level_index(uint64_t va, uint8_t level) {
    return (uint32_t)((va >> (12U + 9U * (uint32_t)level)) & 0x1ffULL);
}

static uint64_t level_size(uint8_t level) {
    return 1ULL << (12U + 9U * (uint32_t)level);
}

static uint8_t choose_leaf_level(const mb_mmu_layout_t *MB_NONNULL lay, uint64_t va, uint64_t pa,
                                 uint64_t rem) {
    if (lay->allow_1g_leaf && rem >= level_size(2U) && (va & (level_size(2U) - 1ULL)) == 0ULL &&
        (pa & (level_size(2U) - 1ULL)) == 0ULL) {
        return 2U;
    }
    if (rem >= level_size(1U) && (va & (level_size(1U) - 1ULL)) == 0ULL &&
        (pa & (level_size(1U) - 1ULL)) == 0ULL) {
        return 1U;
    }
    return 0U;
}

static mb_errno_t map_one_leaf(const mb_mmu_layout_t *MB_NONNULL lay,
                               const mb_pt_ops_t *MB_NONNULL ops, mb_paddr_t root_pa, uint64_t va,
                               uint64_t pa, uint8_t target_level, enum mb_prot prot,
                               enum mb_memtype memtype, bool user, bool global,
                               bool *MB_NULLABLE out_was_present) {
    uint64_t leaf_pte = 0ULL;
    if (!lay->make_leaf((mb_paddr_t){ pa }, target_level, prot, memtype, user, global, &leaf_pte)) {
        return MB_EINVAL;
    }

    mb_paddr_t cur_pa = root_pa;
    for (int lvl = (int)lay->top_level; lvl > (int)target_level; lvl--) {
        uint64_t *tbl = ops->table_va(ops->ctx, cur_pa);
        uint32_t idx = level_index(va, (uint8_t)lvl);
        mb_pte_decoded_t d = lay->decode(tbl[idx], (uint8_t)lvl);
        if (d.kind == MB_PTE_NONE) {
            mb_paddr_t child_pa = {};
            if (!ops->alloc_table(ops->ctx, &child_pa)) {
                return MB_ENOMEM;
            }
            uint64_t *child_va = ops->table_va(ops->ctx, child_pa);
            memset(child_va, 0, 4096U);
            tbl[idx] = lay->make_table(child_pa);
            cur_pa = child_pa;
        } else if (d.kind == MB_PTE_TABLE) {
            cur_pa = d.pa;
        } else {
            return MB_EEXIST;
        }
    }

    uint64_t *leaf_tbl = ops->table_va(ops->ctx, cur_pa);
    uint32_t lidx = level_index(va, target_level);
    if (out_was_present != nullptr) {
        mb_pte_decoded_t old = lay->decode(leaf_tbl[lidx], target_level);
        *out_was_present = (old.kind == MB_PTE_LEAF);
    }
    leaf_tbl[lidx] = leaf_pte;
    return MB_OK;
}

mb_errno_t mb_pt_map_page_tracked(const mb_mmu_layout_t *MB_NONNULL lay,
                                  const mb_pt_ops_t *MB_NONNULL ops, mb_paddr_t root_pa,
                                  mb_kvaddr_t va, mb_paddr_t pa, enum mb_prot prot,
                                  enum mb_memtype memtype, bool user, bool global,
                                  bool *MB_NULLABLE out_was_present) {
    if ((va.raw & 4095ULL) != 0ULL || (pa.raw & 4095ULL) != 0ULL) {
        return MB_EINVAL;
    }
    return map_one_leaf(lay, ops, root_pa, va.raw, pa.raw, 0U, prot, memtype, user, global,
                        out_was_present);
}

mb_errno_t mb_pt_map(const mb_mmu_layout_t *MB_NONNULL lay, const mb_pt_ops_t *MB_NONNULL ops,
                     mb_paddr_t root_pa, mb_kvaddr_t va, mb_paddr_t pa, uint64_t size,
                     enum mb_prot prot, enum mb_memtype memtype, bool user, bool global) {
    if (size == 0ULL || (va.raw & 4095ULL) != 0ULL || (pa.raw & 4095ULL) != 0ULL ||
        (size & 4095ULL) != 0ULL) {
        return MB_EINVAL;
    }

    uint64_t cur_va = va.raw;
    uint64_t cur_pa = pa.raw;
    uint64_t rem = size;
    while (rem > 0ULL) {
        uint8_t lvl = choose_leaf_level(lay, cur_va, cur_pa, rem);
        mb_errno_t err = map_one_leaf(lay, ops, root_pa, cur_va, cur_pa, lvl, prot, memtype, user,
                                      global, nullptr);
        if (mb_is_err(err)) {
            return err;
        }
        uint64_t step = level_size(lvl);
        cur_va += step;
        cur_pa += step;
        rem -= step;
    }
    return MB_OK;
}

void mb_pt_unmap(const mb_mmu_layout_t *MB_NONNULL lay, const mb_pt_ops_t *MB_NONNULL ops,
                 mb_paddr_t root_pa, mb_kvaddr_t va, uint64_t size) {
    if (size == 0ULL || (va.raw & 4095ULL) != 0ULL || (size & 4095ULL) != 0ULL) {
        return;
    }
    uint64_t cur_va = va.raw;
    uint64_t rem = size;
    while (rem > 0ULL) {
        mb_paddr_t cur_pa = root_pa;
        uint64_t step = 4096ULL;
        for (int lvl = (int)lay->top_level; lvl >= 0; lvl--) {
            uint64_t *tbl = ops->table_va(ops->ctx, cur_pa);
            uint32_t idx = level_index(cur_va, (uint8_t)lvl);
            mb_pte_decoded_t d = lay->decode(tbl[idx], (uint8_t)lvl);
            if (d.kind == MB_PTE_NONE) {
                step = level_size((uint8_t)lvl);
                if (step > rem) {
                    step = rem;
                }
                break;
            }
            if (d.kind == MB_PTE_LEAF) {
                tbl[idx] = 0ULL;
                step = level_size((uint8_t)lvl);
                if (step > rem) {
                    step = rem;
                }
                break;
            }
            cur_pa = d.pa;
        }
        cur_va += step;
        rem -= step;
    }
}

bool mb_pt_lookup(const mb_mmu_layout_t *MB_NONNULL lay, const mb_pt_ops_t *MB_NONNULL ops,
                  mb_paddr_t root_pa, mb_kvaddr_t va, mb_pte_decoded_t *MB_NONNULL out_dec,
                  uint8_t *MB_NULLABLE out_level) {
    mb_paddr_t cur_pa = root_pa;
    for (int lvl = (int)lay->top_level; lvl >= 0; lvl--) {
        uint64_t *tbl = ops->table_va(ops->ctx, cur_pa);
        uint32_t idx = level_index(va.raw, (uint8_t)lvl);
        mb_pte_decoded_t d = lay->decode(tbl[idx], (uint8_t)lvl);
        if (d.kind == MB_PTE_NONE) {
            return false;
        }
        if (d.kind == MB_PTE_LEAF) {
            uint64_t offset_mask = level_size((uint8_t)lvl) - 1ULL;
            d.pa.raw |= (va.raw & offset_mask);
            *out_dec = d;
            if (out_level != nullptr) {
                *out_level = (uint8_t)lvl;
            }
            return true;
        }
        cur_pa = d.pa;
    }
    return false;
}
