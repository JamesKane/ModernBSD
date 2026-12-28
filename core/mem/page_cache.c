/* SPDX-License-Identifier: BSD-2-Clause */
/* Copyright (c) 2026, James R Kane */
/*
 * Layer 3 Unified Page Cache (read-ahead, write-back, fsync, sticky errors)
 * and memory-pressure shrinker registry (docs/lld/page-cache.md).
 * Zero raw-boundary lines.
 */

#include <core/page_cache.h>
#include <mb/sync.h>

constexpr size_t MB_MAX_SHRINKERS = 16U;
constexpr uint64_t MB_READAHEAD_PAGES = 3U;

static mb_spinlock_t g_shrink_lock = MB_SPINLOCK_INIT_RANK(MB_RANK_OBJECT);
static mb_shrinker_t g_shrinkers[MB_MAX_SHRINKERS] MB_GUARDED_BY(g_shrink_lock);
static size_t g_shrinker_count MB_GUARDED_BY(g_shrink_lock) = 0U;

mb_errno_t mb_pcache_read(mb_vm_object_t *MB_NONNULL obj, uint64_t byte_off, void *MB_NONNULL dst,
                          size_t len, mb_sleepable_t *MB_NONNULL ctx) MB_REQUIRES(ctx) {
    if (len == 0U) {
        return MB_OK;
    }
    mb_errno_t err = mb_vm_obj_read(obj, byte_off, dst, len, ctx);
    if (mb_is_err(err)) {
        return err;
    }

    /* Sequential read-ahead: if pager-backed and advancing sequentially, prefetch ahead. */
    if (obj->pager != nullptr) {
        uint64_t first_pg = byte_off >> 12;
        uint64_t last_pg = (byte_off + len - 1U) >> 12;
        bool seq = false;
        uint64_t max_pg = 0ULL;
        mb_spin_lock(&obj->lock);
        max_pg = obj->pages;
        if (obj->last_read_pgoff != UINT64_MAX && first_pg == obj->last_read_pgoff + 1ULL) {
            seq = true;
        }
        obj->last_read_pgoff = last_pg;
        mb_spin_unlock(&obj->lock);

        if (seq && mb_frame_free_count() > 256ULL) {
            for (uint64_t k = 1ULL; k <= MB_READAHEAD_PAGES; k++) {
                uint64_t ra_pg = last_pg + k;
                if (ra_pg >= max_pg) {
                    break;
                }
                mb_paddr_t dummy_pa = {};
                bool dummy_w = false;
                if (mb_is_err(mb_vm_obj_get_page(obj, ra_pg, false, false, &dummy_pa, &dummy_w,
                                                 ctx))) {
                    break;
                }
            }
        }
    }
    return MB_OK;
}

mb_errno_t mb_pcache_write(mb_vm_object_t *MB_NONNULL obj, uint64_t byte_off,
                           const void *MB_NONNULL src, size_t len, mb_sleepable_t *MB_NONNULL ctx)
    MB_REQUIRES(ctx) {
    return mb_vm_obj_write(obj, byte_off, src, len, ctx);
}

mb_errno_t mb_pcache_sync(mb_vm_object_t *MB_NONNULL obj, uint64_t start_pg, uint64_t end_pg,
                          mb_sleepable_t *MB_NONNULL ctx) MB_REQUIRES(ctx) {
    return mb_vm_obj_sync(obj, start_pg, end_pg, ctx);
}

mb_errno_t mb_pcache_take_error(mb_vm_object_t *MB_NONNULL obj) {
    return mb_vm_obj_take_error(obj);
}

void mb_pcache_invalidate(mb_vm_object_t *MB_NONNULL obj, uint64_t from_pgoff) {
    mb_vm_obj_invalidate(obj, from_pgoff);
}

size_t mb_pcache_reclaim_clean(mb_vm_object_t *MB_NONNULL obj, size_t target_pages) {
    return mb_vm_obj_reclaim_clean(obj, target_pages);
}

void mb_shrinker_register(const mb_shrinker_t *MB_NONNULL shrinker) MB_REQUIRES(!&g_shrink_lock) {
    mb_spin_lock(&g_shrink_lock);
    if (g_shrinker_count < MB_MAX_SHRINKERS) {
        g_shrinkers[g_shrinker_count++] = *shrinker;
    }
    mb_spin_unlock(&g_shrink_lock);
}

size_t mb_page_daemon_reclaim(size_t target_pages) MB_REQUIRES(!&g_shrink_lock) {
    mb_shrinker_t local[MB_MAX_SHRINKERS];
    mb_spin_lock(&g_shrink_lock);
    size_t count = g_shrinker_count;
    for (size_t i = 0U; i < count; i++) {
        local[i] = g_shrinkers[i];
    }
    mb_spin_unlock(&g_shrink_lock);

    size_t total = 0U;
    for (size_t i = 0U; i < count && total < target_pages; i++) {
        total += local[i].shrink(local[i].ctx, target_pages - total);
    }
    return total;
}
