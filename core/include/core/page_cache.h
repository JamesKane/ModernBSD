/* SPDX-License-Identifier: BSD-2-Clause */
/* Copyright (c) 2026, James R Kane */
/*
 * Layer 3 Unified Page Cache & Shrinker Registry (docs/lld/page-cache.md).
 * Zero raw-boundary lines.
 */

#ifndef MB_CORE_PAGE_CACHE_H
#define MB_CORE_PAGE_CACHE_H

#include <core/vm.h>

typedef struct {
    const char *MB_NONNULL name;
    size_t (*MB_NONNULL shrink)(void *MB_NULLABLE ctx, size_t target_pages);
    void *MB_NULLABLE ctx;
} mb_shrinker_t;

[[nodiscard]] mb_errno_t mb_pcache_read(mb_vm_object_t *MB_NONNULL obj, uint64_t byte_off,
                                        void *MB_NONNULL dst, size_t len,
                                        mb_sleepable_t *MB_NONNULL ctx) MB_REQUIRES(ctx);
[[nodiscard]] mb_errno_t mb_pcache_write(mb_vm_object_t *MB_NONNULL obj, uint64_t byte_off,
                                         const void *MB_NONNULL src, size_t len,
                                         mb_sleepable_t *MB_NONNULL ctx) MB_REQUIRES(ctx);
[[nodiscard]] mb_errno_t mb_pcache_sync(mb_vm_object_t *MB_NONNULL obj, uint64_t start_pg,
                                        uint64_t end_pg, mb_sleepable_t *MB_NONNULL ctx)
    MB_REQUIRES(ctx);
mb_errno_t mb_pcache_take_error(mb_vm_object_t *MB_NONNULL obj);
void mb_pcache_invalidate(mb_vm_object_t *MB_NONNULL obj, uint64_t from_pgoff);
size_t mb_pcache_reclaim_clean(mb_vm_object_t *MB_NONNULL obj, size_t target_pages);

void mb_shrinker_register(const mb_shrinker_t *MB_NONNULL shrinker);
size_t mb_page_daemon_reclaim(size_t target_pages);

#endif /* MB_CORE_PAGE_CACHE_H */
