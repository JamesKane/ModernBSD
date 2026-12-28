/* SPDX-License-Identifier: BSD-2-Clause */
/* Copyright (c) 2026, James R Kane */
/*
 * Layer 3 Device Memory & DMA implementation: coherent ring allocation,
 * contiguous bounce-buffer mapping, frame lending/quarantine, and automatic
 * lease Step 6 settle (docs/lld/device-memory.md). Zero raw-boundary lines.
 */

#include <core/dma.h>
#include <mb/mem.h>
#include <stdatomic.h>

static uint32_t bytes_to_order(size_t bytes) {
    size_t pages = (bytes + 4095U) / 4096U;
    uint32_t order = 0U;
    while ((1ULL << order) < pages && order < MB_BUDDY_MAX_ORDER) {
        order++;
    }
    return order;
}

static void dma_lease_settle_cb(void *MB_NULLABLE ctx, bool isolated) {
    mb_dma_map_t *map = (mb_dma_map_t *)ctx;
    if (map == nullptr || !map->active) {
        return;
    }
    mb_paddr_t pa = map->phys_addr;
    uint32_t order = map->order;
    map->active = false;
    map->lease_grant_id = MB_GRANT_ID_NONE;
    map->cpu_va = nullptr;
    mb_frame_return_lent(pa, order, isolated);
}

void mb_dma_sync(const mb_dma_map_t *MB_NONNULL map, enum mb_dma_dir dir) {
    (void)map;
    (void)dir;
    atomic_thread_fence(memory_order_seq_cst);
}

mb_errno_t mb_dma_alloc_coherent(mb_lease_t *MB_NONNULL lease, const mb_memview_t *MB_NONNULL view,
                                 size_t size, mb_dma_map_t *MB_NONNULL out_map) {
    memset(out_map, 0, sizeof(*out_map));
    out_map->lease_grant_id = MB_GRANT_ID_NONE;
    if (size == 0U || size > (4096U << MB_BUDDY_MAX_ORDER)) {
        return MB_EINVAL;
    }
    uint32_t order = bytes_to_order(size);
    mb_paddr_t pa = {};
    if (!mb_frame_alloc_lent(order, &pa)) {
        return MB_ENOMEM;
    }
    uint64_t bus_end = pa.raw + view->bus_offset + ((uint64_t)4096U << order) - 1ULL;
    if (bus_end > view->max_addr) {
        mb_frame_return_lent(pa, order, true);
        return MB_ENOMEM;
    }

    void *va = mb_mem_phys_to_va(pa);
    memset(va, 0, (size_t)4096U << order);

    out_map->phys_addr = pa;
    out_map->bus_addr.raw = pa.raw + view->bus_offset;
    out_map->cpu_va = va;
    out_map->caller_va = va;
    out_map->len = size;
    out_map->order = order;
    out_map->dir = MB_DMA_BIDIRECTIONAL;
    out_map->bounced = false;
    out_map->active = true;

    uint32_t lid = MB_GRANT_ID_NONE;
    mb_errno_t err = mb_lease_track_dma(lease, "dma-coherent", dma_lease_settle_cb, out_map, &lid);
    if (mb_is_err(err)) {
        out_map->active = false;
        mb_frame_return_lent(pa, order, true);
        return err;
    }
    out_map->lease_grant_id = lid;
    mb_dma_sync(out_map, MB_DMA_BIDIRECTIONAL);
    return MB_OK;
}

void mb_dma_free_coherent(mb_lease_t *MB_NONNULL lease, mb_dma_map_t *MB_NONNULL map,
                          bool isolated) {
    if (!map->active) {
        return;
    }
    uint32_t lid = map->lease_grant_id;
    mb_paddr_t pa = map->phys_addr;
    uint32_t order = map->order;
    map->active = false;
    map->lease_grant_id = MB_GRANT_ID_NONE;
    map->cpu_va = nullptr;
    mb_lease_untrack_dma(lease, lid);
    mb_frame_return_lent(pa, order, isolated);
}

mb_errno_t mb_dma_map_buffer(mb_lease_t *MB_NONNULL lease, const mb_memview_t *MB_NONNULL view,
                             void *MB_NONNULL cpu_va, size_t len, enum mb_dma_dir dir,
                             mb_dma_map_t *MB_NONNULL out_map) {
    memset(out_map, 0, sizeof(*out_map));
    out_map->lease_grant_id = MB_GRANT_ID_NONE;
    if (len == 0U || len > (4096U << MB_BUDDY_MAX_ORDER)) {
        return MB_EINVAL;
    }
    /*
     * Without an IOMMU, bounce through physically contiguous MB_FRAME_LENT
     * frames so hardware never has DMA access to caller memory or arbitrary
     * multi-page kernel buffers (docs/lld/device-memory.md).
     */
    uint32_t order = bytes_to_order(len);
    mb_paddr_t pa = {};
    if (!mb_frame_alloc_lent(order, &pa)) {
        return MB_ENOMEM;
    }
    uint64_t bus_end = pa.raw + view->bus_offset + len - 1ULL;
    if (bus_end > view->max_addr) {
        mb_frame_return_lent(pa, order, true);
        return MB_ENOMEM;
    }

    void *bounce_va = mb_mem_phys_to_va(pa);
    if (dir == MB_DMA_TO_DEVICE || dir == MB_DMA_BIDIRECTIONAL) {
        memcpy(bounce_va, cpu_va, len);
    } else {
        memset(bounce_va, 0, len);
    }

    out_map->phys_addr = pa;
    out_map->bus_addr.raw = pa.raw + view->bus_offset;
    out_map->cpu_va = bounce_va;
    out_map->caller_va = cpu_va;
    out_map->len = len;
    out_map->order = order;
    out_map->dir = dir;
    out_map->bounced = true;
    out_map->active = true;

    uint32_t lid = MB_GRANT_ID_NONE;
    mb_errno_t err = mb_lease_track_dma(lease, "dma-bounce", dma_lease_settle_cb, out_map, &lid);
    if (mb_is_err(err)) {
        out_map->active = false;
        mb_frame_return_lent(pa, order, true);
        return err;
    }
    out_map->lease_grant_id = lid;
    mb_dma_sync(out_map, dir);
    return MB_OK;
}

void mb_dma_unmap_buffer(mb_lease_t *MB_NONNULL lease, mb_dma_map_t *MB_NONNULL map,
                         bool isolated) {
    if (!map->active) {
        return;
    }
    mb_dma_sync(map, map->dir);
    if (map->bounced && isolated && map->caller_va != nullptr && map->cpu_va != nullptr &&
        (map->dir == MB_DMA_FROM_DEVICE || map->dir == MB_DMA_BIDIRECTIONAL)) {
        memcpy(map->caller_va, map->cpu_va, map->len);
    }
    uint32_t lid = map->lease_grant_id;
    mb_paddr_t pa = map->phys_addr;
    uint32_t order = map->order;
    map->active = false;
    map->lease_grant_id = MB_GRANT_ID_NONE;
    map->cpu_va = nullptr;
    map->caller_va = nullptr;
    mb_lease_untrack_dma(lease, lid);
    mb_frame_return_lent(pa, order, isolated);
}
