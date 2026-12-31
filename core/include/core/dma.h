/* SPDX-License-Identifier: BSD-2-Clause */
/* Copyright (c) 2026, James R Kane */
/*
 * Layer 3 Device Memory & DMA views: mb_memview_t, mb_dma_map_t, coherent ring
 * allocation, cache-line-aligned low-RAM bounce buffering, non-coherent cache
 * maintenance (Zicbom / ARM64 DC), quarantine ceiling, and lease-bound Step 6
 * settling (docs/lld/device-memory.md, docs/lld/devices-without-iommu.md).
 * Zero raw-boundary lines.
 */

#ifndef MB_CORE_DMA_H
#define MB_CORE_DMA_H

#include <core/lease.h>
#include <core/mem.h>
#include <lib/dma_safety.h>
#include <machine/graph.h>
#include <mb/types.h>

enum mb_dma_dir : uint8_t {
    MB_DMA_TO_DEVICE = 0,
    MB_DMA_FROM_DEVICE = 1,
    MB_DMA_BIDIRECTIONAL = 2,
};

typedef struct {
    uint64_t bus_offset;
    uint64_t max_addr;
    uint32_t cache_line_bytes;
    enum mb_dma_iso_mode iso_mode;
    bool cache_coherent;
    bool has_iommu;
    uint16_t iommu_domain;
} mb_memview_t;

typedef struct {
    mb_paddr_t phys_addr;
    mb_baddr_t bus_addr;
    void *MB_NULLABLE cpu_va;
    void *MB_NULLABLE caller_va;
    size_t len;
    size_t aligned_len;
    uint32_t order;
    uint32_t cache_line_bytes;
    uint16_t iommu_domain;
    enum mb_dma_dir dir;
    enum mb_dma_iso_mode iso_mode;
    bool cache_coherent;
    bool bounced;
    bool active;
    uint32_t lease_grant_id;
} mb_dma_map_t;

typedef struct {
    bool bus_noncoherent;
    bool zicbom_enabled;
    uint32_t cache_line_bytes;
    uint32_t non_iommu_devices;
    uint64_t bounce_allocs;
    uint64_t bounce_bytes;
    uint64_t cache_ops;
    uint64_t quarantined_frames;
    uint64_t quarantine_events;
    uint64_t max_quarantined_frames;
    uint64_t rejected_allocs;
    uint64_t low_4g_free_frames;
    bool ceiling_tripped;
} mb_dma_stats_t;

/* Default 64-bit coherent memory view (or IOMMU-isolated view when attached). */
static inline mb_memview_t mb_memview_coherent64(void) {
    return (mb_memview_t){
        .bus_offset = 0ULL,
        .max_addr = UINT64_MAX,
        .cache_line_bytes = 64U,
        .iso_mode = MB_DMA_ISO_BOUNCE_RESET,
        .cache_coherent = true,
        .has_iommu = false,
        .iommu_domain = 0U,
    };
}

/* Initialize M9 non-IOMMU DMA policy, quarantine ledger, and hw.dma.* sysctls. */
void mb_dma_init(const mb_graph_t *MB_NONNULL g);

mb_memview_t mb_memview_for_pci(uint8_t bus, uint8_t dev, uint8_t func);
mb_memview_t mb_memview_for_block(const mb_graph_t *MB_NONNULL g, const mb_block_t *MB_NONNULL blk);

[[nodiscard]] mb_errno_t mb_dma_alloc_coherent(mb_lease_t *MB_NONNULL lease,
                                               const mb_memview_t *MB_NONNULL view, size_t size,
                                               mb_dma_map_t *MB_NONNULL out_map);
void mb_dma_free_coherent(mb_lease_t *MB_NONNULL lease, mb_dma_map_t *MB_NONNULL map,
                          bool isolated);

[[nodiscard]] mb_errno_t mb_dma_map_buffer(mb_lease_t *MB_NONNULL lease,
                                           const mb_memview_t *MB_NONNULL view,
                                           void *MB_NONNULL cpu_va, size_t len, enum mb_dma_dir dir,
                                           mb_dma_map_t *MB_NONNULL out_map);
void mb_dma_unmap_buffer(mb_lease_t *MB_NONNULL lease, mb_dma_map_t *MB_NONNULL map,
                         bool isolated);
void mb_dma_sync(const mb_dma_map_t *MB_NONNULL map, enum mb_dma_dir dir);
void mb_dma_sync_stage(const mb_dma_map_t *MB_NONNULL map, enum mb_dma_dir dir, bool is_pre_dma);
void mb_dma_get_stats(mb_dma_stats_t *MB_NONNULL out);

#endif /* MB_CORE_DMA_H */
