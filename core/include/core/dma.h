/* SPDX-License-Identifier: BSD-2-Clause */
/* Copyright (c) 2026, James R Kane */
/*
 * Layer 3 Device Memory & DMA views: mb_memview_t, mb_dma_map_t, coherent ring
 * allocation, automatic bounce buffering, cache sync, and lease-bound frame
 * lending/quarantine (docs/lld/device-memory.md). Zero raw-boundary lines.
 */

#ifndef MB_CORE_DMA_H
#define MB_CORE_DMA_H

#include <core/lease.h>
#include <core/mem.h>
#include <mb/types.h>

enum mb_dma_dir : uint8_t {
    MB_DMA_TO_DEVICE = 0,
    MB_DMA_FROM_DEVICE = 1,
    MB_DMA_BIDIRECTIONAL = 2,
};

typedef struct {
    uint64_t bus_offset;
    uint64_t max_addr;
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
    uint32_t order;
    uint16_t iommu_domain;
    enum mb_dma_dir dir;
    bool bounced;
    bool active;
    uint32_t lease_grant_id;
} mb_dma_map_t;

/* Default 64-bit coherent memory view (or IOMMU-isolated view when attached). */
static inline mb_memview_t mb_memview_coherent64(void) {
    return (mb_memview_t){
        .bus_offset = 0ULL,
        .max_addr = UINT64_MAX,
        .cache_coherent = true,
        .has_iommu = false,
        .iommu_domain = 0U,
    };
}

mb_memview_t mb_memview_for_pci(uint8_t bus, uint8_t dev, uint8_t func);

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

#endif /* MB_CORE_DMA_H */
