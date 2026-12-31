/* SPDX-License-Identifier: BSD-2-Clause */
/* Copyright (c) 2026, James R Kane */
/*
 * Layer 3 Hardware IOMMU Subsystem: Intel VT-d (DMAR), AMD-Vi (IVRS), and
 * ARM SMMUv3 (IORT/FDT) backends with per-device 4-level I/O page tables,
 * IOVA allocation, direction-checked mappings, and synchronous IOTLB
 * invalidation (docs/lld/iommu.md). Zero raw-boundary lines.
 */

#ifndef MB_CORE_IOMMU_H
#define MB_CORE_IOMMU_H

#include <machine/graph.h>
#include <mb/types.h>

enum mb_iommu_backend : uint8_t {
    MB_IOMMU_BACKEND_NONE = 0,
    MB_IOMMU_BACKEND_VTD = 1,
    MB_IOMMU_BACKEND_AMDVI = 2,
    MB_IOMMU_BACKEND_SMMUV3 = 3,
    MB_IOMMU_BACKEND_RISCV = 4,
};

typedef struct {
    enum mb_iommu_backend backend;
    bool enabled;
    uint32_t active_domains;
    uint64_t mapped_pages;
    uint64_t unmapped_pages;
    uint64_t iotlb_flushes;
    uint64_t reg_base;
} mb_iommu_stats_t;

/* Initialize IOMMU hardware from L2 machine graph (DMAR / IVRS / IORT / FDT SMMUv3). */
void mb_iommu_init(const mb_graph_t *MB_NONNULL g);

/* True when a hardware IOMMU backend is active and translating DMA. */
bool mb_iommu_active(void);

/* Attach a PCI BDF to a dedicated IOMMU domain (or return 0 if no IOMMU). */
[[nodiscard]] mb_errno_t mb_iommu_attach_pci(uint8_t bus, uint8_t dev, uint8_t func,
                                             uint16_t *MB_NONNULL out_domain_id);

/* Detach/isolate a PCI BDF (clears context/DTE/STE and flushes IOTLB). */
void mb_iommu_detach_pci(uint8_t bus, uint8_t dev, uint8_t func);

/* Map physically contiguous frames [pa, pa + npages*4096) into domain's IOVA space. */
[[nodiscard]] mb_errno_t mb_iommu_map_pages(uint16_t domain_id, mb_paddr_t pa, size_t npages,
                                            bool allow_read, bool allow_write,
                                            uint64_t *MB_NONNULL out_iova);

/* Unmap IOVA range and issue synchronous IOTLB invalidation BEFORE returning. */
void mb_iommu_unmap_pages(uint16_t domain_id, uint64_t iova, size_t npages);

/* Query telemetry for hw.iommu.* sysctls. */
void mb_iommu_get_stats(mb_iommu_stats_t *MB_NONNULL out);

#endif /* MB_CORE_IOMMU_H */
