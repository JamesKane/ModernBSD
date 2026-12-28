# LLD: Hardware IOMMU & DMA Isolation (`iommu`)

*Status: Accepted (2026-12-28). Milestone: M6 (First metal).*

## 1. Purpose and Scope

Implement the L3 IOMMU core (`core/include/core/iommu.h`, `core/mem/iommu.c`) and three hardware backends — **Intel VT-d** (`DMAR`), **AMD-Vi** (`IVRS`), and **ARM SMMUv3** (`IORT`/FDT) — wired transparently into L3 `mb_dma_alloc_coherent` / `mb_dma_map_buffer` (`core/mem/dma.c`) so zero-raw L4 drivers gain full hardware DMA isolation without changing a single line of driver code.

## 2. Architecture & Tagged State

```c
enum mb_iommu_backend : uint8_t {
    MB_IOMMU_NONE = 0,
    MB_IOMMU_INTEL_VTD,
    MB_IOMMU_AMD_VI,
    MB_IOMMU_ARM_SMMUV3,
};

typedef struct mb_iommu_domain {
    uint16_t domain_id;
    mb_paddr_t pt_root_pa;     /* 4-level I/O page table root */
    uint64_t next_iova;        /* per-domain IOVA allocator cursor */
    uint64_t mapped_pages;
    uint64_t unmapped_pages;
    uint64_t iotlb_flushes;
    bool active;
} mb_iommu_domain_t;
```

### Hardware Backends

1. **Intel VT-d (`MB_IOMMU_INTEL_VTD`)**:
   - Discovered from ACPI `DMAR` DRHD units in L2 `mb_graph_t`.
   - Programs 4 KiB Root Table -> Context Table per PCI `(bus, dev, func)` pointing to a 4-level Second-Level Page Table (SLPT, 48-bit AGAW, `R|W` permissions, 4 KiB pages).
   - Executes `GCMD.SRTP`, `CCTRL` global context-cache invalidation, `IOTLB` invalidation (register-based + queued invalidation ready), `GCMD.TE` translation enable, and sets up Interrupt Remapping Table (`IRTA`) when `ECAP.IR` is supported.
2. **AMD-Vi (`MB_IOMMU_AMD_VI`)**:
   - Discovered from ACPI `IVRS` IVHD blocks in L2 `mb_graph_t`.
   - Programs Device Table Base (`DTE` per PCI BDF with `V|TV|IR|IW|Mode=4`), Command Buffer + Event Log rings in coherent memory, issues `INVALIDATE_DEVTAB_ENTRY` and `INVALIDATE_IOMMU_PAGES` commands, and enables `Control.IommuEn`.
3. **ARM SMMUv3 (`MB_IOMMU_ARM_SMMUV3`)**:
   - Discovered from ACPI `IORT` or FDT `arm,smmu-v3` in L2 `mb_graph_t`.
   - Programs Linear Stream Table (`STRTAB_BASE`, STE per PCI/platform `StreamID`), Stage-1 Context Descriptor (`CD`, 48-bit TTBR0, 4 KiB granule), `CMDQ` + `EVENTQ`, issues `CMD_CFGI_STE`, `CMD_TLBI_NH_ALL`, and `CMD_SYNC`, and enables `CR0.SMMUEN | CR0.CMDQEN | CR0.EVENTQEN`.

## 3. DMA Integration & Lease Teardown

- `mb_memview_for_pci(uint8_t bus, uint8_t dev, uint8_t func)` queries `mb_iommu_attach_pci(bus, dev, func, &domain_id)`. When an IOMMU backend is active, `view.has_iommu = true` and `view.iommu_domain = domain_id`.
- `mb_dma_alloc_coherent` / `mb_dma_map_buffer`:
  - Allocates an aligned IOVA range `[iova, iova + pages*4096)` from the device's `mb_iommu_domain_t` (starting at `0x10000000ULL`, never mapping IOVA 0 to trap wild null-pointer DMA!).
  - Maps each physical frame into the domain's 4-level I/O page table with direction-restricted permissions (`MB_DMA_TO_DEVICE` = Read-only, `MB_DMA_FROM_DEVICE` = Write-only, `MB_DMA_BIDIRECTIONAL` = Read+Write).
  - Returns `map->bus_addr = iova` to the driver.
- `mb_dma_free_coherent` / `mb_dma_unmap_buffer`:
  - Clears PTEs, issues synchronous IOTLB invalidation (`mb_iommu_flush_iotlb`) BEFORE returning physical frames to the buddy allocator (or quarantining on unisolated detach).
- On Step 5 of `mb_lease_end` (`mb_pci_isolate_dev`), the device's context/STE/DTE entry is cleared and flushed so a rogue device can never touch RAM after unbind.

## 4. Lock Order

- `MB_RANK_IOMMU = 48` (strictly below `MB_RANK_FRAMES = 50`, above `MB_RANK_ZONE = 40` and all L4 driver locks).
- Hardware MMIO access uses `mb_live_regs_t` granted through an L3 root lease (zero raw-boundary lines in `core/mem/iommu.c`!).

## 5. Verification Plan

- Host unit tests & `check/` concurrency model (`model_iommu_iova_race` with planted bug missing IOTLB invalidation before frame free).
- `tests/fuzz_m6.c`: fuzzes ACPI `DMAR`/`IVRS`/`IORT` parsers.
- Live QEMU verification:
  - `amd64` with `-device intel-iommu,intremap=on` (VT-d active for NVMe, `e1000e`, `xhci`, `sdhci`).
  - `amd64` secondary boot with `-device amd-iommu` (AMD-Vi active).
  - `arm64` with `-machine virt,iommu=smmuv3` (SMMUv3 active for NVMe, `e1000e`, `xhci`, `sdhci`).
  - `hw.iommu.backend`, `hw.iommu.domains`, `hw.iommu.mapped_pages`, `hw.iommu.iotlb_flushes` sysctls verified non-zero!

## 6. Explicit Non-Goals

- Shared Virtual Addressing (SVA / PASID / PRI) for GPU/NPU compute queues (deferred to Track G2/M8).
