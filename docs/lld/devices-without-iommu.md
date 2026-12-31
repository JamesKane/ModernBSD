# LLD: Devices Without an IOMMU (`devices-without-iommu`)

*Status: Accepted (2026-12-31). Milestone: M9 (RISC-V metal — Orange Pi RV2 / SpacemiT K1 & Banana Pi BPI-SM10 / SpacemiT K3).*
*High-level designs: [02 Ports and boot](../design/02-arch-boot.md), [05 Execution](../design/05-execution.md), [06 Memory](../design/06-memory.md), [07 Leases and lifetimes](../design/07-lifetimes.md), [08 Drivers](../design/08-drivers.md).*

## 1. Purpose and Scope

Physical RISC-V SoCs such as **Orange Pi RV2 (SpacemiT K1)** have **no hardware IOMMU** and a **non-coherent DMA bus** (`dma-noncoherent`), with several on-chip DMA masters (EMAC, SDHCI, PDMA, USB) limited to 32-bit physical addresses (`<= 0xffffffff`) while RAM extends above 4 GiB. Newer RISC-V SoCs such as **Banana Pi BPI-SM10 (SpacemiT K3)** pair a `dma-noncoherent` peripheral fabric with optional RISC-V IOMMU support, **AIA** (`APLIC` + `IMSIC`), **Sstc** timers, and **asymmetric X100 harts** (where only a subset of harts implement vector/AI-matrix extensions).

Without an IOMMU, a buggy, hung, or unisolated device can continue writing to physical RAM after a driver unbinds or a caller frees its buffer — causing silent kernel memory corruption or data loss. This LLD defines:

1. **Typed DMA isolation policy & memory views (`mb_memview_t`)** derived purely from the L2 machine graph (`dma-coherent`/`dma-noncoherent`, `dma-ranges`, IOMMU presence, and per-device reset capability).
2. **Cache-line-aligned, address-clamped bounce pooling** (`mb_frame_alloc_lent_below`) so non-IOMMU devices never touch caller memory directly, never receive physical frames above their bus address width, and never suffer cache-line false-sharing corruption during non-coherent cache invalidation.
3. **Direction-checked non-coherent cache maintenance** (`arch_dcache_sync`, RISC-V `Zicbom` `cbo.clean`/`cbo.flush`/`cbo.inval` + ARM64 `dc cvac`/`dc civac`) invoked automatically by L3 DMA.
4. **Proven Step 5 hardware isolation vs. mandatory Step 6 frame quarantine** (`mb_lease_set_bus_isolate_checked` -> `MB_FRAME_QUARANTINED`) with a bounded quarantine ceiling so an unisolated non-IOMMU device can never silently exhaust physical RAM.
5. **Per-hart ISA feature propagation & asymmetric scheduler placement** (preventing work-stealing from migrating a vector/AI-matrix thread onto an incompatible hart).
6. **Zero-raw SpacemiT K1/K3 platform drivers** (APMU clock/reset controller, K1 EMAC, K3 DWMAC 5.40a, K1/K3 SDHCI quirks, XScale UART).

## 2. C23 Types and Tagged States

### 2.1 Layer 2 Pure DMA Safety & Policy (`lib/include/lib/dma_safety.h`)

```c
enum mb_dma_iso_mode : uint8_t {
    MB_DMA_ISO_IOMMU = 0,            /* Hardware IOMMU domain (VT-d / AMD-Vi / SMMUv3 / RV-IOMMU) */
    MB_DMA_ISO_BOUNCE_RESET = 1,     /* No IOMMU; proven bus/APMU reset required on teardown */
    MB_DMA_ISO_UNTRUSTED = 2,        /* No IOMMU and no proven reset; always quarantine on teardown */
};

enum mb_cache_op : uint8_t {
    MB_CACHE_OP_NONE = 0,            /* Coherent bus: memory barrier only */
    MB_CACHE_OP_CLEAN = 1,           /* Writeback dirty lines to PoC (TO_DEVICE pre-DMA) */
    MB_CACHE_OP_INVALIDATE = 2,      /* Discard stale cache lines (FROM_DEVICE post-DMA) */
    MB_CACHE_OP_CLEAN_INVALIDATE = 3,/* Writeback + discard (BIDIR / FROM_DEVICE pre-DMA) */
};

typedef struct {
    uint64_t bus_offset;
    uint64_t max_addr;
    uint32_t cache_line_bytes;       /* Power of 2, >= 64 on non-coherent RISC-V/ARM64 */
    enum mb_dma_iso_mode iso_mode;
    bool cache_coherent;
    bool has_iommu;
    bool force_bounce;
} mb_dma_policy_t;

typedef struct {
    uint64_t max_quarantined_frames; /* Hard ceiling before rejecting new non-IOMMU maps (default 2048) */
    uint64_t quarantined_frames;
    uint64_t quarantine_events;
    uint64_t rejected_allocs;
    uint64_t bounce_allocs;
    uint64_t bounce_bytes;
    uint64_t cache_ops;
    bool ceiling_tripped;
} mb_dma_quarantine_state_t;
```

### 2.2 Per-Hart RISC-V ISA Features (`lib/include/lib/sched.h` & `machine/include/machine/graph.h`)

```c
constexpr uint64_t MB_ISA_RV_I         = (1ULL << 0);
constexpr uint64_t MB_ISA_RV_M         = (1ULL << 1);
constexpr uint64_t MB_ISA_RV_A         = (1ULL << 2);
constexpr uint64_t MB_ISA_RV_F         = (1ULL << 3);
constexpr uint64_t MB_ISA_RV_D         = (1ULL << 4);
constexpr uint64_t MB_ISA_RV_C         = (1ULL << 5);
constexpr uint64_t MB_ISA_RV_B         = (1ULL << 6);  /* Zba/Zbb/Zbc/Zbs */
constexpr uint64_t MB_ISA_RV_V         = (1ULL << 7);  /* RVV 1.0 Vector */
constexpr uint64_t MB_ISA_RV_H         = (1ULL << 8);  /* Hypervisor */
constexpr uint64_t MB_ISA_RV_ZICBOM    = (1ULL << 9);  /* Cache Block Management */
constexpr uint64_t MB_ISA_RV_SSTC      = (1ULL << 10); /* stimecmp S-mode timer */
constexpr uint64_t MB_ISA_RV_SVPBMT    = (1ULL << 11); /* Page-Based Memory Types */
constexpr uint64_t MB_ISA_RV_SVINVAL   = (1ULL << 12); /* Fine-grained TLB invalidation */
constexpr uint64_t MB_ISA_RV_AI_MATRIX = (1ULL << 13); /* SpacemiT IME / AI-matrix harts */
```

`mb_cpu_desc_t` stores `uint64_t isa_features` and `uint32_t cbo_block_size` per CPU, parsed from FDT `riscv,isa`, `riscv,isa-extensions`, and `riscv,cbom-block-size` (never stored as one global ISA variable). `mb_block_t` stores `uint64_t dma_max_addr`, `uint64_t dma_offset`, `bool dma_noncoherent`, and `bool has_reset_iso`.

## 3. Public Interfaces and Module Dependencies

- **Layer 1 (`arch/include/arch/platform.h`, `arch/src/mmu_ops.c`, `arch/src/platform_hw.c`)**:
  - `arch_dcache_sync(mb_kvaddr_t va, size_t len, uint8_t cache_op, uint32_t line_size, bool has_zicbom)`: executes `Zicbom` `cbo.clean`/`cbo.inval`/`cbo.flush` (encoded as standard `.insn` directives so the kernel remains baseline `rv64imac_zicsr_zifencei` and only executes `Zicbom` when FDT confirms support!), ARM64 `dc cvac`/`dc civac`, or coherent `atomic_thread_fence`.
  - `arch_riscv_configure_extensions(uint64_t common_isa, uint32_t cbo_line_bytes)`: enables Sstc (`stimecmp` CSR `0x14d`) and records `Zicbom` block size at boot.
  - RISC-V AIA support (`APLIC` + `IMSIC` `stopei` CSR `0x15c`) in `arch_intc_init_bsp` / `arch_intc_ack` / `arch_intc_eoi` alongside PLIC.
  - XScale/SpacemiT UART (`MB_UART_XSCALE_MMIO`, `reg-shift = 2`) RX in `arch_console_getc_nonblock()`.
- **Layer 2 (`lib/include/lib/dma_safety.h`, `lib/src/dma_safety.c`)**:
  - `mb_dma_resolve_policy(...)` -> pure policy resolution from bus/device attributes.
  - `mb_dma_plan_sync(policy, dir, is_pre_dma)` -> exact `enum mb_cache_op`.
  - `mb_dma_align_bounce_size(len, cache_line_bytes)` -> overflow-checked cache-line-aligned allocation size.
  - `mb_dma_range_reachable(pa, bus_offset, len, max_addr)` -> overflow-checked bus-address reachability check.
  - `mb_dma_quarantine_init/can_alloc/record_quarantine(...)` -> bounded quarantine accounting.
  - `mb_riscv_parse_isa_str(...)` / `mb_riscv_parse_ext_list(...)` -> pure FDT RISC-V ISA parser.
  - `mb_spacemit_apmu_clk_word(...)`, `mb_spacemit_emac_desc_*`, `mb_dwmac_desc_*`, `mb_aplic_sourcecfg_word(...)`.
- **Layer 3 (`core/include/core/dma.h`, `core/include/core/lease.h`, `core/include/core/mem.h`, `core/include/core/iommu.h`)**:
  - `mb_frame_alloc_lent_below(uint32_t order, uint64_t max_pa, mb_paddr_t *out_pa)` in `core/mem/frames.c`: allocates physically contiguous `MB_FRAME_LENT` frames whose entire `[pa, pa + (4096 << order) - 1]` range fits strictly within `max_pa`.
  - `mb_memview_for_block(const mb_graph_t *g, const mb_block_t *blk)` in `core/mem/dma.c`: builds typed `mb_memview_t` for MMIO platform devices (such as SpacemiT K1 EMAC / SDHCI / K3 DWMAC).
  - `mb_lease_set_bus_isolate_checked(mb_lease_t *lease, mb_bus_isolate_check_fn_t fn, void *ctx)` in `core/lease/lease.c`: Step 5 sets `lease->hw_isolated` ONLY to the boolean proof returned by `fn` (false -> Step 6 quarantines every active lent frame!).
  - `MB_IOMMU_BACKEND_RISCV` in `core/mem/iommu.c` for RISC-V IOMMU hardware (ddtp + command queue + Sv39x4/Sv48x4 device contexts).
  - Dynamic lease-backed sysctls under `hw.dma.*` and `hw.riscv.*` via `<core/sysctl.h>`.
- **Layer 4 (`drivers/include/drivers/spacemit.h`, `drivers/src/spacemit.c`, `drivers/src/sdhci.c`, `drivers/src/platform_bus.c`)**:
  - Zero-raw SpacemiT K1/K3 APMU clock & reset controller, K1 EMAC NIC, K3 DWMAC 5.40a NIC, and K1/K3 SDHCI quirk attachment.

## 4. Ownership, Lifetimes, and Lock-Rank Ordering

- **Lock ranks (no new cycles):**
  - `MB_RANK_DMA_POLICY = 47` (below `MB_RANK_IOMMU = 48` and `MB_RANK_FRAMES = 50`; never calls into scheduler or leases while held).
  - `MB_RANK_SPACEMIT = 36` (same driver tier as `MB_RANK_PLATFORM`/`MB_RANK_SDHCI`, strictly below `MB_RANK_LEASE` and `MB_RANK_FRAMES`).
- **Non-IOMMU DMA lifecycle:**
  1. `mb_dma_map_buffer` checks `mb_dma_quarantine_can_alloc` under `g_dma_lock`. If quarantine ceiling is tripped, non-IOMMU mappings fail immediately with `MB_ENOSPC`.
  2. Allocates cache-line-aligned whole pages strictly below `view->max_addr - view->bus_offset` via `mb_frame_alloc_lent_below`.
  3. Copies caller data into bounce page (`TO_DEVICE` / `BIDIRECTIONAL`) or zeroes bounce page (`FROM_DEVICE`, preventing kernel heap leakage to a non-IOMMU device!).
  4. Executes `mb_dma_sync(map, dir, true)` (pre-DMA cache clean / clean+invalidate).
  5. Registers `MB_GRANT_DMA` in the device lease ledger.
  6. On normal unmap: executes `mb_dma_sync(map, dir, false)` (post-DMA cache invalidate), copies back to caller if `isolated && (FROM_DEVICE || BIDIRECTIONAL)`, untracks ledger entry, and returns frames to `MB_FRAME_FREE` (if `isolated`) or `MB_FRAME_QUARANTINED` (if `!isolated`).
  7. On lease teardown (Step 5 -> Step 6 -> Step 7):
     - Step 5 runs `bus_isolate_check_fn`. If `view.iso_mode == MB_DMA_ISO_UNTRUSTED` or hardware reset readback fails/times out, Step 5 records `lease->hw_isolated = false`.
     - Step 6 settles every active DMA grant with `isolated = lease->hw_isolated`. When `false`, `mb_frame_return_lent(..., false)` transitions every page `MB_FRAME_LENT -> MB_FRAME_QUARANTINED` and records the quarantine event.
     - Step 7 fails in-flight requests strictly AFTER Step 6 so caller buffers are never reused while an unisolated device might still DMA.

## 5. Failure Handling and Rollback

- **Allocation below `max_addr` exhausted:** `mb_frame_alloc_lent_below` returns `false` -> `mb_dma_map_buffer` / `mb_dma_alloc_coherent` return `MB_ENOMEM` with zero leaked frames or ledger entries.
- **Quarantine ceiling reached:** Logged once loudly (`dma: non-IOMMU quarantine ceiling reached`); subsequent non-IOMMU allocations return `MB_ENOSPC` while IOMMU-backed devices continue unaffected.
- **Hung APMU reset or PCI device failing BME clear readback:** `bus_isolate_check_fn` returns `false`; Step 6 quarantines all lent DMA frames permanently and teardown completes without deadlock (Step 8 drain bounded).
- **Asymmetric hart with no matching CPU online:** Scheduler falls back cleanly only if `required_isa == 0`; threads requiring an ISA feature present on a subset of harts are restricted strictly to matching harts and never stolen by incompatible harts.

## 6. Verification Plan

- **Host ASan/UBSan unit tests (`tests/test_lib.c`, `tests/test_machine.c`, `tests/test_memory.c`):**
  - Orange Pi RV2 (SpacemiT K1) & BPI-SM10 (SpacemiT K3) synthetic FDT parsing (`dma-noncoherent`, `dma-ranges`, per-hart `riscv,isa`/`riscv,isa-extensions`/`riscv,cbom-block-size`, AIA `aplic`+`imsics`, `riscv,iommu`, `spacemit,k1-*`/`k3-*`).
  - Pure `lib/dma_safety` policy, reachability, alignment, cache-op planning, quarantine ceiling, and SpacemiT APMU/EMAC/DWMAC/APLIC register encoders.
  - Asymmetric hart scheduler placement & work-stealing refusal.
- **Fuzzing (`tests/fuzz_m9.c`):** 50,000 `libFuzzer` + ASan/UBSan runs covering FDT SpacemiT/AIA/ISA/DMA properties, `mb_riscv_parse_isa_str`, `mb_dma_resolve_policy`, `mb_dma_plan_sync`, quarantine state machine, and EMAC/DWMAC descriptor decoders.
- **`check/` concurrency models (`tests/test_models.c`, 3 new models with 3 planted bugs):**
  1. `model_non_iommu_quarantine_unbind` (planted bug: ignores failed Step 5 isolation proof and frees lent frames while rogue DMA writes).
  2. `model_noncoherent_dma_cache_order` (planted bug: skips post-DMA cache invalidate on `FROM_DEVICE`).
  3. `model_asym_hart_steal_isa` (planted bug: work-stealer ignores `required_isa` on asymmetric K3 harts).
- **Live QEMU hardware-emulation verification (`./mb rvmetaltest` across `riscv64`, `amd64`, `arm64`):**
  - Boots ModernBSD on `riscv64` without an IOMMU (`hw.iommu.enabled == 0`) with NVMe, SDHCI, e1000e, and xHCI; verifies live non-IOMMU bounce + non-coherent cache sync + 32-bit low-RAM clamping + Step 5 proven-reset vs. Step 5 failed-isolation quarantine + quarantine ceiling + asymmetric hart ISA placement + live forced unbind (`ledger_rem == 0`) + clean `halt -p` + stock `fsck_ffs -f -n`.
- **Flashable bare-metal UEFI GPT images (`./mb metalimg riscv64`)** and bring-up guide (`docs/bringup/m9-riscv-metal.md`).

## 7. Explicit Non-Goals

- Full SpacemiT K1 PowerVR IMG BXE-2-32 GPU driver or K3 NPU/VPU firmware blobs (deferred to future graphics/media tracks; K1/K3 display boots via UEFI GOP `simpledrm`).
- RISC-V IOMMU SVA/PASID/ATS demand-paging (standard single-stage device-context translation is implemented for K3).
- Non-UEFI raw U-Boot SPL bring-up without `loader.efi` (charter D2 requires UEFI + stock `loader.efi`; both Orange Pi RV2 and BPI-SM10 run U-Boot EFI / EDK2 booting `loader.efi`).
