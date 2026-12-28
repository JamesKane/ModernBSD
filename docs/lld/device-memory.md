# LLD: `device-memory`

*Accepted on 2026-12-27.* M3. High-level designs: [06 Memory](../design/06-memory.md), [07 Leases and lifetimes](../design/07-lifetimes.md).

**Purpose.** Provide typed device memory views (`mb_memview_t`), lease-tracked DMA mappings (`mb_dma_map_t`), automatic bounce buffering, cache coherence maintenance across `amd64`/`arm64`/`riscv64`, and frame lending/quarantine states (`MB_FRAME_LENT`, `MB_FRAME_QUARANTINED`) so hardware can never DMA into freed memory.

## C23 Types and States

Extend `enum mb_frame_kind` in `core/include/core/mem.h`:

```c
enum mb_frame_kind : uint8_t {
    MB_FRAME_ABSENT = 0,
    MB_FRAME_RESERVED = 1,
    MB_FRAME_FREE = 2,
    MB_FRAME_KERNEL = 3,
    MB_FRAME_SLAB = 4,
    MB_FRAME_OBJECT = 5,
    MB_FRAME_LENT = 6,        /* actively mapped for device DMA */
    MB_FRAME_QUARANTINED = 7, /* device could not be proven isolated; never reused */
};
```

Device memory view and DMA mapping types (`core/include/core/dma.h`):

```c
enum mb_dma_dir : uint8_t {
    MB_DMA_TO_DEVICE = 0,
    MB_DMA_FROM_DEVICE,
    MB_DMA_BIDIRECTIONAL,
};

typedef struct {
    uint64_t bus_offset;   /* added to PA when no IOMMU is present */
    uint64_t max_addr;     /* e.g. 0xffffffffULL for 32-bit, UINT64_MAX for 64-bit */
    bool cache_coherent;   /* true on amd64 & QEMU virt; false requires explicit cache ops */
    bool has_iommu;        /* false in M3 QEMU; true in M6 with SMMUv3/AMD-Vi/VT-d */
} mb_memview_t;

typedef struct {
    mb_paddr_t phys_addr;
    mb_baddr_t bus_addr;   /* strong bus-address wrapper */
    void *MB_NULLABLE cpu_va;
    size_t len;
    enum mb_dma_dir dir;
    bool bounced;
    bool active;
    uint32_t lease_grant_id;
} mb_dma_map_t;
```

## Public Interface (`core/include/core/dma.h`)

- `mb_dma_alloc_coherent(lease, view, size, align, out_map)` — allocates physically contiguous DMA-capable pages (used for virtio split virtqueue rings), registers a `MB_GRANT_DMA` entry in `lease`, zeroes memory, and marks frames `MB_FRAME_LENT`.
- `mb_dma_free_coherent(lease, map)` — unregisters from `lease`, returns frames to `MB_FRAME_FREE` (or `MB_FRAME_QUARANTINED` if bus isolation failed), clears `map`.
- `mb_dma_map_buffer(lease, view, cpu_va, len, dir, out_map)` — maps a kernel buffer for a single I/O transfer; transparently allocates a contiguous bounce buffer when the source buffer crosses page boundaries, exceeds `view->max_addr`, or lacks isolation. Performs pre-DMA cache sync (`TO_DEVICE` / `BIDIRECTIONAL`).
- `mb_dma_unmap_buffer(lease, map, device_isolated)` — performs post-DMA cache invalidation (`FROM_DEVICE` / `BIDIRECTIONAL`), copies bounce data back to caller if `FROM_DEVICE`/`BIDIRECTIONAL`, and either frees or quarantines the bounce frames depending on `device_isolated`.
- `mb_dma_sync(map, dir)` — explicit coherence barrier/cache sync (`mb_mem_barrier()` on coherent platforms; `dc cvac`/`dc civac` on non-coherent ARM64).

## Ownership, Lifetimes, and Lock Order

- Every active `mb_dma_map_t` holds a slot in its owning `mb_lease_t` ledger (`MB_GRANT_DMA`).
- `mb_frame_lend(pa, order)` transitions frames to `MB_FRAME_LENT` under `MB_RANK_FRAMES` (50); `mb_frame_return_lent(pa, order, isolated)` transitions to `MB_FRAME_FREE` if `isolated == true`, else permanently marks them `MB_FRAME_QUARANTINED` and increments `mb_dma_quarantined_frames()`.
- During Step 6 of lease teardown, any DMA mapping still present in the ledger is automatically settled with `device_isolated = lease->hw_isolated`, guaranteeing zero leaked `MB_FRAME_LENT` frames and zero premature reuse.

## Failure Handling

- `mb_dma_alloc_coherent` / `mb_dma_map_buffer` return `MB_ENOMEM` on allocation failure and leave `out_map->active = false` with no ledger entry leaked.
- Unaligned or zero-length requests fail immediately with `MB_EINVAL`.

## Verification

- Unit tests in `tests/test_memory.c`: frame `LENT -> FREE` vs `LENT -> QUARANTINED` transitions, bounce-buffer round-trips (`TO_DEVICE` / `FROM_DEVICE`), and address-width enforcement (`max_addr`).
- `check/` model (`dma-settle-order`) verifying Step 6 completes before Step 7 frees caller memory.

## Non-Goals

- Hardware IOMMU backends (SMMUv3, AMD-Vi, VT-d) — deferred to M6.
- Multi-segment scatter-gather IOMMU coalescing (M3 uses contiguous coherent rings and per-request bounce/direct segments).
