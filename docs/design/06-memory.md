# 06 Memory

**Purpose.** Own physical frames, virtual address spaces, kernel slab/zone allocation, and device DMA memory views.

## What it replaces

FreeBSD's Mach-derived VM (`vm_map`, `vm_object` shadow chains, pagers, page daemon, superpages, UMA, `bus_dma`) is fast and battle-tested. We keep its concepts and userland-visible behaviour while modernizing four structural weaknesses:

| FreeBSD | ModernBSD (C23) |
|---|---|
| Separate multi-thousand-line `pmap.c` per ISA | One shared page-table walker in L3 over L1's narrow `arch/mmu.h` layout interface |
| Page state scattered across bitflags and queue pointers under multiple locks | Explicit tagged-union `mb_frame_state_t` with single-lock transition functions |
| `bus_dma` tags/maps built per driver with port-specific coherence quirks | Graph-defined `mb_memview_t` per device; one typed `mb_dma_map_t` API |
| DMA pages can be freed while rogue hardware still writes to them | `MB_FRAME_LENT` and `MB_FRAME_QUARANTINED` states tied to device leases ([07](07-lifetimes.md)) |

## Physical frames

Each 4 KiB physical page has a compact, fixed-size `mb_frame_t` record (`static_assert` size-checked):

```c
/* [kernel] sketch */
enum mb_frame_tag : uint8_t {
    MB_FRAME_FREE = 0,
    MB_FRAME_KERNEL,
    MB_FRAME_OBJECT,       /* file or anonymous page */
    MB_FRAME_PAGETABLE,
    MB_FRAME_LENT,         /* mapped to an active device DMA lease */
    MB_FRAME_QUARANTINED,  /* device could not be proven stopped */
    MB_FRAME_RESERVED,     /* firmware / EFI reserved */
};
```

- **NUMA domains** preserved for `cpuset(2)` domain policies.
- **Superpages** (2 MiB, 1 GiB) supported via reservation and promotion.
- **DMA safety:** frames in `MB_FRAME_LENT` never return to the free buddy lists until the mapping is unmapped and the device's lease/IOMMU guarantees no further DMA writes.

## Address spaces

Preserves FreeBSD's observable VM semantics (`mmap`, `fork`, `minherit`, `mlock`, `madvise`, `procstat -v`):

- An address space (`mb_vmspace_t`) holds an ordered map (`lib/maps`) of `mb_map_entry_t` ranges referencing a `mb_vm_object_t`, offset, current/max protections, and inheritance.
- `mb_vm_object_t` uses a tagged union backing (`ANON`, `VNODE`, `DEVICE`, `PHYS`, `SHADOW`).
- Page tables act as a rebuildable hardware cache of the map/object truth, enabling clean revocation during device detach or power-down.
- **Strong address types:** `mb_paddr_t`, `mb_kvaddr_t`, `mb_uvaddr_t`, `mb_baddr_t` are distinct single-field structs that never implicitly convert. User ranges validate once at L6 into `mb_user_span_t` and are touched exclusively through `arch_copyin` / `arch_copyout`.
- **Strict W^X** in the kernel. Userland honours `procctl(2)` and `kern.elf64.*` ASLR/WX controls as on stock.

## Reclaim and swap

- Active, inactive, and laundry queues plus swap behave as stock (`vm.stats.*`, `vm.vmtotal`, `swapinfo`, OOM killer, `mlock` guarantees).
- Kernel caches (vnodes, page cache, future ZFS cache) register a typed `const struct mb_shrinker_ops *` callback that returns reclaimed page counts directly to the page daemon.

## Kernel allocation

- **UMA-style zone allocator (`mb_zone_t`):** per-type slab zones with per-CPU magazines, backed by the frame allocator. `vmstat -z` and `vmstat -m` project zone stats via `sysctl`.
- **No silent allocation flags:** `mb_zone_alloc_wait(zone, sleepable, &out)` requires `mb_sleepable_t` (compile-time checked); `mb_zone_alloc_nowait(zone, &out)` works in IRQ/spinlock context and returns `[[nodiscard]] mb_errno_t`.
- **Zero-initialized slabs / poisoning:** debug builds poison freed slabs and place redzones; guard pages bracket every 16 KiB kernel stack so stack overflow panics immediately with the thread name.
- **Deterministic fault injection:** test builds can fail the *N*-th allocation site on a schedule to test every error-unwinding path ([14](14-verification.md)).

## Device memory views and DMA

Every block's memory view (`mb_memview_t`) comes from the machine graph (and board corrections) with four properties: translation (none / fixed offset / IOMMU domain), address width (32-bit, 40-bit, full), cache coherence, and isolation.

```c
/* [kernel] sketch */
enum mb_dma_dir : uint8_t {
    MB_DMA_TO_DEVICE = 0,
    MB_DMA_FROM_DEVICE,
    MB_DMA_BIDIRECTIONAL,
};

[[nodiscard]] mb_errno_t mb_lease_dma_map(mb_lease_t *_Nonnull lease,
                                          const mb_buffer_t *_Nonnull buf,
                                          enum mb_dma_dir dir,
                                          mb_sleepable_t *_Nonnull ctx,
                                          mb_dma_map_t *_Nonnull out_map)
    MB_REQUIRES(ctx);

void mb_lease_dma_unmap(mb_dma_map_t *_Nonnull map); /* syncs caches, unmaps, clears map */
```

- Direction is mandatory, preventing missed cache flushes/invalidations on non-coherent ARM64/RV64 SoCs.
- Bounce buffers are transparent to drivers when physical memory lies outside the device's reach or lacks IOMMU isolation.
- With an IOMMU (VT-d, AMD-Vi, SMMUv3, RISC-V IOMMU), each lease owns an isolated domain torn down before lent frames return.

## Shared engine buffers

One `mb_buffer_t` object backs GPU, display, video codec, NPU, and zero-copy network transfers: a `mb_vm_object_t`, pixel/data format metadata, and fence reservation list ([09](09-accelerators.md)).
