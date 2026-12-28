# LLD: `kernel-memory`

*Accepted (2026-12-27). M1. High-level design: [06 Memory](../design/06-memory.md).*

**Purpose.** Manage physical memory frames, kernel virtual mappings, TLB shootdowns, and lock-free-fast-path UMA-style slab zones across all CPUs and interrupt contexts.

## Layers and components (`core/mem/`)

| Component | Responsibility | Host-testable? |
|---|---|---|
| `boot_memory.c` | Clean/merge EFI memory map, subtract kernel/metadata/ACPI/FDT `reserved-memory`, carve boot runs | Yes |
| `buddy.c` | Generic order 0–12 (4 KiB–16 MiB) buddy allocator over caller-supplied record table | Yes |
| `walker.c` | Generic page-table map/unmap/lookup over `mb_mmu_layout_t` | Yes |
| `frames.c` | 48-byte `mb_frame_t` array, atomic state transitions (panic on double-free/wrong state), per-CPU 64-frame cache | Partial |
| `kspace.c` | Final W^X table construction, direct map, dynamic 32 KiB slot buddy, `mb_kmap_memory`/`mb_kmap_device`/`mb_kstack_alloc` | Kernel |
| `shootdown.c` | Cross-CPU TLB shootdown (`tlbi ish` on arm64, SBI remote sfence on riscv64, lockless pending-bitmask IPI protocol on amd64) | Yes (`check/`) |
| `zone.c` | Bonwick-Adams per-CPU dual magazines (IRQ-masked fast path), slab allocation, `0xdeadc0de` debug poison, `debug.mb.fail_allocation` fault injection | Yes (`check/`) |

## Frame records (`mb_frame_t`, 48 bytes)

```c
enum mb_frame_kind : uint8_t {
    MB_FRAME_ABSENT = 0,
    MB_FRAME_RESERVED,
    MB_FRAME_FREE,      /* payload: buddy order */
    MB_FRAME_KERNEL,    /* payload: mb_frame_use_t */
    MB_FRAME_SLAB,      /* payload: is_head + zone_id */
    MB_FRAME_OBJECT,    /* payload: hold count (M2+) */
};

typedef struct {
    atomic_uint_least64_t state;  /* kind in low byte + substate */
    uint32_t next;                /* buddy list next frame index (UINT32_MAX = none) */
    uint32_t prev;
    uint64_t owner;               /* slab freelist head + inuse count / vm_object */
    uint64_t page_index;
    uint64_t pv_first;
    uint64_t pv_last;
} mb_frame_t;
static_assert(sizeof(mb_frame_t) == 48U);
```

State transitions go exclusively through atomic CAS helpers (`mb_frame_transition(pa, expected_kind, new_state)`); a mismatch panics immediately with both states and the physical address.

## Zone allocator & IRQ-masked per-CPU magazines (settled A2)

- Size classes for general kernel allocation (`mb_kmalloc(size, align)` / `mb_kfree(ptr, size, align)`): 16, 32, 48, 64, 96, 128, 192, 256, 384, 512, 768, 1024, 1536, 2048, 3072, 4096, 8192, 16384, 32768, 65536 bytes.
- Up to 256 zones (`mb_zone_create(name, size, align)`).
- Zones with item size ≤ 8 KiB use two per-CPU magazines (`loaded`, `previous`, capacity `min(62, 32768 / size)`).
- **Fast path masks interrupts locally** so primary IRQ handlers may allocate/free non-sleeping items safely without deadlock. Any slow-path fallback that drops the lock and re-enables interrupts restarts from step 1 and never reuses stale CPU IDs or magazine pointers.
- `mb_zone_alloc_wait(zone, sleepable)` requires `mb_sleepable_t *_Nonnull ctx MB_REQUIRES(ctx)` and retries on a bounded wait loop.
- **Debug builds:** poison freed items with `0xdeadc0de` (verified on re-allocation) and support deterministic fault injection (`mb_alloc_fail_set(n)` / `every:n`).

## Dynamic mappings & TLB shootdown

- Dynamic region allocates 32 KiB-aligned slots via `buddy.c` (unmapped guard page after every general mapping; unmapped 16 KiB guard below every 16 KiB stack).
- `mb_kmap_device` refuses physical ranges overlapping RAM (`MB_EINVAL`).
- `mb_kmap_end` clears PTEs → sequentially consistent fence → `mb_tlb_shootdown(range, sleepable)` → returns frames & slots.
- **amd64 IPI shootdown protocol:** pinned initiator writes range + `remaining` count into its per-CPU request slot, sets its initiator bit in each target CPU's `pending` mask (sending an IPI if the word transitioned `0 -> non-zero`), invalidates locally, and spins with interrupts **enabled** until `remaining == 0` so concurrent initiators service each other without deadlock.
- **Model-checked (`check/`):** both `shootdown.c` and `zone.c` magazines run against `mb_mem_world_ops_t` with planted-bug mutations (reusing memory before wait, ack before invalidate, unmasked IRQ alloc, stale magazine after IRQ enable) that `check/` must catch.
