# LLD: `address-spaces`

*Accepted (2026-12-27). M2. High-level design: [06 Memory](../design/06-memory.md).*

**Purpose.** Implement user virtual address spaces with an AVL range map (`lib/maps`), shadow-chain `mb_vm_object_t` backing stores, per-slot page concurrency states, copy-on-write `fork`, demand-zero & file-backed faulting, and per-process user page tables across all three ISAs (settled M2 decision A2).

## Components

| Component | Layer | Responsibility | Host-testable? |
|---|---|---|---|
| `lib/maps` | L2 (`lib/`) | AVL tree of non-overlapping VA ranges augmented with subtree max gap; atomic split/insert/remove/find-gap | Yes (ASan/UBSan) |
| `core/mem/vm_object.c` | L3 | Reference-counted `mb_vm_object_t` with 64-way radix page index, per-slot states, shadow chains, `sole_view` | Yes (`check/`) |
| `core/mem/vmspace.c` | L3 | `mb_vmspace_t` (`mb_sharedlock_t` + `mb_map_t` + user page-table root), `mmap`/`munmap`/`mprotect`, fault resolver, COW `fork`, shared page | Kernel + `check/` |

## Range map (`lib/maps`, zero raw-boundary lines)

- `mb_map_entry_t`: `{ uint64_t start, end; mb_vm_object_t *obj; uint64_t offset; uint8_t prot, max_prot, inherit; bool needs_copy; bool is_stack; }`
- AVL balanced by `start`, each node tracks `max_gap` (largest free hole in its subtree and adjacent gap) so `mb_map_find_space(map, len, align, hint)` runs in $O(\log n)$.
- Operations that split entries pre-allocate required nodes before mutating the tree so `MB_ENOMEM` leaves the map untouched.

## VM objects & slot state machine (`core/mem/vm_object.c`)

Each page index in an object's radix tree holds a 64-bit slot word guarded by `obj->lock` (rank `MB_RANK_OBJECT` = 30) plus a `mb_wait_list_t changed`:

| Slot state | Meaning |
|---|---|
| `MB_SLOT_EMPTY` | No resident frame; fault checks `backing` shadow chain or allocates zero frame |
| `MB_SLOT_CLAIMED` | One thread owns resolution of this slot (allocation / shadow copy / file read); others wait on `changed` |
| `MB_SLOT_RESIDENT` | Holds physical frame PA + active reader count (many faults read concurrently without blocking each other) |
| `MB_SLOT_LEAVING` | Removal/truncation in progress; new readers wait until existing readers drain to 0 |

- **`sole_view`:** `true` iff this anonymous object has never been shared (always `false` for file-backed objects). Cleared on `fork` or second mapping; allows in-place promotion of a read-only COW page back to writable without copying when `refs == 1`.
- **Shadow collapse:** when an object's `backing` has `refs == 1`, pages are moved or freed cleanly on teardown without unbounded chains.

## Fault resolution & COW `fork` (`core/mem/vmspace.c`)

1. Acquire `space->lock` shared (`mb_sharedlock_rlock`) for the fault lookup.
2. Locate `mb_map_entry_t` covering `fault_va`; verify access (`read`/`write`/`exec`) against `entry->prot` (else return `MB_EACCES` -> `SIGSEGV`).
3. If writing and `entry->needs_copy`: upgrade to exclusive lock, create a shadow `mb_vm_object_t` pointing to `entry->obj`, clear `needs_copy`, and resume.
4. Resolve page slot in `entry->obj`:
   - If resident and writable (or read fault): enter PTE in user page table (`MB_PROT_RO` on read fault of shared/COW object, `MB_PROT_RW`/`MB_PROT_RX` as allowed).
   - If write fault on a page found in `backing` (COW): allocate a fresh frame, copy 4 KiB via direct map, install into top object's slot, clear old PTE → TLB shootdown → enter writable PTE!
   - If empty in entire chain: allocate zeroed frame, install into top object, enter PTE.
5. **`mb_vmspace_fork(parent, &child)`:** locks `parent->lock` exclusively, clones every entry (`MAP_PRIVATE` entries mark `needs_copy = true` on both parent & child, downgrade parent's writable PTEs to read-only, shoot down TLB across active CPUs; `MAP_SHARED` entries share the same `mb_vm_object_t` ref).

## Per-ISA user page tables

- **`amd64`:** each `mb_vmspace_t` allocates a 4 KiB PML4 whose upper 256 entries (`256..511`) mirror `mb_mem_kernel_root()`; context switch loads `CR3`.
- **`arm64`:** kernel stays permanently in `TTBR1_EL1`; each `mb_vmspace_t` owns a dedicated 4 KiB `TTBR0_EL1` root (zero kernel entries needed!); context switch updates `TTBR0_EL1` + ASID/TLBI.
- **`riscv64` (Sv39):** each `mb_vmspace_t` allocates a 4 KiB L2 root whose upper 256 entries (`256..511`) mirror `mb_mem_kernel_root()`; context switch loads `satp` + `sfence.vma`.

## Verification

- Host ASan/UBSan tests for `lib/maps` (insert, split, overlap rejection, gap search, random stress).
- `check/` concurrency model for VM object slot states (`EMPTY`→`CLAIMED`→`RESIDENT`→`LEAVING`) with planted bugs.
- In-kernel & userland COW `fork` + `mmap`/`mprotect`/`munmap` tests on 4 CPUs across all 3 ISAs.
