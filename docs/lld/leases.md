# LLD: `leases`

*Accepted on 2026-12-27.* M3. High-level designs: [07 Leases and lifetimes](../design/07-lifetimes.md), [08 Drivers](../design/08-drivers.md).

**Purpose.** Define `mb_gate_t`, the per-driver `mb_lease_t` ledger, typed resource grants (`regs`, `irq`, `timer`, `work`, `dma`, `pub`), and the single ten-step ending sequence shared by orderly detach, hot-unplug, hung hardware, parent teardown, and shutdown. Every L4 driver is written against this interface and has zero entries in `raw-boundary.tsv`.

## C23 Types and State Machine

```c
enum mb_lease_state : uint8_t {
    MB_LEASE_MAKING = 0,   /* driver->make() running; no external calls yet */
    MB_LEASE_STARTING,     /* driver->start() running; IRQs/timers enabled */
    MB_LEASE_LIVE,         /* gate open; publications visible */
    MB_LEASE_ENDING,       /* 10-step teardown executing */
    MB_LEASE_ENDED,        /* ledger empty, state destroyed */
    MB_LEASE_STUCK,        /* drain timed out; state & power pinned (never freed) */
};

enum mb_end_cause : uint8_t {
    MB_END_ASKED = 0,      /* explicit unbind / detach */
    MB_END_GONE,           /* bus reported device absent */
    MB_END_FAILED,         /* driver reported fatal hardware error */
    MB_END_PARENT,         /* parent bus lease ending */
    MB_END_SHUTDOWN,       /* orderly system shutdown */
};

enum mb_grant_kind : uint8_t {
    MB_GRANT_NONE = 0,
    MB_GRANT_REGS,
    MB_GRANT_IRQ,
    MB_GRANT_TIMER,
    MB_GRANT_WORK,
    MB_GRANT_DMA,
    MB_GRANT_CHILD,
    MB_GRANT_PUB,
};
```

### Hot-path Gate (`mb_gate_t`)

Lives in `lib/include/lib/lease.h` + `lib/src/lease.c` (parameterized by `mb_lease_world_t` so `check/` exhaustively verifies it under preemption and weak memory):

- `atomic_uint_least32_t closing` (`0 = open`, `1 = closing`).
- Per-CPU cache-line-aligned counters `entered[MB_MAX_CPUS]` and `left[MB_MAX_CPUS]`.
- **Enter:** `fetch_add(entered[cpu], 1, seq_cst)` → `load(closing, seq_cst)`. If closing, immediately call `leave()` and return `MB_ENXIO`.
- **Leave:** `fetch_add(left[cpu], 1, seq_cst)` → `load(closing, seq_cst)`. If closing, wake drain waiters.
- **Close + Drain:** `store(closing, 1, seq_cst)`, then loop reading `sum(left)` **strictly before** `sum(entered)` (both `seq_cst`) until `sum_left == sum_entered` or drain deadline expires (`MB_LEASE_STUCK`).

## Public Interface (`core/include/core/lease.h`)

- `mb_lease_create(name, parent, ops, inputs, out_lease)` / `mb_lease_start(lease)`
- `mb_lease_end(lease, cause)` — idempotent (first caller claims ending; concurrent callers wait until `ENDED`/`STUCK`).
- `mb_lease_grant_regs(lease, pa, size, memtype, out_grant)` — maps MMIO in kernel VA, validates offsets, returns typed `mb_live_regs_t` capability handle (`MB_CAPABILITY("live_regs")`).
- `mb_lease_grant_irq(lease, irq_spec, handler, ctx, out_grant)` — registers IRQ with L1/L3 interrupt dispatch, masks & drains in Step 4.
- `mb_lease_grant_timer` / `mb_lease_grant_work` / `mb_lease_publish` / `mb_lease_add_child`.
- `mb_lease_enter(lease)` / `mb_lease_leave(lease)` + scoped `MB_WITH_LEASE(lease, err)`.
- `mb_lease_ledger_count(lease)` — returns live entry count (asserted `== 0` in Step 10 and verified by forced-unbind tests).

## Ten-Step Ending Sequence

| Step | Action |
|---|---|
| 1 | End all child leases first (depth-first); close gate; wake lease-scoped sleepers with `MB_ENXIO` |
| 2 | Invoke `ops->stop(live, cause)` under bounded deadline (default 5 s) |
| 3 | Revoke user mappings (if any device VM objects were mapped) |
| 4 | Mask IRQ lines, drain active IRQ handlers, cancel/drain timers and work items |
| 5 | Isolate hardware via bus hook (`bus_isolate`: clear PCI Bus Master Enable / tear down IOMMU domain) |
| 6 | Settle DMA ledger entries (unmap isolated frames to `MB_FRAME_FREE`, quarantine non-isolated frames to `MB_FRAME_QUARANTINED`) |
| 7 | Fail remaining in-flight service requests (`ops->fail_inflight`) with `MB_ENXIO` — strictly **after** Step 6 |
| 8 | Drain `mb_gate_t` until `sum(left) == sum(entered)` (or enter `MB_LEASE_STUCK` without freeing state) |
| 9 | Unmap MMIO regions, destroy driver state (`ops->destroy`), release power hold |
| 10 | Close ledger: assert `active_grants == 0`; panic/diagnose any leaked grant by name in debug builds |

## Lock-Rank Ordering

- `MB_RANK_LEASE = 12` (above `KSPACE`/`PROCTREE`, below `VFS`/`GEOM`/`DMA`/`KPT`/`FRAMES`).
- Never hold a spinlock while running `ops->stop`, draining IRQs, or draining the gate.

## Failure Handling & Rollback

- If `make()` or `start()` returns an error, `mb_lease_end(lease, MB_END_FAILED)` runs automatically so partial grants are revoked in the exact same order without per-driver cleanup boilerplate.
- Ledger entries are pre-allocated or fixed-capacity per lease (`MB_LEASE_MAX_GRANTS = 64`), so ending never fails for lack of memory.

## Verification

- `check/` model (`lease-gate-ending`) over real `lib/src/lease.c` with weak memory (`weak_memory = true`):
  - Clean: concurrent `enter`/`leave` across CPUs racing with `close`/`drain` never frees state while an entrant is inside and always completes once entrants exit.
  - Planted bugs: (1) reading `entered` before `left` during drain; (2) failing in-flight requests before DMA isolation/settle (Step 7 before Step 6).
- In-kernel forced unbind under active `virtio-blk` I/O verifying `mb_lease_ledger_count == 0` and clean `MB_ENXIO` completion.

## Non-Goals

- Single-grant revocation outside lease teardown (all grants live for the lease's lifetime except DMA maps).
- Dynamic power island sleep transitions (deferred to M7; M3 islands remain powered until Step 9).
