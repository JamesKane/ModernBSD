# 07 Leases and lifetimes

**Purpose.** Define who may reach a device and execute one unified ten-step teardown sequence for every ending: orderly detach, hot-unplug, hung hardware, parent power loss, or system shutdown.

## The problem

A live device has many concurrent entry paths: kernel MMIO mappings, user `mmap` mappings, interrupts, timers, queued work items, active DMA transfers, open `/dev` descriptors, mounted filesystems, and network interfaces. FreeBSD requires each driver's `detach` routine to invoke `destroy_dev`, `callout_drain`, `taskqueue_drain`, `bus_teardown_intr`, and `if_detach` in the right order by hand. GEOM is FreeBSD's best model, unifying disk teardown via *orphan* and *wither*. ModernBSD generalizes that pattern to every device and revocable kernel resource.

## The lease

Each driver instance owns one `mb_lease_t`. Every handle capable of reaching the device is created *from* the lease and entered into the lease's ledger:

```c
/* [kernel] sketch */
[[nodiscard]] mb_errno_t mb_lease_grant_regs(mb_lease_t *_Nonnull l,
                                             const mb_reg_desc_t *_Nonnull desc,
                                             mb_reg_grant_t *_Nonnull out);
[[nodiscard]] mb_errno_t mb_lease_grant_irq(mb_lease_t *_Nonnull l, uint32_t idx,
                                            const struct mb_irq_ops *_Nonnull ops,
                                            void *_Nullable ctx,
                                            mb_irq_grant_t *_Nonnull out);
[[nodiscard]] mb_errno_t mb_lease_grant_timer(mb_lease_t *_Nonnull l,
                                              mb_timer_fn_t _Nonnull fn,
                                              mb_timer_grant_t *_Nonnull out);
[[nodiscard]] mb_errno_t mb_lease_grant_work(mb_lease_t *_Nonnull l,
                                             mb_work_fn_t _Nonnull fn,
                                             mb_work_grant_t *_Nonnull out);
[[nodiscard]] mb_errno_t mb_lease_publish_dev(mb_lease_t *_Nonnull l,
                                              const mb_devnode_spec_t *_Nonnull spec,
                                              mb_node_grant_t *_Nonnull out);
```

Only DMA mappings normally end earlier than the lease; every remaining grant is automatically revoked in strict dependency order when the lease ends.

## The ten-step ending

Every ending, regardless of trigger, runs these ten steps in order:

| # | Step | Effect |
|---|---|---|
| 1 | **Close** | Child leases end first. The lease gate closes: new opens, ioctls, I/O requests, and submissions fail with `MB_ENXIO`; sleepers inside the driver are woken with `MB_ENXIO` |
| 2 | **Notify driver (`stop`)** | Driver's `stop` callback runs with a bounded deadline to quiesce or abort hardware queues |
| 3 | **Revoke user mappings** | Userland MMIO and device-local buffer mappings are unmapped on every CPU; later accesses fault to `SIGBUS` or a dead page per service policy |
| 4 | **Stop events** | Interrupt lines are masked and active IRQ handlers drained; timers and work items are cancelled and drained |
| 5 | **Isolate hardware** | PCI bus-mastering is disabled and the lease's IOMMU domain is torn down (where present) |
| 6 | **Settle DMA memory** | Lent frames return to the allocator once isolation is proven; non-isolatable bounce buffers are moved to `MB_FRAME_QUARANTINED` |
| 7 | **Fail remaining requests** | In-flight requests complete with `MB_ENXIO` — strictly *after* step 6 so callers never reuse memory while DMA could still write it |
| 8 | **Drain** | Wait until every in-flight thread and gate entrant has exited driver code |
| 9 | **Drop power & state** | Destroy driver state, release the final power hold, and allow the island to power down |
| 10 | **Close ledger** | Assert the ledger is empty. Any leaked entry is diagnosed loudly by grant name |

Drivers implement step 2 (`stop`) only. Steps 1 and 3–10 are owned by L3 Leases and cannot be forgotten or reordered.

### Uncooperative or hung hardware

If step 2 exceeds its deadline, teardown proceeds anyway: steps 3–7 require nothing from the hung device. If a driver thread fails to exit by step 8, the lease enters `STUCK`, its island transitions to `MB_ISLAND_PINNED`, its registers and state remain alive (never freed under a running thread), and the offending holder is logged.

## The gate (`mb_gate_t`)

Hot-path entry uses per-CPU counters so entering a live device touches no shared cache line and takes no lock:

```c
/* [kernel] sketch */
MB_WITH_GATE(gate, err) {
    /* Guaranteed: driver state is alive and will not be freed until scope exit. */
    ...
}
```

Closing sets the closing flag, issues an inter-CPU barrier/wait, and sleeps until every CPU's count reaches zero. `MB_CLEANUP` guarantees `mb_gate_exit` runs on every return path.

## Reuse across the kernel

The same gate-and-drain primitive powers GEOM orphan/wither, network interface detachment, `/dev` revocation (`revoke(2)`), jail removal, forced unmount, and module unloading ([15](15-modules.md)). Vnodes are the sole exception because the vnode lock itself serves as the gate.

## Verification

`mb_gate_t`, the ledger, and the ten-step state machine live in `lib/` over a `const struct mb_lease_world_ops *` interface and are exhaustively model-checked in `check/` with planted-bug mutations before the first device driver is written ([14](14-verification.md)).
