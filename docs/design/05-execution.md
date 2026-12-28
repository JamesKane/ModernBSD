# 05 Execution

**Purpose.** Schedule threads on CPUs and work on every other compute engine, provide compile-time checked execution contexts, and manage time, synchronization, and lock-free reclamation.

## What it replaces

FreeBSD's execution core (ULE scheduler, interrupt threads, `callout(9)`, `taskqueue(9)`, sleep queues, turnstiles, `epoch(9)`, `cpuset(2)`) schedules CPUs only. Accelerators schedule privately inside drivers with no shared thermal or energy model. ModernBSD keeps FreeBSD's observable CPU scheduling contract while unifying engines beneath it.

## Engines

Every compute unit is an engine with four machine-graph edges: power island, performance domain, memory view, and thermal group. Queue disciplines fall into four classes:

| Engine class | Who schedules jobs | Kernel's responsibility |
|---|---|---|
| CPU | Kernel (thread by thread) | Run queues, placement, preemption, priorities |
| Firmware-scheduled (Mali CSF, modern NVIDIA) | On-device firmware | Context admission, priority classes, timeouts, fences |
| Kernel-scheduled (older GPUs, VPU, NPU) | Kernel (job by job) | Per-context job queues, dependency fences, resets |
| Opaque (DSP running its own RTOS) | Remote firmware | Message transport, shared buffers, power |

## CPU scheduling

### Contract

- `rtprio(2)`, `nice`, POSIX scheduling classes, and `cpuset(2)` affinity and NUMA domain policies.
- `ps`, `top`, and `procstat` states, priorities, CPU IDs, runtimes, and context-switch counts ([13](13-contract.md)).
- `kern.sched.*` tunables/stats that base tools inspect.
- Interactive responsiveness and weighted CPU shares within stock ULE's measured variance.

### Internal design

- **CPU classes:** grouped by compute capacity and ISA feature set (hybrid P/E cores on Intel/ARM64, asymmetric harts on SpacemiT K3).
- **Capacity- and energy-aware placement:** incorporates live thermal ceilings from L3 Power.
- **Feature-safe placement:** threads using optional ISA extensions run only on CPUs possessing them; userland sees the intersection across the thread's allowed `cpuset`.
- **Per-CPU run queues** with ULE-style interactivity scoring as the initial policy.
- **Host-testable core:** the scheduler core is a `lib/` C23 module parameterized by a `const struct mb_sched_world_ops *` (clock, CPU mask, switch hook), allowing both host unit tests and exhaustive model checking in `check/`.

## Contexts as compile-time capabilities

FreeBSD enforces "no sleeping in an interrupt or under a spinlock" at runtime via `WITNESS` and `KASSERT`. ModernBSD makes context rules compile-time checked using Clang `-Wthread-safety` capability tokens in `foundation/include/mb/c23.h`:

| Token type | Held by | Permits | Excludes |
|---|---|---|---|
| `mb_sleepable_t` | Thread holding no spinlock, outside epoch/IRQ | Blocking mutexes, sleeping allocations, power-up | — |
| `mb_epoch_ctx_t` | Inside an epoch read section | Lock-free epoch reads | `mb_sleepable_t` |
| `mb_irq_ctx_t` | Primary interrupt handler | Device ack, non-sleeping wakeups | `mb_sleepable_t` |
| `mb_pinned_ctx_t` | Pinned to current CPU (IRQs on) | Per-CPU data, cross-CPU IPI waits | `mb_sleepable_t` |
| `mb_masked_ctx_t` | Interrupts masked locally | Per-CPU data, spinlocks | `mb_sleepable_t` |
| `mb_fence_signal_ctx_t` | Fence signalling critical path | Fence completion, pre-reserved pools only | `mb_sleepable_t` |
| `mb_spin_ctx_t` | Holding a spinlock | Nested higher-rank spinlocks | `mb_sleepable_t` |

```c
/* [kernel] sketch */
[[nodiscard]] mb_errno_t mb_mutex_lock(mb_mutex_t *_Nonnull lock,
                                       mb_sleepable_t *_Nonnull ctx)
    MB_ACQUIRE(lock) MB_REQUIRES(ctx);

void mb_spin_lock(mb_spinlock_t *_Nonnull lock, mb_spin_ctx_t *_Nonnull out_spin)
    MB_ACQUIRE(lock) MB_ACQUIRE(out_spin) MB_EXCLUDES(g_sleepable_cap);
```

Trying to call a `MB_REQUIRES(ctx)` sleepable function inside a spinlock, epoch section, fence signalling section, or interrupt handler is a **compile error** (tested in `tests/probes/probe_neg_sleep_in_irq.c`).

### Lock order

One global rank table in `docs/lld/threads.md`. Every lock embeds a `mb_lock_rank_t`; debug builds verify strict ascending rank on every acquire (WITNESS-equivalent) to catch deadlocks across distinct lock instances.

## Interrupts

- Preserves FreeBSD's split into a fast **primary handler** (`mb_irq_ctx_t`) and an optional **interrupt thread** (`mb_sleepable_t`) so drivers ported from FreeBSD map cleanly.
- Interrupt registration belongs to a device [lease](07-lifetimes.md); ending the lease masks the line and drains active handlers in one place.
- `vmstat -i` and `hw.intr*` are rendered from unified per-vector counters.

## Timers, work, and waits

| FreeBSD | ModernBSD (C23) |
|---|---|
| `callout(9)` | Per-CPU timer heap. Owned `mb_timer_t`; must be stopped (`mb_timer_stop(t, sleepable)`) before the owning struct is freed. Freeing an armed timer panics in debug builds |
| `taskqueue(9)` | Lease-owned work items (`mb_work_t`); lease teardown cancels queued items and drains running ones |
| `kthread` / `kproc` | Kernel threads joined through an owned `mb_kthread_t` handle |
| Sleep queues / `cv_wait` | Typed wait queues with a `const char *wmesg` reason rendered directly by `ps` / `procstat` |
| Timecounters | Graph-selected monotonic counter published to the userland shared page ([13](13-contract.md)) |

Idle CPUs run tickless (no unnecessary timer interrupts).

## Lock-free reclamation

One unified epoch/SMR mechanism serves the network stack, name cache, and routing tables. Entering an epoch section acquires `mb_epoch_ctx_t` (excluding `mb_sleepable_t`); dereferencing epoch-protected pointers requires `MB_REQUIRES(epoch)`.

## Fences and multi-object locks

- A **fence** represents completion of an engine job (`PENDING`, `SIGNALLED`, `FAILED`). Its `mb_fence_completer_t` (`[[nodiscard]]`) must be consumed exactly once by `mb_fence_signal` or `mb_fence_fail`; debug/scoped cleanup ensures an abandoned completer automatically fails the fence so waiters never hang indefinitely ([09](09-accelerators.md)).
- **Wound/wait locks** (`mb_ww_mutex_t`) handle multi-buffer GPU submissions where two threads acquire overlapping lock sets in arbitrary order; the runtime lock-rank checker recognizes wound/wait classes.
