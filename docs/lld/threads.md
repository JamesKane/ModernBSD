# LLD: `threads`

*Accepted (2026-12-27). M1. High-level design: [05 Execution](../design/05-execution.md).*

**Purpose.** Implement SMP kernel threads, context switching, preemption, wait lists, per-CPU timers, sleep locks with priority inheritance, lock-rank checking, and secondary CPU bring-up across all three ISAs.

## Lockless-thread concurrency invariants (settled A3)

Threads carry **no per-thread lock**. Three atomics resolve the classic scheduler races:

| Atomic field | Protects | Rule |
|---|---|---|
| `on_cpu` | Stack ownership across switches | While `on_cpu != MB_CPU_NONE`, only that CPU may pick the thread; cleared with `memory_order_release` in `finish_switch` after leaving its stack; work-stealers read with `memory_order_acquire` |
| `wait_state` | Wakeup vs timeout race (`NONE`, `WAITING`, `WOKEN`, `TIMED_OUT`) | Single CAS from `WAITING` determines winner; loser does not call `make_ready` |
| `queued_on` | Priority change while queued | Updated only under that run queue's lock; `set_priority` and `enqueue` pair `seq_cst` store/load of `priority` and `queued_on` |

## Thread lifecycle (`core/exec/thread.c`)

- Every `mb_thread_t` has `mb_refcount_t`, `tid` (starting at `100001`), 20-byte `name`, 32 KiB stack slot, `base_priority`, `priority` (`0..255`, lower = higher urgency), `pin_count`, `cpu_binding`, run-queue list node, wait-list node (separate so timed-out threads can sit on both until woken), lending node, and all-threads node.
- CPU 0's boot flow adopts `thread 0` on the boot stack once zones start.
- Exiting threads transition to `DEAD` with interrupts masked, switch away, and `finish_switch` hands them to the kernel reaper thread which frees their stack and releases the final reference.

## Scheduling, preemption & random-preemption mode

- Per-CPU run queues (rank 80 spinlock) with priority buckets and per-CPU idle thread.
- `mb_reschedule(enum mb_sched_reason)` (`PREEMPT`, `YIELD`, `BLOCK`, `EXIT`) runs with interrupts masked and no spinlock held.
- On `arm64`, `seq_cst` stores in wakeup/idle signaling are followed by an explicit full `dmb ish` fence to avoid QEMU-TCG store/load reordering lost wakeups.
- `mb_with_pinned` increments `pin_count` (keeping interrupts enabled so TLB shootdown can answer IPIs while preventing migration); dropping `pin_count` to 0 or re-enabling interrupts checks `needs_reschedule`.
- **Random-preemption test mode:** deterministic PRNG seeded at boot triggers `YIELD` on spinlock releases and timer ticks and picks arbitrary ready threads to stress every interleaving.

## Wait lists & per-CPU timers

- `mb_wait_list_t` lives inside a caller's spinlock-guarded state so condition check and enqueue are atomic under one lock.
- `mb_wait_sleep(lock, list, wmesg, deadline_ticks, sleepable)` enqueues, arms the thread's per-CPU timer if `deadline != 0`, unlocks keeping IRQs masked, calls `mb_reschedule(BLOCK)`, and on return cleans up either the timer or the wait list before re-checking.
- Per-CPU timer min-heap (rank 70) drives tickless hardware timers (`LocalApic`/TSC deadline, ARM Generic Timer, SBI timer).

## Sleep locks & priority inheritance (`core/exec/sleeplock.c`)

- **`mb_sleeplock_t` (`MB_CAPABILITY("mutex")`):** one `atomic_uintptr_t` word holding `owner_thread | MB_SLOCK_CONTESTED`.
  - Uncontested lock/unlock: single `acquire`/`release` CAS.
  - Contested lock: bounded spin while uncontested bit is clear, then takes global **lending** spinlock (rank 60), sets contested bit, attaches waiter to owner's lender list, propagates highest priority along the wait chain (panicking with full cycle dump on deadlock!), and blocks.
  - Contested unlock: under lending lock, hands ownership directly to highest-priority waiter (preventing starvation), transfers remaining lenders, recomputes both priorities, and wakes the new owner.
- **`mb_sharedlock_t`:** built from a `mb_sleeplock_t` gate + reader count + writer wait list (writers block new readers and inherit priority from waiting readers/writers).

## Lock-order rank table (WITNESS runtime check)

Checked in debug builds on every spinlock and sleeplock acquisition via `mb_lock_rank_check`:

| Rank | Spinlock |
|---|---|
| 10 | Dynamic kernel address space |
| 20 | Kernel page tables |
| 30 | Default object lock / wait-list lock |
| 40 | Slab zone |
| 46 | Magazine zone |
| 50 | Physical frames buddy |
| 60 | Priority lending |
| 70 | Per-CPU timer heap |
| 80 | Per-CPU run queue (multiple: lower CPU ID first) |
| 90 | All-threads list |
| 100 | Serial console / log |

All sleep locks precede every spinlock (`sleep_rank < 10`), and taking a sleep lock requires `mb_sleepable_t *_Nonnull ctx MB_REQUIRES(ctx)`.

## Secondary CPU startup

- **amd64:** copies real-mode trampoline into conventional low page below 1 MiB, sends INIT + SIPI IPIs via Local APIC.
- **arm64:** invokes PSCI `CPU_ON` (`smc` or `hvc` per machine graph) pointing at `arch_secondary_start` physical address.
- **riscv64:** invokes SBI HSM `hart_start` pointing at `arch_secondary_start` physical address.
- Arriving CPUs claim the start block atomically, initialize local interrupt controller + timer, publish themselves in `mb_online_cpus`, flush TLB, drain any pending shootdown, enable interrupts, and enter the idle loop.

## Verification

- `check/` stateless model checker exercises `threads` (wakeup vs timeout race, switch vs steal `on_cpu` race, priority change vs enqueue, and contested sleep-lock PI handoff) with planted-bug mutations that must all be caught.
- In-kernel 4-CPU SMP tests run on all 3 ISAs under normal and random-preemption modes.
