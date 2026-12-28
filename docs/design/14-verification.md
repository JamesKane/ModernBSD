# 14 Verification

**Purpose.** Establish how we prove ModernBSD honours the FreeBSD contract, maintains C23 memory and concurrency safety, survives hardware/power faults, and meets performance budgets.

## The oracle

The **oracle** is stock FreeBSD `GENERIC` built from `../freebsd-src` (pinned in `.freebsd-revision`) with its matching userland, booted in QEMU on `amd64`, `arm64`, and `riscv64` with the identical EDK2 firmware, disks, and devices that ModernBSD receives.

- Built cleanly out-of-tree into `build/oracle/` (`../freebsd-src` is never modified).
- Same userland root image runs on both kernels; only `/boot/kernel` changes.
- `./mb oracle <script> [isa]` runs a script on stock; `./mb compare <script> [isa]` runs it on both kernels and diffs transcripts between sentinel markers, failing immediately on panic or divergence.
- Differences fall into three buckets: our bug (fix), deliberate omission (document), or stock FreeBSD bug (record in `../freebsd-bugs` and document whether userland depends on it).

## Testing pyramid

| Layer | What it tests | Where | When |
|---|---|---|---|
| **C23 compiler probes** | Positive & negative probes proving Clang 23 enforces C23 features, `-Wthread-safety` locks/contexts/power, nullability, and checked math | Host (`./mb probe`) | Every toolchain change and CI |
| **Build & source checks** | Layer include isolation, `raw-boundary.tsv` ceilings + `Sound:` comments, `.S` justification comments, no soft-float/libc/init_array in linked kernel, `--orphan-handling=error` | Host (`./mb check`, `./mb build`) | Every build |
| **Host unit tests (ASan + UBSan)** | All `lib/` modules: parsers, formats, maps, signals, scheduler, vnode/lease state machines | Host (`./mb test`) | Every change touching them |
| **Static analysis** | `clang-tidy` and Clang Static Analyzer over kernel/lib translation units | Host | Pre-commit / CI |
| **Stateless model checking** | Exhaustive thread/IRQ/weak-memory interleaving of concurrent state machines | Host (`check/`) | Every change to concurrent cores |
| **Fuzzing (`libFuzzer` + ASan/UBSan)** | All edge parsers: ACPI/AML, FDT, ELF, tar, UFS, GPT, network headers, EDID, ioctls | Host (saved corpus in `tests/corpus/`) | Continuously |
| **In-kernel self-tests** | Traps, MMU/TLB shootdown, SMP context switch, lock ranks, timers, guard pages | QEMU (3 ISAs, 4 CPUs) | Every change touching L1/L3 |
| **Differential call & projection tests** | Per-syscall argument/errno matrices; masked `sysctl`/`ps`/`devinfo`/`gpart`/`ifconfig` diffs; disk & TCP round trips | QEMU (both kernels) | Every L5/L6 change |
| **FreeBSD `/usr/tests` (`kyua`)** | Baseline-matched conformance against stock FreeBSD's own test suite | QEMU (both kernels) | Milestone exits |
| **Fault injection** | Deterministic allocation failure schedules, random kernel preemption, silent devices, random QEMU power cuts | QEMU | Step and milestone exits |
| **Hardware-in-the-loop & benchmarks** | Real power islands, thermal budgets, real drivers, and charter D12 performance budgets (interleaved with stock) | Target boards | M6 onward (enforced M7) |

## Model checking (`check/`)

Key concurrent algorithms (lease gate/ledger, vnode reclaim, power island transitions, epoch reclamation, wait queues/turnstiles, zone per-CPU magazines, socket teardown) are written as pure C23 `lib/` state machines parameterized by a small `world_ops` table.

A compact C23 stateless model checker in `check/` drives every reachable schedule (including preemptions, interrupts, and weak-memory reorderings relevant to ARM64 and RV64). Every model ships with **planted-bug mutations** (a dropped barrier, swapped unlock/wake, missing state check) that the checker *must* catch to prove the model has teeth.

## Debug kernel invariants

Debug builds (`MB_DEBUG=1`) include FreeBSD `INVARIANTS` + `WITNESS` equivalents:
- Strict runtime lock-rank verification on every lock acquisition.
- Allocation redzones, slab free-poisoning, and stack guard pages.
- Tagged-union tag checks before every payload access.
- Built-in serial kernel debugger (`ddb`-style) and crash dumps with our host dump reader (charter D8) starting in M1.

## Flake policy

A failure that reproduces only sometimes is a real bug. Logs are preserved in `build/logs/`, the root cause is fixed, and tests are never retried until green or weakened to hide races.
