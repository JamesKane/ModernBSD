# LLD: CPU Classes & Energy/Fairness Scheduler Policy (`scheduler`)

*Status: Accepted (2026-12-28). Milestone: M6 (First metal).*

## 1. Purpose and Scope

Implement a host-testable pure C23 scheduler policy library (`lib/include/lib/sched.h`, `lib/src/sched.c`) integrated into the L3 SMP scheduler (`core/exec/sched.c`), upgrading M1's priority round-robin placement to:

1. **CPU Classes & Topology**: Group CPUs by compute capacity (`1..1024`, normalized to fastest class = 1024), efficiency class (`MB_CPU_CLASS_PERF`, `MB_CPU_CLASS_EFF`, `MB_CPU_CLASS_LITTLE`), cluster ID, and ISA feature mask (populated from ACPI `PPTT` / FDT `capacity-dmips-mhz` / CPUID / MIDR).
2. **ULE-Style Interactivity Scoring**: Track per-thread sleep-time vs run-time ratio (`interactivity = 0..100`) so interactive/I/O-bound threads (shells, TTYs, packet workers) get low latency without starving batch/compile workloads.
3. **Capacity- & Thermal-Aware Placement**:
   - Incorporate per-CPU live thermal capacity ceiling (`thermal_cap = 1..1024`, default 1024; updated by L3 Power / M7 thermal controller).
   - Place high-utilization / compute-heavy threads on highest effective-capacity P-cores (`eff_cap = min(base_cap, thermal_cap)`).
   - Pack low-utilization / interactive background threads onto efficiency cores when available, respecting `cpuset(2)` affinity and required ISA feature masks.
4. **Work-Stealing Load Balancer**: Idle CPUs steal the highest-urgency migratable thread from the most overloaded CPU (respecting `cpu_binding`, `pin_count`, and feature compatibility).

## 2. Pure C23 `lib/sched` State

```c
enum mb_cpu_class : uint8_t {
    MB_CPU_CLASS_PERF = 0,   /* Big / P-core (e.g. Sky1 A720, Raptor Cove, Zen 5) */
    MB_CPU_CLASS_MID = 1,    /* Mid-tier core (e.g. Sky1 A720-mid) */
    MB_CPU_CLASS_EFF = 2,    /* Efficiency / E-core (e.g. Gracemont, A520) */
};

typedef struct {
    uint32_t cpu_id;
    uint32_t cluster_id;
    enum mb_cpu_class cls;
    uint16_t base_capacity;    /* 1..1024 */
    uint16_t thermal_ceiling;  /* 1..1024 (live thermal cap) */
    uint64_t isa_features;     /* bitmask of ISA extensions */
    uint32_t load_nr;          /* current runnable queue depth */
    bool online;
} mb_sched_cpu_info_t;

typedef struct {
    uint8_t base_prio;
    uint16_t util_avg;         /* 0..1024 EWMA CPU utilization */
    uint32_t sleep_ticks;
    uint32_t run_ticks;
    uint64_t required_isa;
    uint64_t affinity_mask;    /* 0 = all online CPUs */
    uint32_t last_cpu;
    bool pinned;
} mb_sched_task_info_t;
```

## 3. Core Algorithms

- **`mb_sched_interactivity_score(sleep_ticks, run_ticks)`**: ULE-style `0..100` score (lower = more interactive), giving a bounded priority boost (`-16..0`) for interactive tasks while keeping realtime priorities (`< 64`) untouched.
- **`mb_sched_pick_cpu(cpus, ncpus, task)`**:
  - Filters to `online && allowed_by_affinity && has_required_isa`.
  - Computes per-CPU score from `eff_cap = min(base_capacity, thermal_ceiling)` and current `load_nr`:
    - Heavy tasks (`util_avg >= 512`): maximize `eff_cap / (load_nr + 1)` with small cache-affinity bonus for `last_cpu`.
    - Light/interactive tasks (`util_avg < 512`): prefer least-loaded CPU whose `eff_cap >= max(256, util_avg)`, preferring `MB_CPU_CLASS_EFF` when idle to save energy while avoiding thermally throttled cores.
- **`mb_sched_pick_steal_donor(cpus, ncpus, thief_cpu)`**: Selects the busiest non-thief CPU with `load_nr >= 2` (or `load_nr >= 1` when thief has higher `eff_cap` than donor — misfit migration!).

## 4. Lock Order & Userland Projection

- Preserves M1's exact lock-rank discipline (`MB_RANK_RUNQ = 80`, ordered by ascending `cpu_id` when locking two run queues during steal).
- Exposes `kern.sched.name` (`"ULE-mb"`), `kern.sched.quantum`, `kern.sched.cpu_classes`, `kern.sched.steals`, and `kern.sched.migrations` via `sysctl`.

## 5. Verification Plan

- Host unit tests (`tests/test_lib.c`): hybrid P/E placement, thermal throttling migration, ISA feature filtering, interactivity boost, misfit work-stealing.
- `check/` concurrency model (`model_sched_steal_thermal` with planted bug missing thermal-ceiling / affinity check on steal).
- Live 4-CPU SMP stress + interleaved `./mb bench` comparison against stock FreeBSD ULE across `amd64`, `arm64`, and `riscv64`.

## 6. Explicit Non-Goals

- Full closed-loop M7 thermal governor (M6 exposes `mb_sched_set_thermal_ceiling()` and tests it; M7 wires live thermal sensors into it).
