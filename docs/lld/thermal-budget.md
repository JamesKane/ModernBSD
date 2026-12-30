# LLD: Unified Thermal Budget & Performance Domains (`thermal-budget`)

*Accepted on 2026-12-30.* M7 (Power proof). High-level designs: [04 Power](../design/04-power.md), [05 Execution](../design/05-execution.md).

**Purpose.** Define the deterministic performance-domain OPP selector, multi-sensor thermal group controller, cross-engine power budget allocator (CPU clusters, GPU, NPU, VPU sharing one heatsink), active cooling fan actuator, critical emergency trip path, and CPU idle/frequency scaling (`powerd(8)` + `dev.cpu.*` + `hw.acpi.*` projections).

---

## 1. C23 Types and Tagged States (`lib/include/lib/power.h`)

```c
enum mb_engine_kind : uint8_t {
    MB_ENG_CPU_PERF = 0,  /* Big / P-core CPU cluster */
    MB_ENG_CPU_MID = 1,   /* Mid CPU cluster (e.g. Sky1 A720-mid) */
    MB_ENG_CPU_EFF = 2,   /* Efficiency / E-core cluster */
    MB_ENG_GPU = 3,       /* Graphics engine (Mali-G720, Radeon, etc.) */
    MB_ENG_NPU = 4,       /* Neural accelerator (Zhouyi NPU) */
    MB_ENG_VPU = 5,       /* Video decode/encode engine (Linlon VPU) */
    MB_ENG_DISPLAY = 6,   /* Display pipeline (DPU) */
};

enum mb_thermal_state : uint8_t {
    MB_THERM_NORMAL = 0,   /* temp < passive_mc; full sustainable budget */
    MB_THERM_PASSIVE = 1,  /* passive_mc <= temp < hot_mc; PID-throttled budget */
    MB_THERM_HOT = 2,      /* hot_mc <= temp < critical_mc; minimum floor + 100% fan */
    MB_THERM_CRITICAL = 3, /* temp >= critical_mc; direct emergency shutdown */
};

typedef struct {
    uint32_t freq_khz;     /* Operating frequency in kHz */
    uint32_t voltage_mv;   /* Nominal rail voltage in mV */
    uint32_t power_mw;     /* Dynamic + static power at 100% load in mW */
    uint16_t capacity;     /* Normalized compute capacity 1..1024 (CPUs) */
} mb_opp_t;
```

### Performance Domain (`mb_perf_domain_t`)

- Sorted ascending table of up to `MB_MAX_OPPS = 16` operating points.
- Inputs:
  - `demand_pct` (`0..100`): instantaneous engine utilization demand (from scheduler runq load or synthetic/engine queue depth).
  - `budget_mw`: current wattage allocation granted by its parent thermal group.
  - `user_min_khz` / `user_max_khz`: user policy bounds (e.g. `powerd(8)` writing `dev.cpu.0.freq`).
- Output:
  - `cur_opp`: highest OPP satisfying `opp.power_mw <= budget_mw`, `opp.freq_khz <= user_max_khz`, and matching `max(demand_freq, user_min_khz)` (with hard guarantee that thermal `budget_mw` overrides user requests when thermally constrained).
  - `eff_capacity`: `opp.capacity` pushed immediately to `mb_sched_set_thermal_ceiling()` for CPU cluster domains so `lib/sched` avoids placing heavy tasks onto thermally throttled cores.

### Thermal Group (`mb_thermal_group_t`)

- Groups up to `MB_MAX_GROUP_SENSORS = 8` sensors and `MB_MAX_GROUP_DOMAINS = 8` performance domains sharing one physical cooling envelope (e.g. Sky1 SoC package or Mac Pro 6,1 shared heatsink).
- Fixed-point integer arithmetic ONLY (zero floating-point instructions, complying with kernel `-mgeneral-regs-only` / `-mno-sse`):
  - Temperatures in millidegrees Celsius (`int32_t temp_mc`, e.g. `65000` = 65.0 °C).
  - Power budgets in milliwatts (`uint32_t mw`, e.g. `15000` = 15.0 W).
  - Trip points: `passive_mc` (default 70000), `hot_mc` (default 85000), `critical_mc` (default 95000), `hysteresis_mc` (default 2000).
  - Sustainable budget `sustainable_mw`, minimum survival floor `min_budget_mw`, maximum turbo `max_budget_mw`.

---

## 2. Deterministic Control & Budget Splitting Algorithm

1. **Sensor aggregation & adaptive poll cadence:**
   - `peak_mc = max(sensor[i].temp_mc)` across active sensors.
   - Poll interval tightens deterministically near trip points:
     - `NORMAL` (`< passive - 10 °C`): 500 ms
     - `APPROACHING` (`passive - 10 °C .. passive`): 100 ms
     - `PASSIVE` / `HOT`: 25 ms
2. **Critical trip check (first, before anything else):**
   - If `peak_mc >= critical_mc`: transition immediately to `MB_THERM_CRITICAL`, clamp all domains to OPP 0, set fan to 100%, set `emergency_shutdown = true`, and invoke the direct thermal emergency hook without waiting on drivers.
3. **Integer PID thermal budget controller:**
   - Error `err_mc = passive_mc - peak_mc` (positive when cool, negative when above passive trip).
   - Integral accumulator `integral_mc` clamped to anti-windup bounds `[-200000, +200000]`.
   - `delta_mw = (kp * err_mc + ki * integral_mc + kd * (prev_temp_mc - peak_mc)) / 1000`.
   - `group_budget_mw = clamp(sustainable_mw + delta_mw, min_budget_mw, max_budget_mw)`.
   - In `HOT` state (`peak_mc >= hot_mc`), force `group_budget_mw = min_budget_mw` and `fan_pct = 100`.
4. **Cross-engine demand-and-weight budget split:**
   - Each domain `i` computes its requested power `req_mw[i]` from its `demand_pct` and max OPP power (with idle/off islands requesting 0 mW and active domains receiving a small base floor `opp[0].power_mw`).
   - If `sum(req_mw) <= group_budget_mw`: every active domain receives its full `req_mw[i]`.
   - Otherwise, remaining budget above active floors is divided proportionally to `weight[i] * req_mw[i]`, with exact integer remainder distribution so `sum(grant_mw[i]) <= group_budget_mw` holds **strictly as an invariant** (never overshooting the group envelope!).
5. **Fan / active cooling actuator:**
   - Linear ramp from `0%` at `fan_on_mc` (default 50000 m°C) to `100%` at `hot_mc` (85000 m°C), with 2 °C hysteresis.

---

## 3. CPU Idle States (C-states), P-states, and `powerd(8)`

- Per-CPU idle states (`core/power/cpupower.c`):
  - `C1` (1 us exit latency): ISA halt (`HLT` / `WFI`).
  - `C2` (20 us exit latency): shallow clock-gated idle (when next timer >= 60 us).
  - `C3` (100 us exit latency): deep cluster idle (PSCI `CPU_SUSPEND` / SBI HSM suspend / ACPI C3 when next timer >= 300 us and `cx_lowest >= C3`).
  - Tracks per-CPU C-state residency counts & microseconds for `dev.cpu.N.cx_usage` and idle power estimation (`hw.mb.power.idle_power_mw`).
- `powerd(8)` integration:
  - Exposes standard FreeBSD sysctls: `dev.cpu.0.freq` (RW), `dev.cpu.0.freq_levels` (RO, `"MHz/mW ..."` format expected by `powerd(8)`), `dev.cpu.N.cx_supported`, `dev.cpu.N.cx_lowest` (RW), `dev.cpu.N.cx_usage`, `dev.cpu.N.temperature` (tenths of Kelvin, FreeBSD `IK` format!), `hw.acpi.acline`, `hw.acpi.thermal.tz0.temperature`, `hw.acpi.cpu.cx_lowest`, and `/dev/acpi`.
  - Writing `dev.cpu.0.freq` updates the CPU performance domain's `user_max_khz` bound and immediately re-evaluates the OPP (while thermal ceiling still takes precedence if hot!).

---

## 4. Lock-Rank Ordering & Failure Handling

- Lock rank: `MB_RANK_THERMAL = 16` (strictly below `MB_RANK_POWER = 15`? Wait: thermal updates performance domains and calls `mb_sched_set_thermal_ceiling`, never calls `mb_island_hold` while holding thermal lock; lock order is `MB_RANK_POWER = 15` < `MB_RANK_THERMAL = 16` < `MB_RANK_PLATFORM = 35` < `MB_RANK_RUNQ = 80`).
- Sensor read failure or out-of-range reading (`< -40000 m°C` or `> 150000 m°C`): treated conservatively as fault; repeated sensor failure clamps budget to `min_budget_mw` and ramps fan to `100%` (fail-safe!).
- Actuator (`set_opp` / `set_fan`) failure: logged once, does not crash controller; thermal group retains safe conservative ceiling.

---

## 5. Verification Plan

- **Host ASan/UBSan tests (`tests/test_lib.c`):** PID convergence under step heat load, strict `sum(grant_mw) <= group_budget_mw` across 5 simultaneous engines (CPU big/mid/eff + GPU + NPU + VPU), thermal override of `powerd` user frequency request, fan hysteresis, fail-safe on sensor fault, critical emergency trip.
- **Stateless model checker (`check/` in `tests/test_models.c`):**
  - `thermal-budget-trip`: concurrent sensor update (hitting `critical_mc`), demand update, and user frequency change; planted bug lets a concurrent demand/user write overwrite `MB_THERM_CRITICAL` ceiling back up after critical trip!
- **Fuzzer (`tests/fuzz_m7.c`):** random temperature/demand/trip/OPP tables asserting zero overflow, zero division-by-zero, and strict budget invariant.
- **Live 3-ISA QEMU verification (`./mb powertest`):** synthetic multi-engine load stays within budget, throttles CPU capacity in `lib/sched`, ramps fan, runs stock FreeBSD `powerd(8)` against `dev.cpu.0.freq` + `kern.cp_time`, and verifies emergency trip.

---

## 6. Explicit Non-Goals

- Floating-point thermal models (strict integer fixed-point only).
- Machine-learning workload predictors (deterministic proportional-integral control + explicit demand inputs).
