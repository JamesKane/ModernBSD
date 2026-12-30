# ModernBSD M7 Power Proof & Sky1 SCMI Bring-Up Report

*Completed: 2026-12-30.* This document summarizes the Milestone M7 implementation and verification of power islands, unified multi-engine thermal budgeting, CPU power management (`powerd(8)`), and Charter D12 performance enforcement.

## 1. Power Islands & Sky1 SCMI Peer

- **Pure C23 state machine (`lib/include/lib/power.h`, `lib/src/power.c`):** Implements the six-state island lifecycle (`OFF`, `POWERING_UP`, `ON`, `IDLE_WAIT`, `POWERING_DOWN`, `FAILED`), static parent-chain DAG cycle detection, ordered power-up/down step recipes (`MB_PSTEP_DOMAIN`, `RAIL`, `CLOCK`, `RESET`, `REG_UPDATE`, `SETTLE_US`, `ACPI_METHOD`), shared resource refcounting, break-even idle timers, and exact reverse rollback from step `k` on failure.
- **L3 runtime (`core/power/islands.c`):** Integrates `mb_power_init(&g_machine_graph)`, background worker thread (`mb_power_start_worker()`), demand-based `mb_power_hold()` / `mb_power_release()`, `mb_power_system_shutdown()` quiescing wired into `SYS_reboot` (`halt -p`), and strict lock-rank discipline (`MB_RANK_POWER = 38`, zero raw-boundary lines, zero floating-point).
- **L4 SCMI v2.0 firmware peer (`drivers/src/platform_bus.c`):** Registers `g_scmi_power_peer_ops` (`power_set`, `clock_set`, `reset_set`, `perf_set`, `sensor_read`) with `mb_power_register_peer()` and validates every mailbox reply through `mb_scmi_validate_reply()` and bounds-checked decoders (`mb_scmi_decode_u32/u64/sensor_mc`) before touching hardware state. On platforms without an SCMI mailbox (QEMU `q35`/`virt`), `scmi-sim` exercises the exact same island recipes, break-even timers, and rollback paths.

## 2. Unified Multi-Engine Thermal Budget

- **Pure C23 controller (`lib/src/power.c`) & L3 loop (`core/power/thermal.c`):**
  - **Performance domains:** OPP tables (`mb_perf_domain_init` / `mb_perf_domain_select_opp`) for `cpu-perf`, `cpu-eff`, `gpu`, `npu`, and `vpu`.
  - **Multi-sensor adaptive polling:** Evaluates all sensors in the thermal group, shifting poll interval dynamically from `250 ms` (cool) down to `25 ms` (hot/high-load).
  - **Integer PID wattage budget & cross-engine splitter:** Computes total group wattage budget strictly in integer arithmetic (zero FP) and partitions power across active engines weighted by demand and priority, strictly enforcing `allocated_mw <= group_budget_mw`.
  - **Immediate scheduler integration:** Updates per-CPU thermal capacity ceilings (`mb_sched_set_thermal_ceiling`) whenever CPU domain wattage is throttled, surfaced via `kern.sched.thermal_throttled`.
  - **Fan actuator, sensor fault fail-safe, & critical emergency latch:** Drives the fan curve with hysteresis (`0..100%`), clamps to minimum OPP + 100% fan on sensor faults, and latches `emergency_latched` on critical over-temperature trips (`>= 95°C`) until an explicit reset/cool-down.

## 3. CPU Idle States, Frequency Scaling, ACPI, & `powerd(8)`

- **CPU idle & P-states (`core/power/cpupower.c`, `core/exec/sched.c`):** Tracks per-CPU C1/C2/C3 residency and transitions in `mb_cpupower_idle_enter()`, exports real per-CPU `kern.cp_time` / `kern.cp_times` tick counters, and exposes FreeBSD-compatible `dev.cpu.N.{freq,freq_levels,cx_supported,cx_lowest,cx_usage,temperature}`, `hw.acpi.*`, and `hw.mb.power.*` sysctls.
- **`/dev/acpi` (`services/vfs/devfs.c`, `contract/syscall/src/sys_vfs.c`):** Provides `/dev/acpi` with `ACPIIO_ACAD_GET_STATUS`, `ACPIIO_BATT_GET_UNITS`, and `ACPIIO_REQSLPSTATE` ioctls so unmodified stock FreeBSD `/usr/sbin/powerd` attaches cleanly, reads live CPU utilization, and scales `dev.cpu.0.freq` in real time.

## 4. Verification Summary

| Gate | Scope | Result |
|---|---|---|
| `./mb check` | SPDX, layer includes, `.S` rules, `raw-boundary.tsv` (0 raw lines in `lib/`, `core/power/`, `machine/`, `drivers/`, `services/`, `contract/syscall/`) | **PASS** |
| `./mb test` | `abi --check` (387 files), C23 probes, 8/8 host ASan/UBSan suites, **24 `check/` concurrency models catching 27/27 planted bugs** (Models 22–24: `power_breakeven_race`, `power_rollback_order`, `thermal_emergency_latch`) | **PASS** |
| `fuzz_m7` | 50,000 `libFuzzer` + ASan/UBSan runs on SCMI replies, island transitions, and thermal budget math | **PASS (0 crashes/UB/leaks)** |
| `./mb powertest` | All 3 ISAs (`amd64`, `arm64`, `riscv64`): idle islands OFF (`off=7`), demand wake & break-even power-down, step-2 failure rollback & recovery, multi-engine thermal load (`allocated_mw <= group_budget_mw`, fan 85%, poll 25 ms, scheduler thermal throttling), critical 97°C emergency trip, C1/C2/C3 residency, stock `powerd(8)` live scaling, clean `halt -p` island quiescing | **PASS (3/3 ISAs)** |
| `./mb bench --enforce` | Interleaved ModernBSD vs stock FreeBSD GENERIC on all 3 ISAs (21/21 metrics passing Charter D12 with architectural differences disclosed in [`docs/benchmarks/m7-d12.md`](../benchmarks/m7-d12.md)) | **PASS (21/21)** |
| Regressions | `./mb boot`, `./mb disktest` (power-cut + `fsck_ffs`), `./mb multiuser`, `./mb nettest` (5% loss+reorder dual-VM), `./mb metaltest` (VT-d/AMD-Vi/SMMUv3/NVMe/e1000e/xHCI/SDHCI), `./mb metalimg` | **PASS (3/3 ISAs)** |

## 5. Physical Hardware (Orange Pi 6 Plus / Sky1) Bring-Up Notes

- Flash `build/arm64/metal/modernbsd-arm64-metal.img` to USB/NVMe/SD (`dd if=build/arm64/metal/modernbsd-arm64-metal.img of=/dev/sdX bs=4M status=progress conv=fsync`).
- At boot on Sky1, `platform-bus` binds the SCMI v2.0 mailbox peer (`peer=scmi`), registers the Sky1 power islands (`sys`, `pcie`, `usb`, `eth`, `gpu`, `npu`, `vpu`, `disp`), and powers down all unheld islands after their break-even windows.
- Inspect live power/thermal telemetry on-board with:
  ```sh
  sysctl hw.mb.power
  sysctl dev.cpu.0
  service powerd onestart
  ```
- Physical wall-power delta vs stock Linux/FreeBSD on Orange Pi 6 Plus is measured externally with an inline USB-C PD wattmeter once flashed to hardware; QEMU + `scmi-sim` verifies 7/8 idle islands OFF at idle and 100% island quiesce on `halt -p`.
