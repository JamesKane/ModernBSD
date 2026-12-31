/* SPDX-License-Identifier: BSD-2-Clause */
/* Copyright (c) 2026, James R Kane */
/*
 * Layer 3 Power Management Subsystem (docs/design/04-power.md,
 * docs/lld/islands.md, docs/lld/thermal-budget.md):
 *   - Power islands, recipes, holds, break-even idle timers, rollback
 *   - Performance domains, sensors, unified thermal group budget & fan
 *   - CPU idle C-states, P-states / OPP frequency scaling, powerd(8) support
 * Zero raw-boundary lines.
 */

#ifndef MB_CORE_POWER_H
#define MB_CORE_POWER_H

#include <core/exec.h>
#include <core/lease.h>
#include <lib/power.h>
#include <machine/graph.h>
#include <mb/types.h>

/* Firmware peer operations implemented by L4 (SCMI v2.0, ACPI, PSCI/SBI). */
typedef struct {
    const char *MB_NONNULL name;
    mb_errno_t (*MB_NULLABLE power_set)(void *MB_NULLABLE ctx, uint32_t domain_id, bool on);
    mb_errno_t (*MB_NULLABLE clock_set)(void *MB_NULLABLE ctx, uint32_t clock_id, bool enable,
                                        uint64_t rate_hz);
    mb_errno_t (*MB_NULLABLE reset_set)(void *MB_NULLABLE ctx, uint32_t reset_id,
                                        bool assert_reset);
    mb_errno_t (*MB_NULLABLE perf_set)(void *MB_NULLABLE ctx, uint32_t perf_id, uint32_t freq_khz);
    mb_errno_t (*MB_NULLABLE sensor_read)(void *MB_NULLABLE ctx, uint32_t sensor_id,
                                          int32_t *MB_NONNULL out_mc);
    mb_errno_t (*MB_NULLABLE fan_set)(void *MB_NULLABLE ctx, uint8_t pct);
} mb_power_peer_ops_t;

typedef struct {
    uint16_t island_id;
    bool active;
    const mb_live_regs_t *MB_NULLABLE regs;
} mb_power_hold_t;

typedef struct {
    char peer_name[24];
    char group_name[24];
    uint32_t islands_total;
    uint32_t islands_on;
    uint32_t islands_idle_wait;
    uint32_t islands_off;
    uint32_t islands_failed;
    uint64_t power_transitions;
    uint32_t active_power_mw;
    uint32_t idle_power_mw;
    uint32_t group_budget_mw;
    uint32_t allocated_mw;
    int32_t peak_temp_mc;
    int32_t passive_mc;
    int32_t hot_mc;
    int32_t critical_mc;
    uint8_t fan_pct;
    uint8_t thermal_state;
    uint32_t poll_interval_ms;
    uint64_t thermal_trips;
    bool emergency_shutdown;
    bool ac_online;
    uint32_t perf_domain_count;
} mb_power_telemetry_t;

/* Subsystem initialization & firmware peer registration. */
void mb_power_init(const mb_graph_t *MB_NONNULL g);
void mb_power_start_worker(void);
void mb_power_register_peer(const mb_power_peer_ops_t *MB_NONNULL ops, void *MB_NULLABLE ctx);
typedef void (*mb_power_shutdown_hook_t)(void);
void mb_power_register_shutdown_hook(mb_power_shutdown_hook_t MB_NONNULL fn);

/* Power islands API. */
uint16_t mb_power_island_find(const char *MB_NONNULL name);
[[nodiscard]] mb_errno_t mb_power_island_hold(uint16_t island_id, mb_sleepable_t *MB_NONNULL ctx,
                                              mb_power_hold_t *MB_NONNULL out_hold)
    MB_REQUIRES(ctx);
void mb_power_island_release(mb_power_hold_t *MB_NONNULL hold);
void mb_power_island_bind_lease(uint16_t island_id, mb_lease_t *MB_NONNULL lease);
void mb_power_island_tick_now(void);
[[nodiscard]] mb_errno_t mb_power_island_demand_pulse(uint16_t island_id,
                                                      mb_sleepable_t *MB_NONNULL ctx)
    MB_REQUIRES(ctx);
void mb_power_island_inject_fail(uint16_t island_id, int32_t fail_step);
[[nodiscard]] mb_errno_t mb_power_island_reset_failed(uint16_t island_id);
uint32_t mb_power_system_shutdown(void);
void mb_power_format_islands(char *MB_NONNULL buf, size_t cap);

/* Thermal budget & performance domains API. */
void mb_thermal_init(const mb_graph_t *MB_NONNULL g);
void mb_thermal_step_now(void);
void mb_thermal_set_synth_temp(int32_t temp_mc);
void mb_thermal_set_synth_load(uint32_t load_pct);
void mb_thermal_set_budget_cap(uint32_t cap_mw);
void mb_thermal_set_emergency_trap(bool trap_only);
void mb_thermal_reset_emergency(void);
void mb_thermal_format_domains(char *MB_NONNULL buf, size_t cap);
void mb_thermal_set_engine_demand(enum mb_engine_kind kind, uint8_t demand_pct);
void mb_thermal_get_engine_state(enum mb_engine_kind kind, uint32_t *MB_NULLABLE out_freq_khz,
                                 uint32_t *MB_NULLABLE out_power_mw,
                                 uint16_t *MB_NULLABLE out_cap,
                                 uint32_t *MB_NULLABLE out_budget_mw);
void mb_power_get_telemetry(mb_power_telemetry_t *MB_NONNULL out);

/* CPU C-states, P-states, and powerd(8) support. */
void mb_cpupower_init(const mb_graph_t *MB_NONNULL g);
void mb_cpupower_idle_enter(uint32_t cpu_id);
uint32_t mb_cpupower_get_freq_mhz(uint32_t cpu_id);
[[nodiscard]] mb_errno_t mb_cpupower_set_freq_mhz(uint32_t cpu_id, uint32_t mhz);
void mb_cpupower_format_freq_levels(uint32_t cpu_id, char *MB_NONNULL buf, size_t cap);
uint8_t mb_cpupower_get_cx_lowest(uint32_t cpu_id);
[[nodiscard]] mb_errno_t mb_cpupower_set_cx_lowest(uint32_t cpu_id, uint8_t max_c);
void mb_cpupower_format_cx_supported(uint32_t cpu_id, char *MB_NONNULL buf, size_t cap);
void mb_cpupower_format_cx_usage(uint32_t cpu_id, char *MB_NONNULL buf, size_t cap);
int32_t mb_cpupower_get_temp_dk(uint32_t cpu_id);
uint32_t mb_cpupower_idle_power_mw(void);

/* Internal bridge between islands.c and thermal.c (core-private). */
void mb_power_island_summary(mb_island_summary_t *MB_NONNULL out);
bool mb_power_island_is_off(uint16_t island_id);
mb_errno_t mb_power_peer_perf_set(uint32_t perf_id, uint32_t freq_khz);
mb_errno_t mb_power_peer_sensor_read(uint32_t sensor_id, int32_t *MB_NONNULL out_mc);
mb_errno_t mb_power_peer_fan_set(uint8_t pct);
const char *MB_NONNULL mb_power_peer_name(void);

#endif /* MB_CORE_POWER_H */
