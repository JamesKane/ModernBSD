/* SPDX-License-Identifier: BSD-2-Clause */
/* Copyright (c) 2026, James R Kane */
/*
 * Layer 3 Unified Thermal Group Budget Controller & Performance Domains
 * (docs/lld/thermal-budget.md):
 *   - Manages Sky1/generic multi-engine thermal group (CPU big/mid/eff + GPU +
 *     NPU + VPU sharing one cooling envelope)
 *   - Drives PID wattage budget, fan actuator, SCMI perf levels, and immediate
 *     scheduler CPU-cluster capacity ceilings (mb_sched_set_thermal_ceiling)
 *   - Handles critical emergency trip directly without waiting on drivers
 * Zero raw-boundary lines; zero floating-point operations.
 */

#include <arch/boot.h>
#include <arch/platform.h>
#include <core/exec.h>
#include <core/power.h>
#include <mb/log.h>
#include <mb/mem.h>

static mb_spinlock_t g_therm_lock = MB_SPINLOCK_INIT_RANK(MB_RANK_THERMAL);
static mb_thermal_group_t g_therm_grp MB_GUARDED_BY(g_therm_lock);
static bool g_therm_inited = false;
static int32_t g_synth_temp_mc MB_GUARDED_BY(g_therm_lock) = 0;
static uint32_t g_default_sustainable_mw = 15000U;
static uint32_t g_default_max_mw = 20000U;
static bool g_emergency_trap_only MB_GUARDED_BY(g_therm_lock) = true;
static bool g_emergency_logged MB_GUARDED_BY(g_therm_lock) = false;

static uint16_t g_cpu_domain_map[MB_MAX_CPUS]; /* CPU id -> thermal group domain index */

static const mb_opp_t k_cpu_perf_opps[] = {
    { .freq_khz = 800000U, .voltage_mv = 700U, .power_mw = 800U, .capacity = 320U },
    { .freq_khz = 1200000U, .voltage_mv = 760U, .power_mw = 1400U, .capacity = 480U },
    { .freq_khz = 1800000U, .voltage_mv = 840U, .power_mw = 2600U, .capacity = 720U },
    { .freq_khz = 2200000U, .voltage_mv = 920U, .power_mw = 3800U, .capacity = 880U },
    { .freq_khz = 2600000U, .voltage_mv = 1000U, .power_mw = 5200U, .capacity = 1024U },
};

static const mb_opp_t k_cpu_eff_opps[] = {
    { .freq_khz = 600000U, .voltage_mv = 650U, .power_mw = 300U, .capacity = 192U },
    { .freq_khz = 1000000U, .voltage_mv = 720U, .power_mw = 600U, .capacity = 320U },
    { .freq_khz = 1400000U, .voltage_mv = 800U, .power_mw = 1100U, .capacity = 448U },
    { .freq_khz = 1800000U, .voltage_mv = 880U, .power_mw = 1700U, .capacity = 512U },
};

static const mb_opp_t k_gpu_opps[] = {
    { .freq_khz = 300000U, .voltage_mv = 720U, .power_mw = 1000U, .capacity = 300U },
    { .freq_khz = 500000U, .voltage_mv = 800U, .power_mw = 2200U, .capacity = 550U },
    { .freq_khz = 700000U, .voltage_mv = 880U, .power_mw = 3800U, .capacity = 800U },
    { .freq_khz = 900000U, .voltage_mv = 960U, .power_mw = 5500U, .capacity = 1024U },
};

static const mb_opp_t k_npu_opps[] = {
    { .freq_khz = 400000U, .voltage_mv = 720U, .power_mw = 700U, .capacity = 350U },
    { .freq_khz = 700000U, .voltage_mv = 820U, .power_mw = 1800U, .capacity = 680U },
    { .freq_khz = 1000000U, .voltage_mv = 920U, .power_mw = 4000U, .capacity = 1024U },
};

static const mb_opp_t k_vpu_opps[] = {
    { .freq_khz = 300000U, .voltage_mv = 720U, .power_mw = 500U, .capacity = 400U },
    { .freq_khz = 600000U, .voltage_mv = 840U, .power_mw = 2200U, .capacity = 1024U },
};

void mb_thermal_init(const mb_graph_t *MB_NONNULL g) MB_REQUIRES(!&g_therm_lock) {
    uint16_t id_soc = mb_power_island_find("soc-core");
    uint16_t id_gpu = mb_power_island_find("gpu-mali");
    uint16_t id_npu = mb_power_island_find("npu-zhouyi");
    uint16_t id_vpu = mb_power_island_find("vpu-linlon");

    mb_spin_lock(&g_therm_lock);
    /* Unified SoC thermal envelope: 70°C passive, 85°C hot, 95°C critical, 15W sustainable. */
    mb_thermal_group_init(&g_therm_grp, "soc-package", 70000, 85000, 95000,
                          g_default_sustainable_mw, 3500U, g_default_max_mw);
    (void)mb_thermal_group_add_sensor(&g_therm_grp, "cpu-pkg", 0U, 42000, nullptr);
    (void)mb_thermal_group_add_sensor(&g_therm_grp, "gpu-die", 1U, 39000, nullptr);
    (void)mb_thermal_group_add_sensor(&g_therm_grp, "npu-die", 2U, 38000, nullptr);

    mb_perf_domain_t d = {};
    mb_perf_domain_init(&d, "cpu-perf", MB_ENG_CPU_PERF, id_soc, 0U, 400U, k_cpu_perf_opps,
                        (uint8_t)MB_ARRAY_LEN(k_cpu_perf_opps));
    d.demand_pct = 25U;
    (void)mb_thermal_group_add_domain(&g_therm_grp, &d, nullptr);

    mb_perf_domain_init(&d, "cpu-eff", MB_ENG_CPU_EFF, id_soc, 1U, 250U, k_cpu_eff_opps,
                        (uint8_t)MB_ARRAY_LEN(k_cpu_eff_opps));
    d.demand_pct = 20U;
    (void)mb_thermal_group_add_domain(&g_therm_grp, &d, nullptr);

    mb_perf_domain_init(&d, "gpu-mali", MB_ENG_GPU, id_gpu, 2U, 300U, k_gpu_opps,
                        (uint8_t)MB_ARRAY_LEN(k_gpu_opps));
    d.demand_pct = 0U;
    (void)mb_thermal_group_add_domain(&g_therm_grp, &d, nullptr);

    mb_perf_domain_init(&d, "npu-zhouyi", MB_ENG_NPU, id_npu, 3U, 200U, k_npu_opps,
                        (uint8_t)MB_ARRAY_LEN(k_npu_opps));
    d.demand_pct = 0U;
    (void)mb_thermal_group_add_domain(&g_therm_grp, &d, nullptr);

    mb_perf_domain_init(&d, "vpu-linlon", MB_ENG_VPU, id_vpu, 4U, 150U, k_vpu_opps,
                        (uint8_t)MB_ARRAY_LEN(k_vpu_opps));
    d.demand_pct = 0U;
    (void)mb_thermal_group_add_domain(&g_therm_grp, &d, nullptr);

    for (uint32_t i = 0U; i < MB_MAX_CPUS; i++) {
        g_cpu_domain_map[i] = 0U; /* Default cpu-perf */
    }
    for (uint16_t i = 0U; i < g->cpu_count && i < MB_MAX_CPUS; i++) {
        if (g->cpus[i].capacity > 0U && g->cpus[i].capacity < 600U) {
            g_cpu_domain_map[i] = 1U; /* cpu-eff */
        }
    }
    g_synth_temp_mc = 0;
    g_emergency_trap_only = true;
    g_emergency_logged = false;
    g_therm_inited = true;
    mb_spin_unlock(&g_therm_lock);

    mb_thermal_step_now();
}

void mb_thermal_step_now(void) MB_REQUIRES(!&g_therm_lock) {
    if (!g_therm_inited) {
        return;
    }

    /* Query live firmware sensors & domain island states outside g_therm_lock. */
    int32_t hw_temps[MB_MAX_GROUP_SENSORS] = {};
    bool hw_ok[MB_MAX_GROUP_SENSORS] = {};
    uint8_t ns = 0U;
    uint32_t sids[MB_MAX_GROUP_SENSORS] = {};
    uint8_t nd_snap = 0U;
    uint16_t dom_isl[MB_MAX_GROUP_DOMAINS] = {};
    bool dom_off[MB_MAX_GROUP_DOMAINS] = {};
    mb_spin_lock(&g_therm_lock);
    ns = g_therm_grp.sensor_count;
    for (uint8_t i = 0U; i < ns; i++) {
        sids[i] = g_therm_grp.sensors[i].scmi_sensor_id;
    }
    nd_snap = g_therm_grp.domain_count;
    for (uint8_t i = 0U; i < nd_snap; i++) {
        dom_isl[i] = g_therm_grp.domains[i].island_id;
    }
    mb_spin_unlock(&g_therm_lock);

    for (uint8_t i = 0U; i < ns; i++) {
        if (mb_is_ok(mb_power_peer_sensor_read(sids[i], &hw_temps[i]))) {
            hw_ok[i] = true;
        }
    }
    for (uint8_t i = 0U; i < nd_snap; i++) {
        dom_off[i] = mb_power_island_is_off(dom_isl[i]);
    }

    uint32_t perf_ids[MB_MAX_GROUP_DOMAINS] = {};
    uint32_t perf_freqs[MB_MAX_GROUP_DOMAINS] = {};
    uint16_t dom_caps[MB_MAX_GROUP_DOMAINS] = {};
    uint8_t nd = 0U;
    uint8_t fan_pct = 0U;
    bool do_emergency_halt = false;
    bool log_emergency = false;
    int32_t peak_mc = 0;

    mb_spin_lock(&g_therm_lock);
    /* Temporarily zero demand for powered-off islands unless synthetic load is active. */
    uint8_t saved_dem[MB_MAX_GROUP_DOMAINS] = {};
    for (uint8_t i = 0U; i < g_therm_grp.domain_count; i++) {
        saved_dem[i] = g_therm_grp.domains[i].demand_pct;
        if (dom_off[i] && saved_dem[i] == 0U) {
            g_therm_grp.domains[i].demand_pct = 0U;
        }
    }
    for (uint8_t i = 0U; i < g_therm_grp.sensor_count; i++) {
        if (g_synth_temp_mc > 0) {
            (void)mb_thermal_group_update_sensor(&g_therm_grp, i, g_synth_temp_mc, true);
        } else if (hw_ok[i]) {
            (void)mb_thermal_group_update_sensor(&g_therm_grp, i, hw_temps[i], true);
        } else {
            int32_t model_mc = 38000 + (int32_t)((g_therm_grp.allocated_mw * 24U) / 10U) -
                               (int32_t)i * 1500;
            if (model_mc < 35000) {
                model_mc = 35000;
            }
            (void)mb_thermal_group_update_sensor(&g_therm_grp, i, model_mc, true);
        }
    }

    mb_thermal_group_step(&g_therm_grp, nullptr);

    /* Zero out power draw for truly OFF islands with 0 demand. */
    uint32_t active_alloc = 0U;
    for (uint8_t i = 0U; i < g_therm_grp.domain_count; i++) {
        if (dom_off[i] && saved_dem[i] == 0U) {
            g_therm_grp.domains[i].cur_power_mw = 0U;
        }
        active_alloc += g_therm_grp.domains[i].cur_power_mw;
    }
    g_therm_grp.allocated_mw = active_alloc;

    nd = g_therm_grp.domain_count;
    for (uint8_t i = 0U; i < nd; i++) {
        perf_ids[i] = g_therm_grp.domains[i].scmi_perf_id;
        perf_freqs[i] = g_therm_grp.domains[i].cur_freq_khz;
        dom_caps[i] = g_therm_grp.domains[i].cur_capacity;
    }
    fan_pct = g_therm_grp.fan_pct;
    peak_mc = g_therm_grp.peak_temp_mc;
    if (g_therm_grp.emergency_shutdown) {
        if (!g_emergency_logged) {
            g_emergency_logged = true;
            log_emergency = true;
        }
        if (!g_emergency_trap_only) {
            do_emergency_halt = true;
        }
    }
    mb_spin_unlock(&g_therm_lock);

    /* Apply actuators outside spinlock: firmware peer OPP/fan + immediate scheduler ceilings! */
    for (uint8_t i = 0U; i < nd; i++) {
        (void)mb_power_peer_perf_set(perf_ids[i], perf_freqs[i]);
    }
    (void)mb_power_peer_fan_set(fan_pct);

    uint32_t online = mb_online_cpu_count();
    for (uint32_t c = 0U; c < online && c < MB_MAX_CPUS; c++) {
        uint16_t d_idx = g_cpu_domain_map[c];
        if (d_idx < nd && dom_caps[d_idx] > 0U) {
            mb_sched_set_thermal_ceiling(c, dom_caps[d_idx]);
        }
    }

    if (log_emergency) {
        mb_logf("  power: MB_THERMAL_EMERGENCY_TRIP peak=%d mC (fan=%u%%, budget clamped)\n",
                (int)peak_mc, (unsigned int)fan_pct);
    }
    if (do_emergency_halt) {
        (void)mb_power_system_shutdown();
        mb_stop_other_cpus();
        arch_halt_forever();
    }
}

void mb_thermal_set_synth_temp(int32_t temp_mc) MB_REQUIRES(!&g_therm_lock) {
    if (!g_therm_inited) {
        return;
    }
    mb_spin_lock(&g_therm_lock);
    g_synth_temp_mc = temp_mc;
    mb_spin_unlock(&g_therm_lock);
    mb_thermal_step_now();
}

void mb_thermal_set_synth_load(uint32_t load_pct) MB_REQUIRES(!&g_therm_lock) {
    if (!g_therm_inited) {
        return;
    }
    if (load_pct > 100U) {
        load_pct = 100U;
    }
    mb_spin_lock(&g_therm_lock);
    for (uint8_t i = 0U; i < g_therm_grp.domain_count; i++) {
        mb_thermal_group_set_demand(&g_therm_grp, i, (uint8_t)load_pct);
    }
    mb_spin_unlock(&g_therm_lock);
    mb_thermal_step_now();
}

void mb_thermal_set_budget_cap(uint32_t cap_mw) MB_REQUIRES(!&g_therm_lock) {
    if (!g_therm_inited) {
        return;
    }
    mb_spin_lock(&g_therm_lock);
    if (cap_mw == 0U) {
        g_therm_grp.sustainable_mw = g_default_sustainable_mw;
        g_therm_grp.max_budget_mw = g_default_max_mw;
    } else {
        if (cap_mw < g_therm_grp.min_budget_mw) {
            cap_mw = g_therm_grp.min_budget_mw;
        }
        g_therm_grp.sustainable_mw = cap_mw;
        g_therm_grp.max_budget_mw = cap_mw;
    }
    mb_spin_unlock(&g_therm_lock);
    mb_thermal_step_now();
}

void mb_thermal_set_emergency_trap(bool trap_only) MB_REQUIRES(!&g_therm_lock) {
    mb_spin_lock(&g_therm_lock);
    g_emergency_trap_only = trap_only;
    mb_spin_unlock(&g_therm_lock);
}

void mb_thermal_reset_emergency(void) MB_REQUIRES(!&g_therm_lock) {
    if (!g_therm_inited) {
        return;
    }
    mb_spin_lock(&g_therm_lock);
    g_synth_temp_mc = 0;
    g_emergency_logged = false;
    mb_thermal_group_reset_emergency(&g_therm_grp);
    mb_spin_unlock(&g_therm_lock);
    mb_thermal_step_now();
}

void mb_thermal_format_domains(char *MB_NONNULL buf, size_t cap) MB_REQUIRES(!&g_therm_lock) {
    if (cap == 0U) {
        return;
    }
    buf[0] = '\0';
    if (!g_therm_inited) {
        return;
    }
    size_t pos = 0U;
    mb_spin_lock(&g_therm_lock);
    for (uint8_t i = 0U; i < g_therm_grp.domain_count && pos + 2U < cap; i++) {
        const mb_perf_domain_t *d = &g_therm_grp.domains[i];
        if (!d->used) {
            continue;
        }
        size_t w = mb_snprintf(buf + pos, cap - pos, "%s%s:%uMHz/%umW(cap=%u,dem=%u%%)",
                               i > 0U ? " " : "", d->name, (unsigned int)(d->cur_freq_khz / 1000U),
                               (unsigned int)d->cur_power_mw, (unsigned int)d->cur_capacity,
                               (unsigned int)d->demand_pct);
        if (w == 0U) {
            break;
        }
        pos += (w < (cap - pos)) ? w : (cap - pos - 1U);
    }
    mb_spin_unlock(&g_therm_lock);
}

void mb_thermal_set_engine_demand(enum mb_engine_kind kind, uint8_t demand_pct)
    MB_REQUIRES(!&g_therm_lock) {
    if (!g_therm_inited) {
        return;
    }
    if (demand_pct > 100U) {
        demand_pct = 100U;
    }
    mb_spin_lock(&g_therm_lock);
    for (uint8_t i = 0U; i < g_therm_grp.domain_count; i++) {
        if (g_therm_grp.domains[i].used && g_therm_grp.domains[i].kind == kind) {
            mb_thermal_group_set_demand(&g_therm_grp, i, demand_pct);
        }
    }
    mb_spin_unlock(&g_therm_lock);
    mb_thermal_step_now();
}

void mb_thermal_get_engine_state(enum mb_engine_kind kind, uint32_t *MB_NULLABLE out_freq_khz,
                                 uint32_t *MB_NULLABLE out_power_mw,
                                 uint16_t *MB_NULLABLE out_cap,
                                 uint32_t *MB_NULLABLE out_budget_mw) MB_REQUIRES(!&g_therm_lock) {
    uint32_t freq = 0U;
    uint32_t mw = 0U;
    uint16_t cap = 1024U;
    uint32_t bud = 15000U;
    if (g_therm_inited) {
        mb_spin_lock(&g_therm_lock);
        bud = g_therm_grp.group_budget_mw;
        for (uint8_t i = 0U; i < g_therm_grp.domain_count; i++) {
            if (g_therm_grp.domains[i].used && g_therm_grp.domains[i].kind == kind) {
                freq = g_therm_grp.domains[i].cur_freq_khz;
                mw = g_therm_grp.domains[i].cur_power_mw;
                cap = g_therm_grp.domains[i].cur_capacity;
                break;
            }
        }
        mb_spin_unlock(&g_therm_lock);
    }
    if (out_freq_khz != nullptr) {
        *out_freq_khz = freq;
    }
    if (out_power_mw != nullptr) {
        *out_power_mw = mw;
    }
    if (out_cap != nullptr) {
        *out_cap = cap;
    }
    if (out_budget_mw != nullptr) {
        *out_budget_mw = bud;
    }
}

void mb_power_get_telemetry(mb_power_telemetry_t *MB_NONNULL out) MB_REQUIRES(!&g_therm_lock) {
    memset(out, 0, sizeof(*out));
    const char *pname = mb_power_peer_name();
    size_t pn = strnlen(pname, sizeof(out->peer_name) - 1U);
    memcpy(out->peer_name, pname, pn);
    out->peer_name[pn] = '\0';
    out->ac_online = true;

    mb_island_summary_t isum = {};
    mb_power_island_summary(&isum);
    out->islands_total = isum.total;
    out->islands_on = isum.on_count;
    out->islands_idle_wait = isum.idle_wait_count;
    out->islands_off = isum.off_count;
    out->islands_failed = isum.failed_count;
    out->power_transitions = isum.total_transitions;
    out->active_power_mw = isum.active_power_mw;
    out->idle_power_mw = isum.idle_power_mw + mb_cpupower_idle_power_mw();

    if (g_therm_inited) {
        mb_spin_lock(&g_therm_lock);
        size_t gn = strnlen(g_therm_grp.name, sizeof(out->group_name) - 1U);
        memcpy(out->group_name, g_therm_grp.name, gn);
        out->group_name[gn] = '\0';
        out->group_budget_mw = g_therm_grp.group_budget_mw;
        out->allocated_mw = g_therm_grp.allocated_mw;
        out->peak_temp_mc = g_therm_grp.peak_temp_mc;
        out->passive_mc = g_therm_grp.passive_mc;
        out->hot_mc = g_therm_grp.hot_mc;
        out->critical_mc = g_therm_grp.critical_mc;
        out->fan_pct = g_therm_grp.fan_pct;
        out->thermal_state = (uint8_t)g_therm_grp.state;
        out->poll_interval_ms = g_therm_grp.poll_interval_ms;
        out->thermal_trips = g_therm_grp.trip_count;
        out->emergency_shutdown = g_therm_grp.emergency_shutdown;
        out->perf_domain_count = g_therm_grp.domain_count;
        mb_spin_unlock(&g_therm_lock);
    }
}

/* Internal helpers used by cpupower.c for dev.cpu.N.freq & temperature. */
mb_errno_t mb_thermal_cpu_set_user_freq(uint32_t cpu_id, uint32_t mhz) MB_REQUIRES(!&g_therm_lock);
mb_errno_t mb_thermal_cpu_set_user_freq(uint32_t cpu_id, uint32_t mhz) {
    if (!g_therm_inited || cpu_id >= MB_MAX_CPUS) {
        return MB_ENOENT;
    }
    uint16_t d_idx = g_cpu_domain_map[cpu_id];
    mb_spin_lock(&g_therm_lock);
    if (d_idx >= g_therm_grp.domain_count) {
        mb_spin_unlock(&g_therm_lock);
        return MB_ENOENT;
    }
    uint32_t khz = mhz * 1000U;
    mb_perf_domain_t *d = &g_therm_grp.domains[d_idx];
    if (d->opp_count == 0U || khz < d->opps[0].freq_khz ||
        khz > d->opps[d->opp_count - 1U].freq_khz) {
        /* Clamp into supported OPP range (matches powerd behavior). */
        if (d->opp_count > 0U) {
            if (khz < d->opps[0].freq_khz) {
                khz = d->opps[0].freq_khz;
            }
            if (khz > d->opps[d->opp_count - 1U].freq_khz) {
                khz = d->opps[d->opp_count - 1U].freq_khz;
            }
        }
    }
    /* User request acts as policy target/ceiling while thermal ceiling still wins. */
    d->user_min_khz = khz;
    d->user_max_khz = khz;
    mb_spin_unlock(&g_therm_lock);
    mb_thermal_step_now();
    return MB_OK;
}

uint32_t mb_thermal_cpu_get_freq_mhz(uint32_t cpu_id) MB_REQUIRES(!&g_therm_lock);
uint32_t mb_thermal_cpu_get_freq_mhz(uint32_t cpu_id) {
    if (!g_therm_inited || cpu_id >= MB_MAX_CPUS) {
        return 2600U;
    }
    uint16_t d_idx = g_cpu_domain_map[cpu_id];
    mb_spin_lock(&g_therm_lock);
    uint32_t khz = (d_idx < g_therm_grp.domain_count) ? g_therm_grp.domains[d_idx].cur_freq_khz
                                                      : 2600000U;
    mb_spin_unlock(&g_therm_lock);
    return khz / 1000U;
}

void mb_thermal_cpu_format_levels(uint32_t cpu_id, char *MB_NONNULL buf, size_t cap)
    MB_REQUIRES(!&g_therm_lock);
void mb_thermal_cpu_format_levels(uint32_t cpu_id, char *MB_NONNULL buf, size_t cap) {
    if (cap == 0U) {
        return;
    }
    buf[0] = '\0';
    if (!g_therm_inited || cpu_id >= MB_MAX_CPUS) {
        return;
    }
    uint16_t d_idx = g_cpu_domain_map[cpu_id];
    /* FreeBSD powerd(8) expects descending "MHz/mW" pairs! */
    size_t pos = 0U;
    mb_spin_lock(&g_therm_lock);
    if (d_idx < g_therm_grp.domain_count) {
        const mb_perf_domain_t *d = &g_therm_grp.domains[d_idx];
        for (uint8_t idx = d->opp_count; idx > 0U && pos + 2U < cap; idx--) {
            const mb_opp_t *o = &d->opps[idx - 1U];
            size_t w = mb_snprintf(buf + pos, cap - pos, "%s%u/%u",
                                   (idx < d->opp_count) ? " " : "",
                                   (unsigned int)(o->freq_khz / 1000U),
                                   (unsigned int)o->power_mw);
            if (w == 0U) {
                break;
            }
            pos += (w < (cap - pos)) ? w : (cap - pos - 1U);
        }
    }
    mb_spin_unlock(&g_therm_lock);
}

int32_t mb_thermal_cpu_temp_mc(uint32_t cpu_id) MB_REQUIRES(!&g_therm_lock);
int32_t mb_thermal_cpu_temp_mc(uint32_t cpu_id) {
    (void)cpu_id;
    if (!g_therm_inited) {
        return 42000;
    }
    mb_spin_lock(&g_therm_lock);
    int32_t t = g_therm_grp.peak_temp_mc;
    mb_spin_unlock(&g_therm_lock);
    return t;
}
