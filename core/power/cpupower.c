/* SPDX-License-Identifier: BSD-2-Clause */
/* Copyright (c) 2026, James R Kane */
/*
 * Layer 3 CPU Idle States (C1/C2/C3), Frequency Scaling (P-states), and
 * powerd(8) Integration (docs/lld/thermal-budget.md).
 * Zero raw-boundary lines.
 */

#include <arch/platform.h>
#include <core/power.h>
#include <mb/log.h>
#include <mb/mem.h>
#include <stdatomic.h>

extern mb_errno_t mb_thermal_cpu_set_user_freq(uint32_t cpu_id, uint32_t mhz);
extern uint32_t mb_thermal_cpu_get_freq_mhz(uint32_t cpu_id);
extern void mb_thermal_cpu_format_levels(uint32_t cpu_id, char *MB_NONNULL buf, size_t cap);
extern int32_t mb_thermal_cpu_temp_mc(uint32_t cpu_id);

constexpr uint8_t MB_MAX_CSTATES = 3U; /* C1, C2, C3 */

typedef struct {
    atomic_uint_least8_t cx_lowest; /* 1=C1, 2=C2, 3=C3 */
    atomic_uint_least64_t cx_entries[MB_MAX_CSTATES];
    atomic_uint_least64_t cx_residency_us[MB_MAX_CSTATES];
    atomic_uint_least64_t last_idle_us;
} cpu_cstate_t;

static alignas(64) cpu_cstate_t g_cpu_cs[MB_MAX_CPUS];

static uint64_t cpupower_now_us(void) {
    uint64_t f = arch_ticks_freq();
    uint64_t t = arch_ticks_now();
    if (f == 0ULL) {
        return t;
    }
    return (t / f) * 1000000ULL + ((t % f) * 1000000ULL) / f;
}

void mb_cpupower_init(const mb_graph_t *MB_NONNULL g) {
    (void)g;
    for (uint32_t i = 0U; i < MB_MAX_CPUS; i++) {
        atomic_init(&g_cpu_cs[i].cx_lowest, 3U); /* Default Cmax = C3 */
        for (uint8_t s = 0U; s < MB_MAX_CSTATES; s++) {
            atomic_init(&g_cpu_cs[i].cx_entries[s], 0ULL);
            atomic_init(&g_cpu_cs[i].cx_residency_us[s], 0ULL);
        }
        atomic_init(&g_cpu_cs[i].last_idle_us, 0ULL);
    }
}

void mb_cpupower_idle_enter(uint32_t cpu_id) {
    if (cpu_id >= MB_MAX_CPUS) {
        arch_idle_wait();
        return;
    }
    cpu_cstate_t *cs = &g_cpu_cs[cpu_id];
    uint8_t max_c = atomic_load_explicit(&cs->cx_lowest, memory_order_relaxed);
    if (max_c < 1U) {
        max_c = 1U;
    }
    if (max_c > MB_MAX_CSTATES) {
        max_c = MB_MAX_CSTATES;
    }

    /* Select target C-state from last idle duration & cx_lowest (break-even policy). */
    uint64_t prev_us = atomic_load_explicit(&cs->last_idle_us, memory_order_relaxed);
    uint8_t chosen = 0U; /* 0=C1, 1=C2, 2=C3 */
    if (max_c >= 3U && prev_us >= 300ULL) {
        chosen = 2U;
    } else if (max_c >= 2U && prev_us >= 60ULL) {
        chosen = 1U;
    }

    uint64_t t0 = cpupower_now_us();
    arch_idle_wait();
    uint64_t t1 = cpupower_now_us();
    uint64_t dur = (t1 >= t0) ? (t1 - t0) : 1ULL;
    if (dur == 0ULL) {
        dur = 1ULL;
    }

    atomic_fetch_add_explicit(&cs->cx_entries[chosen], 1ULL, memory_order_relaxed);
    atomic_fetch_add_explicit(&cs->cx_residency_us[chosen], dur, memory_order_relaxed);
    atomic_store_explicit(&cs->last_idle_us, dur, memory_order_relaxed);
}

uint32_t mb_cpupower_get_freq_mhz(uint32_t cpu_id) {
    return mb_thermal_cpu_get_freq_mhz(cpu_id);
}

mb_errno_t mb_cpupower_set_freq_mhz(uint32_t cpu_id, uint32_t mhz) {
    return mb_thermal_cpu_set_user_freq(cpu_id, mhz);
}

void mb_cpupower_format_freq_levels(uint32_t cpu_id, char *MB_NONNULL buf, size_t cap) {
    mb_thermal_cpu_format_levels(cpu_id, buf, cap);
}

uint8_t mb_cpupower_get_cx_lowest(uint32_t cpu_id) {
    if (cpu_id >= MB_MAX_CPUS) {
        return 1U;
    }
    uint8_t v = atomic_load_explicit(&g_cpu_cs[cpu_id].cx_lowest, memory_order_relaxed);
    return (v >= 1U && v <= MB_MAX_CSTATES) ? v : 1U;
}

mb_errno_t mb_cpupower_set_cx_lowest(uint32_t cpu_id, uint8_t max_c) {
    if (max_c < 1U || max_c > MB_MAX_CSTATES) {
        return MB_EINVAL;
    }
    if (cpu_id == MB_CPU_NONE) {
        uint32_t online = mb_online_cpu_count();
        for (uint32_t i = 0U; i < online && i < MB_MAX_CPUS; i++) {
            atomic_store_explicit(&g_cpu_cs[i].cx_lowest, max_c, memory_order_release);
        }
        return MB_OK;
    }
    if (cpu_id >= MB_MAX_CPUS) {
        return MB_ENOENT;
    }
    atomic_store_explicit(&g_cpu_cs[cpu_id].cx_lowest, max_c, memory_order_release);
    return MB_OK;
}

void mb_cpupower_format_cx_supported(uint32_t cpu_id, char *MB_NONNULL buf, size_t cap) {
    (void)cpu_id;
    (void)mb_snprintf(buf, cap, "C1/1/1 C2/2/20 C3/3/100");
}

void mb_cpupower_format_cx_usage(uint32_t cpu_id, char *MB_NONNULL buf, size_t cap) {
    if (cap == 0U) {
        return;
    }
    if (cpu_id >= MB_MAX_CPUS) {
        (void)mb_snprintf(buf, cap, "100.00%% 0.00%% 0.00%% last 0us");
        return;
    }
    cpu_cstate_t *cs = &g_cpu_cs[cpu_id];
    uint64_t e0 = atomic_load_explicit(&cs->cx_entries[0], memory_order_relaxed);
    uint64_t e1 = atomic_load_explicit(&cs->cx_entries[1], memory_order_relaxed);
    uint64_t e2 = atomic_load_explicit(&cs->cx_entries[2], memory_order_relaxed);
    uint64_t tot = e0 + e1 + e2;
    uint64_t last_us = atomic_load_explicit(&cs->last_idle_us, memory_order_relaxed);
    if (tot == 0ULL) {
        (void)mb_snprintf(buf, cap, "100.00%% 0.00%% 0.00%% last %lluus",
                          (unsigned long long)last_us);
        return;
    }
    uint64_t bp0 = (e0 * 10000ULL) / tot;
    uint64_t bp1 = (e1 * 10000ULL) / tot;
    uint64_t bp2 = (e2 * 10000ULL) / tot;
    (void)mb_snprintf(buf, cap, "%llu.%02llu%% %llu.%02llu%% %llu.%02llu%% last %lluus",
                      (unsigned long long)(bp0 / 100ULL), (unsigned long long)(bp0 % 100ULL),
                      (unsigned long long)(bp1 / 100ULL), (unsigned long long)(bp1 % 100ULL),
                      (unsigned long long)(bp2 / 100ULL), (unsigned long long)(bp2 % 100ULL),
                      (unsigned long long)last_us);
}

int32_t mb_cpupower_get_temp_dk(uint32_t cpu_id) {
    /* FreeBSD sysctl IK format: tenths of Kelvin (2731 + temp_c * 10). */
    int32_t mc = mb_thermal_cpu_temp_mc(cpu_id);
    return 2731 + (mc / 100);
}

uint32_t mb_cpupower_idle_power_mw(void) {
    /* Estimate per-CPU package idle power based on deepest enabled C-state. */
    uint32_t online = mb_online_cpu_count();
    if (online == 0U) {
        online = 1U;
    }
    uint32_t sum_mw = 0U;
    for (uint32_t i = 0U; i < online && i < MB_MAX_CPUS; i++) {
        uint8_t cx = mb_cpupower_get_cx_lowest(i);
        if (cx >= 3U) {
            sum_mw += 80U;  /* C3 deep idle ~80 mW/core */
        } else if (cx == 2U) {
            sum_mw += 180U; /* C2 shallow idle ~180 mW/core */
        } else {
            sum_mw += 400U; /* C1 halt ~400 mW/core */
        }
    }
    return sum_mw;
}
