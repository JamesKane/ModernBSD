/* SPDX-License-Identifier: BSD-2-Clause */
/* Copyright (c) 2026, James R Kane */
/*
 * Layer 2 Pure C23 CPU-Class & Energy/Fairness Scheduler Policy Engine
 * (docs/lld/scheduler.md). Zero raw-boundary lines; zero floating point.
 */

#include <lib/sched.h>

uint16_t mb_sched_eff_capacity(const mb_sched_cpu_info_t *MB_NONNULL cpu) {
    uint16_t base = (cpu->base_capacity == 0U) ? MB_SCHED_CAP_MAX : cpu->base_capacity;
    uint16_t ceil = (cpu->thermal_ceiling == 0U) ? MB_SCHED_CAP_MAX : cpu->thermal_ceiling;
    return (base < ceil) ? base : ceil;
}

uint8_t mb_sched_interactivity_score(uint32_t sleep_ticks, uint32_t run_ticks) {
    if (sleep_ticks == 0U && run_ticks == 0U) {
        return 50U;
    }
    if (sleep_ticks >= run_ticks) {
        /* Ratio in [0..50]: pure sleepers score 0. */
        uint64_t num = (uint64_t)run_ticks * 50ULL;
        return (uint8_t)(num / (uint64_t)(sleep_ticks > 0U ? sleep_ticks : 1U));
    }
    /* Ratio in [50..100]: pure CPU hogs score 100. */
    uint64_t num = (uint64_t)sleep_ticks * 50ULL;
    uint32_t sub = (uint32_t)(num / (uint64_t)(run_ticks > 0U ? run_ticks : 1U));
    return (uint8_t)(100U - sub);
}

uint8_t mb_sched_effective_prio(uint8_t base_prio, uint32_t sleep_ticks, uint32_t run_ticks) {
    /* Realtime (<64) and idle (255) priorities are never perturbed by interactivity. */
    if (base_prio < 64U || base_prio >= 240U) {
        return base_prio;
    }
    uint8_t score = mb_sched_interactivity_score(sleep_ticks, run_ticks);
    if (score < 32U) {
        /* Interactive boost up to -16 priority levels (capped at >= 64). */
        uint8_t boost = (uint8_t)((32U - score) / 2U);
        return (base_prio > (uint8_t)(64U + boost)) ? (uint8_t)(base_prio - boost) : 64U;
    }
    if (score > 75U) {
        /* Mild batch penalty up to +8 levels (capped at <= 220). */
        uint8_t pen = (uint8_t)((score - 75U) / 3U);
        uint32_t adj = (uint32_t)base_prio + pen;
        return (adj > 220U) ? 220U : (uint8_t)adj;
    }
    return base_prio;
}

uint16_t mb_sched_update_util(uint16_t prev_util, bool was_running) {
    /* Integer EWMA: 7/8 old + 1/8 sample (1024 if running, 0 if sleeping). */
    uint32_t sample = was_running ? (uint32_t)MB_SCHED_CAP_MAX : 0U;
    uint32_t next = ((uint32_t)prev_util * 7U + sample) / 8U;
    return (next > MB_SCHED_CAP_MAX) ? MB_SCHED_CAP_MAX : (uint16_t)next;
}

bool mb_sched_cpu_supports_isa(const mb_sched_cpu_info_t *MB_NONNULL cpu,
                               uint64_t task_required_isa) {
    if (!cpu->online) {
        return false;
    }
    return (cpu->isa_features & task_required_isa) == task_required_isa;
}

static bool cpu_allowed(const mb_sched_cpu_info_t *MB_NONNULL cpu,
                        const mb_sched_task_info_t *MB_NONNULL task) {
    if (!mb_sched_cpu_supports_isa(cpu, task->required_isa)) {
        return false;
    }
    if (task->affinity_mask != 0ULL && cpu->cpu_id < 64U) {
        if ((task->affinity_mask & (1ULL << cpu->cpu_id)) == 0ULL) {
            return false;
        }
    }
    return true;
}

uint32_t mb_sched_pick_cpu(const mb_sched_cpu_info_t *MB_NONNULL cpus, size_t ncpus,
                           const mb_sched_task_info_t *MB_NONNULL task) {
    if (ncpus == 0U) {
        return 0U;
    }
    if (task->pinned && task->last_cpu < ncpus && cpus[task->last_cpu].online) {
        return task->last_cpu;
    }

    bool heavy = (task->util_avg >= 512U) || (task->base_prio < 96U);
    uint32_t best_cpu = MB_CPU_NONE;
    int64_t best_score = INT64_MIN;

    for (size_t i = 0U; i < ncpus; i++) {
        if (!cpu_allowed(&cpus[i], task)) {
            continue;
        }
        uint32_t cap = mb_sched_eff_capacity(&cpus[i]);
        uint32_t load = cpus[i].load_nr;
        int64_t score = 0;

        if (heavy) {
            /* Compute-heavy: maximize effective capacity per runnable task. */
            score = (int64_t)((cap * 16U) / (load + 1U));
            if (cpus[i].cls == MB_CPU_CLASS_PERF) {
                score += 128;
            }
        } else {
            /* Light/interactive: prefer idle/low-load, pack on efficiency cores when adequate. */
            score = (int64_t)(4096 - (int64_t)load * 1024);
            if (cap >= task->util_avg && cap >= 256U) {
                score += 512;
                if (cpus[i].cls == MB_CPU_CLASS_EFF && load == 0U) {
                    score += 192; /* energy-aware E-core packing */
                }
            } else {
                /* Avoid severely thermally throttled cores. */
                score += (int64_t)cap;
            }
        }
        /* Small cache-warmth bonus for staying on last_cpu if not overloaded. */
        if (cpus[i].cpu_id == task->last_cpu && load <= 1U) {
            score += 96;
        }

        if (score > best_score) {
            best_score = score;
            best_cpu = cpus[i].cpu_id;
        }
    }

    if (best_cpu == MB_CPU_NONE) {
        /* Fallback to first online CPU. */
        for (size_t i = 0U; i < ncpus; i++) {
            if (cpus[i].online) {
                return cpus[i].cpu_id;
            }
        }
        return 0U;
    }
    return best_cpu;
}

uint32_t mb_sched_pick_steal_donor(const mb_sched_cpu_info_t *MB_NONNULL cpus, size_t ncpus,
                                   uint32_t thief_cpu) {
    if (ncpus < 2U || thief_cpu >= ncpus || !cpus[thief_cpu].online) {
        return MB_CPU_NONE;
    }
    uint16_t thief_cap = mb_sched_eff_capacity(&cpus[thief_cpu]);
    uint32_t best_donor = MB_CPU_NONE;
    uint32_t best_metric = 0U;

    for (size_t i = 0U; i < ncpus; i++) {
        if (i == thief_cpu || !cpus[i].online || cpus[i].load_nr == 0U) {
            continue;
        }
        uint16_t donor_cap = mb_sched_eff_capacity(&cpus[i]);
        bool overloaded = (cpus[i].load_nr >= 2U);
        bool misfit = (cpus[i].load_nr >= 1U && thief_cap > donor_cap + 128U);
        if (!overloaded && !misfit) {
            continue;
        }
        uint32_t metric = cpus[i].load_nr * 1024U + (misfit ? (uint32_t)(thief_cap - donor_cap) : 0U);
        if (metric > best_metric) {
            best_metric = metric;
            best_donor = (uint32_t)i;
        }
    }
    return best_donor;
}
