/* SPDX-License-Identifier: BSD-2-Clause */
/* Copyright (c) 2026, James R Kane */
/*
 * Layer 2 Pure C23 CPU-Class & Energy/Fairness Scheduler Policy Engine
 * (docs/lld/scheduler.md). Zero raw-boundary lines; host-testable and model-checked.
 */

#ifndef MB_LIB_SCHED_H
#define MB_LIB_SCHED_H

#include <mb/types.h>

enum mb_cpu_class : uint8_t {
    MB_CPU_CLASS_PERF = 0, /* Performance / Big / P-core */
    MB_CPU_CLASS_MID = 1,  /* Mid-tier performance core */
    MB_CPU_CLASS_EFF = 2,  /* Efficiency / Little / E-core */
};

constexpr uint16_t MB_SCHED_CAP_MAX = 1024U;
constexpr uint16_t MB_SCHED_CAP_EFF_DEFAULT = 512U;

typedef struct {
    uint32_t cpu_id;
    uint32_t cluster_id;
    enum mb_cpu_class cls;
    uint16_t base_capacity;   /* 1..1024 */
    uint16_t thermal_ceiling; /* 1..1024 (live thermal cap) */
    uint64_t isa_features;    /* optional ISA feature bitmask */
    uint32_t load_nr;         /* current runnable queue depth */
    bool online;
} mb_sched_cpu_info_t;

typedef struct {
    uint8_t base_prio;
    uint16_t util_avg; /* 0..1024 EWMA utilization */
    uint32_t sleep_ticks;
    uint32_t run_ticks;
    uint64_t required_isa;
    uint64_t affinity_mask; /* 0 = all online CPUs */
    uint32_t last_cpu;
    bool pinned;
} mb_sched_task_info_t;

/* Effective compute capacity of a CPU after applying its live thermal ceiling. */
uint16_t mb_sched_eff_capacity(const mb_sched_cpu_info_t *MB_NONNULL cpu);

/* ULE-style interactivity score (0 = most interactive, 100 = pure CPU batch). */
uint8_t mb_sched_interactivity_score(uint32_t sleep_ticks, uint32_t run_ticks);

/* Compute effective priority (0..255, lower = higher urgency) with interactivity boost. */
uint8_t mb_sched_effective_prio(uint8_t base_prio, uint32_t sleep_ticks, uint32_t run_ticks);

/* Update EWMA task utilization (0..1024) on tick/block. */
uint16_t mb_sched_update_util(uint16_t prev_util, bool was_running);

/* Select best target CPU respecting affinity, ISA features, capacity, thermal cap & load. */
uint32_t mb_sched_pick_cpu(const mb_sched_cpu_info_t *MB_NONNULL cpus, size_t ncpus,
                           const mb_sched_task_info_t *MB_NONNULL task);

/* True iff a task requiring task_required_isa may execute or be stolen onto cpu. */
bool mb_sched_cpu_supports_isa(const mb_sched_cpu_info_t *MB_NONNULL cpu,
                               uint64_t task_required_isa);

/* Select best donor CPU for an idle thief CPU to steal work from, or MB_CPU_NONE. */
uint32_t mb_sched_pick_steal_donor(const mb_sched_cpu_info_t *MB_NONNULL cpus, size_t ncpus,
                                   uint32_t thief_cpu);

#endif /* MB_LIB_SCHED_H */
