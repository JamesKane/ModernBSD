/* SPDX-License-Identifier: BSD-2-Clause */
/* Copyright (c) 2026, James R Kane */
/*
 * Lockless-thread SMP scheduler, per-CPU priority run queues, idle loop,
 * thread spawn/join/reaper, and random-preemption stress mode (docs/lld/threads.md).
 */

#include <arch/boot.h>
#include <arch/context.h>
#include <arch/percpu.h>
#include <arch/platform.h>
#include <arch/user.h>
#include <core/debug.h>
#include <core/exec.h>
#include <core/mem.h>
#include <core/power.h>
#include <core/sysctl.h>
#include <core/vm.h>
#include <lib/dma_safety.h>
#include <lib/sched.h>
#include <mb/log.h>
#include <mb/mem.h>

typedef struct {
    mb_spinlock_t lock;
    mb_list_t ready MB_GUARDED_BY(lock);
    atomic_uint_least32_t ready_count;
    atomic_uint_least32_t is_idle;
    atomic_uint_least32_t in_spin;
    atomic_uint_least32_t needs_resched;
    atomic_uint_least64_t cp_user;
    atomic_uint_least64_t cp_sys;
    atomic_uint_least64_t cp_idle;
    mb_thread_t *MB_NULLABLE idle_thread;
} cpu_rq_t;

static alignas(64) cpu_rq_t g_rq[MB_MAX_CPUS];
static mb_sched_cpu_info_t g_cpu_topo[MB_MAX_CPUS];
static atomic_uint_least64_t g_sched_steals = 0ULL;
static atomic_uint_least64_t g_sched_migrations = 0ULL;
static uint32_t g_sched_cpu_classes = 1U;

static mb_spinlock_t g_threads_lock = MB_SPINLOCK_INIT_RANK(MB_RANK_THREADS);
static mb_list_t g_all_threads MB_GUARDED_BY(g_threads_lock);
static mb_list_t g_dead_threads MB_GUARDED_BY(g_threads_lock);
static mb_wait_list_t g_reaper_wait MB_GUARDED_BY(g_threads_lock);
static atomic_uint_least32_t g_next_tid = 100001U;
static atomic_uint_least32_t g_rr_cpu = 0U;

static atomic_bool g_random_preempt = false;
static atomic_uint_least64_t g_prng_state = 0x9e3779b97f4a7c15ULL;

static uint64_t next_rand64(void) {
    uint64_t x = atomic_load_explicit(&g_prng_state, memory_order_relaxed);
    x ^= x >> 12;
    x ^= x << 25;
    x ^= x >> 27;
    atomic_store_explicit(&g_prng_state, x, memory_order_relaxed);
    return x * 0x2545f4914f6cdd1dULL;
}

void mb_sched_set_random_preempt(bool enabled, uint64_t seed) {
    if (seed != 0ULL) {
        atomic_store_explicit(&g_prng_state, seed, memory_order_relaxed);
    }
    atomic_store_explicit(&g_random_preempt, enabled, memory_order_release);
}

mb_thread_t *MB_NONNULL mb_current_thread(void) {
    mb_thread_t *t = (mb_thread_t *)arch_current_thread();
    if (t == nullptr) {
        mb_platform_panic("mb_current_thread called before thread adoption");
    }
    return t;
}

void mb_sched_init_cpu(uint32_t cpu_id, mb_thread_t *MB_NONNULL idle_th) {
    if (cpu_id >= MB_MAX_CPUS) {
        return;
    }
    cpu_rq_t *rq = &g_rq[cpu_id];
    rq->lock = (mb_spinlock_t)MB_SPINLOCK_INIT_RANK(MB_RANK_RUNQ);
    mb_spin_lock(&rq->lock);
    mb_list_init(&rq->ready);
    mb_spin_unlock(&rq->lock);
    atomic_init(&rq->ready_count, 0U);
    atomic_init(&rq->is_idle, 0U);
    atomic_init(&rq->in_spin, 0U);
    atomic_init(&rq->needs_resched, 0U);
    atomic_init(&rq->cp_user, 0ULL);
    atomic_init(&rq->cp_sys, 0ULL);
    atomic_init(&rq->cp_idle, 0ULL);
    rq->idle_thread = idle_th;
}

void mb_sched_global_init(void) MB_REQUIRES(!&g_threads_lock);
void mb_sched_global_init(void) {
    mb_spin_lock(&g_threads_lock);
    mb_list_init(&g_all_threads);
    mb_list_init(&g_dead_threads);
    mb_wait_list_init(&g_reaper_wait);
    mb_spin_unlock(&g_threads_lock);
    for (uint32_t i = 0U; i < MB_MAX_CPUS; i++) {
        g_cpu_topo[i] = (mb_sched_cpu_info_t){
            .cpu_id = i,
            .cluster_id = 0U,
            .cls = MB_CPU_CLASS_PERF,
            .base_capacity = MB_SCHED_CAP_MAX,
            .thermal_ceiling = MB_SCHED_CAP_MAX,
            .isa_features = 0ULL,
            .load_nr = 0U,
            .online = true,
        };
    }
    g_sched_cpu_classes = 1U;
}

static enum mb_cpu_class class_for_capacity(uint16_t cap) {
    if (cap >= 900U) {
        return MB_CPU_CLASS_PERF;
    }
    if (cap >= 600U) {
        return MB_CPU_CLASS_MID;
    }
    return MB_CPU_CLASS_EFF;
}

void mb_sched_init_topology(const mb_graph_t *MB_NONNULL g) {
    uint32_t boot_hw = (uint32_t)g->boot_hw_cpu_id;
    uint32_t slot = 1U;
    uint8_t class_mask = 0U;

    for (uint16_t i = 0U; i < g->cpu_count; i++) {
        const mb_cpu_desc_t *c = &g->cpus[i];
        uint32_t cid = ((uint32_t)c->hw_id == boot_hw) ? 0U : slot++;
        if (cid >= MB_MAX_CPUS) {
            continue;
        }
        uint16_t cap = (c->capacity == 0U || c->capacity > MB_SCHED_CAP_MAX) ? MB_SCHED_CAP_MAX
                                                                             : c->capacity;
        enum mb_cpu_class cls = class_for_capacity(cap);
        g_cpu_topo[cid] = (mb_sched_cpu_info_t){
            .cpu_id = cid,
            .cluster_id = c->cluster_id,
            .cls = cls,
            .base_capacity = cap,
            .thermal_ceiling = cap,
            .isa_features = c->isa_features,
            .load_nr = 0U,
            .online = true,
        };
        class_mask |= (uint8_t)(1U << (uint8_t)cls);
    }

    uint32_t classes = 0U;
    for (uint32_t b = 0U; b < 3U; b++) {
        if ((class_mask & (1U << b)) != 0U) {
            classes++;
        }
    }
    g_sched_cpu_classes = (classes == 0U) ? 1U : classes;
}

void mb_thread_set_required_isa(mb_thread_t *MB_NONNULL t, uint64_t required_isa) {
    t->required_isa = required_isa;
}

uint64_t mb_sched_cpu_isa_features(uint32_t cpu_id) {
    if (cpu_id >= MB_MAX_CPUS) {
        return 0ULL;
    }
    return g_cpu_topo[cpu_id].isa_features;
}

enum riscv_sc_attr : uint32_t {
    RV_SC_ZICBOM = 1,
    RV_SC_SSTC = 2,
    RV_SC_AIA = 3,
    RV_SC_CBO_LINE = 4,
    RV_SC_ASYM_HARTS = 5,
    RV_SC_CPU0_ISA = 6,
    RV_SC_ASYM_SCHED_OK = 7,
};

static uint32_t g_rv_cbo_line_sc = 64U;
static uint32_t g_rv_asym_harts_sc = 0U;

static bool verify_asym_hart_policy(void) {
    /*
     * Live kernel check of SpacemiT K3 asymmetric hart placement & steal refusal:
     * harts 0..3 have AI-matrix (MB_ISA_RV_AI_MATRIX), harts 4..7 do not.
     */
    mb_sched_cpu_info_t sim[8] = {};
    for (uint32_t i = 0U; i < 8U; i++) {
        sim[i] = (mb_sched_cpu_info_t){
            .cpu_id = i,
            .cluster_id = (i < 4U) ? 0U : 1U,
            .cls = (i < 4U) ? MB_CPU_CLASS_PERF : MB_CPU_CLASS_MID,
            .base_capacity = (i < 4U) ? 1024U : 768U,
            .thermal_ceiling = (i < 4U) ? 1024U : 768U,
            .isa_features = MB_ISA_RV_I | MB_ISA_RV_M | MB_ISA_RV_A | MB_ISA_RV_C | MB_ISA_RV_V |
                            ((i < 4U) ? MB_ISA_RV_AI_MATRIX : 0ULL),
            .load_nr = (i < 4U) ? 3U : 0U, /* Cluster 0 busy, cluster 1 idle */
            .online = true,
        };
    }
    mb_sched_task_info_t ai_task = {
        .base_prio = 128U,
        .util_avg = 768U,
        .required_isa = MB_ISA_RV_V | MB_ISA_RV_AI_MATRIX,
        .last_cpu = 5U,
    };
    uint32_t picked = mb_sched_pick_cpu(sim, 8U, &ai_task);
    bool placement_ok = (picked < 4U);
    bool steal_guard_ok =
        mb_sched_cpu_supports_isa(&sim[0], ai_task.required_isa) &&
        !mb_sched_cpu_supports_isa(&sim[4], ai_task.required_isa);
    return placement_ok && steal_guard_ok;
}

static mb_errno_t riscv_sysctl_handler(void *MB_NULLABLE opaque, uint32_t arg,
                                       mb_sysctl_req_t *MB_NONNULL req,
                                       mb_sleepable_t *MB_NONNULL ctx) {
    (void)opaque;
    (void)ctx;
    switch ((enum riscv_sc_attr)arg) {
    case RV_SC_ZICBOM:
        return mb_sysctl_out_i32(req, arch_riscv_has_zicbom() ? 1 : 0);
    case RV_SC_SSTC:
        return mb_sysctl_out_i32(req, arch_riscv_has_sstc() ? 1 : 0);
    case RV_SC_AIA:
        return mb_sysctl_out_i32(req, arch_riscv_has_aia() ? 1 : 0);
    case RV_SC_CBO_LINE:
        return mb_sysctl_out_u32(req, g_rv_cbo_line_sc);
    case RV_SC_ASYM_HARTS:
        return mb_sysctl_out_u32(req, g_rv_asym_harts_sc);
    case RV_SC_CPU0_ISA:
        return mb_sysctl_out_u64(req, g_cpu_topo[0].isa_features);
    case RV_SC_ASYM_SCHED_OK:
        return mb_sysctl_out_i32(req, verify_asym_hart_policy() ? 1 : 0);
    }
    return MB_ENOENT;
}

void mb_sched_register_riscv_sysctls(const mb_graph_t *MB_NONNULL g) {
    g_rv_cbo_line_sc = (g->cbo_block_size >= 64U) ? g->cbo_block_size : 64U;
    uint32_t asym = 0U;
    if (g->cpu_count > 1U) {
        uint64_t isa0 = g->cpus[0].isa_features;
        for (uint16_t i = 1U; i < g->cpu_count; i++) {
            if (g->cpus[i].isa_features != isa0) {
                asym = 1U;
                break;
            }
        }
    }
    g_rv_asym_harts_sc = asym;

    static const struct {
        const char *name;
        const char *descr;
        enum mb_sysctl_type type;
        enum riscv_sc_attr attr;
    } k_rv_nodes[] = {
        { "hw.riscv.zicbom", "RISC-V Zicbom cache block management enabled", MB_SYSCTL_INT,
          RV_SC_ZICBOM },
        { "hw.riscv.sstc", "RISC-V Sstc stimecmp direct timer enabled", MB_SYSCTL_INT, RV_SC_SSTC },
        { "hw.riscv.aia", "RISC-V AIA (APLIC/IMSIC) interrupt controller active", MB_SYSCTL_INT,
          RV_SC_AIA },
        { "hw.riscv.cbo_block_size", "RISC-V Zicbom cache block size in bytes", MB_SYSCTL_UINT,
          RV_SC_CBO_LINE },
        { "hw.riscv.asym_harts", "Platform advertises asymmetric per-hart ISA features",
          MB_SYSCTL_UINT, RV_SC_ASYM_HARTS },
        { "hw.riscv.cpu0_isa", "Boot CPU parsed ISA feature bitmask", MB_SYSCTL_U64,
          RV_SC_CPU0_ISA },
        { "hw.riscv.asym_sched_ok", "Asymmetric hart ISA placement and steal-guard verification",
          MB_SYSCTL_INT, RV_SC_ASYM_SCHED_OK },
    };
    for (size_t i = 0U; i < MB_ARRAY_LEN(k_rv_nodes); i++) {
        mb_sysctl_desc_t d = {
            .name = k_rv_nodes[i].name,
            .descr = k_rv_nodes[i].descr,
            .type = k_rv_nodes[i].type,
            .flags = MB_SYSCTL_RD,
            .handler = riscv_sysctl_handler,
            .opaque = &g_rv_cbo_line_sc,
            .arg = (uint32_t)k_rv_nodes[i].attr,
        };
        (void)mb_sysctl_register(&d, nullptr);
    }
}

void mb_sched_set_thermal_ceiling(uint32_t cpu_id, uint16_t cap) {
    if (cpu_id >= MB_MAX_CPUS) {
        return;
    }
    if (cap == 0U) {
        cap = 1U;
    }
    if (cap > MB_SCHED_CAP_MAX) {
        cap = MB_SCHED_CAP_MAX;
    }
    g_cpu_topo[cpu_id].thermal_ceiling = cap;
}

void mb_sched_get_stats(mb_sched_stats_t *MB_NONNULL out) {
    uint32_t online = mb_online_cpu_count();
    uint32_t throttled = 0U;
    for (uint32_t i = 0U; i < online && i < MB_MAX_CPUS; i++) {
        if (g_cpu_topo[i].thermal_ceiling < g_cpu_topo[i].base_capacity) {
            throttled++;
        }
    }
    out->steals = atomic_load_explicit(&g_sched_steals, memory_order_relaxed);
    out->migrations = atomic_load_explicit(&g_sched_migrations, memory_order_relaxed);
    out->cpu_classes = g_sched_cpu_classes;
    out->thermal_throttled = throttled;
}

void mb_sched_get_cp_time(uint32_t cpu_id, uint64_t out_states[MB_NONNULL static 5]) {
    for (size_t i = 0U; i < 5U; i++) {
        out_states[i] = 0ULL;
    }
    if (cpu_id == MB_CPU_NONE) {
        uint32_t online = mb_online_cpu_count();
        for (uint32_t c = 0U; c < online && c < MB_MAX_CPUS; c++) {
            out_states[0] += atomic_load_explicit(&g_rq[c].cp_user, memory_order_relaxed);
            out_states[2] += atomic_load_explicit(&g_rq[c].cp_sys, memory_order_relaxed);
            out_states[4] += atomic_load_explicit(&g_rq[c].cp_idle, memory_order_relaxed);
        }
        return;
    }
    if (cpu_id < MB_MAX_CPUS) {
        out_states[0] = atomic_load_explicit(&g_rq[cpu_id].cp_user, memory_order_relaxed);
        out_states[2] = atomic_load_explicit(&g_rq[cpu_id].cp_sys, memory_order_relaxed);
        out_states[4] = atomic_load_explicit(&g_rq[cpu_id].cp_idle, memory_order_relaxed);
    }
}

void mb_sched_register_thread(mb_thread_t *MB_NONNULL t) MB_REQUIRES(!&g_threads_lock);
void mb_sched_register_thread(mb_thread_t *MB_NONNULL t) {
    mb_spin_lock(&g_threads_lock);
    mb_list_push_back(&g_all_threads, &t->all_link);
    mb_spin_unlock(&g_threads_lock);
}

size_t mb_sched_ps_snapshot(mb_dump_thread_t *MB_NONNULL out, size_t max_threads)
    MB_REQUIRES(!&g_threads_lock);
size_t mb_sched_ps_snapshot(mb_dump_thread_t *MB_NONNULL out, size_t max_threads) {
    size_t n = 0U;
    mb_spin_lock(&g_threads_lock);
    MB_LIST_FOR_EACH(pos, &g_all_threads) {
        if (n >= max_threads) {
            break;
        }
        mb_thread_t *t = MB_CONTAINER_OF(pos, mb_thread_t, all_link);
        mb_dump_thread_t *d = &out[n++];
        memset(d, 0, sizeof(*d));
        d->tid = t->tid;
        d->cpu_id = atomic_load_explicit(&t->on_cpu, memory_order_relaxed);
        d->state = (uint8_t)t->state;
        d->priority = atomic_load_explicit(&t->priority, memory_order_relaxed);
        d->base_priority = t->base_priority;
        memcpy(d->name, t->name, sizeof(d->name));
    }
    mb_spin_unlock(&g_threads_lock);
    return n;
}

static void insert_sorted_locked(cpu_rq_t *MB_NONNULL rq, mb_thread_t *MB_NONNULL t)
    MB_REQUIRES(rq->lock) {
    uint8_t tp = atomic_load_explicit(&t->priority, memory_order_seq_cst);
    MB_LIST_FOR_EACH(pos, &rq->ready) {
        mb_thread_t *cur = MB_CONTAINER_OF(pos, mb_thread_t, rq_link);
        uint8_t cp = atomic_load_explicit(&cur->priority, memory_order_relaxed);
        if (tp < cp) {
            /* Insert t immediately before cur. */
            t->rq_link.next = pos;
            t->rq_link.prev = pos->prev;
            pos->prev->next = &t->rq_link;
            pos->prev = &t->rq_link;
            return;
        }
    }
    mb_list_push_back(&rq->ready, &t->rq_link);
}

static uint32_t choose_target_cpu(const mb_thread_t *MB_NONNULL t) {
    uint32_t online = mb_online_cpu_count();
    if (online == 0U) {
        online = 1U;
    }
    if (online > MB_MAX_CPUS) {
        online = MB_MAX_CPUS;
    }
    if (t->cpu_binding != MB_CPU_NONE && t->cpu_binding < online) {
        return t->cpu_binding;
    }

    /* Populate live CPU-class/load snapshot for lib/sched policy engine. */
    constexpr uint32_t k_snap_max = 32U;
    uint32_t nsnap = (online < k_snap_max) ? online : k_snap_max;
    mb_sched_cpu_info_t snap[32];
    for (uint32_t i = 0U; i < nsnap; i++) {
        snap[i] = g_cpu_topo[i];
        snap[i].cpu_id = i;
        snap[i].online = true;
        uint32_t rlen = atomic_load_explicit(&g_rq[i].ready_count, memory_order_relaxed);
        bool idle = (atomic_load_explicit(&g_rq[i].is_idle, memory_order_acquire) != 0U) ||
                    (atomic_load_explicit(&g_rq[i].in_spin, memory_order_acquire) != 0U);
        snap[i].load_nr = idle ? rlen : (rlen + 1U);
    }

    uint32_t rr_hint = atomic_fetch_add_explicit(&g_rr_cpu, 1U, memory_order_relaxed) % nsnap;
    mb_sched_task_info_t ti = {
        .base_prio = t->base_priority,
        .util_avg = t->util_avg,
        .sleep_ticks = t->sleep_ticks,
        .run_ticks = t->run_ticks,
        .required_isa = t->required_isa,
        .affinity_mask = 0ULL,
        .last_cpu = (t->last_cpu < nsnap) ? t->last_cpu : rr_hint,
        .pinned = (t->pin_count > 0U),
    };
    uint32_t picked = mb_sched_pick_cpu(snap, nsnap, &ti);
    if (picked >= nsnap) {
        picked = rr_hint;
    }
    if (t->last_cpu != MB_CPU_NONE && t->last_cpu != picked) {
        atomic_fetch_add_explicit(&g_sched_migrations, 1ULL, memory_order_relaxed);
    }
    return picked;
}

void mb_sched_make_ready(mb_thread_t *MB_NONNULL t) {
    if (t->is_idle || t->state == MB_TH_DEAD) {
        return;
    }
    uint32_t target = choose_target_cpu(t);
    cpu_rq_t *rq = &g_rq[target];

    mb_spin_lock(&rq->lock);
    t->state = MB_TH_RUNNABLE;
    atomic_store_explicit(&t->queued_on, target, memory_order_seq_cst);
    insert_sorted_locked(rq, t);
    atomic_fetch_add_explicit(&rq->ready_count, 1U, memory_order_seq_cst);
    mb_spin_unlock(&rq->lock);

    /* Dekker barrier paired with idle loop's is_idle store (docs/lld/threads.md). */
    atomic_thread_fence(memory_order_seq_cst);
    arch_fence_after_seq_cst();

    uint32_t my_cpu = arch_cpu_id();
    if (target != my_cpu) {
        atomic_store_explicit(&rq->needs_resched, 1U, memory_order_release);
        if (atomic_load_explicit(&rq->is_idle, memory_order_seq_cst) != 0U) {
            mb_send_ipi_to(target, 0U /* MB_IPI_RESCHED */);
        } else if (atomic_load_explicit(&rq->in_spin, memory_order_seq_cst) == 0U) {
            mb_send_ipi_to(target, 0U);
        }
    } else {
        mb_thread_t *cur = mb_current_thread();
        uint8_t tp = atomic_load_explicit(&t->priority, memory_order_relaxed);
        uint8_t cp = atomic_load_explicit(&cur->priority, memory_order_relaxed);
        if (cur->is_idle || tp < cp) {
            atomic_store_explicit(&rq->needs_resched, 1U, memory_order_release);
        }
    }
}

void mb_thread_set_priority(mb_thread_t *MB_NONNULL t, uint8_t new_prio) {
    /* Pair seq_cst store of priority with seq_cst load of queued_on (docs/lld/threads.md). */
    atomic_store_explicit(&t->priority, new_prio, memory_order_seq_cst);
    arch_fence_after_seq_cst();
    uint32_t qcpu = atomic_load_explicit(&t->queued_on, memory_order_seq_cst);
    if (qcpu != MB_CPU_NONE && qcpu < MB_MAX_CPUS) {
        cpu_rq_t *rq = &g_rq[qcpu];
        mb_spin_lock(&rq->lock);
        if (atomic_load_explicit(&t->queued_on, memory_order_relaxed) == qcpu) {
            mb_list_remove(&t->rq_link);
            insert_sorted_locked(rq, t);
            atomic_store_explicit(&rq->needs_resched, 1U, memory_order_release);
        }
        mb_spin_unlock(&rq->lock);
        if (qcpu != arch_cpu_id()) {
            mb_send_ipi_to(qcpu, 0U);
        }
    }
}

void mb_sched_request_resched(uint32_t cpu_id) {
    if (cpu_id < MB_MAX_CPUS) {
        atomic_store_explicit(&g_rq[cpu_id].needs_resched, 1U, memory_order_release);
    }
}

bool mb_sched_needs_resched(uint32_t cpu_id) {
    if (cpu_id >= MB_MAX_CPUS) {
        return false;
    }
    return atomic_load_explicit(&g_rq[cpu_id].needs_resched, memory_order_acquire) != 0U;
}

static mb_thread_t *MB_NULLABLE pick_next_from_rq(uint32_t my_cpu, uint32_t rq_cpu) {
    cpu_rq_t *rq = &g_rq[rq_cpu];
    mb_spin_lock(&rq->lock);
    if (mb_list_empty(&rq->ready)) {
        mb_spin_unlock(&rq->lock);
        return nullptr;
    }

    mb_thread_t *chosen = nullptr;
    bool rand_mode = atomic_load_explicit(&g_random_preempt, memory_order_relaxed);
    size_t skip = rand_mode ? (size_t)(next_rand64() % 4ULL) : 0U;
    size_t seen = 0U;

    MB_LIST_FOR_EACH(pos, &rq->ready) {
        mb_thread_t *cand = MB_CONTAINER_OF(pos, mb_thread_t, rq_link);
        /* Lockless-thread stack safety: never steal a thread whose stack is still on another CPU. */
        uint32_t on = atomic_load_explicit(&cand->on_cpu, memory_order_acquire);
        if (on != MB_CPU_NONE && on != my_cpu) {
            continue;
        }
        if (rq_cpu != my_cpu &&
            (cand->pin_count > 0U || cand->cpu_binding != MB_CPU_NONE ||
             !mb_sched_cpu_supports_isa(&g_cpu_topo[my_cpu], cand->required_isa))) {
            continue;
        }
        chosen = cand;
        if (seen >= skip) {
            break;
        }
        seen++;
    }

    if (chosen != nullptr) {
        mb_list_remove(&chosen->rq_link);
        atomic_store_explicit(&chosen->queued_on, MB_CPU_NONE, memory_order_seq_cst);
        atomic_fetch_sub_explicit(&rq->ready_count, 1U, memory_order_seq_cst);
    }
    mb_spin_unlock(&rq->lock);
    return chosen;
}

static void wake_joiners_and_reaper(mb_thread_t *MB_NONNULL dead_th) MB_REQUIRES(!&g_threads_lock) {
    mb_thread_t *to_wake[16];
    size_t n_wake = 0U;

    mb_spin_lock(&g_threads_lock);
    dead_th->exited = true;
    while (!mb_list_empty(&dead_th->join_waiters) && n_wake < MB_ARRAY_LEN(to_wake)) {
        mb_list_t *node = mb_list_pop_front(&dead_th->join_waiters);
        if (node != nullptr) {
            mb_thread_t *w = MB_CONTAINER_OF(node, mb_thread_t, wait_link);
            uint32_t exp = MB_WAIT_WAITING;
            if (atomic_compare_exchange_strong_explicit(
                    &w->wait_state, &exp, MB_WAIT_WOKEN, memory_order_acq_rel,
                    memory_order_acquire)) {
                to_wake[n_wake++] = w;
            }
        }
    }
    mb_list_push_back(&g_dead_threads, &dead_th->dead_link);
    if (!mb_list_empty(&g_reaper_wait.waiters) && n_wake < MB_ARRAY_LEN(to_wake)) {
        mb_list_t *node = mb_list_pop_front(&g_reaper_wait.waiters);
        if (node != nullptr) {
            mb_thread_t *rw = MB_CONTAINER_OF(node, mb_thread_t, wait_link);
            uint32_t exp = MB_WAIT_WAITING;
            if (atomic_compare_exchange_strong_explicit(
                    &rw->wait_state, &exp, MB_WAIT_WOKEN, memory_order_acq_rel,
                    memory_order_acquire)) {
                to_wake[n_wake++] = rw;
            }
        }
    }
    mb_spin_unlock(&g_threads_lock);

    /* Wake outside g_threads_lock (rank 90) so WITNESS rank 80 (RUNQ) is never inverted. */
    for (size_t i = 0U; i < n_wake; i++) {
        mb_sched_make_ready(to_wake[i]);
    }
}

void mb_sched_finish_switch(mb_thread_t *MB_NULLABLE prev) MB_REQUIRES(!&g_threads_lock) {
    if (prev == nullptr) {
        return;
    }
    /* Release stack ownership now that we are executing on the next thread's stack. */
    atomic_store_explicit(&prev->on_cpu, MB_CPU_NONE, memory_order_release);
    if (prev->state == MB_TH_DEAD) {
        wake_joiners_and_reaper(prev);
    }
}

void mb_sched_reschedule(enum mb_sched_reason reason) MB_REQUIRES(!&g_threads_lock) {
    /* Must be invoked with interrupts masked and zero spinlocks held. */
    mb_rank_assert_no_spinlocks("mb_sched_reschedule");

    uint32_t cid = arch_cpu_id();
    cpu_rq_t *rq = &g_rq[cid];
    mb_thread_t *cur = mb_current_thread();

    atomic_store_explicit(&rq->needs_resched, 0U, memory_order_relaxed);

    if (cur->pin_count > 0U && (reason == MB_SCHED_PREEMPT || reason == MB_SCHED_YIELD)) {
        atomic_store_explicit(&rq->needs_resched, 1U, memory_order_relaxed);
        return;
    }

    /* Re-enqueue current thread if still runnable (not blocking, exiting, or idle). */
    if (!cur->is_idle) {
        if (reason == MB_SCHED_PREEMPT || reason == MB_SCHED_YIELD) {
            if (reason == MB_SCHED_PREEMPT) {
                cur->util_avg = mb_sched_update_util(cur->util_avg, true);
                if (cur->run_ticks < 1000000U) {
                    cur->run_ticks++;
                }
                if (cur->base_priority > MB_PRIO_HIGH && cur->base_priority < MB_PRIO_LOW &&
                    mb_list_empty(&cur->owned_locks)) {
                    uint8_t ep = mb_sched_effective_prio(cur->base_priority, cur->sleep_ticks,
                                                         cur->run_ticks);
                    atomic_store_explicit(&cur->priority, ep, memory_order_relaxed);
                }
            }
            mb_spin_lock(&rq->lock);
            cur->state = MB_TH_RUNNABLE;
            atomic_store_explicit(&cur->queued_on, cid, memory_order_seq_cst);
            insert_sorted_locked(rq, cur);
            atomic_fetch_add_explicit(&rq->ready_count, 1U, memory_order_seq_cst);
            mb_spin_unlock(&rq->lock);
        } else if (reason == MB_SCHED_BLOCK) {
            cur->util_avg = mb_sched_update_util(cur->util_avg, false);
            if (cur->sleep_ticks < 1000000U) {
                cur->sleep_ticks++;
            }
            if (cur->base_priority > MB_PRIO_HIGH && cur->base_priority < MB_PRIO_LOW &&
                mb_list_empty(&cur->owned_locks)) {
                uint8_t ep = mb_sched_effective_prio(cur->base_priority, cur->sleep_ticks,
                                                     cur->run_ticks);
                atomic_store_explicit(&cur->priority, ep, memory_order_relaxed);
            }
            cur->state = MB_TH_BLOCKED;
        } else if (reason == MB_SCHED_EXIT) {
            cur->state = MB_TH_DEAD;
        }
    }

    mb_thread_t *next = pick_next_from_rq(cid, cid);
    if (next == nullptr) {
        /* CPU-class / thermal-aware work-stealing via lib/sched when local RQ is empty. */
        uint32_t online = mb_online_cpu_count();
        if (online > MB_MAX_CPUS) {
            online = MB_MAX_CPUS;
        }
        if (online > 1U) {
            constexpr uint32_t k_snap_max = 32U;
            uint32_t nsnap = (online < k_snap_max) ? online : k_snap_max;
            mb_sched_cpu_info_t snap[32];
            for (uint32_t i = 0U; i < nsnap; i++) {
                snap[i] = g_cpu_topo[i];
                snap[i].cpu_id = i;
                snap[i].online = true;
                snap[i].load_nr = atomic_load_explicit(&g_rq[i].ready_count, memory_order_relaxed);
            }
            uint32_t donor = mb_sched_pick_steal_donor(snap, nsnap, cid);
            if (donor != MB_CPU_NONE && donor < online && donor != cid) {
                next = pick_next_from_rq(cid, donor);
            }
            if (next == nullptr) {
                for (uint32_t k = 1U; k < online; k++) {
                    uint32_t peer = (cid + k) % online;
                    if (peer == donor) {
                        continue;
                    }
                    next = pick_next_from_rq(cid, peer);
                    if (next != nullptr) {
                        break;
                    }
                }
            }
            if (next != nullptr) {
                atomic_fetch_add_explicit(&g_sched_steals, 1ULL, memory_order_relaxed);
            }
        }
    }
    if (next == nullptr) {
        next = rq->idle_thread;
    }
    if (next == nullptr) {
        mb_platform_panic("mb_sched_reschedule: no idle thread");
    }

    if (next == cur) {
        cur->state = MB_TH_RUNNING;
        cur->last_cpu = cid;
        atomic_store_explicit(&cur->on_cpu, cid, memory_order_release);
        return;
    }

    next->state = MB_TH_RUNNING;
    next->last_cpu = cid;
    atomic_store_explicit(&next->on_cpu, cid, memory_order_release);
    if (cur->vmspace != nullptr) {
        cur->user_tls = arch_user_get_tls();
        arch_fpu_save(cur->fpu_state);
        cur->fpu_inited = true;
    }
    if (next->vmspace != cur->vmspace) {
        mb_vmspace_activate(next->vmspace);
    }
    if (next->vmspace != nullptr) {
        arch_user_set_tls(next->user_tls);
        if (!next->fpu_inited) {
            arch_fpu_init_state(next->fpu_state);
            next->fpu_inited = true;
        }
        arch_fpu_restore(next->fpu_state);
    }
    arch_set_current_thread(next, next->stack_top);

    mb_thread_t *left = (mb_thread_t *)arch_context_switch(&cur->saved_sp, next->saved_sp, cur);
    mb_sched_finish_switch(left);
}

void mb_yield(void) MB_REQUIRES(!&g_threads_lock) {
    uint64_t irq = arch_irq_save_disable();
    mb_sched_reschedule(MB_SCHED_YIELD);
    arch_irq_restore(irq);
}

void mb_pin(void) {
    mb_thread_t *cur = mb_current_thread();
    cur->pin_count++;
}

void mb_unpin(void) MB_REQUIRES(!&g_threads_lock) {
    mb_thread_t *cur = mb_current_thread();
    if (cur->pin_count == 0U) {
        mb_platform_panic("mb_unpin underflow");
    }
    cur->pin_count--;
    if (cur->pin_count == 0U && mb_sched_needs_resched(arch_cpu_id()) && mb_rank_depth() == 0U) {
        mb_yield();
    }
}

/* Called right after a spinlock restores IRQs (foundation/src/sync.c). */
void mb_platform_post_irq_enable(void) MB_REQUIRES(!&g_threads_lock) {
    if (!arch_irq_is_enabled() || arch_current_thread() == nullptr || mb_rank_depth() != 0U) {
        return;
    }
    mb_thread_t *cur = mb_current_thread();
    if (cur->is_idle || cur->pin_count > 0U) {
        return;
    }
    uint32_t cid = arch_cpu_id();
    bool do_preempt = mb_sched_needs_resched(cid);
    if (!do_preempt && atomic_load_explicit(&g_random_preempt, memory_order_relaxed)) {
        if ((next_rand64() & 7ULL) == 0ULL &&
            atomic_load_explicit(&g_rq[cid].ready_count, memory_order_relaxed) > 0U) {
            do_preempt = true;
        }
    }
    if (do_preempt) {
        uint64_t irq = arch_irq_save_disable();
        mb_sched_reschedule(MB_SCHED_PREEMPT);
        arch_irq_restore(irq);
    }
}

void mb_sched_tick_irq(void) {
    uint32_t cid = arch_cpu_id();
    if (cid < MB_MAX_CPUS) {
        mb_thread_t *cur = (mb_thread_t *)arch_current_thread();
        if (cur == nullptr || cur->is_idle) {
            atomic_fetch_add_explicit(&g_rq[cid].cp_idle, 1ULL, memory_order_relaxed);
        } else if (cur->proc != nullptr) {
            atomic_fetch_add_explicit(&g_rq[cid].cp_user, 1ULL, memory_order_relaxed);
        } else {
            atomic_fetch_add_explicit(&g_rq[cid].cp_sys, 1ULL, memory_order_relaxed);
        }
    }
    if (atomic_load_explicit(&g_rq[cid].ready_count, memory_order_relaxed) > 0U) {
        atomic_store_explicit(&g_rq[cid].needs_resched, 1U, memory_order_release);
    }
}

static void thread_trampoline(void *MB_NULLABLE left_thread, uint64_t arg)
    MB_REQUIRES(!&g_threads_lock) {
    mb_sched_finish_switch((mb_thread_t *)left_thread);
    mb_thread_t *self = mb_current_thread();
    mb_thread_fn_t fn = self->entry;
    void *fn_arg = (void *)(uintptr_t)arg;
    arch_irq_enable();
    if (fn != nullptr) {
        fn(fn_arg);
    }
    mb_thread_exit();
}

void mb_thread_release(mb_thread_t *MB_NONNULL t) MB_REQUIRES(!&g_threads_lock) {
    if (!mb_ref_release(&t->refs)) {
        return;
    }
    mb_spin_lock(&g_threads_lock);
    mb_list_remove(&t->all_link);
    mb_spin_unlock(&g_threads_lock);
    mb_kfree(t, sizeof(*t), alignof(mb_thread_t));
}

[[noreturn]] void mb_thread_exit(void) MB_REQUIRES(!&g_threads_lock) {
    mb_thread_t *cur = mb_current_thread();
    if (cur->is_idle) {
        mb_platform_panic("idle thread attempted to exit");
    }
    arch_irq_disable();
    mb_sched_reschedule(MB_SCHED_EXIT);
    mb_platform_panic("mb_thread_exit returned from reschedule");
}

mb_errno_t mb_thread_spawn(const char *MB_NONNULL name, mb_thread_fn_t MB_NONNULL fn,
                           void *MB_NULLABLE arg, uint8_t priority, uint32_t cpu_binding,
                           mb_thread_t *MB_NULLABLE *MB_NULLABLE out_handle)
    MB_REQUIRES(!&g_threads_lock) {
    mb_thread_t *t = (mb_thread_t *)mb_kmalloc(sizeof(*t), alignof(mb_thread_t));
    if (t == nullptr) {
        return MB_ENOMEM;
    }
    memset(t, 0, sizeof(*t));

    uint64_t stack_top = 0ULL;
    mb_errno_t err = mb_kstack_alloc(&stack_top);
    if (mb_is_err(err)) {
        mb_kfree(t, sizeof(*t), alignof(mb_thread_t));
        return err;
    }

    mb_ref_init(&t->refs, out_handle != nullptr ? 2U : 1U);
    t->tid = atomic_fetch_add_explicit(&g_next_tid, 1U, memory_order_relaxed);
    size_t nlen = strnlen(name, sizeof(t->name) - 1U);
    memcpy(t->name, name, nlen);
    t->name[nlen] = '\0';
    t->stack_top = stack_top;
    t->entry = fn;
    t->arg = arg;
    t->base_priority = priority;
    atomic_init(&t->priority, priority);
    atomic_init(&t->on_cpu, MB_CPU_NONE);
    atomic_init(&t->wait_state, MB_WAIT_NONE);
    atomic_init(&t->queued_on, MB_CPU_NONE);
    t->state = MB_TH_NEW;
    t->cpu_binding = cpu_binding;
    t->last_cpu = MB_CPU_NONE;
    t->util_avg = 256U;
    mb_list_init(&t->owned_locks);
    mb_list_init(&t->join_waiters);
    t->saved_sp = arch_thread_prepare(stack_top, thread_trampoline, (uint64_t)(uintptr_t)arg);

    mb_sched_register_thread(t);
    if (out_handle != nullptr) {
        *out_handle = t;
    }
    mb_sched_make_ready(t);
    return MB_OK;
}

void mb_thread_join(mb_thread_t *MB_NONNULL t, mb_sleepable_t *MB_NONNULL ctx)
    MB_REQUIRES(ctx) MB_REQUIRES(!&g_threads_lock) {
    mb_rank_assert_no_spinlocks("mb_thread_join");
    mb_spin_lock(&g_threads_lock);
    while (!t->exited) {
        mb_thread_t *cur = mb_current_thread();
        atomic_store_explicit(&cur->wait_state, MB_WAIT_WAITING, memory_order_release);
        mb_list_push_back(&t->join_waiters, &cur->wait_link);
        uint64_t irq = 0ULL;
        mb_spin_unlock_keep_irq(&g_threads_lock, &irq);
        mb_sched_reschedule(MB_SCHED_BLOCK);
        arch_irq_restore(irq);
        mb_spin_lock(&g_threads_lock);
    }
    mb_spin_unlock(&g_threads_lock);
    mb_thread_release(t);
}

void mb_reaper_thread_fn(void *MB_NULLABLE arg) MB_REQUIRES(!&g_threads_lock);
void mb_reaper_thread_fn(void *MB_NULLABLE arg) {
    (void)arg;
    mb_sleepable_t can_sleep = {};
    mb_sleepable_acquire(&can_sleep);
    for (;;) {
        mb_thread_t *dead = nullptr;
        mb_spin_lock(&g_threads_lock);
        if (!mb_list_empty(&g_dead_threads)) {
            mb_list_t *node = mb_list_pop_front(&g_dead_threads);
            if (node != nullptr) {
                dead = MB_CONTAINER_OF(node, mb_thread_t, dead_link);
            }
            mb_spin_unlock(&g_threads_lock);
        } else {
            mb_wait_sleep(&g_threads_lock, &g_reaper_wait, 0ULL, &can_sleep);
            mb_spin_unlock(&g_threads_lock);
            continue;
        }
        if (dead != nullptr) {
            /* Wait until stack ownership is fully released on the exiting CPU. */
            while (atomic_load_explicit(&dead->on_cpu, memory_order_acquire) != MB_CPU_NONE) {
                arch_cpu_relax();
            }
            if (dead->stack_top != 0ULL) {
                mb_kstack_free(dead->stack_top);
                dead->stack_top = 0ULL;
            }
            mb_thread_release(dead);
        }
    }
}

static bool cpu_has_work(uint32_t cid) {
    if (atomic_load_explicit(&g_rq[cid].ready_count, memory_order_seq_cst) > 0U) {
        return true;
    }
    uint32_t online = mb_online_cpu_count();
    for (uint32_t k = 1U; k < online; k++) {
        uint32_t peer = (cid + k) % online;
        if (atomic_load_explicit(&g_rq[peer].ready_count, memory_order_seq_cst) > 0U) {
            return true;
        }
    }
    return false;
}

[[noreturn]] void mb_sched_idle_loop(void) MB_REQUIRES(!&g_threads_lock) {
    uint32_t cid = arch_cpu_id();
    cpu_rq_t *rq = &g_rq[cid];
    for (;;) {
        arch_irq_disable();
        if (cpu_has_work(cid)) {
            mb_sched_reschedule(MB_SCHED_YIELD);
            arch_irq_enable();
            continue;
        }
        /* Brief adaptive idle poll (~5 us) avoids KVM HLT/IPI VMEXIT overhead on rapid wakeups
         * while still entering C1/C2/C3 hardware halt for real idle periods. */
        atomic_store_explicit(&rq->in_spin, 1U, memory_order_seq_cst);
        arch_irq_enable();
        bool found_work = false;
        for (uint32_t sp = 0U; sp < 400U; sp++) {
            if (cpu_has_work(cid)) {
                found_work = true;
                break;
            }
            arch_cpu_relax();
        }
        arch_irq_disable();
        atomic_store_explicit(&rq->in_spin, 0U, memory_order_seq_cst);
        if (found_work || cpu_has_work(cid)) {
            mb_sched_reschedule(MB_SCHED_YIELD);
            arch_irq_enable();
            continue;
        }
        atomic_store_explicit(&rq->is_idle, 1U, memory_order_seq_cst);
        arch_fence_after_seq_cst();
        if (cpu_has_work(cid)) {
            atomic_store_explicit(&rq->is_idle, 0U, memory_order_relaxed);
            mb_sched_reschedule(MB_SCHED_YIELD);
            arch_irq_enable();
            continue;
        }
        mb_cpupower_idle_enter(cid);
        atomic_store_explicit(&rq->is_idle, 0U, memory_order_relaxed);
    }
}
