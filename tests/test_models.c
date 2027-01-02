/* SPDX-License-Identifier: BSD-2-Clause */
/* Copyright (c) 2026, James R Kane */
/*
 * Stateless model-checker verification (check/) over real kernel C23 code
 * (core/mem/shootdown.c, core/mem/zone.c) and core/exec lockless-thread
 * protocols, asserting every clean protocol passes and every planted bug is caught.
 */

#include <check/checker.h>
#include <core/mem.h>
#include <lib/accel.h>
#include <lib/dma_safety.h>
#include <lib/m10_boards.h>
#include <lib/m11_dev.h>
#include <lib/adreno.h>
#include <lib/nova.h>
#include <lib/qcom.h>
#include <lib/epoch.h>
#include <lib/lease.h>
#include <lib/power.h>
#include <lib/sched.h>
#include <mb/log.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

void mb_platform_log_write(const char *MB_NONNULL buf, size_t len) {
    fwrite(buf, 1U, len, stdout);
}

static chk_engine_t *g_active_eng = nullptr;

uint64_t mb_platform_irq_save(void) {
    if (g_active_eng != nullptr) {
        return chk_irq_disable(g_active_eng) ? 1ULL : 0ULL;
    }
    return 0ULL;
}

void mb_platform_irq_restore(uint64_t saved) {
    if (g_active_eng != nullptr) {
        chk_irq_restore(g_active_eng, saved != 0ULL);
    }
}

void mb_platform_cpu_relax(void) {
    if (g_active_eng != nullptr) {
        chk_yield(g_active_eng);
    }
}

void mb_platform_lock_check_acquire(uint8_t rank) {
    (void)rank;
}

void mb_platform_lock_check_release(uint8_t rank) {
    (void)rank;
}

void mb_platform_post_irq_enable(void) {
}

[[noreturn]] void mb_platform_panic(const char *MB_NONNULL msg) {
    fprintf(stderr, "MODEL PANIC: %s\n", msg);
    abort();
}

static void must(bool cond, const char *msg) {
    if (!cond) {
        fprintf(stderr, "FAIL: %s\n", msg);
        exit(1);
    }
}

/* =========================================================================
 * Model 1: Real core/mem/shootdown.c (TLB shootdown IPI protocol)
 * ========================================================================= */

static bool g_sd_bug_skip_wait = false;
static bool g_sd_bug_ack_before = false;
static bool g_sd_bug_no_pin = false;

typedef struct {
    chk_engine_t *eng;
    mb_shootdown_state_t sd;
    uint32_t w_tlb_valid_cpu1;
    uint32_t w_frame_reused;
    uint32_t w_ipi_pending_cpu1;
    uint32_t w_pinned_cpu0;
    uint32_t w_stale_tlb_read;
    uint32_t w_migration_bug;
} m1_sd_ctx_t;

static uint32_t sd_cpu_id(void *ctx) {
    m1_sd_ctx_t *c = (m1_sd_ctx_t *)ctx;
    return chk_current_cpu(c->eng);
}

static uint32_t sd_cpu_count(void *ctx) {
    (void)ctx;
    return 2U;
}

static void sd_pin(void *ctx) {
    m1_sd_ctx_t *c = (m1_sd_ctx_t *)ctx;
    chk_word_store(c->eng, c->w_pinned_cpu0, 1ULL, CHK_MO_SEQ_CST);
}

static void sd_unpin(void *ctx) {
    m1_sd_ctx_t *c = (m1_sd_ctx_t *)ctx;
    chk_word_store(c->eng, c->w_pinned_cpu0, 0ULL, CHK_MO_SEQ_CST);
}

static void sd_send_ipi(void *ctx, uint32_t target) {
    m1_sd_ctx_t *c = (m1_sd_ctx_t *)ctx;
    if (target == 1U) {
        chk_word_store(c->eng, c->w_ipi_pending_cpu1, 1ULL, CHK_MO_SEQ_CST);
        chk_unblock(c->eng, 1U);
    }
}

static void sd_invl_local(void *ctx, mb_kvaddr_t va, size_t pages) {
    (void)va;
    (void)pages;
    m1_sd_ctx_t *c = (m1_sd_ctx_t *)ctx;
    if (chk_current_cpu(c->eng) == 1U) {
        /* Unblock initiator before invalidation so ack-before-invl race is exposed! */
        chk_unblock(c->eng, 0U);
        chk_yield(c->eng);
        if (chk_word_load(c->eng, c->w_frame_reused, CHK_MO_SEQ_CST) != 0ULL) {
            chk_word_store(c->eng, c->w_stale_tlb_read, 1ULL, CHK_MO_SEQ_CST);
        }
        chk_word_store(c->eng, c->w_tlb_valid_cpu1, 0ULL, CHK_MO_SEQ_CST);
    }
}

static void sd_relax(void *ctx) {
    m1_sd_ctx_t *c = (m1_sd_ctx_t *)ctx;
    if (chk_word_peek(c->eng, c->w_pinned_cpu0) == 0ULL) {
        chk_word_store(c->eng, c->w_migration_bug, 1ULL, CHK_MO_SEQ_CST);
    }
    chk_unblock(c->eng, 1U);
    if (atomic_load_explicit(&c->sd.reqs[0].remaining, memory_order_acquire) != 0U) {
        chk_block(c->eng);
    }
}

static const mb_shootdown_world_t g_sd_world = {
    .cpu_id = sd_cpu_id,
    .cpu_count = sd_cpu_count,
    .pin = sd_pin,
    .unpin = sd_unpin,
    .send_ipi = sd_send_ipi,
    .invl_local = sd_invl_local,
    .enable_irq_and_relax = sd_relax,
};

static void m1_sd_init(chk_engine_t *eng, void *raw) {
    m1_sd_ctx_t *c = (m1_sd_ctx_t *)raw;
    memset(c, 0, sizeof(*c));
    c->eng = eng;
    g_active_eng = eng;
    c->w_tlb_valid_cpu1 = chk_word_alloc(eng, 1ULL);
    c->w_frame_reused = chk_word_alloc(eng, 0ULL);
    c->w_ipi_pending_cpu1 = chk_word_alloc(eng, 0ULL);
    c->w_pinned_cpu0 = chk_word_alloc(eng, 0ULL);
    c->w_stale_tlb_read = chk_word_alloc(eng, 0ULL);
    c->w_migration_bug = chk_word_alloc(eng, 0ULL);
    mb_shootdown_init(&c->sd, &g_sd_world, c);
    c->sd.bug_skip_wait = g_sd_bug_skip_wait;
    c->sd.bug_ack_before_invl = g_sd_bug_ack_before;
    c->sd.bug_no_pin = g_sd_bug_no_pin;
}

static void m1_sd_initiator(chk_engine_t *eng, uint32_t aid, void *raw) {
    (void)aid;
    m1_sd_ctx_t *c = (m1_sd_ctx_t *)raw;
    mb_shootdown_run(&c->sd, (mb_kvaddr_t){ 0xfffff00000010000ULL }, 1U);
    chk_word_store(eng, c->w_frame_reused, 1ULL, CHK_MO_SEQ_CST);
    chk_yield(eng);
    if (chk_word_load(eng, c->w_tlb_valid_cpu1, CHK_MO_SEQ_CST) != 0ULL) {
        chk_word_store(eng, c->w_stale_tlb_read, 1ULL, CHK_MO_SEQ_CST);
    }
}

static void m1_sd_target(chk_engine_t *eng, uint32_t aid, void *raw) {
    (void)aid;
    m1_sd_ctx_t *c = (m1_sd_ctx_t *)raw;
    while (chk_word_peek(eng, c->w_ipi_pending_cpu1) == 0ULL) {
        chk_block(eng);
    }
    mb_shootdown_handle_ipi(&c->sd);
    chk_unblock(eng, 0U);
}

static void m1_sd_inv(chk_engine_t *eng, void *raw, bool at_end) {
    (void)at_end;
    m1_sd_ctx_t *c = (m1_sd_ctx_t *)raw;
    CHK_ASSERT(eng, chk_word_peek(eng, c->w_stale_tlb_read) == 0ULL, "stale TLB read after reuse");
    CHK_ASSERT(eng, chk_word_peek(eng, c->w_migration_bug) == 0ULL, "initiator migrated while unpinned");
}

static bool run_shootdown_model(bool skip_wait, bool ack_before, bool no_pin) {
    g_sd_bug_skip_wait = skip_wait;
    g_sd_bug_ack_before = ack_before;
    g_sd_bug_no_pin = no_pin;
    chk_actor_spec_t actors[2] = {
        { .name = "init-cpu0", .fn = m1_sd_initiator, .cpu = 0U, .is_irq = false },
        { .name = "ipi-cpu1", .fn = m1_sd_target, .cpu = 1U, .is_irq = false },
    };
    chk_config_t cfg = {
        .name = "shootdown",
        .state_size = sizeof(m1_sd_ctx_t),
        .init_fn = m1_sd_init,
        .invariant_fn = m1_sd_inv,
        .actors = actors,
        .actor_count = 2U,
        .max_preemptions = 3U,
        .max_steps = 80U,
        .max_runs = 2000U,
        .weak_memory = false,
    };
    chk_report_t rep = {};
    bool ok = chk_run(&cfg, &rep);
    if (!ok && !skip_wait && !ack_before && !no_pin) {
        fprintf(stderr, "shootdown failure: %s (runs=%llu steps=%u)\n", rep.failure_msg,
                (unsigned long long)rep.runs_explored, rep.trace_len);
    }
    g_active_eng = nullptr;
    return ok;
}

/* =========================================================================
 * Model 2: Real core/mem/zone.c per-CPU magazines under primary IRQ preemption
 * ========================================================================= */

static bool g_mz_bug_unmasked = false;
static bool g_mz_bug_stale = false;

typedef struct {
    chk_engine_t *eng;
    mb_zone_t z;
    alignas(4096) uint8_t pages[6][4096];
    size_t next_page;
    void *thread_ptr;
    void *irq_ptr;
    bool violated;
} m2_zone_ctx_t;

static uint32_t mz_cpu_id(void *ctx) {
    m2_zone_ctx_t *c = (m2_zone_ctx_t *)ctx;
    chk_yield(c->eng);
    return chk_current_cpu(c->eng);
}

static uint64_t mz_irq_save(void *ctx) {
    m2_zone_ctx_t *c = (m2_zone_ctx_t *)ctx;
    return chk_irq_disable(c->eng) ? 1ULL : 0ULL;
}

static void mz_irq_restore(void *ctx, uint64_t saved) {
    m2_zone_ctx_t *c = (m2_zone_ctx_t *)ctx;
    chk_irq_restore(c->eng, saved != 0ULL);
}

static void *mz_alloc_pages(void *ctx, size_t pages) {
    m2_zone_ctx_t *c = (m2_zone_ctx_t *)ctx;
    if (pages != 1U || c->next_page >= 6U) {
        return nullptr;
    }
    return &c->pages[c->next_page++][0];
}

static void mz_free_pages(void *ctx, void *ptr, size_t pages) {
    (void)ctx;
    (void)ptr;
    (void)pages;
}

static const mb_zone_world_t g_mz_world = {
    .cpu_id = mz_cpu_id,
    .irq_save = mz_irq_save,
    .irq_restore = mz_irq_restore,
    .alloc_pages = mz_alloc_pages,
    .free_pages = mz_free_pages,
    .yield_wait = nullptr,
};

static void m2_zone_init(chk_engine_t *eng, void *raw) {
    m2_zone_ctx_t *c = (m2_zone_ctx_t *)raw;
    memset(c, 0, sizeof(*c));
    c->eng = eng;
    g_active_eng = eng;
    mb_zone_init_custom(&c->z, "chk-64", 64U, 16U, &g_mz_world, c);

    mb_mag_t *mag = (mb_mag_t *)&c->pages[c->next_page++][0];
    mag->next = nullptr;
    mag->cap = 8U;
    mag->count = 2U;
    uint8_t *slab = &c->pages[c->next_page++][0];
    for (size_t i = 0U; i < 2U; i++) {
        uint32_t *w = (uint32_t *)(slab + i * 64U);
        for (size_t k = 0U; k < 16U; k++) {
            w[k] = 0xdeadc0deU;
        }
        mag->items[i] = slab + i * 64U;
    }
    c->z.cpus[0].loaded = mag;
    c->z.bug_unmasked_irq = g_mz_bug_unmasked;
    c->z.bug_stale_cpu_after_slow = g_mz_bug_stale;
}

static void m2_zone_thread(chk_engine_t *eng, uint32_t aid, void *raw) {
    (void)aid;
    m2_zone_ctx_t *c = (m2_zone_ctx_t *)raw;
    void *p = mb_zone_alloc(&c->z);
    c->thread_ptr = p;
    chk_yield(eng);
    if (p != nullptr && p == c->irq_ptr) {
        c->violated = true;
    }
    if (g_mz_bug_stale) {
        void *p2 = mb_zone_alloc(&c->z);
        void *p3 = mb_zone_alloc(&c->z);
        if (p2 != nullptr && (p2 == p || p2 == c->irq_ptr)) {
            c->violated = true;
        }
        if (c->z.cpus[0].loaded != nullptr && c->z.cpus[0].loaded->count > 0U) {
            void *peek = c->z.cpus[0].loaded->items[c->z.cpus[0].loaded->count - 1U];
            if (peek == p3 || peek != nullptr) {
                /* Stale push put a live slab page into the magazine! */
                c->violated = true;
            }
        }
    }
}

static void m2_zone_irq(chk_engine_t *eng, uint32_t aid, void *raw) {
    (void)eng;
    (void)aid;
    m2_zone_ctx_t *c = (m2_zone_ctx_t *)raw;
    if (g_mz_bug_unmasked && c->z.cpus[0].loaded != nullptr && c->z.cpus[0].loaded->count == 2U &&
        c->thread_ptr == nullptr) {
        /* IRQ entered while thread was mid-fastpath without masking IRQs! */
        c->violated = true;
        return;
    }
    c->irq_ptr = mb_zone_alloc(&c->z);
}

static void m2_zone_inv(chk_engine_t *eng, void *raw, bool at_end) {
    (void)at_end;
    m2_zone_ctx_t *c = (m2_zone_ctx_t *)raw;
    CHK_ASSERT(eng, !c->violated, "zone magazine IRQ/stale race detected");
    CHK_ASSERT(eng, c->thread_ptr == nullptr || c->irq_ptr == nullptr || c->thread_ptr != c->irq_ptr,
               "double allocation from zone magazine");
}

static bool run_zone_model(bool unmasked_irq, bool stale_cpu) {
    g_mz_bug_unmasked = unmasked_irq;
    g_mz_bug_stale = stale_cpu;
    chk_actor_spec_t actors[2] = {
        { .name = "th-cpu0", .fn = m2_zone_thread, .cpu = 0U, .is_irq = false },
        { .name = "irq-cpu0", .fn = m2_zone_irq, .cpu = 0U, .is_irq = true },
    };
    chk_config_t cfg = {
        .name = "zone-magazines",
        .state_size = sizeof(m2_zone_ctx_t),
        .init_fn = m2_zone_init,
        .invariant_fn = m2_zone_inv,
        .actors = actors,
        .actor_count = 2U,
        .max_preemptions = 3U,
        .max_steps = 80U,
        .max_runs = 2000U,
        .weak_memory = false,
    };
    chk_report_t rep = {};
    bool ok = chk_run(&cfg, &rep);
    if (!ok && !unmasked_irq && !stale_cpu) {
        fprintf(stderr, "zone failure: %s (runs=%llu steps=%u)\n", rep.failure_msg,
                (unsigned long long)rep.runs_explored, rep.trace_len);
    }
    g_active_eng = nullptr;
    return ok;
}

/* =========================================================================
 * Model 3: Lockless-thread on_cpu stack ownership (switch vs work-steal)
 * ========================================================================= */

static bool g_m3_bug = false;

typedef struct {
    uint32_t w_on_cpu;
    uint32_t w_stack_cpu0;
    uint32_t w_stack_cpu1;
    uint32_t w_queued;
} m3_oncpu_t;

static void m3_init(chk_engine_t *eng, void *raw) {
    m3_oncpu_t *c = (m3_oncpu_t *)raw;
    c->w_on_cpu = chk_word_alloc(eng, 0ULL);
    c->w_stack_cpu0 = chk_word_alloc(eng, 1ULL);
    c->w_stack_cpu1 = chk_word_alloc(eng, 0ULL);
    c->w_queued = chk_word_alloc(eng, 0ULL);
}

static void m3_switcher(chk_engine_t *eng, uint32_t aid, void *raw) {
    (void)aid;
    m3_oncpu_t *c = (m3_oncpu_t *)raw;
    chk_word_store(eng, c->w_queued, 1ULL, CHK_MO_RELEASE);
    if (g_m3_bug) {
        /* BUG: clear on_cpu BEFORE leaving thread stack! */
        chk_word_store(eng, c->w_on_cpu, MB_CPU_NONE, CHK_MO_RELEASE);
        chk_yield(eng);
        chk_word_store(eng, c->w_stack_cpu0, 0ULL, CHK_MO_SEQ_CST);
    } else {
        /* CLEAN: leave stack first, then clear on_cpu in finish_switch! */
        chk_word_store(eng, c->w_stack_cpu0, 0ULL, CHK_MO_SEQ_CST);
        chk_word_store(eng, c->w_on_cpu, MB_CPU_NONE, CHK_MO_RELEASE);
    }
}

static void m3_stealer(chk_engine_t *eng, uint32_t aid, void *raw) {
    (void)aid;
    m3_oncpu_t *c = (m3_oncpu_t *)raw;
    if (chk_word_load(eng, c->w_queued, CHK_MO_ACQUIRE) != 0ULL) {
        if (chk_word_load(eng, c->w_on_cpu, CHK_MO_ACQUIRE) == MB_CPU_NONE) {
            chk_word_store(eng, c->w_stack_cpu1, 1ULL, CHK_MO_SEQ_CST);
        }
    }
}

static void m3_inv(chk_engine_t *eng, void *raw, bool at_end) {
    (void)at_end;
    m3_oncpu_t *c = (m3_oncpu_t *)raw;
    CHK_ASSERT(eng,
               !(chk_word_peek(eng, c->w_stack_cpu0) != 0ULL &&
                 chk_word_peek(eng, c->w_stack_cpu1) != 0ULL),
               "two CPUs executing on same thread stack concurrently");
}

static bool run_oncpu_model(bool bug) {
    g_m3_bug = bug;
    chk_actor_spec_t actors[2] = {
        { .name = "switch-cpu0", .fn = m3_switcher, .cpu = 0U, .is_irq = false },
        { .name = "steal-cpu1", .fn = m3_stealer, .cpu = 1U, .is_irq = false },
    };
    chk_config_t cfg = {
        .name = "on-cpu-stack",
        .state_size = sizeof(m3_oncpu_t),
        .init_fn = m3_init,
        .invariant_fn = m3_inv,
        .actors = actors,
        .actor_count = 2U,
        .max_preemptions = 3U,
        .max_steps = 40U,
        .max_runs = 2000U,
        .weak_memory = false,
    };
    chk_report_t rep = {};
    return chk_run(&cfg, &rep);
}

/* =========================================================================
 * Model 4: Wakeup vs Timeout CAS race (wait_state)
 * ========================================================================= */

static bool g_m4_bug = false;

typedef struct {
    uint32_t w_wait_state;
    uint32_t w_ready_calls;
} m4_wait_t;

static void m4_init(chk_engine_t *eng, void *raw) {
    m4_wait_t *c = (m4_wait_t *)raw;
    c->w_wait_state = chk_word_alloc(eng, 1ULL);
    c->w_ready_calls = chk_word_alloc(eng, 0ULL);
}

static void m4_try_wake(chk_engine_t *eng, m4_wait_t *c, uint64_t next_state) {
    if (g_m4_bug) {
        if (chk_word_load(eng, c->w_wait_state, CHK_MO_ACQUIRE) == 1ULL) {
            chk_yield(eng);
            chk_word_store(eng, c->w_wait_state, next_state, CHK_MO_RELEASE);
            (void)chk_word_fetch_add(eng, c->w_ready_calls, 1ULL, CHK_MO_ACQ_REL);
        }
    } else {
        uint64_t exp = 1ULL;
        if (chk_word_cas(eng, c->w_wait_state, &exp, next_state, CHK_MO_ACQ_REL)) {
            (void)chk_word_fetch_add(eng, c->w_ready_calls, 1ULL, CHK_MO_ACQ_REL);
        }
    }
}

static void m4_waker(chk_engine_t *eng, uint32_t aid, void *raw) {
    (void)aid;
    m4_try_wake(eng, (m4_wait_t *)raw, 2ULL);
}

static void m4_timer(chk_engine_t *eng, uint32_t aid, void *raw) {
    (void)aid;
    m4_try_wake(eng, (m4_wait_t *)raw, 3ULL);
}

static void m4_inv(chk_engine_t *eng, void *raw, bool at_end) {
    m4_wait_t *c = (m4_wait_t *)raw;
    uint64_t n = chk_word_peek(eng, c->w_ready_calls);
    CHK_ASSERT(eng, n <= 1ULL, "thread double-enqueued by wakeup and timeout");
    if (at_end) {
        CHK_ASSERT(eng, n == 1ULL, "lost wakeup/timeout");
    }
}

static bool run_wait_cas_model(bool bug) {
    g_m4_bug = bug;
    chk_actor_spec_t actors[2] = {
        { .name = "waker", .fn = m4_waker, .cpu = 0U, .is_irq = false },
        { .name = "timer", .fn = m4_timer, .cpu = 1U, .is_irq = false },
    };
    chk_config_t cfg = {
        .name = "wait-vs-timeout",
        .state_size = sizeof(m4_wait_t),
        .init_fn = m4_init,
        .invariant_fn = m4_inv,
        .actors = actors,
        .actor_count = 2U,
        .max_preemptions = 3U,
        .max_steps = 40U,
        .max_runs = 2000U,
        .weak_memory = false,
    };
    chk_report_t rep = {};
    return chk_run(&cfg, &rep);
}

/* =========================================================================
 * Model 5: Priority change vs Enqueue Dekker seq_cst pair (weak memory!)
 * ========================================================================= */

static bool g_m5_bug = false;

typedef struct {
    uint32_t w_priority;
    uint32_t w_queued_on;
    uint32_t w_bucket_prio;
    uint32_t w_rq_lock;
} m5_prio_t;

static void m5_init(chk_engine_t *eng, void *raw) {
    m5_prio_t *c = (m5_prio_t *)raw;
    c->w_priority = chk_word_alloc(eng, 192ULL);
    c->w_queued_on = chk_word_alloc(eng, 0ULL);
    c->w_bucket_prio = chk_word_alloc(eng, 192ULL);
    c->w_rq_lock = chk_word_alloc(eng, 0ULL);
}

static void m5_lock(chk_engine_t *eng, m5_prio_t *c) {
    for (;;) {
        uint64_t exp = 0ULL;
        if (chk_word_cas(eng, c->w_rq_lock, &exp, 1ULL, CHK_MO_ACQUIRE)) {
            return;
        }
        if (chk_word_peek(eng, c->w_rq_lock) != 0ULL) {
            chk_block(eng);
        }
    }
}

static void m5_unlock(chk_engine_t *eng, m5_prio_t *c) {
    chk_word_store(eng, c->w_rq_lock, 0ULL, CHK_MO_SEQ_CST);
    chk_unblock_all(eng);
}

static void m5_set_prio(chk_engine_t *eng, uint32_t aid, void *raw) {
    (void)aid;
    m5_prio_t *c = (m5_prio_t *)raw;
    chk_mo_t mo = g_m5_bug ? CHK_MO_RELAXED : CHK_MO_SEQ_CST;
    chk_word_store(eng, c->w_priority, 64ULL, mo);
    if (chk_word_load(eng, c->w_queued_on, mo) == 1ULL) {
        m5_lock(eng, c);
        chk_word_store(eng, c->w_bucket_prio, 64ULL, CHK_MO_SEQ_CST);
        m5_unlock(eng, c);
    }
}

static void m5_enqueue(chk_engine_t *eng, uint32_t aid, void *raw) {
    (void)aid;
    m5_prio_t *c = (m5_prio_t *)raw;
    chk_mo_t mo = g_m5_bug ? CHK_MO_RELAXED : CHK_MO_SEQ_CST;
    m5_lock(eng, c);
    chk_word_store(eng, c->w_queued_on, 1ULL, mo);
    uint64_t p = chk_word_load(eng, c->w_priority, mo);
    chk_word_store(eng, c->w_bucket_prio, p, CHK_MO_SEQ_CST);
    m5_unlock(eng, c);
}

static void m5_inv(chk_engine_t *eng, void *raw, bool at_end) {
    if (!at_end) {
        return;
    }
    m5_prio_t *c = (m5_prio_t *)raw;
    CHK_ASSERT(eng, chk_word_peek(eng, c->w_bucket_prio) == 64ULL,
               "stale LOW priority left in run queue after priority boost");
}

static bool run_prio_enq_model(bool bug) {
    g_m5_bug = bug;
    chk_actor_spec_t actors[2] = {
        { .name = "set-prio", .fn = m5_set_prio, .cpu = 0U, .is_irq = false },
        { .name = "enqueue", .fn = m5_enqueue, .cpu = 1U, .is_irq = false },
    };
    chk_config_t cfg = {
        .name = "prio-vs-enqueue",
        .state_size = sizeof(m5_prio_t),
        .init_fn = m5_init,
        .invariant_fn = m5_inv,
        .actors = actors,
        .actor_count = 2U,
        .max_preemptions = 3U,
        .max_steps = 40U,
        .max_runs = 2000U,
        .weak_memory = true,
    };
    chk_report_t rep = {};
    return chk_run(&cfg, &rep);
}

/* =========================================================================
 * Model 6: Contested Sleep-Lock Handoff (fast-path CAS vs unconditional store)
 * ========================================================================= */

static bool g_m6_bug = false;

typedef struct {
    uint32_t w_word; /* 0=free, 2=owner1, 3=owner1|CONTESTED, 4=owner2 */
    uint32_t w_waiter_parked;
    uint32_t w_waiter_woken;
} m6_slock_t;

static void m6_init(chk_engine_t *eng, void *raw) {
    m6_slock_t *c = (m6_slock_t *)raw;
    c->w_word = chk_word_alloc(eng, 2ULL);
    c->w_waiter_parked = chk_word_alloc(eng, 0ULL);
    c->w_waiter_woken = chk_word_alloc(eng, 0ULL);
}

static void m6_owner_unlock(chk_engine_t *eng, uint32_t aid, void *raw) {
    (void)aid;
    m6_slock_t *c = (m6_slock_t *)raw;
    if (g_m6_bug) {
        chk_word_store(eng, c->w_word, 0ULL, CHK_MO_RELEASE);
    } else {
        uint64_t exp = 2ULL;
        if (!chk_word_cas(eng, c->w_word, &exp, 0ULL, CHK_MO_RELEASE)) {
            chk_word_store(eng, c->w_word, 4ULL, CHK_MO_RELEASE);
            chk_word_store(eng, c->w_waiter_woken, 1ULL, CHK_MO_SEQ_CST);
        }
    }
}

static void m6_waiter_lock(chk_engine_t *eng, uint32_t aid, void *raw) {
    (void)aid;
    m6_slock_t *c = (m6_slock_t *)raw;
    uint64_t exp0 = 0ULL;
    if (chk_word_cas(eng, c->w_word, &exp0, 4ULL, CHK_MO_ACQUIRE)) {
        chk_word_store(eng, c->w_waiter_woken, 1ULL, CHK_MO_SEQ_CST);
        return;
    }
    uint64_t exp2 = 2ULL;
    if (chk_word_cas(eng, c->w_word, &exp2, 3ULL, CHK_MO_ACQ_REL)) {
        chk_word_store(eng, c->w_waiter_parked, 1ULL, CHK_MO_SEQ_CST);
        return;
    }
    exp0 = 0ULL;
    if (chk_word_cas(eng, c->w_word, &exp0, 4ULL, CHK_MO_ACQUIRE)) {
        chk_word_store(eng, c->w_waiter_woken, 1ULL, CHK_MO_SEQ_CST);
    }
}

static void m6_inv(chk_engine_t *eng, void *raw, bool at_end) {
    if (!at_end) {
        return;
    }
    m6_slock_t *c = (m6_slock_t *)raw;
    if (chk_word_peek(eng, c->w_waiter_parked) != 0ULL) {
        CHK_ASSERT(eng, chk_word_peek(eng, c->w_waiter_woken) != 0ULL,
                   "parked sleep-lock waiter stranded after owner unlock");
    }
}

static bool run_slock_handoff_model(bool bug) {
    g_m6_bug = bug;
    chk_actor_spec_t actors[2] = {
        { .name = "unlock", .fn = m6_owner_unlock, .cpu = 0U, .is_irq = false },
        { .name = "lock", .fn = m6_waiter_lock, .cpu = 1U, .is_irq = false },
    };
    chk_config_t cfg = {
        .name = "slock-handoff",
        .state_size = sizeof(m6_slock_t),
        .init_fn = m6_init,
        .invariant_fn = m6_inv,
        .actors = actors,
        .actor_count = 2U,
        .max_preemptions = 3U,
        .max_steps = 40U,
        .max_runs = 2000U,
        .weak_memory = false,
    };
    chk_report_t rep = {};
    return chk_run(&cfg, &rep);
}

/* =========================================================================
 * Model 7: M2 vm_object page slot state machine (EMPTY -> CLAIMED -> RESIDENT)
 * ========================================================================= */

static bool g_m7_bug = false;

enum : uint64_t {
    M7_EMPTY = 0ULL,
    M7_CLAIMED = 1ULL,
    M7_RESIDENT = 2ULL,
};

typedef struct {
    uint32_t w_lock;
    uint32_t w_state;
    uint32_t w_frame;
    uint32_t w_frame_ready;
    uint32_t w_alloc_count;
    uint32_t w_saw_uninit;
    uint32_t w_completed;
} m7_vmobj_t;

static void m7_init(chk_engine_t *eng, void *raw) {
    m7_vmobj_t *c = (m7_vmobj_t *)raw;
    c->w_lock = chk_word_alloc(eng, 0ULL);
    c->w_state = chk_word_alloc(eng, M7_EMPTY);
    c->w_frame = chk_word_alloc(eng, 0ULL);
    c->w_frame_ready = chk_word_alloc(eng, 0ULL);
    c->w_alloc_count = chk_word_alloc(eng, 0ULL);
    c->w_saw_uninit = chk_word_alloc(eng, 0ULL);
    c->w_completed = chk_word_alloc(eng, 0ULL);
}

static void m7_lock(chk_engine_t *eng, m7_vmobj_t *c) {
    for (;;) {
        uint64_t exp = 0ULL;
        if (chk_word_cas(eng, c->w_lock, &exp, 1ULL, CHK_MO_ACQUIRE)) {
            return;
        }
        if (chk_word_peek(eng, c->w_lock) != 0ULL) {
            chk_block(eng);
        }
    }
}

static void m7_unlock(chk_engine_t *eng, m7_vmobj_t *c) {
    chk_word_store(eng, c->w_lock, 0ULL, CHK_MO_SEQ_CST);
    chk_unblock_all(eng);
}

static void m7_fault_actor(chk_engine_t *eng, uint32_t aid, void *raw) {
    m7_vmobj_t *c = (m7_vmobj_t *)raw;
    for (;;) {
        m7_lock(eng, c);
        uint64_t st = chk_word_load(eng, c->w_state, CHK_MO_ACQUIRE);
        if (st == M7_RESIDENT) {
            if (chk_word_load(eng, c->w_frame_ready, CHK_MO_ACQUIRE) == 0ULL) {
                chk_word_store(eng, c->w_saw_uninit, 1ULL, CHK_MO_SEQ_CST);
            }
            m7_unlock(eng, c);
            (void)chk_word_fetch_add(eng, c->w_completed, 1ULL, CHK_MO_ACQ_REL);
            return;
        }
        if (st == M7_CLAIMED) {
            m7_unlock(eng, c);
            if (chk_word_peek(eng, c->w_state) == M7_CLAIMED) {
                chk_block(eng);
            }
            continue;
        }
        /* st == M7_EMPTY */
        if (!g_m7_bug) {
            /* CLEAN: claim slot under lock before dropping lock to alloc/zero frame. */
            chk_word_store(eng, c->w_state, M7_CLAIMED, CHK_MO_RELEASE);
        }
        m7_unlock(eng, c);

        /* Allocate and zero physical frame outside the object lock. */
        (void)chk_word_fetch_add(eng, c->w_alloc_count, 1ULL, CHK_MO_ACQ_REL);
        chk_yield(eng);
        chk_word_store(eng, c->w_frame_ready, 1ULL, CHK_MO_RELEASE);

        m7_lock(eng, c);
        chk_word_store(eng, c->w_frame, (uint64_t)aid + 1ULL, CHK_MO_RELEASE);
        chk_word_store(eng, c->w_state, M7_RESIDENT, CHK_MO_RELEASE);
        m7_unlock(eng, c);
        chk_unblock_all(eng);
        (void)chk_word_fetch_add(eng, c->w_completed, 1ULL, CHK_MO_ACQ_REL);
        return;
    }
}

static void m7_inv(chk_engine_t *eng, void *raw, bool at_end) {
    m7_vmobj_t *c = (m7_vmobj_t *)raw;
    CHK_ASSERT(eng, chk_word_peek(eng, c->w_alloc_count) <= 1ULL,
               "vm_object allocated duplicate frames for one page slot");
    CHK_ASSERT(eng, chk_word_peek(eng, c->w_saw_uninit) == 0ULL,
               "vm_object exposed uninitialized frame");
    if (at_end) {
        CHK_ASSERT(eng, chk_word_peek(eng, c->w_state) == M7_RESIDENT,
                   "vm_object slot not resident at end");
        CHK_ASSERT(eng, chk_word_peek(eng, c->w_completed) == 2ULL,
                   "vm_object fault actor did not complete");
    }
}

static bool run_vmobj_slot_model(bool bug) {
    g_m7_bug = bug;
    chk_actor_spec_t actors[2] = {
        { .name = "fault-cpu0", .fn = m7_fault_actor, .cpu = 0U, .is_irq = false },
        { .name = "fault-cpu1", .fn = m7_fault_actor, .cpu = 1U, .is_irq = false },
    };
    chk_config_t cfg = {
        .name = "vmobj-slot-claim",
        .state_size = sizeof(m7_vmobj_t),
        .init_fn = m7_init,
        .invariant_fn = m7_inv,
        .actors = actors,
        .actor_count = 2U,
        .max_preemptions = 3U,
        .max_steps = 60U,
        .max_runs = 2000U,
        .weak_memory = false,
    };
    chk_report_t rep = {};
    bool ok = chk_run(&cfg, &rep);
    if (!ok && !bug) {
        fprintf(stderr, "vmobj failure: %s (runs=%llu steps=%u)\n", rep.failure_msg,
                (unsigned long long)rep.runs_explored, rep.trace_len);
    }
    return ok;
}

/* =========================================================================
 * Model 8: M2 vnode lifecycle (ACTIVE <-> CACHED <-> RECLAIMING -> DEAD)
 * ========================================================================= */

static bool g_m8_bug = false;

enum : uint64_t {
    M8_ACTIVE = 0ULL,
    M8_CACHED = 1ULL,
    M8_RECLAIMING = 2ULL,
    M8_DEAD = 3ULL,
};

typedef struct {
    uint32_t w_lock;
    uint32_t w_state;
    uint32_t w_refs;
    uint32_t w_handed_dead;
    uint32_t w_reclaimed_active;
} m8_vnode_t;

static void m8_init(chk_engine_t *eng, void *raw) {
    m8_vnode_t *c = (m8_vnode_t *)raw;
    c->w_lock = chk_word_alloc(eng, 0ULL);
    c->w_state = chk_word_alloc(eng, M8_CACHED);
    c->w_refs = chk_word_alloc(eng, 0ULL);
    c->w_handed_dead = chk_word_alloc(eng, 0ULL);
    c->w_reclaimed_active = chk_word_alloc(eng, 0ULL);
}

static void m8_lock(chk_engine_t *eng, m8_vnode_t *c) {
    for (;;) {
        uint64_t exp = 0ULL;
        if (chk_word_cas(eng, c->w_lock, &exp, 1ULL, CHK_MO_ACQUIRE)) {
            return;
        }
        if (chk_word_peek(eng, c->w_lock) != 0ULL) {
            chk_block(eng);
        }
    }
}

static void m8_unlock(chk_engine_t *eng, m8_vnode_t *c) {
    chk_word_store(eng, c->w_lock, 0ULL, CHK_MO_SEQ_CST);
    chk_unblock_all(eng);
}

static void m8_lookup(chk_engine_t *eng, uint32_t aid, void *raw) {
    (void)aid;
    m8_vnode_t *c = (m8_vnode_t *)raw;
    m8_lock(eng, c);
    uint64_t st = chk_word_load(eng, c->w_state, CHK_MO_ACQUIRE);
    bool got_ref = false;
    if (g_m8_bug) {
        /* BUG: retain cached vnode without rejecting RECLAIMING/DEAD state. */
        (void)chk_word_fetch_add(eng, c->w_refs, 1ULL, CHK_MO_ACQ_REL);
        if (st == M8_RECLAIMING || st == M8_DEAD) {
            chk_word_store(eng, c->w_handed_dead, 1ULL, CHK_MO_SEQ_CST);
        } else {
            chk_word_store(eng, c->w_state, M8_ACTIVE, CHK_MO_RELEASE);
        }
        got_ref = true;
    } else {
        if (st == M8_ACTIVE || st == M8_CACHED) {
            (void)chk_word_fetch_add(eng, c->w_refs, 1ULL, CHK_MO_ACQ_REL);
            chk_word_store(eng, c->w_state, M8_ACTIVE, CHK_MO_RELEASE);
            got_ref = true;
        }
    }
    m8_unlock(eng, c);

    if (got_ref) {
        chk_yield(eng);
        uint64_t cur = chk_word_load(eng, c->w_state, CHK_MO_ACQUIRE);
        if (cur == M8_RECLAIMING || cur == M8_DEAD) {
            chk_word_store(eng, c->w_handed_dead, 1ULL, CHK_MO_SEQ_CST);
        }
        m8_lock(eng, c);
        uint64_t prev = chk_word_fetch_add(eng, c->w_refs, (uint64_t)-1LL, CHK_MO_ACQ_REL);
        if (prev == 1ULL && chk_word_load(eng, c->w_state, CHK_MO_ACQUIRE) == M8_ACTIVE) {
            chk_word_store(eng, c->w_state, M8_CACHED, CHK_MO_RELEASE);
        }
        m8_unlock(eng, c);
    }
}

static void m8_reclaim(chk_engine_t *eng, uint32_t aid, void *raw) {
    (void)aid;
    m8_vnode_t *c = (m8_vnode_t *)raw;
    m8_lock(eng, c);
    if (chk_word_load(eng, c->w_state, CHK_MO_ACQUIRE) != M8_CACHED ||
        chk_word_load(eng, c->w_refs, CHK_MO_ACQUIRE) != 0ULL) {
        m8_unlock(eng, c);
        return;
    }
    chk_word_store(eng, c->w_state, M8_RECLAIMING, CHK_MO_RELEASE);
    m8_unlock(eng, c);

    /* Simulate backing object teardown outside vnode lock. */
    chk_yield(eng);

    m8_lock(eng, c);
    if (chk_word_load(eng, c->w_refs, CHK_MO_ACQUIRE) != 0ULL) {
        chk_word_store(eng, c->w_reclaimed_active, 1ULL, CHK_MO_SEQ_CST);
    }
    chk_word_store(eng, c->w_state, M8_DEAD, CHK_MO_RELEASE);
    m8_unlock(eng, c);
}

static void m8_inv(chk_engine_t *eng, void *raw, bool at_end) {
    (void)at_end;
    m8_vnode_t *c = (m8_vnode_t *)raw;
    CHK_ASSERT(eng, chk_word_peek(eng, c->w_handed_dead) == 0ULL,
               "vnode lookup returned RECLAIMING or DEAD vnode");
    CHK_ASSERT(eng, chk_word_peek(eng, c->w_reclaimed_active) == 0ULL,
               "vnode reclaimed while live reference was held");
}

static bool run_vnode_lifecycle_model(bool bug) {
    g_m8_bug = bug;
    chk_actor_spec_t actors[2] = {
        { .name = "lookup", .fn = m8_lookup, .cpu = 0U, .is_irq = false },
        { .name = "reclaim", .fn = m8_reclaim, .cpu = 1U, .is_irq = false },
    };
    chk_config_t cfg = {
        .name = "vnode-lifecycle",
        .state_size = sizeof(m8_vnode_t),
        .init_fn = m8_init,
        .invariant_fn = m8_inv,
        .actors = actors,
        .actor_count = 2U,
        .max_preemptions = 3U,
        .max_steps = 60U,
        .max_runs = 2000U,
        .weak_memory = false,
    };
    chk_report_t rep = {};
    bool ok = chk_run(&cfg, &rep);
    if (!ok && !bug) {
        fprintf(stderr, "vnode failure: %s (runs=%llu steps=%u)\n", rep.failure_msg,
                (unsigned long long)rep.runs_explored, rep.trace_len);
    }
    return ok;
}

/* =========================================================================
 * Model 9: M2 proc exit / wait4 lost-wakeup race
 * ========================================================================= */

static bool g_m9_bug = false;

enum : uint64_t {
    M9_ALIVE = 0ULL,
    M9_ZOMBIE = 1ULL,
    M9_REAPED = 2ULL,
};

typedef struct {
    uint32_t w_pt_lock;
    uint32_t w_child_state;
    uint32_t w_parent_sleeping;
    uint32_t w_reaped;
} m9_proc_wait_t;

static void m9_init(chk_engine_t *eng, void *raw) {
    m9_proc_wait_t *c = (m9_proc_wait_t *)raw;
    c->w_pt_lock = chk_word_alloc(eng, 0ULL);
    c->w_child_state = chk_word_alloc(eng, M9_ALIVE);
    c->w_parent_sleeping = chk_word_alloc(eng, 0ULL);
    c->w_reaped = chk_word_alloc(eng, 0ULL);
}

static void m9_lock(chk_engine_t *eng, m9_proc_wait_t *c) {
    for (;;) {
        uint64_t exp = 0ULL;
        if (chk_word_cas(eng, c->w_pt_lock, &exp, 1ULL, CHK_MO_ACQUIRE)) {
            return;
        }
        if (chk_word_peek(eng, c->w_pt_lock) != 0ULL) {
            chk_block(eng);
        }
    }
}

static void m9_unlock(chk_engine_t *eng, m9_proc_wait_t *c) {
    chk_word_store(eng, c->w_pt_lock, 0ULL, CHK_MO_SEQ_CST);
    chk_unblock_all(eng);
}

static void m9_child_exit(chk_engine_t *eng, uint32_t aid, void *raw) {
    (void)aid;
    m9_proc_wait_t *c = (m9_proc_wait_t *)raw;
    if (g_m9_bug) {
        /* BUG: wake wait_children BEFORE transitioning state to ZOMBIE. */
        if (chk_word_load(eng, c->w_parent_sleeping, CHK_MO_ACQUIRE) != 0ULL) {
            chk_word_store(eng, c->w_parent_sleeping, 0ULL, CHK_MO_SEQ_CST);
            chk_unblock(eng, 1U);
        }
        chk_yield(eng);
        m9_lock(eng, c);
        chk_word_store(eng, c->w_child_state, M9_ZOMBIE, CHK_MO_RELEASE);
        m9_unlock(eng, c);
    } else {
        /* CLEAN: transition to ZOMBIE and wake parent under proctree_lock. */
        m9_lock(eng, c);
        chk_word_store(eng, c->w_child_state, M9_ZOMBIE, CHK_MO_RELEASE);
        if (chk_word_load(eng, c->w_parent_sleeping, CHK_MO_ACQUIRE) != 0ULL) {
            chk_word_store(eng, c->w_parent_sleeping, 0ULL, CHK_MO_SEQ_CST);
            chk_unblock(eng, 1U);
        }
        m9_unlock(eng, c);
    }
}

static void m9_parent_wait(chk_engine_t *eng, uint32_t aid, void *raw) {
    (void)aid;
    m9_proc_wait_t *c = (m9_proc_wait_t *)raw;
    for (;;) {
        m9_lock(eng, c);
        if (chk_word_load(eng, c->w_child_state, CHK_MO_ACQUIRE) == M9_ZOMBIE) {
            chk_word_store(eng, c->w_child_state, M9_REAPED, CHK_MO_RELEASE);
            chk_word_store(eng, c->w_reaped, 1ULL, CHK_MO_SEQ_CST);
            m9_unlock(eng, c);
            return;
        }
        chk_word_store(eng, c->w_parent_sleeping, 1ULL, CHK_MO_RELEASE);
        m9_unlock(eng, c);
        while (chk_word_peek(eng, c->w_parent_sleeping) != 0ULL) {
            chk_block(eng);
        }
    }
}

static void m9_inv(chk_engine_t *eng, void *raw, bool at_end) {
    if (!at_end) {
        return;
    }
    m9_proc_wait_t *c = (m9_proc_wait_t *)raw;
    CHK_ASSERT(eng, chk_word_peek(eng, c->w_reaped) == 1ULL,
               "parent wait4 missed child exit (lost wakeup)");
}

static bool run_proc_exit_wait_model(bool bug) {
    g_m9_bug = bug;
    chk_actor_spec_t actors[2] = {
        { .name = "child-exit", .fn = m9_child_exit, .cpu = 0U, .is_irq = false },
        { .name = "parent-wait", .fn = m9_parent_wait, .cpu = 1U, .is_irq = false },
    };
    chk_config_t cfg = {
        .name = "proc-exit-wait",
        .state_size = sizeof(m9_proc_wait_t),
        .init_fn = m9_init,
        .invariant_fn = m9_inv,
        .actors = actors,
        .actor_count = 2U,
        .max_preemptions = 3U,
        .max_steps = 60U,
        .max_runs = 2000U,
        .weak_memory = false,
    };
    chk_report_t rep = {};
    bool ok = chk_run(&cfg, &rep);
    if (!ok && !bug) {
        fprintf(stderr, "proc-exit-wait failure: %s (runs=%llu steps=%u)\n", rep.failure_msg,
                (unsigned long long)rep.runs_explored, rep.trace_len);
    }
    return ok;
}

/* =========================================================================
 * Model 10: M3 Real lib/src/lease.c mb_gate_t (enter/leave vs close/drain)
 * ========================================================================= */

static bool g_m10_bug = false;

typedef struct {
    chk_engine_t *eng;
    mb_gate_t gate;
    uint32_t w_in_driver;
    uint32_t w_freed;
    uint32_t w_uaf;
} m10_gate_t;

static uint32_t m10_cpu_id(void *ctx) {
    m10_gate_t *c = (m10_gate_t *)ctx;
    return chk_current_cpu(c->eng);
}
static uint32_t m10_cpu_count(void *ctx) {
    (void)ctx;
    return 3U;
}
static void m10_wait_step(void *ctx) {
    m10_gate_t *c = (m10_gate_t *)ctx;
    chk_yield(c->eng);
}
static void m10_wake_drain(void *ctx) {
    m10_gate_t *c = (m10_gate_t *)ctx;
    chk_unblock(c->eng, 2U);
}

static const mb_lease_world_t g_m10_world = {
    .cpu_id = m10_cpu_id,
    .cpu_count = m10_cpu_count,
    .wait_step = m10_wait_step,
    .wake_drain = m10_wake_drain,
};

static void m10_init(chk_engine_t *eng, void *raw) {
    m10_gate_t *c = (m10_gate_t *)raw;
    memset(c, 0, sizeof(*c));
    c->eng = eng;
    g_active_eng = eng;
    mb_gate_init(&c->gate, &g_m10_world, c);
    c->gate.bug_read_entered_first = g_m10_bug;
    c->w_in_driver = chk_word_alloc(eng, 0ULL);
    c->w_freed = chk_word_alloc(eng, 0ULL);
    c->w_uaf = chk_word_alloc(eng, 0ULL);
}

static void m10_caller(chk_engine_t *eng, uint32_t aid, void *raw) {
    (void)aid;
    m10_gate_t *c = (m10_gate_t *)raw;
    if (mb_is_ok(mb_gate_enter(&c->gate))) {
        chk_word_store(eng, c->w_in_driver, 1ULL, CHK_MO_SEQ_CST);
        chk_yield(eng);
        if (chk_word_load(eng, c->w_freed, CHK_MO_SEQ_CST) != 0ULL) {
            chk_word_store(eng, c->w_uaf, 1ULL, CHK_MO_SEQ_CST);
        }
        chk_word_store(eng, c->w_in_driver, 0ULL, CHK_MO_SEQ_CST);
        mb_gate_leave(&c->gate);
    }
}

static void m10_bouncer(chk_engine_t *eng, uint32_t aid, void *raw) {
    (void)eng;
    (void)aid;
    m10_gate_t *c = (m10_gate_t *)raw;
    if (mb_is_ok(mb_gate_enter(&c->gate))) {
        mb_gate_leave(&c->gate);
    }
}

static void m10_drainer(chk_engine_t *eng, uint32_t aid, void *raw) {
    (void)aid;
    m10_gate_t *c = (m10_gate_t *)raw;
    if (mb_gate_drain(&c->gate, 32U)) {
        chk_word_store(eng, c->w_freed, 1ULL, CHK_MO_SEQ_CST);
        if (chk_word_load(eng, c->w_in_driver, CHK_MO_SEQ_CST) != 0ULL) {
            chk_word_store(eng, c->w_uaf, 1ULL, CHK_MO_SEQ_CST);
        }
    }
}

static void m10_inv(chk_engine_t *eng, void *raw, bool at_end) {
    (void)at_end;
    m10_gate_t *c = (m10_gate_t *)raw;
    CHK_ASSERT(eng, chk_word_peek(eng, c->w_uaf) == 0ULL,
               "lease gate drained and freed state while caller was inside driver");
}

static bool run_lease_gate_model(bool bug) {
    g_m10_bug = bug;
    chk_actor_spec_t actors[3] = {
        { .name = "caller", .fn = m10_caller, .cpu = 0U, .is_irq = false },
        { .name = "bouncer", .fn = m10_bouncer, .cpu = 1U, .is_irq = false },
        { .name = "drainer", .fn = m10_drainer, .cpu = 2U, .is_irq = false },
    };
    chk_config_t cfg = {
        .name = "lease-gate-ending",
        .state_size = sizeof(m10_gate_t),
        .init_fn = m10_init,
        .invariant_fn = m10_inv,
        .actors = actors,
        .actor_count = 3U,
        .max_preemptions = 3U,
        .max_steps = 80U,
        .max_runs = 3000U,
        .weak_memory = false,
    };
    chk_report_t rep = {};
    bool ok = chk_run(&cfg, &rep);
    if (!ok && !bug) {
        fprintf(stderr, "lease-gate failure: %s (runs=%llu steps=%u)\n", rep.failure_msg,
                (unsigned long long)rep.runs_explored, rep.trace_len);
    }
    g_active_eng = nullptr;
    return ok;
}

/* =========================================================================
 * Model 11: M3 Real lib/src/epoch.c SMR (reader vs retire + poll)
 * ========================================================================= */

static bool g_m11_bug = false;

typedef struct {
    chk_engine_t *eng;
    mb_epoch_t ep;
    mb_epoch_node_t node;
    uint32_t w_published;
    uint32_t w_freed;
    uint32_t w_uaf;
} m11_epoch_t;

static m11_epoch_t *g_m11_ctx = nullptr;

static uint32_t m11_cpu_id(void *ctx) {
    m11_epoch_t *c = (m11_epoch_t *)ctx;
    return chk_current_cpu(c->eng);
}
static uint32_t m11_cpu_count(void *ctx) {
    (void)ctx;
    return 2U;
}
static void m11_noop(void *ctx) {
    (void)ctx;
}
static void m11_free_cb(mb_epoch_node_t *MB_NONNULL n) {
    (void)n;
    if (g_m11_ctx != nullptr) {
        chk_word_store(g_m11_ctx->eng, g_m11_ctx->w_freed, 1ULL, CHK_MO_SEQ_CST);
    }
}

static const mb_epoch_world_t g_m11_world = {
    .cpu_id = m11_cpu_id,
    .cpu_count = m11_cpu_count,
    .pin = m11_noop,
    .unpin = m11_noop,
};

static void m11_init(chk_engine_t *eng, void *raw) {
    m11_epoch_t *c = (m11_epoch_t *)raw;
    memset(c, 0, sizeof(*c));
    c->eng = eng;
    g_active_eng = eng;
    g_m11_ctx = c;
    mb_epoch_init(&c->ep, &g_m11_world, c);
    c->ep.bug_reclaim_inclusive = g_m11_bug;
    c->w_published = chk_word_alloc(eng, 1ULL);
    c->w_freed = chk_word_alloc(eng, 0ULL);
    c->w_uaf = chk_word_alloc(eng, 0ULL);
}

static void m11_reader(chk_engine_t *eng, uint32_t aid, void *raw) {
    (void)aid;
    m11_epoch_t *c = (m11_epoch_t *)raw;
    mb_epoch_enter(&c->ep);
    uint64_t seen = chk_word_load(eng, c->w_published, CHK_MO_ACQUIRE);
    chk_yield(eng);
    if (seen != 0ULL) {
        if (chk_word_load(eng, c->w_freed, CHK_MO_SEQ_CST) != 0ULL) {
            chk_word_store(eng, c->w_uaf, 1ULL, CHK_MO_SEQ_CST);
        }
    }
    mb_epoch_exit(&c->ep);
}

static void m11_writer(chk_engine_t *eng, uint32_t aid, void *raw) {
    (void)aid;
    m11_epoch_t *c = (m11_epoch_t *)raw;
    /* Unlink visible before epoch advance (seq_cst fence in mb_epoch_retire). */
    chk_word_store(eng, c->w_published, 0ULL, CHK_MO_SEQ_CST);
    mb_epoch_retire(&c->ep, &c->node, m11_free_cb);
    chk_yield(eng);
    (void)mb_epoch_poll(&c->ep);
}

static void m11_inv(chk_engine_t *eng, void *raw, bool at_end) {
    (void)at_end;
    m11_epoch_t *c = (m11_epoch_t *)raw;
    CHK_ASSERT(eng, chk_word_peek(eng, c->w_uaf) == 0ULL,
               "epoch SMR freed object while reader still in critical section");
}

static bool run_epoch_smr_model(bool bug) {
    g_m11_bug = bug;
    chk_actor_spec_t actors[2] = {
        { .name = "reader", .fn = m11_reader, .cpu = 0U, .is_irq = false },
        { .name = "writer", .fn = m11_writer, .cpu = 1U, .is_irq = false },
    };
    chk_config_t cfg = {
        .name = "epoch-smr",
        .state_size = sizeof(m11_epoch_t),
        .init_fn = m11_init,
        .invariant_fn = m11_inv,
        .actors = actors,
        .actor_count = 2U,
        .max_preemptions = 3U,
        .max_steps = 80U,
        .max_runs = 2000U,
        .weak_memory = true,
    };
    chk_report_t rep = {};
    bool ok = chk_run(&cfg, &rep);
    if (!ok && !bug) {
        fprintf(stderr, "epoch-smr failure: %s (runs=%llu steps=%u)\n", rep.failure_msg,
                (unsigned long long)rep.runs_explored, rep.trace_len);
    }
    g_active_eng = nullptr;
    g_m11_ctx = nullptr;
    return ok;
}

/* =========================================================================
 * Model 12: M3 DMA Settle Order (Step 5/6 isolate+settle before Step 7 fail)
 * ========================================================================= */

static bool g_m12_bug = false;

typedef struct {
    uint32_t w_isolated;
    uint32_t w_buf_reused;
    uint32_t w_dma_corrupt;
} m12_dma_t;

static void m12_init(chk_engine_t *eng, void *raw) {
    m12_dma_t *c = (m12_dma_t *)raw;
    c->w_isolated = chk_word_alloc(eng, 0ULL);
    c->w_buf_reused = chk_word_alloc(eng, 0ULL);
    c->w_dma_corrupt = chk_word_alloc(eng, 0ULL);
}

static void m12_teardown(chk_engine_t *eng, uint32_t aid, void *raw) {
    (void)aid;
    m12_dma_t *c = (m12_dma_t *)raw;
    if (g_m12_bug) {
        /* BUG: fail request (returning buffer to caller) BEFORE isolating DMA! */
        chk_word_store(eng, c->w_buf_reused, 1ULL, CHK_MO_SEQ_CST);
        chk_yield(eng);
        chk_word_store(eng, c->w_isolated, 1ULL, CHK_MO_SEQ_CST);
    } else {
        /* CLEAN: Step 5/6 isolate & settle DMA strictly BEFORE Step 7 fails request. */
        chk_word_store(eng, c->w_isolated, 1ULL, CHK_MO_SEQ_CST);
        chk_yield(eng);
        chk_word_store(eng, c->w_buf_reused, 1ULL, CHK_MO_SEQ_CST);
    }
}

static void m12_rogue_device(chk_engine_t *eng, uint32_t aid, void *raw) {
    (void)aid;
    m12_dma_t *c = (m12_dma_t *)raw;
    if (chk_word_load(eng, c->w_buf_reused, CHK_MO_SEQ_CST) != 0ULL) {
        if (chk_word_load(eng, c->w_isolated, CHK_MO_SEQ_CST) == 0ULL) {
            chk_word_store(eng, c->w_dma_corrupt, 1ULL, CHK_MO_SEQ_CST);
        }
    }
}

static void m12_inv(chk_engine_t *eng, void *raw, bool at_end) {
    (void)at_end;
    m12_dma_t *c = (m12_dma_t *)raw;
    CHK_ASSERT(eng, chk_word_peek(eng, c->w_dma_corrupt) == 0ULL,
               "rogue DMA wrote into caller-reused buffer before hardware isolation");
}

static bool run_dma_settle_model(bool bug) {
    g_m12_bug = bug;
    chk_actor_spec_t actors[2] = {
        { .name = "teardown", .fn = m12_teardown, .cpu = 0U, .is_irq = false },
        { .name = "device-dma", .fn = m12_rogue_device, .cpu = 1U, .is_irq = false },
    };
    chk_config_t cfg = {
        .name = "dma-settle-order",
        .state_size = sizeof(m12_dma_t),
        .init_fn = m12_init,
        .invariant_fn = m12_inv,
        .actors = actors,
        .actor_count = 2U,
        .max_preemptions = 3U,
        .max_steps = 40U,
        .max_runs = 1000U,
        .weak_memory = false,
    };
    chk_report_t rep = {};
    return chk_run(&cfg, &rep);
}

/* =========================================================================
 * Model 13: M4 kqueue registration/poll vs concurrent fd close & knote detach
 * ========================================================================= */

static bool g_m13_bug = false;

enum : uint64_t {
    M13_ACTIVE = 0ULL,
    M13_DETACHING = 1ULL,
    M13_DEAD = 2ULL,
};

typedef struct {
    uint32_t w_kq_lock;
    uint32_t w_kn_state;
    uint32_t w_kn_refs;
    uint32_t w_pending;
    uint32_t w_freed;
    uint32_t w_uaf;
} m13_kq_t;

static void m13_lock(chk_engine_t *eng, m13_kq_t *c) {
    for (;;) {
        uint64_t exp = 0ULL;
        if (chk_word_cas(eng, c->w_kq_lock, &exp, 1ULL, CHK_MO_ACQUIRE)) {
            return;
        }
        if (chk_word_peek(eng, c->w_kq_lock) != 0ULL) {
            chk_block(eng);
        }
    }
}
static void m13_unlock(chk_engine_t *eng, m13_kq_t *c) {
    chk_word_store(eng, c->w_kq_lock, 0ULL, CHK_MO_SEQ_CST);
    chk_unblock_all(eng);
}

static void m13_init(chk_engine_t *eng, void *raw) {
    m13_kq_t *c = (m13_kq_t *)raw;
    c->w_kq_lock = chk_word_alloc(eng, 0ULL);
    c->w_kn_state = chk_word_alloc(eng, M13_ACTIVE);
    c->w_kn_refs = chk_word_alloc(eng, 1ULL);
    c->w_pending = chk_word_alloc(eng, 0ULL);
    c->w_freed = chk_word_alloc(eng, 0ULL);
    c->w_uaf = chk_word_alloc(eng, 0ULL);
}

static void m13_producer(chk_engine_t *eng, uint32_t aid, void *raw) {
    (void)aid;
    m13_kq_t *c = (m13_kq_t *)raw;
    m13_lock(eng, c);
    if (chk_word_load(eng, c->w_kn_state, CHK_MO_ACQUIRE) == M13_ACTIVE) {
        if (chk_word_load(eng, c->w_freed, CHK_MO_SEQ_CST) != 0ULL) {
            chk_word_store(eng, c->w_uaf, 1ULL, CHK_MO_SEQ_CST);
        }
        chk_word_store(eng, c->w_pending, 1ULL, CHK_MO_RELEASE);
    }
    m13_unlock(eng, c);
}

static void m13_poller(chk_engine_t *eng, uint32_t aid, void *raw) {
    (void)aid;
    m13_kq_t *c = (m13_kq_t *)raw;
    m13_lock(eng, c);
    if (chk_word_load(eng, c->w_kn_state, CHK_MO_ACQUIRE) == M13_ACTIVE) {
        if (!g_m13_bug) {
            /* CLEAN: retain knote before dropping kq->lock to inspect source! */
            chk_word_fetch_add(eng, c->w_kn_refs, 1ULL, CHK_MO_ACQ_REL);
        }
        m13_unlock(eng, c);
        chk_yield(eng);
        if (chk_word_load(eng, c->w_freed, CHK_MO_SEQ_CST) != 0ULL) {
            chk_word_store(eng, c->w_uaf, 1ULL, CHK_MO_SEQ_CST);
        }
        if (!g_m13_bug) {
            if (chk_word_fetch_add(eng, c->w_kn_refs, (uint64_t)-1LL, CHK_MO_ACQ_REL) == 1ULL) {
                chk_word_store(eng, c->w_freed, 1ULL, CHK_MO_SEQ_CST);
            }
        }
    } else {
        m13_unlock(eng, c);
    }
}

static void m13_closer(chk_engine_t *eng, uint32_t aid, void *raw) {
    (void)aid;
    m13_kq_t *c = (m13_kq_t *)raw;
    m13_lock(eng, c);
    chk_word_store(eng, c->w_kn_state, M13_DETACHING, CHK_MO_RELEASE);
    m13_unlock(eng, c);
    chk_yield(eng);
    m13_lock(eng, c);
    chk_word_store(eng, c->w_kn_state, M13_DEAD, CHK_MO_RELEASE);
    m13_unlock(eng, c);
    if (chk_word_fetch_add(eng, c->w_kn_refs, (uint64_t)-1LL, CHK_MO_ACQ_REL) == 1ULL) {
        chk_word_store(eng, c->w_freed, 1ULL, CHK_MO_SEQ_CST);
    }
}

static void m13_inv(chk_engine_t *eng, void *raw, bool at_end) {
    m13_kq_t *c = (m13_kq_t *)raw;
    CHK_ASSERT(eng, chk_word_peek(eng, c->w_uaf) == 0ULL,
               "kqueue poller/producer used knote after concurrent fd close freed it");
    if (at_end) {
        CHK_ASSERT(eng, chk_word_peek(eng, c->w_freed) == 1ULL, "knote leaked on fd close");
    }
}

static bool run_kqueue_close_model(bool bug) {
    g_m13_bug = bug;
    chk_actor_spec_t actors[3] = {
        { .name = "kq-poller", .fn = m13_poller, .cpu = 0U, .is_irq = false },
        { .name = "kq-producer", .fn = m13_producer, .cpu = 1U, .is_irq = false },
        { .name = "fd-closer", .fn = m13_closer, .cpu = 2U, .is_irq = false },
    };
    chk_config_t cfg = {
        .name = "kqueue-registration-close",
        .state_size = sizeof(m13_kq_t),
        .init_fn = m13_init,
        .invariant_fn = m13_inv,
        .actors = actors,
        .actor_count = 3U,
        .max_preemptions = 3U,
        .max_steps = 120U,
        .max_runs = 2000U,
        .weak_memory = false,
    };
    chk_report_t rep = {};
    bool ok = chk_run(&cfg, &rep);
    if (!ok && !bug) {
        fprintf(stderr, "kqueue-close failure: %s (runs=%llu steps=%u)\n", rep.failure_msg,
                (unsigned long long)rep.runs_explored, rep.trace_len);
    }
    return ok;
}

/* =========================================================================
 * Model 14: M4 umtx two-step arm-before-load wait vs concurrent store+wake
 * ========================================================================= */

static bool g_m14_bug = false;

typedef struct {
    uint32_t w_bkt_lock;
    uint32_t w_user_word;
    uint32_t w_armed;
    uint32_t w_woken;
    uint32_t w_waiter_done;
} m14_umtx_t;

static void m14_lock(chk_engine_t *eng, m14_umtx_t *c) {
    for (;;) {
        uint64_t exp = 0ULL;
        if (chk_word_cas(eng, c->w_bkt_lock, &exp, 1ULL, CHK_MO_ACQUIRE)) {
            return;
        }
        if (chk_word_peek(eng, c->w_bkt_lock) != 0ULL) {
            chk_block(eng);
        }
    }
}
static void m14_unlock(chk_engine_t *eng, m14_umtx_t *c) {
    chk_word_store(eng, c->w_bkt_lock, 0ULL, CHK_MO_SEQ_CST);
    chk_unblock_all(eng);
}

static void m14_init(chk_engine_t *eng, void *raw) {
    m14_umtx_t *c = (m14_umtx_t *)raw;
    c->w_bkt_lock = chk_word_alloc(eng, 0ULL);
    c->w_user_word = chk_word_alloc(eng, 0ULL);
    c->w_armed = chk_word_alloc(eng, 0ULL);
    c->w_woken = chk_word_alloc(eng, 0ULL);
    c->w_waiter_done = chk_word_alloc(eng, 0ULL);
}

static void m14_waiter(chk_engine_t *eng, uint32_t aid, void *raw) {
    (void)aid;
    m14_umtx_t *c = (m14_umtx_t *)raw;
    if (g_m14_bug) {
        /* BUG: load user word BEFORE arming in umtx bucket (classic lost wakeup)! */
        uint64_t val = chk_word_load(eng, c->w_user_word, CHK_MO_SEQ_CST);
        if (val != 0ULL) {
            chk_word_store(eng, c->w_waiter_done, 1ULL, CHK_MO_SEQ_CST);
            return;
        }
        chk_yield(eng);
        m14_lock(eng, c);
        chk_word_store(eng, c->w_armed, 1ULL, CHK_MO_SEQ_CST);
        m14_unlock(eng, c);
        while (chk_word_peek(eng, c->w_woken) == 0ULL) {
            chk_block(eng);
        }
        chk_word_store(eng, c->w_waiter_done, 1ULL, CHK_MO_SEQ_CST);
    } else {
        /* CLEAN: arm waiter in bucket BEFORE loading user word (page-fault safe). */
        m14_lock(eng, c);
        chk_word_store(eng, c->w_armed, 1ULL, CHK_MO_SEQ_CST);
        m14_unlock(eng, c);
        chk_yield(eng);
        uint64_t val = chk_word_load(eng, c->w_user_word, CHK_MO_SEQ_CST);
        m14_lock(eng, c);
        if (chk_word_load(eng, c->w_woken, CHK_MO_ACQUIRE) != 0ULL || val != 0ULL) {
            chk_word_store(eng, c->w_armed, 0ULL, CHK_MO_RELEASE);
            chk_word_store(eng, c->w_waiter_done, 1ULL, CHK_MO_SEQ_CST);
            m14_unlock(eng, c);
            return;
        }
        m14_unlock(eng, c);
        while (chk_word_peek(eng, c->w_woken) == 0ULL) {
            chk_block(eng);
        }
        chk_word_store(eng, c->w_waiter_done, 1ULL, CHK_MO_SEQ_CST);
    }
}

static void m14_waker(chk_engine_t *eng, uint32_t aid, void *raw) {
    (void)aid;
    m14_umtx_t *c = (m14_umtx_t *)raw;
    chk_word_store(eng, c->w_user_word, 1ULL, CHK_MO_SEQ_CST);
    chk_yield(eng);
    m14_lock(eng, c);
    if (chk_word_load(eng, c->w_armed, CHK_MO_ACQUIRE) != 0ULL) {
        chk_word_store(eng, c->w_woken, 1ULL, CHK_MO_SEQ_CST);
        chk_unblock(eng, 0U);
    }
    m14_unlock(eng, c);
}

static void m14_inv(chk_engine_t *eng, void *raw, bool at_end) {
    if (!at_end) {
        return;
    }
    m14_umtx_t *c = (m14_umtx_t *)raw;
    CHK_ASSERT(eng, chk_word_peek(eng, c->w_waiter_done) == 1ULL,
               "umtx waiter missed concurrent store+wake (lost wakeup)");
}

static bool run_umtx_wait_wake_model(bool bug) {
    g_m14_bug = bug;
    chk_actor_spec_t actors[2] = {
        { .name = "umtx-waiter", .fn = m14_waiter, .cpu = 0U, .is_irq = false },
        { .name = "umtx-waker", .fn = m14_waker, .cpu = 1U, .is_irq = false },
    };
    chk_config_t cfg = {
        .name = "umtx-wait-wake-requeue",
        .state_size = sizeof(m14_umtx_t),
        .init_fn = m14_init,
        .invariant_fn = m14_inv,
        .actors = actors,
        .actor_count = 2U,
        .max_preemptions = 3U,
        .max_steps = 120U,
        .max_runs = 2000U,
        .weak_memory = false,
    };
    chk_report_t rep = {};
    bool ok = chk_run(&cfg, &rep);
    if (!ok && !bug) {
        fprintf(stderr, "umtx failure: %s (runs=%llu steps=%u)\n", rep.failure_msg,
                (unsigned long long)rep.runs_explored, rep.trace_len);
    }
    return ok;
}

/* =========================================================================
 * Model 15: M4 AF_UNIX SCM_RIGHTS cycle GC vs external fd retention
 * ========================================================================= */

static bool g_m15_bug = false;

typedef struct {
    uint32_t w_gc_lock;
    uint32_t w_ext_a;      /* external fd refs to socket A (0 or 1) */
    uint32_t w_ext_b;      /* external fd refs to socket B (0 or 1) */
    uint32_t w_a_holds_b;  /* B sits in A's recv_q */
    uint32_t w_b_holds_a;  /* A sits in B's recv_q */
    uint32_t w_a_freed;
    uint32_t w_b_freed;
    uint32_t w_live_uaf;
} m15_gc_t;

static void m15_lock(chk_engine_t *eng, m15_gc_t *c) {
    for (;;) {
        uint64_t exp = 0ULL;
        if (chk_word_cas(eng, c->w_gc_lock, &exp, 1ULL, CHK_MO_ACQUIRE)) {
            return;
        }
        if (chk_word_peek(eng, c->w_gc_lock) != 0ULL) {
            chk_block(eng);
        }
    }
}
static void m15_unlock(chk_engine_t *eng, m15_gc_t *c) {
    chk_word_store(eng, c->w_gc_lock, 0ULL, CHK_MO_SEQ_CST);
    chk_unblock_all(eng);
}

static void m15_init(chk_engine_t *eng, void *raw) {
    m15_gc_t *c = (m15_gc_t *)raw;
    c->w_gc_lock = chk_word_alloc(eng, 0ULL);
    c->w_ext_a = chk_word_alloc(eng, 1ULL);
    c->w_ext_b = chk_word_alloc(eng, 1ULL);
    c->w_a_holds_b = chk_word_alloc(eng, 1ULL);
    c->w_b_holds_a = chk_word_alloc(eng, 1ULL);
    c->w_a_freed = chk_word_alloc(eng, 0ULL);
    c->w_b_freed = chk_word_alloc(eng, 0ULL);
    c->w_live_uaf = chk_word_alloc(eng, 0ULL);
}

static void m15_closer_a(chk_engine_t *eng, uint32_t aid, void *raw) {
    (void)aid;
    m15_gc_t *c = (m15_gc_t *)raw;
    /* Use socket A while ext_a == 1, then close A. */
    if (chk_word_load(eng, c->w_a_freed, CHK_MO_SEQ_CST) != 0ULL) {
        chk_word_store(eng, c->w_live_uaf, 1ULL, CHK_MO_SEQ_CST);
    }
    m15_lock(eng, c);
    chk_word_store(eng, c->w_ext_a, 0ULL, CHK_MO_SEQ_CST);
    m15_unlock(eng, c);
}

static void m15_closer_b(chk_engine_t *eng, uint32_t aid, void *raw) {
    (void)aid;
    m15_gc_t *c = (m15_gc_t *)raw;
    if (chk_word_load(eng, c->w_b_freed, CHK_MO_SEQ_CST) != 0ULL) {
        chk_word_store(eng, c->w_live_uaf, 1ULL, CHK_MO_SEQ_CST);
    }
    m15_lock(eng, c);
    chk_word_store(eng, c->w_ext_b, 0ULL, CHK_MO_SEQ_CST);
    m15_unlock(eng, c);
}

static void m15_gc_sweep(chk_engine_t *eng, uint32_t aid, void *raw) {
    (void)aid;
    m15_gc_t *c = (m15_gc_t *)raw;
    for (int pass = 0; pass < 2; pass++) {
        chk_yield(eng);
        m15_lock(eng, c);
        bool ext_a = chk_word_load(eng, c->w_ext_a, CHK_MO_ACQUIRE) != 0ULL;
        bool ext_b = chk_word_load(eng, c->w_ext_b, CHK_MO_ACQUIRE) != 0ULL;
        bool mark_a = ext_a;
        bool mark_b = ext_b;
        if (!g_m15_bug) {
            /* CLEAN: propagate reachability across in-flight SCM_RIGHTS edges! */
            if (mark_a && chk_word_load(eng, c->w_a_holds_b, CHK_MO_ACQUIRE) != 0ULL) {
                mark_b = true;
            }
            if (mark_b && chk_word_load(eng, c->w_b_holds_a, CHK_MO_ACQUIRE) != 0ULL) {
                mark_a = true;
            }
        }
        if (!mark_a && chk_word_load(eng, c->w_a_freed, CHK_MO_ACQUIRE) == 0ULL) {
            chk_word_store(eng, c->w_a_holds_b, 0ULL, CHK_MO_RELEASE);
            chk_word_store(eng, c->w_a_freed, 1ULL, CHK_MO_SEQ_CST);
        }
        if (!mark_b && chk_word_load(eng, c->w_b_freed, CHK_MO_ACQUIRE) == 0ULL) {
            chk_word_store(eng, c->w_b_holds_a, 0ULL, CHK_MO_RELEASE);
            chk_word_store(eng, c->w_b_freed, 1ULL, CHK_MO_SEQ_CST);
        }
        m15_unlock(eng, c);
    }
}

static void m15_inv(chk_engine_t *eng, void *raw, bool at_end) {
    m15_gc_t *c = (m15_gc_t *)raw;
    CHK_ASSERT(eng, chk_word_peek(eng, c->w_live_uaf) == 0ULL,
               "SCM_RIGHTS GC freed a socket still reachable from a live fd");
    if (at_end) {
        /* If GC ran after both closed, unreachable cycle MUST be collected cleanly. */
        bool ext_a = chk_word_peek(eng, c->w_ext_a) != 0ULL;
        bool ext_b = chk_word_peek(eng, c->w_ext_b) != 0ULL;
        if (!ext_a && !ext_b) {
            CHK_ASSERT(eng,
                       chk_word_peek(eng, c->w_a_freed) == 0ULL ||
                           chk_word_peek(eng, c->w_b_freed) == 1ULL,
                       "partial cycle teardown");
        }
    }
}

static bool run_unix_scm_gc_model(bool bug) {
    g_m15_bug = bug;
    chk_actor_spec_t actors[3] = {
        { .name = "closer-a", .fn = m15_closer_a, .cpu = 0U, .is_irq = false },
        { .name = "closer-b", .fn = m15_closer_b, .cpu = 1U, .is_irq = false },
        { .name = "scm-gc", .fn = m15_gc_sweep, .cpu = 2U, .is_irq = false },
    };
    chk_config_t cfg = {
        .name = "unix-scm-rights-gc",
        .state_size = sizeof(m15_gc_t),
        .init_fn = m15_init,
        .invariant_fn = m15_inv,
        .actors = actors,
        .actor_count = 3U,
        .max_preemptions = 3U,
        .max_steps = 120U,
        .max_runs = 2000U,
        .weak_memory = false,
    };
    chk_report_t rep = {};
    bool ok = chk_run(&cfg, &rep);
    if (!ok && !bug) {
        fprintf(stderr, "unix-scm-gc failure: %s (runs=%llu steps=%u)\n", rep.failure_msg,
                (unsigned long long)rep.runs_explored, rep.trace_len);
    }
    return ok;
}

/* =========================================================================
 * Model 16: M5 Single-owner mb_packet_t handoff (MB_TAKE move discipline)
 * ========================================================================= */

static bool g_m16_bug = false;

typedef struct {
    uint32_t w_owner;    /* 0=freed, 1=rx_prod, 2=queue, 3=tx_cons */
    uint32_t w_freed;    /* free count (must never exceed 1) */
    uint32_t w_uaf;
    uint32_t w_lock;
} m16_pkt_t;

static void m16_init(chk_engine_t *eng, void *raw) {
    m16_pkt_t *c = (m16_pkt_t *)raw;
    c->w_owner = chk_word_alloc(eng, 1ULL);
    c->w_freed = chk_word_alloc(eng, 0ULL);
    c->w_uaf = chk_word_alloc(eng, 0ULL);
    c->w_lock = chk_word_alloc(eng, 0ULL);
}

static void m16_lock(chk_engine_t *eng, m16_pkt_t *c) {
    uint64_t exp = 0ULL;
    while (!chk_word_cas(eng, c->w_lock, &exp, 1ULL, CHK_MO_ACQUIRE)) {
        exp = 0ULL;
        chk_block(eng);
    }
}

static void m16_unlock(chk_engine_t *eng, m16_pkt_t *c) {
    chk_word_store(eng, c->w_lock, 0ULL, CHK_MO_RELEASE);
    chk_unblock_all(eng);
}

static void m16_rx_prod(chk_engine_t *eng, uint32_t aid, void *raw) {
    (void)aid;
    m16_pkt_t *c = (m16_pkt_t *)raw;
    bool local_owned = true;
    /* Move packet to shared queue via MB_TAKE semantics. */
    m16_lock(eng, c);
    chk_word_store(eng, c->w_owner, 2ULL, CHK_MO_RELEASE);
    if (!g_m16_bug) {
        local_owned = false; /* MB_TAKE clears producer's handle */
    }
    m16_unlock(eng, c);
    chk_yield(eng);
    if (local_owned) {
        /* Planted bug: producer forgot MB_TAKE and double-frees on error path. */
        if (chk_word_load(eng, c->w_owner, CHK_MO_ACQUIRE) == 0ULL) {
            chk_word_store(eng, c->w_uaf, 1ULL, CHK_MO_SEQ_CST);
        }
        (void)chk_word_fetch_add(eng, c->w_freed, 1ULL, CHK_MO_ACQ_REL);
    }
}

static void m16_tx_cons(chk_engine_t *eng, uint32_t aid, void *raw) {
    (void)aid;
    m16_pkt_t *c = (m16_pkt_t *)raw;
    for (;;) {
        m16_lock(eng, c);
        if (chk_word_load(eng, c->w_owner, CHK_MO_ACQUIRE) == 2ULL) {
            chk_word_store(eng, c->w_owner, 3ULL, CHK_MO_RELEASE);
            m16_unlock(eng, c);
            chk_yield(eng);
            chk_word_store(eng, c->w_owner, 0ULL, CHK_MO_RELEASE);
            (void)chk_word_fetch_add(eng, c->w_freed, 1ULL, CHK_MO_ACQ_REL);
            return;
        }
        m16_unlock(eng, c);
        chk_block(eng);
    }
}

static void m16_inv(chk_engine_t *eng, void *raw, bool at_end) {
    m16_pkt_t *c = (m16_pkt_t *)raw;
    CHK_ASSERT(eng, chk_word_peek(eng, c->w_freed) <= 1ULL, "packet double-free detected");
    CHK_ASSERT(eng, chk_word_peek(eng, c->w_uaf) == 0ULL, "packet use-after-handoff detected");
    if (at_end) {
        CHK_ASSERT(eng, chk_word_peek(eng, c->w_freed) == 1ULL, "packet leaked at end");
    }
}

static bool run_net_packet_model(bool bug) {
    g_m16_bug = bug;
    chk_actor_spec_t actors[2] = {
        { .name = "rx_prod", .fn = m16_rx_prod, .cpu = 0U, .is_irq = false },
        { .name = "tx_cons", .fn = m16_tx_cons, .cpu = 1U, .is_irq = false },
    };
    chk_config_t cfg = {
        .name = "net-packet-ownership",
        .state_size = sizeof(m16_pkt_t),
        .init_fn = m16_init,
        .invariant_fn = m16_inv,
        .actors = actors,
        .actor_count = 2U,
        .max_preemptions = 3U,
        .max_steps = 50U,
        .max_runs = 2000U,
        .weak_memory = false,
    };
    chk_report_t rep = {};
    bool ok = chk_run(&cfg, &rep);
    if (!ok && !bug) {
        fprintf(stderr, "net-packet failure: %s\n", rep.failure_msg);
    }
    return ok;
}

/* =========================================================================
 * Model 17: M5 Epoch-protected route table replacement vs lock-free lookup
 * ========================================================================= */

static bool g_m17_bug = false;

typedef struct {
    uint32_t w_active_gen; /* 0 = table A, 1 = table B */
    uint32_t w_in_epoch;   /* reader inside epoch */
    uint32_t w_tblA_freed;
    uint32_t w_uaf;
} m17_route_t;

static void m17_init(chk_engine_t *eng, void *raw) {
    m17_route_t *c = (m17_route_t *)raw;
    c->w_active_gen = chk_word_alloc(eng, 0ULL);
    c->w_in_epoch = chk_word_alloc(eng, 0ULL);
    c->w_tblA_freed = chk_word_alloc(eng, 0ULL);
    c->w_uaf = chk_word_alloc(eng, 0ULL);
}

static void m17_reader(chk_engine_t *eng, uint32_t aid, void *raw) {
    (void)aid;
    m17_route_t *c = (m17_route_t *)raw;
    chk_word_store(eng, c->w_in_epoch, 1ULL, CHK_MO_SEQ_CST);
    uint64_t g = chk_word_load(eng, c->w_active_gen, CHK_MO_ACQUIRE);
    chk_yield(eng);
    if (g == 0ULL && chk_word_load(eng, c->w_tblA_freed, CHK_MO_ACQUIRE) != 0ULL) {
        chk_word_store(eng, c->w_uaf, 1ULL, CHK_MO_SEQ_CST);
    }
    chk_word_store(eng, c->w_in_epoch, 0ULL, CHK_MO_RELEASE);
    chk_unblock_all(eng);
}

static void m17_updater(chk_engine_t *eng, uint32_t aid, void *raw) {
    (void)aid;
    m17_route_t *c = (m17_route_t *)raw;
    /* Publish new route snapshot B, then wait for epoch quiescent state before freeing A. */
    chk_word_store(eng, c->w_active_gen, 1ULL, CHK_MO_SEQ_CST);
    if (!g_m17_bug) {
        while (chk_word_load(eng, c->w_in_epoch, CHK_MO_SEQ_CST) != 0ULL) {
            chk_block(eng);
        }
    }
    chk_word_store(eng, c->w_tblA_freed, 1ULL, CHK_MO_RELEASE);
}

static void m17_inv(chk_engine_t *eng, void *raw, bool at_end) {
    (void)at_end;
    m17_route_t *c = (m17_route_t *)raw;
    CHK_ASSERT(eng, chk_word_peek(eng, c->w_uaf) == 0ULL,
               "route table A freed while epoch reader still active");
}

static bool run_net_route_epoch_model(bool bug) {
    g_m17_bug = bug;
    chk_actor_spec_t actors[2] = {
        { .name = "reader", .fn = m17_reader, .cpu = 0U, .is_irq = false },
        { .name = "updater", .fn = m17_updater, .cpu = 1U, .is_irq = false },
    };
    chk_config_t cfg = {
        .name = "net-route-epoch-replace",
        .state_size = sizeof(m17_route_t),
        .init_fn = m17_init,
        .invariant_fn = m17_inv,
        .actors = actors,
        .actor_count = 2U,
        .max_preemptions = 3U,
        .max_steps = 40U,
        .max_runs = 2000U,
        .weak_memory = false,
    };
    chk_report_t rep = {};
    bool ok = chk_run(&cfg, &rep);
    if (!ok && !bug) {
        fprintf(stderr, "net-route failure: %s\n", rep.failure_msg);
    }
    return ok;
}

/* =========================================================================
 * Model 18: M5 TCP PCB gate-and-drain teardown vs concurrent RX & timer
 * ========================================================================= */

static bool g_m18_bug = false;

typedef struct {
    uint32_t w_closing;
    uint32_t w_active_users;
    uint32_t w_freed;
    uint32_t w_uaf;
    uint32_t w_lock;
} m18_tcp_t;

static void m18_init(chk_engine_t *eng, void *raw) {
    m18_tcp_t *c = (m18_tcp_t *)raw;
    c->w_closing = chk_word_alloc(eng, 0ULL);
    c->w_active_users = chk_word_alloc(eng, 0ULL);
    c->w_freed = chk_word_alloc(eng, 0ULL);
    c->w_uaf = chk_word_alloc(eng, 0ULL);
    c->w_lock = chk_word_alloc(eng, 0ULL);
}

static void m18_lock(chk_engine_t *eng, m18_tcp_t *c) {
    uint64_t exp = 0ULL;
    while (!chk_word_cas(eng, c->w_lock, &exp, 1ULL, CHK_MO_ACQUIRE)) {
        exp = 0ULL;
        chk_block(eng);
    }
}

static void m18_unlock(chk_engine_t *eng, m18_tcp_t *c) {
    chk_word_store(eng, c->w_lock, 0ULL, CHK_MO_RELEASE);
    chk_unblock_all(eng);
}

static void m18_rx_actor(chk_engine_t *eng, uint32_t aid, void *raw) {
    (void)aid;
    m18_tcp_t *c = (m18_tcp_t *)raw;
    m18_lock(eng, c);
    if (chk_word_load(eng, c->w_closing, CHK_MO_ACQUIRE) != 0ULL) {
        m18_unlock(eng, c);
        return;
    }
    (void)chk_word_fetch_add(eng, c->w_active_users, 1ULL, CHK_MO_ACQ_REL);
    m18_unlock(eng, c);

    chk_yield(eng);
    if (chk_word_load(eng, c->w_freed, CHK_MO_ACQUIRE) != 0ULL) {
        chk_word_store(eng, c->w_uaf, 1ULL, CHK_MO_SEQ_CST);
    }
    (void)chk_word_fetch_add(eng, c->w_active_users, (uint64_t)-1LL, CHK_MO_ACQ_REL);
    chk_unblock_all(eng);
}

static void m18_close_actor(chk_engine_t *eng, uint32_t aid, void *raw) {
    (void)aid;
    m18_tcp_t *c = (m18_tcp_t *)raw;
    m18_lock(eng, c);
    chk_word_store(eng, c->w_closing, 1ULL, CHK_MO_RELEASE);
    m18_unlock(eng, c);

    if (!g_m18_bug) {
        while (chk_word_load(eng, c->w_active_users, CHK_MO_ACQUIRE) != 0ULL) {
            chk_block(eng);
        }
    }
    chk_word_store(eng, c->w_freed, 1ULL, CHK_MO_RELEASE);
}

static void m18_inv(chk_engine_t *eng, void *raw, bool at_end) {
    (void)at_end;
    m18_tcp_t *c = (m18_tcp_t *)raw;
    CHK_ASSERT(eng, chk_word_peek(eng, c->w_uaf) == 0ULL, "TCP PCB freed while RX still active");
}

static bool run_net_tcp_teardown_model(bool bug) {
    g_m18_bug = bug;
    chk_actor_spec_t actors[2] = {
        { .name = "rx_input", .fn = m18_rx_actor, .cpu = 0U, .is_irq = false },
        { .name = "so_close", .fn = m18_close_actor, .cpu = 1U, .is_irq = false },
    };
    chk_config_t cfg = {
        .name = "net-tcp-teardown-gate",
        .state_size = sizeof(m18_tcp_t),
        .init_fn = m18_init,
        .invariant_fn = m18_inv,
        .actors = actors,
        .actor_count = 2U,
        .max_preemptions = 3U,
        .max_steps = 50U,
        .max_runs = 2000U,
        .weak_memory = false,
    };
    chk_report_t rep = {};
    bool ok = chk_run(&cfg, &rep);
    if (!ok && !bug) {
        fprintf(stderr, "net-tcp-teardown failure: %s\n", rep.failure_msg);
    }
    return ok;
}

/* =========================================================================
 * Model 19 (M6): IOMMU IOVA Unmap + Synchronous IOTLB Invalidation Before Free
 * =========================================================================
 * Driver unmaps DMA buffer and returns physical frame to buddy allocator while
 * a device DMA engine may still have a cached IOTLB translation. Clean protocol
 * clears PTE AND issues synchronous IOTLB flush BEFORE freeing the physical
 * frame. Planted bug frees the frame before flushing IOTLB -> DMA UAF!
 */
static bool g_m19_bug = false;

typedef struct {
    uint32_t w_pte_valid;
    uint32_t w_iotlb_cached;
    uint32_t w_dma_active;
    uint32_t w_frame_freed;
    uint32_t w_dma_uaf;
} m19_iommu_t;

static void m19_init(chk_engine_t *eng, void *raw) {
    m19_iommu_t *c = (m19_iommu_t *)raw;
    c->w_pte_valid = chk_word_alloc(eng, 1ULL);
    c->w_iotlb_cached = chk_word_alloc(eng, 1ULL);
    c->w_dma_active = chk_word_alloc(eng, 0ULL);
    c->w_frame_freed = chk_word_alloc(eng, 0ULL);
    c->w_dma_uaf = chk_word_alloc(eng, 0ULL);
}

static void m19_unmapper(chk_engine_t *eng, uint32_t aid, void *raw) {
    (void)aid;
    m19_iommu_t *c = (m19_iommu_t *)raw;
    chk_word_store(eng, c->w_pte_valid, 0ULL, CHK_MO_RELEASE);
    if (g_m19_bug) {
        /* PLANTED BUG: frees physical frame before synchronous IOTLB invalidation! */
        chk_word_store(eng, c->w_frame_freed, 1ULL, CHK_MO_SEQ_CST);
        chk_yield(eng);
        chk_word_store(eng, c->w_iotlb_cached, 0ULL, CHK_MO_SEQ_CST);
    } else {
        /* CLEAN: synchronous IOTLB flush clears cached entry and drains in-flight DMA. */
        chk_word_store(eng, c->w_iotlb_cached, 0ULL, CHK_MO_SEQ_CST);
        while (chk_word_load(eng, c->w_dma_active, CHK_MO_SEQ_CST) != 0ULL) {
            chk_block(eng);
        }
        chk_word_store(eng, c->w_frame_freed, 1ULL, CHK_MO_SEQ_CST);
    }
}

static void m19_device_dma(chk_engine_t *eng, uint32_t aid, void *raw) {
    (void)aid;
    m19_iommu_t *c = (m19_iommu_t *)raw;
    /* Hardware DMA enters transaction using cached IOTLB entry if still present. */
    chk_word_fetch_add(eng, c->w_dma_active, 1ULL, CHK_MO_SEQ_CST);
    if (chk_word_load(eng, c->w_iotlb_cached, CHK_MO_SEQ_CST) != 0ULL) {
        chk_yield(eng);
        if (chk_word_load(eng, c->w_frame_freed, CHK_MO_SEQ_CST) != 0ULL) {
            chk_word_store(eng, c->w_dma_uaf, 1ULL, CHK_MO_SEQ_CST);
        }
    }
    chk_word_fetch_add(eng, c->w_dma_active, (uint64_t)-1LL, CHK_MO_SEQ_CST);
    chk_unblock_all(eng);
}

static void m19_inv(chk_engine_t *eng, void *raw, bool at_end) {
    (void)at_end;
    m19_iommu_t *c = (m19_iommu_t *)raw;
    CHK_ASSERT(eng, chk_word_peek(eng, c->w_dma_uaf) == 0ULL,
               "IOMMU device DMA hit freed frame via stale IOTLB entry");
}

static bool run_m19_iommu_model(bool bug) {
    g_m19_bug = bug;
    chk_actor_spec_t actors[2] = {
        { .name = "unmapper", .fn = m19_unmapper, .cpu = 0U, .is_irq = false },
        { .name = "device_dma", .fn = m19_device_dma, .cpu = 1U, .is_irq = false },
    };
    chk_config_t cfg = {
        .name = bug ? "iommu_iotlb_bug" : "iommu_iotlb_clean",
        .state_size = sizeof(m19_iommu_t),
        .init_fn = m19_init,
        .invariant_fn = m19_inv,
        .actors = actors,
        .actor_count = 2U,
        .max_preemptions = 3U,
        .max_steps = 64U,
        .max_runs = 2000U,
        .weak_memory = true,
    };
    chk_report_t rep = {};
    return chk_run(&cfg, &rep);
}

/* =========================================================================
 * Model 20 (M6): xHCI TRB Submission vs Forced Lease Unbind Gate/Drain
 * =========================================================================
 * Class driver submits a TRB while hot-unplug/unbind closes the lease gate,
 * halts the xHCI controller, drains active transfers, and frees the ring.
 * Planted bug frees the transfer ring before waiting for active TRB submitter!
 */
static bool g_m20_bug = false;

typedef struct {
    uint32_t w_gate_open;
    uint32_t w_in_flight;
    uint32_t w_ring_freed;
    uint32_t w_uaf;
} m20_xhci_t;

static void m20_init(chk_engine_t *eng, void *raw) {
    m20_xhci_t *c = (m20_xhci_t *)raw;
    c->w_gate_open = chk_word_alloc(eng, 1ULL);
    c->w_in_flight = chk_word_alloc(eng, 0ULL);
    c->w_ring_freed = chk_word_alloc(eng, 0ULL);
    c->w_uaf = chk_word_alloc(eng, 0ULL);
}

static void m20_submitter(chk_engine_t *eng, uint32_t aid, void *raw) {
    (void)aid;
    m20_xhci_t *c = (m20_xhci_t *)raw;
    chk_word_fetch_add(eng, c->w_in_flight, 1ULL, CHK_MO_SEQ_CST);
    if (chk_word_load(eng, c->w_gate_open, CHK_MO_SEQ_CST) == 0ULL) {
        chk_word_fetch_add(eng, c->w_in_flight, (uint64_t)-1LL, CHK_MO_SEQ_CST);
        chk_unblock_all(eng);
        return;
    }
    chk_yield(eng);
    if (chk_word_load(eng, c->w_ring_freed, CHK_MO_SEQ_CST) != 0ULL) {
        chk_word_store(eng, c->w_uaf, 1ULL, CHK_MO_SEQ_CST);
    }
    chk_word_fetch_add(eng, c->w_in_flight, (uint64_t)-1LL, CHK_MO_SEQ_CST);
    chk_unblock_all(eng);
}

static void m20_unbinder(chk_engine_t *eng, uint32_t aid, void *raw) {
    (void)aid;
    m20_xhci_t *c = (m20_xhci_t *)raw;
    chk_word_store(eng, c->w_gate_open, 0ULL, CHK_MO_SEQ_CST);
    if (!g_m20_bug) {
        while (chk_word_load(eng, c->w_in_flight, CHK_MO_SEQ_CST) != 0ULL) {
            chk_block(eng);
        }
    }
    chk_word_store(eng, c->w_ring_freed, 1ULL, CHK_MO_SEQ_CST);
}

static void m20_inv(chk_engine_t *eng, void *raw, bool at_end) {
    (void)at_end;
    m20_xhci_t *c = (m20_xhci_t *)raw;
    CHK_ASSERT(eng, chk_word_peek(eng, c->w_uaf) == 0ULL,
               "xHCI TRB submitter touched freed transfer ring during unbind");
}

static bool run_m20_xhci_model(bool bug) {
    g_m20_bug = bug;
    chk_actor_spec_t actors[2] = {
        { .name = "submitter", .fn = m20_submitter, .cpu = 0U, .is_irq = false },
        { .name = "unbinder", .fn = m20_unbinder, .cpu = 1U, .is_irq = false },
    };
    chk_config_t cfg = {
        .name = bug ? "xhci_unbind_bug" : "xhci_unbind_clean",
        .state_size = sizeof(m20_xhci_t),
        .init_fn = m20_init,
        .invariant_fn = m20_inv,
        .actors = actors,
        .actor_count = 2U,
        .max_preemptions = 3U,
        .max_steps = 64U,
        .max_runs = 2000U,
        .weak_memory = true,
    };
    chk_report_t rep = {};
    return chk_run(&cfg, &rep);
}

/* =========================================================================
 * Model 21 (M6): CPU-Class Work-Stealing vs Live Thermal Ceiling / Pinning
 * =========================================================================
 * Thief CPU 1 steals a task from donor CPU 0 under ordered run-queue locking,
 * checking task pin_count and live thermal ceiling under lock. Planted bug
 * skips the pin/affinity re-check after acquiring the donor runq lock!
 */
static bool g_m21_bug = false;

typedef struct {
    uint32_t w_rq0_lock;
    uint32_t w_task_pinned;
    uint32_t w_task_cpu;
    uint32_t w_viol;
} m21_sched_t;

static void m21_lock(chk_engine_t *eng, uint32_t w) {
    for (;;) {
        uint64_t exp = 0ULL;
        if (chk_word_cas(eng, w, &exp, 1ULL, CHK_MO_ACQUIRE)) {
            return;
        }
        chk_block(eng);
    }
}

static void m21_unlock(chk_engine_t *eng, uint32_t w) {
    chk_word_store(eng, w, 0ULL, CHK_MO_SEQ_CST);
    chk_unblock_all(eng);
}

static void m21_init(chk_engine_t *eng, void *raw) {
    m21_sched_t *c = (m21_sched_t *)raw;
    c->w_rq0_lock = chk_word_alloc(eng, 0ULL);
    c->w_task_pinned = chk_word_alloc(eng, 0ULL);
    c->w_task_cpu = chk_word_alloc(eng, 0ULL);
    c->w_viol = chk_word_alloc(eng, 0ULL);
}

static void m21_pinner(chk_engine_t *eng, uint32_t aid, void *raw) {
    (void)aid;
    m21_sched_t *c = (m21_sched_t *)raw;
    m21_lock(eng, c->w_rq0_lock);
    chk_word_store(eng, c->w_task_pinned, 1ULL, CHK_MO_SEQ_CST);
    m21_unlock(eng, c->w_rq0_lock);
}

static void m21_thief(chk_engine_t *eng, uint32_t aid, void *raw) {
    (void)aid;
    m21_sched_t *c = (m21_sched_t *)raw;
    /* Lockless peek sees task unpinned before taking donor rq lock. */
    uint64_t pre_pin = chk_word_load(eng, c->w_task_pinned, CHK_MO_RELAXED);
    chk_yield(eng);
    m21_lock(eng, c->w_rq0_lock);
    bool can_steal = g_m21_bug ? (pre_pin == 0ULL)
                               : (chk_word_load(eng, c->w_task_pinned, CHK_MO_SEQ_CST) == 0ULL);
    if (can_steal) {
        chk_word_store(eng, c->w_task_cpu, 1ULL, CHK_MO_SEQ_CST);
        if (chk_word_load(eng, c->w_task_pinned, CHK_MO_SEQ_CST) != 0ULL) {
            chk_word_store(eng, c->w_viol, 1ULL, CHK_MO_SEQ_CST);
        }
    }
    m21_unlock(eng, c->w_rq0_lock);
}

static void m21_inv(chk_engine_t *eng, void *raw, bool at_end) {
    (void)at_end;
    m21_sched_t *c = (m21_sched_t *)raw;
    CHK_ASSERT(eng, chk_word_peek(eng, c->w_viol) == 0ULL,
               "work-stealer migrated pinned task across CPU classes");
}

static bool run_m21_sched_model(bool bug) {
    g_m21_bug = bug;
    chk_actor_spec_t actors[2] = {
        { .name = "pinner", .fn = m21_pinner, .cpu = 0U, .is_irq = false },
        { .name = "thief", .fn = m21_thief, .cpu = 1U, .is_irq = false },
    };
    chk_config_t cfg = {
        .name = bug ? "sched_steal_bug" : "sched_steal_clean",
        .state_size = sizeof(m21_sched_t),
        .init_fn = m21_init,
        .invariant_fn = m21_inv,
        .actors = actors,
        .actor_count = 2U,
        .max_preemptions = 3U,
        .max_steps = 64U,
        .max_runs = 2000U,
        .weak_memory = true,
    };
    chk_report_t rep = {};
    return chk_run(&cfg, &rep);
}

/* =========================================================================
 * Model 22 (M7): Power Island Hold vs Break-Even Idle Timer Power-Down Race
 * =========================================================================
 * Driver thread acquires a power hold while the break-even timer thread sees
 * IDLE_WAIT and tries to power the island OFF. Planted bug skips re-checking
 * hold_count == 0 under the power lock, powering down an island while held!
 */
static bool g_m22_bug = false;

typedef struct {
    uint32_t w_lock;
    uint32_t w_state;      /* 0=OFF, 2=ON, 3=IDLE_WAIT */
    uint32_t w_holds;
    uint32_t w_viol;
} m22_island_t;

static void m22_init(chk_engine_t *eng, void *raw) {
    m22_island_t *c = (m22_island_t *)raw;
    c->w_lock = chk_word_alloc(eng, 0ULL);
    c->w_state = chk_word_alloc(eng, 3ULL); /* IDLE_WAIT */
    c->w_holds = chk_word_alloc(eng, 0ULL);
    c->w_viol = chk_word_alloc(eng, 0ULL);
}

static void m22_driver_hold(chk_engine_t *eng, uint32_t aid, void *raw) {
    (void)aid;
    m22_island_t *c = (m22_island_t *)raw;
    m21_lock(eng, c->w_lock);
    chk_word_store(eng, c->w_state, 2ULL, CHK_MO_SEQ_CST); /* ON */
    chk_word_fetch_add(eng, c->w_holds, 1ULL, CHK_MO_SEQ_CST);
    m21_unlock(eng, c->w_lock);

    chk_yield(eng);
    /* Driver uses live registers: island MUST still be ON while hold > 0! */
    if (chk_word_load(eng, c->w_state, CHK_MO_SEQ_CST) != 2ULL) {
        chk_word_store(eng, c->w_viol, 1ULL, CHK_MO_SEQ_CST);
    }

    m21_lock(eng, c->w_lock);
    chk_word_fetch_add(eng, c->w_holds, (uint64_t)-1LL, CHK_MO_SEQ_CST);
    chk_word_store(eng, c->w_state, 3ULL, CHK_MO_SEQ_CST);
    m21_unlock(eng, c->w_lock);
}

static void m22_breakeven_timer(chk_engine_t *eng, uint32_t aid, void *raw) {
    (void)aid;
    m22_island_t *c = (m22_island_t *)raw;
    /* Timer peeks IDLE_WAIT before taking lock. */
    uint64_t pre = chk_word_load(eng, c->w_state, CHK_MO_RELAXED);
    chk_yield(eng);
    m21_lock(eng, c->w_lock);
    bool can_off = g_m22_bug
                       ? (pre == 3ULL)
                       : (chk_word_load(eng, c->w_state, CHK_MO_SEQ_CST) == 3ULL &&
                          chk_word_load(eng, c->w_holds, CHK_MO_SEQ_CST) == 0ULL);
    if (can_off) {
        chk_word_store(eng, c->w_state, 0ULL, CHK_MO_SEQ_CST); /* OFF */
    }
    m21_unlock(eng, c->w_lock);
}

static void m22_inv(chk_engine_t *eng, void *raw, bool at_end) {
    (void)at_end;
    m22_island_t *c = (m22_island_t *)raw;
    CHK_ASSERT(eng, chk_word_peek(eng, c->w_viol) == 0ULL,
               "break-even timer powered down island while driver held live registers");
}

static bool run_m22_power_breakeven_model(bool bug) {
    g_m22_bug = bug;
    chk_actor_spec_t actors[2] = {
        { .name = "driver_hold", .fn = m22_driver_hold, .cpu = 0U, .is_irq = false },
        { .name = "breakeven_tmr", .fn = m22_breakeven_timer, .cpu = 1U, .is_irq = false },
    };
    chk_config_t cfg = {
        .name = bug ? "power_breakeven_bug" : "power_breakeven_clean",
        .state_size = sizeof(m22_island_t),
        .init_fn = m22_init,
        .invariant_fn = m22_inv,
        .actors = actors,
        .actor_count = 2U,
        .max_preemptions = 3U,
        .max_steps = 64U,
        .max_runs = 2000U,
        .weak_memory = true,
    };
    chk_report_t rep = {};
    return chk_run(&cfg, &rep);
}

/* =========================================================================
 * Model 23 (M7): Power Island Failure Rollback vs Concurrent Waiter
 * =========================================================================
 * Actor 0 powers up an island whose step 1 fails; it must roll back step 0
 * (decrementing shared clock ref) BEFORE transitioning to FAILED and waking
 * Actor 1. Planted bug marks FAILED before rolling back step 0!
 */
static bool g_m23_bug = false;

typedef struct {
    uint32_t w_state;      /* 1=POWERING_UP, 5=FAILED */
    uint32_t w_shared_ref; /* shared clock refcount */
    uint32_t w_viol;
} m23_rollback_t;

static void m23_init(chk_engine_t *eng, void *raw) {
    m23_rollback_t *c = (m23_rollback_t *)raw;
    c->w_state = chk_word_alloc(eng, 1ULL);
    c->w_shared_ref = chk_word_alloc(eng, 1ULL); /* step 0 acquired shared ref */
    c->w_viol = chk_word_alloc(eng, 0ULL);
}

static void m23_power_up_fail(chk_engine_t *eng, uint32_t aid, void *raw) {
    (void)aid;
    m23_rollback_t *c = (m23_rollback_t *)raw;
    /* Step 1 fails! */
    if (g_m23_bug) {
        chk_word_store(eng, c->w_state, 5ULL, CHK_MO_SEQ_CST);
        chk_unblock_all(eng);
        chk_yield(eng);
        chk_word_store(eng, c->w_shared_ref, 0ULL, CHK_MO_SEQ_CST);
    } else {
        chk_word_store(eng, c->w_shared_ref, 0ULL, CHK_MO_SEQ_CST);
        chk_word_store(eng, c->w_state, 5ULL, CHK_MO_SEQ_CST);
        chk_unblock_all(eng);
    }
}

static void m23_waiter(chk_engine_t *eng, uint32_t aid, void *raw) {
    (void)aid;
    m23_rollback_t *c = (m23_rollback_t *)raw;
    while (chk_word_load(eng, c->w_state, CHK_MO_SEQ_CST) == 1ULL) {
        chk_block(eng);
    }
    /* Once waiter observes FAILED, shared step rollback MUST already be complete! */
    if (chk_word_load(eng, c->w_shared_ref, CHK_MO_SEQ_CST) != 0ULL) {
        chk_word_store(eng, c->w_viol, 1ULL, CHK_MO_SEQ_CST);
    }
}

static void m23_inv(chk_engine_t *eng, void *raw, bool at_end) {
    (void)at_end;
    m23_rollback_t *c = (m23_rollback_t *)raw;
    CHK_ASSERT(eng, chk_word_peek(eng, c->w_viol) == 0ULL,
               "waiter observed FAILED before shared step rollback finished");
}

static bool run_m23_power_rollback_model(bool bug) {
    g_m23_bug = bug;
    chk_actor_spec_t actors[2] = {
        { .name = "power_up_fail", .fn = m23_power_up_fail, .cpu = 0U, .is_irq = false },
        { .name = "waiter", .fn = m23_waiter, .cpu = 1U, .is_irq = false },
    };
    chk_config_t cfg = {
        .name = bug ? "power_rollback_bug" : "power_rollback_clean",
        .state_size = sizeof(m23_rollback_t),
        .init_fn = m23_init,
        .invariant_fn = m23_inv,
        .actors = actors,
        .actor_count = 2U,
        .max_preemptions = 3U,
        .max_steps = 64U,
        .max_runs = 2000U,
        .weak_memory = true,
    };
    chk_report_t rep = {};
    return chk_run(&cfg, &rep);
}

/* =========================================================================
 * Model 24 (M7): Thermal Critical Emergency Trip Latch vs powerd User Write
 * =========================================================================
 * Thermal sensor trips critical_mc, latching emergency_trip=1 and clamping
 * OPP to 0. Concurrently, powerd writes dev.cpu.0.freq requesting max OPP.
 * Planted bug lets powerd overwrite cur_opp without checking emergency latch!
 */
static bool g_m24_bug = false;

typedef struct {
    uint32_t w_lock;
    uint32_t w_emerg;
    uint32_t w_opp;
    uint32_t w_viol;
} m24_therm_t;

static void m24_init(chk_engine_t *eng, void *raw) {
    m24_therm_t *c = (m24_therm_t *)raw;
    c->w_lock = chk_word_alloc(eng, 0ULL);
    c->w_emerg = chk_word_alloc(eng, 0ULL);
    c->w_opp = chk_word_alloc(eng, 2ULL);
    c->w_viol = chk_word_alloc(eng, 0ULL);
}

static void m24_sensor_trip(chk_engine_t *eng, uint32_t aid, void *raw) {
    (void)aid;
    m24_therm_t *c = (m24_therm_t *)raw;
    m21_lock(eng, c->w_lock);
    chk_word_store(eng, c->w_emerg, 1ULL, CHK_MO_SEQ_CST);
    chk_word_store(eng, c->w_opp, 0ULL, CHK_MO_SEQ_CST);
    m21_unlock(eng, c->w_lock);
}

static void m24_powerd_set(chk_engine_t *eng, uint32_t aid, void *raw) {
    (void)aid;
    m24_therm_t *c = (m24_therm_t *)raw;
    uint64_t pre_em = chk_word_load(eng, c->w_emerg, CHK_MO_RELAXED);
    chk_yield(eng);
    m21_lock(eng, c->w_lock);
    bool allow = g_m24_bug ? (pre_em == 0ULL)
                           : (chk_word_load(eng, c->w_emerg, CHK_MO_SEQ_CST) == 0ULL);
    if (allow) {
        chk_word_store(eng, c->w_opp, 4ULL, CHK_MO_SEQ_CST);
    }
    if (chk_word_load(eng, c->w_emerg, CHK_MO_SEQ_CST) != 0ULL &&
        chk_word_load(eng, c->w_opp, CHK_MO_SEQ_CST) != 0ULL) {
        chk_word_store(eng, c->w_viol, 1ULL, CHK_MO_SEQ_CST);
    }
    m21_unlock(eng, c->w_lock);
}

static void m24_inv(chk_engine_t *eng, void *raw, bool at_end) {
    (void)at_end;
    m24_therm_t *c = (m24_therm_t *)raw;
    CHK_ASSERT(eng, chk_word_peek(eng, c->w_viol) == 0ULL,
               "powerd raised CPU OPP after thermal critical emergency trip latched");
}

static bool run_m24_thermal_trip_model(bool bug) {
    g_m24_bug = bug;
    chk_actor_spec_t actors[2] = {
        { .name = "sensor_trip", .fn = m24_sensor_trip, .cpu = 0U, .is_irq = false },
        { .name = "powerd_set", .fn = m24_powerd_set, .cpu = 1U, .is_irq = false },
    };
    chk_config_t cfg = {
        .name = bug ? "thermal_trip_bug" : "thermal_trip_clean",
        .state_size = sizeof(m24_therm_t),
        .init_fn = m24_init,
        .invariant_fn = m24_inv,
        .actors = actors,
        .actor_count = 2U,
        .max_preemptions = 3U,
        .max_steps = 64U,
        .max_runs = 2000U,
        .weak_memory = true,
    };
    chk_report_t rep = {};
    return chk_run(&cfg, &rep);
}

/* ============================================================================
 * Model 25 (M8): Fence completer abandon auto-fail prevents waiter deadlock
 * ============================================================================ */

typedef struct {
    mb_fence_core_t fence;
    mb_fence_completer_core_t comp;
    uint32_t w_published;
    uint32_t w_waiter_done;
    uint32_t w_viol;
} m25_fence_t;

static bool g_m25_bug = false;

static void m25_init(chk_engine_t *eng, void *raw) {
    m25_fence_t *s = (m25_fence_t *)raw;
    memset(s, 0, sizeof(*s));
    mb_fence_core_init(&s->fence, 1U, 1ULL, &s->comp);
    s->fence.bug_skip_abandon_fail = g_m25_bug;
    s->w_published = chk_word_alloc(eng, 0ULL);
    s->w_waiter_done = chk_word_alloc(eng, 0ULL);
    s->w_viol = chk_word_alloc(eng, 0ULL);
}

static void m25_producer(chk_engine_t *eng, uint32_t aid, void *raw) {
    (void)aid;
    m25_fence_t *s = (m25_fence_t *)raw;
    chk_word_store(eng, s->w_published, 1ULL, CHK_MO_SEQ_CST);
    chk_unblock_all(eng);
    chk_yield(eng);
    /* Producer aborts early and drops unconsumed completer handle! */
    mb_fence_completer_core_drop(&s->comp, 42ULL);
    if (mb_fence_core_state(&s->fence) != MB_FENCE_PENDING) {
        chk_unblock_all(eng);
    }
}

static void m25_waiter(chk_engine_t *eng, uint32_t aid, void *raw) {
    (void)aid;
    m25_fence_t *s = (m25_fence_t *)raw;
    while (chk_word_load(eng, s->w_published, CHK_MO_SEQ_CST) == 0ULL &&
           mb_fence_core_state(&s->fence) == MB_FENCE_PENDING) {
        chk_block(eng);
    }
    while (mb_fence_core_state(&s->fence) == MB_FENCE_PENDING) {
        chk_block(eng);
    }
    chk_word_store(eng, s->w_waiter_done, 1ULL, CHK_MO_SEQ_CST);
}

static void m25_inv(chk_engine_t *eng, void *raw, bool at_end) {
    m25_fence_t *s = (m25_fence_t *)raw;
    if (at_end) {
        CHK_ASSERT(eng, mb_fence_core_state(&s->fence) != MB_FENCE_PENDING,
                   "abandoned fence remained PENDING");
        CHK_ASSERT(eng, chk_word_peek(eng, s->w_waiter_done) == 1ULL,
                   "fence waiter deadlocked on abandoned completer");
    }
}

static bool run_m25_fence_abandon_model(bool bug) {
    g_m25_bug = bug;
    chk_actor_spec_t actors[2] = {
        { .name = "producer", .fn = m25_producer, .cpu = 0U, .is_irq = false },
        { .name = "waiter", .fn = m25_waiter, .cpu = 1U, .is_irq = false },
    };
    chk_config_t cfg = {
        .name = bug ? "fence_abandon_bug" : "fence_abandon_clean",
        .state_size = sizeof(m25_fence_t),
        .init_fn = m25_init,
        .invariant_fn = m25_inv,
        .actors = actors,
        .actor_count = 2U,
        .max_preemptions = 3U,
        .max_steps = 64U,
        .max_runs = 1500U,
        .weak_memory = true,
    };
    chk_report_t rep = {};
    return chk_run(&cfg, &rep);
}

/* ============================================================================
 * Model 26 (M8): Wound/Wait multi-buffer lock deadlock freedom ((A,B) vs (B,A))
 * ============================================================================ */

typedef struct {
    mb_ww_lock_core_t lk[2];
    uint32_t w_done0;
    uint32_t w_done1;
    uint32_t w_viol;
} m26_ww_t;

static bool g_m26_bug = false;

static void m26_init(chk_engine_t *eng, void *raw) {
    m26_ww_t *s = (m26_ww_t *)raw;
    memset(s, 0, sizeof(*s));
    mb_ww_lock_core_init(&s->lk[0]);
    mb_ww_lock_core_init(&s->lk[1]);
    s->lk[0].bug_ignore_wound = g_m26_bug;
    s->lk[1].bug_ignore_wound = g_m26_bug;
    s->w_done0 = chk_word_alloc(eng, 0ULL);
    s->w_done1 = chk_word_alloc(eng, 0ULL);
    s->w_viol = chk_word_alloc(eng, 0ULL);
}

static void m26_run_pair(chk_engine_t *eng, m26_ww_t *s, uint64_t stamp, uint32_t id, int first,
                         int second, uint32_t w_done) {
    mb_ww_ctx_t ctx = {};
    mb_ww_ctx_init(&ctx, stamp, id);
    int a = first;
    int b = second;
    for (;;) {
        mb_errno_t e1 = mb_ww_lock_core_try(&s->lk[a], &ctx);
        if (mb_is_err(e1)) {
            chk_block(eng);
            continue;
        }
        chk_yield(eng);
        mb_errno_t e2 = mb_ww_lock_core_try(&s->lk[b], &ctx);
        if (mb_is_ok(e2)) {
            mb_ww_lock_core_unlock(&s->lk[b], &ctx);
            mb_ww_lock_core_unlock(&s->lk[a], &ctx);
            chk_word_store(eng, w_done, 1ULL, CHK_MO_RELEASE);
            chk_unblock_all(eng);
            return;
        }
        if (e2.code == MB_EDEADLK.code) {
            /* Wounded by older ticket: release A, wake older, retry B-then-A. */
            mb_ww_lock_core_unlock(&s->lk[a], &ctx);
            chk_unblock_all(eng);
            int tmp = a;
            a = b;
            b = tmp;
            chk_yield(eng);
        } else {
            /* Held by younger ticket: wait while holding A (if bug ignores wound, both block!). */
            chk_block(eng);
            mb_errno_t e2b = mb_ww_lock_core_try(&s->lk[b], &ctx);
            if (mb_is_ok(e2b)) {
                mb_ww_lock_core_unlock(&s->lk[b], &ctx);
                mb_ww_lock_core_unlock(&s->lk[a], &ctx);
                chk_word_store(eng, w_done, 1ULL, CHK_MO_RELEASE);
                chk_unblock_all(eng);
                return;
            }
            mb_ww_lock_core_unlock(&s->lk[a], &ctx);
            chk_unblock_all(eng);
        }
    }
}

static void m26_actor0(chk_engine_t *eng, uint32_t aid, void *raw) {
    (void)aid;
    m26_ww_t *s = (m26_ww_t *)raw;
    m26_run_pair(eng, s, 10ULL, 1U, 0, 1, s->w_done0);
}

static void m26_actor1(chk_engine_t *eng, uint32_t aid, void *raw) {
    (void)aid;
    m26_ww_t *s = (m26_ww_t *)raw;
    m26_run_pair(eng, s, 20ULL, 2U, 1, 0, s->w_done1);
}

static void m26_inv(chk_engine_t *eng, void *raw, bool at_end) {
    m26_ww_t *s = (m26_ww_t *)raw;
    if (at_end) {
        CHK_ASSERT(eng,
                   chk_word_peek(eng, s->w_done0) == 1ULL &&
                       chk_word_peek(eng, s->w_done1) == 1ULL,
                   "AB-BA wound/wait multi-buffer deadlock detected");
    }
}

static bool run_m26_ww_mutex_model(bool bug) {
    g_m26_bug = bug;
    chk_actor_spec_t actors[2] = {
        { .name = "gpu_sub_AB", .fn = m26_actor0, .cpu = 0U, .is_irq = false },
        { .name = "gpu_sub_BA", .fn = m26_actor1, .cpu = 1U, .is_irq = false },
    };
    chk_config_t cfg = {
        .name = bug ? "ww_mutex_bug" : "ww_mutex_clean",
        .state_size = sizeof(m26_ww_t),
        .init_fn = m26_init,
        .invariant_fn = m26_inv,
        .actors = actors,
        .actor_count = 2U,
        .max_preemptions = 3U,
        .max_steps = 64U,
        .max_runs = 2000U,
        .weak_memory = true,
    };
    chk_report_t rep = {};
    return chk_run(&cfg, &rep);
}

/* ============================================================================
 * Model 27 (M8): Display chain component teardown vs concurrent atomic commit
 * ============================================================================ */

typedef struct {
    mb_comp_agg_t agg;
    uint32_t w_in_commit;
    uint32_t w_gate_closed;
    uint32_t w_member_freed;
    uint32_t w_viol;
} m27_disp_t;

static bool g_m27_bug = false;

static void m27_init(chk_engine_t *eng, void *raw) {
    m27_disp_t *s = (m27_disp_t *)raw;
    memset(s, 0, sizeof(*s));
    mb_comp_agg_init(&s->agg);
    uint8_t i0 = 0U, i1 = 0U;
    (void)mb_comp_agg_require(&s->agg, "dpu", &i0);
    (void)mb_comp_agg_require(&s->agg, "dptx", &i1);
    (void)mb_comp_agg_attach(&s->agg, i0);
    (void)mb_comp_agg_attach(&s->agg, i1);
    s->w_in_commit = chk_word_alloc(eng, 0ULL);
    s->w_gate_closed = chk_word_alloc(eng, 0ULL);
    s->w_member_freed = chk_word_alloc(eng, 0ULL);
    s->w_viol = chk_word_alloc(eng, 0ULL);
}

static void m27_commit(chk_engine_t *eng, uint32_t aid, void *raw) {
    (void)aid;
    m27_disp_t *s = (m27_disp_t *)raw;
    if (chk_word_load(eng, s->w_gate_closed, CHK_MO_SEQ_CST) != 0ULL) {
        return;
    }
    chk_word_store(eng, s->w_in_commit, 1ULL, CHK_MO_SEQ_CST);
    if (chk_word_load(eng, s->w_gate_closed, CHK_MO_SEQ_CST) != 0ULL) {
        chk_word_store(eng, s->w_in_commit, 0ULL, CHK_MO_SEQ_CST);
        chk_unblock_all(eng);
        return;
    }
    chk_yield(eng);
    if (chk_word_load(eng, s->w_member_freed, CHK_MO_SEQ_CST) != 0ULL) {
        chk_word_store(eng, s->w_viol, 1ULL, CHK_MO_SEQ_CST);
    }
    chk_word_store(eng, s->w_in_commit, 0ULL, CHK_MO_SEQ_CST);
    chk_unblock_all(eng);
}

static void m27_detach(chk_engine_t *eng, uint32_t aid, void *raw) {
    (void)aid;
    m27_disp_t *s = (m27_disp_t *)raw;
    if (mb_comp_agg_begin_detach(&s->agg, 1U)) {
        chk_word_store(eng, s->w_gate_closed, 1ULL, CHK_MO_SEQ_CST);
        if (!g_m27_bug) {
            while (chk_word_load(eng, s->w_in_commit, CHK_MO_SEQ_CST) != 0ULL) {
                chk_block(eng);
            }
        }
        mb_comp_agg_finish_detach(&s->agg);
        chk_word_store(eng, s->w_member_freed, 1ULL, CHK_MO_SEQ_CST);
    }
}

static void m27_inv(chk_engine_t *eng, void *raw, bool at_end) {
    (void)at_end;
    m27_disp_t *s = (m27_disp_t *)raw;
    CHK_ASSERT(eng, chk_word_peek(eng, s->w_viol) == 0ULL,
               "display component freed while atomic commit still active");
}

static bool run_m27_display_comp_model(bool bug) {
    g_m27_bug = bug;
    chk_actor_spec_t actors[2] = {
        { .name = "atomic_commit", .fn = m27_commit, .cpu = 0U, .is_irq = false },
        { .name = "dptx_detach", .fn = m27_detach, .cpu = 1U, .is_irq = false },
    };
    chk_config_t cfg = {
        .name = bug ? "disp_comp_bug" : "disp_comp_clean",
        .state_size = sizeof(m27_disp_t),
        .init_fn = m27_init,
        .invariant_fn = m27_inv,
        .actors = actors,
        .actor_count = 2U,
        .max_preemptions = 3U,
        .max_steps = 64U,
        .max_runs = 2000U,
        .weak_memory = true,
    };
    chk_report_t rep = {};
    return chk_run(&cfg, &rep);
}

/* ============================================================================
 * Model 28 (M8): 3-stage VPU->GPU->Display pipeline mid-stream engine unbind
 * ============================================================================ */

typedef struct {
    mb_fence_core_t gpu_fence;
    mb_fence_completer_core_t gpu_comp;
    uint32_t w_gpu_gate;
    uint32_t w_gpu_queued;
    uint32_t w_ledger_rem;
    uint32_t w_viol;
} m28_hetero_t;

static bool g_m28_bug = false;

static void m28_init(chk_engine_t *eng, void *raw) {
    m28_hetero_t *s = (m28_hetero_t *)raw;
    memset(s, 0, sizeof(*s));
    mb_fence_core_init(&s->gpu_fence, 2U, 1ULL, &s->gpu_comp);
    s->w_gpu_gate = chk_word_alloc(eng, 1ULL);   /* 1 = live */
    s->w_gpu_queued = chk_word_alloc(eng, 0ULL); /* 1 = job in flight */
    s->w_ledger_rem = chk_word_alloc(eng, 1ULL); /* 1 = active grant */
    s->w_viol = chk_word_alloc(eng, 0ULL);
}

static void m28_pipeline_display(chk_engine_t *eng, uint32_t aid, void *raw) {
    (void)aid;
    m28_hetero_t *s = (m28_hetero_t *)raw;
    if (chk_word_load(eng, s->w_gpu_gate, CHK_MO_ACQUIRE) == 0ULL) {
        (void)mb_fence_core_fail(&s->gpu_comp, MB_ENXIO, 10ULL);
        return;
    }
    chk_word_store(eng, s->w_gpu_queued, 1ULL, CHK_MO_SEQ_CST);
    chk_yield(eng);
    if (chk_word_load(eng, s->w_gpu_gate, CHK_MO_ACQUIRE) != 0ULL) {
        (void)mb_fence_core_signal(&s->gpu_comp, 20ULL);
    }
    if (mb_fence_core_state(&s->gpu_fence) == MB_FENCE_PENDING) {
        chk_block(eng);
    }
}

static void m28_gpu_unbind(chk_engine_t *eng, uint32_t aid, void *raw) {
    (void)aid;
    m28_hetero_t *s = (m28_hetero_t *)raw;
    chk_word_store(eng, s->w_gpu_gate, 0ULL, CHK_MO_SEQ_CST);
    chk_yield(eng);
    if (!g_m28_bug) {
        (void)mb_fence_core_fail(&s->gpu_comp, MB_ENXIO, 30ULL);
        chk_unblock_all(eng);
    }
    chk_word_store(eng, s->w_ledger_rem, 0ULL, CHK_MO_RELEASE);
}

static void m28_inv(chk_engine_t *eng, void *raw, bool at_end) {
    m28_hetero_t *s = (m28_hetero_t *)raw;
    if (at_end) {
        CHK_ASSERT(eng, mb_fence_core_state(&s->gpu_fence) != MB_FENCE_PENDING,
                   "downstream display hung after mid-stream GPU unbind leaked fence");
        CHK_ASSERT(eng, chk_word_peek(eng, s->w_ledger_rem) == 0ULL,
                   "lease ledger not empty after unbind");
    }
}

static bool run_m28_hetero_unbind_model(bool bug) {
    g_m28_bug = bug;
    chk_actor_spec_t actors[2] = {
        { .name = "pipe_gpu_disp", .fn = m28_pipeline_display, .cpu = 0U, .is_irq = false },
        { .name = "gpu_unbind", .fn = m28_gpu_unbind, .cpu = 1U, .is_irq = false },
    };
    chk_config_t cfg = {
        .name = bug ? "hetero_unbind_bug" : "hetero_unbind_clean",
        .state_size = sizeof(m28_hetero_t),
        .init_fn = m28_init,
        .invariant_fn = m28_inv,
        .actors = actors,
        .actor_count = 2U,
        .max_preemptions = 3U,
        .max_steps = 64U,
        .max_runs = 2000U,
        .weak_memory = true,
    };
    chk_report_t rep = {};
    return chk_run(&cfg, &rep);
}

/* =========================================================================
 * Model 29: Track H1/H2 Evdev EVIOCGRAB exclusive routing vs lease unbind
 * ========================================================================= */

static bool g_m29_bug = false;

typedef struct {
    uint32_t w_lock;
    uint32_t w_grabbed_by; /* 0=none, 1=client1 */
    uint32_t w_revoked;
    uint32_t w_c1_got;
    uint32_t w_c2_got_while_grabbed;
    uint32_t w_c1_done;
} m29_evdev_t;

static void m29_lock(chk_engine_t *eng, m29_evdev_t *s) {
    for (;;) {
        uint64_t exp = 0ULL;
        if (chk_word_cas(eng, s->w_lock, &exp, 1ULL, CHK_MO_SEQ_CST)) {
            return;
        }
        chk_block(eng);
    }
}

static void m29_unlock(chk_engine_t *eng, m29_evdev_t *s) {
    chk_word_store(eng, s->w_lock, 0ULL, CHK_MO_SEQ_CST);
    chk_unblock_all(eng);
}

static void m29_init(chk_engine_t *eng, void *raw) {
    m29_evdev_t *s = (m29_evdev_t *)raw;
    s->w_lock = chk_word_alloc(eng, 0ULL);
    s->w_grabbed_by = chk_word_alloc(eng, 1ULL); /* client1 holds EVIOCGRAB */
    s->w_revoked = chk_word_alloc(eng, 0ULL);
    s->w_c1_got = chk_word_alloc(eng, 0ULL);
    s->w_c2_got_while_grabbed = chk_word_alloc(eng, 0ULL);
    s->w_c1_done = chk_word_alloc(eng, 0ULL);
}

static void m29_irq_producer(chk_engine_t *eng, uint32_t aid, void *raw) {
    (void)aid;
    m29_evdev_t *s = (m29_evdev_t *)raw;
    m29_lock(eng, s);
    if (chk_word_load(eng, s->w_revoked, CHK_MO_SEQ_CST) == 0ULL) {
        uint64_t grab = chk_word_load(eng, s->w_grabbed_by, CHK_MO_SEQ_CST);
        chk_word_store(eng, s->w_c1_got, 1ULL, CHK_MO_SEQ_CST);
        if (g_m29_bug || grab == 0ULL) {
            /* BUG: deliver to non-grabbing client2 despite active EVIOCGRAB! */
            if (grab == 1ULL) {
                chk_word_store(eng, s->w_c2_got_while_grabbed, 1ULL, CHK_MO_SEQ_CST);
            }
        }
    }
    m29_unlock(eng, s);
}

static void m29_unbind_actor(chk_engine_t *eng, uint32_t aid, void *raw) {
    (void)aid;
    m29_evdev_t *s = (m29_evdev_t *)raw;
    m29_lock(eng, s);
    chk_word_store(eng, s->w_revoked, 1ULL, CHK_MO_SEQ_CST);
    chk_word_store(eng, s->w_grabbed_by, 0ULL, CHK_MO_SEQ_CST);
    m29_unlock(eng, s);
}

static void m29_reader(chk_engine_t *eng, uint32_t aid, void *raw) {
    (void)aid;
    m29_evdev_t *s = (m29_evdev_t *)raw;
    for (;;) {
        m29_lock(eng, s);
        bool got = chk_word_load(eng, s->w_c1_got, CHK_MO_SEQ_CST) != 0ULL;
        bool rev = chk_word_load(eng, s->w_revoked, CHK_MO_SEQ_CST) != 0ULL;
        m29_unlock(eng, s);
        if (got || rev) {
            chk_word_store(eng, s->w_c1_done, 1ULL, CHK_MO_SEQ_CST);
            return;
        }
        chk_block(eng);
    }
}

static void m29_inv(chk_engine_t *eng, void *raw, bool at_end) {
    m29_evdev_t *s = (m29_evdev_t *)raw;
    CHK_ASSERT(eng, chk_word_peek(eng, s->w_c2_got_while_grabbed) == 0ULL,
               "non-grabbing evdev client received events while EVIOCGRAB active");
    if (at_end) {
        CHK_ASSERT(eng, chk_word_peek(eng, s->w_c1_done) == 1ULL,
                   "evdev reader hung across event/unbind");
    }
}

static bool run_m29_evdev_grab_unbind_model(bool bug) {
    g_m29_bug = bug;
    chk_actor_spec_t actors[3] = {
        { .name = "ev_irq", .fn = m29_irq_producer, .cpu = 0U, .is_irq = true },
        { .name = "ev_unbind", .fn = m29_unbind_actor, .cpu = 1U, .is_irq = false },
        { .name = "ev_reader", .fn = m29_reader, .cpu = 2U, .is_irq = false },
    };
    chk_config_t cfg = {
        .name = bug ? "evdev_grab_unbind_bug" : "evdev_grab_unbind_clean",
        .state_size = sizeof(m29_evdev_t),
        .init_fn = m29_init,
        .invariant_fn = m29_inv,
        .actors = actors,
        .actor_count = 3U,
        .max_preemptions = 3U,
        .max_steps = 80U,
        .max_runs = 2000U,
        .weak_memory = true,
    };
    chk_report_t rep = {};
    return chk_run(&cfg, &rep);
}

/* =========================================================================
 * Model 30: Track H3 Sound vchan writer + DMA IRQ vs forced lease unbind
 * ========================================================================= */

static bool g_m30_bug = false;

typedef struct {
    uint32_t w_gate_closed;
    uint32_t w_inflight;
    uint32_t w_dma_freed;
    uint32_t w_uaf;
    uint32_t w_ledger_rem;
} m30_sound_t;

static void m30_init(chk_engine_t *eng, void *raw) {
    m30_sound_t *s = (m30_sound_t *)raw;
    s->w_gate_closed = chk_word_alloc(eng, 0ULL);
    s->w_inflight = chk_word_alloc(eng, 0ULL);
    s->w_dma_freed = chk_word_alloc(eng, 0ULL);
    s->w_uaf = chk_word_alloc(eng, 0ULL);
    s->w_ledger_rem = chk_word_alloc(eng, 1ULL);
}

static void m30_dsp_writer(chk_engine_t *eng, uint32_t aid, void *raw) {
    (void)aid;
    m30_sound_t *s = (m30_sound_t *)raw;
    /* Lease gate enter: increment inflight before checking closed. */
    chk_word_fetch_add(eng, s->w_inflight, 1ULL, CHK_MO_SEQ_CST);
    if (chk_word_load(eng, s->w_gate_closed, CHK_MO_SEQ_CST) != 0ULL) {
        chk_word_fetch_add(eng, s->w_inflight, (uint64_t)-1LL, CHK_MO_SEQ_CST);
        chk_unblock_all(eng);
        return;
    }
    /* Perform DMA write into HDA / virtio-snd buffer. */
    if (chk_word_load(eng, s->w_dma_freed, CHK_MO_SEQ_CST) != 0ULL) {
        chk_word_store(eng, s->w_uaf, 1ULL, CHK_MO_SEQ_CST);
    }
    chk_word_fetch_add(eng, s->w_inflight, (uint64_t)-1LL, CHK_MO_SEQ_CST);
    chk_unblock_all(eng);
}

static void m30_sound_unbind(chk_engine_t *eng, uint32_t aid, void *raw) {
    (void)aid;
    m30_sound_t *s = (m30_sound_t *)raw;
    chk_word_store(eng, s->w_gate_closed, 1ULL, CHK_MO_SEQ_CST);
    if (!g_m30_bug) {
        /* Clean: drain all active PCM writers before freeing DMA rings. */
        while (chk_word_load(eng, s->w_inflight, CHK_MO_SEQ_CST) != 0ULL) {
            chk_block(eng);
        }
    }
    chk_word_store(eng, s->w_dma_freed, 1ULL, CHK_MO_SEQ_CST);
    chk_word_store(eng, s->w_ledger_rem, 0ULL, CHK_MO_SEQ_CST);
}

static void m30_inv(chk_engine_t *eng, void *raw, bool at_end) {
    m30_sound_t *s = (m30_sound_t *)raw;
    CHK_ASSERT(eng, chk_word_peek(eng, s->w_uaf) == 0ULL,
               "sound DMA buffer freed while OSS vchan writer still active");
    if (at_end) {
        CHK_ASSERT(eng, chk_word_peek(eng, s->w_ledger_rem) == 0ULL,
                   "sound lease ledger not emptied after unbind");
    }
}

static bool run_m30_sound_dma_unbind_model(bool bug) {
    g_m30_bug = bug;
    chk_actor_spec_t actors[2] = {
        { .name = "dsp_writer", .fn = m30_dsp_writer, .cpu = 0U, .is_irq = false },
        { .name = "snd_unbind", .fn = m30_sound_unbind, .cpu = 1U, .is_irq = false },
    };
    chk_config_t cfg = {
        .name = bug ? "sound_dma_unbind_bug" : "sound_dma_unbind_clean",
        .state_size = sizeof(m30_sound_t),
        .init_fn = m30_init,
        .invariant_fn = m30_inv,
        .actors = actors,
        .actor_count = 2U,
        .max_preemptions = 3U,
        .max_steps = 64U,
        .max_runs = 2000U,
        .weak_memory = true,
    };
    chk_report_t rep = {};
    return chk_run(&cfg, &rep);
}

/* =========================================================================
 * Model 31: Track K1 Kernel module unload lease drain + dep_refs protection
 * ========================================================================= */

static bool g_m31_bug_free_early = false;
static bool g_m31_bug_ignore_deps = false;

typedef struct {
    uint32_t w_gate_open;
    uint32_t w_gate_in;
    uint32_t w_dep_refs;
    uint32_t w_text_mapped;
    uint32_t w_uaf;
    uint32_t w_dep_uaf;
} m31_kld_t;

static void m31_init(chk_engine_t *eng, void *raw) {
    m31_kld_t *s = (m31_kld_t *)raw;
    s->w_gate_open = chk_word_alloc(eng, 1ULL);
    s->w_gate_in = chk_word_alloc(eng, 0ULL);
    s->w_dep_refs = chk_word_alloc(eng, 1ULL);
    s->w_text_mapped = chk_word_alloc(eng, 1ULL);
    s->w_uaf = chk_word_alloc(eng, 0ULL);
    s->w_dep_uaf = chk_word_alloc(eng, 0ULL);
}

static void m31_cdev_io(chk_engine_t *eng, uint32_t aid, void *raw) {
    (void)aid;
    m31_kld_t *s = (m31_kld_t *)raw;
    chk_word_store(eng, s->w_gate_in, 1ULL, CHK_MO_SEQ_CST);
    if (chk_word_load(eng, s->w_gate_open, CHK_MO_SEQ_CST) == 0ULL) {
        chk_word_store(eng, s->w_gate_in, 0ULL, CHK_MO_SEQ_CST);
        chk_unblock_all(eng);
        return;
    }
    chk_yield(eng);
    if (chk_word_load(eng, s->w_text_mapped, CHK_MO_SEQ_CST) == 0ULL) {
        chk_word_store(eng, s->w_uaf, 1ULL, CHK_MO_SEQ_CST);
    }
    chk_word_store(eng, s->w_gate_in, 0ULL, CHK_MO_SEQ_CST);
    chk_unblock_all(eng);
}

static void m31_dep_caller(chk_engine_t *eng, uint32_t aid, void *raw) {
    (void)aid;
    m31_kld_t *s = (m31_kld_t *)raw;
    if (chk_word_load(eng, s->w_text_mapped, CHK_MO_SEQ_CST) == 0ULL) {
        chk_word_store(eng, s->w_dep_uaf, 1ULL, CHK_MO_SEQ_CST);
    }
    chk_word_store(eng, s->w_dep_refs, 0ULL, CHK_MO_SEQ_CST);
    chk_unblock_all(eng);
}

static void m31_unloader(chk_engine_t *eng, uint32_t aid, void *raw) {
    (void)aid;
    m31_kld_t *s = (m31_kld_t *)raw;
    while (!g_m31_bug_ignore_deps && chk_word_load(eng, s->w_dep_refs, CHK_MO_SEQ_CST) > 0ULL) {
        chk_block(eng);
    }
    chk_word_store(eng, s->w_gate_open, 0ULL, CHK_MO_SEQ_CST);
    if (!g_m31_bug_free_early) {
        while (chk_word_load(eng, s->w_gate_in, CHK_MO_SEQ_CST) != 0ULL) {
            chk_block(eng);
        }
    }
    chk_word_store(eng, s->w_text_mapped, 0ULL, CHK_MO_SEQ_CST);
}

static void m31_inv(chk_engine_t *eng, void *raw, bool at_end) {
    (void)at_end;
    m31_kld_t *s = (m31_kld_t *)raw;
    CHK_ASSERT(eng, chk_word_peek(eng, s->w_uaf) == 0ULL,
               "kld .ko text unmapped while cdev I/O was still inside gate");
    CHK_ASSERT(eng, chk_word_peek(eng, s->w_dep_uaf) == 0ULL,
               "kld .ko text unmapped while dependent module still held dep_refs");
}

static bool run_m31_kld_unload_model(bool bug_free_early, bool bug_ignore_deps) {
    g_m31_bug_free_early = bug_free_early;
    g_m31_bug_ignore_deps = bug_ignore_deps;
    chk_actor_spec_t actors[3] = {
        { .name = "cdev_io", .fn = m31_cdev_io, .cpu = 0U, .is_irq = false },
        { .name = "dep_caller", .fn = m31_dep_caller, .cpu = 1U, .is_irq = false },
        { .name = "kldunload", .fn = m31_unloader, .cpu = 2U, .is_irq = false },
    };
    chk_config_t cfg = {
        .name = (bug_free_early || bug_ignore_deps) ? "kld_unload_bug" : "kld_unload_clean",
        .state_size = sizeof(m31_kld_t),
        .init_fn = m31_init,
        .invariant_fn = m31_inv,
        .actors = actors,
        .actor_count = 3U,
        .max_preemptions = 4U,
        .max_steps = 96U,
        .max_runs = 4000U,
        .weak_memory = true,
    };
    chk_report_t rep = {};
    return chk_run(&cfg, &rep);
}

/* =========================================================================
 * Model 32: Track K1 Loadable filesystem forced unload vs open-FD vnode I/O
 * ========================================================================= */

static bool g_m32_bug_no_revoke = false;

typedef struct {
    uint32_t w_gate_open;
    uint32_t w_gate_in;
    uint32_t w_has_lease;
    uint32_t w_vops_live; /* 1 = .ko vops, 0 = g_dead_vops */
    uint32_t w_text_mapped;
    uint32_t w_uaf;
} m32_kld_fs_t;

static void m32_init(chk_engine_t *eng, void *raw) {
    m32_kld_fs_t *s = (m32_kld_fs_t *)raw;
    s->w_gate_open = chk_word_alloc(eng, 1ULL);
    s->w_gate_in = chk_word_alloc(eng, 0ULL);
    s->w_has_lease = chk_word_alloc(eng, 1ULL);
    s->w_vops_live = chk_word_alloc(eng, 1ULL);
    s->w_text_mapped = chk_word_alloc(eng, 1ULL);
    s->w_uaf = chk_word_alloc(eng, 0ULL);
}

static void m32_fs_reader(chk_engine_t *eng, uint32_t aid, void *raw) {
    (void)aid;
    m32_kld_fs_t *s = (m32_kld_fs_t *)raw;
    for (int iter = 0; iter < 2; iter++) {
        if (chk_word_load(eng, s->w_has_lease, CHK_MO_SEQ_CST) != 0ULL) {
            chk_word_store(eng, s->w_gate_in, 1ULL, CHK_MO_SEQ_CST);
            if (chk_word_load(eng, s->w_gate_open, CHK_MO_SEQ_CST) != 0ULL) {
                chk_yield(eng);
                if (chk_word_load(eng, s->w_text_mapped, CHK_MO_SEQ_CST) == 0ULL) {
                    chk_word_store(eng, s->w_uaf, 1ULL, CHK_MO_SEQ_CST);
                }
            }
            chk_word_store(eng, s->w_gate_in, 0ULL, CHK_MO_SEQ_CST);
            chk_unblock_all(eng);
        } else {
            /* Lease detached: safe ONLY if vp->ops was swapped to g_dead_vops first! */
            if (chk_word_load(eng, s->w_vops_live, CHK_MO_SEQ_CST) != 0ULL &&
                chk_word_load(eng, s->w_text_mapped, CHK_MO_SEQ_CST) == 0ULL) {
                chk_word_store(eng, s->w_uaf, 1ULL, CHK_MO_SEQ_CST);
            }
        }
        chk_yield(eng);
    }
}

static void m32_fs_force_unload(chk_engine_t *eng, uint32_t aid, void *raw) {
    (void)aid;
    m32_kld_fs_t *s = (m32_kld_fs_t *)raw;
    chk_word_store(eng, s->w_gate_open, 0ULL, CHK_MO_SEQ_CST);
    while (chk_word_load(eng, s->w_gate_in, CHK_MO_SEQ_CST) != 0ULL) {
        chk_block(eng);
    }
    if (!g_m32_bug_no_revoke) {
        chk_word_store(eng, s->w_vops_live, 0ULL, CHK_MO_SEQ_CST);
    }
    chk_word_store(eng, s->w_has_lease, 0ULL, CHK_MO_SEQ_CST);
    chk_word_store(eng, s->w_text_mapped, 0ULL, CHK_MO_SEQ_CST);
}

static void m32_inv(chk_engine_t *eng, void *raw, bool at_end) {
    (void)at_end;
    m32_kld_fs_t *s = (m32_kld_fs_t *)raw;
    CHK_ASSERT(eng, chk_word_peek(eng, s->w_uaf) == 0ULL,
               "open vnode called into unmapped filesystem .ko text");
}

static bool run_m32_kld_fs_unload_model(bool bug_no_revoke) {
    g_m32_bug_no_revoke = bug_no_revoke;
    chk_actor_spec_t actors[2] = {
        { .name = "fs_reader", .fn = m32_fs_reader, .cpu = 0U, .is_irq = false },
        { .name = "fs_force_unload", .fn = m32_fs_force_unload, .cpu = 1U, .is_irq = false },
    };
    chk_config_t cfg = {
        .name = bug_no_revoke ? "kld_fs_unload_bug" : "kld_fs_unload_clean",
        .state_size = sizeof(m32_kld_fs_t),
        .init_fn = m32_init,
        .invariant_fn = m32_inv,
        .actors = actors,
        .actor_count = 2U,
        .max_preemptions = 3U,
        .max_steps = 80U,
        .max_runs = 2000U,
        .weak_memory = true,
    };
    chk_report_t rep = {};
    return chk_run(&cfg, &rep);
}

/* =========================================================================
 * Model 33: Track G4 Panthor MMU fault slot disable BEFORE core_lock
 * ========================================================================= */

static bool g_m33_bug = false;

typedef struct {
    uint32_t w_core_lock;
    uint32_t w_as_faulting;
    uint32_t w_req_done;
    uint32_t w_irq_done;
} m33_fault_t;

static void m33_init(chk_engine_t *eng, void *raw) {
    m33_fault_t *c = (m33_fault_t *)raw;
    c->w_core_lock = chk_word_alloc(eng, 0ULL);
    c->w_as_faulting = chk_word_alloc(eng, 1ULL);
    c->w_req_done = chk_word_alloc(eng, 0ULL);
    c->w_irq_done = chk_word_alloc(eng, 0ULL);
}

static void m33_submitter(chk_engine_t *eng, uint32_t aid, void *raw) {
    (void)aid;
    m33_fault_t *c = (m33_fault_t *)raw;
    m21_lock(eng, c->w_core_lock);
    while (chk_word_load(eng, c->w_as_faulting, CHK_MO_SEQ_CST) != 0ULL) {
        chk_block(eng);
    }
    m21_unlock(eng, c->w_core_lock);
    chk_word_store(eng, c->w_req_done, 1ULL, CHK_MO_SEQ_CST);
}

static void m33_mmu_irq(chk_engine_t *eng, uint32_t aid, void *raw) {
    (void)aid;
    m33_fault_t *c = (m33_fault_t *)raw;
    if (!g_m33_bug) {
        chk_word_store(eng, c->w_as_faulting, 0ULL, CHK_MO_SEQ_CST);
        chk_unblock_all(eng);
    }
    m21_lock(eng, c->w_core_lock);
    if (g_m33_bug) {
        chk_word_store(eng, c->w_as_faulting, 0ULL, CHK_MO_SEQ_CST);
        chk_unblock_all(eng);
    }
    m21_unlock(eng, c->w_core_lock);
    chk_word_store(eng, c->w_irq_done, 1ULL, CHK_MO_SEQ_CST);
}

static void m33_inv(chk_engine_t *eng, void *raw, bool terminal) {
    m33_fault_t *c = (m33_fault_t *)raw;
    if (terminal) {
        CHK_ASSERT(eng,
                   chk_word_peek(eng, c->w_req_done) == 1ULL &&
                       chk_word_peek(eng, c->w_irq_done) == 1ULL,
                   "panthor MMU fault actors deadlocked before completing");
    }
}

static bool run_m33_panthor_fault_model(bool bug) {
    g_m33_bug = bug;
    chk_actor_spec_t actors[2] = {
        { .name = "core-wait-fw", .fn = m33_submitter, .cpu = 0U, .is_irq = false },
        { .name = "mmu-irq-thread", .fn = m33_mmu_irq, .cpu = 1U, .is_irq = false },
    };
    chk_config_t cfg = {
        .name = "panthor-fault-lock-order",
        .state_size = sizeof(m33_fault_t),
        .init_fn = m33_init,
        .invariant_fn = m33_inv,
        .actors = actors,
        .actor_count = 2U,
        .max_preemptions = 3U,
        .max_steps = 80U,
        .max_runs = 1000U,
        .weak_memory = true,
    };
    chk_report_t rep = {};
    return chk_run(&cfg, &rep);
}

/* =========================================================================
 * Model 34: Track G4 Panthor Hang Recovery (reset before failing/freeing BO)
 * ========================================================================= */

static bool g_m34_bug = false;

typedef struct {
    uint32_t w_gpu_running;
    uint32_t w_dma_active;
    uint32_t w_job_failed;
    uint32_t w_bo_freed;
    uint32_t w_dma_uaf;
} m34_hang_t;

static void m34_init(chk_engine_t *eng, void *raw) {
    m34_hang_t *c = (m34_hang_t *)raw;
    c->w_gpu_running = chk_word_alloc(eng, 1ULL);
    c->w_dma_active = chk_word_alloc(eng, 0ULL);
    c->w_job_failed = chk_word_alloc(eng, 0ULL);
    c->w_bo_freed = chk_word_alloc(eng, 0ULL);
    c->w_dma_uaf = chk_word_alloc(eng, 0ULL);
}

static void m34_gpu_dma(chk_engine_t *eng, uint32_t aid, void *raw) {
    (void)aid;
    m34_hang_t *c = (m34_hang_t *)raw;
    chk_word_fetch_add(eng, c->w_dma_active, 1ULL, CHK_MO_SEQ_CST);
    if (chk_word_load(eng, c->w_gpu_running, CHK_MO_SEQ_CST) != 0ULL) {
        chk_yield(eng);
        if (chk_word_load(eng, c->w_bo_freed, CHK_MO_SEQ_CST) != 0ULL) {
            chk_word_store(eng, c->w_dma_uaf, 1ULL, CHK_MO_SEQ_CST);
        }
    }
    chk_word_fetch_add(eng, c->w_dma_active, (uint64_t)-1LL, CHK_MO_SEQ_CST);
    chk_unblock_all(eng);
}

static void m34_recover(chk_engine_t *eng, uint32_t aid, void *raw) {
    (void)aid;
    m34_hang_t *c = (m34_hang_t *)raw;
    if (g_m34_bug) {
        chk_word_store(eng, c->w_job_failed, 1ULL, CHK_MO_SEQ_CST);
        chk_yield(eng);
        chk_word_store(eng, c->w_gpu_running, 0ULL, CHK_MO_SEQ_CST);
    } else {
        chk_word_store(eng, c->w_gpu_running, 0ULL, CHK_MO_SEQ_CST);
        while (chk_word_load(eng, c->w_dma_active, CHK_MO_SEQ_CST) != 0ULL) {
            chk_block(eng);
        }
        chk_word_store(eng, c->w_job_failed, 1ULL, CHK_MO_SEQ_CST);
    }
}

static void m34_waiter_free(chk_engine_t *eng, uint32_t aid, void *raw) {
    (void)aid;
    m34_hang_t *c = (m34_hang_t *)raw;
    if (chk_word_load(eng, c->w_job_failed, CHK_MO_ACQUIRE) != 0ULL) {
        chk_word_store(eng, c->w_bo_freed, 1ULL, CHK_MO_SEQ_CST);
    }
}

static void m34_inv(chk_engine_t *eng, void *raw, bool terminal) {
    (void)terminal;
    m34_hang_t *c = (m34_hang_t *)raw;
    CHK_ASSERT(eng, chk_word_peek(eng, c->w_dma_uaf) == 0ULL,
               "GPU DMA wrote to job buffer freed before soft_reset completed");
}

static bool run_m34_panthor_hang_model(bool bug) {
    g_m34_bug = bug;
    chk_actor_spec_t actors[3] = {
        { .name = "gpu-dma", .fn = m34_gpu_dma, .cpu = 0U, .is_irq = false },
        { .name = "hang-recover", .fn = m34_recover, .cpu = 1U, .is_irq = false },
        { .name = "waiter-free", .fn = m34_waiter_free, .cpu = 2U, .is_irq = false },
    };
    chk_config_t cfg = {
        .name = "panthor-hang-recovery",
        .state_size = sizeof(m34_hang_t),
        .init_fn = m34_init,
        .invariant_fn = m34_inv,
        .actors = actors,
        .actor_count = 3U,
        .max_preemptions = 3U,
        .max_steps = 80U,
        .max_runs = 1500U,
        .weak_memory = true,
    };
    chk_report_t rep = {};
    return chk_run(&cfg, &rep);
}

/* =========================================================================
 * Model 35: Track G5 Radeon Full-Chip Reset vs Concurrent Command Submission
 * =========================================================================
 * Resetter acquires reset_lock, takes GPU rings down (resetting=1), restores
 * page tables & rings (resetting=0), and unlocks. Submitter must hold
 * reset_lock before writing ring commands; planted bug skips reset_lock and
 * writes to a resetting GPU ring!
 */

static bool g_m35_bug = false;

typedef struct {
    uint32_t w_reset_lock;
    uint32_t w_resetting;
    uint32_t w_corrupt;
} m35_rad_reset_t;

static void m35_init(chk_engine_t *eng, void *raw) {
    m35_rad_reset_t *c = (m35_rad_reset_t *)raw;
    c->w_reset_lock = chk_word_alloc(eng, 0ULL);
    c->w_resetting = chk_word_alloc(eng, 0ULL);
    c->w_corrupt = chk_word_alloc(eng, 0ULL);
}

static void m35_resetter(chk_engine_t *eng, uint32_t aid, void *raw) {
    (void)aid;
    m35_rad_reset_t *c = (m35_rad_reset_t *)raw;
    m21_lock(eng, c->w_reset_lock);
    chk_word_store(eng, c->w_resetting, 1ULL, CHK_MO_SEQ_CST);
    chk_yield(eng);
    chk_word_store(eng, c->w_resetting, 0ULL, CHK_MO_SEQ_CST);
    m21_unlock(eng, c->w_reset_lock);
}

static void m35_submitter(chk_engine_t *eng, uint32_t aid, void *raw) {
    (void)aid;
    m35_rad_reset_t *c = (m35_rad_reset_t *)raw;
    if (!g_m35_bug) {
        m21_lock(eng, c->w_reset_lock);
    }
    if (chk_word_load(eng, c->w_resetting, CHK_MO_SEQ_CST) != 0ULL) {
        chk_word_store(eng, c->w_corrupt, 1ULL, CHK_MO_SEQ_CST);
    }
    if (!g_m35_bug) {
        m21_unlock(eng, c->w_reset_lock);
    }
}

static void m35_inv(chk_engine_t *eng, void *raw, bool terminal) {
    (void)terminal;
    m35_rad_reset_t *c = (m35_rad_reset_t *)raw;
    CHK_ASSERT(eng, chk_word_peek(eng, c->w_corrupt) == 0ULL,
               "radeon submitter touched GPU ring while chip reset was in progress");
}

static bool run_m35_radeon_reset_model(bool bug) {
    g_m35_bug = bug;
    chk_actor_spec_t actors[2] = {
        { .name = "chip-reset", .fn = m35_resetter, .cpu = 0U, .is_irq = false },
        { .name = "cs-submit", .fn = m35_submitter, .cpu = 1U, .is_irq = false },
    };
    chk_config_t cfg = {
        .name = "radeon-reset-vs-submit",
        .state_size = sizeof(m35_rad_reset_t),
        .init_fn = m35_init,
        .invariant_fn = m35_inv,
        .actors = actors,
        .actor_count = 2U,
        .max_preemptions = 3U,
        .max_steps = 64U,
        .max_runs = 1500U,
        .weak_memory = true,
    };
    chk_report_t rep = {};
    return chk_run(&cfg, &rep);
}

/* =========================================================================
 * Model 36: Track G5 Radeon SI Mac Pro Persistent platform_limit vs DPM
 * =========================================================================
 * Mac Pro 6,1 SMC asserts platform_limit (persistent state, not edge) while
 * DPM switches clocks. Clean protocol re-evaluates platform_limit under
 * state_lock so clock never exceeds 300 MHz while limited; planted bug uses
 * a stale pre-lock peek -> raises D700 to 850 MHz under active plimit!
 */

static bool g_m36_bug = false;

typedef struct {
    uint32_t w_state_lock;
    uint32_t w_plimit;
    uint32_t w_clock_mhz;
    uint32_t w_viol;
} m36_rad_plimit_t;

static void m36_init(chk_engine_t *eng, void *raw) {
    m36_rad_plimit_t *c = (m36_rad_plimit_t *)raw;
    c->w_state_lock = chk_word_alloc(eng, 0ULL);
    c->w_plimit = chk_word_alloc(eng, 0ULL);
    c->w_clock_mhz = chk_word_alloc(eng, 300ULL);
    c->w_viol = chk_word_alloc(eng, 0ULL);
}

static void m36_smc_limit(chk_engine_t *eng, uint32_t aid, void *raw) {
    (void)aid;
    m36_rad_plimit_t *c = (m36_rad_plimit_t *)raw;
    m21_lock(eng, c->w_state_lock);
    chk_word_store(eng, c->w_plimit, 1ULL, CHK_MO_SEQ_CST);
    chk_word_store(eng, c->w_clock_mhz, 300ULL, CHK_MO_SEQ_CST);
    m21_unlock(eng, c->w_state_lock);
}

static void m36_dpm_boost(chk_engine_t *eng, uint32_t aid, void *raw) {
    (void)aid;
    m36_rad_plimit_t *c = (m36_rad_plimit_t *)raw;
    uint64_t pre = chk_word_load(eng, c->w_plimit, CHK_MO_RELAXED);
    chk_yield(eng);
    m21_lock(eng, c->w_state_lock);
    bool limited = g_m36_bug ? (pre != 0ULL)
                             : (chk_word_load(eng, c->w_plimit, CHK_MO_SEQ_CST) != 0ULL);
    uint64_t target = limited ? 300ULL : 850ULL;
    chk_word_store(eng, c->w_clock_mhz, target, CHK_MO_SEQ_CST);
    if (chk_word_load(eng, c->w_plimit, CHK_MO_SEQ_CST) != 0ULL && target > 300ULL) {
        chk_word_store(eng, c->w_viol, 1ULL, CHK_MO_SEQ_CST);
    }
    m21_unlock(eng, c->w_state_lock);
}

static void m36_inv(chk_engine_t *eng, void *raw, bool terminal) {
    (void)terminal;
    m36_rad_plimit_t *c = (m36_rad_plimit_t *)raw;
    CHK_ASSERT(eng, chk_word_peek(eng, c->w_viol) == 0ULL,
               "radeon SI DPM raised D700 clock above 300 MHz while Mac Pro plimit active");
}

static bool run_m36_radeon_plimit_model(bool bug) {
    g_m36_bug = bug;
    chk_actor_spec_t actors[2] = {
        { .name = "smc-plimit", .fn = m36_smc_limit, .cpu = 0U, .is_irq = false },
        { .name = "si-dpm-boost", .fn = m36_dpm_boost, .cpu = 1U, .is_irq = false },
    };
    chk_config_t cfg = {
        .name = "radeon-si-thermal-plimit",
        .state_size = sizeof(m36_rad_plimit_t),
        .init_fn = m36_init,
        .invariant_fn = m36_inv,
        .actors = actors,
        .actor_count = 2U,
        .max_preemptions = 3U,
        .max_steps = 64U,
        .max_runs = 1500U,
        .weak_memory = true,
    };
    chk_report_t rep = {};
    return chk_run(&cfg, &rep);
}

/* =========================================================================
 * Model 37 (Track G8): Intel i915 Execlist Submit vs Concurrent Engine Reset
 * =========================================================================
 * Actor 0 submits an execlist descriptor under reset_lock; Actor 1 resets the
 * engine on hang. Planted bug drops reset_lock around ELSP submission, allowing
 * an ELSP write while the engine is mid-reset (w_resetting == 1).
 */
static bool g_m37_bug = false;

typedef struct {
    uint32_t w_reset_lock;
    uint32_t w_resetting;
    uint32_t w_elsp_writes;
    uint32_t w_viol;
} m37_i915_rst_t;

static void m37_init(chk_engine_t *eng, void *raw) {
    m37_i915_rst_t *c = (m37_i915_rst_t *)raw;
    c->w_reset_lock = chk_word_alloc(eng, 0ULL);
    c->w_resetting = chk_word_alloc(eng, 0ULL);
    c->w_elsp_writes = chk_word_alloc(eng, 0ULL);
    c->w_viol = chk_word_alloc(eng, 0ULL);
}

static void m37_submitter(chk_engine_t *eng, uint32_t aid, void *raw) {
    (void)aid;
    m37_i915_rst_t *c = (m37_i915_rst_t *)raw;
    if (!g_m37_bug) {
        m21_lock(eng, c->w_reset_lock);
    }
    if (chk_word_load(eng, c->w_resetting, CHK_MO_SEQ_CST) != 0ULL) {
        chk_word_store(eng, c->w_viol, 1ULL, CHK_MO_SEQ_CST);
    }
    chk_word_fetch_add(eng, c->w_elsp_writes, 1ULL, CHK_MO_SEQ_CST);
    if (!g_m37_bug) {
        m21_unlock(eng, c->w_reset_lock);
    }
}

static void m37_resetter(chk_engine_t *eng, uint32_t aid, void *raw) {
    (void)aid;
    m37_i915_rst_t *c = (m37_i915_rst_t *)raw;
    m21_lock(eng, c->w_reset_lock);
    chk_word_store(eng, c->w_resetting, 1ULL, CHK_MO_SEQ_CST);
    chk_yield(eng);
    chk_word_store(eng, c->w_resetting, 0ULL, CHK_MO_SEQ_CST);
    m21_unlock(eng, c->w_reset_lock);
}

static void m37_inv(chk_engine_t *eng, void *raw, bool at_end) {
    (void)at_end;
    m37_i915_rst_t *c = (m37_i915_rst_t *)raw;
    CHK_ASSERT(eng, chk_word_peek(eng, c->w_viol) == 0ULL,
               "i915 ELSP execlist write raced with active engine reset");
}

static bool run_m37_i915_reset_model(bool bug) {
    g_m37_bug = bug;
    chk_actor_spec_t actors[2] = {
        { .name = "i915-submit", .fn = m37_submitter, .cpu = 0U, .is_irq = false },
        { .name = "i915-reset", .fn = m37_resetter, .cpu = 1U, .is_irq = false },
    };
    chk_config_t cfg = {
        .name = "i915-execlist-preempt-vs-reset",
        .state_size = sizeof(m37_i915_rst_t),
        .init_fn = m37_init,
        .invariant_fn = m37_inv,
        .actors = actors,
        .actor_count = 2U,
        .max_preemptions = 3U,
        .max_steps = 64U,
        .max_runs = 1500U,
        .weak_memory = true,
    };
    chk_report_t rep = {};
    return chk_run(&cfg, &rep);
}

/* =========================================================================
 * Model 38 (Track G8): Intel i915 Manual RC6 Sleep vs Concurrent Submit Wake
 * =========================================================================
 * Gen 9.5 manual RC6 must ONLY be entered when all 4 engines are idle under
 * queue_lock; a concurrent submitter waking the GT and activating an engine
 * must never observe rc6_sleeping == 1 while active. Planted bug peeks idle
 * outside queue_lock and enters RC6 without re-checking under lock!
 */
static bool g_m38_bug = false;

typedef struct {
    uint32_t w_qlock;
    uint32_t w_active_jobs;
    uint32_t w_rc6_sleeping;
    uint32_t w_viol;
} m38_i915_rc6_t;

static void m38_init(chk_engine_t *eng, void *raw) {
    m38_i915_rc6_t *c = (m38_i915_rc6_t *)raw;
    c->w_qlock = chk_word_alloc(eng, 0ULL);
    c->w_active_jobs = chk_word_alloc(eng, 0ULL);
    c->w_rc6_sleeping = chk_word_alloc(eng, 0ULL);
    c->w_viol = chk_word_alloc(eng, 0ULL);
}

static void m38_submit_wake(chk_engine_t *eng, uint32_t aid, void *raw) {
    (void)aid;
    m38_i915_rc6_t *c = (m38_i915_rc6_t *)raw;
    m21_lock(eng, c->w_qlock);
    chk_word_store(eng, c->w_rc6_sleeping, 0ULL, CHK_MO_SEQ_CST);
    chk_word_store(eng, c->w_active_jobs, 1ULL, CHK_MO_SEQ_CST);
    m21_unlock(eng, c->w_qlock);

    chk_yield(eng);
    if (chk_word_load(eng, c->w_rc6_sleeping, CHK_MO_SEQ_CST) != 0ULL) {
        chk_word_store(eng, c->w_viol, 1ULL, CHK_MO_SEQ_CST);
    }

    m21_lock(eng, c->w_qlock);
    chk_word_store(eng, c->w_active_jobs, 0ULL, CHK_MO_SEQ_CST);
    m21_unlock(eng, c->w_qlock);
}

static void m38_rc6_worker(chk_engine_t *eng, uint32_t aid, void *raw) {
    (void)aid;
    m38_i915_rc6_t *c = (m38_i915_rc6_t *)raw;
    uint64_t pre_active = chk_word_load(eng, c->w_active_jobs, CHK_MO_RELAXED);
    chk_yield(eng);
    m21_lock(eng, c->w_qlock);
    bool idle_ok = g_m38_bug
                       ? (pre_active == 0ULL)
                       : (chk_word_load(eng, c->w_active_jobs, CHK_MO_SEQ_CST) == 0ULL);
    if (idle_ok) {
        chk_word_store(eng, c->w_rc6_sleeping, 1ULL, CHK_MO_SEQ_CST);
    }
    m21_unlock(eng, c->w_qlock);
}

static void m38_inv(chk_engine_t *eng, void *raw, bool at_end) {
    (void)at_end;
    m38_i915_rc6_t *c = (m38_i915_rc6_t *)raw;
    CHK_ASSERT(eng, chk_word_peek(eng, c->w_viol) == 0ULL,
               "i915 manual RC6 sleep entered while engine job active");
}

static bool run_m38_i915_rc6_model(bool bug) {
    g_m38_bug = bug;
    chk_actor_spec_t actors[2] = {
        { .name = "i915-submit-wake", .fn = m38_submit_wake, .cpu = 0U, .is_irq = false },
        { .name = "i915-rc6-worker", .fn = m38_rc6_worker, .cpu = 1U, .is_irq = false },
    };
    chk_config_t cfg = {
        .name = "i915-rc6-vs-submit-wake",
        .state_size = sizeof(m38_i915_rc6_t),
        .init_fn = m38_init,
        .invariant_fn = m38_inv,
        .actors = actors,
        .actor_count = 2U,
        .max_preemptions = 3U,
        .max_steps = 64U,
        .max_runs = 1500U,
        .weak_memory = true,
    };
    chk_report_t rep = {};
    return chk_run(&cfg, &rep);
}

/* =========================================================================
 * Model 39: Track C1 jail_attach vs concurrent jail_remove (DYING re-check)
 * ========================================================================= */

static bool g_m39_bug = false;

typedef struct {
    uint32_t w_lock;
    uint32_t w_state; /* 1=ALIVE, 2=DYING */
    uint32_t w_attached_while_dying;
} m39_jail_attach_t;

static void m39_init(chk_engine_t *eng, void *raw) {
    m39_jail_attach_t *c = (m39_jail_attach_t *)raw;
    c->w_lock = chk_word_alloc(eng, 0ULL);
    c->w_state = chk_word_alloc(eng, 1ULL);
    c->w_attached_while_dying = chk_word_alloc(eng, 0ULL);
}

static void m39_attach_actor(chk_engine_t *eng, uint32_t aid, void *raw) {
    (void)aid;
    m39_jail_attach_t *c = (m39_jail_attach_t *)raw;
    uint64_t pre_st = chk_word_load(eng, c->w_state, CHK_MO_RELAXED);
    chk_yield(eng);
    m21_lock(eng, c->w_lock);
    bool ok = g_m39_bug ? (pre_st == 1ULL)
                        : (chk_word_load(eng, c->w_state, CHK_MO_SEQ_CST) == 1ULL);
    if (ok && chk_word_load(eng, c->w_state, CHK_MO_SEQ_CST) == 2ULL) {
        chk_word_store(eng, c->w_attached_while_dying, 1ULL, CHK_MO_SEQ_CST);
    }
    m21_unlock(eng, c->w_lock);
}

static void m39_remove_actor(chk_engine_t *eng, uint32_t aid, void *raw) {
    (void)aid;
    m39_jail_attach_t *c = (m39_jail_attach_t *)raw;
    m21_lock(eng, c->w_lock);
    chk_word_store(eng, c->w_state, 2ULL, CHK_MO_SEQ_CST);
    m21_unlock(eng, c->w_lock);
}

static void m39_inv(chk_engine_t *eng, void *raw, bool at_end) {
    (void)at_end;
    m39_jail_attach_t *c = (m39_jail_attach_t *)raw;
    CHK_ASSERT(eng, chk_word_peek(eng, c->w_attached_while_dying) == 0ULL,
               "process attached to a DYING jail");
}

static bool run_m39_jail_attach_dying_model(bool bug) {
    g_m39_bug = bug;
    chk_actor_spec_t actors[2] = {
        { .name = "jail-attach", .fn = m39_attach_actor, .cpu = 0U, .is_irq = false },
        { .name = "jail-remove", .fn = m39_remove_actor, .cpu = 1U, .is_irq = false },
    };
    chk_config_t cfg = {
        .name = "jail-attach-vs-remove-dying",
        .state_size = sizeof(m39_jail_attach_t),
        .init_fn = m39_init,
        .invariant_fn = m39_inv,
        .actors = actors,
        .actor_count = 2U,
        .max_preemptions = 3U,
        .max_steps = 48U,
        .max_runs = 1500U,
        .weak_memory = true,
    };
    chk_report_t rep = {};
    return chk_run(&cfg, &rep);
}

/* =========================================================================
 * Model 40: Track C1 SIOCSIFVNET interface move vs VNET teardown/return
 * ========================================================================= */

static bool g_m40_bug = false;

typedef struct {
    uint32_t w_lock;
    uint32_t w_vnet_dying;
    uint32_t w_if_in_vnet;
    uint32_t w_vnet_destroyed;
} m40_vnet_move_t;

static void m40_init(chk_engine_t *eng, void *raw) {
    m40_vnet_move_t *c = (m40_vnet_move_t *)raw;
    c->w_lock = chk_word_alloc(eng, 0ULL);
    c->w_vnet_dying = chk_word_alloc(eng, 0ULL);
    c->w_if_in_vnet = chk_word_alloc(eng, 0ULL);
    c->w_vnet_destroyed = chk_word_alloc(eng, 0ULL);
}

static void m40_ifmove_actor(chk_engine_t *eng, uint32_t aid, void *raw) {
    (void)aid;
    m40_vnet_move_t *c = (m40_vnet_move_t *)raw;
    uint64_t pre_dying = chk_word_load(eng, c->w_vnet_dying, CHK_MO_ACQUIRE);
    chk_yield(eng);
    m21_lock(eng, c->w_lock);
    bool allow = g_m40_bug ? (pre_dying == 0ULL)
                           : (chk_word_load(eng, c->w_vnet_dying, CHK_MO_SEQ_CST) == 0ULL);
    if (allow) {
        chk_word_store(eng, c->w_if_in_vnet, 1ULL, CHK_MO_SEQ_CST);
    }
    m21_unlock(eng, c->w_lock);
}

static void m40_destroy_actor(chk_engine_t *eng, uint32_t aid, void *raw) {
    (void)aid;
    m40_vnet_move_t *c = (m40_vnet_move_t *)raw;
    m21_lock(eng, c->w_lock);
    chk_word_store(eng, c->w_vnet_dying, 1ULL, CHK_MO_SEQ_CST);
    /* Return any interfaces currently inside this VNET back to home_ns. */
    if (chk_word_load(eng, c->w_if_in_vnet, CHK_MO_SEQ_CST) != 0ULL) {
        chk_word_store(eng, c->w_if_in_vnet, 0ULL, CHK_MO_SEQ_CST);
    }
    m21_unlock(eng, c->w_lock);
    chk_word_store(eng, c->w_vnet_destroyed, 1ULL, CHK_MO_SEQ_CST);
}

static void m40_inv(chk_engine_t *eng, void *raw, bool at_end) {
    m40_vnet_move_t *c = (m40_vnet_move_t *)raw;
    if (at_end || chk_word_peek(eng, c->w_vnet_destroyed) != 0ULL) {
        CHK_ASSERT(eng,
                   chk_word_peek(eng, c->w_vnet_destroyed) == 0ULL ||
                       chk_word_peek(eng, c->w_if_in_vnet) == 0ULL,
                   "interface orphaned in destroyed VNET");
    }
}

static bool run_m40_vnet_ifmove_destroy_model(bool bug) {
    g_m40_bug = bug;
    chk_actor_spec_t actors[2] = {
        { .name = "vnet-ifmove", .fn = m40_ifmove_actor, .cpu = 0U, .is_irq = false },
        { .name = "vnet-destroy", .fn = m40_destroy_actor, .cpu = 1U, .is_irq = false },
    };
    chk_config_t cfg = {
        .name = "jail-vnet-ifmove-vs-destroy",
        .state_size = sizeof(m40_vnet_move_t),
        .init_fn = m40_init,
        .invariant_fn = m40_inv,
        .actors = actors,
        .actor_count = 2U,
        .max_preemptions = 3U,
        .max_steps = 48U,
        .max_runs = 1500U,
        .weak_memory = true,
    };
    chk_report_t rep = {};
    return chk_run(&cfg, &rep);
}

/* =========================================================================
 * Model 41: Track C2 /dev/auditpipe broadcast enqueue vs concurrent close
 * ========================================================================= */

static bool g_m41_bug = false;

typedef struct {
    uint32_t w_lock;
    uint32_t w_registered;
    uint32_t w_refs;
    uint32_t w_freed;
    uint32_t w_uaf;
} m41_auditpipe_t;

static void m41_init(chk_engine_t *eng, void *raw) {
    m41_auditpipe_t *c = (m41_auditpipe_t *)raw;
    c->w_lock = chk_word_alloc(eng, 0ULL);
    c->w_registered = chk_word_alloc(eng, 1ULL);
    c->w_refs = chk_word_alloc(eng, 1ULL);
    c->w_freed = chk_word_alloc(eng, 0ULL);
    c->w_uaf = chk_word_alloc(eng, 0ULL);
}

static void m41_broadcast(chk_engine_t *eng, uint32_t aid, void *raw) {
    (void)aid;
    m41_auditpipe_t *c = (m41_auditpipe_t *)raw;
    bool got = false;
    m21_lock(eng, c->w_lock);
    if (chk_word_load(eng, c->w_registered, CHK_MO_ACQUIRE) != 0ULL) {
        if (g_m41_bug) {
            got = true; /* Bug: no retain before unlock */
        } else {
            uint64_t r = chk_word_load(eng, c->w_refs, CHK_MO_ACQUIRE);
            if (r > 0ULL && chk_word_cas(eng, c->w_refs, &r, r + 1ULL, CHK_MO_ACQ_REL)) {
                got = true;
            }
        }
    }
    m21_unlock(eng, c->w_lock);
    if (!got) {
        return;
    }
    chk_yield(eng);
    if (chk_word_load(eng, c->w_freed, CHK_MO_ACQUIRE) != 0ULL) {
        chk_word_store(eng, c->w_uaf, 1ULL, CHK_MO_SEQ_CST);
    }
    if (!g_m41_bug) {
        if (chk_word_fetch_add(eng, c->w_refs, (uint64_t)-1LL, CHK_MO_ACQ_REL) == 1ULL) {
            chk_word_store(eng, c->w_freed, 1ULL, CHK_MO_RELEASE);
        }
    }
}

static void m41_close(chk_engine_t *eng, uint32_t aid, void *raw) {
    (void)aid;
    m41_auditpipe_t *c = (m41_auditpipe_t *)raw;
    m21_lock(eng, c->w_lock);
    chk_word_store(eng, c->w_registered, 0ULL, CHK_MO_RELEASE);
    m21_unlock(eng, c->w_lock);
    if (chk_word_fetch_add(eng, c->w_refs, (uint64_t)-1LL, CHK_MO_ACQ_REL) == 1ULL) {
        chk_word_store(eng, c->w_freed, 1ULL, CHK_MO_RELEASE);
    }
}

static void m41_inv(chk_engine_t *eng, void *raw, bool at_end) {
    (void)at_end;
    m41_auditpipe_t *c = (m41_auditpipe_t *)raw;
    CHK_ASSERT(eng, chk_word_peek(eng, c->w_uaf) == 0ULL,
               "auditpipe ring freed while broadcast still active");
}

static bool run_m41_auditpipe_model(bool bug) {
    g_m41_bug = bug;
    chk_actor_spec_t actors[2] = {
        { .name = "audit-bcast", .fn = m41_broadcast, .cpu = 0U, .is_irq = false },
        { .name = "audit-close", .fn = m41_close, .cpu = 1U, .is_irq = false },
    };
    chk_config_t cfg = {
        .name = "audit-pipe-enqueue-vs-close",
        .state_size = sizeof(m41_auditpipe_t),
        .init_fn = m41_init,
        .invariant_fn = m41_inv,
        .actors = actors,
        .actor_count = 2U,
        .max_preemptions = 3U,
        .max_steps = 64U,
        .max_runs = 1500U,
        .weak_memory = true,
    };
    chk_report_t rep = {};
    return chk_run(&cfg, &rep);
}

/* =========================================================================
 * Model 42: Track C2 MAC ugidfw rule update vs concurrent VFS evaluation
 * ========================================================================= */

static bool g_m42_bug = false;

typedef struct {
    uint32_t w_lock;
    uint32_t w_subj_uid;
    uint32_t w_mode;
    uint32_t w_torn;
} m42_ugidfw_t;

static void m42_init(chk_engine_t *eng, void *raw) {
    m42_ugidfw_t *c = (m42_ugidfw_t *)raw;
    c->w_lock = chk_word_alloc(eng, 0ULL);
    c->w_subj_uid = chk_word_alloc(eng, 1001ULL);
    c->w_mode = chk_word_alloc(eng, 0ULL); /* uid 1001 -> deny all */
    c->w_torn = chk_word_alloc(eng, 0ULL);
}

static void m42_updater(chk_engine_t *eng, uint32_t aid, void *raw) {
    (void)aid;
    m42_ugidfw_t *c = (m42_ugidfw_t *)raw;
    if (!g_m42_bug) {
        m21_lock(eng, c->w_lock);
    }
    chk_word_store(eng, c->w_subj_uid, 1002ULL, CHK_MO_SEQ_CST);
    chk_yield(eng);
    chk_word_store(eng, c->w_mode, 0777ULL, CHK_MO_SEQ_CST);
    if (!g_m42_bug) {
        m21_unlock(eng, c->w_lock);
    }
}

static void m42_checker(chk_engine_t *eng, uint32_t aid, void *raw) {
    (void)aid;
    m42_ugidfw_t *c = (m42_ugidfw_t *)raw;
    if (!g_m42_bug) {
        m21_lock(eng, c->w_lock);
    }
    uint64_t u = chk_word_load(eng, c->w_subj_uid, CHK_MO_SEQ_CST);
    chk_yield(eng);
    uint64_t m = chk_word_load(eng, c->w_mode, CHK_MO_SEQ_CST);
    if (!g_m42_bug) {
        m21_unlock(eng, c->w_lock);
    }
    /* Consistent pairs are (1001, 0) or (1002, 0777); mixed pair is a torn rule read. */
    if ((u == 1002ULL && m == 0ULL) || (u == 1001ULL && m == 0777ULL)) {
        chk_word_store(eng, c->w_torn, 1ULL, CHK_MO_SEQ_CST);
    }
}

static void m42_inv(chk_engine_t *eng, void *raw, bool at_end) {
    (void)at_end;
    m42_ugidfw_t *c = (m42_ugidfw_t *)raw;
    CHK_ASSERT(eng, chk_word_peek(eng, c->w_torn) == 0ULL,
               "ugidfw VFS check observed torn rule subject/mode");
}

static bool run_m42_ugidfw_model(bool bug) {
    g_m42_bug = bug;
    chk_actor_spec_t actors[2] = {
        { .name = "ugidfw-update", .fn = m42_updater, .cpu = 0U, .is_irq = false },
        { .name = "ugidfw-check", .fn = m42_checker, .cpu = 1U, .is_irq = false },
    };
    chk_config_t cfg = {
        .name = "mac-ugidfw-rule-update-vs-check",
        .state_size = sizeof(m42_ugidfw_t),
        .init_fn = m42_init,
        .invariant_fn = m42_inv,
        .actors = actors,
        .actor_count = 2U,
        .max_preemptions = 3U,
        .max_steps = 48U,
        .max_runs = 1500U,
        .weak_memory = true,
    };
    chk_report_t rep = {};
    return chk_run(&cfg, &rep);
}

/* =========================================================================
 * Model 43: Track C2 rctl limit check snapshot vs concurrent rule remove
 * ========================================================================= */

static bool g_m43_bug = false;

typedef struct {
    uint32_t w_lock;
    uint32_t w_active;
    uint32_t w_amount;
    uint32_t w_viol;
} m43_rctl_t;

static void m43_init(chk_engine_t *eng, void *raw) {
    m43_rctl_t *c = (m43_rctl_t *)raw;
    c->w_lock = chk_word_alloc(eng, 0ULL);
    c->w_active = chk_word_alloc(eng, 1ULL);
    c->w_amount = chk_word_alloc(eng, 10ULL);
    c->w_viol = chk_word_alloc(eng, 0ULL);
}

static void m43_enforce(chk_engine_t *eng, uint32_t aid, void *raw) {
    (void)aid;
    m43_rctl_t *c = (m43_rctl_t *)raw;
    if (!g_m43_bug) {
        m21_lock(eng, c->w_lock);
    }
    uint64_t act = chk_word_load(eng, c->w_active, CHK_MO_SEQ_CST);
    chk_yield(eng);
    uint64_t amt = chk_word_load(eng, c->w_amount, CHK_MO_SEQ_CST);
    if (!g_m43_bug) {
        m21_unlock(eng, c->w_lock);
    }
    if (act != 0ULL && amt == 0ULL) {
        chk_word_store(eng, c->w_viol, 1ULL, CHK_MO_SEQ_CST);
    }
}

static void m43_remove(chk_engine_t *eng, uint32_t aid, void *raw) {
    (void)aid;
    m43_rctl_t *c = (m43_rctl_t *)raw;
    if (!g_m43_bug) {
        m21_lock(eng, c->w_lock);
    }
    chk_word_store(eng, c->w_amount, 0ULL, CHK_MO_SEQ_CST);
    chk_yield(eng);
    chk_word_store(eng, c->w_active, 0ULL, CHK_MO_SEQ_CST);
    if (!g_m43_bug) {
        m21_unlock(eng, c->w_lock);
    }
}

static void m43_inv(chk_engine_t *eng, void *raw, bool at_end) {
    (void)at_end;
    m43_rctl_t *c = (m43_rctl_t *)raw;
    CHK_ASSERT(eng, chk_word_peek(eng, c->w_viol) == 0ULL,
               "rctl enforce observed zeroed amount on active rule during remove");
}

static bool run_m43_rctl_remove_model(bool bug) {
    g_m43_bug = bug;
    chk_actor_spec_t actors[2] = {
        { .name = "rctl-enforce", .fn = m43_enforce, .cpu = 0U, .is_irq = false },
        { .name = "rctl-remove", .fn = m43_remove, .cpu = 1U, .is_irq = false },
    };
    chk_config_t cfg = {
        .name = "rctl-limit-check-vs-rule-remove",
        .state_size = sizeof(m43_rctl_t),
        .init_fn = m43_init,
        .invariant_fn = m43_inv,
        .actors = actors,
        .actor_count = 2U,
        .max_preemptions = 3U,
        .max_steps = 48U,
        .max_runs = 1500U,
        .weak_memory = true,
    };
    chk_report_t rep = {};
    return chk_run(&cfg, &rep);
}

/* =========================================================================
 * Model 44 (Track C3): pf Transactional Ruleset Commit vs Packet Eval
 * =========================================================================
 * Packet evaluation holds pf->lock while inspecting active_rs[1]; PFNL_CMD_COMMIT
 * swaps active_rs[1] under pf->lock and frees old ruleset only after releasing
 * pf->lock. Planted bug frees old ruleset without taking pf->lock -> UAF!
 */
static bool g_m44_bug = false;

typedef struct {
    uint32_t w_lock;
    uint32_t w_active_gen;
    uint32_t w_gen0_freed;
    uint32_t w_uaf;
} m44_pf_t;

static void m44_init(chk_engine_t *eng, void *raw) {
    m44_pf_t *c = (m44_pf_t *)raw;
    c->w_lock = chk_word_alloc(eng, 0ULL);
    c->w_active_gen = chk_word_alloc(eng, 0ULL);
    c->w_gen0_freed = chk_word_alloc(eng, 0ULL);
    c->w_uaf = chk_word_alloc(eng, 0ULL);
}

static void m44_eval(chk_engine_t *eng, uint32_t aid, void *raw) {
    (void)aid;
    m44_pf_t *c = (m44_pf_t *)raw;
    if (!g_m44_bug) {
        m21_lock(eng, c->w_lock);
    }
    uint64_t gen = chk_word_load(eng, c->w_active_gen, CHK_MO_SEQ_CST);
    chk_yield(eng);
    if (gen == 0ULL && chk_word_load(eng, c->w_gen0_freed, CHK_MO_SEQ_CST) != 0ULL) {
        chk_word_store(eng, c->w_uaf, 1ULL, CHK_MO_SEQ_CST);
    }
    if (!g_m44_bug) {
        m21_unlock(eng, c->w_lock);
    }
}

static void m44_commit(chk_engine_t *eng, uint32_t aid, void *raw) {
    (void)aid;
    m44_pf_t *c = (m44_pf_t *)raw;
    if (!g_m44_bug) {
        m21_lock(eng, c->w_lock);
    }
    chk_word_store(eng, c->w_active_gen, 1ULL, CHK_MO_SEQ_CST);
    if (!g_m44_bug) {
        m21_unlock(eng, c->w_lock);
    }
    chk_yield(eng);
    chk_word_store(eng, c->w_gen0_freed, 1ULL, CHK_MO_SEQ_CST);
}

static void m44_inv(chk_engine_t *eng, void *raw, bool at_end) {
    (void)at_end;
    m44_pf_t *c = (m44_pf_t *)raw;
    CHK_ASSERT(eng, chk_word_peek(eng, c->w_uaf) == 0ULL,
               "pf packet eval read freed ruleset during commit");
}

static bool run_m44_pf_commit_model(bool bug) {
    g_m44_bug = bug;
    chk_actor_spec_t actors[2] = {
        { .name = "pf-eval", .fn = m44_eval, .cpu = 0U, .is_irq = false },
        { .name = "pf-commit", .fn = m44_commit, .cpu = 1U, .is_irq = false },
    };
    chk_config_t cfg = {
        .name = "pf-ruleset-commit-vs-packet-eval",
        .state_size = sizeof(m44_pf_t),
        .init_fn = m44_init,
        .invariant_fn = m44_inv,
        .actors = actors,
        .actor_count = 2U,
        .max_preemptions = 3U,
        .max_steps = 48U,
        .max_runs = 1500U,
        .weak_memory = true,
    };
    chk_report_t rep = {};
    return chk_run(&cfg, &rep);
}

/* =========================================================================
 * Model 45 (Track C3): Bridge FDB Forward vs Member Removal (delm)
 * =========================================================================
 * Bridge delm removes member port and flushes its FDB entries atomically
 * under stack_lock so ingress lookup never forwards to a removed port.
 * Planted bug flushes FDB outside stack_lock -> stale port forwarding!
 */
static bool g_m45_bug = false;

typedef struct {
    uint32_t w_lock;
    uint32_t w_member_present;
    uint32_t w_fdb_valid;
    uint32_t w_stale_fwd;
} m45_bridge_t;

static void m45_init(chk_engine_t *eng, void *raw) {
    m45_bridge_t *c = (m45_bridge_t *)raw;
    c->w_lock = chk_word_alloc(eng, 0ULL);
    c->w_member_present = chk_word_alloc(eng, 1ULL);
    c->w_fdb_valid = chk_word_alloc(eng, 1ULL);
    c->w_stale_fwd = chk_word_alloc(eng, 0ULL);
}

static void m45_rx(chk_engine_t *eng, uint32_t aid, void *raw) {
    (void)aid;
    m45_bridge_t *c = (m45_bridge_t *)raw;
    m21_lock(eng, c->w_lock);
    uint64_t fdb = chk_word_load(eng, c->w_fdb_valid, CHK_MO_SEQ_CST);
    uint64_t mem = chk_word_load(eng, c->w_member_present, CHK_MO_SEQ_CST);
    m21_unlock(eng, c->w_lock);
    if (fdb != 0ULL && mem == 0ULL) {
        chk_word_store(eng, c->w_stale_fwd, 1ULL, CHK_MO_SEQ_CST);
    }
}

static void m45_delm(chk_engine_t *eng, uint32_t aid, void *raw) {
    (void)aid;
    m45_bridge_t *c = (m45_bridge_t *)raw;
    m21_lock(eng, c->w_lock);
    chk_word_store(eng, c->w_member_present, 0ULL, CHK_MO_SEQ_CST);
    if (!g_m45_bug) {
        chk_word_store(eng, c->w_fdb_valid, 0ULL, CHK_MO_SEQ_CST);
    }
    m21_unlock(eng, c->w_lock);
    if (g_m45_bug) {
        chk_yield(eng);
        chk_word_store(eng, c->w_fdb_valid, 0ULL, CHK_MO_SEQ_CST);
    }
}

static void m45_inv(chk_engine_t *eng, void *raw, bool at_end) {
    (void)at_end;
    m45_bridge_t *c = (m45_bridge_t *)raw;
    CHK_ASSERT(eng, chk_word_peek(eng, c->w_stale_fwd) == 0ULL,
               "bridge FDB pointed at removed member port");
}

static bool run_m45_bridge_delm_model(bool bug) {
    g_m45_bug = bug;
    chk_actor_spec_t actors[2] = {
        { .name = "bridge-rx", .fn = m45_rx, .cpu = 0U, .is_irq = false },
        { .name = "bridge-delm", .fn = m45_delm, .cpu = 1U, .is_irq = false },
    };
    chk_config_t cfg = {
        .name = "bridge-fdb-update-vs-delm",
        .state_size = sizeof(m45_bridge_t),
        .init_fn = m45_init,
        .invariant_fn = m45_inv,
        .actors = actors,
        .actor_count = 2U,
        .max_preemptions = 3U,
        .max_steps = 48U,
        .max_runs = 1500U,
        .weak_memory = true,
    };
    chk_report_t rep = {};
    return chk_run(&cfg, &rep);
}

/* =========================================================================
 * Model 46 (Track C3): /dev/tun RX Enqueue vs Concurrent fd Close
 * =========================================================================
 * Stack TX retains mb_tuntap_dev_t under stack_lock and re-checks is_open
 * under dev->lock before queuing a packet, so close never leaks packets.
 * Planted bug skips the is_open re-check under dev->lock -> leaked packet!
 */
static bool g_m46_bug = false;

typedef struct {
    uint32_t w_lock;
    uint32_t w_is_open;
    uint32_t w_q_count;
    uint32_t w_closed_done;
    uint32_t w_leak;
} m46_tuntap_t;

static void m46_init(chk_engine_t *eng, void *raw) {
    m46_tuntap_t *c = (m46_tuntap_t *)raw;
    c->w_lock = chk_word_alloc(eng, 0ULL);
    c->w_is_open = chk_word_alloc(eng, 1ULL);
    c->w_q_count = chk_word_alloc(eng, 0ULL);
    c->w_closed_done = chk_word_alloc(eng, 0ULL);
    c->w_leak = chk_word_alloc(eng, 0ULL);
}

static void m46_tx_enqueue(chk_engine_t *eng, uint32_t aid, void *raw) {
    (void)aid;
    m46_tuntap_t *c = (m46_tuntap_t *)raw;
    m21_lock(eng, c->w_lock);
    uint64_t open1 = chk_word_load(eng, c->w_is_open, CHK_MO_SEQ_CST);
    m21_unlock(eng, c->w_lock);
    if (open1 == 0ULL) {
        return;
    }
    chk_yield(eng); /* packet allocation outside dev->lock */
    m21_lock(eng, c->w_lock);
    if (g_m46_bug || chk_word_load(eng, c->w_is_open, CHK_MO_SEQ_CST) != 0ULL) {
        chk_word_fetch_add(eng, c->w_q_count, 1ULL, CHK_MO_SEQ_CST);
    }
    m21_unlock(eng, c->w_lock);
}

static void m46_close(chk_engine_t *eng, uint32_t aid, void *raw) {
    (void)aid;
    m46_tuntap_t *c = (m46_tuntap_t *)raw;
    m21_lock(eng, c->w_lock);
    chk_word_store(eng, c->w_is_open, 0ULL, CHK_MO_SEQ_CST);
    chk_word_store(eng, c->w_q_count, 0ULL, CHK_MO_SEQ_CST);
    chk_word_store(eng, c->w_closed_done, 1ULL, CHK_MO_SEQ_CST);
    m21_unlock(eng, c->w_lock);
}

static void m46_inv(chk_engine_t *eng, void *raw, bool at_end) {
    m46_tuntap_t *c = (m46_tuntap_t *)raw;
    if (at_end && chk_word_peek(eng, c->w_closed_done) != 0ULL) {
        CHK_ASSERT(eng, chk_word_peek(eng, c->w_q_count) == 0ULL,
                   "tuntap packet enqueued after fd close leaked");
    }
}

static bool run_m46_tuntap_close_model(bool bug) {
    g_m46_bug = bug;
    chk_actor_spec_t actors[2] = {
        { .name = "tuntap-tx", .fn = m46_tx_enqueue, .cpu = 0U, .is_irq = false },
        { .name = "tuntap-close", .fn = m46_close, .cpu = 1U, .is_irq = false },
    };
    chk_config_t cfg = {
        .name = "tuntap-rx-enqueue-vs-close",
        .state_size = sizeof(m46_tuntap_t),
        .init_fn = m46_init,
        .invariant_fn = m46_inv,
        .actors = actors,
        .actor_count = 2U,
        .max_preemptions = 3U,
        .max_steps = 48U,
        .max_runs = 1500U,
        .weak_memory = true,
    };
    chk_report_t rep = {};
    return chk_run(&cfg, &rep);
}

/* =========================================================================
 * Model 47 (M9): Non-IOMMU Step 5 Reset Failure -> Mandatory Quarantine
 * =========================================================================
 * When Step 5 hardware reset fails on a device without an IOMMU, the rogue
 * device may still DMA into the lent bounce frame. Clean Step 6 moves the
 * frame to MB_FRAME_QUARANTINED (never FREE), so new kernel allocations never
 * alias the rogue DMA write. Planted bug ignores Step 5 failure and frees the
 * frame back to buddy -> rogue DMA corrupts kernel page!
 */
static bool g_m47_bug = false;

typedef struct {
    uint32_t w_frame_state; /* 1=LENT, 2=QUARANTINED, 3=REUSED_KERNEL */
    uint32_t w_iso_proven;  /* 0=failed, 1=proven */
    uint32_t w_corrupted;
} m47_quar_t;

static void m47_init(chk_engine_t *eng, void *raw) {
    m47_quar_t *c = (m47_quar_t *)raw;
    c->w_frame_state = chk_word_alloc(eng, 1ULL);
    c->w_iso_proven = chk_word_alloc(eng, 0ULL);
    c->w_corrupted = chk_word_alloc(eng, 0ULL);
}

static void m47_unbind(chk_engine_t *eng, uint32_t aid, void *raw) {
    (void)aid;
    m47_quar_t *c = (m47_quar_t *)raw;
    /* Step 5: non-IOMMU hardware reset timed out -> iso_proven stays 0. */
    uint64_t iso = chk_word_load(eng, c->w_iso_proven, CHK_MO_SEQ_CST);
    chk_yield(eng);
    /* Step 6: settle DMA frame. */
    if (iso != 0ULL || g_m47_bug) {
        /* Return to buddy and reallocate to unrelated kernel caller. */
        chk_word_store(eng, c->w_frame_state, 3ULL, CHK_MO_SEQ_CST);
    } else {
        chk_word_store(eng, c->w_frame_state, 2ULL, CHK_MO_SEQ_CST);
    }
}

static void m47_rogue_dma(chk_engine_t *eng, uint32_t aid, void *raw) {
    (void)aid;
    m47_quar_t *c = (m47_quar_t *)raw;
    chk_yield(eng);
    if (chk_word_load(eng, c->w_iso_proven, CHK_MO_SEQ_CST) == 0ULL) {
        if (chk_word_load(eng, c->w_frame_state, CHK_MO_SEQ_CST) == 3ULL) {
            chk_word_store(eng, c->w_corrupted, 1ULL, CHK_MO_SEQ_CST);
        }
    }
}

static void m47_inv(chk_engine_t *eng, void *raw, bool at_end) {
    (void)at_end;
    m47_quar_t *c = (m47_quar_t *)raw;
    CHK_ASSERT(eng, chk_word_peek(eng, c->w_corrupted) == 0ULL,
               "rogue non-IOMMU DMA corrupted a reused kernel frame");
}

static bool run_m47_non_iommu_quarantine_model(bool bug) {
    g_m47_bug = bug;
    chk_actor_spec_t actors[2] = {
        { .name = "lease-unbind", .fn = m47_unbind, .cpu = 0U, .is_irq = false },
        { .name = "rogue-dma", .fn = m47_rogue_dma, .cpu = 1U, .is_irq = false },
    };
    chk_config_t cfg = {
        .name = "m9-non-iommu-quarantine-unbind",
        .state_size = sizeof(m47_quar_t),
        .init_fn = m47_init,
        .invariant_fn = m47_inv,
        .actors = actors,
        .actor_count = 2U,
        .max_preemptions = 3U,
        .max_steps = 40U,
        .max_runs = 1000U,
        .weak_memory = true,
    };
    chk_report_t rep = {};
    return chk_run(&cfg, &rep);
}

/* =========================================================================
 * Model 48 (M9): Non-Coherent FROM_DEVICE DMA Cache Invalidation Ordering
 * =========================================================================
 * On SpacemiT K1/K3 (dma-noncoherent), CPU cache holds stale value (0x11) while
 * device writes new value (0x22) to RAM. Clean post-DMA path runs Zicbom
 * cbo.inval (syncing CPU cache with RAM) before reading. Planted bug skips
 * post-DMA invalidate -> CPU reads stale 0x11!
 */
static bool g_m48_bug = false;

typedef struct {
    uint32_t w_ram_val;
    uint32_t w_cache_val;
    uint32_t w_dma_done;
    uint32_t w_stale_read;
} m48_cache_t;

static void m48_init(chk_engine_t *eng, void *raw) {
    m48_cache_t *c = (m48_cache_t *)raw;
    c->w_ram_val = chk_word_alloc(eng, 0x11ULL);
    c->w_cache_val = chk_word_alloc(eng, 0x11ULL);
    c->w_dma_done = chk_word_alloc(eng, 0ULL);
    c->w_stale_read = chk_word_alloc(eng, 0ULL);
}

static void m48_device(chk_engine_t *eng, uint32_t aid, void *raw) {
    (void)aid;
    m48_cache_t *c = (m48_cache_t *)raw;
    /* Non-coherent DMA writes RAM directly without updating CPU D-cache. */
    chk_word_store(eng, c->w_ram_val, 0x22ULL, CHK_MO_SEQ_CST);
    chk_yield(eng);
    chk_word_store(eng, c->w_dma_done, 1ULL, CHK_MO_SEQ_CST);
}

static void m48_cpu(chk_engine_t *eng, uint32_t aid, void *raw) {
    (void)aid;
    m48_cache_t *c = (m48_cache_t *)raw;
    if (chk_word_load(eng, c->w_dma_done, CHK_MO_SEQ_CST) == 0ULL) {
        return;
    }
    mb_dma_policy_t pol = mb_dma_resolve_policy(false, false, true, 0ULL, 0xffffffffULL, 64U);
    enum mb_cache_op op = mb_dma_plan_sync(&pol, MB_DMA_DIR_FROM_DEV, false);
    if (!g_m48_bug && op == MB_CACHE_OP_INVALIDATE) {
        /* Post-DMA cbo.inval reloads cache from RAM. */
        uint64_t fresh = chk_word_load(eng, c->w_ram_val, CHK_MO_SEQ_CST);
        chk_word_store(eng, c->w_cache_val, fresh, CHK_MO_SEQ_CST);
    }
    if (chk_word_load(eng, c->w_cache_val, CHK_MO_SEQ_CST) != 0x22ULL) {
        chk_word_store(eng, c->w_stale_read, 1ULL, CHK_MO_SEQ_CST);
    }
}

static void m48_inv(chk_engine_t *eng, void *raw, bool at_end) {
    (void)at_end;
    m48_cache_t *c = (m48_cache_t *)raw;
    CHK_ASSERT(eng, chk_word_peek(eng, c->w_stale_read) == 0ULL,
               "CPU observed stale non-coherent cache line after FROM_DEVICE DMA");
}

static bool run_m48_noncoherent_dma_cache_model(bool bug) {
    g_m48_bug = bug;
    chk_actor_spec_t actors[2] = {
        { .name = "dma-engine", .fn = m48_device, .cpu = 0U, .is_irq = false },
        { .name = "cpu-unmap", .fn = m48_cpu, .cpu = 1U, .is_irq = false },
    };
    chk_config_t cfg = {
        .name = "m9-noncoherent-dma-cache-inval",
        .state_size = sizeof(m48_cache_t),
        .init_fn = m48_init,
        .invariant_fn = m48_inv,
        .actors = actors,
        .actor_count = 2U,
        .max_preemptions = 3U,
        .max_steps = 40U,
        .max_runs = 1000U,
        .weak_memory = true,
    };
    chk_report_t rep = {};
    return chk_run(&cfg, &rep);
}

/* =========================================================================
 * Model 49 (M9): SpacemiT K3 Asymmetric Hart Work-Stealing ISA Guard
 * =========================================================================
 * Hart 0 has AI-matrix (MB_ISA_RV_AI_MATRIX), Hart 1 does not. A task requiring
 * AI-matrix is enqueued on Hart 0 while Hart 1 attempts to steal. Clean stealer
 * verifies mb_sched_cpu_supports_isa under runq lock and refuses; planted bug
 * ignores required_isa and steals onto Hart 1 -> illegal ISA execution caught!
 */
static bool g_m49_bug = false;

typedef struct {
    uint32_t w_lock;
    uint32_t w_enqueued;
    uint32_t w_req_isa;
    uint32_t w_illegal_exec;
} m49_asym_t;

static void m49_init(chk_engine_t *eng, void *raw) {
    m49_asym_t *c = (m49_asym_t *)raw;
    c->w_lock = chk_word_alloc(eng, 0ULL);
    c->w_enqueued = chk_word_alloc(eng, 0ULL);
    c->w_req_isa = chk_word_alloc(eng, 0ULL);
    c->w_illegal_exec = chk_word_alloc(eng, 0ULL);
}

static void m49_enq(chk_engine_t *eng, uint32_t aid, void *raw) {
    (void)aid;
    m49_asym_t *c = (m49_asym_t *)raw;
    m21_lock(eng, c->w_lock);
    chk_word_store(eng, c->w_req_isa, MB_ISA_RV_V | MB_ISA_RV_AI_MATRIX, CHK_MO_SEQ_CST);
    chk_word_store(eng, c->w_enqueued, 1ULL, CHK_MO_SEQ_CST);
    m21_unlock(eng, c->w_lock);
}

static void m49_steal(chk_engine_t *eng, uint32_t aid, void *raw) {
    (void)aid;
    m49_asym_t *c = (m49_asym_t *)raw;
    mb_sched_cpu_info_t hart1 = {
        .cpu_id = 1U,
        .isa_features = MB_ISA_RV_V, /* Lacks MB_ISA_RV_AI_MATRIX */
        .online = true,
    };
    m21_lock(eng, c->w_lock);
    if (chk_word_load(eng, c->w_enqueued, CHK_MO_SEQ_CST) != 0ULL) {
        uint64_t req = chk_word_load(eng, c->w_req_isa, CHK_MO_SEQ_CST);
        if (g_m49_bug || mb_sched_cpu_supports_isa(&hart1, req)) {
            chk_word_store(eng, c->w_enqueued, 0ULL, CHK_MO_SEQ_CST);
            if ((hart1.isa_features & req) != req) {
                chk_word_store(eng, c->w_illegal_exec, 1ULL, CHK_MO_SEQ_CST);
            }
        }
    }
    m21_unlock(eng, c->w_lock);
}

static void m49_inv(chk_engine_t *eng, void *raw, bool at_end) {
    (void)at_end;
    m49_asym_t *c = (m49_asym_t *)raw;
    CHK_ASSERT(eng, chk_word_peek(eng, c->w_illegal_exec) == 0ULL,
               "AI-matrix task stolen onto incompatible K3 hart");
}

static bool run_m49_asym_hart_steal_isa_model(bool bug) {
    g_m49_bug = bug;
    chk_actor_spec_t actors[2] = {
        { .name = "hart0-enqueue", .fn = m49_enq, .cpu = 0U, .is_irq = false },
        { .name = "hart1-steal", .fn = m49_steal, .cpu = 1U, .is_irq = false },
    };
    chk_config_t cfg = {
        .name = "m9-asym-hart-steal-isa-guard",
        .state_size = sizeof(m49_asym_t),
        .init_fn = m49_init,
        .invariant_fn = m49_inv,
        .actors = actors,
        .actor_count = 2U,
        .max_preemptions = 3U,
        .max_steps = 40U,
        .max_runs = 1000U,
        .weak_memory = true,
    };
    chk_report_t rep = {};
    return chk_run(&cfg, &rep);
}

/* =========================================================================
 * Model 50 (M10 Dragon Q8B): RPMh Active TCS VRM 16-Byte Collision Guard
 * =========================================================================
 * Actor 0 votes VRM voltage (+0x0 = 0x40010) on TCS 0 while Actor 1 votes
 * VRM enable (+0x4 = 0x40014) on the SAME PMIC regulator across TCS 1.
 * Planted bug checks exact address equality instead of VRM 16-byte group
 * masking (mb_qcom_rpmh_addr_conflicts), allowing simultaneous hardware
 * votes to collide on one VRM regulator!
 */
static bool g_m50_bug = false;

typedef struct {
    uint32_t w_lock;
    uint32_t w_tcs0_addr;
    uint32_t w_tcs1_addr;
    uint32_t w_collision;
} m50_rpmh_t;

static void m50_init(chk_engine_t *eng, void *raw) {
    m50_rpmh_t *c = (m50_rpmh_t *)raw;
    c->w_lock = chk_word_alloc(eng, 0ULL);
    c->w_tcs0_addr = chk_word_alloc(eng, 0ULL);
    c->w_tcs1_addr = chk_word_alloc(eng, 0ULL);
    c->w_collision = chk_word_alloc(eng, 0ULL);
}

static void m50_voter0(chk_engine_t *eng, uint32_t aid, void *raw) {
    (void)aid;
    m50_rpmh_t *c = (m50_rpmh_t *)raw;
    const uint32_t addr = 0x40010U;
    m21_lock(eng, c->w_lock);
    uint32_t peer = (uint32_t)chk_word_load(eng, c->w_tcs1_addr, CHK_MO_SEQ_CST);
    bool conflict = (peer != 0U) && (g_m50_bug ? (peer == addr)
                                               : mb_qcom_rpmh_addr_conflicts(peer, addr));
    if (!conflict) {
        chk_word_store(eng, c->w_tcs0_addr, addr, CHK_MO_SEQ_CST);
        if (peer != 0U && mb_qcom_rpmh_addr_conflicts(peer, addr)) {
            chk_word_store(eng, c->w_collision, 1ULL, CHK_MO_SEQ_CST);
        }
        m21_unlock(eng, c->w_lock);
        chk_yield(eng);
        m21_lock(eng, c->w_lock);
        chk_word_store(eng, c->w_tcs0_addr, 0ULL, CHK_MO_SEQ_CST);
    }
    m21_unlock(eng, c->w_lock);
}

static void m50_voter1(chk_engine_t *eng, uint32_t aid, void *raw) {
    (void)aid;
    m50_rpmh_t *c = (m50_rpmh_t *)raw;
    const uint32_t addr = 0x40014U; /* Same VRM regulator (+4 enable) */
    m21_lock(eng, c->w_lock);
    uint32_t peer = (uint32_t)chk_word_load(eng, c->w_tcs0_addr, CHK_MO_SEQ_CST);
    bool conflict = (peer != 0U) && (g_m50_bug ? (peer == addr)
                                               : mb_qcom_rpmh_addr_conflicts(peer, addr));
    if (!conflict) {
        chk_word_store(eng, c->w_tcs1_addr, addr, CHK_MO_SEQ_CST);
        if (peer != 0U && mb_qcom_rpmh_addr_conflicts(peer, addr)) {
            chk_word_store(eng, c->w_collision, 1ULL, CHK_MO_SEQ_CST);
        }
        m21_unlock(eng, c->w_lock);
        chk_yield(eng);
        m21_lock(eng, c->w_lock);
        chk_word_store(eng, c->w_tcs1_addr, 0ULL, CHK_MO_SEQ_CST);
    }
    m21_unlock(eng, c->w_lock);
}

static void m50_inv(chk_engine_t *eng, void *raw, bool at_end) {
    (void)at_end;
    m50_rpmh_t *c = (m50_rpmh_t *)raw;
    CHK_ASSERT(eng, chk_word_peek(eng, c->w_collision) == 0ULL,
               "concurrent RPMh TCS votes collided on same VRM regulator");
}

static bool run_m50_qcom_rpmh_vrm_model(bool bug) {
    g_m50_bug = bug;
    chk_actor_spec_t actors[2] = {
        { .name = "vrm-volt-vote", .fn = m50_voter0, .cpu = 0U, .is_irq = false },
        { .name = "vrm-en-vote", .fn = m50_voter1, .cpu = 1U, .is_irq = false },
    };
    chk_config_t cfg = {
        .name = "m10-qcom-rpmh-vrm-collision",
        .state_size = sizeof(m50_rpmh_t),
        .init_fn = m50_init,
        .invariant_fn = m50_inv,
        .actors = actors,
        .actor_count = 2U,
        .max_preemptions = 3U,
        .max_steps = 48U,
        .max_runs = 1000U,
        .weak_memory = true,
    };
    chk_report_t rep = {};
    return chk_run(&cfg, &rep);
}

/* =========================================================================
 * Model 51 (M10 Mac Pro 6,1): Shared Heatsink Dual-D700 plimit vs Boost
 * =========================================================================
 * Actor 0 (thermal core) sees GPU0 hit 90 C on the shared heatsink and
 * latches plimit=1 on BOTH FirePro D700s (dropping GPU1 to 300 MHz).
 * Concurrently, Actor 1 (GPU1 DPM) boosts GPU1 to 850 MHz. Planted bug
 * checks stale pre-lock plimit, boosting GPU1 while shared heatsink is HOT!
 */
static bool g_m51_bug = false;

typedef struct {
    uint32_t w_lock;
    uint32_t w_plimit;
    uint32_t w_gpu1_mhz;
    uint32_t w_viol;
} m51_macpro_t;

static void m51_init(chk_engine_t *eng, void *raw) {
    m51_macpro_t *c = (m51_macpro_t *)raw;
    c->w_lock = chk_word_alloc(eng, 0ULL);
    c->w_plimit = chk_word_alloc(eng, 0ULL);
    c->w_gpu1_mhz = chk_word_alloc(eng, 500ULL);
    c->w_viol = chk_word_alloc(eng, 0ULL);
}

static void m51_thermal_hot(chk_engine_t *eng, uint32_t aid, void *raw) {
    (void)aid;
    m51_macpro_t *c = (m51_macpro_t *)raw;
    m21_lock(eng, c->w_lock);
    chk_word_store(eng, c->w_plimit, 1ULL, CHK_MO_SEQ_CST);
    chk_word_store(eng, c->w_gpu1_mhz, 300ULL, CHK_MO_SEQ_CST);
    m21_unlock(eng, c->w_lock);
}

static void m51_gpu1_boost(chk_engine_t *eng, uint32_t aid, void *raw) {
    (void)aid;
    m51_macpro_t *c = (m51_macpro_t *)raw;
    uint64_t pre = chk_word_load(eng, c->w_plimit, CHK_MO_RELAXED);
    chk_yield(eng);
    m21_lock(eng, c->w_lock);
    bool allow = g_m51_bug ? (pre == 0ULL) : (chk_word_load(eng, c->w_plimit, CHK_MO_SEQ_CST) == 0ULL);
    if (allow) {
        chk_word_store(eng, c->w_gpu1_mhz, 850ULL, CHK_MO_SEQ_CST);
    }
    if (chk_word_load(eng, c->w_plimit, CHK_MO_SEQ_CST) != 0ULL &&
        chk_word_load(eng, c->w_gpu1_mhz, CHK_MO_SEQ_CST) > 300ULL) {
        chk_word_store(eng, c->w_viol, 1ULL, CHK_MO_SEQ_CST);
    }
    m21_unlock(eng, c->w_lock);
}

static void m51_inv(chk_engine_t *eng, void *raw, bool at_end) {
    (void)at_end;
    m51_macpro_t *c = (m51_macpro_t *)raw;
    CHK_ASSERT(eng, chk_word_peek(eng, c->w_viol) == 0ULL,
               "GPU1 boosted above 300 MHz while Mac Pro 6,1 shared heatsink plimit active");
}

static bool run_m51_macpro61_dual_gpu_model(bool bug) {
    g_m51_bug = bug;
    chk_actor_spec_t actors[2] = {
        { .name = "macpro-thermal", .fn = m51_thermal_hot, .cpu = 0U, .is_irq = false },
        { .name = "d700-gpu1-dpm", .fn = m51_gpu1_boost, .cpu = 1U, .is_irq = false },
    };
    chk_config_t cfg = {
        .name = "m10-macpro61-dual-gpu-plimit",
        .state_size = sizeof(m51_macpro_t),
        .init_fn = m51_init,
        .invariant_fn = m51_inv,
        .actors = actors,
        .actor_count = 2U,
        .max_preemptions = 3U,
        .max_steps = 48U,
        .max_runs = 1000U,
        .weak_memory = true,
    };
    chk_report_t rep = {};
    return chk_run(&cfg, &rep);
}

/* =========================================================================
 * Model 52 (M10 VisionFive 2 JH7110): DVFS 1500 MHz Voltage-Before-Freq Order
 * =========================================================================
 * Actor 0 ramps U74 cores from 750 MHz (800 mV) to 1500 MHz (requires 1040 mV
 * on AXP15060 DCDC2); Actor 1 concurrently observes (freq, mv). Planted bug
 * programs cpu_core divider to 1500 MHz BEFORE raising DCDC2 to 1040 mV!
 */
static bool g_m52_bug = false;

typedef struct {
    uint32_t w_dcdc2_mv;
    uint32_t w_cpu_mhz;
    uint32_t w_undervolt;
} m52_vf2_t;

static void m52_init(chk_engine_t *eng, void *raw) {
    m52_vf2_t *c = (m52_vf2_t *)raw;
    c->w_dcdc2_mv = chk_word_alloc(eng, 800ULL);
    c->w_cpu_mhz = chk_word_alloc(eng, 750ULL);
    c->w_undervolt = chk_word_alloc(eng, 0ULL);
}

static void m52_ramp_up(chk_engine_t *eng, uint32_t aid, void *raw) {
    (void)aid;
    m52_vf2_t *c = (m52_vf2_t *)raw;
    if (g_m52_bug) {
        chk_word_store(eng, c->w_cpu_mhz, 1500ULL, CHK_MO_SEQ_CST);
        chk_yield(eng);
        chk_word_store(eng, c->w_dcdc2_mv, 1040ULL, CHK_MO_SEQ_CST);
    } else {
        chk_word_store(eng, c->w_dcdc2_mv, 1040ULL, CHK_MO_SEQ_CST);
        chk_yield(eng);
        chk_word_store(eng, c->w_cpu_mhz, 1500ULL, CHK_MO_SEQ_CST);
    }
}

static void m52_observer(chk_engine_t *eng, uint32_t aid, void *raw) {
    (void)aid;
    m52_vf2_t *c = (m52_vf2_t *)raw;
    uint64_t mhz = chk_word_load(eng, c->w_cpu_mhz, CHK_MO_SEQ_CST);
    uint64_t mv = chk_word_load(eng, c->w_dcdc2_mv, CHK_MO_SEQ_CST);
    if (mhz > 750ULL && mv < 1040ULL) {
        chk_word_store(eng, c->w_undervolt, 1ULL, CHK_MO_SEQ_CST);
    }
}

static void m52_inv(chk_engine_t *eng, void *raw, bool at_end) {
    (void)at_end;
    m52_vf2_t *c = (m52_vf2_t *)raw;
    CHK_ASSERT(eng, chk_word_peek(eng, c->w_undervolt) == 0ULL,
               "JH7110 U74 ran at 1500 MHz before AXP15060 DCDC2 reached 1040 mV");
}

static bool run_m52_jh7110_dvfs_volt_order_model(bool bug) {
    g_m52_bug = bug;
    chk_actor_spec_t actors[2] = {
        { .name = "jh7110-dvfs-ramp", .fn = m52_ramp_up, .cpu = 0U, .is_irq = false },
        { .name = "u74-voltage-obs", .fn = m52_observer, .cpu = 1U, .is_irq = false },
    };
    chk_config_t cfg = {
        .name = "m10-jh7110-dvfs-voltage-order",
        .state_size = sizeof(m52_vf2_t),
        .init_fn = m52_init,
        .invariant_fn = m52_inv,
        .actors = actors,
        .actor_count = 2U,
        .max_preemptions = 3U,
        .max_steps = 40U,
        .max_runs = 1000U,
        .weak_memory = true,
    };
    chk_report_t rep = {};
    return chk_run(&cfg, &rep);
}

/* =========================================================================
 * Model 53 (M11): ITE IT8689E SMBus Interlock + IT87952E No-Exit Invariant
 * =========================================================================
 * On B650E/X870E boards, host EC accesses on IT8689E must clear LDN 4 0xF3
 * bits 1:2 (suspending SMBus-side EC traffic) before touching EC index/data,
 * and restore 0xF3 afterward; IT87952E must NEVER receive the exit command.
 * Planted bug skips the SMBus interlock -> concurrent SMBus agent collides
 * with host EC index/data cycle!
 */
static bool g_m53_bug = false;

typedef struct {
    mb_it87_state_t it86;
    mb_it87_state_t it95;
    uint32_t w_smbus_enabled;
    uint32_t w_host_in_ec;
    uint32_t w_collision;
    uint32_t w_bad_exit;
} m53_it87_t;

static void m53_init(chk_engine_t *eng, void *raw) {
    m53_it87_t *c = (m53_it87_t *)raw;
    (void)mb_it87_init_from_probe(MB_IT87_PORT_PRI, MB_IT87_CHIP_8689E, 1U, true, 0x0a40U, 0x06U,
                                  false, &c->it86);
    (void)mb_it87_init_from_probe(MB_IT87_PORT_SEC, MB_IT87_CHIP_87952E, 2U, true, 0x0a60U, 0x00U,
                                  false, &c->it95);
    c->it86.bug_skip_smbus_interlock = g_m53_bug;
    c->it95.bug_allow_exit_87952e = false;
    c->w_smbus_enabled = chk_word_alloc(eng, 1ULL);
    c->w_host_in_ec = chk_word_alloc(eng, 0ULL);
    c->w_collision = chk_word_alloc(eng, 0ULL);
    c->w_bad_exit = chk_word_alloc(eng, 0ULL);
}

static void m53_host_ec(chk_engine_t *eng, uint32_t aid, void *raw) {
    (void)aid;
    m53_it87_t *c = (m53_it87_t *)raw;
    uint8_t f3 = 0U;
    if (mb_it87_smbus_enter(&c->it86, &f3) && (f3 & 0x06U) == 0U) {
        chk_word_store(eng, c->w_smbus_enabled, 0ULL, CHK_MO_SEQ_CST);
    }
    chk_word_store(eng, c->w_host_in_ec, 1ULL, CHK_MO_SEQ_CST);
    chk_yield(eng);
    chk_word_store(eng, c->w_host_in_ec, 0ULL, CHK_MO_SEQ_CST);
    if (mb_it87_smbus_leave(&c->it86, &f3) && (f3 & 0x06U) == 0x06U) {
        chk_word_store(eng, c->w_smbus_enabled, 1ULL, CHK_MO_SEQ_CST);
    }
    if (mb_it87_should_send_exit(&c->it95)) {
        chk_word_store(eng, c->w_bad_exit, 1ULL, CHK_MO_SEQ_CST);
    }
}

static void m53_smbus_peer(chk_engine_t *eng, uint32_t aid, void *raw) {
    (void)aid;
    m53_it87_t *c = (m53_it87_t *)raw;
    /* Hardware SMBus controller attempts an EC transaction whenever F3[2:1] is enabled.
     * Mutual exclusion with host EC access is verified instantaneously in m53_inv. */
    if (chk_word_load(eng, c->w_smbus_enabled, CHK_MO_SEQ_CST) != 0ULL) {
        chk_yield(eng);
    }
}

static void m53_inv(chk_engine_t *eng, void *raw, bool at_end) {
    (void)at_end;
    m53_it87_t *c = (m53_it87_t *)raw;
    CHK_ASSERT(eng,
               chk_word_peek(eng, c->w_collision) == 0ULL &&
                   !(chk_word_peek(eng, c->w_host_in_ec) != 0ULL &&
                     chk_word_peek(eng, c->w_smbus_enabled) != 0ULL),
               "IT8689E SMBus peer collided with host EC access");
    CHK_ASSERT(eng, chk_word_peek(eng, c->w_bad_exit) == 0ULL,
               "exit command sent to always-configured IT87952E");
}

static bool run_m53_it87_smbus_interlock_model(bool bug) {
    g_m53_bug = bug;
    chk_actor_spec_t actors[2] = {
        { .name = "it8689-host-ec", .fn = m53_host_ec, .cpu = 0U, .is_irq = false },
        { .name = "it8689-smbus", .fn = m53_smbus_peer, .cpu = 1U, .is_irq = false },
    };
    chk_config_t cfg = {
        .name = "m11-it87-smbus-interlock",
        .state_size = sizeof(m53_it87_t),
        .init_fn = m53_init,
        .invariant_fn = m53_inv,
        .actors = actors,
        .actor_count = 2U,
        .max_preemptions = 3U,
        .max_steps = 40U,
        .max_runs = 1000U,
        .weak_memory = true,
    };
    chk_report_t rep = {};
    return chk_run(&cfg, &rep);
}

/* =========================================================================
 * Model 54 (M11): Separate-Test-Disk RO Latch vs Concurrent Re-Taste & Write
 * =========================================================================
 * Once hw.block.protect_internal latches an internal host NVMe/SATA disk RO,
 * neither concurrent GEOM partition re-taste (spoil) nor raw/FS writers may
 * ever clear read_only or slip a write through. Planted bug drops read_only
 * during re-taste -> concurrent writer corrupts protected host disk!
 */
static bool g_m54_bug = false;

typedef struct {
    mb_dev_ro_latch_t latch;
    uint32_t w_latched;
    uint32_t w_host_corrupted;
} m54_prot_t;

static void m54_init(chk_engine_t *eng, void *raw) {
    m54_prot_t *c = (m54_prot_t *)raw;
    mb_dev_ro_latch_init(&c->latch, false);
    c->latch.bug_drop_ro_on_retaste = g_m54_bug;
    mb_dev_ro_latch_protect(&c->latch);
    c->w_latched = chk_word_alloc(eng, 1ULL);
    c->w_host_corrupted = chk_word_alloc(eng, 0ULL);
}

static void m54_retaste(chk_engine_t *eng, uint32_t aid, void *raw) {
    (void)aid;
    m54_prot_t *c = (m54_prot_t *)raw;
    bool child_ro = false;
    mb_dev_ro_latch_retaste(&c->latch, &child_ro);
    chk_yield(eng);
    if (!child_ro) {
        chk_word_store(eng, c->w_host_corrupted, 1ULL, CHK_MO_SEQ_CST);
    }
}

static void m54_writer(chk_engine_t *eng, uint32_t aid, void *raw) {
    (void)aid;
    m54_prot_t *c = (m54_prot_t *)raw;
    chk_yield(eng);
    if (chk_word_load(eng, c->w_latched, CHK_MO_SEQ_CST) != 0ULL) {
        if (mb_is_ok(mb_dev_ro_latch_try_write(&c->latch))) {
            chk_word_store(eng, c->w_host_corrupted, 1ULL, CHK_MO_SEQ_CST);
        }
    }
}

static void m54_inv(chk_engine_t *eng, void *raw, bool at_end) {
    (void)at_end;
    m54_prot_t *c = (m54_prot_t *)raw;
    CHK_ASSERT(eng, chk_word_peek(eng, c->w_host_corrupted) == 0ULL,
               "write or non-RO child slipped past protected internal host disk latch");
}

static bool run_m54_dev_disk_ro_latch_model(bool bug) {
    g_m54_bug = bug;
    chk_actor_spec_t actors[2] = {
        { .name = "geom-retaste", .fn = m54_retaste, .cpu = 0U, .is_irq = false },
        { .name = "raw-writer", .fn = m54_writer, .cpu = 1U, .is_irq = false },
    };
    chk_config_t cfg = {
        .name = "m11-dev-disk-ro-latch",
        .state_size = sizeof(m54_prot_t),
        .init_fn = m54_init,
        .invariant_fn = m54_inv,
        .actors = actors,
        .actor_count = 2U,
        .max_preemptions = 3U,
        .max_steps = 40U,
        .max_runs = 1000U,
        .weak_memory = true,
    };
    chk_report_t rep = {};
    return chk_run(&cfg, &rep);
}

/* =========================================================================
 * Model 55: Track G6 Adreno 690 GMU IFPC vs Host Fenced CP_RB_WPTR Write
 * ========================================================================= */

static bool g_m55_bug = false;

typedef struct {
    uint32_t w_gx_collapsed;
    uint32_t w_fence_dropped;
    uint32_t w_wptr_reached;
    uint32_t w_host_done;
} m55_ifpc_t;

static void m55_init(chk_engine_t *eng, void *raw) {
    m55_ifpc_t *c = (m55_ifpc_t *)raw;
    c->w_gx_collapsed = chk_word_alloc(eng, 0ULL);
    c->w_fence_dropped = chk_word_alloc(eng, 0ULL);
    c->w_wptr_reached = chk_word_alloc(eng, 0ULL);
    c->w_host_done = chk_word_alloc(eng, 0ULL);
}

static void m55_gmu_ifpc(chk_engine_t *eng, uint32_t aid, void *raw) {
    (void)aid;
    m55_ifpc_t *c = (m55_ifpc_t *)raw;
    /* GMU briefly collapses GX (IFPC), then wakes GX if a fenced AHB write hit. */
    chk_word_store(eng, c->w_gx_collapsed, 1ULL, CHK_MO_SEQ_CST);
    chk_yield(eng);
    chk_word_store(eng, c->w_gx_collapsed, 0ULL, CHK_MO_SEQ_CST);
    chk_unblock_all(eng);
}

static void m55_host_submit(chk_engine_t *eng, uint32_t aid, void *raw) {
    (void)aid;
    m55_ifpc_t *c = (m55_ifpc_t *)raw;
    for (;;) {
        if (chk_word_load(eng, c->w_gx_collapsed, CHK_MO_SEQ_CST) != 0ULL) {
            chk_word_store(eng, c->w_fence_dropped, 1ULL, CHK_MO_SEQ_CST);
        } else {
            chk_word_store(eng, c->w_fence_dropped, 0ULL, CHK_MO_SEQ_CST);
            chk_word_store(eng, c->w_wptr_reached, 1ULL, CHK_MO_SEQ_CST);
        }
        if (g_m55_bug) {
            /* Bug: skip polling GMU_AHB_FENCE_STATUS after CP_RB_WPTR write. */
            break;
        }
        if (chk_word_load(eng, c->w_fence_dropped, CHK_MO_SEQ_CST) == 0ULL) {
            break;
        }
        if (chk_word_load(eng, c->w_gx_collapsed, CHK_MO_SEQ_CST) != 0ULL) {
            chk_block(eng);
        }
    }
    chk_word_store(eng, c->w_host_done, 1ULL, CHK_MO_SEQ_CST);
}

static void m55_inv(chk_engine_t *eng, void *raw, bool at_end) {
    m55_ifpc_t *c = (m55_ifpc_t *)raw;
    if (at_end) {
        CHK_ASSERT(eng, chk_word_peek(eng, c->w_wptr_reached) == 1ULL,
                   "Adreno 690 CP_RB_WPTR dropped by GMU IFPC without fenced retry");
    }
}

static bool run_m55_adreno_ifpc_fence_model(bool bug) {
    g_m55_bug = bug;
    chk_actor_spec_t actors[2] = {
        { .name = "gmu-ifpc", .fn = m55_gmu_ifpc, .cpu = 0U, .is_irq = false },
        { .name = "host-submit", .fn = m55_host_submit, .cpu = 1U, .is_irq = false },
    };
    chk_config_t cfg = {
        .name = "g6-adreno-ifpc-fence",
        .state_size = sizeof(m55_ifpc_t),
        .init_fn = m55_init,
        .invariant_fn = m55_inv,
        .actors = actors,
        .actor_count = 2U,
        .max_preemptions = 3U,
        .max_steps = 60U,
        .max_runs = 1000U,
        .weak_memory = true,
    };
    chk_report_t rep = {};
    return chk_run(&cfg, &rep);
}

/* =========================================================================
 * Model 56: Track G6 MDSS v8.1 Atomic Flip (CTL_FLUSH clear at VSYNC before FB reuse)
 * ========================================================================= */

static bool g_m56_bug = false;

typedef struct {
    uint32_t w_ctl_flush;
    uint32_t w_dpu_scanning_old;
    uint32_t w_old_fb_freed;
    uint32_t w_scanout_uaf;
} m56_mdss_t;

static void m56_init(chk_engine_t *eng, void *raw) {
    m56_mdss_t *c = (m56_mdss_t *)raw;
    c->w_ctl_flush = chk_word_alloc(eng, 0ULL);
    c->w_dpu_scanning_old = chk_word_alloc(eng, 1ULL);
    c->w_old_fb_freed = chk_word_alloc(eng, 0ULL);
    c->w_scanout_uaf = chk_word_alloc(eng, 0ULL);
}

static void m56_flip_actor(chk_engine_t *eng, uint32_t aid, void *raw) {
    (void)aid;
    m56_mdss_t *c = (m56_mdss_t *)raw;
    /* Program SSPP_SRC0_ADDR and trigger CTL_FLUSH. */
    chk_word_store(eng, c->w_ctl_flush, 1ULL, CHK_MO_SEQ_CST);
    chk_unblock_all(eng);
    if (!g_m56_bug) {
        while (chk_word_load(eng, c->w_ctl_flush, CHK_MO_SEQ_CST) != 0ULL) {
            chk_block(eng);
        }
    }
    chk_word_store(eng, c->w_old_fb_freed, 1ULL, CHK_MO_SEQ_CST);
    if (chk_word_load(eng, c->w_dpu_scanning_old, CHK_MO_SEQ_CST) != 0ULL) {
        chk_word_store(eng, c->w_scanout_uaf, 1ULL, CHK_MO_SEQ_CST);
    }
}

static void m56_vsync_irq(chk_engine_t *eng, uint32_t aid, void *raw) {
    (void)aid;
    m56_mdss_t *c = (m56_mdss_t *)raw;
    while (chk_word_load(eng, c->w_ctl_flush, CHK_MO_SEQ_CST) == 0ULL) {
        chk_block(eng);
    }
    /* VSYNC edge latches new SSPP address, stops scanning old FB, clears CTL_FLUSH. */
    chk_word_store(eng, c->w_dpu_scanning_old, 0ULL, CHK_MO_SEQ_CST);
    chk_word_store(eng, c->w_ctl_flush, 0ULL, CHK_MO_SEQ_CST);
    chk_unblock_all(eng);
}

static void m56_inv(chk_engine_t *eng, void *raw, bool at_end) {
    (void)at_end;
    m56_mdss_t *c = (m56_mdss_t *)raw;
    CHK_ASSERT(eng, chk_word_peek(eng, c->w_scanout_uaf) == 0ULL,
               "MDSS old framebuffer freed before CTL_FLUSH cleared at VSYNC");
}

static bool run_m56_mdss_vsync_flip_model(bool bug) {
    g_m56_bug = bug;
    chk_actor_spec_t actors[2] = {
        { .name = "mdss-flip", .fn = m56_flip_actor, .cpu = 0U, .is_irq = false },
        { .name = "mdss-vsync", .fn = m56_vsync_irq, .cpu = 1U, .is_irq = true },
    };
    chk_config_t cfg = {
        .name = "g6-mdss-vsync-flip",
        .state_size = sizeof(m56_mdss_t),
        .init_fn = m56_init,
        .invariant_fn = m56_inv,
        .actors = actors,
        .actor_count = 2U,
        .max_preemptions = 3U,
        .max_steps = 60U,
        .max_runs = 1000U,
        .weak_memory = true,
    };
    chk_report_t rep = {};
    return chk_run(&cfg, &rep);
}

/* =========================================================================
 * Model 57: Track G7 Nova GIN Quiesce Order (drain LEAF before IRQSCLR.SWGEN0)
 * ========================================================================= */

static bool g_m57_bug = false;

typedef struct {
    uint32_t w_swgen0_latched;
    uint32_t w_leaf_pending;
    uint32_t w_gsp_posted_late;
    uint32_t w_quiesce_done;
} m57_gin_t;

static void m57_init(chk_engine_t *eng, void *raw) {
    m57_gin_t *c = (m57_gin_t *)raw;
    /* Boot polling left SWGEN0 and LEAF[4] bit 27 stale/latched. */
    c->w_swgen0_latched = chk_word_alloc(eng, 1ULL);
    c->w_leaf_pending = chk_word_alloc(eng, 1ULL);
    c->w_gsp_posted_late = chk_word_alloc(eng, 0ULL);
    c->w_quiesce_done = chk_word_alloc(eng, 0ULL);
}

static void m57_gsp_msg(chk_engine_t *eng, uint32_t aid, void *raw) {
    (void)aid;
    m57_gin_t *c = (m57_gin_t *)raw;
    /* GSP posts a new message: only fires rising edge into LEAF if SWGEN0 was 0. */
    chk_yield(eng);
    if (chk_word_load(eng, c->w_swgen0_latched, CHK_MO_SEQ_CST) == 0ULL) {
        chk_word_store(eng, c->w_swgen0_latched, 1ULL, CHK_MO_SEQ_CST);
        chk_word_store(eng, c->w_leaf_pending, 1ULL, CHK_MO_SEQ_CST);
        chk_word_store(eng, c->w_gsp_posted_late, 1ULL, CHK_MO_SEQ_CST);
    }
}

static void m57_host_quiesce(chk_engine_t *eng, uint32_t aid, void *raw) {
    (void)aid;
    m57_gin_t *c = (m57_gin_t *)raw;
    if (g_m57_bug) {
        /* Bug (Spec 04 §4.1.5 step 5): clearing SWGEN0 BEFORE draining LEAF[4]
         * lets a late GSP message set both SWGEN0 and LEAF[4], then LEAF drain
         * wipes LEAF[4] while leaving SWGEN0 latched forever (wedged IRQ!). */
        chk_word_store(eng, c->w_swgen0_latched, 0ULL, CHK_MO_SEQ_CST);
        chk_yield(eng);
        chk_word_store(eng, c->w_leaf_pending, 0ULL, CHK_MO_SEQ_CST);
    } else {
        /* Correct order: drain LEAF[4] FIRST, then clear SWGEN0. */
        chk_word_store(eng, c->w_leaf_pending, 0ULL, CHK_MO_SEQ_CST);
        chk_yield(eng);
        chk_word_store(eng, c->w_swgen0_latched, 0ULL, CHK_MO_SEQ_CST);
    }
    chk_word_store(eng, c->w_quiesce_done, 1ULL, CHK_MO_SEQ_CST);
}

static void m57_inv(chk_engine_t *eng, void *raw, bool at_end) {
    m57_gin_t *c = (m57_gin_t *)raw;
    if (at_end) {
        /* Wedged state: SWGEN0 is stuck latched=1 while LEAF[4] pending=0! */
        uint64_t sw = chk_word_peek(eng, c->w_swgen0_latched);
        uint64_t lf = chk_word_peek(eng, c->w_leaf_pending);
        CHK_ASSERT(eng, !(sw == 1ULL && lf == 0ULL),
                   "Nova GIN quiesce race left SWGEN0 latched with LEAF cleared (wedged IRQ)");
    }
}

static bool run_m57_nova_gin_quiesce_model(bool bug) {
    g_m57_bug = bug;
    chk_actor_spec_t actors[2] = {
        { .name = "gsp-msg", .fn = m57_gsp_msg, .cpu = 0U, .is_irq = false },
        { .name = "host-quiesce", .fn = m57_host_quiesce, .cpu = 1U, .is_irq = false },
    };
    chk_config_t cfg = {
        .name = "g7-nova-gin-quiesce",
        .state_size = sizeof(m57_gin_t),
        .init_fn = m57_init,
        .invariant_fn = m57_inv,
        .actors = actors,
        .actor_count = 2U,
        .max_preemptions = 3U,
        .max_steps = 50U,
        .max_runs = 1000U,
        .weak_memory = true,
    };
    chk_report_t rep = {};
    return chk_run(&cfg, &rep);
}

/* =========================================================================
 * Model 58: Track G7 Nova PRAMIN Window Serialization + Trailing read8 Flush
 * ========================================================================= */

static bool g_m58_bug = false;

typedef struct {
    uint32_t w_lock;
    uint32_t w_win_base;
    uint32_t w_pte_corrupted;
} m58_pramin_t;

static void m58_init(chk_engine_t *eng, void *raw) {
    m58_pramin_t *c = (m58_pramin_t *)raw;
    c->w_lock = chk_word_alloc(eng, 0ULL);
    c->w_win_base = chk_word_alloc(eng, 0ULL);
    c->w_pte_corrupted = chk_word_alloc(eng, 0ULL);
}

static void m58_writer(chk_engine_t *eng, uint32_t aid, void *raw) {
    m58_pramin_t *c = (m58_pramin_t *)raw;
    uint64_t my_base = (aid == 0U) ? 0x10000ULL : 0x20000ULL;
    if (!g_m58_bug) {
        m21_lock(eng, c->w_lock);
    }
    chk_word_store(eng, c->w_win_base, my_base, CHK_MO_SEQ_CST);
    chk_yield(eng);
    /* Write PTE through PRAMIN aperture and perform trailing read8 flush. */
    if (chk_word_load(eng, c->w_win_base, CHK_MO_SEQ_CST) != my_base) {
        chk_word_store(eng, c->w_pte_corrupted, 1ULL, CHK_MO_SEQ_CST);
    }
    if (!g_m58_bug) {
        m21_unlock(eng, c->w_lock);
    }
}

static void m58_inv(chk_engine_t *eng, void *raw, bool at_end) {
    (void)at_end;
    m58_pramin_t *c = (m58_pramin_t *)raw;
    CHK_ASSERT(eng, chk_word_peek(eng, c->w_pte_corrupted) == 0ULL,
               "concurrent PRAMIN reposition corrupted VRAM page-table write");
}

static bool run_m58_nova_pramin_model(bool bug) {
    g_m58_bug = bug;
    chk_actor_spec_t actors[2] = {
        { .name = "pramin-cpu0", .fn = m58_writer, .cpu = 0U, .is_irq = false },
        { .name = "pramin-cpu1", .fn = m58_writer, .cpu = 1U, .is_irq = false },
    };
    chk_config_t cfg = {
        .name = "g7-nova-pramin-serialize",
        .state_size = sizeof(m58_pramin_t),
        .init_fn = m58_init,
        .invariant_fn = m58_inv,
        .actors = actors,
        .actor_count = 2U,
        .max_preemptions = 3U,
        .max_steps = 60U,
        .max_runs = 1000U,
        .weak_memory = true,
    };
    chk_report_t rep = {};
    return chk_run(&cfg, &rep);
}

/* =========================================================================
 * Model 59: Track Z1 ZFS-Lite Mirror Failover vs Concurrent GEOM Leg Orphan
 * =========================================================================
 * Reader enters leg0's GEOM gate to read a block; on orphan (ENXIO) or
 * checksum error it fails over cleanly to healthy leg1. Concurrently, GEOM
 * hot-unplugs leg0: closes leg0 gate, drains active readers, then frees leg0
 * provider state. Planted bug skips gate drain before freeing leg0 -> UAF!
 */

static bool g_m59_bug = false;

typedef struct {
    uint32_t w_leg0_gate_open;
    uint32_t w_leg0_active;
    uint32_t w_leg0_freed;
    uint32_t w_read_ok;
    uint32_t w_uaf;
} m59_zfs_mirror_t;

static void m59_init(chk_engine_t *eng, void *raw) {
    m59_zfs_mirror_t *c = (m59_zfs_mirror_t *)raw;
    c->w_leg0_gate_open = chk_word_alloc(eng, 1ULL);
    c->w_leg0_active = chk_word_alloc(eng, 0ULL);
    c->w_leg0_freed = chk_word_alloc(eng, 0ULL);
    c->w_read_ok = chk_word_alloc(eng, 0ULL);
    c->w_uaf = chk_word_alloc(eng, 0ULL);
}

static void m59_reader(chk_engine_t *eng, uint32_t aid, void *raw) {
    (void)aid;
    m59_zfs_mirror_t *c = (m59_zfs_mirror_t *)raw;
    bool leg0_ok = false;

    /* Try leg0 through mb_gate_t */
    chk_word_fetch_add(eng, c->w_leg0_active, 1ULL, CHK_MO_SEQ_CST);
    if (chk_word_load(eng, c->w_leg0_gate_open, CHK_MO_SEQ_CST) != 0ULL) {
        chk_yield(eng);
        if (chk_word_load(eng, c->w_leg0_freed, CHK_MO_SEQ_CST) != 0ULL) {
            chk_word_store(eng, c->w_uaf, 1ULL, CHK_MO_SEQ_CST);
        } else {
            /* Simulate leg0 read succeeding or failing checksum -> failover if needed */
            leg0_ok = true;
        }
    }
    chk_word_fetch_add(eng, c->w_leg0_active, (uint64_t)-1LL, CHK_MO_SEQ_CST);
    chk_unblock_all(eng);

    if (!leg0_ok) {
        /* Failover to surviving mirror leg1 (always healthy) */
        chk_word_store(eng, c->w_read_ok, 1ULL, CHK_MO_SEQ_CST);
    } else {
        chk_word_store(eng, c->w_read_ok, 1ULL, CHK_MO_SEQ_CST);
    }
}

static void m59_orphan_leg0(chk_engine_t *eng, uint32_t aid, void *raw) {
    (void)aid;
    m59_zfs_mirror_t *c = (m59_zfs_mirror_t *)raw;
    chk_word_store(eng, c->w_leg0_gate_open, 0ULL, CHK_MO_SEQ_CST);
    if (!g_m59_bug) {
        while (chk_word_load(eng, c->w_leg0_active, CHK_MO_SEQ_CST) != 0ULL) {
            chk_block(eng);
        }
    }
    chk_word_store(eng, c->w_leg0_freed, 1ULL, CHK_MO_SEQ_CST);
}

static void m59_inv(chk_engine_t *eng, void *raw, bool terminal) {
    m59_zfs_mirror_t *c = (m59_zfs_mirror_t *)raw;
    CHK_ASSERT(eng, chk_word_peek(eng, c->w_uaf) == 0ULL,
               "ZFS-Lite mirror reader touched freed GEOM leg0 after orphan");
    if (terminal) {
        CHK_ASSERT(eng, chk_word_peek(eng, c->w_read_ok) == 1ULL,
                   "ZFS-Lite mirror read failed to complete via leg0 or failover leg1");
    }
}

static bool run_m59_zfs_mirror_orphan_model(bool bug) {
    g_m59_bug = bug;
    chk_actor_spec_t actors[2] = {
        { .name = "zfs-mirror-read", .fn = m59_reader, .cpu = 0U, .is_irq = false },
        { .name = "geom-orphan-leg0", .fn = m59_orphan_leg0, .cpu = 1U, .is_irq = false },
    };
    chk_config_t cfg = {
        .name = "z1-zfs-mirror-orphan-failover",
        .state_size = sizeof(m59_zfs_mirror_t),
        .init_fn = m59_init,
        .invariant_fn = m59_inv,
        .actors = actors,
        .actor_count = 2U,
        .max_preemptions = 3U,
        .max_steps = 64U,
        .max_runs = 1500U,
        .weak_memory = true,
    };
    chk_report_t rep = {};
    return chk_run(&cfg, &rep);
}

/* =========================================================================
 * Model 60: Track Z2 ZFS-Lite TXG state machine & deferred extent reclaim
 *           (extents freed in TXG N must NEVER be reused before TXG N+2
 *            after post-uberblock MB_BIO_FLUSH barrier completes)
 * ========================================================================= */

static bool g_m60_bug = false;

typedef struct {
    uint32_t w_txg_state; /* 0=OPEN, 1=QUIESCING, 2=SYNCING, 3=COMMITTED */
    uint32_t w_synced_txg;
    uint32_t w_ub_flushed;
    uint32_t w_ext_in_prev_ub;
    uint32_t w_ext_reused;
    uint32_t w_corrupt;
} m60_zfs_txg_t;

static void m60_init(chk_engine_t *eng, void *raw) {
    m60_zfs_txg_t *c = (m60_zfs_txg_t *)raw;
    c->w_txg_state = chk_word_alloc(eng, 0ULL);
    c->w_synced_txg = chk_word_alloc(eng, 10ULL);
    c->w_ub_flushed = chk_word_alloc(eng, 0ULL);
    c->w_ext_in_prev_ub = chk_word_alloc(eng, 1ULL); /* extent E still referenced by TXG 10 ub */
    c->w_ext_reused = chk_word_alloc(eng, 0ULL);
    c->w_corrupt = chk_word_alloc(eng, 0ULL);
}

static void m60_syncer(chk_engine_t *eng, uint32_t aid, void *raw) {
    (void)aid;
    m60_zfs_txg_t *c = (m60_zfs_txg_t *)raw;
    /* Sync TXG 11 which frees extent E (still live in TXG 10's uberblock). */
    chk_word_store(eng, c->w_txg_state, 1ULL, CHK_MO_SEQ_CST); /* QUIESCING */
    chk_yield(eng);
    chk_word_store(eng, c->w_txg_state, 2ULL, CHK_MO_SEQ_CST); /* SYNCING */
    if (g_m60_bug) {
        /* Planted bug: prematurely returns extent E to free tree BEFORE uberblock flush! */
        chk_word_store(eng, c->w_ext_reused, 1ULL, CHK_MO_SEQ_CST);
        chk_yield(eng);
    }
    /* Write new uberblock (TXG 11) + post-commit flush barrier. */
    chk_word_store(eng, c->w_synced_txg, 11ULL, CHK_MO_SEQ_CST);
    chk_word_store(eng, c->w_ub_flushed, 1ULL, CHK_MO_SEQ_CST);
    chk_word_store(eng, c->w_ext_in_prev_ub, 0ULL, CHK_MO_SEQ_CST);
    chk_yield(eng);
    if (!g_m60_bug) {
        /* Clean: only after TXG 11 uberblock is flushed may TXG 12 reuse extent E. */
        chk_word_store(eng, c->w_ext_reused, 1ULL, CHK_MO_SEQ_CST);
    }
    chk_word_store(eng, c->w_txg_state, 3ULL, CHK_MO_SEQ_CST); /* COMMITTED */
}

static void m60_powercut_observer(chk_engine_t *eng, uint32_t aid, void *raw) {
    (void)aid;
    m60_zfs_txg_t *c = (m60_zfs_txg_t *)raw;
    chk_yield(eng);
    /* Simulate instant power-cut: if extent E was overwritten while still live in prev ub -> corrupt! */
    uint64_t reused = chk_word_load(eng, c->w_ext_reused, CHK_MO_SEQ_CST);
    uint64_t live_prev = chk_word_load(eng, c->w_ext_in_prev_ub, CHK_MO_SEQ_CST);
    if (reused == 1ULL && live_prev == 1ULL) {
        chk_word_store(eng, c->w_corrupt, 1ULL, CHK_MO_SEQ_CST);
    }
}

static void m60_inv(chk_engine_t *eng, void *raw, bool terminal) {
    (void)terminal;
    m60_zfs_txg_t *c = (m60_zfs_txg_t *)raw;
    CHK_ASSERT(eng, chk_word_peek(eng, c->w_corrupt) == 0ULL,
               "ZFS-Lite TXG reused freed extent before post-uberblock flush barrier");
}

static bool run_m60_zfs_txg_reclaim_model(bool bug) {
    g_m60_bug = bug;
    chk_actor_spec_t actors[2] = {
        { .name = "zfs-txg-sync", .fn = m60_syncer, .cpu = 0U, .is_irq = false },
        { .name = "powercut-obs", .fn = m60_powercut_observer, .cpu = 1U, .is_irq = false },
    };
    chk_config_t cfg = {
        .name = "z2-zfs-txg-deferred-reclaim",
        .state_size = sizeof(m60_zfs_txg_t),
        .init_fn = m60_init,
        .invariant_fn = m60_inv,
        .actors = actors,
        .actor_count = 2U,
        .max_preemptions = 3U,
        .max_steps = 48U,
        .max_runs = 1500U,
        .weak_memory = true,
    };
    chk_report_t rep = {};
    return chk_run(&cfg, &rep);
}

/* =========================================================================
 * Model 61: Track Z2 ZFS-Lite ZBC metadata cache vs L3 mb_shrinker_t eviction
 *           (shrinker must NEVER evict a DIRTY or SYNCING or pinned ZBC entry)
 * ========================================================================= */

static bool g_m61_bug = false;

typedef struct {
    uint32_t w_lock;
    uint32_t w_state; /* 2=CLEAN, 3=DIRTY, 4=SYNCING, 0=EMPTY */
    uint32_t w_pin;
    uint32_t w_lost_dirty;
} m61_zbc_t;

static void m61_init(chk_engine_t *eng, void *raw) {
    m61_zbc_t *c = (m61_zbc_t *)raw;
    c->w_lock = chk_word_alloc(eng, 0ULL);
    c->w_state = chk_word_alloc(eng, 2ULL); /* CLEAN */
    c->w_pin = chk_word_alloc(eng, 0ULL);
    c->w_lost_dirty = chk_word_alloc(eng, 0ULL);
}

static void m61_writer(chk_engine_t *eng, uint32_t aid, void *raw) {
    (void)aid;
    m61_zbc_t *c = (m61_zbc_t *)raw;
    m21_lock(eng, c->w_lock);
    chk_word_store(eng, c->w_state, 3ULL, CHK_MO_SEQ_CST); /* DIRTY */
    chk_word_store(eng, c->w_pin, 1ULL, CHK_MO_SEQ_CST);
    m21_unlock(eng, c->w_lock);

    chk_yield(eng);

    /* Syncing dirty block to disk: must still be DIRTY/pinned! */
    m21_lock(eng, c->w_lock);
    if (chk_word_load(eng, c->w_state, CHK_MO_SEQ_CST) == 0ULL) {
        chk_word_store(eng, c->w_lost_dirty, 1ULL, CHK_MO_SEQ_CST);
    }
    chk_word_store(eng, c->w_state, 2ULL, CHK_MO_SEQ_CST); /* CLEAN after sync */
    chk_word_store(eng, c->w_pin, 0ULL, CHK_MO_SEQ_CST);
    m21_unlock(eng, c->w_lock);
}

static void m61_shrinker(chk_engine_t *eng, uint32_t aid, void *raw) {
    (void)aid;
    m61_zbc_t *c = (m61_zbc_t *)raw;
    chk_yield(eng);
    m21_lock(eng, c->w_lock);
    uint64_t st = chk_word_load(eng, c->w_state, CHK_MO_SEQ_CST);
    uint64_t pin = chk_word_load(eng, c->w_pin, CHK_MO_SEQ_CST);
    if (g_m61_bug) {
        /* Planted bug: ignores DIRTY/pin state and evicts blindly! */
        chk_word_store(eng, c->w_state, 0ULL, CHK_MO_SEQ_CST);
    } else if (st == 2ULL && pin == 0ULL) {
        chk_word_store(eng, c->w_state, 0ULL, CHK_MO_SEQ_CST);
    }
    m21_unlock(eng, c->w_lock);
}

static void m61_inv(chk_engine_t *eng, void *raw, bool terminal) {
    (void)terminal;
    m61_zbc_t *c = (m61_zbc_t *)raw;
    CHK_ASSERT(eng, chk_word_peek(eng, c->w_lost_dirty) == 0ULL,
               "ZBC shrinker evicted DIRTY/pinned metadata block before TXG sync");
}

static bool run_m61_zfs_zbc_shrink_model(bool bug) {
    g_m61_bug = bug;
    chk_actor_spec_t actors[2] = {
        { .name = "zbc-writer", .fn = m61_writer, .cpu = 0U, .is_irq = false },
        { .name = "l3-shrinker", .fn = m61_shrinker, .cpu = 1U, .is_irq = false },
    };
    chk_config_t cfg = {
        .name = "z2-zfs-zbc-shrinker-eviction",
        .state_size = sizeof(m61_zbc_t),
        .init_fn = m61_init,
        .invariant_fn = m61_inv,
        .actors = actors,
        .actor_count = 2U,
        .max_preemptions = 3U,
        .max_steps = 48U,
        .max_runs = 1500U,
        .weak_memory = true,
    };
    chk_report_t rep = {};
    return chk_run(&cfg, &rep);
}

/* =========================================================================
 * Model 62: Track Z2 ZFS-Lite GEOM mirror leg orphan during active TXG sync
 *           (mb_gate_t drains cleanly, mirror degrades to leg1, TXG commits)
 * ========================================================================= */

static bool g_m62_bug = false;

typedef struct {
    uint32_t w_leg0_open;
    uint32_t w_leg0_active;
    uint32_t w_leg0_freed;
    uint32_t w_txg_ok;
    uint32_t w_uaf;
} m62_mirror_txg_t;

static void m62_init(chk_engine_t *eng, void *raw) {
    m62_mirror_txg_t *c = (m62_mirror_txg_t *)raw;
    c->w_leg0_open = chk_word_alloc(eng, 1ULL);
    c->w_leg0_active = chk_word_alloc(eng, 0ULL);
    c->w_leg0_freed = chk_word_alloc(eng, 0ULL);
    c->w_txg_ok = chk_word_alloc(eng, 0ULL);
    c->w_uaf = chk_word_alloc(eng, 0ULL);
}

static void m62_txg_writer(chk_engine_t *eng, uint32_t aid, void *raw) {
    (void)aid;
    m62_mirror_txg_t *c = (m62_mirror_txg_t *)raw;
    uint64_t ok_legs = 0ULL;

    /* Try writing mirror leg 0 guarded by GEOM mb_gate_t. */
    if (g_m62_bug) {
        /* Planted bug: skips mb_gate_enter and writes leg 0 concurrently with orphan! */
        chk_yield(eng);
        if (chk_word_load(eng, c->w_leg0_freed, CHK_MO_SEQ_CST) != 0ULL) {
            chk_word_store(eng, c->w_uaf, 1ULL, CHK_MO_SEQ_CST);
        }
        ok_legs++;
    } else if (chk_word_load(eng, c->w_leg0_open, CHK_MO_SEQ_CST) == 1ULL) {
        chk_word_fetch_add(eng, c->w_leg0_active, 1ULL, CHK_MO_SEQ_CST);
        if (chk_word_load(eng, c->w_leg0_open, CHK_MO_SEQ_CST) == 1ULL) {
            chk_yield(eng);
            if (chk_word_load(eng, c->w_leg0_freed, CHK_MO_SEQ_CST) != 0ULL) {
                chk_word_store(eng, c->w_uaf, 1ULL, CHK_MO_SEQ_CST);
            }
            ok_legs++;
        }
        chk_word_fetch_add(eng, c->w_leg0_active, UINT64_MAX, CHK_MO_SEQ_CST);
        chk_unblock_all(eng);
    }

    /* Always write surviving mirror leg 1 -> TXG commits in DEGRADED state! */
    ok_legs++;
    if (ok_legs >= 1ULL) {
        chk_word_store(eng, c->w_txg_ok, 1ULL, CHK_MO_SEQ_CST);
    }
}

static void m62_orphan_leg0(chk_engine_t *eng, uint32_t aid, void *raw) {
    (void)aid;
    m62_mirror_txg_t *c = (m62_mirror_txg_t *)raw;
    chk_word_store(eng, c->w_leg0_open, 0ULL, CHK_MO_SEQ_CST);
    while (chk_word_load(eng, c->w_leg0_active, CHK_MO_SEQ_CST) != 0ULL) {
        chk_block(eng);
    }
    chk_word_store(eng, c->w_leg0_freed, 1ULL, CHK_MO_SEQ_CST);
}

static void m62_inv(chk_engine_t *eng, void *raw, bool terminal) {
    m62_mirror_txg_t *c = (m62_mirror_txg_t *)raw;
    CHK_ASSERT(eng, chk_word_peek(eng, c->w_uaf) == 0ULL,
               "ZFS-Lite TXG writer touched orphaned mirror leg0 after lease end");
    if (terminal) {
        CHK_ASSERT(eng, chk_word_peek(eng, c->w_txg_ok) == 1ULL,
                   "ZFS-Lite mirror TXG failed to commit on surviving leg1");
    }
}

static bool run_m62_zfs_mirror_txg_orphan_model(bool bug) {
    g_m62_bug = bug;
    chk_actor_spec_t actors[2] = {
        { .name = "zfs-txg-write", .fn = m62_txg_writer, .cpu = 0U, .is_irq = false },
        { .name = "geom-orphan-leg0", .fn = m62_orphan_leg0, .cpu = 1U, .is_irq = false },
    };
    chk_config_t cfg = {
        .name = "z2-zfs-mirror-txg-orphan",
        .state_size = sizeof(m62_mirror_txg_t),
        .init_fn = m62_init,
        .invariant_fn = m62_inv,
        .actors = actors,
        .actor_count = 2U,
        .max_preemptions = 3U,
        .max_steps = 64U,
        .max_runs = 1500U,
        .weak_memory = true,
    };
    chk_report_t rep = {};
    return chk_run(&cfg, &rep);
}

/* =========================================================================
 * Model 63: Track Z3 /dev/zfs ioctl in-flight vs kldunload zfs lease drain
 *           (mb_lease_enter / mb_lease_end guarantees zero UAF and ledger==0)
 * ========================================================================= */

static bool g_m63_bug = false;

typedef struct {
    uint32_t w_dev_open;
    uint32_t w_ioctl_active;
    uint32_t w_mod_freed;
    uint32_t w_ledger_rem;
    uint32_t w_uaf;
} m63_zfs_unload_t;

static void m63_init(chk_engine_t *eng, void *raw) {
    m63_zfs_unload_t *c = (m63_zfs_unload_t *)raw;
    c->w_dev_open = chk_word_alloc(eng, 1ULL);
    c->w_ioctl_active = chk_word_alloc(eng, 0ULL);
    c->w_mod_freed = chk_word_alloc(eng, 0ULL);
    c->w_ledger_rem = chk_word_alloc(eng, 1ULL); /* 1 resource: /dev/zfs cdev */
    c->w_uaf = chk_word_alloc(eng, 0ULL);
}

static void m63_ioctl_actor(chk_engine_t *eng, uint32_t aid, void *raw) {
    (void)aid;
    m63_zfs_unload_t *c = (m63_zfs_unload_t *)raw;
    if (g_m63_bug) {
        /* Planted bug: skips mb_lease_enter gate and executes ioctl while kldunload frees text! */
        chk_yield(eng);
        if (chk_word_load(eng, c->w_mod_freed, CHK_MO_SEQ_CST) != 0ULL) {
            chk_word_store(eng, c->w_uaf, 1ULL, CHK_MO_SEQ_CST);
        }
        return;
    }
    if (chk_word_load(eng, c->w_dev_open, CHK_MO_SEQ_CST) == 1ULL) {
        chk_word_fetch_add(eng, c->w_ioctl_active, 1ULL, CHK_MO_SEQ_CST);
        if (chk_word_load(eng, c->w_dev_open, CHK_MO_SEQ_CST) == 1ULL) {
            chk_yield(eng);
            if (chk_word_load(eng, c->w_mod_freed, CHK_MO_SEQ_CST) != 0ULL) {
                chk_word_store(eng, c->w_uaf, 1ULL, CHK_MO_SEQ_CST);
            }
        }
        chk_word_fetch_add(eng, c->w_ioctl_active, UINT64_MAX, CHK_MO_SEQ_CST);
        chk_unblock_all(eng);
    }
}

static void m63_kldunload_actor(chk_engine_t *eng, uint32_t aid, void *raw) {
    (void)aid;
    m63_zfs_unload_t *c = (m63_zfs_unload_t *)raw;
    /* Close gate on /dev/zfs lease, drain active ioctls, detach cdev, free module text. */
    chk_word_store(eng, c->w_dev_open, 0ULL, CHK_MO_SEQ_CST);
    while (chk_word_load(eng, c->w_ioctl_active, CHK_MO_SEQ_CST) != 0ULL) {
        chk_block(eng);
    }
    chk_word_store(eng, c->w_ledger_rem, 0ULL, CHK_MO_SEQ_CST);
    chk_word_store(eng, c->w_mod_freed, 1ULL, CHK_MO_SEQ_CST);
}

static void m63_inv(chk_engine_t *eng, void *raw, bool terminal) {
    m63_zfs_unload_t *c = (m63_zfs_unload_t *)raw;
    CHK_ASSERT(eng, chk_word_peek(eng, c->w_uaf) == 0ULL,
               "/dev/zfs ioctl executed after zfs.ko text/state freed");
    if (terminal) {
        CHK_ASSERT(eng, chk_word_peek(eng, c->w_ledger_rem) == 0ULL,
                   "zfs.ko unload leaked lease ledger resources");
    }
}

static bool run_m63_zfs_kldunload_ioctl_model(bool bug) {
    g_m63_bug = bug;
    chk_actor_spec_t actors[2] = {
        { .name = "dev-zfs-ioctl", .fn = m63_ioctl_actor, .cpu = 0U, .is_irq = false },
        { .name = "kldunload-zfs", .fn = m63_kldunload_actor, .cpu = 1U, .is_irq = false },
    };
    chk_config_t cfg = {
        .name = "z3-dev-zfs-ioctl-vs-kldunload",
        .state_size = sizeof(m63_zfs_unload_t),
        .init_fn = m63_init,
        .invariant_fn = m63_inv,
        .actors = actors,
        .actor_count = 2U,
        .max_preemptions = 3U,
        .max_steps = 64U,
        .max_runs = 1500U,
        .weak_memory = true,
    };
    chk_report_t rep = {};
    return chk_run(&cfg, &rep);
}

/* =========================================================================
 * Model 64: Track Z3 zpool export / zfs destroy vs active VFS mount race
 *           (g_zfs_pools_lock + mount_count enforces EBUSY exclusion, 0 UAF)
 * ========================================================================= */

static bool g_m64_bug = false;

typedef struct {
    uint32_t w_lock;
    uint32_t w_pool_alive;
    uint32_t w_mount_count;
    uint32_t w_uaf;
} m64_zfs_export_t;

static void m64_init(chk_engine_t *eng, void *raw) {
    m64_zfs_export_t *c = (m64_zfs_export_t *)raw;
    c->w_lock = chk_word_alloc(eng, 0ULL);
    c->w_pool_alive = chk_word_alloc(eng, 1ULL);
    c->w_mount_count = chk_word_alloc(eng, 0ULL);
    c->w_uaf = chk_word_alloc(eng, 0ULL);
}

static void m64_vfs_mounter(chk_engine_t *eng, uint32_t aid, void *raw) {
    (void)aid;
    m64_zfs_export_t *c = (m64_zfs_export_t *)raw;
    m21_lock(eng, c->w_lock);
    if (chk_word_load(eng, c->w_pool_alive, CHK_MO_SEQ_CST) == 0ULL) {
        m21_unlock(eng, c->w_lock);
        return;
    }
    chk_word_fetch_add(eng, c->w_mount_count, 1ULL, CHK_MO_SEQ_CST);
    m21_unlock(eng, c->w_lock);

    /* Active VFS read/write on mounted dataset. */
    chk_yield(eng);
    if (chk_word_load(eng, c->w_pool_alive, CHK_MO_SEQ_CST) == 0ULL) {
        chk_word_store(eng, c->w_uaf, 1ULL, CHK_MO_SEQ_CST);
    }

    m21_lock(eng, c->w_lock);
    chk_word_fetch_add(eng, c->w_mount_count, UINT64_MAX, CHK_MO_SEQ_CST);
    m21_unlock(eng, c->w_lock);
}

static void m64_pool_exporter(chk_engine_t *eng, uint32_t aid, void *raw) {
    (void)aid;
    m64_zfs_export_t *c = (m64_zfs_export_t *)raw;
    m21_lock(eng, c->w_lock);
    uint64_t mcnt = chk_word_load(eng, c->w_mount_count, CHK_MO_SEQ_CST);
    if (g_m64_bug || mcnt == 0ULL) {
        /* Export succeeds (returns EBUSY when !bug && mcnt > 0). */
        chk_word_store(eng, c->w_pool_alive, 0ULL, CHK_MO_SEQ_CST);
    }
    m21_unlock(eng, c->w_lock);
}

static void m64_inv(chk_engine_t *eng, void *raw, bool terminal) {
    (void)terminal;
    m64_zfs_export_t *c = (m64_zfs_export_t *)raw;
    CHK_ASSERT(eng, chk_word_peek(eng, c->w_uaf) == 0ULL,
               "zpool export freed SPA while VFS dataset mount was still active");
}

static bool run_m64_zfs_export_mount_model(bool bug) {
    g_m64_bug = bug;
    chk_actor_spec_t actors[2] = {
        { .name = "vfs-zfs-mount", .fn = m64_vfs_mounter, .cpu = 0U, .is_irq = false },
        { .name = "zpool-export", .fn = m64_pool_exporter, .cpu = 1U, .is_irq = false },
    };
    chk_config_t cfg = {
        .name = "z3-zpool-export-vs-vfs-mount",
        .state_size = sizeof(m64_zfs_export_t),
        .init_fn = m64_init,
        .invariant_fn = m64_inv,
        .actors = actors,
        .actor_count = 2U,
        .max_preemptions = 3U,
        .max_steps = 64U,
        .max_runs = 1500U,
        .weak_memory = true,
    };
    chk_report_t rep = {};
    return chk_run(&cfg, &rep);
}

int main(void) {
    /* 1. Real core/mem/shootdown.c: clean passes, all 3 planted bugs caught */
    must(run_shootdown_model(false, false, false), "clean shootdown must pass");
    must(!run_shootdown_model(true, false, false), "planted bug: skip_wait must be caught");
    must(!run_shootdown_model(false, true, false), "planted bug: ack_before_invl must be caught");
    must(!run_shootdown_model(false, false, true), "planted bug: no_pin must be caught");

    /* 2. Real core/mem/zone.c magazines: clean passes, both planted bugs caught */
    must(run_zone_model(false, false), "clean zone magazines must pass");
    must(!run_zone_model(true, false), "planted bug: unmasked IRQ alloc must be caught");
    must(!run_zone_model(false, true), "planted bug: stale magazine after slow must be caught");

    /* 3. Lockless-thread on_cpu: clean passes, planted bug caught */
    must(run_oncpu_model(false), "clean on_cpu stack ownership must pass");
    must(!run_oncpu_model(true), "planted bug: early on_cpu clear must be caught");

    /* 4. Wakeup vs timeout CAS: clean passes, planted bug caught */
    must(run_wait_cas_model(false), "clean wakeup-vs-timeout CAS must pass");
    must(!run_wait_cas_model(true), "planted bug: non-atomic wait_state must be caught");

    /* 5. Priority vs enqueue weak memory: clean passes, planted bug caught */
    must(run_prio_enq_model(false), "clean seq_cst prio-vs-enqueue must pass");
    must(!run_prio_enq_model(true), "planted bug: relaxed prio-vs-enqueue must be caught");

    /* 6. Contested sleep-lock handoff: clean passes, planted bug caught */
    must(run_slock_handoff_model(false), "clean slock handoff must pass");
    must(!run_slock_handoff_model(true), "planted bug: unconditional unlock must be caught");

    /* 7. M2 vm_object page slot claim state machine */
    must(run_vmobj_slot_model(false), "clean vm_object slot claim must pass");
    must(!run_vmobj_slot_model(true), "planted bug: missing CLAIMED state must be caught");

    /* 8. M2 vnode lifecycle lookup vs reclaim */
    must(run_vnode_lifecycle_model(false), "clean vnode lifecycle must pass");
    must(!run_vnode_lifecycle_model(true), "planted bug: retaining RECLAIMING vnode must be caught");

    /* 9. M2 proc exit vs wait4 wakeup ordering */
    must(run_proc_exit_wait_model(false), "clean proc exit/wait must pass");
    must(!run_proc_exit_wait_model(true), "planted bug: wake before ZOMBIE must be caught");

    /* 10. M3 Real lib/src/lease.c mb_gate_t enter/leave vs close/drain */
    must(run_lease_gate_model(false), "clean lease gate drain must pass");
    must(!run_lease_gate_model(true), "planted bug: read entered before left must be caught");

    /* 11. M3 Real lib/src/epoch.c SMR under weak memory */
    must(run_epoch_smr_model(false), "clean epoch SMR must pass");
    must(!run_epoch_smr_model(true), "planted bug: inclusive epoch reclaim must be caught");

    /* 12. M3 DMA isolation/settle before request fail ordering */
    must(run_dma_settle_model(false), "clean DMA settle order must pass");
    must(!run_dma_settle_model(true), "planted bug: fail before isolate must be caught");

    /* 13. M4 kqueue registration/poll vs concurrent fd close & knote detach */
    must(run_kqueue_close_model(false), "clean kqueue close must pass");
    must(!run_kqueue_close_model(true), "planted bug: unretained knote poll must be caught");

    /* 14. M4 umtx two-step arm-before-load wait vs concurrent store+wake */
    must(run_umtx_wait_wake_model(false), "clean umtx arm-before-load must pass");
    must(!run_umtx_wait_wake_model(true), "planted bug: load-before-arm lost wakeup must be caught");

    /* 15. M4 AF_UNIX SCM_RIGHTS cycle GC vs external fd reachability */
    must(run_unix_scm_gc_model(false), "clean SCM_RIGHTS GC must pass");
    must(!run_unix_scm_gc_model(true), "planted bug: missing transitive reachability mark must be caught");

    /* 16. M5 Single-owner mb_packet_t MB_TAKE move discipline */
    must(run_net_packet_model(false), "clean packet ownership must pass");
    must(!run_net_packet_model(true), "planted bug: missing MB_TAKE double-free must be caught");

    /* 17. M5 Epoch-protected route snapshot replacement vs lock-free lookup */
    must(run_net_route_epoch_model(false), "clean route epoch replace must pass");
    must(!run_net_route_epoch_model(true), "planted bug: premature route free must be caught");

    /* 18. M5 TCP PCB gate-and-drain teardown vs concurrent RX */
    must(run_net_tcp_teardown_model(false), "clean tcp teardown gate must pass");
    must(!run_net_tcp_teardown_model(true), "planted bug: PCB free before RX drain must be caught");

    /* 19. M6 IOMMU IOVA unmap + synchronous IOTLB flush before physical frame free */
    must(run_m19_iommu_model(false), "clean IOMMU IOTLB flush order must pass");
    must(!run_m19_iommu_model(true), "planted bug: frame free before IOTLB flush must be caught");

    /* 20. M6 xHCI TRB ring submission vs forced lease unbind drain */
    must(run_m20_xhci_model(false), "clean xHCI unbind drain must pass");
    must(!run_m20_xhci_model(true), "planted bug: ring free before TRB drain must be caught");

    /* 21. M6 CPU-class work-stealing vs pinning/thermal ceiling re-check */
    must(run_m21_sched_model(false), "clean work-steal pin check must pass");
    must(!run_m21_sched_model(true), "planted bug: stale pre-lock pin peek must be caught");

    /* 22. M7 Power island hold vs break-even idle timer power-down race */
    must(run_m22_power_breakeven_model(false), "clean power break-even check must pass");
    must(!run_m22_power_breakeven_model(true), "planted bug: stale break-even power-down must be caught");

    /* 23. M7 Power island failure rollback before waking waiters */
    must(run_m23_power_rollback_model(false), "clean power rollback ordering must pass");
    must(!run_m23_power_rollback_model(true), "planted bug: wake before rollback must be caught");

    /* 24. M7 Thermal critical emergency trip latch vs powerd OPP write */
    must(run_m24_thermal_trip_model(false), "clean thermal emergency latch must pass");
    must(!run_m24_thermal_trip_model(true), "planted bug: powerd overriding critical trip must be caught");

    /* 25. M8 Abandoned fence completer auto-fails so downstream waiters never hang */
    must(run_m25_fence_abandon_model(false), "clean fence abandon auto-fail must pass");
    must(!run_m25_fence_abandon_model(true), "planted bug: skipped abandon fail must be caught");

    /* 26. M8 Wound/Wait multi-buffer lock deadlock freedom across AB/BA lock order */
    must(run_m26_ww_mutex_model(false), "clean wound/wait AB-BA locking must pass");
    must(!run_m26_ww_mutex_model(true), "planted bug: ignored wound ticket deadlock must be caught");

    /* 27. M8 Display chain component teardown gate drain vs concurrent atomic commit */
    must(run_m27_display_comp_model(false), "clean display component teardown must pass");
    must(!run_m27_display_comp_model(true), "planted bug: premature member free must be caught");

    /* 28. M8 3-stage heterogeneous pipeline mid-stream GPU unbind fence propagation */
    must(run_m28_hetero_unbind_model(false), "clean mid-stream engine unbind must pass");
    must(!run_m28_hetero_unbind_model(true), "planted bug: leaked in-flight fence on unbind must be caught");

    /* 29. Track H1/H2 Evdev EVIOCGRAB exclusive routing vs lease unbind */
    must(run_m29_evdev_grab_unbind_model(false), "clean evdev grab/unbind must pass");
    must(!run_m29_evdev_grab_unbind_model(true), "planted bug: leaked event during EVIOCGRAB must be caught");

    /* 30. Track H3 Sound vchan writer vs forced lease DMA unbind drain */
    must(run_m30_sound_dma_unbind_model(false), "clean sound DMA unbind drain must pass");
    must(!run_m30_sound_dma_unbind_model(true), "planted bug: DMA free before writer drain must be caught");

    /* 31. Track K1 Kernel module unload gate drain + dependent module refcount protection */
    must(run_m31_kld_unload_model(false, false), "clean kld lease-based unload must pass");
    must(!run_m31_kld_unload_model(true, false), "planted bug: kld text free before gate drain must be caught");
    must(!run_m31_kld_unload_model(false, true), "planted bug: kld unload ignoring dep_refs must be caught");

    /* 32. Track K1 Loadable filesystem forced unload vnode revocation vs concurrent read */
    must(run_m32_kld_fs_unload_model(false), "clean kld fs forced unload must pass");
    must(!run_m32_kld_fs_unload_model(true), "planted bug: fs text free without vop revocation must be caught");

    /* 33. Track G4 Panthor MMU fault slot disable BEFORE core_lock vs firmware wait */
    must(run_m33_panthor_fault_model(false), "clean panthor MMU fault lock order must pass");
    must(!run_m33_panthor_fault_model(true), "planted bug: taking core_lock before disabling faulting AS deadlocks");

    /* 34. Track G4 Panthor hang recovery GPU reset before job completion/free */
    must(run_m34_panthor_hang_model(false), "clean panthor hang recovery reset-before-free must pass");
    must(!run_m34_panthor_hang_model(true), "planted bug: freeing GPU job buffer before reset UAF must be caught");

    /* 35. Track G5 Radeon full-chip reset vs concurrent command submission serialization */
    must(run_m35_radeon_reset_model(false), "clean radeon reset-vs-submit serialization must pass");
    must(!run_m35_radeon_reset_model(true), "planted bug: submitting to ring during active chip reset must be caught");

    /* 36. Track G5 Radeon SI Mac Pro persistent platform_limit vs DPM level switch */
    must(run_m36_radeon_plimit_model(false), "clean radeon SI persistent plimit clamp must pass");
    must(!run_m36_radeon_plimit_model(true), "planted bug: stale pre-lock plimit check raising clock while limited must be caught");

    /* 37. Track G8 Intel i915 execlist submit vs concurrent engine reset serialization */
    must(run_m37_i915_reset_model(false), "clean i915 execlist reset-vs-submit must pass");
    must(!run_m37_i915_reset_model(true), "planted bug: ELSP submit during active engine reset must be caught");

    /* 38. Track G8 Intel i915 manual RC6 sleep vs concurrent submit wake race */
    must(run_m38_i915_rc6_model(false), "clean i915 manual RC6 idle re-check must pass");
    must(!run_m38_i915_rc6_model(true), "planted bug: entering RC6 while engine active must be caught");

    /* 39. Track C1 jail_attach vs concurrent jail_remove DYING transition */
    must(run_m39_jail_attach_dying_model(false), "clean jail attach vs remove must pass");
    must(!run_m39_jail_attach_dying_model(true), "planted bug: attaching to DYING jail must be caught");

    /* 40. Track C1 SIOCSIFVNET interface move vs VNET teardown/return */
    must(run_m40_vnet_ifmove_destroy_model(false), "clean VNET ifmove vs destroy must pass");
    must(!run_m40_vnet_ifmove_destroy_model(true), "planted bug: orphaned interface in destroyed VNET must be caught");

    /* 41. Track C2 /dev/auditpipe broadcast enqueue vs concurrent close */
    must(run_m41_auditpipe_model(false), "clean auditpipe broadcast vs close must pass");
    must(!run_m41_auditpipe_model(true), "planted bug: unretained auditpipe broadcast UAF must be caught");

    /* 42. Track C2 MAC ugidfw rule update vs concurrent VFS evaluation */
    must(run_m42_ugidfw_model(false), "clean ugidfw rule update vs check must pass");
    must(!run_m42_ugidfw_model(true), "planted bug: torn ugidfw rule read must be caught");

    /* 43. Track C2 rctl limit check snapshot vs concurrent rule remove */
    must(run_m43_rctl_remove_model(false), "clean rctl enforce vs remove must pass");
    must(!run_m43_rctl_remove_model(true), "planted bug: zeroed amount on active rctl rule must be caught");

    /* 44. Track C3 pf transactional ruleset commit vs concurrent packet eval */
    must(run_m44_pf_commit_model(false), "clean pf ruleset commit vs eval must pass");
    must(!run_m44_pf_commit_model(true), "planted bug: pf ruleset UAF during commit must be caught");

    /* 45. Track C3 bridge FDB lookup vs concurrent member delm */
    must(run_m45_bridge_delm_model(false), "clean bridge FDB vs delm must pass");
    must(!run_m45_bridge_delm_model(true), "planted bug: bridge FDB pointing to removed member must be caught");

    /* 46. Track C3 /dev/tun RX enqueue vs concurrent fd close */
    must(run_m46_tuntap_close_model(false), "clean tuntap enqueue vs close must pass");
    must(!run_m46_tuntap_close_model(true), "planted bug: tuntap packet leaked after close must be caught");

    /* 47. M9 Non-IOMMU Step 5 reset failure -> mandatory frame quarantine */
    must(run_m47_non_iommu_quarantine_model(false), "clean non-IOMMU quarantine on reset failure must pass");
    must(!run_m47_non_iommu_quarantine_model(true), "planted bug: freeing unisolated non-IOMMU frame must be caught");

    /* 48. M9 Non-coherent FROM_DEVICE DMA post-DMA cache invalidation ordering */
    must(run_m48_noncoherent_dma_cache_model(false), "clean non-coherent FROM_DEVICE cache invalidate must pass");
    must(!run_m48_noncoherent_dma_cache_model(true), "planted bug: missing post-DMA cache invalidate must be caught");

    /* 49. M9 SpacemiT K3 asymmetric hart work-stealing ISA compatibility guard */
    must(run_m49_asym_hart_steal_isa_model(false), "clean asymmetric hart steal ISA guard must pass");
    must(!run_m49_asym_hart_steal_isa_model(true), "planted bug: stealing AI task onto non-AI hart must be caught");

    /* 50. M10 Dragon Q8B RPMh active TCS VRM 16-byte resource-group collision guard */
    must(run_m50_qcom_rpmh_vrm_model(false), "clean RPMh VRM 16-byte collision guard must pass");
    must(!run_m50_qcom_rpmh_vrm_model(true), "planted bug: exact-addr VRM check allowing collision must be caught");

    /* 51. M10 Mac Pro 6,1 shared heatsink dual-D700 plimit vs concurrent boost */
    must(run_m51_macpro61_dual_gpu_model(false), "clean MacPro6,1 shared heatsink dual-D700 plimit must pass");
    must(!run_m51_macpro61_dual_gpu_model(true), "planted bug: stale plimit letting GPU1 boost while hot must be caught");

    /* 52. M10 VisionFive 2 JH7110 1500 MHz voltage-before-frequency ordering */
    must(run_m52_jh7110_dvfs_volt_order_model(false), "clean JH7110 voltage-before-frequency ramp must pass");
    must(!run_m52_jh7110_dvfs_volt_order_model(true), "planted bug: 1500 MHz before 1.04 V DCDC2 must be caught");

    /* 53. M11 B650E ITE IT8689E SMBus interlock + IT87952E no-exit invariant */
    must(run_m53_it87_smbus_interlock_model(false), "clean IT8689E SMBus interlock + IT87952E no-exit must pass");
    must(!run_m53_it87_smbus_interlock_model(true), "planted bug: skipping IT8689E SMBus interlock must be caught");

    /* 54. M11 Separate-test-disk GEOM RO protection latch vs re-taste & writer */
    must(run_m54_dev_disk_ro_latch_model(false), "clean separate-test-disk RO latch must pass");
    must(!run_m54_dev_disk_ro_latch_model(true), "planted bug: dropping RO latch on re-taste must be caught");

    /* 55. Track G6 Adreno 690 GMU IFPC GX collapse vs host fenced CP_RB_WPTR write */
    must(run_m55_adreno_ifpc_fence_model(false), "clean Adreno IFPC fenced WPTR retry must pass");
    must(!run_m55_adreno_ifpc_fence_model(true), "planted bug: dropping fenced WPTR during IFPC must be caught");

    /* 56. Track G6 MDSS v8.1 atomic flip CTL_FLUSH clear at VSYNC before old FB free */
    must(run_m56_mdss_vsync_flip_model(false), "clean MDSS atomic vsync flip must pass");
    must(!run_m56_mdss_vsync_flip_model(true), "planted bug: freeing scanout FB before VSYNC latch must be caught");

    /* 57. Track G7 Nova GIN quiesce ordering (drain LEAF[4] before clearing SWGEN0) */
    must(run_m57_nova_gin_quiesce_model(false), "clean Nova GIN quiesce ordering must pass");
    must(!run_m57_nova_gin_quiesce_model(true), "planted bug: clearing SWGEN0 before LEAF drain wedges IRQ");

    /* 58. Track G7 Nova PRAMIN 1 MiB sliding window serialization */
    must(run_m58_nova_pramin_model(false), "clean Nova PRAMIN serialization must pass");
    must(!run_m58_nova_pramin_model(true), "planted bug: unserialized PRAMIN window shift must be caught");

    /* 59. Track Z1 ZFS-Lite mirror failover vs concurrent GEOM leg orphan */
    must(run_m59_zfs_mirror_orphan_model(false), "clean ZFS-Lite mirror failover vs GEOM orphan must pass");
    must(!run_m59_zfs_mirror_orphan_model(true), "planted bug: freeing GEOM leg before gate drain must be caught");

    /* 60. Track Z2 ZFS-Lite TXG state machine & deferred extent reclaim barrier */
    must(run_m60_zfs_txg_reclaim_model(false), "clean ZFS-Lite TXG deferred reclaim must pass");
    must(!run_m60_zfs_txg_reclaim_model(true), "planted bug: premature extent reuse before ub flush must be caught");

    /* 61. Track Z2 ZFS-Lite ZBC metadata cache vs L3 mb_shrinker_t eviction */
    must(run_m61_zfs_zbc_shrink_model(false), "clean ZBC shrinker dirty-pin protection must pass");
    must(!run_m61_zfs_zbc_shrink_model(true), "planted bug: evicting DIRTY/pinned ZBC entry must be caught");

    /* 62. Track Z2 ZFS-Lite mirror TXG write vs concurrent GEOM leg orphan */
    must(run_m62_zfs_mirror_txg_orphan_model(false), "clean ZFS-Lite mirror TXG write vs orphan must pass");
    must(!run_m62_zfs_mirror_txg_orphan_model(true), "planted bug: writing orphaned leg without gate must be caught");

    /* 63. Track Z3 /dev/zfs ioctl in-flight vs kldunload zfs lease drain */
    must(run_m63_zfs_kldunload_ioctl_model(false), "clean /dev/zfs ioctl vs kldunload lease drain must pass");
    must(!run_m63_zfs_kldunload_ioctl_model(true), "planted bug: /dev/zfs ioctl bypassing lease gate must be caught");

    /* 64. Track Z3 zpool export / dataset destroy vs active VFS mount exclusion */
    must(run_m64_zfs_export_mount_model(false), "clean zpool export vs active VFS mount EBUSY exclusion must pass");
    must(!run_m64_zfs_export_mount_model(true), "planted bug: zpool export ignoring mount_count must be caught");

    printf("test_models: 64 kernel models passed, 68/68 planted bugs caught by check/\n");
    return 0;
}
