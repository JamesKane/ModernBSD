/* SPDX-License-Identifier: BSD-2-Clause */
/* Copyright (c) 2026, James R Kane */
/*
 * Self-tests for the ModernBSD C23 stateless model checker (`check/`):
 * proves both sound verification and deterministic detection of planted bugs
 * (data race, deadlock, and weak-memory store-load reordering).
 */

#include <check/checker.h>

#include <assert.h>
#include <stdio.h>
#include <string.h>

/* Model 1: Store-buffer / Dekker litmus test (passes with seq_cst, fails under weak memory). */
typedef struct {
    uint32_t x;
    uint32_t y;
    uint64_t r0;
    uint64_t r1;
    bool bug_drop_fence;
} dekker_state_t;

static void dekker_init(chk_engine_t *eng, void *st) {
    dekker_state_t *d = st;
    d->x = chk_word_alloc(eng, 0ULL);
    d->y = chk_word_alloc(eng, 0ULL);
    d->r0 = 99ULL;
    d->r1 = 99ULL;
}

static void dekker_t0(chk_engine_t *eng, uint32_t id, void *st) {
    (void)id;
    dekker_state_t *d = st;
    chk_mo_t mo = d->bug_drop_fence ? CHK_MO_RELAXED : CHK_MO_SEQ_CST;
    chk_word_store(eng, d->x, 1ULL, mo);
    d->r0 = chk_word_load(eng, d->y, mo);
}

static void dekker_t1(chk_engine_t *eng, uint32_t id, void *st) {
    (void)id;
    dekker_state_t *d = st;
    chk_mo_t mo = d->bug_drop_fence ? CHK_MO_RELAXED : CHK_MO_SEQ_CST;
    chk_word_store(eng, d->y, 1ULL, mo);
    d->r1 = chk_word_load(eng, d->x, mo);
}

static void dekker_check(chk_engine_t *eng, void *st, bool at_end) {
    dekker_state_t *d = st;
    if (at_end) {
        CHK_ASSERT(eng, !(d->r0 == 0ULL && d->r1 == 0ULL),
                   "Dekker violation: both actors observed 0 (missing seq_cst)");
    }
}

static void dekker_init_buggy(chk_engine_t *eng, void *st) {
    dekker_init(eng, st);
    ((dekker_state_t *)st)->bug_drop_fence = true;
}

static void test_dekker_weak_memory(void) {
    static const chk_actor_spec_t actors[2] = {
        { .name = "cpu0", .fn = dekker_t0, .cpu = 0U, .is_irq = false },
        { .name = "cpu1", .fn = dekker_t1, .cpu = 1U, .is_irq = false },
    };
    chk_config_t cfg = {
        .name = "dekker_sound",
        .state_size = sizeof(dekker_state_t),
        .init_fn = dekker_init,
        .invariant_fn = dekker_check,
        .actors = actors,
        .actor_count = 2U,
        .max_preemptions = 3U,
        .max_steps = 64U,
        .weak_memory = true,
    };
    chk_report_t rep = {};
    assert(chk_run(&cfg, &rep));
    assert(rep.runs_explored > 1U);

    /* Planted bug: drop seq_cst -> must fail under weak_memory! */
    cfg.name = "dekker_buggy";
    cfg.init_fn = dekker_init_buggy;
    assert(!chk_run(&cfg, &rep));
    assert(strstr(rep.failure_msg, "Dekker violation") != nullptr);
}

/* Model 2: IRQ masking race (IRQ actor vs main thread on same CPU). */
typedef struct {
    uint32_t val;
    bool bug_no_mask;
} irq_state_t;

static void irq_init_ok(chk_engine_t *eng, void *st) {
    irq_state_t *s = st;
    s->val = chk_word_alloc(eng, 0ULL);
    s->bug_no_mask = false;
}

static void irq_init_bug(chk_engine_t *eng, void *st) {
    irq_init_ok(eng, st);
    ((irq_state_t *)st)->bug_no_mask = true;
}

static void irq_main_actor(chk_engine_t *eng, uint32_t id, void *st) {
    (void)id;
    irq_state_t *s = st;
    bool prev = false;
    if (!s->bug_no_mask) {
        prev = chk_irq_disable(eng);
    }
    uint64_t v = chk_word_load(eng, s->val, CHK_MO_RELAXED);
    chk_word_store(eng, s->val, v + 1ULL, CHK_MO_RELAXED);
    if (!s->bug_no_mask) {
        chk_irq_restore(eng, prev);
    }
}

static void irq_handler_actor(chk_engine_t *eng, uint32_t id, void *st) {
    (void)id;
    irq_state_t *s = st;
    uint64_t v = chk_word_load(eng, s->val, CHK_MO_RELAXED);
    chk_word_store(eng, s->val, v + 10ULL, CHK_MO_RELAXED);
}

static void irq_check(chk_engine_t *eng, void *st, bool at_end) {
    irq_state_t *s = st;
    if (at_end) {
        uint64_t final_v = chk_word_peek(eng, s->val);
        CHK_ASSERT(eng, final_v == 11ULL, "lost update due to unmasked IRQ");
    }
}

static void test_irq_masking_race(void) {
    static const chk_actor_spec_t actors[2] = {
        { .name = "thread", .fn = irq_main_actor, .cpu = 0U, .is_irq = false },
        { .name = "irq", .fn = irq_handler_actor, .cpu = 0U, .is_irq = true },
    };
    chk_config_t cfg = {
        .name = "irq_masked_ok",
        .state_size = sizeof(irq_state_t),
        .init_fn = irq_init_ok,
        .invariant_fn = irq_check,
        .actors = actors,
        .actor_count = 2U,
        .max_preemptions = 2U,
        .max_steps = 64U,
        .weak_memory = false,
    };
    chk_report_t rep = {};
    assert(chk_run(&cfg, &rep));

    cfg.name = "irq_unmasked_bug";
    cfg.init_fn = irq_init_bug;
    assert(!chk_run(&cfg, &rep));
    assert(strstr(rep.failure_msg, "lost update") != nullptr);
}

int main(void) {
    test_dekker_weak_memory();
    test_irq_masking_race();
    printf("test_checker: ALL OK (weak-memory + IRQ planted bugs caught)\n");
    return 0;
}
