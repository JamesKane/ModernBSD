/* SPDX-License-Identifier: BSD-2-Clause */
/* Copyright (c) 2026, James R Kane */
/*
 * ModernBSD C23 stateless model checker (`check/`, docs/design/14-verification.md).
 * Explores thread/IRQ/weak-memory interleavings deterministically using POSIX
 * ucontext fibers with bounded preemption depth and planted-bug verification.
 */

#ifndef MB_CHECK_CHECKER_H
#define MB_CHECK_CHECKER_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

constexpr size_t CHK_MAX_ACTORS = 8U;
constexpr size_t CHK_MAX_CPUS = 4U;
constexpr size_t CHK_MAX_STEPS = 256U;
constexpr size_t CHK_MAX_WORDS = 64U;
constexpr size_t CHK_MAX_STORE_BUF = 16U;

typedef struct chk_engine chk_engine_t;

typedef void (*chk_actor_fn_t)(chk_engine_t *eng, uint32_t actor_id, void *model_state);
typedef void (*chk_init_fn_t)(chk_engine_t *eng, void *model_state);
typedef void (*chk_check_fn_t)(chk_engine_t *eng, void *model_state, bool at_end);

typedef struct {
    const char *name;
    chk_actor_fn_t fn;
    uint32_t cpu;       /* initial CPU index */
    bool is_irq;        /* runs only when target CPU's IRQs are unmasked */
} chk_actor_spec_t;

typedef struct {
    const char *name;
    size_t state_size;
    chk_init_fn_t init_fn;
    chk_check_fn_t invariant_fn;
    const chk_actor_spec_t *actors;
    size_t actor_count;
    uint32_t max_preemptions; /* bound on voluntary/involuntary actor switches */
    uint32_t max_steps;       /* cap per execution trace (<= CHK_MAX_STEPS) */
    uint64_t max_runs;        /* exploration cap (0 = exhaustive within bounds) */
    bool weak_memory;         /* allow non-seq_cst store buffering */
} chk_config_t;

typedef struct {
    bool passed;
    uint64_t runs_explored;
    uint64_t states_visited;
    char failure_msg[256];
    uint32_t trace_len;
    uint32_t trace_actors[CHK_MAX_STEPS];
} chk_report_t;

/* Run exhaustive bounded-preemption stateless model checking. */
bool chk_run(const chk_config_t *cfg, chk_report_t *out);

/* Yield point inside an actor (gives scheduler an opportunity to switch). */
void chk_yield(chk_engine_t *eng);

/* Fail the current execution with a diagnostic message. */
void chk_fail(chk_engine_t *eng, const char *msg);

#define CHK_ASSERT(eng, cond, msg)                                                                 \
    do {                                                                                           \
        if (!(cond)) {                                                                             \
            chk_fail((eng), (msg));                                                                \
        }                                                                                          \
    } while (0)

/* Block current actor until chk_unblock / chk_unblock_all wakes it. */
void chk_block(chk_engine_t *eng);
void chk_unblock(chk_engine_t *eng, uint32_t actor_id);
void chk_unblock_all(chk_engine_t *eng);

/* Per-CPU IRQ mask control (prevents IRQ actors on that CPU from firing). */
bool chk_irq_disable(chk_engine_t *eng);
void chk_irq_restore(chk_engine_t *eng, bool prev_masked);
bool chk_irq_is_masked(const chk_engine_t *eng, uint32_t cpu);
uint32_t chk_current_cpu(const chk_engine_t *eng);
void chk_set_actor_cpu(chk_engine_t *eng, uint32_t actor_id, uint32_t cpu);

/*
 * Checked shared-memory word primitives supporting weak-memory store buffering
 * (TSO / ARM64 / RV64 reorderings when cfg->weak_memory == true).
 */
typedef enum {
    CHK_MO_RELAXED = 0,
    CHK_MO_ACQUIRE,
    CHK_MO_RELEASE,
    CHK_MO_ACQ_REL,
    CHK_MO_SEQ_CST,
} chk_mo_t;

uint32_t chk_word_alloc(chk_engine_t *eng, uint64_t initial);
uint64_t chk_word_peek(const chk_engine_t *eng, uint32_t word_id);
uint64_t chk_word_load(chk_engine_t *eng, uint32_t word_id, chk_mo_t mo);
void chk_word_store(chk_engine_t *eng, uint32_t word_id, uint64_t val, chk_mo_t mo);
bool chk_word_cas(chk_engine_t *eng, uint32_t word_id, uint64_t *expected, uint64_t desired,
                  chk_mo_t mo);
uint64_t chk_word_exchange(chk_engine_t *eng, uint32_t word_id, uint64_t desired, chk_mo_t mo);
uint64_t chk_word_fetch_add(chk_engine_t *eng, uint32_t word_id, uint64_t delta, chk_mo_t mo);
void chk_fence(chk_engine_t *eng, chk_mo_t mo);

/* Non-deterministic boolean choice (branches exploration into false and true). */
bool chk_choose_bool(chk_engine_t *eng);

#endif /* MB_CHECK_CHECKER_H */
