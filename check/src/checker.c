/* SPDX-License-Identifier: BSD-2-Clause */
/* Copyright (c) 2026, James R Kane */
/*
 * Stateless C23 model checker using POSIX ucontext cooperative fibers.
 * Explores every schedule (up to max_preemptions) by re-executing the model
 * from a clean initial state along each decision tree branch — guaranteeing
 * complete isolation, zero stale state, and exact reproducible failure traces.
 */

#define _XOPEN_SOURCE 700

#include <check/checker.h>

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <ucontext.h>

static constexpr size_t k_fiber_stack = 65536U;

typedef enum {
    ACT_READY = 0,
    ACT_BLOCKED,
    ACT_DONE,
} actor_state_t;

typedef struct {
    uint32_t word_id;
    uint64_t val;
    uint32_t cpu;
} store_buf_ent_t;

/* Decision tree node for iterative DFS over schedule & choice points. */
typedef struct {
    uint32_t num_choices;
    uint32_t next_choice;
    uint32_t options[CHK_MAX_ACTORS + 2U];
} decision_t;

struct chk_engine {
    const chk_config_t *cfg;
    void *model_state;

    ucontext_t sched_ctx;
    ucontext_t actor_ctxs[CHK_MAX_ACTORS];
    uint8_t *actor_stacks[CHK_MAX_ACTORS];

    actor_state_t actor_state[CHK_MAX_ACTORS];
    uint32_t actor_cpu[CHK_MAX_ACTORS];
    bool cpu_irq_masked[CHK_MAX_CPUS];

    uint32_t current_actor;
    uint32_t prev_actor;
    bool in_actor;
    uint32_t preemptions_used;
    uint32_t step_count;

    /* Shared words + optional weak-memory store buffer */
    uint64_t words[CHK_MAX_WORDS];
    uint32_t word_count;
    store_buf_ent_t sbuf[CHK_MAX_STORE_BUF];
    uint32_t sbuf_len;

    /* Replayable decision stack for stateless DFS */
    decision_t decisions[CHK_MAX_STEPS * 2U];
    uint32_t dec_depth;
    uint32_t dec_cursor;

    /* Failure state */
    bool failed;
    char failure_msg[256];
    uint32_t trace_actors[CHK_MAX_STEPS];
    uint32_t trace_len;
};

static chk_engine_t *g_active_eng = nullptr;

static void actor_trampoline(int actor_id) {
    chk_engine_t *eng = g_active_eng;
    eng->cfg->actors[actor_id].fn(eng, (uint32_t)actor_id, eng->model_state);
    eng->actor_state[actor_id] = ACT_DONE;
    setcontext(&eng->sched_ctx);
}

static void flush_cpu_store_buf(chk_engine_t *eng, uint32_t cpu) {
    uint32_t dst = 0U;
    for (uint32_t i = 0; i < eng->sbuf_len; i++) {
        if (eng->sbuf[i].cpu == cpu) {
            eng->words[eng->sbuf[i].word_id] = eng->sbuf[i].val;
        } else {
            eng->sbuf[dst++] = eng->sbuf[i];
        }
    }
    eng->sbuf_len = dst;
}

static void flush_one_oldest_store(chk_engine_t *eng) {
    if (eng->sbuf_len == 0U) {
        return;
    }
    eng->words[eng->sbuf[0].word_id] = eng->sbuf[0].val;
    for (uint32_t i = 1U; i < eng->sbuf_len; i++) {
        eng->sbuf[i - 1U] = eng->sbuf[i];
    }
    eng->sbuf_len--;
}

static uint32_t pick_decision(chk_engine_t *eng, const uint32_t *opts, uint32_t n_opts) {
    if (eng->dec_cursor < eng->dec_depth) {
        decision_t *d = &eng->decisions[eng->dec_cursor++];
        return d->options[d->next_choice];
    }
    if (eng->dec_depth >= CHK_MAX_STEPS * 2U) {
        return opts[0];
    }
    decision_t *d = &eng->decisions[eng->dec_depth++];
    d->num_choices = n_opts;
    d->next_choice = 0U;
    for (uint32_t i = 0; i < n_opts; i++) {
        d->options[i] = opts[i];
    }
    eng->dec_cursor++;
    return d->options[0];
}

void chk_fail(chk_engine_t *eng, const char *msg) {
    if (!eng->failed) {
        eng->failed = true;
        snprintf(eng->failure_msg, sizeof(eng->failure_msg), "%s", msg);
    }
    if (eng->in_actor) {
        setcontext(&eng->sched_ctx);
    }
}

void chk_yield(chk_engine_t *eng) {
    if (!eng->in_actor) {
        return;
    }
    if (eng->failed) {
        setcontext(&eng->sched_ctx);
    }
    swapcontext(&eng->actor_ctxs[eng->current_actor], &eng->sched_ctx);
}

void chk_block(chk_engine_t *eng) {
    eng->actor_state[eng->current_actor] = ACT_BLOCKED;
    swapcontext(&eng->actor_ctxs[eng->current_actor], &eng->sched_ctx);
}

void chk_unblock(chk_engine_t *eng, uint32_t actor_id) {
    if (actor_id < eng->cfg->actor_count && eng->actor_state[actor_id] == ACT_BLOCKED) {
        eng->actor_state[actor_id] = ACT_READY;
    }
}

void chk_unblock_all(chk_engine_t *eng) {
    for (size_t i = 0; i < eng->cfg->actor_count; i++) {
        if (eng->actor_state[i] == ACT_BLOCKED) {
            eng->actor_state[i] = ACT_READY;
        }
    }
}

bool chk_irq_disable(chk_engine_t *eng) {
    uint32_t cpu = eng->actor_cpu[eng->current_actor];
    bool prev = eng->cpu_irq_masked[cpu];
    eng->cpu_irq_masked[cpu] = true;
    return prev;
}

void chk_irq_restore(chk_engine_t *eng, bool prev_masked) {
    uint32_t cpu = eng->actor_cpu[eng->current_actor];
    eng->cpu_irq_masked[cpu] = prev_masked;
}

bool chk_irq_is_masked(const chk_engine_t *eng, uint32_t cpu) {
    return cpu < CHK_MAX_CPUS ? eng->cpu_irq_masked[cpu] : true;
}

uint32_t chk_current_cpu(const chk_engine_t *eng) {
    return eng->actor_cpu[eng->current_actor];
}

void chk_set_actor_cpu(chk_engine_t *eng, uint32_t actor_id, uint32_t cpu) {
    if (actor_id < eng->cfg->actor_count && cpu < CHK_MAX_CPUS) {
        eng->actor_cpu[actor_id] = cpu;
    }
}

uint32_t chk_word_alloc(chk_engine_t *eng, uint64_t initial) {
    CHK_ASSERT(eng, eng->word_count < CHK_MAX_WORDS, "CHK_MAX_WORDS exceeded");
    uint32_t id = eng->word_count++;
    eng->words[id] = initial;
    return id;
}

uint64_t chk_word_peek(const chk_engine_t *eng, uint32_t word_id) {
    return eng->words[word_id];
}

uint64_t chk_word_load(chk_engine_t *eng, uint32_t word_id, chk_mo_t mo) {
    chk_yield(eng);
    uint32_t cpu = eng->actor_cpu[eng->current_actor];
    if (mo == CHK_MO_SEQ_CST) {
        flush_cpu_store_buf(eng, cpu);
    }
    /* Same-CPU store forwarding: read latest buffered write by this CPU if present. */
    for (uint32_t i = eng->sbuf_len; i > 0U; i--) {
        if (eng->sbuf[i - 1U].cpu == cpu && eng->sbuf[i - 1U].word_id == word_id) {
            return eng->sbuf[i - 1U].val;
        }
    }
    return eng->words[word_id];
}

void chk_word_store(chk_engine_t *eng, uint32_t word_id, uint64_t val, chk_mo_t mo) {
    chk_yield(eng);
    uint32_t cpu = eng->actor_cpu[eng->current_actor];
    if (!eng->cfg->weak_memory || mo == CHK_MO_SEQ_CST) {
        flush_cpu_store_buf(eng, cpu);
        eng->words[word_id] = val;
        return;
    }
    if (eng->sbuf_len == CHK_MAX_STORE_BUF) {
        flush_one_oldest_store(eng);
    }
    eng->sbuf[eng->sbuf_len++] = (store_buf_ent_t){ .word_id = word_id, .val = val, .cpu = cpu };
}

bool chk_word_cas(chk_engine_t *eng, uint32_t word_id, uint64_t *expected, uint64_t desired,
                  chk_mo_t mo) {
    chk_yield(eng);
    uint32_t cpu = eng->actor_cpu[eng->current_actor];
    if (mo >= CHK_MO_RELEASE) {
        flush_cpu_store_buf(eng, cpu);
    }
    uint64_t cur = eng->words[word_id];
    if (cur == *expected) {
        eng->words[word_id] = desired;
        return true;
    }
    *expected = cur;
    return false;
}

uint64_t chk_word_exchange(chk_engine_t *eng, uint32_t word_id, uint64_t desired, chk_mo_t mo) {
    chk_yield(eng);
    uint32_t cpu = eng->actor_cpu[eng->current_actor];
    if (mo >= CHK_MO_RELEASE) {
        flush_cpu_store_buf(eng, cpu);
    }
    uint64_t old = eng->words[word_id];
    eng->words[word_id] = desired;
    return old;
}

uint64_t chk_word_fetch_add(chk_engine_t *eng, uint32_t word_id, uint64_t delta, chk_mo_t mo) {
    chk_yield(eng);
    uint32_t cpu = eng->actor_cpu[eng->current_actor];
    if (mo >= CHK_MO_RELEASE) {
        flush_cpu_store_buf(eng, cpu);
    }
    uint64_t old = eng->words[word_id];
    eng->words[word_id] = old + delta;
    return old;
}

void chk_fence(chk_engine_t *eng, chk_mo_t mo) {
    chk_yield(eng);
    if (mo >= CHK_MO_RELEASE) {
        flush_cpu_store_buf(eng, eng->actor_cpu[eng->current_actor]);
    }
}

bool chk_choose_bool(chk_engine_t *eng) {
    uint32_t opts[2] = { 0U, 1U };
    return pick_decision(eng, opts, 2U) != 0U;
}

static bool advance_decisions(chk_engine_t *eng) {
    while (eng->dec_depth > 0U) {
        decision_t *top = &eng->decisions[eng->dec_depth - 1U];
        if (top->next_choice + 1U < top->num_choices) {
            top->next_choice++;
            return true;
        }
        eng->dec_depth--;
    }
    return false;
}

static void run_single_trace(chk_engine_t *eng, uint64_t *states_visited) {
    eng->dec_cursor = 0U;
    eng->step_count = 0U;
    eng->trace_len = 0U;
    eng->preemptions_used = 0U;
    eng->prev_actor = UINT32_MAX;
    eng->word_count = 0U;
    eng->sbuf_len = 0U;
    eng->failed = false;
    eng->failure_msg[0] = '\0';
    memset(eng->cpu_irq_masked, 0, sizeof(eng->cpu_irq_masked));
    memset(eng->model_state, 0, eng->cfg->state_size);

    for (size_t i = 0; i < eng->cfg->actor_count; i++) {
        eng->actor_state[i] = ACT_READY;
        eng->actor_cpu[i] = eng->cfg->actors[i].cpu;
        getcontext(&eng->actor_ctxs[i]);
        eng->actor_ctxs[i].uc_stack.ss_sp = eng->actor_stacks[i];
        eng->actor_ctxs[i].uc_stack.ss_size = k_fiber_stack;
        eng->actor_ctxs[i].uc_link = &eng->sched_ctx;
        makecontext(&eng->actor_ctxs[i], (void (*)(void))actor_trampoline, 1, (int)i);
    }

    if (eng->cfg->init_fn != nullptr) {
        eng->cfg->init_fn(eng, eng->model_state);
    }

    uint32_t max_steps = eng->cfg->max_steps > 0U && eng->cfg->max_steps <= CHK_MAX_STEPS
                             ? eng->cfg->max_steps
                             : CHK_MAX_STEPS;

    while (!eng->failed) {
        if (eng->cfg->invariant_fn != nullptr) {
            eng->cfg->invariant_fn(eng, eng->model_state, false);
            if (eng->failed) {
                break;
            }
        }

        /* Collect runnable actors (and optional store-buffer flush pseudo-action). */
        uint32_t opts[CHK_MAX_ACTORS + 2U];
        uint32_t n_opts = 0U;
        uint32_t n_blocked = 0U;
        bool prev_still_runnable = false;

        bool prev_is_irq = eng->prev_actor < eng->cfg->actor_count &&
                           eng->actor_state[eng->prev_actor] == ACT_READY &&
                           eng->cfg->actors[eng->prev_actor].is_irq;
        uint32_t prev_irq_cpu = prev_is_irq ? eng->actor_cpu[eng->prev_actor] : UINT32_MAX;

        for (size_t i = 0; i < eng->cfg->actor_count; i++) {
            if (eng->actor_state[i] == ACT_DONE) {
                continue;
            }
            if (eng->actor_state[i] == ACT_BLOCKED) {
                n_blocked++;
                continue;
            }
            /* Hardware rule: an active primary IRQ handler runs to completion on its CPU
             * without being preempted by thread code or nested IRQs on that same CPU. */
            if (prev_is_irq && (uint32_t)i != eng->prev_actor && eng->actor_cpu[i] == prev_irq_cpu) {
                continue;
            }
            if (eng->cfg->actors[i].is_irq && eng->cpu_irq_masked[eng->actor_cpu[i]]) {
                continue;
            }
            if ((uint32_t)i == eng->prev_actor) {
                prev_still_runnable = true;
            }
            opts[n_opts++] = (uint32_t)i;
        }

        if (n_opts == 0U && eng->sbuf_len > 0U) {
            /* Drain store buffer when no actor can proceed. */
            flush_one_oldest_store(eng);
            continue;
        }

        if (n_opts == 0U) {
            if (n_blocked > 0U) {
                eng->failed = true;
                snprintf(eng->failure_msg, sizeof(eng->failure_msg),
                         "deadlock: %u actor(s) permanently blocked", n_blocked);
            }
            break;
        }

        /* Optional store-buffer flush branch under weak_memory. */
        constexpr uint32_t k_opt_flush = 0xffffU;
        if (eng->cfg->weak_memory && eng->sbuf_len > 0U &&
            eng->preemptions_used < eng->cfg->max_preemptions) {
            opts[n_opts++] = k_opt_flush;
        }

        /* Enforce preemption bound: if bound reached and previous actor is runnable, keep running it. */
        uint32_t chosen = opts[0];
        if (n_opts > 1U) {
            if (prev_still_runnable && eng->preemptions_used >= eng->cfg->max_preemptions) {
                chosen = eng->prev_actor;
            } else {
                /* Put prev_actor first so 0-preemption path explores first. */
                if (prev_still_runnable) {
                    for (uint32_t k = 1U; k < n_opts; k++) {
                        if (opts[k] == eng->prev_actor) {
                            uint32_t tmp = opts[0];
                            opts[0] = opts[k];
                            opts[k] = tmp;
                            break;
                        }
                    }
                }
                chosen = pick_decision(eng, opts, n_opts);
            }
        }

        if (chosen == k_opt_flush) {
            eng->preemptions_used++;
            flush_one_oldest_store(eng);
            continue;
        }

        if (prev_still_runnable && chosen != eng->prev_actor) {
            eng->preemptions_used++;
        }

        if (eng->step_count >= max_steps) {
            eng->failed = true;
            snprintf(eng->failure_msg, sizeof(eng->failure_msg),
                     "livelock / max_steps (%u) exceeded", max_steps);
            break;
        }

        eng->current_actor = chosen;
        eng->prev_actor = chosen;
        eng->trace_actors[eng->trace_len++] = chosen;
        eng->step_count++;
        (*states_visited)++;

        eng->in_actor = true;
        swapcontext(&eng->sched_ctx, &eng->actor_ctxs[chosen]);
        eng->in_actor = false;
    }

    if (!eng->failed) {
        while (eng->sbuf_len > 0U) {
            flush_one_oldest_store(eng);
        }
        if (eng->cfg->invariant_fn != nullptr) {
            eng->cfg->invariant_fn(eng, eng->model_state, true);
        }
    }
}

bool chk_run(const chk_config_t *cfg, chk_report_t *out) {
    *out = (chk_report_t){ .passed = true };
    if (cfg->actor_count == 0U || cfg->actor_count > CHK_MAX_ACTORS) {
        out->passed = false;
        snprintf(out->failure_msg, sizeof(out->failure_msg), "invalid actor_count %zu",
                 cfg->actor_count);
        return false;
    }

    chk_engine_t *eng = calloc(1U, sizeof(*eng));
    if (eng == nullptr) {
        exit(1);
    }
    eng->cfg = cfg;
    eng->model_state = calloc(1U, cfg->state_size > 0U ? cfg->state_size : 1U);
    for (size_t i = 0; i < cfg->actor_count; i++) {
        eng->actor_stacks[i] = malloc(k_fiber_stack);
        if (eng->actor_stacks[i] == nullptr) {
            exit(1);
        }
    }

    g_active_eng = eng;
    for (;;) {
        out->runs_explored++;
        run_single_trace(eng, &out->states_visited);
        if (eng->failed) {
            out->passed = false;
            snprintf(out->failure_msg, sizeof(out->failure_msg), "%s", eng->failure_msg);
            out->trace_len = eng->trace_len;
            memcpy(out->trace_actors, eng->trace_actors, eng->trace_len * sizeof(uint32_t));
            break;
        }
        if (cfg->max_runs > 0U && out->runs_explored >= cfg->max_runs) {
            break;
        }
        if (!advance_decisions(eng)) {
            break;
        }
    }
    g_active_eng = nullptr;

    for (size_t i = 0; i < cfg->actor_count; i++) {
        free(eng->actor_stacks[i]);
    }
    free(eng->model_state);
    free(eng);
    return out->passed;
}
