/* SPDX-License-Identifier: BSD-2-Clause */
/* Copyright (c) 2026, James R Kane */
/*
 * Cross-CPU TLB shootdown protocol (docs/lld/kernel-memory.md).
 * Parameterized over mb_shootdown_world_t so the exact same C23 implementation
 * runs in both the live kernel and the stateless model checker (check/).
 */

#include <arch/boot.h>
#include <arch/mmu.h>
#include <arch/percpu.h>
#include <core/mem.h>
#include <mb/mem.h>

void mb_shootdown_init(mb_shootdown_state_t *MB_NONNULL st,
                       const mb_shootdown_world_t *MB_NONNULL world, void *MB_NULLABLE ctx) {
    memset(st, 0, sizeof(*st));
    st->world = world;
    st->world_ctx = ctx;
    for (size_t i = 0U; i < MB_MAX_CPUS; i++) {
        atomic_init(&st->reqs[i].va, 0ULL);
        atomic_init(&st->reqs[i].pages, 0ULL);
        atomic_init(&st->reqs[i].remaining, 0U);
        atomic_init(&st->pending[i], 0ULL);
    }
}

void mb_shootdown_run(mb_shootdown_state_t *MB_NONNULL st, mb_kvaddr_t va, size_t pages) {
    const mb_shootdown_world_t *w = st->world;
    void *ctx = st->world_ctx;

    if (!st->bug_no_pin) {
        w->pin(ctx);
    }

    uint32_t me = w->cpu_id(ctx);
    uint32_t ncpus = w->cpu_count(ctx);
    if (ncpus <= 1U || me >= MB_MAX_CPUS) {
        w->invl_local(ctx, va, pages);
        if (!st->bug_no_pin) {
            w->unpin(ctx);
        }
        return;
    }

    /* Publish request fields before setting target pending bits (release). */
    atomic_store_explicit(&st->reqs[me].va, va.raw, memory_order_relaxed);
    atomic_store_explicit(&st->reqs[me].pages, (uint64_t)pages, memory_order_relaxed);
    atomic_store_explicit(&st->reqs[me].remaining, ncpus - 1U, memory_order_release);

    uint64_t my_bit = 1ULL << me;
    for (uint32_t target = 0U; target < ncpus; target++) {
        if (target == me) {
            continue;
        }
        uint64_t prev =
            atomic_fetch_or_explicit(&st->pending[target], my_bit, memory_order_acq_rel);
        if (prev == 0ULL) {
            w->send_ipi(ctx, target);
        }
    }

    /* Flush our own TLB while remote CPUs handle their IPIs. */
    w->invl_local(ctx, va, pages);

    /* Wait until every target CPU has invalidated and decremented remaining.
     * Interrupts are enabled inside enable_irq_and_relax so two concurrent
     * initiators service each other's IPIs instead of deadlocking. */
    if (!st->bug_skip_wait) {
        while (atomic_load_explicit(&st->reqs[me].remaining, memory_order_acquire) != 0U) {
            w->enable_irq_and_relax(ctx);
        }
    }

    if (!st->bug_no_pin) {
        w->unpin(ctx);
    }
}

void mb_shootdown_handle_ipi(mb_shootdown_state_t *MB_NONNULL st) {
    const mb_shootdown_world_t *w = st->world;
    void *ctx = st->world_ctx;
    uint32_t me = w->cpu_id(ctx);
    if (me >= MB_MAX_CPUS) {
        return;
    }

    for (;;) {
        uint64_t mask = atomic_exchange_explicit(&st->pending[me], 0ULL, memory_order_acq_rel);
        if (mask == 0ULL) {
            break;
        }
        while (mask != 0ULL) {
            uint32_t init_cpu = (uint32_t)__builtin_ctzll(mask);
            mask &= mask - 1ULL;
            mb_kvaddr_t va = {
                .raw = atomic_load_explicit(&st->reqs[init_cpu].va, memory_order_acquire)
            };
            size_t pages =
                (size_t)atomic_load_explicit(&st->reqs[init_cpu].pages, memory_order_acquire);

            if (st->bug_ack_before_invl) {
                atomic_fetch_sub_explicit(&st->reqs[init_cpu].remaining, 1U, memory_order_release);
                w->invl_local(ctx, va, pages);
            } else {
                w->invl_local(ctx, va, pages);
                atomic_fetch_sub_explicit(&st->reqs[init_cpu].remaining, 1U, memory_order_release);
            }
        }
    }
}

/* ---------------- Kernel-level shootdown glue ---------------- */

#if defined(MB_KERNEL)

static void (*MB_NULLABLE g_ipi_fn)(uint32_t target_cpu) = nullptr;
static void (*MB_NULLABLE g_pin_fn)(void) = nullptr;
static void (*MB_NULLABLE g_unpin_fn)(void) = nullptr;
static atomic_uint_least32_t g_online_cpus = 1U;
static mb_shootdown_state_t g_kshoot;
static bool g_kshoot_ready = false;

static uint32_t kw_cpu_id(void *MB_NULLABLE ctx) {
    (void)ctx;
    return arch_cpu_id();
}

static uint32_t kw_cpu_count(void *MB_NULLABLE ctx) {
    (void)ctx;
    return atomic_load_explicit(&g_online_cpus, memory_order_acquire);
}

static void kw_pin(void *MB_NULLABLE ctx) {
    (void)ctx;
    if (g_pin_fn != nullptr) {
        g_pin_fn();
    }
}

static void kw_unpin(void *MB_NULLABLE ctx) {
    (void)ctx;
    if (g_unpin_fn != nullptr) {
        g_unpin_fn();
    }
}

static void kw_send_ipi(void *MB_NULLABLE ctx, uint32_t target_cpu) {
    (void)ctx;
    if (g_ipi_fn != nullptr) {
        g_ipi_fn(target_cpu);
    }
}

static void kw_invl_local(void *MB_NULLABLE ctx, mb_kvaddr_t va, size_t pages) {
    (void)ctx;
    arch_tlb_invl_local(va, pages);
}

static void kw_relax(void *MB_NULLABLE ctx) {
    (void)ctx;
    arch_cpu_relax();
}

static const mb_shootdown_world_t g_kworld = {
    .cpu_id = kw_cpu_id,
    .cpu_count = kw_cpu_count,
    .pin = kw_pin,
    .unpin = kw_unpin,
    .send_ipi = kw_send_ipi,
    .invl_local = kw_invl_local,
    .enable_irq_and_relax = kw_relax,
};

void mb_tlb_shootdown_set_ipi_fn(void (*MB_NONNULL fn)(uint32_t target_cpu)) {
    g_ipi_fn = fn;
    if (!g_kshoot_ready) {
        mb_shootdown_init(&g_kshoot, &g_kworld, nullptr);
        g_kshoot_ready = true;
    }
}

void mb_tlb_shootdown_set_pin_fns(void (*MB_NONNULL pin_fn)(void),
                                  void (*MB_NONNULL unpin_fn)(void)) {
    g_pin_fn = pin_fn;
    g_unpin_fn = unpin_fn;
}

void mb_tlb_shootdown_set_cpus(uint32_t count) {
    atomic_store_explicit(&g_online_cpus, count, memory_order_release);
}

void mb_tlb_shootdown(mb_kvaddr_t va, size_t pages) {
    atomic_thread_fence(memory_order_seq_cst);
    if (!arch_mmu_uses_ipi_shootdown()) {
        mb_cpu_set_t all = {};
        uint32_t n = atomic_load_explicit(&g_online_cpus, memory_order_acquire);
        for (uint32_t i = 0U; i < n && i < MB_MAX_CPUS; i++) {
            mb_cpuset_set(&all, i);
        }
        arch_tlb_invl_remote(va, pages, &all);
        return;
    }
    if (!g_kshoot_ready) {
        mb_shootdown_init(&g_kshoot, &g_kworld, nullptr);
        g_kshoot_ready = true;
    }
    mb_shootdown_run(&g_kshoot, va, pages);
}

void mb_tlb_shootdown_ipi(void) {
    if (g_kshoot_ready) {
        mb_shootdown_handle_ipi(&g_kshoot);
    }
}

#endif /* MB_KERNEL */
