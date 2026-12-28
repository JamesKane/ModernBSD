/* SPDX-License-Identifier: BSD-2-Clause */
/* Copyright (c) 2026, James R Kane */
/*
 * Pure C23 lease gate (per-CPU entered/left counters) and fixed-capacity grant
 * ledger (docs/lld/leases.md). Zero raw-boundary lines.
 */

#include <lib/lease.h>

static uint32_t gate_cpu_idx(const mb_gate_t *MB_NONNULL g) {
    uint32_t cpu = g->world != nullptr ? g->world->cpu_id(g->world_ctx) : 0U;
    return cpu < MB_MAX_CPUS ? cpu : 0U;
}

static uint32_t gate_cpu_limit(const mb_gate_t *MB_NONNULL g) {
    uint32_t n = g->world != nullptr ? g->world->cpu_count(g->world_ctx) : 1U;
    if (n == 0U) {
        return 1U;
    }
    return n <= MB_MAX_CPUS ? n : MB_MAX_CPUS;
}

void mb_gate_init(mb_gate_t *MB_NONNULL g, const mb_lease_world_t *MB_NONNULL world,
                  void *MB_NULLABLE ctx) {
    atomic_init(&g->closing, 0U);
    for (size_t i = 0U; i < MB_MAX_CPUS; i++) {
        atomic_init(&g->cpus[i].entered, 0ULL);
        atomic_init(&g->cpus[i].left, 0ULL);
    }
    g->world = world;
    g->world_ctx = ctx;
    g->bug_read_entered_first = false;
}

mb_errno_t mb_gate_enter(mb_gate_t *MB_NONNULL g) {
    uint32_t cpu = gate_cpu_idx(g);
    (void)atomic_fetch_add_explicit(&g->cpus[cpu].entered, 1ULL, memory_order_seq_cst);
    if (atomic_load_explicit(&g->closing, memory_order_seq_cst) != 0U) {
        mb_gate_leave(g);
        return MB_ENXIO;
    }
    return MB_OK;
}

void mb_gate_leave(mb_gate_t *MB_NONNULL g) {
    uint32_t cpu = gate_cpu_idx(g);
    (void)atomic_fetch_add_explicit(&g->cpus[cpu].left, 1ULL, memory_order_seq_cst);
    if (atomic_load_explicit(&g->closing, memory_order_seq_cst) != 0U) {
        if (g->world != nullptr) {
            g->world->wake_drain(g->world_ctx);
        }
    }
}

void mb_gate_close(mb_gate_t *MB_NONNULL g) {
    atomic_store_explicit(&g->closing, 1U, memory_order_seq_cst);
}

bool mb_gate_is_closing(const mb_gate_t *MB_NONNULL g) {
    return atomic_load_explicit(&g->closing, memory_order_acquire) != 0U;
}

static uint64_t sum_left(const mb_gate_t *MB_NONNULL g, uint32_t ncpus) {
    uint64_t total = 0ULL;
    for (uint32_t i = 0U; i < ncpus; i++) {
        total += atomic_load_explicit(&g->cpus[i].left, memory_order_seq_cst);
    }
    return total;
}

static uint64_t sum_entered(const mb_gate_t *MB_NONNULL g, uint32_t ncpus) {
    uint64_t total = 0ULL;
    for (uint32_t i = 0U; i < ncpus; i++) {
        total += atomic_load_explicit(&g->cpus[i].entered, memory_order_seq_cst);
    }
    return total;
}

bool mb_gate_drain(mb_gate_t *MB_NONNULL g, uint64_t max_spins) {
    mb_gate_close(g);
    uint32_t ncpus = gate_cpu_limit(g);
    uint64_t spins = 0ULL;
    for (;;) {
        uint64_t l_sum = 0ULL;
        uint64_t e_sum = 0ULL;
        if (g->bug_read_entered_first) {
            /* Planted bug: reading entered before left can miss an entrant migrating CPUs. */
            e_sum = sum_entered(g, ncpus);
            if (g->world != nullptr) {
                g->world->wait_step(g->world_ctx);
            }
            l_sum = sum_left(g, ncpus);
        } else {
            /* Correct protocol: sum(left) strictly before sum(entered) with seq_cst. */
            l_sum = sum_left(g, ncpus);
            e_sum = sum_entered(g, ncpus);
        }
        if (l_sum == e_sum) {
            return true;
        }
        if (max_spins != 0ULL && ++spins >= max_spins) {
            return false;
        }
        if (g->world != nullptr) {
            g->world->wait_step(g->world_ctx);
        }
    }
}

void mb_ledger_init(mb_ledger_t *MB_NONNULL l) {
    mb_spin_init_rank(&l->lock, MB_RANK_LEASE);
    mb_spin_lock(&l->lock);
    l->next_id = 1U;
    l->active_count = 0U;
    for (size_t i = 0U; i < MB_LEASE_MAX_GRANTS; i++) {
        l->entries[i] = (mb_grant_entry_t){ 0 };
    }
    mb_spin_unlock(&l->lock);
}

static void copy_short_name(char *MB_NONNULL dst, size_t dst_cap, const char *MB_NONNULL src) {
    size_t i = 0U;
    while (i + 1U < dst_cap && src[i] != '\0') {
        dst[i] = src[i];
        i++;
    }
    dst[i] = '\0';
}

mb_errno_t mb_ledger_add(mb_ledger_t *MB_NONNULL l, enum mb_grant_kind kind,
                         const char *MB_NONNULL name, uint64_t tag, uint32_t *MB_NONNULL out_id) {
    if (kind == MB_GRANT_NONE) {
        return MB_EINVAL;
    }
    mb_spin_lock(&l->lock);
    for (size_t i = 0U; i < MB_LEASE_MAX_GRANTS; i++) {
        if (!l->entries[i].active) {
            uint32_t id = l->next_id++;
            if (id == MB_GRANT_ID_NONE || id == 0U) {
                id = l->next_id = 1U;
            }
            l->entries[i].kind = kind;
            l->entries[i].active = true;
            l->entries[i].id = id;
            l->entries[i].tag = tag;
            copy_short_name(l->entries[i].name, sizeof(l->entries[i].name), name);
            l->active_count++;
            *out_id = id;
            mb_spin_unlock(&l->lock);
            return MB_OK;
        }
    }
    mb_spin_unlock(&l->lock);
    return MB_ENOMEM;
}

bool mb_ledger_remove(mb_ledger_t *MB_NONNULL l, uint32_t id) {
    if (id == MB_GRANT_ID_NONE) {
        return false;
    }
    mb_spin_lock(&l->lock);
    for (size_t i = 0U; i < MB_LEASE_MAX_GRANTS; i++) {
        if (l->entries[i].active && l->entries[i].id == id) {
            l->entries[i].active = false;
            l->entries[i].kind = MB_GRANT_NONE;
            if (l->active_count > 0U) {
                l->active_count--;
            }
            mb_spin_unlock(&l->lock);
            return true;
        }
    }
    mb_spin_unlock(&l->lock);
    return false;
}

uint32_t mb_ledger_count(mb_ledger_t *MB_NONNULL l) {
    mb_spin_lock(&l->lock);
    uint32_t n = l->active_count;
    mb_spin_unlock(&l->lock);
    return n;
}

bool mb_ledger_pop_kind(mb_ledger_t *MB_NONNULL l, enum mb_grant_kind kind,
                        mb_grant_entry_t *MB_NONNULL out_entry) {
    mb_spin_lock(&l->lock);
    for (size_t i = MB_LEASE_MAX_GRANTS; i > 0U; i--) {
        size_t idx = i - 1U;
        if (l->entries[idx].active && l->entries[idx].kind == kind) {
            *out_entry = l->entries[idx];
            l->entries[idx].active = false;
            l->entries[idx].kind = MB_GRANT_NONE;
            if (l->active_count > 0U) {
                l->active_count--;
            }
            mb_spin_unlock(&l->lock);
            return true;
        }
    }
    mb_spin_unlock(&l->lock);
    return false;
}
