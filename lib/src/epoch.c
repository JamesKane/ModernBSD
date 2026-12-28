/* SPDX-License-Identifier: BSD-2-Clause */
/* Copyright (c) 2026, James R Kane */
/*
 * Pure C23 epoch-based reclamation (SMR / EBR) implementation
 * (docs/lld/reclamation.md). Zero raw-boundary lines.
 */

#include <lib/epoch.h>

static uint32_t epoch_cpu_idx(const mb_epoch_t *MB_NONNULL ep) {
    uint32_t cpu = ep->world != nullptr ? ep->world->cpu_id(ep->world_ctx) : 0U;
    return cpu < MB_MAX_CPUS ? cpu : 0U;
}

static uint32_t epoch_cpu_limit(const mb_epoch_t *MB_NONNULL ep) {
    uint32_t n = ep->world != nullptr ? ep->world->cpu_count(ep->world_ctx) : 1U;
    if (n == 0U) {
        return 1U;
    }
    return n <= MB_MAX_CPUS ? n : MB_MAX_CPUS;
}

void mb_epoch_init(mb_epoch_t *MB_NONNULL ep, const mb_epoch_world_t *MB_NONNULL world,
                   void *MB_NULLABLE ctx) {
    atomic_init(&ep->global_epoch, 1ULL);
    ep->world = world;
    ep->world_ctx = ctx;
    for (size_t i = 0U; i < MB_MAX_CPUS; i++) {
        atomic_init(&ep->cpus[i].active_epoch, 0ULL);
        ep->cpus[i].nest_depth = 0U;
    }
    mb_spin_init_rank(&ep->retire_lock, MB_RANK_EPOCH);
    mb_spin_lock(&ep->retire_lock);
    ep->retire_head = nullptr;
    ep->retire_tail = nullptr;
    ep->pending_count = 0U;
    mb_spin_unlock(&ep->retire_lock);
    ep->bug_reclaim_inclusive = false;
}

void mb_epoch_enter(mb_epoch_t *MB_NONNULL ep) {
    if (ep->world != nullptr) {
        ep->world->pin(ep->world_ctx);
    }
    uint32_t cpu = epoch_cpu_idx(ep);
    if (ep->cpus[cpu].nest_depth++ == 0U) {
        uint64_t g = atomic_load_explicit(&ep->global_epoch, memory_order_seq_cst);
        atomic_store_explicit(&ep->cpus[cpu].active_epoch, (g << 1) | 1ULL, memory_order_seq_cst);
    }
}

void mb_epoch_exit(mb_epoch_t *MB_NONNULL ep) {
    uint32_t cpu = epoch_cpu_idx(ep);
    if (ep->cpus[cpu].nest_depth > 0U) {
        ep->cpus[cpu].nest_depth--;
        if (ep->cpus[cpu].nest_depth == 0U) {
            atomic_store_explicit(&ep->cpus[cpu].active_epoch, 0ULL, memory_order_release);
        }
    }
    if (ep->world != nullptr) {
        ep->world->unpin(ep->world_ctx);
    }
}

void mb_epoch_retire(mb_epoch_t *MB_NONNULL ep, mb_epoch_node_t *MB_NONNULL node,
                     void (*MB_NONNULL free_fn)(mb_epoch_node_t *MB_NONNULL)) {
    uint64_t stamp = atomic_fetch_add_explicit(&ep->global_epoch, 1ULL, memory_order_seq_cst);
    node->next = nullptr;
    node->retire_epoch = stamp;
    node->free_fn = free_fn;

    mb_spin_lock(&ep->retire_lock);
    if (ep->retire_tail == nullptr) {
        ep->retire_head = node;
        ep->retire_tail = node;
    } else {
        ep->retire_tail->next = node;
        ep->retire_tail = node;
    }
    ep->pending_count++;
    mb_spin_unlock(&ep->retire_lock);
}

size_t mb_epoch_poll(mb_epoch_t *MB_NONNULL ep) {
    uint32_t ncpus = epoch_cpu_limit(ep);
    bool any_active = false;
    uint64_t min_active = UINT64_MAX;
    for (uint32_t i = 0U; i < ncpus; i++) {
        uint64_t v = atomic_load_explicit(&ep->cpus[i].active_epoch, memory_order_seq_cst);
        if ((v & 1ULL) != 0ULL) {
            uint64_t e = v >> 1;
            if (!any_active || e < min_active) {
                min_active = e;
            }
            any_active = true;
        }
    }

    mb_epoch_node_t *ready_head = nullptr;
    mb_epoch_node_t *ready_tail = nullptr;
    size_t freed = 0U;

    mb_spin_lock(&ep->retire_lock);
    mb_epoch_node_t *prev = nullptr;
    mb_epoch_node_t *cur = ep->retire_head;
    while (cur != nullptr) {
        mb_epoch_node_t *next = cur->next;
        bool safe = !any_active || (ep->bug_reclaim_inclusive ? (cur->retire_epoch <= min_active)
                                                              : (cur->retire_epoch < min_active));
        if (safe) {
            if (prev == nullptr) {
                ep->retire_head = next;
            } else {
                prev->next = next;
            }
            if (ep->retire_tail == cur) {
                ep->retire_tail = prev;
            }
            if (ep->pending_count > 0U) {
                ep->pending_count--;
            }
            cur->next = nullptr;
            if (ready_tail == nullptr) {
                ready_head = cur;
                ready_tail = cur;
            } else {
                ready_tail->next = cur;
                ready_tail = cur;
            }
            freed++;
        } else {
            prev = cur;
        }
        cur = next;
    }
    mb_spin_unlock(&ep->retire_lock);

    mb_epoch_node_t *it = ready_head;
    while (it != nullptr) {
        mb_epoch_node_t *next = it->next;
        it->free_fn(it);
        it = next;
    }
    return freed;
}

size_t mb_epoch_pending(mb_epoch_t *MB_NONNULL ep) {
    mb_spin_lock(&ep->retire_lock);
    size_t n = ep->pending_count;
    mb_spin_unlock(&ep->retire_lock);
    return n;
}
