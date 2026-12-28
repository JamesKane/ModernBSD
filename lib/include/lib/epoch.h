/* SPDX-License-Identifier: BSD-2-Clause */
/* Copyright (c) 2026, James R Kane */
/*
 * Layer 2 pure C23 epoch-based safe memory reclamation (SMR / EBR) core
 * (docs/lld/reclamation.md). Zero raw-boundary lines.
 */

#ifndef MB_LIB_EPOCH_H
#define MB_LIB_EPOCH_H

#include <mb/sync.h>
#include <mb/types.h>
#include <stdatomic.h>

typedef struct mb_epoch_node {
    struct mb_epoch_node *MB_NULLABLE next;
    uint64_t retire_epoch;
    void (*MB_NONNULL free_fn)(struct mb_epoch_node *MB_NONNULL node);
} mb_epoch_node_t;

typedef struct {
    uint32_t (*MB_NONNULL cpu_id)(void *MB_NULLABLE ctx);
    uint32_t (*MB_NONNULL cpu_count)(void *MB_NULLABLE ctx);
    void (*MB_NONNULL pin)(void *MB_NULLABLE ctx);
    void (*MB_NONNULL unpin)(void *MB_NULLABLE ctx);
} mb_epoch_world_t;

typedef struct {
    alignas(64) atomic_uint_least64_t active_epoch; /* bit 0 = active, bits 63..1 = epoch */
    uint32_t nest_depth;
} mb_epoch_cpu_t;

typedef struct {
    atomic_uint_least64_t global_epoch;
    const mb_epoch_world_t *MB_NULLABLE world;
    void *MB_NULLABLE world_ctx;
    mb_epoch_cpu_t cpus[MB_MAX_CPUS];
    mb_spinlock_t retire_lock;
    mb_epoch_node_t *MB_NULLABLE retire_head MB_GUARDED_BY(retire_lock);
    mb_epoch_node_t *MB_NULLABLE retire_tail MB_GUARDED_BY(retire_lock);
    size_t pending_count MB_GUARDED_BY(retire_lock);
    /* Planted-bug toggle used ONLY by check/ mutation tests (always false in kernel). */
    bool bug_reclaim_inclusive;
} mb_epoch_t;

void mb_epoch_init(mb_epoch_t *MB_NONNULL ep, const mb_epoch_world_t *MB_NONNULL world,
                   void *MB_NULLABLE ctx);
void mb_epoch_enter(mb_epoch_t *MB_NONNULL ep);
void mb_epoch_exit(mb_epoch_t *MB_NONNULL ep);
void mb_epoch_retire(mb_epoch_t *MB_NONNULL ep, mb_epoch_node_t *MB_NONNULL node,
                     void (*MB_NONNULL free_fn)(mb_epoch_node_t *MB_NONNULL));
size_t mb_epoch_poll(mb_epoch_t *MB_NONNULL ep);
size_t mb_epoch_pending(mb_epoch_t *MB_NONNULL ep);

#endif /* MB_LIB_EPOCH_H */
