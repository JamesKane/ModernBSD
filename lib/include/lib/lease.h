/* SPDX-License-Identifier: BSD-2-Clause */
/* Copyright (c) 2026, James R Kane */
/*
 * Layer 2 pure C23 lease gate and grant ledger core (docs/lld/leases.md).
 * Zero raw-boundary lines; parameterized over mb_lease_world_t for check/.
 */

#ifndef MB_LIB_LEASE_H
#define MB_LIB_LEASE_H

#include <mb/sync.h>
#include <mb/types.h>
#include <stdatomic.h>

constexpr size_t MB_LEASE_MAX_GRANTS = 256U;
constexpr uint32_t MB_GRANT_ID_NONE = 0xffffffffU;

enum mb_lease_state : uint8_t {
    MB_LEASE_MAKING = 0,
    MB_LEASE_STARTING = 1,
    MB_LEASE_LIVE = 2,
    MB_LEASE_ENDING = 3,
    MB_LEASE_ENDED = 4,
    MB_LEASE_STUCK = 5,
};

enum mb_end_cause : uint8_t {
    MB_END_ASKED = 0,
    MB_END_GONE = 1,
    MB_END_FAILED = 2,
    MB_END_PARENT = 3,
    MB_END_SHUTDOWN = 4,
};

enum mb_grant_kind : uint8_t {
    MB_GRANT_NONE = 0,
    MB_GRANT_REGS = 1,
    MB_GRANT_IRQ = 2,
    MB_GRANT_TIMER = 3,
    MB_GRANT_WORK = 4,
    MB_GRANT_DMA = 5,
    MB_GRANT_CHILD = 6,
    MB_GRANT_PUB = 7,
};

typedef struct {
    uint32_t (*MB_NONNULL cpu_id)(void *MB_NULLABLE ctx);
    uint32_t (*MB_NONNULL cpu_count)(void *MB_NULLABLE ctx);
    void (*MB_NONNULL wait_step)(void *MB_NULLABLE ctx);
    void (*MB_NONNULL wake_drain)(void *MB_NULLABLE ctx);
} mb_lease_world_t;

typedef struct {
    alignas(64) atomic_uint_least64_t entered;
    atomic_uint_least64_t left;
} mb_gate_cpu_t;

typedef struct {
    atomic_uint_least32_t closing;
    mb_gate_cpu_t cpus[MB_MAX_CPUS];
    const mb_lease_world_t *MB_NULLABLE world;
    void *MB_NULLABLE world_ctx;
    /* Planted-bug toggle used ONLY by check/ mutation tests (always false in kernel). */
    bool bug_read_entered_first;
} mb_gate_t;

typedef struct {
    enum mb_grant_kind kind;
    bool active;
    uint32_t id;
    uint64_t tag;
    char name[24];
} mb_grant_entry_t;

typedef struct {
    mb_spinlock_t lock;
    uint32_t next_id MB_GUARDED_BY(lock);
    uint32_t active_count MB_GUARDED_BY(lock);
    mb_grant_entry_t entries[MB_LEASE_MAX_GRANTS] MB_GUARDED_BY(lock);
} mb_ledger_t;

void mb_gate_init(mb_gate_t *MB_NONNULL g, const mb_lease_world_t *MB_NONNULL world,
                  void *MB_NULLABLE ctx);
[[nodiscard]] mb_errno_t mb_gate_enter(mb_gate_t *MB_NONNULL g);
void mb_gate_leave(mb_gate_t *MB_NONNULL g);
void mb_gate_close(mb_gate_t *MB_NONNULL g);
bool mb_gate_is_closing(const mb_gate_t *MB_NONNULL g);
/* Drains up to max_spins iterations (0 = wait until drained). Returns true if drained. */
bool mb_gate_drain(mb_gate_t *MB_NONNULL g, uint64_t max_spins);

void mb_ledger_init(mb_ledger_t *MB_NONNULL l);
[[nodiscard]] mb_errno_t mb_ledger_add(mb_ledger_t *MB_NONNULL l, enum mb_grant_kind kind,
                                       const char *MB_NONNULL name, uint64_t tag,
                                       uint32_t *MB_NONNULL out_id);
bool mb_ledger_remove(mb_ledger_t *MB_NONNULL l, uint32_t id);
uint32_t mb_ledger_count(mb_ledger_t *MB_NONNULL l);
bool mb_ledger_pop_kind(mb_ledger_t *MB_NONNULL l, enum mb_grant_kind kind,
                        mb_grant_entry_t *MB_NONNULL out_entry);

#endif /* MB_LIB_LEASE_H */
