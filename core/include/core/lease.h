/* SPDX-License-Identifier: BSD-2-Clause */
/* Copyright (c) 2026, James R Kane */
/*
 * Layer 3 Device Leases: hot-path mb_gate_t, grant ledger, live powered MMIO
 * grants, IRQ grants, DMA settle tracking, and the unified 10-step ending
 * sequence (docs/lld/leases.md). Zero raw-boundary lines.
 */

#ifndef MB_CORE_LEASE_H
#define MB_CORE_LEASE_H

#include <core/exec.h>
#include <core/mem.h>
#include <lib/lease.h>
#include <mb/mmio.h>
#include <mb/types.h>

typedef struct mb_lease mb_lease_t;

typedef bool (*mb_irq_handler_fn_t)(void *MB_NULLABLE ctx);

typedef struct {
    const char *MB_NONNULL name;
    void (*MB_NULLABLE stop)(mb_lease_t *MB_NONNULL lease, void *MB_NULLABLE drv_state,
                             enum mb_end_cause cause);
    void (*MB_NULLABLE fail_inflight)(mb_lease_t *MB_NONNULL lease, void *MB_NULLABLE drv_state,
                                      mb_errno_t err);
    void (*MB_NULLABLE destroy)(void *MB_NULLABLE drv_state);
} mb_lease_ops_t;

typedef void (*mb_bus_isolate_fn_t)(void *MB_NULLABLE bus_ctx);
typedef bool (*mb_bus_isolate_check_fn_t)(void *MB_NULLABLE bus_ctx);
typedef void (*mb_dma_settle_fn_t)(void *MB_NULLABLE dma_ctx, bool isolated);
typedef void (*mb_pub_revoke_fn_t)(void *MB_NULLABLE pub_ctx);

constexpr size_t MB_LEASE_MAX_REGS = 8U;
constexpr size_t MB_LEASE_MAX_IRQS = 8U;
constexpr size_t MB_LEASE_MAX_DMAS = 256U;
constexpr size_t MB_LEASE_MAX_CHILDREN = 16U;
constexpr size_t MB_LEASE_MAX_PUBS = 8U;

typedef struct {
    bool active;
    uint32_t ledger_id;
    mb_live_regs_t live;
    size_t pages;
} mb_reg_grant_t;

typedef struct {
    bool active;
    uint32_t ledger_id;
    uint32_t irq_num;
    mb_irq_handler_fn_t MB_NULLABLE fn;
    void *MB_NULLABLE ctx;
} mb_irq_grant_t;

typedef struct {
    bool active;
    uint32_t ledger_id;
    mb_dma_settle_fn_t MB_NULLABLE settle_fn;
    void *MB_NULLABLE ctx;
} mb_dma_ledger_slot_t;

typedef struct {
    bool active;
    uint32_t ledger_id;
    mb_pub_revoke_fn_t MB_NULLABLE revoke_fn;
    void *MB_NULLABLE ctx;
} mb_pub_grant_t;

typedef struct {
    bool active;
    uint32_t ledger_id;
    mb_lease_t *MB_NULLABLE child;
} mb_child_grant_t;

struct mb_lease {
    char name[32];
    atomic_uint_least8_t state; /* enum mb_lease_state */
    atomic_bool ending_claimed;
    bool hw_isolated;
    mb_gate_t gate;
    mb_ledger_t ledger;
    mb_spinlock_t lock;
    mb_wait_list_t end_waiters MB_GUARDED_BY(lock);

    const mb_lease_ops_t *MB_NONNULL ops;
    void *MB_NULLABLE drv_state;
    mb_lease_t *MB_NULLABLE parent;

    mb_bus_isolate_fn_t MB_NULLABLE bus_isolate_fn;
    mb_bus_isolate_check_fn_t MB_NULLABLE bus_isolate_check_fn;
    void *MB_NULLABLE bus_isolate_ctx;

    mb_reg_grant_t regs[MB_LEASE_MAX_REGS] MB_GUARDED_BY(lock);
    mb_irq_grant_t irqs[MB_LEASE_MAX_IRQS] MB_GUARDED_BY(lock);
    mb_dma_ledger_slot_t dmas[MB_LEASE_MAX_DMAS] MB_GUARDED_BY(lock);
    mb_pub_grant_t pubs[MB_LEASE_MAX_PUBS] MB_GUARDED_BY(lock);
    mb_child_grant_t children[MB_LEASE_MAX_CHILDREN] MB_GUARDED_BY(lock);
};

/* Lifecycle. */
[[nodiscard]] mb_errno_t mb_lease_create(const char *MB_NONNULL name,
                                         mb_lease_t *MB_NULLABLE parent,
                                         const mb_lease_ops_t *MB_NONNULL ops,
                                         mb_lease_t *MB_NULLABLE *MB_NONNULL out);
void mb_lease_set_state(mb_lease_t *MB_NONNULL lease, void *MB_NULLABLE drv_state);
void mb_lease_set_bus_isolate(mb_lease_t *MB_NONNULL lease, mb_bus_isolate_fn_t MB_NONNULL fn,
                              void *MB_NULLABLE ctx);
void mb_lease_set_bus_isolate_checked(mb_lease_t *MB_NONNULL lease,
                                      mb_bus_isolate_check_fn_t MB_NONNULL fn,
                                      void *MB_NULLABLE ctx);
void mb_lease_mark_live(mb_lease_t *MB_NONNULL lease);
void mb_lease_end(mb_lease_t *MB_NONNULL lease, enum mb_end_cause cause);
enum mb_lease_state mb_lease_get_state(const mb_lease_t *MB_NONNULL lease);
uint32_t mb_lease_ledger_count(mb_lease_t *MB_NONNULL lease);

/* Hot-path gate entry/exit. */
[[nodiscard]] mb_errno_t mb_lease_enter(mb_lease_t *MB_NONNULL lease);
void mb_lease_leave(mb_lease_t *MB_NONNULL lease);

/* Resource grants (automatically revoked in 10-step ending). */
[[nodiscard]] mb_errno_t mb_lease_grant_regs(mb_lease_t *MB_NONNULL lease,
                                             const char *MB_NONNULL name, mb_paddr_t pa,
                                             size_t size, enum mb_memtype memtype,
                                             mb_live_regs_t *MB_NONNULL out_live);
[[nodiscard]] mb_errno_t mb_lease_grant_irq(mb_lease_t *MB_NONNULL lease,
                                            const char *MB_NONNULL name, uint32_t irq_num,
                                            mb_irq_handler_fn_t MB_NONNULL fn,
                                            void *MB_NULLABLE ctx);
[[nodiscard]] mb_errno_t mb_lease_grant_pub(mb_lease_t *MB_NONNULL lease,
                                            const char *MB_NONNULL name,
                                            mb_pub_revoke_fn_t MB_NONNULL revoke_fn,
                                            void *MB_NULLABLE ctx, uint32_t *MB_NULLABLE out_id);
[[nodiscard]] mb_errno_t mb_lease_track_dma(mb_lease_t *MB_NONNULL lease,
                                            const char *MB_NONNULL name,
                                            mb_dma_settle_fn_t MB_NONNULL settle_fn,
                                            void *MB_NULLABLE ctx, uint32_t *MB_NONNULL out_id);
void mb_lease_untrack_dma(mb_lease_t *MB_NONNULL lease, uint32_t ledger_id);

/* External device IRQ & PCI interrupt routing helpers (keeps L4 drivers off L1 arch/). */
[[nodiscard]] mb_errno_t mb_ext_irq_register(uint32_t irq_num, mb_irq_handler_fn_t MB_NONNULL fn,
                                             void *MB_NULLABLE ctx);
void mb_ext_irq_unregister(uint32_t irq_num, mb_irq_handler_fn_t MB_NONNULL fn,
                           void *MB_NULLABLE ctx);
bool mb_ext_irq_dispatch(uint32_t irq_num);
bool mb_bus_msi_alloc(uint32_t pci_dev_id, uint64_t *MB_NONNULL out_msg_addr,
                      uint32_t *MB_NONNULL out_msg_data, uint32_t *MB_NONNULL out_irq_token);
uint32_t mb_bus_pci_intx_irq(uint8_t dev, uint8_t pin);

#endif /* MB_CORE_LEASE_H */
