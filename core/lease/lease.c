/* SPDX-License-Identifier: BSD-2-Clause */
/* Copyright (c) 2026, James R Kane */
/*
 * Layer 3 Device Leases: hot-path gate, grant ledger, and the unified 10-step
 * teardown sequence (docs/lld/leases.md). Zero raw-boundary lines.
 */

#include <arch/percpu.h>
#include <core/lease.h>
#include <mb/log.h>
#include <mb/mem.h>

static uint32_t lease_world_cpu_id(void *MB_NULLABLE ctx) {
    (void)ctx;
    return arch_cpu_id();
}

static uint32_t lease_world_cpu_count(void *MB_NULLABLE ctx) {
    (void)ctx;
    uint32_t n = mb_online_cpu_count();
    return n > 0U ? n : 1U;
}

static void lease_world_wait_step(void *MB_NULLABLE ctx) {
    (void)ctx;
    mb_yield();
}

static void lease_world_wake_drain(void *MB_NULLABLE ctx) {
    (void)ctx;
}

static const mb_lease_world_t g_lease_world = {
    .cpu_id = lease_world_cpu_id,
    .cpu_count = lease_world_cpu_count,
    .wait_step = lease_world_wait_step,
    .wake_drain = lease_world_wake_drain,
};

static void copy_name(char *MB_NONNULL dst, size_t cap, const char *MB_NONNULL src) {
    size_t i = 0U;
    while (i + 1U < cap && src[i] != '\0') {
        dst[i] = src[i];
        i++;
    }
    dst[i] = '\0';
}

mb_errno_t mb_lease_create(const char *MB_NONNULL name, mb_lease_t *MB_NULLABLE parent,
                           const mb_lease_ops_t *MB_NONNULL ops,
                           mb_lease_t *MB_NULLABLE *MB_NONNULL out) {
    mb_lease_t *l = (mb_lease_t *)mb_kmalloc(sizeof(mb_lease_t), alignof(mb_lease_t));
    if (l == nullptr) {
        return MB_ENOMEM;
    }
    memset(l, 0, sizeof(*l));
    copy_name(l->name, sizeof(l->name), name);
    atomic_init(&l->state, (uint8_t)MB_LEASE_MAKING);
    atomic_init(&l->ending_claimed, false);
    l->hw_isolated = false;
    mb_gate_init(&l->gate, &g_lease_world, l);
    mb_ledger_init(&l->ledger);
    mb_spin_init_rank(&l->lock, MB_RANK_LEASE);
    mb_spin_lock(&l->lock);
    mb_wait_list_init(&l->end_waiters);
    mb_spin_unlock(&l->lock);
    l->ops = ops;
    l->parent = parent;

    if (parent != nullptr) {
        uint32_t lid = MB_GRANT_ID_NONE;
        mb_errno_t err = mb_ledger_add(&parent->ledger, MB_GRANT_CHILD, name, 0ULL, &lid);
        if (mb_is_err(err)) {
            mb_kfree(l, sizeof(mb_lease_t), alignof(mb_lease_t));
            return err;
        }
        bool placed = false;
        mb_spin_lock(&parent->lock);
        for (size_t i = 0U; i < MB_LEASE_MAX_CHILDREN; i++) {
            if (!parent->children[i].active) {
                parent->children[i].active = true;
                parent->children[i].ledger_id = lid;
                parent->children[i].child = l;
                placed = true;
                break;
            }
        }
        mb_spin_unlock(&parent->lock);
        if (!placed) {
            (void)mb_ledger_remove(&parent->ledger, lid);
            mb_kfree(l, sizeof(mb_lease_t), alignof(mb_lease_t));
            return MB_ENOMEM;
        }
    }

    *out = l;
    return MB_OK;
}

void mb_lease_set_state(mb_lease_t *MB_NONNULL lease, void *MB_NULLABLE drv_state) {
    lease->drv_state = drv_state;
}

void mb_lease_set_bus_isolate(mb_lease_t *MB_NONNULL lease, mb_bus_isolate_fn_t MB_NONNULL fn,
                              void *MB_NULLABLE ctx) {
    lease->bus_isolate_fn = fn;
    lease->bus_isolate_check_fn = nullptr;
    lease->bus_isolate_ctx = ctx;
}

void mb_lease_set_bus_isolate_checked(mb_lease_t *MB_NONNULL lease,
                                      mb_bus_isolate_check_fn_t MB_NONNULL fn,
                                      void *MB_NULLABLE ctx) {
    lease->bus_isolate_fn = nullptr;
    lease->bus_isolate_check_fn = fn;
    lease->bus_isolate_ctx = ctx;
}

void mb_lease_mark_live(mb_lease_t *MB_NONNULL lease) {
    atomic_store_explicit(&lease->state, (uint8_t)MB_LEASE_LIVE, memory_order_release);
}

enum mb_lease_state mb_lease_get_state(const mb_lease_t *MB_NONNULL lease) {
    return (enum mb_lease_state)atomic_load_explicit(&lease->state, memory_order_acquire);
}

uint32_t mb_lease_ledger_count(mb_lease_t *MB_NONNULL lease) {
    return mb_ledger_count(&lease->ledger);
}

mb_errno_t mb_lease_enter(mb_lease_t *MB_NONNULL lease) {
    return mb_gate_enter(&lease->gate);
}

void mb_lease_leave(mb_lease_t *MB_NONNULL lease) {
    mb_gate_leave(&lease->gate);
}

mb_errno_t mb_lease_grant_regs(mb_lease_t *MB_NONNULL lease, const char *MB_NONNULL name,
                               mb_paddr_t pa, size_t size, enum mb_memtype memtype,
                               mb_live_regs_t *MB_NONNULL out_live) {
    if (size == 0U) {
        return MB_EINVAL;
    }
    mb_paddr_t aligned_pa = { pa.raw & ~4095ULL };
    size_t page_off = (size_t)(pa.raw & 4095ULL);
    size_t total_bytes = (page_off + size + 4095U) & ~(size_t)4095U;
    size_t pages = total_bytes / 4096U;

    mb_kvaddr_t kva = {};
    mb_errno_t err = mb_kmap_device(aligned_pa, total_bytes, memtype, &kva);
    if (mb_is_err(err)) {
        return err;
    }

    uint32_t lid = MB_GRANT_ID_NONE;
    err = mb_ledger_add(&lease->ledger, MB_GRANT_REGS, name, pa.raw, &lid);
    if (mb_is_err(err)) {
        mb_kmap_end(kva, pages, false);
        return err;
    }

    mb_live_regs_t live = {
        .base = { kva.raw + page_off },
        .size = size,
    };

    bool placed = false;
    mb_spin_lock(&lease->lock);
    for (size_t i = 0U; i < MB_LEASE_MAX_REGS; i++) {
        if (!lease->regs[i].active) {
            lease->regs[i].active = true;
            lease->regs[i].ledger_id = lid;
            lease->regs[i].live = live;
            lease->regs[i].pages = pages;
            placed = true;
            break;
        }
    }
    mb_spin_unlock(&lease->lock);
    if (!placed) {
        (void)mb_ledger_remove(&lease->ledger, lid);
        mb_kmap_end(kva, pages, false);
        return MB_ENOMEM;
    }
    *out_live = live;
    return MB_OK;
}

mb_errno_t mb_lease_grant_irq(mb_lease_t *MB_NONNULL lease, const char *MB_NONNULL name,
                              uint32_t irq_num, mb_irq_handler_fn_t MB_NONNULL fn,
                              void *MB_NULLABLE ctx) {
    uint32_t lid = MB_GRANT_ID_NONE;
    mb_errno_t err = mb_ledger_add(&lease->ledger, MB_GRANT_IRQ, name, irq_num, &lid);
    if (mb_is_err(err)) {
        return err;
    }
    err = mb_ext_irq_register(irq_num, fn, ctx);
    if (mb_is_err(err)) {
        (void)mb_ledger_remove(&lease->ledger, lid);
        return err;
    }
    bool placed = false;
    mb_spin_lock(&lease->lock);
    for (size_t i = 0U; i < MB_LEASE_MAX_IRQS; i++) {
        if (!lease->irqs[i].active) {
            lease->irqs[i].active = true;
            lease->irqs[i].ledger_id = lid;
            lease->irqs[i].irq_num = irq_num;
            lease->irqs[i].fn = fn;
            lease->irqs[i].ctx = ctx;
            placed = true;
            break;
        }
    }
    mb_spin_unlock(&lease->lock);
    if (!placed) {
        mb_ext_irq_unregister(irq_num, fn, ctx);
        (void)mb_ledger_remove(&lease->ledger, lid);
        return MB_ENOMEM;
    }
    return MB_OK;
}

mb_errno_t mb_lease_grant_pub(mb_lease_t *MB_NONNULL lease, const char *MB_NONNULL name,
                              mb_pub_revoke_fn_t MB_NONNULL revoke_fn, void *MB_NULLABLE ctx,
                              uint32_t *MB_NULLABLE out_id) {
    uint32_t lid = MB_GRANT_ID_NONE;
    mb_errno_t err = mb_ledger_add(&lease->ledger, MB_GRANT_PUB, name, 0ULL, &lid);
    if (mb_is_err(err)) {
        return err;
    }
    bool placed = false;
    mb_spin_lock(&lease->lock);
    for (size_t i = 0U; i < MB_LEASE_MAX_PUBS; i++) {
        if (!lease->pubs[i].active) {
            lease->pubs[i].active = true;
            lease->pubs[i].ledger_id = lid;
            lease->pubs[i].revoke_fn = revoke_fn;
            lease->pubs[i].ctx = ctx;
            placed = true;
            break;
        }
    }
    mb_spin_unlock(&lease->lock);
    if (!placed) {
        (void)mb_ledger_remove(&lease->ledger, lid);
        return MB_ENOMEM;
    }
    if (out_id != nullptr) {
        *out_id = lid;
    }
    return MB_OK;
}

mb_errno_t mb_lease_track_dma(mb_lease_t *MB_NONNULL lease, const char *MB_NONNULL name,
                              mb_dma_settle_fn_t MB_NONNULL settle_fn, void *MB_NULLABLE ctx,
                              uint32_t *MB_NONNULL out_id) {
    uint32_t lid = MB_GRANT_ID_NONE;
    mb_errno_t err = mb_ledger_add(&lease->ledger, MB_GRANT_DMA, name, 0ULL, &lid);
    if (mb_is_err(err)) {
        return err;
    }
    bool placed = false;
    mb_spin_lock(&lease->lock);
    for (size_t i = 0U; i < MB_LEASE_MAX_DMAS; i++) {
        if (!lease->dmas[i].active) {
            lease->dmas[i].active = true;
            lease->dmas[i].ledger_id = lid;
            lease->dmas[i].settle_fn = settle_fn;
            lease->dmas[i].ctx = ctx;
            placed = true;
            break;
        }
    }
    mb_spin_unlock(&lease->lock);
    if (!placed) {
        (void)mb_ledger_remove(&lease->ledger, lid);
        return MB_ENOMEM;
    }
    *out_id = lid;
    return MB_OK;
}

void mb_lease_untrack_dma(mb_lease_t *MB_NONNULL lease, uint32_t ledger_id) {
    if (ledger_id == MB_GRANT_ID_NONE) {
        return;
    }
    mb_spin_lock(&lease->lock);
    for (size_t i = 0U; i < MB_LEASE_MAX_DMAS; i++) {
        if (lease->dmas[i].active && lease->dmas[i].ledger_id == ledger_id) {
            lease->dmas[i].active = false;
            lease->dmas[i].ledger_id = MB_GRANT_ID_NONE;
            lease->dmas[i].settle_fn = nullptr;
            lease->dmas[i].ctx = nullptr;
            break;
        }
    }
    mb_spin_unlock(&lease->lock);
    (void)mb_ledger_remove(&lease->ledger, ledger_id);
}

/*
 * The unified ten-step ending sequence (docs/lld/leases.md).
 */
void mb_lease_end(mb_lease_t *MB_NONNULL lease, enum mb_end_cause cause) {
    bool expected = false;
    if (!atomic_compare_exchange_strong_explicit(&lease->ending_claimed, &expected, true,
                                                 memory_order_acq_rel, memory_order_acquire)) {
        /* Another caller already owns teardown; wait until ENDED or STUCK. */
        while (mb_lease_get_state(lease) == MB_LEASE_ENDING) {
            mb_yield();
        }
        return;
    }
    atomic_store_explicit(&lease->state, (uint8_t)MB_LEASE_ENDING, memory_order_release);

    /* Step 1: End child leases first, close gate, revoke publications. */
    for (;;) {
        mb_lease_t *child = nullptr;
        uint32_t clid = MB_GRANT_ID_NONE;
        mb_spin_lock(&lease->lock);
        for (size_t i = 0U; i < MB_LEASE_MAX_CHILDREN; i++) {
            if (lease->children[i].active) {
                child = lease->children[i].child;
                clid = lease->children[i].ledger_id;
                lease->children[i].active = false;
                lease->children[i].child = nullptr;
                break;
            }
        }
        mb_spin_unlock(&lease->lock);
        if (child == nullptr) {
            break;
        }
        mb_lease_end(child, MB_END_PARENT);
        (void)mb_ledger_remove(&lease->ledger, clid);
    }

    mb_gate_close(&lease->gate);

    for (;;) {
        mb_pub_revoke_fn_t rfn = nullptr;
        void *rctx = nullptr;
        uint32_t plid = MB_GRANT_ID_NONE;
        mb_spin_lock(&lease->lock);
        for (size_t i = 0U; i < MB_LEASE_MAX_PUBS; i++) {
            if (lease->pubs[i].active) {
                rfn = lease->pubs[i].revoke_fn;
                rctx = lease->pubs[i].ctx;
                plid = lease->pubs[i].ledger_id;
                lease->pubs[i].active = false;
                break;
            }
        }
        mb_spin_unlock(&lease->lock);
        if (rfn == nullptr) {
            break;
        }
        rfn(rctx);
        (void)mb_ledger_remove(&lease->ledger, plid);
    }

    /* Step 2: Notify driver (stop) to quiesce/abort hardware queues. */
    if (lease->ops->stop != nullptr && lease->drv_state != nullptr) {
        lease->ops->stop(lease, lease->drv_state, cause);
    }

    /* Step 3: Revoke user device mappings (none in M3 storage drivers). */

    /* Step 4: Mask & drain interrupts, timers, and work items. */
    for (;;) {
        uint32_t irq_num = 0U;
        mb_irq_handler_fn_t ifn = nullptr;
        void *ictx = nullptr;
        uint32_t ilid = MB_GRANT_ID_NONE;
        mb_spin_lock(&lease->lock);
        for (size_t i = 0U; i < MB_LEASE_MAX_IRQS; i++) {
            if (lease->irqs[i].active) {
                irq_num = lease->irqs[i].irq_num;
                ifn = lease->irqs[i].fn;
                ictx = lease->irqs[i].ctx;
                ilid = lease->irqs[i].ledger_id;
                lease->irqs[i].active = false;
                break;
            }
        }
        mb_spin_unlock(&lease->lock);
        if (ifn == nullptr) {
            break;
        }
        mb_ext_irq_unregister(irq_num, ifn, ictx);
        (void)mb_ledger_remove(&lease->ledger, ilid);
    }

    /* Step 5: Isolate hardware (PCI BME / APMU reset / IOMMU teardown). */
    if (lease->bus_isolate_check_fn != nullptr) {
        lease->hw_isolated = lease->bus_isolate_check_fn(lease->bus_isolate_ctx);
    } else if (lease->bus_isolate_fn != nullptr) {
        lease->bus_isolate_fn(lease->bus_isolate_ctx);
        lease->hw_isolated = true;
    } else {
        lease->hw_isolated = false;
    }

    /* Step 6: Settle all remaining DMA ledger entries strictly BEFORE Step 7! */
    for (;;) {
        mb_dma_settle_fn_t sfn = nullptr;
        void *sctx = nullptr;
        uint32_t dlid = MB_GRANT_ID_NONE;
        mb_spin_lock(&lease->lock);
        for (size_t i = 0U; i < MB_LEASE_MAX_DMAS; i++) {
            if (lease->dmas[i].active) {
                sfn = lease->dmas[i].settle_fn;
                sctx = lease->dmas[i].ctx;
                dlid = lease->dmas[i].ledger_id;
                lease->dmas[i].active = false;
                break;
            }
        }
        mb_spin_unlock(&lease->lock);
        if (sfn == nullptr) {
            break;
        }
        sfn(sctx, lease->hw_isolated);
        (void)mb_ledger_remove(&lease->ledger, dlid);
    }

    /* Step 7: Fail remaining in-flight service requests with MB_ENXIO. */
    if (lease->ops->fail_inflight != nullptr && lease->drv_state != nullptr) {
        lease->ops->fail_inflight(lease, lease->drv_state, MB_ENXIO);
    }

    /* Step 8: Drain hot-path gate until every entrant has exited driver code. */
    bool drained = mb_gate_drain(&lease->gate, 100000ULL);
    if (!drained) {
        atomic_store_explicit(&lease->state, (uint8_t)MB_LEASE_STUCK, memory_order_release);
        mb_logf("lease '%s': STUCK during drain (state & registers pinned)\n", lease->name);
        return;
    }

    /* Step 9: Destroy driver state and unmap MMIO register grants. */
    if (lease->ops->destroy != nullptr && lease->drv_state != nullptr) {
        void *st = lease->drv_state;
        lease->drv_state = nullptr;
        lease->ops->destroy(st);
    }
    for (;;) {
        mb_kvaddr_t base = {};
        size_t pages = 0U;
        uint32_t rlid = MB_GRANT_ID_NONE;
        mb_spin_lock(&lease->lock);
        for (size_t i = 0U; i < MB_LEASE_MAX_REGS; i++) {
            if (lease->regs[i].active) {
                base.raw = lease->regs[i].live.base.raw & ~4095ULL;
                pages = lease->regs[i].pages;
                rlid = lease->regs[i].ledger_id;
                lease->regs[i].active = false;
                break;
            }
        }
        mb_spin_unlock(&lease->lock);
        if (pages == 0U) {
            break;
        }
        mb_kmap_end(base, pages, false);
        (void)mb_ledger_remove(&lease->ledger, rlid);
    }

    /* Step 10: Close ledger and verify zero leaked grants! */
    uint32_t rem = mb_ledger_count(&lease->ledger);
    if (rem != 0U) {
        mb_logf("lease '%s': LEDGER NOT EMPTY (%u leaked grants)\n", lease->name, rem);
#ifdef MB_DEBUG
        mb_platform_panic("lease ended with non-empty grant ledger");
#endif
    }
    atomic_store_explicit(&lease->state, (uint8_t)MB_LEASE_ENDED, memory_order_release);
}
