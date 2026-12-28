/* SPDX-License-Identifier: BSD-2-Clause */
/* Copyright (c) 2026, James R Kane */
/*
 * Layer 4 Zero-Raw Virtio 1.0 Modern PCI Entropy Driver (virtio-rng).
 * Zero raw-boundary lines.
 */

#include <core/dma.h>
#include <core/exec.h>
#include <core/lease.h>
#include <drivers/pci.h>
#include <drivers/rng.h>
#include <mb/log.h>
#include <mb/mem.h>
#include <mb/mmio.h>
#include <stdatomic.h>

constexpr uint16_t RNG_VQ_SIZE = 16U;
constexpr uint16_t RNG_DESC_F_WRITE = 2U;

typedef struct {
    atomic_uint_least64_t addr;
    atomic_uint_least32_t len;
    atomic_uint_least16_t flags;
    atomic_uint_least16_t next;
} rng_desc_t;

typedef struct {
    atomic_uint_least16_t flags;
    atomic_uint_least16_t idx;
    atomic_uint_least16_t ring[RNG_VQ_SIZE];
    atomic_uint_least16_t used_event;
} rng_avail_t;

typedef struct {
    atomic_uint_least32_t id;
    atomic_uint_least32_t len;
} rng_used_elem_t;

typedef struct {
    atomic_uint_least16_t flags;
    atomic_uint_least16_t idx;
    rng_used_elem_t ring[RNG_VQ_SIZE];
    atomic_uint_least16_t avail_event;
} rng_used_t;

typedef struct {
    rng_desc_t desc[RNG_VQ_SIZE];
    rng_avail_t avail;
    uint8_t pad[2048U - sizeof(rng_desc_t) * RNG_VQ_SIZE - sizeof(rng_avail_t)];
    rng_used_t used;
} rng_vq_mem_t;

typedef struct {
    mb_pci_dev_t pci;
    mb_lease_t *MB_NONNULL lease;
    mb_memview_t view;
    mb_live_regs_t common_cfg;
    mb_live_regs_t notify_cfg;
    mb_live_regs_t isr_cfg;
    uint32_t notify_off_mult;
    uint16_t queue_notify_off;
    uint16_t qsz;
    bool is_msix;

    mb_dma_map_t vq_dma;
    mb_spinlock_t lock;
    mb_wait_list_t waiters MB_GUARDED_BY(lock);
    uint16_t avail_idx MB_GUARDED_BY(lock);
    uint16_t last_used_idx MB_GUARDED_BY(lock);
    bool busy MB_GUARDED_BY(lock);
    bool done MB_GUARDED_BY(lock);
    bool stopped MB_GUARDED_BY(lock);
} virtio_rng_t;

static virtio_rng_t *MB_NULLABLE g_rng = nullptr;

static void vrng_stop(mb_lease_t *MB_NONNULL lease, void *MB_NULLABLE drv_state,
                      enum mb_end_cause cause) {
    (void)lease;
    (void)cause;
    virtio_rng_t *r = (virtio_rng_t *)drv_state;
    if (r != nullptr) {
        mb_live_regs_acquire(&r->common_cfg);
        mb_reg_write8(&r->common_cfg, ((mb_reg_rw8_t){ .offset = 0x14U }), 0U);
        mb_live_regs_release(&r->common_cfg);
    }
}

static void vrng_fail(mb_lease_t *MB_NONNULL lease, void *MB_NULLABLE drv_state, mb_errno_t err) {
    (void)lease;
    (void)err;
    virtio_rng_t *r = (virtio_rng_t *)drv_state;
    if (r != nullptr) {
        mb_spin_lock(&r->lock);
        r->stopped = true;
        r->done = true;
        mb_wait_wake_all(&r->waiters);
        mb_spin_unlock(&r->lock);
    }
}

static void vrng_destroy(void *MB_NULLABLE drv_state) {
    virtio_rng_t *r = (virtio_rng_t *)drv_state;
    if (r != nullptr) {
        if (g_rng == r) {
            g_rng = nullptr;
        }
        mb_kfree(r, sizeof(virtio_rng_t), alignof(virtio_rng_t));
    }
}

static const mb_lease_ops_t g_vrng_lease_ops = {
    .name = "virtio-rng",
    .stop = vrng_stop,
    .fail_inflight = vrng_fail,
    .destroy = vrng_destroy,
};

static bool vrng_irq_handler(void *MB_NULLABLE ctx) {
    virtio_rng_t *r = (virtio_rng_t *)ctx;
    if (r == nullptr) {
        return false;
    }
    if (!r->is_msix) {
        mb_live_regs_acquire(&r->isr_cfg);
        uint8_t isr = mb_reg_read8(&r->isr_cfg, ((mb_reg_ro8_t){ .offset = 0U }));
        mb_live_regs_release(&r->isr_cfg);
        if ((isr & 1U) == 0U) {
            return false;
        }
    }
    rng_vq_mem_t *vq = (rng_vq_mem_t *)r->vq_dma.cpu_va;
    if (vq == nullptr) {
        return true;
    }
    mb_spin_lock(&r->lock);
    uint16_t uidx = atomic_load_explicit(&vq->used.idx, memory_order_acquire);
    if (uidx != r->last_used_idx) {
        r->last_used_idx = uidx;
        r->done = true;
        mb_wait_wake_all(&r->waiters);
    }
    mb_spin_unlock(&r->lock);
    return true;
}

static bool find_rng_cap(const mb_pci_dev_t *MB_NONNULL d, uint8_t cfg_type, uint8_t *out_bar,
                         uint32_t *out_off, uint32_t *out_len, uint32_t *MB_NULLABLE out_mult) {
    uint16_t status = mb_pci_cfg_read16(d, 0x06U);
    if ((status & (1U << 4)) == 0U) {
        return false;
    }
    uint8_t ptr = (uint8_t)(mb_pci_cfg_read8(d, 0x34U) & 0xfcU);
    for (uint32_t hops = 0U; hops < 48U && ptr >= 0x40U; hops++) {
        uint8_t id = mb_pci_cfg_read8(d, ptr);
        uint8_t next = (uint8_t)(mb_pci_cfg_read8(d, (uint16_t)(ptr + 1U)) & 0xfcU);
        if (id == 0x09U) {
            uint8_t ctype = mb_pci_cfg_read8(d, (uint16_t)(ptr + 3U));
            uint8_t bar = mb_pci_cfg_read8(d, (uint16_t)(ptr + 4U));
            if (ctype == cfg_type && bar < 6U && !d->bar_is_io[bar] && d->bar_pa[bar] != 0ULL) {
                *out_bar = bar;
                *out_off = mb_pci_cfg_read32(d, (uint16_t)(ptr + 8U));
                *out_len = mb_pci_cfg_read32(d, (uint16_t)(ptr + 12U));
                if (out_mult != nullptr) {
                    *out_mult = mb_pci_cfg_read32(d, (uint16_t)(ptr + 16U));
                }
                return true;
            }
        }
        ptr = next;
    }
    return false;
}

mb_errno_t mb_virtio_rng_attach(const mb_pci_dev_t *MB_NONNULL d) {
    if (g_rng != nullptr) {
        return MB_OK;
    }
    uint8_t cbar = 0U, nbar = 0U, ibar = 0U;
    uint32_t coff = 0U, clen = 0U, noff = 0U, nlen = 0U, nmult = 0U, ioff = 0U, ilen = 0U;
    if (!find_rng_cap(d, 1U, &cbar, &coff, &clen, nullptr) ||
        !find_rng_cap(d, 2U, &nbar, &noff, &nlen, &nmult) ||
        !find_rng_cap(d, 3U, &ibar, &ioff, &ilen, nullptr)) {
        return MB_ENOENT;
    }

    mb_lease_t *lease = nullptr;
    mb_errno_t err = mb_lease_create("vtrng0", d->bus_lease, &g_vrng_lease_ops, &lease);
    if (mb_is_err(err)) {
        return err;
    }
    virtio_rng_t *r = (virtio_rng_t *)mb_kmalloc(sizeof(virtio_rng_t), alignof(virtio_rng_t));
    if (r == nullptr) {
        mb_lease_end(lease, MB_END_FAILED);
        return MB_ENOMEM;
    }
    memset(r, 0, sizeof(*r));
    r->pci = *d;
    r->lease = lease;
    r->view = mb_memview_coherent64();
    r->notify_off_mult = nmult;
    mb_spin_init_rank(&r->lock, MB_RANK_LEASE);
    mb_spin_lock(&r->lock);
    mb_wait_list_init(&r->waiters);
    mb_spin_unlock(&r->lock);

    mb_lease_set_state(lease, r);
    mb_lease_set_bus_isolate(lease, mb_pci_isolate_dev, &r->pci);

    if (mb_is_err(mb_lease_grant_regs(lease, "common", (mb_paddr_t){ d->bar_pa[cbar] + coff },
                                      clen < 64U ? 64U : clen, MB_MEM_DEVICE, &r->common_cfg)) ||
        mb_is_err(mb_lease_grant_regs(lease, "notify", (mb_paddr_t){ d->bar_pa[nbar] + noff },
                                      nlen < 64U ? 64U : nlen, MB_MEM_DEVICE, &r->notify_cfg)) ||
        mb_is_err(mb_lease_grant_regs(lease, "isr", (mb_paddr_t){ d->bar_pa[ibar] + ioff },
                                      ilen < 4U ? 4U : ilen, MB_MEM_DEVICE, &r->isr_cfg))) {
        mb_lease_end(lease, MB_END_FAILED);
        return MB_EIO;
    }

    mb_live_regs_acquire(&r->common_cfg);
    mb_reg_write8(&r->common_cfg, ((mb_reg_rw8_t){ .offset = 0x14U }), 0U);
    mb_reg_write8(&r->common_cfg, ((mb_reg_rw8_t){ .offset = 0x14U }), 3U);
    mb_reg_write32(&r->common_cfg, ((mb_reg_rw32_t){ .offset = 0x00U }), 1U);
    uint32_t f_hi = mb_reg_read32(&r->common_cfg, ((mb_reg_ro32_t){ .offset = 0x04U }));
    uint32_t drv_hi = f_hi & 3U; /* VIRTIO_F_VERSION_1 | VIRTIO_F_ACCESS_PLATFORM */
    mb_reg_write32(&r->common_cfg, ((mb_reg_rw32_t){ .offset = 0x08U }), 0U);
    mb_reg_write32(&r->common_cfg, ((mb_reg_rw32_t){ .offset = 0x0cU }), 0U);
    mb_reg_write32(&r->common_cfg, ((mb_reg_rw32_t){ .offset = 0x08U }), 1U);
    mb_reg_write32(&r->common_cfg, ((mb_reg_rw32_t){ .offset = 0x0cU }), drv_hi);
    mb_reg_write8(&r->common_cfg, ((mb_reg_rw8_t){ .offset = 0x14U }), 11U);
    mb_live_regs_release(&r->common_cfg);
    if ((drv_hi & 2U) != 0U) {
        r->view = mb_memview_for_pci(d->bus, d->dev, d->func);
    }

    if (mb_is_err(mb_dma_alloc_coherent(lease, &r->view, 4096U, &r->vq_dma)) ||
        mb_is_err(mb_pci_setup_irq(&r->pci, lease, "vtrng0", vrng_irq_handler, r, &r->is_msix))) {
        mb_lease_end(lease, MB_END_FAILED);
        return MB_EIO;
    }

    mb_live_regs_acquire(&r->common_cfg);
    mb_reg_write16(&r->common_cfg, ((mb_reg_rw16_t){ .offset = 0x16U }), 0U);
    uint16_t dev_qsz = mb_reg_read16(&r->common_cfg, ((mb_reg_ro16_t){ .offset = 0x18U }));
    r->qsz = (dev_qsz < RNG_VQ_SIZE) ? dev_qsz : RNG_VQ_SIZE;
    mb_reg_write16(&r->common_cfg, ((mb_reg_rw16_t){ .offset = 0x18U }), r->qsz);
    mb_reg_write16(&r->common_cfg, ((mb_reg_rw16_t){ .offset = 0x1aU }), r->is_msix ? 0U : 0xffffU);
    r->queue_notify_off = mb_reg_read16(&r->common_cfg, ((mb_reg_ro16_t){ .offset = 0x1eU }));

    uint64_t desc_pa = r->vq_dma.bus_addr.raw;
    uint64_t avail_pa = desc_pa + (uint64_t)(sizeof(rng_desc_t) * RNG_VQ_SIZE);
    uint64_t used_pa = desc_pa + 2048ULL;
    mb_reg_write32(&r->common_cfg, ((mb_reg_rw32_t){ .offset = 0x20U }),
                   (uint32_t)(desc_pa & 0xffffffffULL));
    mb_reg_write32(&r->common_cfg, ((mb_reg_rw32_t){ .offset = 0x24U }), (uint32_t)(desc_pa >> 32));
    mb_reg_write32(&r->common_cfg, ((mb_reg_rw32_t){ .offset = 0x28U }),
                   (uint32_t)(avail_pa & 0xffffffffULL));
    mb_reg_write32(&r->common_cfg, ((mb_reg_rw32_t){ .offset = 0x2cU }),
                   (uint32_t)(avail_pa >> 32));
    mb_reg_write32(&r->common_cfg, ((mb_reg_rw32_t){ .offset = 0x30U }),
                   (uint32_t)(used_pa & 0xffffffffULL));
    mb_reg_write32(&r->common_cfg, ((mb_reg_rw32_t){ .offset = 0x34U }), (uint32_t)(used_pa >> 32));
    mb_reg_write16(&r->common_cfg, ((mb_reg_rw16_t){ .offset = 0x1cU }), 1U);
    mb_reg_write8(&r->common_cfg, ((mb_reg_rw8_t){ .offset = 0x14U }), 15U);
    mb_live_regs_release(&r->common_cfg);

    mb_lease_mark_live(lease);
    g_rng = r;
    mb_logf("  virtio-rng: vtrng0 ready (%s)\n", r->is_msix ? "MSI-X" : "INTx");
    return MB_OK;
}

bool mb_rng_is_ready(void) {
    return g_rng != nullptr;
}

mb_errno_t mb_rng_fill(void *MB_NONNULL dst, size_t len, mb_sleepable_t *MB_NONNULL ctx)
    MB_REQUIRES(ctx) {
    virtio_rng_t *r = g_rng;
    if (r == nullptr || len == 0U) {
        return MB_ENXIO;
    }
    mb_errno_t err = mb_lease_enter(r->lease);
    if (mb_is_err(err)) {
        return err;
    }

    size_t chunk = len > 4096U ? 4096U : len;
    mb_dma_map_t map = {};
    err = mb_dma_map_buffer(r->lease, &r->view, dst, chunk, MB_DMA_FROM_DEVICE, &map);
    if (mb_is_err(err)) {
        mb_lease_leave(r->lease);
        return err;
    }

    mb_spin_lock(&r->lock);
    while (r->busy && !r->stopped) {
        mb_wait_sleep(&r->lock, &r->waiters, 0ULL, ctx);
    }
    if (r->stopped) {
        mb_spin_unlock(&r->lock);
        mb_dma_unmap_buffer(r->lease, &map, true);
        mb_lease_leave(r->lease);
        return MB_ENXIO;
    }
    r->busy = true;
    r->done = false;

    rng_vq_mem_t *vq = (rng_vq_mem_t *)r->vq_dma.cpu_va;
    atomic_store_explicit(&vq->desc[0].addr, map.bus_addr.raw, memory_order_relaxed);
    atomic_store_explicit(&vq->desc[0].len, (uint32_t)chunk, memory_order_relaxed);
    atomic_store_explicit(&vq->desc[0].flags, RNG_DESC_F_WRITE, memory_order_relaxed);
    atomic_store_explicit(&vq->desc[0].next, 0U, memory_order_relaxed);

    uint16_t aidx = r->avail_idx++;
    atomic_store_explicit(&vq->avail.ring[aidx % r->qsz], 0U, memory_order_relaxed);
    atomic_thread_fence(memory_order_seq_cst);
    atomic_store_explicit(&vq->avail.idx, r->avail_idx, memory_order_release);
    atomic_thread_fence(memory_order_seq_cst);

    uint32_t notify_off = (uint32_t)r->queue_notify_off * r->notify_off_mult;
    mb_live_regs_acquire(&r->notify_cfg);
    mb_reg_write16(&r->notify_cfg, ((mb_reg_wo16_t){ .offset = notify_off }), 0U);
    mb_live_regs_release(&r->notify_cfg);

    while (!r->done) {
        mb_wait_sleep(&r->lock, &r->waiters, 0ULL, ctx);
    }
    bool stopped = r->stopped;
    r->busy = false;
    mb_wait_wake_all(&r->waiters);
    mb_spin_unlock(&r->lock);

    mb_dma_unmap_buffer(r->lease, &map, !stopped || r->lease->hw_isolated);
    mb_lease_leave(r->lease);
    return stopped ? MB_ENXIO : MB_OK;
}
