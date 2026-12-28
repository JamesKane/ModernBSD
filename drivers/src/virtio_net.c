/* SPDX-License-Identifier: BSD-2-Clause */
/* Copyright (c) 2026, James R Kane */
/*
 * Layer 4 Zero-Raw Virtio 1.0 Modern PCI Network Driver (vtnet0).
 * Operates strictly inside L3 leases and L3 coherent DMA rings with MSI-X
 * (+ INTx fallback) and a dedicated RX worker thread so upper-layer RX never
 * executes in hard IRQ context (docs/lld/interfaces-and-routes.md).
 * Zero raw-boundary lines.
 */

#include <core/dma.h>
#include <core/exec.h>
#include <core/lease.h>
#include <core/mem.h>
#include <drivers/net.h>
#include <drivers/pci.h>
#include <mb/log.h>
#include <mb/mem.h>
#include <mb/mmio.h>
#include <stdatomic.h>

constexpr uint16_t VNET_VQ_SIZE = 64U;
constexpr size_t VNET_HDR_LEN = 12U; /* Virtio 1.0 virtio_net_hdr_v1 */
constexpr size_t VNET_SLOT_BYTES = 2048U;
constexpr uint16_t VNET_DESC_F_WRITE = 2U;

typedef struct {
    atomic_uint_least64_t addr;
    atomic_uint_least32_t len;
    atomic_uint_least16_t flags;
    atomic_uint_least16_t next;
} vnet_desc_t;

typedef struct {
    atomic_uint_least16_t flags;
    atomic_uint_least16_t idx;
    atomic_uint_least16_t ring[VNET_VQ_SIZE];
    atomic_uint_least16_t used_event;
} vnet_avail_t;

typedef struct {
    atomic_uint_least32_t id;
    atomic_uint_least32_t len;
} vnet_used_elem_t;

typedef struct {
    atomic_uint_least16_t flags;
    atomic_uint_least16_t idx;
    vnet_used_elem_t ring[VNET_VQ_SIZE];
    atomic_uint_least16_t avail_event;
} vnet_used_t;

typedef struct {
    vnet_desc_t desc[VNET_VQ_SIZE];
    vnet_avail_t avail;
    uint8_t pad[2048U - sizeof(vnet_desc_t) * VNET_VQ_SIZE - sizeof(vnet_avail_t)];
    vnet_used_t used;
} vnet_vq_mem_t;

struct mb_nic_dev {
    char name[16];
    uint8_t mac[6];
    mb_pci_dev_t pci;
    mb_lease_t *MB_NONNULL lease;
    mb_memview_t view;

    mb_live_regs_t common_cfg;
    mb_live_regs_t notify_cfg;
    mb_live_regs_t isr_cfg;
    mb_live_regs_t dev_cfg;
    uint32_t notify_off_mult;
    uint16_t rx_notify_off;
    uint16_t tx_notify_off;
    uint16_t rx_qsz;
    uint16_t tx_qsz;
    bool is_msix;
    bool has_status;

    mb_dma_map_t rx_vq_dma;
    mb_dma_map_t tx_vq_dma;
    mb_dma_map_t rx_bufs_dma; /* VNET_VQ_SIZE * VNET_SLOT_BYTES */
    mb_dma_map_t tx_bufs_dma; /* VNET_VQ_SIZE * VNET_SLOT_BYTES */

    mb_spinlock_t rx_lock;
    mb_wait_list_t rx_waiters MB_GUARDED_BY(rx_lock);
    uint16_t rx_avail_idx MB_GUARDED_BY(rx_lock);
    uint16_t rx_last_used MB_GUARDED_BY(rx_lock);
    bool rx_pending MB_GUARDED_BY(rx_lock);
    bool stopped MB_GUARDED_BY(rx_lock);

    mb_spinlock_t tx_lock;
    uint16_t tx_avail_idx MB_GUARDED_BY(tx_lock);
    uint16_t tx_last_used MB_GUARDED_BY(tx_lock);
    uint16_t tx_next_slot MB_GUARDED_BY(tx_lock);
    bool tx_stopped MB_GUARDED_BY(tx_lock);

    mb_spinlock_t cb_lock;
    mb_nic_rx_cb_t MB_NULLABLE rx_cb MB_GUARDED_BY(cb_lock);
    mb_nic_detach_cb_t MB_NULLABLE detach_cb MB_GUARDED_BY(cb_lock);
    void *MB_NULLABLE cb_ctx MB_GUARDED_BY(cb_lock);
};

static mb_nic_dev_t *MB_NULLABLE g_primary_nic = nullptr;

static void vnet_notify_queue(mb_nic_dev_t *MB_NONNULL v, uint16_t qidx, uint16_t q_notify_off) {
    uint32_t off = (uint32_t)q_notify_off * v->notify_off_mult;
    mb_live_regs_acquire(&v->notify_cfg);
    mb_reg_write16(&v->notify_cfg, ((mb_reg_wo16_t){ .offset = off }), qidx);
    mb_live_regs_release(&v->notify_cfg);
}

static void vnet_stop(mb_lease_t *MB_NONNULL lease, void *MB_NULLABLE drv_state,
                      enum mb_end_cause cause) {
    (void)lease;
    (void)cause;
    mb_nic_dev_t *v = (mb_nic_dev_t *)drv_state;
    if (v != nullptr) {
        mb_live_regs_acquire(&v->common_cfg);
        mb_reg_write8(&v->common_cfg, ((mb_reg_rw8_t){ .offset = 0x14U }), 0U);
        mb_live_regs_release(&v->common_cfg);
    }
}

static void vnet_fail(mb_lease_t *MB_NONNULL lease, void *MB_NULLABLE drv_state, mb_errno_t err) {
    (void)lease;
    (void)err;
    mb_nic_dev_t *v = (mb_nic_dev_t *)drv_state;
    if (v == nullptr) {
        return;
    }
    mb_spin_lock(&v->tx_lock);
    v->tx_stopped = true;
    mb_spin_unlock(&v->tx_lock);

    mb_spin_lock(&v->rx_lock);
    v->stopped = true;
    v->rx_pending = true;
    mb_wait_wake_all(&v->rx_waiters);
    mb_spin_unlock(&v->rx_lock);

    mb_nic_detach_cb_t dcb = nullptr;
    void *ctx = nullptr;
    mb_spin_lock(&v->cb_lock);
    dcb = v->detach_cb;
    ctx = v->cb_ctx;
    v->rx_cb = nullptr;
    v->detach_cb = nullptr;
    mb_spin_unlock(&v->cb_lock);

    if (dcb != nullptr) {
        dcb(ctx);
    }
}

static void vnet_destroy(void *MB_NULLABLE drv_state) {
    mb_nic_dev_t *v = (mb_nic_dev_t *)drv_state;
    if (v != nullptr) {
        if (g_primary_nic == v) {
            g_primary_nic = nullptr;
        }
        mb_kfree(v, sizeof(mb_nic_dev_t), alignof(mb_nic_dev_t));
    }
}

static const mb_lease_ops_t g_vnet_lease_ops = {
    .name = "virtio-net",
    .stop = vnet_stop,
    .fail_inflight = vnet_fail,
    .destroy = vnet_destroy,
};

static bool vnet_irq_handler(void *MB_NULLABLE ctx) {
    mb_nic_dev_t *v = (mb_nic_dev_t *)ctx;
    if (v == nullptr) {
        return false;
    }
    if (!v->is_msix) {
        mb_live_regs_acquire(&v->isr_cfg);
        uint8_t isr = mb_reg_read8(&v->isr_cfg, ((mb_reg_ro8_t){ .offset = 0U }));
        mb_live_regs_release(&v->isr_cfg);
        if ((isr & 1U) == 0U) {
            return false;
        }
    }
    mb_spin_lock(&v->rx_lock);
    v->rx_pending = true;
    mb_wait_wake_all(&v->rx_waiters);
    mb_spin_unlock(&v->rx_lock);
    return true;
}

static void vnet_post_rx_slot_locked(mb_nic_dev_t *MB_NONNULL v, uint16_t slot)
    MB_REQUIRES(v->rx_lock) {
    vnet_vq_mem_t *vq = (vnet_vq_mem_t *)v->rx_vq_dma.cpu_va;
    if (vq == nullptr) {
        return;
    }
    uint64_t buf_pa = v->rx_bufs_dma.bus_addr.raw + (uint64_t)slot * VNET_SLOT_BYTES;
    atomic_store_explicit(&vq->desc[slot].addr, buf_pa, memory_order_relaxed);
    atomic_store_explicit(&vq->desc[slot].len, (uint32_t)VNET_SLOT_BYTES, memory_order_relaxed);
    atomic_store_explicit(&vq->desc[slot].flags, VNET_DESC_F_WRITE, memory_order_relaxed);
    atomic_store_explicit(&vq->desc[slot].next, 0U, memory_order_relaxed);

    uint16_t aidx = v->rx_avail_idx++;
    atomic_store_explicit(&vq->avail.ring[aidx % v->rx_qsz], slot, memory_order_relaxed);
    atomic_thread_fence(memory_order_seq_cst);
    atomic_store_explicit(&vq->avail.idx, v->rx_avail_idx, memory_order_release);
}

static void vnet_rx_worker(void *MB_NULLABLE arg) {
    mb_nic_dev_t *v = (mb_nic_dev_t *)arg;
    if (v == nullptr) {
        return;
    }
    mb_sleepable_t ctx = {};
    mb_sleepable_acquire(&ctx);

    uint8_t *frame_copy = (uint8_t *)mb_kmalloc(VNET_SLOT_BYTES, 64U);
    if (frame_copy == nullptr) {
        mb_sleepable_release(&ctx);
        return;
    }

    for (;;) {
        if (mb_is_err(mb_lease_enter(v->lease))) {
            break;
        }

        mb_spin_lock(&v->rx_lock);
        while (!v->stopped) {
            vnet_vq_mem_t *vq = (vnet_vq_mem_t *)v->rx_vq_dma.cpu_va;
            uint16_t uidx = (vq != nullptr)
                                ? atomic_load_explicit(&vq->used.idx, memory_order_acquire)
                                : v->rx_last_used;
            if (uidx != v->rx_last_used) {
                break;
            }
            v->rx_pending = false;
            mb_wait_sleep(&v->rx_lock, &v->rx_waiters, 0ULL, &ctx);
        }
        bool stopped = v->stopped;
        if (stopped) {
            mb_spin_unlock(&v->rx_lock);
            mb_lease_leave(v->lease);
            break;
        }

        /* Drain one completed RX buffer, repost its descriptor, then deliver outside locks. */
        vnet_vq_mem_t *vq = (vnet_vq_mem_t *)v->rx_vq_dma.cpu_va;
        uint16_t uidx = atomic_load_explicit(&vq->used.idx, memory_order_acquire);
        size_t flen = 0U;
        bool got_frame = false;
        if (uidx != v->rx_last_used) {
            uint16_t ring_i = v->rx_last_used % v->rx_qsz;
            uint32_t slot = atomic_load_explicit(&vq->used.ring[ring_i].id, memory_order_acquire);
            uint32_t total = atomic_load_explicit(&vq->used.ring[ring_i].len, memory_order_acquire);
            v->rx_last_used++;

            if (slot < v->rx_qsz && total > VNET_HDR_LEN && total <= VNET_SLOT_BYTES) {
                const uint8_t *base = (const uint8_t *)v->rx_bufs_dma.cpu_va +
                                      (size_t)slot * VNET_SLOT_BYTES;
                flen = (size_t)total - VNET_HDR_LEN;
                memcpy(frame_copy, base + VNET_HDR_LEN, flen);
                got_frame = true;
            }
            if (slot < v->rx_qsz) {
                vnet_post_rx_slot_locked(v, (uint16_t)slot);
                atomic_thread_fence(memory_order_seq_cst);
                vnet_notify_queue(v, 0U, v->rx_notify_off);
            }
        }
        mb_spin_unlock(&v->rx_lock);

        if (got_frame) {
            mb_nic_rx_cb_t cb = nullptr;
            void *cb_ctx = nullptr;
            mb_spin_lock(&v->cb_lock);
            cb = v->rx_cb;
            cb_ctx = v->cb_ctx;
            mb_spin_unlock(&v->cb_lock);
            if (cb != nullptr) {
                cb(cb_ctx, frame_copy, flen);
            }
        }

        mb_lease_leave(v->lease);
    }

    mb_kfree(frame_copy, VNET_SLOT_BYTES, 64U);
    mb_sleepable_release(&ctx);
}

static bool find_vnet_cap(const mb_pci_dev_t *MB_NONNULL d, uint8_t cfg_type, uint8_t *out_bar,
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

static mb_errno_t setup_vq(mb_nic_dev_t *MB_NONNULL v, uint16_t qidx, mb_dma_map_t *MB_NONNULL dma,
                           uint16_t *MB_NONNULL out_qsz, uint16_t *MB_NONNULL out_notify_off) {
    mb_errno_t err = mb_dma_alloc_coherent(v->lease, &v->view, 4096U, dma);
    if (mb_is_err(err)) {
        return err;
    }
    mb_live_regs_acquire(&v->common_cfg);
    mb_reg_write16(&v->common_cfg, ((mb_reg_rw16_t){ .offset = 0x16U }), qidx);
    uint16_t dev_qsz = mb_reg_read16(&v->common_cfg, ((mb_reg_ro16_t){ .offset = 0x18U }));
    uint16_t qsz = (dev_qsz < VNET_VQ_SIZE) ? dev_qsz : VNET_VQ_SIZE;
    if (qsz == 0U) {
        mb_live_regs_release(&v->common_cfg);
        return MB_EIO;
    }
    mb_reg_write16(&v->common_cfg, ((mb_reg_rw16_t){ .offset = 0x18U }), qsz);
    mb_reg_write16(&v->common_cfg, ((mb_reg_rw16_t){ .offset = 0x1aU }),
                   v->is_msix ? 0U : 0xffffU);
    uint16_t noff = mb_reg_read16(&v->common_cfg, ((mb_reg_ro16_t){ .offset = 0x1eU }));

    uint64_t desc_pa = dma->bus_addr.raw;
    uint64_t avail_pa = desc_pa + (uint64_t)(sizeof(vnet_desc_t) * VNET_VQ_SIZE);
    uint64_t used_pa = desc_pa + 2048ULL;
    mb_reg_write32(&v->common_cfg, ((mb_reg_rw32_t){ .offset = 0x20U }),
                   (uint32_t)(desc_pa & 0xffffffffULL));
    mb_reg_write32(&v->common_cfg, ((mb_reg_rw32_t){ .offset = 0x24U }), (uint32_t)(desc_pa >> 32));
    mb_reg_write32(&v->common_cfg, ((mb_reg_rw32_t){ .offset = 0x28U }),
                   (uint32_t)(avail_pa & 0xffffffffULL));
    mb_reg_write32(&v->common_cfg, ((mb_reg_rw32_t){ .offset = 0x2cU }),
                   (uint32_t)(avail_pa >> 32));
    mb_reg_write32(&v->common_cfg, ((mb_reg_rw32_t){ .offset = 0x30U }),
                   (uint32_t)(used_pa & 0xffffffffULL));
    mb_reg_write32(&v->common_cfg, ((mb_reg_rw32_t){ .offset = 0x34U }), (uint32_t)(used_pa >> 32));
    mb_reg_write16(&v->common_cfg, ((mb_reg_rw16_t){ .offset = 0x1cU }), 1U);
    mb_live_regs_release(&v->common_cfg);

    *out_qsz = qsz;
    *out_notify_off = noff;
    return MB_OK;
}

mb_errno_t mb_virtio_net_attach(const mb_pci_dev_t *MB_NONNULL d) {
    if (g_primary_nic != nullptr) {
        return MB_OK;
    }
    uint8_t cbar = 0U, nbar = 0U, ibar = 0U, dbar = 0U;
    uint32_t coff = 0U, clen = 0U, noff = 0U, nlen = 0U, nmult = 0U;
    uint32_t ioff = 0U, ilen = 0U, doff = 0U, dlen = 0U;
    if (!find_vnet_cap(d, 1U, &cbar, &coff, &clen, nullptr) ||
        !find_vnet_cap(d, 2U, &nbar, &noff, &nlen, &nmult) ||
        !find_vnet_cap(d, 3U, &ibar, &ioff, &ilen, nullptr) ||
        !find_vnet_cap(d, 4U, &dbar, &doff, &dlen, nullptr)) {
        return MB_ENOENT;
    }

    mb_lease_t *lease = nullptr;
    mb_errno_t err = mb_lease_create("vtnet0", d->bus_lease, &g_vnet_lease_ops, &lease);
    if (mb_is_err(err)) {
        return err;
    }
    mb_nic_dev_t *v = (mb_nic_dev_t *)mb_kmalloc(sizeof(mb_nic_dev_t), alignof(mb_nic_dev_t));
    if (v == nullptr) {
        mb_lease_end(lease, MB_END_FAILED);
        return MB_ENOMEM;
    }
    memset(v, 0, sizeof(*v));
    memcpy(v->name, "vtnet0", 7U);
    v->pci = *d;
    v->lease = lease;
    v->view = mb_memview_coherent64();
    v->notify_off_mult = nmult;
    mb_spin_init_rank(&v->rx_lock, MB_RANK_NET_NIC);
    mb_spin_init_rank(&v->tx_lock, MB_RANK_NET_NIC);
    mb_spin_init_rank(&v->cb_lock, MB_RANK_NET_NIC);
    mb_spin_lock(&v->rx_lock);
    mb_wait_list_init(&v->rx_waiters);
    mb_spin_unlock(&v->rx_lock);

    mb_lease_set_state(lease, v);
    mb_lease_set_bus_isolate(lease, mb_pci_isolate_dev, &v->pci);

    if (mb_is_err(mb_lease_grant_regs(lease, "common", (mb_paddr_t){ d->bar_pa[cbar] + coff },
                                      clen < 64U ? 64U : clen, MB_MEM_DEVICE, &v->common_cfg)) ||
        mb_is_err(mb_lease_grant_regs(lease, "notify", (mb_paddr_t){ d->bar_pa[nbar] + noff },
                                      nlen < 64U ? 64U : nlen, MB_MEM_DEVICE, &v->notify_cfg)) ||
        mb_is_err(mb_lease_grant_regs(lease, "isr", (mb_paddr_t){ d->bar_pa[ibar] + ioff },
                                      ilen < 4U ? 4U : ilen, MB_MEM_DEVICE, &v->isr_cfg)) ||
        mb_is_err(mb_lease_grant_regs(lease, "devcfg", (mb_paddr_t){ d->bar_pa[dbar] + doff },
                                      dlen < 16U ? 16U : dlen, MB_MEM_DEVICE, &v->dev_cfg))) {
        mb_lease_end(lease, MB_END_FAILED);
        return MB_EIO;
    }

    /* Virtio 1.0 reset + feature negotiation (VERSION_1 + MAC + STATUS). */
    mb_live_regs_acquire(&v->common_cfg);
    mb_reg_write8(&v->common_cfg, ((mb_reg_rw8_t){ .offset = 0x14U }), 0U);
    mb_reg_write8(&v->common_cfg, ((mb_reg_rw8_t){ .offset = 0x14U }), 3U); /* ACK | DRIVER */

    mb_reg_write32(&v->common_cfg, ((mb_reg_rw32_t){ .offset = 0x00U }), 0U);
    uint32_t f_lo = mb_reg_read32(&v->common_cfg, ((mb_reg_ro32_t){ .offset = 0x04U }));
    mb_reg_write32(&v->common_cfg, ((mb_reg_rw32_t){ .offset = 0x00U }), 1U);
    uint32_t f_hi = mb_reg_read32(&v->common_cfg, ((mb_reg_ro32_t){ .offset = 0x04U }));

    uint32_t want_lo = f_lo & ((1U << 5) | (1U << 16)); /* MAC | STATUS */
    v->has_status = (want_lo & (1U << 16)) != 0U;
    mb_reg_write32(&v->common_cfg, ((mb_reg_rw32_t){ .offset = 0x08U }), 0U);
    mb_reg_write32(&v->common_cfg, ((mb_reg_rw32_t){ .offset = 0x0cU }), want_lo);
    mb_reg_write32(&v->common_cfg, ((mb_reg_rw32_t){ .offset = 0x08U }), 1U);
    mb_reg_write32(&v->common_cfg, ((mb_reg_rw32_t){ .offset = 0x0cU }), f_hi & 1U);
    mb_reg_write8(&v->common_cfg, ((mb_reg_rw8_t){ .offset = 0x14U }), 11U); /* FEATURES_OK */
    mb_live_regs_release(&v->common_cfg);

    /* Read hardware MAC address from device config BAR. */
    mb_live_regs_acquire(&v->dev_cfg);
    if ((want_lo & (1U << 5)) != 0U) {
        for (size_t i = 0U; i < 6U; i++) {
            v->mac[i] = mb_reg_read8(&v->dev_cfg, ((mb_reg_ro8_t){ .offset = (uint32_t)i }));
        }
    } else {
        uint8_t def[6] = { 0x52U, 0x54U, 0x00U, 0x12U, 0x34U, 0x56U };
        memcpy(v->mac, def, 6U);
    }
    mb_live_regs_release(&v->dev_cfg);

    if (mb_is_err(mb_pci_setup_irq(&v->pci, lease, "vtnet0", vnet_irq_handler, v, &v->is_msix)) ||
        mb_is_err(setup_vq(v, 0U, &v->rx_vq_dma, &v->rx_qsz, &v->rx_notify_off)) ||
        mb_is_err(setup_vq(v, 1U, &v->tx_vq_dma, &v->tx_qsz, &v->tx_notify_off)) ||
        mb_is_err(mb_dma_alloc_coherent(lease, &v->view, (size_t)VNET_VQ_SIZE * VNET_SLOT_BYTES,
                                        &v->rx_bufs_dma)) ||
        mb_is_err(mb_dma_alloc_coherent(lease, &v->view, (size_t)VNET_VQ_SIZE * VNET_SLOT_BYTES,
                                        &v->tx_bufs_dma))) {
        mb_lease_end(lease, MB_END_FAILED);
        return MB_EIO;
    }

    /* Mark device DRIVER_OK. */
    mb_live_regs_acquire(&v->common_cfg);
    mb_reg_write8(&v->common_cfg, ((mb_reg_rw8_t){ .offset = 0x14U }), 15U);
    mb_live_regs_release(&v->common_cfg);

    /* Pre-populate all RX ring slots and kick queue 0. */
    mb_spin_lock(&v->rx_lock);
    for (uint16_t s = 0U; s < v->rx_qsz; s++) {
        vnet_post_rx_slot_locked(v, s);
    }
    atomic_thread_fence(memory_order_seq_cst);
    mb_spin_unlock(&v->rx_lock);
    vnet_notify_queue(v, 0U, v->rx_notify_off);

    mb_lease_mark_live(lease);
    g_primary_nic = v;

    (void)mb_thread_spawn("vtnet0-rx", vnet_rx_worker, v, MB_PRIO_NORMAL, MB_CPU_NONE, nullptr);

    mb_logf("  virtio-net: vtnet0 mac=%02x:%02x:%02x:%02x:%02x:%02x (%s)\n", v->mac[0], v->mac[1],
            v->mac[2], v->mac[3], v->mac[4], v->mac[5], v->is_msix ? "MSI-X" : "INTx");
    return MB_OK;
}

mb_nic_dev_t *MB_NULLABLE mb_nic_primary(void) {
    return g_primary_nic;
}

const char *MB_NONNULL mb_nic_name(const mb_nic_dev_t *MB_NONNULL nic) {
    return nic->name;
}

void mb_nic_get_mac(const mb_nic_dev_t *MB_NONNULL nic, uint8_t out_mac[MB_NONNULL static 6]) {
    memcpy(out_mac, nic->mac, 6U);
}

bool mb_nic_link_up(const mb_nic_dev_t *MB_NONNULL nic) {
    if (nic->lease->state != MB_LEASE_LIVE) {
        return false;
    }
    if (!nic->has_status) {
        return true;
    }
    mb_live_regs_acquire(&nic->dev_cfg);
    uint16_t st = mb_reg_read16(&nic->dev_cfg, ((mb_reg_ro16_t){ .offset = 6U }));
    mb_live_regs_release(&nic->dev_cfg);
    return (st & 1U) != 0U;
}

mb_lease_t *MB_NONNULL mb_nic_lease(mb_nic_dev_t *MB_NONNULL nic) {
    return nic->lease;
}

void mb_nic_set_callbacks(mb_nic_dev_t *MB_NONNULL nic, mb_nic_rx_cb_t MB_NULLABLE rx_cb,
                          mb_nic_detach_cb_t MB_NULLABLE detach_cb, void *MB_NULLABLE ctx) {
    mb_spin_lock(&nic->cb_lock);
    nic->rx_cb = rx_cb;
    nic->detach_cb = detach_cb;
    nic->cb_ctx = ctx;
    mb_spin_unlock(&nic->cb_lock);
}

mb_errno_t mb_nic_tx_raw(mb_nic_dev_t *MB_NONNULL nic, const uint8_t *MB_NONNULL frame,
                         size_t len) {
    if (len == 0U || len + VNET_HDR_LEN > VNET_SLOT_BYTES) {
        return MB_EMSGSIZE;
    }
    mb_errno_t err = mb_lease_enter(nic->lease);
    if (mb_is_err(err)) {
        return err;
    }

    mb_spin_lock(&nic->tx_lock);
    if (nic->tx_stopped) {
        mb_spin_unlock(&nic->tx_lock);
        mb_lease_leave(nic->lease);
        return MB_ENXIO;
    }
    vnet_vq_mem_t *vq = (vnet_vq_mem_t *)nic->tx_vq_dma.cpu_va;
    if (vq == nullptr) {
        mb_spin_unlock(&nic->tx_lock);
        mb_lease_leave(nic->lease);
        return MB_EIO;
    }

    /* Reclaim any completed TX descriptors. */
    uint16_t uidx = atomic_load_explicit(&vq->used.idx, memory_order_acquire);
    nic->tx_last_used = uidx;

    uint16_t inflight = (uint16_t)(nic->tx_avail_idx - nic->tx_last_used);
    if (inflight >= nic->tx_qsz - 1U) {
        /* Brief spin-wait for TX ring space (QEMU completes TX nearly instantaneously). */
        for (uint32_t spins = 0U; spins < 50000U; spins++) {
            uidx = atomic_load_explicit(&vq->used.idx, memory_order_acquire);
            nic->tx_last_used = uidx;
            if ((uint16_t)(nic->tx_avail_idx - nic->tx_last_used) < nic->tx_qsz - 1U) {
                break;
            }
            mb_platform_cpu_relax();
        }
        if ((uint16_t)(nic->tx_avail_idx - nic->tx_last_used) >= nic->tx_qsz - 1U) {
            mb_spin_unlock(&nic->tx_lock);
            mb_lease_leave(nic->lease);
            return MB_ENOBUFS;
        }
    }

    uint16_t slot = nic->tx_next_slot;
    nic->tx_next_slot = (uint16_t)((nic->tx_next_slot + 1U) % nic->tx_qsz);

    uint8_t *dst = (uint8_t *)nic->tx_bufs_dma.cpu_va + (size_t)slot * VNET_SLOT_BYTES;
    memset(dst, 0, VNET_HDR_LEN);
    memcpy(dst + VNET_HDR_LEN, frame, len);

    uint64_t buf_pa = nic->tx_bufs_dma.bus_addr.raw + (uint64_t)slot * VNET_SLOT_BYTES;
    atomic_store_explicit(&vq->desc[slot].addr, buf_pa, memory_order_relaxed);
    atomic_store_explicit(&vq->desc[slot].len, (uint32_t)(VNET_HDR_LEN + len),
                          memory_order_relaxed);
    atomic_store_explicit(&vq->desc[slot].flags, 0U, memory_order_relaxed);
    atomic_store_explicit(&vq->desc[slot].next, 0U, memory_order_relaxed);

    uint16_t aidx = nic->tx_avail_idx++;
    atomic_store_explicit(&vq->avail.ring[aidx % nic->tx_qsz], slot, memory_order_relaxed);
    atomic_thread_fence(memory_order_seq_cst);
    atomic_store_explicit(&vq->avail.idx, nic->tx_avail_idx, memory_order_release);
    atomic_thread_fence(memory_order_seq_cst);
    vnet_notify_queue(nic, 1U, nic->tx_notify_off);
    mb_spin_unlock(&nic->tx_lock);

    mb_lease_leave(nic->lease);
    return MB_OK;
}

mb_errno_t mb_nic_force_unbind(mb_nic_dev_t *MB_NONNULL nic, uint32_t *MB_NULLABLE out_ledger_rem) {
    mb_lease_t *lease = nic->lease;
    mb_lease_end(lease, MB_END_ASKED);
    if (out_ledger_rem != nullptr) {
        *out_ledger_rem = mb_lease_ledger_count(lease);
    }
    return MB_OK;
}
