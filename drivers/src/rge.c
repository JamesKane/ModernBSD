/* SPDX-License-Identifier: BSD-2-Clause */
/* Copyright (c) 2026, James R Kane */
/*
 * Layer 4 Zero-Raw Realtek PCIe 2.5GbE/5GbE Driver (RTL8125 0x10ec:0x8125 &
 * RTL8126 0x10ec:0x8126 -> rge0..rgeN) for Orange Pi 6 Plus & X870E metal.
 * Operates strictly inside L3 leases and IOMMU-backed DMA views.
 * Zero raw-boundary lines.
 */

#include <arch/platform.h>
#include <core/dma.h>
#include <core/exec.h>
#include <core/lease.h>
#include <core/mem.h>
#include <drivers/net.h>
#include <drivers/pci.h>
#include <lib/m11_dev.h>
#include <mb/log.h>
#include <mb/mem.h>
#include <mb/mmio.h>
#include <stdatomic.h>

constexpr uint16_t RGE_RING_SIZE = 64U;
constexpr size_t RGE_SLOT_BYTES = 2048U;

constexpr uint32_t RGE_IDR0 = 0x0000U;
constexpr uint32_t RGE_IDR4 = 0x0004U;
constexpr uint32_t RGE_TNPDS_LO = 0x0020U;
constexpr uint32_t RGE_TNPDS_HI = 0x0024U;
constexpr uint32_t RGE_CMD = 0x0037U;
constexpr uint32_t RGE_TPPOLL = 0x0090U;
constexpr uint32_t RGE_TXCFG = 0x0040U;
constexpr uint32_t RGE_RXCFG = 0x0044U;
constexpr uint32_t RGE_PHYSTAT = 0x006cU;
constexpr uint32_t RGE_IMR0 = 0x0038U;
constexpr uint32_t RGE_ISR0 = 0x003cU;
constexpr uint32_t RGE_RDSAR_LO = 0x00e4U;
constexpr uint32_t RGE_RDSAR_HI = 0x00e8U;
constexpr uint32_t RGE_RMS = 0x00daU;
constexpr uint32_t RGE_BACKUP_MAC0 = 0x19e0U;
constexpr uint32_t RGE_EXT_CHIP_ID = 0x60b0U;

constexpr uint32_t RGE_DESC_OWN = 0x80000000U;
constexpr uint32_t RGE_DESC_EOR = 0x40000000U;
constexpr uint32_t RGE_DESC_FS = 0x20000000U;
constexpr uint32_t RGE_DESC_LS = 0x10000000U;

typedef struct {
    atomic_uint_least32_t cmdstat;
    uint32_t vlan;
    uint64_t addr;
} rge_desc_t;

static_assert(sizeof(rge_desc_t) == 16U);

typedef struct {
    mb_nic_dev_t nic;
    mb_pci_dev_t pci;
    mb_lease_t *MB_NONNULL lease;
    mb_memview_t view;
    mb_live_regs_t regs;
    bool is_msix;

    mb_dma_map_t rx_ring_dma;
    mb_dma_map_t tx_ring_dma;
    mb_dma_map_t rx_bufs_dma;
    mb_dma_map_t tx_bufs_dma;

    mb_spinlock_t rx_lock;
    mb_wait_list_t rx_waiters MB_GUARDED_BY(rx_lock);
    uint16_t rx_cur MB_GUARDED_BY(rx_lock);
    bool stopped MB_GUARDED_BY(rx_lock);

    mb_spinlock_t tx_lock;
    uint16_t tx_cur MB_GUARDED_BY(tx_lock);
    bool tx_stopped MB_GUARDED_BY(tx_lock);

    mb_spinlock_t cb_lock;
    mb_nic_rx_cb_t MB_NULLABLE rx_cb MB_GUARDED_BY(cb_lock);
    mb_nic_detach_cb_t MB_NULLABLE detach_cb MB_GUARDED_BY(cb_lock);
    void *MB_NULLABLE cb_ctx MB_GUARDED_BY(cb_lock);
} rge_dev_t;

static uint32_t g_rge_unit = 0U;

static inline uint8_t rge_r8(const rge_dev_t *MB_NONNULL r, uint32_t off) {
    mb_live_regs_acquire(&r->regs);
    uint8_t v = mb_reg_read8(&r->regs, ((mb_reg_ro8_t){ .offset = off }));
    mb_live_regs_release(&r->regs);
    return v;
}

static inline uint32_t rge_r32(const rge_dev_t *MB_NONNULL r, uint32_t off) {
    mb_live_regs_acquire(&r->regs);
    uint32_t v = mb_reg_read32(&r->regs, ((mb_reg_ro32_t){ .offset = off }));
    mb_live_regs_release(&r->regs);
    return v;
}

static inline void rge_w8(const rge_dev_t *MB_NONNULL r, uint32_t off, uint8_t val) {
    mb_live_regs_acquire(&r->regs);
    mb_reg_write8(&r->regs, ((mb_reg_rw8_t){ .offset = off }), val);
    mb_live_regs_release(&r->regs);
}

static inline void rge_w16(const rge_dev_t *MB_NONNULL r, uint32_t off, uint16_t val) {
    mb_live_regs_acquire(&r->regs);
    mb_reg_write16(&r->regs, ((mb_reg_rw16_t){ .offset = off }), val);
    mb_live_regs_release(&r->regs);
}

static inline void rge_w32(const rge_dev_t *MB_NONNULL r, uint32_t off, uint32_t val) {
    mb_live_regs_acquire(&r->regs);
    mb_reg_write32(&r->regs, ((mb_reg_rw32_t){ .offset = off }), val);
    mb_live_regs_release(&r->regs);
}

static void rge_stop(mb_lease_t *MB_NONNULL lease, void *MB_NULLABLE drv_state,
                     enum mb_end_cause cause) {
    (void)lease;
    (void)cause;
    rge_dev_t *r = (rge_dev_t *)drv_state;
    if (r != nullptr) {
        rge_w32(r, RGE_IMR0, 0U);
        rge_w8(r, RGE_CMD, 0U);
    }
}

static void rge_fail(mb_lease_t *MB_NONNULL lease, void *MB_NULLABLE drv_state, mb_errno_t err) {
    (void)lease;
    (void)err;
    rge_dev_t *r = (rge_dev_t *)drv_state;
    if (r == nullptr) {
        return;
    }
    mb_nic_unregister(&r->nic);
    mb_spin_lock(&r->tx_lock);
    r->tx_stopped = true;
    mb_spin_unlock(&r->tx_lock);
    mb_spin_lock(&r->rx_lock);
    r->stopped = true;
    mb_wait_wake_all(&r->rx_waiters);
    mb_spin_unlock(&r->rx_lock);

    mb_nic_detach_cb_t dcb = nullptr;
    void *ctx = nullptr;
    mb_spin_lock(&r->cb_lock);
    dcb = r->detach_cb;
    ctx = r->cb_ctx;
    r->rx_cb = nullptr;
    r->detach_cb = nullptr;
    mb_spin_unlock(&r->cb_lock);
    if (dcb != nullptr) {
        dcb(ctx);
    }
}

static void rge_destroy(void *MB_NULLABLE drv_state) {
    rge_dev_t *r = (rge_dev_t *)drv_state;
    if (r != nullptr) {
        mb_nic_unregister(&r->nic);
        mb_kfree(r, sizeof(rge_dev_t), alignof(rge_dev_t));
    }
}

static const mb_lease_ops_t g_rge_lease_ops = {
    .name = "rge",
    .stop = rge_stop,
    .fail_inflight = rge_fail,
    .destroy = rge_destroy,
};

static bool rge_irq_handler(void *MB_NULLABLE ctx) {
    rge_dev_t *r = (rge_dev_t *)ctx;
    if (r == nullptr) {
        return false;
    }
    uint32_t isr = rge_r32(r, RGE_ISR0);
    if (isr == 0U && !r->is_msix) {
        return false;
    }
    rge_w32(r, RGE_ISR0, isr);
    mb_spin_lock(&r->rx_lock);
    mb_wait_wake_all(&r->rx_waiters);
    mb_spin_unlock(&r->rx_lock);
    return true;
}

static void rge_rx_worker(void *MB_NULLABLE arg) {
    rge_dev_t *r = (rge_dev_t *)arg;
    if (r == nullptr) {
        return;
    }
    mb_sleepable_t ctx = {};
    mb_sleepable_acquire(&ctx);
    uint8_t *frame_copy = (uint8_t *)mb_kmalloc(RGE_SLOT_BYTES, 64U);
    if (frame_copy == nullptr) {
        mb_sleepable_release(&ctx);
        return;
    }
    uint64_t poll_step = arch_ticks_freq() / 100ULL;
    if (poll_step == 0ULL) {
        poll_step = 1000ULL;
    }

    for (;;) {
        if (mb_is_err(mb_lease_enter(r->lease))) {
            break;
        }
        mb_spin_lock(&r->rx_lock);
        while (!r->stopped) {
            rge_desc_t *rxd = (rge_desc_t *)r->rx_ring_dma.cpu_va;
            uint32_t cs_peek = atomic_load_explicit(&rxd[r->rx_cur].cmdstat, memory_order_acquire);
            if ((cs_peek & RGE_DESC_OWN) == 0U) {
                break;
            }
            mb_wait_sleep(&r->rx_lock, &r->rx_waiters, arch_ticks_now() + poll_step, &ctx);
        }
        if (r->stopped) {
            mb_spin_unlock(&r->rx_lock);
            mb_lease_leave(r->lease);
            break;
        }

        rge_desc_t *rxd = (rge_desc_t *)r->rx_ring_dma.cpu_va;
        uint16_t slot = r->rx_cur;
        uint32_t cs = atomic_load_explicit(&rxd[slot].cmdstat, memory_order_acquire);
        bool got = false;
        size_t flen = 0U;
        if ((cs & RGE_DESC_OWN) == 0U) {
            size_t len = (size_t)(cs & 0x3fffU);
            if (len > 4U && len <= RGE_SLOT_BYTES) {
                len -= 4U; /* strip Ethernet FCS */
                const uint8_t *src = (const uint8_t *)r->rx_bufs_dma.cpu_va +
                                     (size_t)slot * RGE_SLOT_BYTES;
                memcpy(frame_copy, src, len);
                flen = len;
                got = true;
            }
            uint32_t flags = RGE_DESC_OWN | (uint32_t)RGE_SLOT_BYTES |
                             ((slot + 1U == RGE_RING_SIZE) ? RGE_DESC_EOR : 0U);
            rxd[slot].vlan = 0U;
            rxd[slot].addr = r->rx_bufs_dma.bus_addr.raw + (uint64_t)slot * RGE_SLOT_BYTES;
            atomic_store_explicit(&rxd[slot].cmdstat, flags, memory_order_release);
            r->rx_cur = (uint16_t)((slot + 1U) % RGE_RING_SIZE);
        }
        mb_spin_unlock(&r->rx_lock);

        if (got) {
            mb_nic_rx_cb_t cb = nullptr;
            void *cb_ctx = nullptr;
            mb_spin_lock(&r->cb_lock);
            cb = r->rx_cb;
            cb_ctx = r->cb_ctx;
            mb_spin_unlock(&r->cb_lock);
            if (cb != nullptr) {
                cb(cb_ctx, frame_copy, flen);
            }
        }
        mb_lease_leave(r->lease);
    }

    mb_kfree(frame_copy, RGE_SLOT_BYTES, 64U);
    mb_sleepable_release(&ctx);
}

static bool rge_link_up(const mb_nic_dev_t *MB_NONNULL nic) {
    const rge_dev_t *r = (const rge_dev_t *)nic->priv;
    if (r == nullptr) {
        return false;
    }
    return (rge_r8(r, RGE_PHYSTAT) & (1U << 1)) != 0U;
}

static void rge_set_callbacks(mb_nic_dev_t *MB_NONNULL nic, mb_nic_rx_cb_t MB_NULLABLE rx_cb,
                              mb_nic_detach_cb_t MB_NULLABLE detach_cb, void *MB_NULLABLE ctx) {
    rge_dev_t *r = (rge_dev_t *)nic->priv;
    if (r == nullptr) {
        return;
    }
    mb_spin_lock(&r->cb_lock);
    r->rx_cb = rx_cb;
    r->detach_cb = detach_cb;
    r->cb_ctx = ctx;
    mb_spin_unlock(&r->cb_lock);
}

static mb_errno_t rge_tx_raw(mb_nic_dev_t *MB_NONNULL nic, const uint8_t *MB_NONNULL frame,
                             size_t len) {
    rge_dev_t *r = (rge_dev_t *)nic->priv;
    if (r == nullptr) {
        return MB_ENXIO;
    }
    if (len == 0U || len > RGE_SLOT_BYTES) {
        return MB_EMSGSIZE;
    }
    mb_errno_t err = mb_lease_enter(r->lease);
    if (mb_is_err(err)) {
        return err;
    }

    mb_spin_lock(&r->tx_lock);
    if (r->tx_stopped) {
        mb_spin_unlock(&r->tx_lock);
        mb_lease_leave(r->lease);
        return MB_ENXIO;
    }
    rge_desc_t *txd = (rge_desc_t *)r->tx_ring_dma.cpu_va;
    uint16_t slot = r->tx_cur;
    if ((atomic_load_explicit(&txd[slot].cmdstat, memory_order_acquire) & RGE_DESC_OWN) != 0U) {
        mb_spin_unlock(&r->tx_lock);
        mb_lease_leave(r->lease);
        return MB_ENOBUFS;
    }
    uint8_t *dst = (uint8_t *)r->tx_bufs_dma.cpu_va + (size_t)slot * RGE_SLOT_BYTES;
    memcpy(dst, frame, len);
    txd[slot].addr = r->tx_bufs_dma.bus_addr.raw + (uint64_t)slot * RGE_SLOT_BYTES;
    txd[slot].vlan = 0U;
    atomic_store_explicit(&txd[slot].cmdstat,
                          RGE_DESC_OWN | RGE_DESC_FS | RGE_DESC_LS | (uint32_t)len |
                              ((slot + 1U == RGE_RING_SIZE) ? RGE_DESC_EOR : 0U),
                          memory_order_release);
    r->tx_cur = (uint16_t)((slot + 1U) % RGE_RING_SIZE);
    rge_w16(r, RGE_TPPOLL, 0x0001U);
    mb_spin_unlock(&r->tx_lock);

    mb_lease_leave(r->lease);
    return MB_OK;
}

static const mb_nic_ops_t g_rge_nic_ops = {
    .tx_raw = rge_tx_raw,
    .link_up = rge_link_up,
    .set_callbacks = rge_set_callbacks,
};

mb_errno_t mb_rge_attach(const mb_pci_dev_t *MB_NONNULL d) {
    /* RTL8125/8126 exposes primary MMIO registers in BAR2 (or BAR0 fallback). */
    uint8_t bar = (!d->bar_is_io[2] && d->bar_pa[2] != 0ULL) ? 2U : 0U;
    if (d->bar_is_io[bar] || d->bar_pa[bar] == 0ULL) {
        return MB_ENOENT;
    }

    char ifname[16];
    bool is_re = (d->device_id == 0x8168U);
    mb_snprintf(ifname, sizeof(ifname), "%s%u", is_re ? "re" : "rge", (unsigned int)(g_rge_unit++));

    mb_lease_t *lease = nullptr;
    mb_errno_t err = mb_lease_create(ifname, d->bus_lease, &g_rge_lease_ops, &lease);
    if (mb_is_err(err)) {
        return err;
    }
    rge_dev_t *r = (rge_dev_t *)mb_kmalloc(sizeof(rge_dev_t), alignof(rge_dev_t));
    if (r == nullptr) {
        mb_lease_end(lease, MB_END_FAILED);
        return MB_ENOMEM;
    }
    memset(r, 0, sizeof(*r));
    memcpy(r->nic.name, ifname, sizeof(r->nic.name));
    mb_snprintf(r->nic.desc, sizeof(r->nic.desc),
                (d->device_id == 0x8126U)
                    ? "Realtek RTL8126 5GbE PCIe Controller"
                    : (is_re ? "Realtek RTL8111/8168 GbE PCIe Controller"
                             : "Realtek RTL8125 2.5GbE PCIe Controller"));
    r->nic.lease = lease;
    r->nic.ops = &g_rge_nic_ops;
    r->nic.priv = r;
    r->pci = *d;
    r->lease = lease;
    r->view = mb_memview_for_pci(d->bus, d->dev, d->func);
    mb_spin_init_rank(&r->rx_lock, MB_RANK_NET_NIC);
    mb_spin_init_rank(&r->tx_lock, MB_RANK_NET_NIC);
    mb_spin_init_rank(&r->cb_lock, MB_RANK_NET_NIC);
    mb_spin_lock(&r->rx_lock);
    mb_wait_list_init(&r->rx_waiters);
    mb_spin_unlock(&r->rx_lock);

    mb_lease_set_state(lease, r);
    mb_lease_set_bus_isolate(lease, mb_pci_isolate_dev, &r->pci);

    size_t bar_sz = (d->bar_size[bar] >= 65536ULL) ? 65536U : 16384U;
    if (mb_is_err(mb_lease_grant_regs(lease, "rge-mmio", (mb_paddr_t){ d->bar_pa[bar] }, bar_sz,
                                      MB_MEM_DEVICE, &r->regs))) {
        mb_lease_end(lease, MB_END_FAILED);
        return MB_EIO;
    }

    rge_w32(r, RGE_IMR0, 0U);
    rge_w8(r, RGE_CMD, 0x10U /* RST */);
    for (uint32_t i = 0U; i < 100000U; i++) {
        if ((rge_r8(r, RGE_CMD) & 0x10U) == 0U) {
            break;
        }
        mb_platform_cpu_relax();
    }

    uint32_t txcfg = rge_r32(r, RGE_TXCFG);
    uint32_t ext_id = (bar_sz >= 0x7000U && ((txcfg >> 20) & 0x7cfU) == 0x7c8U)
                          ? rge_r32(r, RGE_EXT_CHIP_ID)
                          : 0xffffffffU;
    enum mb_rge_chip chip = mb_rge_decode_xid(d->device_id, txcfg, ext_id);
    mb_snprintf(r->nic.desc, sizeof(r->nic.desc), "%s PCIe Controller", mb_rge_chip_name(chip));

    /* Prefer 8125-family backup factory MAC at 0x19E0-0x19E5 when valid, else IDR0/IDR4. */
    bool mac_valid = false;
    if (!is_re && bar_sz >= 0x2000U) {
        uint8_t bmac[6] = {};
        for (uint32_t i = 0U; i < 6U; i++) {
            bmac[i] = rge_r8(r, RGE_BACKUP_MAC0 + i);
        }
        bool all_zero = (bmac[0] | bmac[1] | bmac[2] | bmac[3] | bmac[4] | bmac[5]) == 0U;
        bool all_ff = (bmac[0] & bmac[1] & bmac[2] & bmac[3] & bmac[4] & bmac[5]) == 0xffU;
        if (!all_zero && !all_ff && (bmac[0] & 1U) == 0U) {
            memcpy(r->nic.mac, bmac, 6U);
            mac_valid = true;
        }
    }
    if (!mac_valid) {
        uint32_t idr0 = rge_r32(r, RGE_IDR0);
        uint32_t idr4 = rge_r32(r, RGE_IDR4);
        r->nic.mac[0] = (uint8_t)(idr0 & 0xffU);
        r->nic.mac[1] = (uint8_t)((idr0 >> 8) & 0xffU);
        r->nic.mac[2] = (uint8_t)((idr0 >> 16) & 0xffU);
        r->nic.mac[3] = (uint8_t)((idr0 >> 24) & 0xffU);
        r->nic.mac[4] = (uint8_t)(idr4 & 0xffU);
        r->nic.mac[5] = (uint8_t)((idr4 >> 8) & 0xffU);
    }

    if (mb_is_err(mb_dma_alloc_coherent(lease, &r->view, 4096U, &r->rx_ring_dma)) ||
        mb_is_err(mb_dma_alloc_coherent(lease, &r->view, 4096U, &r->tx_ring_dma)) ||
        mb_is_err(mb_dma_alloc_coherent(lease, &r->view, (size_t)RGE_RING_SIZE * RGE_SLOT_BYTES,
                                        &r->rx_bufs_dma)) ||
        mb_is_err(mb_dma_alloc_coherent(lease, &r->view, (size_t)RGE_RING_SIZE * RGE_SLOT_BYTES,
                                        &r->tx_bufs_dma)) ||
        mb_is_err(mb_pci_setup_irq(&r->pci, lease, ifname, rge_irq_handler, r, &r->is_msix))) {
        mb_lease_end(lease, MB_END_FAILED);
        return MB_EIO;
    }

    rge_desc_t *rxd = (rge_desc_t *)r->rx_ring_dma.cpu_va;
    for (uint16_t i = 0U; i < RGE_RING_SIZE; i++) {
        rxd[i].addr = r->rx_bufs_dma.bus_addr.raw + (uint64_t)i * RGE_SLOT_BYTES;
        atomic_init(&rxd[i].cmdstat, RGE_DESC_OWN | (uint32_t)RGE_SLOT_BYTES |
                                         ((i + 1U == RGE_RING_SIZE) ? RGE_DESC_EOR : 0U));
    }
    atomic_thread_fence(memory_order_seq_cst);

    rge_w32(r, RGE_TNPDS_LO, (uint32_t)(r->tx_ring_dma.bus_addr.raw & 0xffffffffULL));
    rge_w32(r, RGE_TNPDS_HI, (uint32_t)(r->tx_ring_dma.bus_addr.raw >> 32));
    rge_w32(r, RGE_RDSAR_LO, (uint32_t)(r->rx_ring_dma.bus_addr.raw & 0xffffffffULL));
    rge_w32(r, RGE_RDSAR_HI, (uint32_t)(r->rx_ring_dma.bus_addr.raw >> 32));
    rge_w16(r, RGE_RMS, (uint16_t)RGE_SLOT_BYTES);
    rge_w32(r, RGE_TXCFG, 0x03000700U);
    rge_w32(r, RGE_RXCFG, 0x0000e70eU); /* AB | AM | APM | max DMA burst */
    rge_w8(r, RGE_CMD, 0x0cU /* RE | TE */);
    rge_w32(r, RGE_IMR0, 0x00000005U /* ROK | TOK */);

    mb_lease_mark_live(lease);
    mb_nic_register(&r->nic);

    char tname[20];
    mb_snprintf(tname, sizeof(tname), "%s-rx", ifname);
    (void)mb_thread_spawn(tname, rge_rx_worker, r, MB_PRIO_NORMAL, MB_CPU_NONE, nullptr);

    mb_logf("  realtek-nic: %s mac=%02x:%02x:%02x:%02x:%02x:%02x (%s%s)\n", ifname, r->nic.mac[0],
            r->nic.mac[1], r->nic.mac[2], r->nic.mac[3], r->nic.mac[4], r->nic.mac[5],
            r->is_msix ? "MSI-X" : "INTx", r->view.has_iommu ? ", IOMMU" : "");
    return MB_OK;
}
