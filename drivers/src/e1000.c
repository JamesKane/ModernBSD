/* SPDX-License-Identifier: BSD-2-Clause */
/* Copyright (c) 2026, James R Kane */
/*
 * Layer 4 Zero-Raw Intel PCIe Ethernet Driver:
 *   - e1000e (82574L 0x10d3, 82540EM/82545EM 0x100e/0x100f) -> em<n>
 *   - igb    (82576 0x10c9, I210 0x1533)                     -> igb<n>
 *   - igc    (I225/I226 0x15f2/0x15f3/0x125b/0x125c)         -> igc<n>
 * Operates strictly inside L3 leases and IOMMU-backed coherent DMA rings with
 * a dedicated RX worker thread. Zero raw-boundary lines.
 */

#include <arch/platform.h>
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

constexpr uint16_t E1K_RING_SIZE = 64U;
constexpr size_t E1K_SLOT_BYTES = 2048U;

/* Common Intel MAC registers. */
constexpr uint32_t E1K_CTRL = 0x0000U;
constexpr uint32_t E1K_STATUS = 0x0008U;
constexpr uint32_t E1K_EERD = 0x0014U;
constexpr uint32_t E1K_ICR = 0x00c0U;
constexpr uint32_t E1K_IMS = 0x00d0U;
constexpr uint32_t E1K_IMC = 0x00d8U;
constexpr uint32_t E1K_EIAC = 0x00dcU;
constexpr uint32_t E1K_IVAR = 0x00e4U;
constexpr uint32_t E1K_RCTL = 0x0100U;
constexpr uint32_t E1K_TCTL = 0x0400U;
constexpr uint32_t E1K_TIPG = 0x0410U;
constexpr uint32_t E1K_MTA = 0x5200U;
constexpr uint32_t E1K_RAL0 = 0x5400U;
constexpr uint32_t E1K_RAH0 = 0x5404U;

/* igb/igc extended IRQ registers. */
constexpr uint32_t IGB_EIMS = 0x1524U;
constexpr uint32_t IGB_EIMC = 0x1528U;
constexpr uint32_t IGB_IVAR0 = 0x1700U;

typedef struct {
    uint64_t addr;
    uint16_t length;
    uint16_t csum;
    atomic_uint_least8_t status;
    uint8_t errors;
    uint16_t special;
} e1k_rxd_t;

static_assert(sizeof(e1k_rxd_t) == 16U);

typedef struct {
    uint64_t addr;
    uint16_t length;
    uint8_t cso;
    uint8_t cmd;
    atomic_uint_least8_t status;
    uint8_t css;
    uint16_t special;
} e1k_txd_t;

static_assert(sizeof(e1k_txd_t) == 16U);

typedef struct {
    mb_nic_dev_t nic;
    mb_pci_dev_t pci;
    mb_lease_t *MB_NONNULL lease;
    mb_memview_t view;
    mb_live_regs_t regs;
    uint32_t rxq_base;
    uint32_t txq_base;
    bool is_igb;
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
    uint16_t tx_tail MB_GUARDED_BY(tx_lock);
    bool tx_stopped MB_GUARDED_BY(tx_lock);

    mb_spinlock_t cb_lock;
    mb_nic_rx_cb_t MB_NULLABLE rx_cb MB_GUARDED_BY(cb_lock);
    mb_nic_detach_cb_t MB_NULLABLE detach_cb MB_GUARDED_BY(cb_lock);
    void *MB_NULLABLE cb_ctx MB_GUARDED_BY(cb_lock);
} e1k_dev_t;

static uint32_t g_em_unit = 0U;
static uint32_t g_igb_unit = 0U;
static uint32_t g_igc_unit = 0U;

static inline uint32_t e1k_r32(const e1k_dev_t *MB_NONNULL e, uint32_t off) {
    mb_live_regs_acquire(&e->regs);
    uint32_t v = mb_reg_read32(&e->regs, ((mb_reg_ro32_t){ .offset = off }));
    mb_live_regs_release(&e->regs);
    return v;
}

static inline void e1k_w32(const e1k_dev_t *MB_NONNULL e, uint32_t off, uint32_t val) {
    mb_live_regs_acquire(&e->regs);
    mb_reg_write32(&e->regs, ((mb_reg_rw32_t){ .offset = off }), val);
    mb_live_regs_release(&e->regs);
}

static void e1k_stop(mb_lease_t *MB_NONNULL lease, void *MB_NULLABLE drv_state,
                     enum mb_end_cause cause) {
    (void)lease;
    (void)cause;
    e1k_dev_t *e = (e1k_dev_t *)drv_state;
    if (e != nullptr) {
        e1k_w32(e, E1K_IMC, 0xffffffffU);
        e1k_w32(e, E1K_RCTL, 0U);
        e1k_w32(e, E1K_TCTL, 0U);
    }
}

static void e1k_fail(mb_lease_t *MB_NONNULL lease, void *MB_NULLABLE drv_state, mb_errno_t err) {
    (void)lease;
    (void)err;
    e1k_dev_t *e = (e1k_dev_t *)drv_state;
    if (e == nullptr) {
        return;
    }
    mb_nic_unregister(&e->nic);

    mb_spin_lock(&e->tx_lock);
    e->tx_stopped = true;
    mb_spin_unlock(&e->tx_lock);

    mb_spin_lock(&e->rx_lock);
    e->stopped = true;
    mb_wait_wake_all(&e->rx_waiters);
    mb_spin_unlock(&e->rx_lock);

    mb_nic_detach_cb_t dcb = nullptr;
    void *ctx = nullptr;
    mb_spin_lock(&e->cb_lock);
    dcb = e->detach_cb;
    ctx = e->cb_ctx;
    e->rx_cb = nullptr;
    e->detach_cb = nullptr;
    mb_spin_unlock(&e->cb_lock);

    if (dcb != nullptr) {
        dcb(ctx);
    }
}

static void e1k_destroy(void *MB_NULLABLE drv_state) {
    e1k_dev_t *e = (e1k_dev_t *)drv_state;
    if (e != nullptr) {
        mb_nic_unregister(&e->nic);
        mb_kfree(e, sizeof(e1k_dev_t), alignof(e1k_dev_t));
    }
}

static const mb_lease_ops_t g_e1k_lease_ops = {
    .name = "e1000e",
    .stop = e1k_stop,
    .fail_inflight = e1k_fail,
    .destroy = e1k_destroy,
};

static bool e1k_irq_handler(void *MB_NULLABLE ctx) {
    e1k_dev_t *e = (e1k_dev_t *)ctx;
    if (e == nullptr) {
        return false;
    }
    uint32_t icr = e1k_r32(e, E1K_ICR);
    if (icr == 0U && !e->is_msix) {
        return false;
    }
    mb_spin_lock(&e->rx_lock);
    mb_wait_wake_all(&e->rx_waiters);
    mb_spin_unlock(&e->rx_lock);
    return true;
}

static void e1k_rx_worker(void *MB_NULLABLE arg) {
    e1k_dev_t *e = (e1k_dev_t *)arg;
    if (e == nullptr) {
        return;
    }
    mb_sleepable_t ctx = {};
    mb_sleepable_acquire(&ctx);

    uint8_t *frame_copy = (uint8_t *)mb_kmalloc(E1K_SLOT_BYTES, 64U);
    if (frame_copy == nullptr) {
        mb_sleepable_release(&ctx);
        return;
    }

    uint64_t poll_step = arch_ticks_freq() / 100ULL;
    if (poll_step == 0ULL) {
        poll_step = 1000ULL;
    }

    for (;;) {
        if (mb_is_err(mb_lease_enter(e->lease))) {
            break;
        }
        mb_spin_lock(&e->rx_lock);
        while (!e->stopped) {
            e1k_rxd_t *rxd = (e1k_rxd_t *)e->rx_ring_dma.cpu_va;
            uint8_t st = atomic_load_explicit(&rxd[e->rx_cur].status, memory_order_acquire);
            if ((st & 1U) != 0U) {
                break;
            }
            mb_wait_sleep(&e->rx_lock, &e->rx_waiters, arch_ticks_now() + poll_step, &ctx);
        }
        if (e->stopped) {
            mb_spin_unlock(&e->rx_lock);
            mb_lease_leave(e->lease);
            break;
        }

        e1k_rxd_t *rxd = (e1k_rxd_t *)e->rx_ring_dma.cpu_va;
        uint16_t slot = e->rx_cur;
        uint8_t st = atomic_load_explicit(&rxd[slot].status, memory_order_acquire);
        bool got_frame = false;
        size_t flen = 0U;
        if ((st & 1U) != 0U) {
            uint16_t pkt_len = rxd[slot].length;
            uint8_t errs = rxd[slot].errors;
            if (errs == 0U && pkt_len > 0U && pkt_len <= E1K_SLOT_BYTES) {
                const uint8_t *src = (const uint8_t *)e->rx_bufs_dma.cpu_va +
                                     (size_t)slot * E1K_SLOT_BYTES;
                memcpy(frame_copy, src, pkt_len);
                flen = pkt_len;
                got_frame = true;
            }
            rxd[slot].errors = 0U;
            rxd[slot].length = 0U;
            atomic_store_explicit(&rxd[slot].status, 0U, memory_order_release);
            atomic_thread_fence(memory_order_seq_cst);
            e->rx_cur = (uint16_t)((slot + 1U) % E1K_RING_SIZE);
            e1k_w32(e, e->rxq_base + 0x18U /* RDT */, slot);
        }
        mb_spin_unlock(&e->rx_lock);

        if (got_frame) {
            mb_nic_rx_cb_t cb = nullptr;
            void *cb_ctx = nullptr;
            mb_spin_lock(&e->cb_lock);
            cb = e->rx_cb;
            cb_ctx = e->cb_ctx;
            mb_spin_unlock(&e->cb_lock);
            if (cb != nullptr) {
                cb(cb_ctx, frame_copy, flen);
            }
        }
        mb_lease_leave(e->lease);
    }

    mb_kfree(frame_copy, E1K_SLOT_BYTES, 64U);
    mb_sleepable_release(&ctx);
}

static bool e1k_link_up(const mb_nic_dev_t *MB_NONNULL nic) {
    const e1k_dev_t *e = (const e1k_dev_t *)nic->priv;
    if (e == nullptr) {
        return false;
    }
    return (e1k_r32(e, E1K_STATUS) & (1U << 1)) != 0U;
}

static void e1k_set_callbacks(mb_nic_dev_t *MB_NONNULL nic, mb_nic_rx_cb_t MB_NULLABLE rx_cb,
                              mb_nic_detach_cb_t MB_NULLABLE detach_cb, void *MB_NULLABLE ctx) {
    e1k_dev_t *e = (e1k_dev_t *)nic->priv;
    if (e == nullptr) {
        return;
    }
    mb_spin_lock(&e->cb_lock);
    e->rx_cb = rx_cb;
    e->detach_cb = detach_cb;
    e->cb_ctx = ctx;
    mb_spin_unlock(&e->cb_lock);
}

static mb_errno_t e1k_tx_raw(mb_nic_dev_t *MB_NONNULL nic, const uint8_t *MB_NONNULL frame,
                             size_t len) {
    e1k_dev_t *e = (e1k_dev_t *)nic->priv;
    if (e == nullptr) {
        return MB_ENXIO;
    }
    if (len == 0U || len > E1K_SLOT_BYTES) {
        return MB_EMSGSIZE;
    }
    mb_errno_t err = mb_lease_enter(e->lease);
    if (mb_is_err(err)) {
        return err;
    }

    mb_spin_lock(&e->tx_lock);
    if (e->tx_stopped) {
        mb_spin_unlock(&e->tx_lock);
        mb_lease_leave(e->lease);
        return MB_ENXIO;
    }

    e1k_txd_t *txd = (e1k_txd_t *)e->tx_ring_dma.cpu_va;
    uint16_t slot = e->tx_tail;

    /* Ensure the reused descriptor slot has been completed by hardware (DD bit 0). */
    if ((atomic_load_explicit(&txd[slot].status, memory_order_acquire) & 1U) == 0U) {
        for (uint32_t spins = 0U; spins < 100000U; spins++) {
            if ((atomic_load_explicit(&txd[slot].status, memory_order_acquire) & 1U) != 0U) {
                break;
            }
            mb_platform_cpu_relax();
        }
        if ((atomic_load_explicit(&txd[slot].status, memory_order_acquire) & 1U) == 0U) {
            mb_spin_unlock(&e->tx_lock);
            mb_lease_leave(e->lease);
            return MB_ENOBUFS;
        }
    }

    uint8_t *dst = (uint8_t *)e->tx_bufs_dma.cpu_va + (size_t)slot * E1K_SLOT_BYTES;
    memcpy(dst, frame, len);
    txd[slot].addr = e->tx_bufs_dma.bus_addr.raw + (uint64_t)slot * E1K_SLOT_BYTES;
    txd[slot].length = (uint16_t)len;
    txd[slot].cso = 0U;
    txd[slot].cmd = 0x0bU; /* EOP | IFCS | RS */
    atomic_store_explicit(&txd[slot].status, 0U, memory_order_release);
    txd[slot].css = 0U;
    txd[slot].special = 0U;
    atomic_thread_fence(memory_order_seq_cst);

    e->tx_tail = (uint16_t)((slot + 1U) % E1K_RING_SIZE);
    e1k_w32(e, e->txq_base + 0x18U /* TDT */, e->tx_tail);
    mb_spin_unlock(&e->tx_lock);

    mb_lease_leave(e->lease);
    return MB_OK;
}

static const mb_nic_ops_t g_e1k_nic_ops = {
    .tx_raw = e1k_tx_raw,
    .link_up = e1k_link_up,
    .set_callbacks = e1k_set_callbacks,
};

static bool e1k_read_eeprom(const e1k_dev_t *MB_NONNULL e, uint8_t addr, uint16_t *MB_NONNULL out) {
    e1k_w32(e, E1K_EERD, ((uint32_t)addr << 2) | 1U);
    for (uint32_t i = 0U; i < 50000U; i++) {
        uint32_t v = e1k_r32(e, E1K_EERD);
        if ((v & (1U << 1)) != 0U) {
            *out = (uint16_t)(v >> 16);
            return true;
        }
        mb_platform_cpu_relax();
    }
    return false;
}

mb_errno_t mb_e1000_attach(const mb_pci_dev_t *MB_NONNULL d) {
    if (d->bar_is_io[0] || d->bar_pa[0] == 0ULL) {
        return MB_ENOENT;
    }

    bool is_igb = (d->device_id == 0x10c9U || d->device_id == 0x1533U || d->device_id == 0x15f2U ||
                   d->device_id == 0x15f3U || d->device_id == 0x125bU || d->device_id == 0x125cU);
    bool is_igc = (d->device_id == 0x15f2U || d->device_id == 0x15f3U || d->device_id == 0x125bU ||
                   d->device_id == 0x125cU);

    char ifname[16];
    if (is_igc) {
        mb_snprintf(ifname, sizeof(ifname), "igc%u", (unsigned int)(g_igc_unit++));
    } else if (is_igb) {
        mb_snprintf(ifname, sizeof(ifname), "igb%u", (unsigned int)(g_igb_unit++));
    } else {
        mb_snprintf(ifname, sizeof(ifname), "em%u", (unsigned int)(g_em_unit++));
    }

    mb_lease_t *lease = nullptr;
    mb_errno_t err = mb_lease_create(ifname, d->bus_lease, &g_e1k_lease_ops, &lease);
    if (mb_is_err(err)) {
        return err;
    }
    e1k_dev_t *e = (e1k_dev_t *)mb_kmalloc(sizeof(e1k_dev_t), alignof(e1k_dev_t));
    if (e == nullptr) {
        mb_lease_end(lease, MB_END_FAILED);
        return MB_ENOMEM;
    }
    memset(e, 0, sizeof(*e));
    memcpy(e->nic.name, ifname, sizeof(e->nic.name));
    mb_snprintf(e->nic.desc, sizeof(e->nic.desc),
                is_igc ? "Intel I225/I226 2.5GbE PCIe Controller"
                       : (is_igb ? "Intel 82576/I210 Gigabit PCIe Controller"
                                 : "Intel 82574L e1000e Gigabit PCIe Controller"));
    e->nic.lease = lease;
    e->nic.ops = &g_e1k_nic_ops;
    e->nic.priv = e;
    e->pci = *d;
    e->lease = lease;
    e->view = mb_memview_for_pci(d->bus, d->dev, d->func);
    e->is_igb = is_igb;
    e->rxq_base = is_igb ? 0xc000U : 0x2800U;
    e->txq_base = is_igb ? 0xe000U : 0x3800U;
    mb_spin_init_rank(&e->rx_lock, MB_RANK_NET_NIC);
    mb_spin_init_rank(&e->tx_lock, MB_RANK_NET_NIC);
    mb_spin_init_rank(&e->cb_lock, MB_RANK_NET_NIC);
    mb_spin_lock(&e->rx_lock);
    mb_wait_list_init(&e->rx_waiters);
    mb_spin_unlock(&e->rx_lock);

    mb_lease_set_state(lease, e);
    mb_lease_set_bus_isolate(lease, mb_pci_isolate_dev, &e->pci);

    size_t bar_sz = (d->bar_size[0] >= 131072ULL) ? 131072U : 65536U;
    if (mb_is_err(mb_lease_grant_regs(lease, "e1k-bar0", (mb_paddr_t){ d->bar_pa[0] }, bar_sz,
                                      MB_MEM_DEVICE, &e->regs))) {
        mb_lease_end(lease, MB_END_FAILED);
        return MB_EIO;
    }

    /* 1. Disable interrupts and perform global MAC reset. */
    e1k_w32(e, E1K_IMC, 0xffffffffU);
    if (is_igb) {
        e1k_w32(e, IGB_EIMC, 0xffffffffU);
    }
    e1k_w32(e, E1K_RCTL, 0U);
    e1k_w32(e, E1K_TCTL, 0U);
    uint32_t ctrl = e1k_r32(e, E1K_CTRL);
    e1k_w32(e, E1K_CTRL, ctrl | (1U << 26) /* RST */);
    for (uint32_t i = 0U; i < 50000U; i++) {
        mb_platform_cpu_relax();
    }
    e1k_w32(e, E1K_IMC, 0xffffffffU);
    (void)e1k_r32(e, E1K_ICR);

    /* Set Link Up + Auto-Speed Detection, clear VLAN/PHY reset bits. */
    ctrl = e1k_r32(e, E1K_CTRL);
    ctrl = (ctrl | (1U << 6) /* SLU */ | (1U << 5) /* ASDE */) &
           ~((1U << 3) /* LRST */ | (1U << 30) /* VME */ | (1U << 31) /* PHY_RST */);
    e1k_w32(e, E1K_CTRL, ctrl);

    /* 2. Read MAC address from RAL0/RAH0 (with EEPROM fallback). */
    uint32_t ral = e1k_r32(e, E1K_RAL0);
    uint32_t rah = e1k_r32(e, E1K_RAH0);
    if (ral != 0U || (rah & 0xffffU) != 0U) {
        e->nic.mac[0] = (uint8_t)(ral & 0xffU);
        e->nic.mac[1] = (uint8_t)((ral >> 8) & 0xffU);
        e->nic.mac[2] = (uint8_t)((ral >> 16) & 0xffU);
        e->nic.mac[3] = (uint8_t)((ral >> 24) & 0xffU);
        e->nic.mac[4] = (uint8_t)(rah & 0xffU);
        e->nic.mac[5] = (uint8_t)((rah >> 8) & 0xffU);
    } else {
        uint16_t w0 = 0U, w1 = 0U, w2 = 0U;
        if (e1k_read_eeprom(e, 0U, &w0) && e1k_read_eeprom(e, 1U, &w1) &&
            e1k_read_eeprom(e, 2U, &w2) && (w0 != 0U || w1 != 0U || w2 != 0U)) {
            e->nic.mac[0] = (uint8_t)(w0 & 0xffU);
            e->nic.mac[1] = (uint8_t)(w0 >> 8);
            e->nic.mac[2] = (uint8_t)(w1 & 0xffU);
            e->nic.mac[3] = (uint8_t)(w1 >> 8);
            e->nic.mac[4] = (uint8_t)(w2 & 0xffU);
            e->nic.mac[5] = (uint8_t)(w2 >> 8);
        } else {
            uint8_t def[6] = { 0x52U, 0x54U, 0x00U, 0x10U, 0xd3U, 0x01U };
            memcpy(e->nic.mac, def, 6U);
        }
    }
    ral = (uint32_t)e->nic.mac[0] | ((uint32_t)e->nic.mac[1] << 8) |
          ((uint32_t)e->nic.mac[2] << 16) | ((uint32_t)e->nic.mac[3] << 24);
    rah = (uint32_t)e->nic.mac[4] | ((uint32_t)e->nic.mac[5] << 8) | (1U << 31) /* AV */;
    e1k_w32(e, E1K_RAL0, ral);
    e1k_w32(e, E1K_RAH0, rah);

    for (uint32_t i = 0U; i < 128U; i++) {
        e1k_w32(e, E1K_MTA + i * 4U, 0U);
    }

    /* 3. Allocate coherent RX & TX descriptor rings and packet buffers. */
    if (mb_is_err(mb_dma_alloc_coherent(lease, &e->view, 4096U, &e->rx_ring_dma)) ||
        mb_is_err(mb_dma_alloc_coherent(lease, &e->view, 4096U, &e->tx_ring_dma)) ||
        mb_is_err(mb_dma_alloc_coherent(lease, &e->view, (size_t)E1K_RING_SIZE * E1K_SLOT_BYTES,
                                        &e->rx_bufs_dma)) ||
        mb_is_err(mb_dma_alloc_coherent(lease, &e->view, (size_t)E1K_RING_SIZE * E1K_SLOT_BYTES,
                                        &e->tx_bufs_dma))) {
        mb_lease_end(lease, MB_END_FAILED);
        return MB_ENOMEM;
    }

    e1k_rxd_t *rxd = (e1k_rxd_t *)e->rx_ring_dma.cpu_va;
    for (uint16_t i = 0U; i < E1K_RING_SIZE; i++) {
        rxd[i].addr = e->rx_bufs_dma.bus_addr.raw + (uint64_t)i * E1K_SLOT_BYTES;
        atomic_init(&rxd[i].status, 0U);
    }
    e1k_txd_t *txd = (e1k_txd_t *)e->tx_ring_dma.cpu_va;
    for (uint16_t i = 0U; i < E1K_RING_SIZE; i++) {
        txd[i].addr = e->tx_bufs_dma.bus_addr.raw + (uint64_t)i * E1K_SLOT_BYTES;
        atomic_init(&txd[i].status, 1U); /* DD=1 so all initial slots are immediately available */
    }
    atomic_thread_fence(memory_order_seq_cst);

    /* 4. Configure RX & TX rings. */
    e1k_w32(e, e->rxq_base + 0x00U /* RDBAL */,
            (uint32_t)(e->rx_ring_dma.bus_addr.raw & 0xffffffffULL));
    e1k_w32(e, e->rxq_base + 0x04U /* RDBAH */, (uint32_t)(e->rx_ring_dma.bus_addr.raw >> 32));
    e1k_w32(e, e->rxq_base + 0x08U /* RDLEN */, (uint32_t)(E1K_RING_SIZE * sizeof(e1k_rxd_t)));
    e1k_w32(e, e->rxq_base + 0x10U /* RDH */, 0U);
    e1k_w32(e, e->rxq_base + 0x18U /* RDT */, (uint32_t)(E1K_RING_SIZE - 1U));
    if (is_igb) {
        e1k_w32(e, e->rxq_base + 0x0cU /* SRRCTL */, 2U /* 2 KiB legacy */);
        e1k_w32(e, e->rxq_base + 0x28U /* RXDCTL */, (1U << 25) /* ENABLE */);
    }

    e1k_w32(e, e->txq_base + 0x00U /* TDBAL */,
            (uint32_t)(e->tx_ring_dma.bus_addr.raw & 0xffffffffULL));
    e1k_w32(e, e->txq_base + 0x04U /* TDBAH */, (uint32_t)(e->tx_ring_dma.bus_addr.raw >> 32));
    e1k_w32(e, e->txq_base + 0x08U /* TDLEN */, (uint32_t)(E1K_RING_SIZE * sizeof(e1k_txd_t)));
    e1k_w32(e, e->txq_base + 0x10U /* TDH */, 0U);
    e1k_w32(e, e->txq_base + 0x18U /* TDT */, 0U);
    if (is_igb) {
        e1k_w32(e, e->txq_base + 0x28U /* TXDCTL */, (1U << 25) /* ENABLE */);
    }

    /* 5. Setup MSI-X / INTx IRQ and enable RX & TX engines. */
    if (mb_is_err(mb_pci_setup_irq(&e->pci, lease, ifname, e1k_irq_handler, e, &e->is_msix))) {
        mb_lease_end(lease, MB_END_FAILED);
        return MB_EIO;
    }

    if (is_igb) {
        e1k_w32(e, IGB_IVAR0, 0x80U | (0x80U << 8));
        e1k_w32(e, IGB_EIMS, 0x00000001U);
    } else if (e->is_msix) {
        /* Route RxQ0, TxQ0, Other all to MSI-X vector 0 on 82574L (e1000e). */
        e1k_w32(e, E1K_IVAR, 0x80000000U | 0x08U | (0x08U << 8) | (0x08U << 16));
        e1k_w32(e, E1K_EIAC, 0U);
    }
    e1k_w32(e, E1K_IMS, 0x01f000dcU); /* TXDW|LSC|RXDMT0|RXO|RXT0|RXQ0|TXQ0|OTHER */

    e1k_w32(e, E1K_TIPG, 0x0060200aU);
    e1k_w32(e, E1K_RCTL, (1U << 1) /* EN */ | (1U << 15) /* BAM */ | (1U << 26) /* SECRC */);
    e1k_w32(e, E1K_TCTL,
            (1U << 1) /* EN */ | (1U << 3) /* PSP */ | (0x10U << 4) | (0x40U << 12));

    mb_lease_mark_live(lease);
    mb_nic_register(&e->nic);

    char tname[20];
    mb_snprintf(tname, sizeof(tname), "%s-rx", ifname);
    (void)mb_thread_spawn(tname, e1k_rx_worker, e, MB_PRIO_NORMAL, MB_CPU_NONE, nullptr);

    mb_logf("  intel-nic: %s mac=%02x:%02x:%02x:%02x:%02x:%02x (%s%s)\n", ifname, e->nic.mac[0],
            e->nic.mac[1], e->nic.mac[2], e->nic.mac[3], e->nic.mac[4], e->nic.mac[5],
            e->is_msix ? "MSI-X" : "INTx", e->view.has_iommu ? ", IOMMU" : "");
    return MB_OK;
}
