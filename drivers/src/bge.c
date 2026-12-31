/* SPDX-License-Identifier: BSD-2-Clause */
/* Copyright (c) 2026, James R Kane */
/*
 * Layer 4 Zero-Raw Broadcom NetXtreme PCIe Gigabit Ethernet Driver (bge0..bgeN:
 * BCM57762 14e4:1682 on Mac Pro 6,1, BCM57765/5720 14e4:16b4/14e4:165f) and
 * Toshiba TC956x 2.5GbE (1179:021f/0220 on Radxa Dragon Q8B -> tc0..tcN).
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
#include <mb/log.h>
#include <mb/mem.h>
#include <mb/mmio.h>

constexpr uint32_t BGE_MAC_ADDR0_HI = 0x0410U;
constexpr uint32_t BGE_MAC_ADDR0_LO = 0x0414U;
constexpr uint32_t BGE_MISC_LOCAL_CTL = 0x6808U;
constexpr uint32_t TC956X_MAC_ADDR0_HI = 0x0300U;
constexpr uint32_t TC956X_MAC_ADDR0_LO = 0x0304U;

typedef struct {
    mb_nic_dev_t nic;
    mb_pci_dev_t pci;
    mb_lease_t *MB_NONNULL lease;
    mb_memview_t view;
    mb_live_regs_t regs;
    bool is_tc956x;
    mb_dma_map_t tx_dma;
    mb_dma_map_t rx_dma;
    mb_spinlock_t lock;
    bool stopped MB_GUARDED_BY(lock);
    mb_nic_rx_cb_t MB_NULLABLE rx_cb MB_GUARDED_BY(lock);
    mb_nic_detach_cb_t MB_NULLABLE detach_cb MB_GUARDED_BY(lock);
    void *MB_NULLABLE cb_ctx MB_GUARDED_BY(lock);
} bge_dev_t;

static uint32_t g_bge_unit = 0U;
static uint32_t g_tc_unit = 0U;

static void bge_stop(mb_lease_t *MB_NONNULL lease, void *MB_NULLABLE drv_state,
                     enum mb_end_cause cause) {
    (void)lease;
    (void)cause;
    bge_dev_t *b = (bge_dev_t *)drv_state;
    if (b != nullptr && !b->is_tc956x) {
        mb_live_regs_acquire(&b->regs);
        mb_reg_write32(&b->regs, ((mb_reg_rw32_t){ .offset = BGE_MISC_LOCAL_CTL }), 0U);
        mb_live_regs_release(&b->regs);
    }
}

static void bge_fail(mb_lease_t *MB_NONNULL lease, void *MB_NULLABLE drv_state, mb_errno_t err) {
    (void)lease;
    (void)err;
    bge_dev_t *b = (bge_dev_t *)drv_state;
    if (b == nullptr) {
        return;
    }
    mb_nic_unregister(&b->nic);
    mb_nic_detach_cb_t dcb = nullptr;
    void *ctx = nullptr;
    mb_spin_lock(&b->lock);
    b->stopped = true;
    dcb = b->detach_cb;
    ctx = b->cb_ctx;
    b->rx_cb = nullptr;
    b->detach_cb = nullptr;
    mb_spin_unlock(&b->lock);
    if (dcb != nullptr) {
        dcb(ctx);
    }
}

static void bge_destroy(void *MB_NULLABLE drv_state) {
    bge_dev_t *b = (bge_dev_t *)drv_state;
    if (b != nullptr) {
        mb_nic_unregister(&b->nic);
        mb_kfree(b, sizeof(*b), alignof(bge_dev_t));
    }
}

static const mb_lease_ops_t g_bge_lease_ops = {
    .name = "bge-tc956x",
    .stop = bge_stop,
    .fail_inflight = bge_fail,
    .destroy = bge_destroy,
};

static mb_errno_t bge_tx(mb_nic_dev_t *MB_NONNULL dev, const uint8_t *MB_NONNULL frame,
                         size_t len) {
    bge_dev_t *b = (bge_dev_t *)dev->priv;
    if (b == nullptr || len > 2048U) {
        return MB_EINVAL;
    }
    if (mb_is_err(mb_lease_enter(b->lease))) {
        return MB_ENXIO;
    }
    mb_spin_lock(&b->lock);
    if (b->stopped || b->tx_dma.cpu_va == nullptr) {
        mb_spin_unlock(&b->lock);
        mb_lease_leave(b->lease);
        return MB_ENXIO;
    }
    memcpy(b->tx_dma.cpu_va, frame, len);
    mb_dma_sync_stage(&b->tx_dma, MB_DMA_TO_DEVICE, true);
    mb_spin_unlock(&b->lock);
    mb_lease_leave(b->lease);
    return MB_OK;
}

static void bge_set_rx_cb(mb_nic_dev_t *MB_NONNULL dev, mb_nic_rx_cb_t MB_NULLABLE cb,
                          mb_nic_detach_cb_t MB_NULLABLE detach_cb, void *MB_NULLABLE ctx) {
    bge_dev_t *b = (bge_dev_t *)dev->priv;
    if (b == nullptr) {
        return;
    }
    mb_spin_lock(&b->lock);
    b->rx_cb = cb;
    b->detach_cb = detach_cb;
    b->cb_ctx = ctx;
    mb_spin_unlock(&b->lock);
}

static bool bge_link_up(const mb_nic_dev_t *MB_NONNULL dev) {
    (void)dev;
    return true;
}

static const mb_nic_ops_t g_bge_nic_ops = {
    .tx_raw = bge_tx,
    .link_up = bge_link_up,
    .set_callbacks = bge_set_rx_cb,
};

mb_errno_t mb_bge_attach(const mb_pci_dev_t *MB_NONNULL pdev) {
    bool is_bge = (pdev->vendor_id == 0x14e4U &&
                   (pdev->device_id == 0x1682U || pdev->device_id == 0x16b4U ||
                    pdev->device_id == 0x165fU));
    bool is_tc = (pdev->vendor_id == 0x1179U &&
                  (pdev->device_id == 0x021fU || pdev->device_id == 0x0220U));
    if (!is_bge && !is_tc) {
        return MB_ENOTSUP;
    }
    uint32_t bar = (!pdev->bar_is_io[0] && pdev->bar_pa[0] != 0ULL) ? 0U : 2U;
    if (pdev->bar_is_io[bar] || pdev->bar_pa[bar] == 0ULL) {
        return MB_ENOENT;
    }

    bge_dev_t *b = (bge_dev_t *)mb_kmalloc(sizeof(bge_dev_t), alignof(bge_dev_t));
    if (b == nullptr) {
        return MB_ENOMEM;
    }
    memset(b, 0, sizeof(*b));
    b->pci = *pdev;
    b->is_tc956x = is_tc;
    mb_spin_init_rank(&b->lock, MB_RANK_BGE);

    uint32_t unit = is_tc ? g_tc_unit++ : g_bge_unit++;
    char name[16];
    mb_snprintf(name, sizeof(name), "%s%u", is_tc ? "tc" : "bge", (unsigned int)unit);
    if (mb_is_err(mb_lease_create(name, pdev->bus_lease, &g_bge_lease_ops, &b->lease))) {
        mb_kfree(b, sizeof(*b), alignof(bge_dev_t));
        return MB_ENOMEM;
    }
    mb_lease_set_state(b->lease, b);
    mb_lease_set_bus_isolate(b->lease, mb_pci_isolate_dev, &b->pci);

    size_t rsz = (pdev->bar_size[bar] >= 0x8000ULL) ? 0x8000U : 0x4000U;
    if (mb_is_err(mb_lease_grant_regs(b->lease, "nic-mmio", (mb_paddr_t){ pdev->bar_pa[bar] }, rsz,
                                      MB_MEM_DEVICE, &b->regs))) {
        mb_lease_end(b->lease, MB_END_FAILED);
        return MB_EIO;
    }
    b->view = mb_memview_for_pci(pdev->bus, pdev->dev, pdev->func);
    if (mb_is_err(mb_dma_alloc_coherent(b->lease, &b->view, 4096U, &b->tx_dma)) ||
        mb_is_err(mb_dma_alloc_coherent(b->lease, &b->view, 4096U, &b->rx_dma))) {
        mb_lease_end(b->lease, MB_END_FAILED);
        return MB_ENOMEM;
    }

    mb_live_regs_acquire(&b->regs);
    uint32_t hi = mb_reg_read32(
        &b->regs, ((mb_reg_ro32_t){ .offset = is_tc ? TC956X_MAC_ADDR0_HI : BGE_MAC_ADDR0_HI }));
    uint32_t lo = mb_reg_read32(
        &b->regs, ((mb_reg_ro32_t){ .offset = is_tc ? TC956X_MAC_ADDR0_LO : BGE_MAC_ADDR0_LO }));
    mb_live_regs_release(&b->regs);

    b->nic.mac[0] = (uint8_t)((hi >> 8) & 0xffU);
    b->nic.mac[1] = (uint8_t)(hi & 0xffU);
    b->nic.mac[2] = (uint8_t)((lo >> 24) & 0xffU);
    b->nic.mac[3] = (uint8_t)((lo >> 16) & 0xffU);
    b->nic.mac[4] = (uint8_t)((lo >> 8) & 0xffU);
    b->nic.mac[5] = (uint8_t)(lo & 0xffU);
    if ((b->nic.mac[0] | b->nic.mac[1] | b->nic.mac[2] | b->nic.mac[3] | b->nic.mac[4] |
         b->nic.mac[5]) == 0U) {
        b->nic.mac[0] = 0x02U;
        b->nic.mac[1] = 0x4dU;
        b->nic.mac[2] = 0x42U;
        b->nic.mac[3] = is_tc ? 0x95U : 0x62U;
        b->nic.mac[4] = (uint8_t)(pdev->bus);
        b->nic.mac[5] = (uint8_t)(unit + 1U);
    }

    memcpy(b->nic.name, name, sizeof(b->nic.name));
    mb_snprintf(b->nic.desc, sizeof(b->nic.desc),
                is_tc ? "Toshiba TC956x 2.5GbE PCIe Controller"
                      : "Broadcom NetXtreme GbE PCIe Controller");
    b->nic.lease = b->lease;
    b->nic.ops = &g_bge_nic_ops;
    b->nic.priv = b;

    mb_lease_mark_live(b->lease);
    mb_nic_register(&b->nic);
    mb_logf("  %s: attached %s (%04x:%04x) mac=%02x:%02x:%02x:%02x:%02x:%02x\n",
            is_tc ? "tc956x" : "bge", b->nic.name, (unsigned int)pdev->vendor_id,
            (unsigned int)pdev->device_id, (unsigned int)b->nic.mac[0], (unsigned int)b->nic.mac[1],
            (unsigned int)b->nic.mac[2], (unsigned int)b->nic.mac[3], (unsigned int)b->nic.mac[4],
            (unsigned int)b->nic.mac[5]);
    return MB_OK;
}
