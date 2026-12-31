/* SPDX-License-Identifier: BSD-2-Clause */
/* Copyright (c) 2026, James R Kane */
/*
 * Layer 4 Zero-Raw SpacemiT K1 (Orange Pi RV2) & K3 (BPI-SM10) SoC Drivers:
 *   - APMU Clock & Reset Controller (offsets from FreeBSD sys/dev/clk/spacemit/k1_apmu.c)
 *   - K1 EMAC (32-bit non-coherent DMA without IOMMU + APMU reset isolation)
 *   - K3 Synopsys DWMAC 5.40a (40-bit non-coherent DMA + APMU reset isolation)
 * Zero raw-boundary lines.
 */

#include <core/dma.h>
#include <core/exec.h>
#include <core/lease.h>
#include <core/mem.h>
#include <drivers/net.h>
#include <drivers/spacemit.h>
#include <lib/dma_safety.h>
#include <mb/log.h>
#include <mb/mem.h>
#include <mb/mmio.h>
#include <stdatomic.h>

/* SpacemiT K1/K3 APMU offsets (FreeBSD sys/dev/clk/spacemit/k1_apmu.c & k1.dtsi). */
constexpr uint32_t APMU_SDH0_CLK_RES = 0x054U;
constexpr uint32_t APMU_SDH1_CLK_RES = 0x058U;
constexpr uint32_t APMU_SDH2_CLK_RES = 0x0e0U;
constexpr uint32_t APMU_EMAC0_CTRL = 0x3e4U;
constexpr uint32_t APMU_EMAC1_CTRL = 0x3ecU;

typedef struct {
    bool active;
    bool is_k3;
    mb_lease_t *MB_NULLABLE lease;
    mb_live_regs_t regs;
    mb_spinlock_t lock;
} spacemit_apmu_t;

static const mb_lease_ops_t g_apmu_lease_ops = {
    .name = "spacemit-apmu",
};

static spacemit_apmu_t g_apmu;

mb_errno_t mb_spacemit_apmu_attach(const mb_graph_t *MB_NONNULL g, const mb_block_t *MB_NONNULL blk,
                                   mb_lease_t *MB_NULLABLE parent_lease) {
    if (g_apmu.active) {
        return MB_OK;
    }
    const mb_reg_range_t *r0 = mb_graph_block_range(g, blk, 0U);
    if (r0 == nullptr || r0->base == 0ULL) {
        return MB_ENOENT;
    }
    mb_lease_t *lease = nullptr;
    mb_errno_t err = mb_lease_create(blk->name, parent_lease, &g_apmu_lease_ops, &lease);
    if (mb_is_err(err)) {
        return err;
    }
    size_t sz = (r0->size < 4096ULL) ? 4096U : (size_t)r0->size;
    err = mb_lease_grant_regs(lease, "apmu-mmio", (mb_paddr_t){ r0->base }, sz, MB_MEM_DEVICE,
                              &g_apmu.regs);
    if (mb_is_err(err)) {
        mb_lease_end(lease, MB_END_FAILED);
        return err;
    }
    mb_spin_init_rank(&g_apmu.lock, MB_RANK_SPACEMIT);
    g_apmu.lease = lease;
    g_apmu.is_k3 = (blk->sub_model == 2U);
    g_apmu.active = true;
    mb_lease_mark_live(lease);
    mb_logf("  spacemit: %s APMU clock/reset controller ready (base=0x%llx)\n",
            g_apmu.is_k3 ? "K3" : "K1", (unsigned long long)r0->base);
    return MB_OK;
}

mb_errno_t mb_spacemit_apmu_enable_sdh(uint8_t idx) {
    if (!g_apmu.active || idx > 2U) {
        return MB_ENOENT;
    }
    uint32_t off = (idx == 0U) ? APMU_SDH0_CLK_RES : (idx == 1U ? APMU_SDH1_CLK_RES : APMU_SDH2_CLK_RES);
    mb_spin_lock(&g_apmu.lock);
    mb_live_regs_acquire(&g_apmu.regs);
    /* Deassert AXI reset (bit 0) + SDH reset (bit 1), enable AXI & card clocks (bits 3, 4). */
    uint32_t cur = mb_reg_read32(&g_apmu.regs, ((mb_reg_ro32_t){ .offset = off }));
    uint32_t nxt = mb_spacemit_apmu_clk_word(cur, 0U, 8U, 3U, 0U, 5U, 3U, 4U, true, 1U, true);
    nxt |= (1U << 0) | (1U << 3);
    mb_reg_write32(&g_apmu.regs, ((mb_reg_rw32_t){ .offset = off }), nxt);
    mb_live_regs_release(&g_apmu.regs);
    mb_spin_unlock(&g_apmu.lock);
    return MB_OK;
}

bool mb_spacemit_apmu_reset_nic(uint8_t idx, bool assert_rst) {
    if (!g_apmu.active || idx > 1U) {
        return false;
    }
    uint32_t off = (idx == 0U) ? APMU_EMAC0_CTRL : APMU_EMAC1_CTRL;
    mb_spin_lock(&g_apmu.lock);
    mb_live_regs_acquire(&g_apmu.regs);
    uint32_t cur = mb_reg_read32(&g_apmu.regs, ((mb_reg_ro32_t){ .offset = off }));
    uint32_t nxt = assert_rst ? (cur & ~0x3U) : (cur | 0x3U);
    mb_reg_write32(&g_apmu.regs, ((mb_reg_rw32_t){ .offset = off }), nxt);
    uint32_t rb = mb_reg_read32(&g_apmu.regs, ((mb_reg_ro32_t){ .offset = off }));
    mb_live_regs_release(&g_apmu.regs);
    mb_spin_unlock(&g_apmu.lock);
    return assert_rst ? ((rb & 0x3U) == 0U) : ((rb & 0x3U) == 0x3U);
}

/* ---------------- SpacemiT K1 EMAC & K3 Synopsys DWMAC 5.40a NIC ---------------- */

constexpr size_t SM_NIC_MAX_UNITS = 4U;
constexpr size_t SM_NIC_RING_LEN = 32U;
constexpr size_t SM_NIC_BUF_BYTES = 2048U;

/* K1 EMAC DMA register offsets. */
constexpr uint32_t EMAC_DMA_CFG = 0x0000U;
constexpr uint32_t EMAC_DMA_TX_CTRL = 0x0004U;
constexpr uint32_t EMAC_DMA_RX_CTRL = 0x0008U;
constexpr uint32_t EMAC_DMA_TX_POLL = 0x0014U;
constexpr uint32_t EMAC_DMA_TX_BASE = 0x0018U;
constexpr uint32_t EMAC_DMA_RX_BASE = 0x001cU;
constexpr uint32_t EMAC_DMA_IRQ_EN = 0x0024U;
constexpr uint32_t EMAC_DMA_IRQ_STS = 0x0028U;

/* K3 Synopsys DWMAC 5.40a register offsets. */
constexpr uint32_t DWMAC_MAC_CFG = 0x0000U;
constexpr uint32_t DWMAC_DMA_MODE = 0x1000U;
constexpr uint32_t DWMAC_CH0_TX_CTRL = 0x1104U;
constexpr uint32_t DWMAC_CH0_RX_CTRL = 0x1108U;
constexpr uint32_t DWMAC_CH0_TX_BASE_HI = 0x1110U;
constexpr uint32_t DWMAC_CH0_TX_BASE_LO = 0x1114U;
constexpr uint32_t DWMAC_CH0_RX_BASE_HI = 0x1118U;
constexpr uint32_t DWMAC_CH0_RX_BASE_LO = 0x111cU;
constexpr uint32_t DWMAC_CH0_TX_TAIL = 0x1120U;
constexpr uint32_t DWMAC_CH0_RX_TAIL = 0x1128U;
constexpr uint32_t DWMAC_CH0_TX_RLEN = 0x112cU;
constexpr uint32_t DWMAC_CH0_RX_RLEN = 0x1130U;
constexpr uint32_t DWMAC_CH0_IRQ_EN = 0x1134U;
constexpr uint32_t DWMAC_CH0_STS = 0x1160U;

typedef struct {
    uint32_t unit;
    bool is_dwmac;
    mb_lease_t *MB_NONNULL lease;
    mb_live_regs_t regs;
    mb_memview_t view;
    mb_dma_map_t tx_ring_dma;
    mb_dma_map_t rx_ring_dma;
    mb_dma_map_t tx_bufs_dma;
    mb_dma_map_t rx_bufs_dma;
    uint32_t tx_idx;
    uint32_t rx_idx;
    mb_spinlock_t lock;
    mb_nic_rx_cb_t MB_NULLABLE rx_cb;
    mb_nic_detach_cb_t MB_NULLABLE detach_cb;
    void *MB_NULLABLE cb_ctx;
    mb_nic_dev_t nic;
} spacemit_nic_t;

static spacemit_nic_t *MB_NULLABLE g_sm_nics[SM_NIC_MAX_UNITS];
static uint32_t g_sm_nic_count = 0U;

static inline uint32_t sm_r32(const spacemit_nic_t *MB_NONNULL n, uint32_t off) {
    mb_live_regs_acquire(&n->regs);
    uint32_t v = mb_reg_read32(&n->regs, ((mb_reg_ro32_t){ .offset = off }));
    mb_live_regs_release(&n->regs);
    return v;
}

static inline void sm_w32(const spacemit_nic_t *MB_NONNULL n, uint32_t off, uint32_t v) {
    mb_live_regs_acquire(&n->regs);
    mb_reg_write32(&n->regs, ((mb_reg_rw32_t){ .offset = off }), v);
    mb_live_regs_release(&n->regs);
}

static bool sm_nic_bus_isolate_checked(void *MB_NULLABLE ctx) {
    spacemit_nic_t *n = (spacemit_nic_t *)ctx;
    if (n == nullptr) {
        return false;
    }
    /* Step 5 proven hardware quiesce for non-IOMMU SpacemiT NICs. */
    if (n->is_dwmac) {
        sm_w32(n, DWMAC_CH0_IRQ_EN, 0U);
        sm_w32(n, DWMAC_CH0_TX_CTRL, 0U);
        sm_w32(n, DWMAC_CH0_RX_CTRL, 0U);
        sm_w32(n, DWMAC_DMA_MODE, 1U /* SWR */);
        for (uint32_t i = 0U; i < 10000U; i++) {
            if ((sm_r32(n, DWMAC_DMA_MODE) & 1U) == 0U) {
                return true;
            }
            mb_platform_cpu_relax();
        }
        return mb_spacemit_apmu_reset_nic((uint8_t)n->unit, true);
    }

    sm_w32(n, EMAC_DMA_IRQ_EN, 0U);
    sm_w32(n, EMAC_DMA_TX_CTRL, 0U);
    sm_w32(n, EMAC_DMA_RX_CTRL, 0U);
    sm_w32(n, EMAC_DMA_CFG, 1U /* SWR */);
    for (uint32_t i = 0U; i < 10000U; i++) {
        if ((sm_r32(n, EMAC_DMA_CFG) & 1U) == 0U) {
            return true;
        }
        mb_platform_cpu_relax();
    }
    return mb_spacemit_apmu_reset_nic((uint8_t)n->unit, true);
}

static mb_errno_t sm_nic_tx_raw(mb_nic_dev_t *MB_NONNULL nic, const uint8_t *MB_NONNULL frame,
                                size_t len) {
    spacemit_nic_t *n = (spacemit_nic_t *)nic->priv;
    if (n == nullptr) {
        return MB_ENXIO;
    }
    if (len == 0U || len > SM_NIC_BUF_BYTES) {
        return MB_EINVAL;
    }
    mb_errno_t gerr = mb_lease_enter(n->lease);
    if (mb_is_err(gerr)) {
        return gerr;
    }
    mb_spin_lock(&n->lock);
    uint32_t idx = n->tx_idx % (uint32_t)SM_NIC_RING_LEN;
    uint8_t *buf = (uint8_t *)n->tx_bufs_dma.cpu_va + (size_t)idx * SM_NIC_BUF_BYTES;
    uint64_t baddr = n->tx_bufs_dma.bus_addr.raw + (uint64_t)idx * SM_NIC_BUF_BYTES;
    memcpy(buf, frame, len);
    mb_dma_sync_stage(&n->tx_bufs_dma, MB_DMA_TO_DEVICE, true);

    mb_errno_t err = MB_OK;
    if (n->is_dwmac) {
        mb_dwmac_desc_t *ring = (mb_dwmac_desc_t *)n->tx_ring_dma.cpu_va;
        err = mb_dwmac_desc_encode(baddr, (uint16_t)len, true, true, &ring[idx]);
        if (mb_is_ok(err)) {
            mb_dma_sync_stage(&n->tx_ring_dma, MB_DMA_TO_DEVICE, true);
            n->tx_idx = (idx + 1U) % (uint32_t)SM_NIC_RING_LEN;
            uint64_t tail = n->tx_ring_dma.bus_addr.raw + (uint64_t)n->tx_idx * sizeof(mb_dwmac_desc_t);
            sm_w32(n, DWMAC_CH0_TX_TAIL, (uint32_t)(tail & 0xffffffffULL));
        }
    } else {
        mb_spacemit_emac_desc_t *ring = (mb_spacemit_emac_desc_t *)n->tx_ring_dma.cpu_va;
        err = mb_spacemit_emac_desc_encode(baddr, (uint16_t)len, true, true,
                                           idx + 1U == SM_NIC_RING_LEN, &ring[idx]);
        if (mb_is_ok(err)) {
            mb_dma_sync_stage(&n->tx_ring_dma, MB_DMA_TO_DEVICE, true);
            n->tx_idx = (idx + 1U) % (uint32_t)SM_NIC_RING_LEN;
            sm_w32(n, EMAC_DMA_TX_POLL, 1U);
        }
    }
    mb_spin_unlock(&n->lock);
    mb_lease_leave(n->lease);
    return err;
}

static bool sm_nic_link_up(const mb_nic_dev_t *MB_NONNULL nic) {
    (void)nic;
    return true;
}

static void sm_nic_set_callbacks(mb_nic_dev_t *MB_NONNULL nic, mb_nic_rx_cb_t MB_NULLABLE rx_cb,
                                 mb_nic_detach_cb_t MB_NULLABLE detach_cb, void *MB_NULLABLE ctx) {
    spacemit_nic_t *n = (spacemit_nic_t *)nic->priv;
    if (n == nullptr) {
        return;
    }
    mb_spin_lock(&n->lock);
    n->rx_cb = rx_cb;
    n->detach_cb = detach_cb;
    n->cb_ctx = ctx;
    mb_spin_unlock(&n->lock);
}

static const mb_nic_ops_t g_sm_nic_ops = {
    .tx_raw = sm_nic_tx_raw,
    .link_up = sm_nic_link_up,
    .set_callbacks = sm_nic_set_callbacks,
};

static bool sm_nic_irq(void *MB_NULLABLE ctx) {
    spacemit_nic_t *n = (spacemit_nic_t *)ctx;
    if (n == nullptr) {
        return false;
    }
    if (n->is_dwmac) {
        uint32_t st = sm_r32(n, DWMAC_CH0_STS);
        if (st == 0U) {
            return false;
        }
        sm_w32(n, DWMAC_CH0_STS, st);
    } else {
        uint32_t st = sm_r32(n, EMAC_DMA_IRQ_STS);
        if (st == 0U) {
            return false;
        }
        sm_w32(n, EMAC_DMA_IRQ_STS, st);
    }

    mb_dma_sync_stage(&n->rx_ring_dma, MB_DMA_FROM_DEVICE, false);
    mb_dma_sync_stage(&n->rx_bufs_dma, MB_DMA_FROM_DEVICE, false);
    for (uint32_t budget = 0U; budget < (uint32_t)SM_NIC_RING_LEN; budget++) {
        uint32_t idx = n->rx_idx % (uint32_t)SM_NIC_RING_LEN;
        uint16_t flen = 0U;
        if (n->is_dwmac) {
            mb_dwmac_desc_t *ring = (mb_dwmac_desc_t *)n->rx_ring_dma.cpu_va;
            if (mb_dwmac_desc_hw_owned(&ring[idx])) {
                break;
            }
            flen = mb_dwmac_desc_rx_len(&ring[idx]);
            uint64_t baddr = n->rx_bufs_dma.bus_addr.raw + (uint64_t)idx * SM_NIC_BUF_BYTES;
            (void)mb_dwmac_desc_encode(baddr, (uint16_t)SM_NIC_BUF_BYTES, false, true, &ring[idx]);
        } else {
            mb_spacemit_emac_desc_t *ring = (mb_spacemit_emac_desc_t *)n->rx_ring_dma.cpu_va;
            if (mb_spacemit_emac_desc_hw_owned(&ring[idx])) {
                break;
            }
            flen = mb_spacemit_emac_desc_rx_len(&ring[idx]);
            uint64_t baddr = n->rx_bufs_dma.bus_addr.raw + (uint64_t)idx * SM_NIC_BUF_BYTES;
            (void)mb_spacemit_emac_desc_encode(baddr, (uint16_t)SM_NIC_BUF_BYTES, false, true,
                                               idx + 1U == SM_NIC_RING_LEN, &ring[idx]);
        }
        if (flen > 0U && flen <= SM_NIC_BUF_BYTES && n->rx_cb != nullptr) {
            const uint8_t *frame = (const uint8_t *)n->rx_bufs_dma.cpu_va +
                                   (size_t)idx * SM_NIC_BUF_BYTES;
            n->rx_cb(n->cb_ctx, frame, flen);
        }
        n->rx_idx = (idx + 1U) % (uint32_t)SM_NIC_RING_LEN;
    }
    mb_dma_sync_stage(&n->rx_ring_dma, MB_DMA_TO_DEVICE, true);
    return true;
}

static void sm_nic_pub_revoke(void *MB_NULLABLE ctx) {
    spacemit_nic_t *n = (spacemit_nic_t *)ctx;
    if (n != nullptr) {
        if (n->detach_cb != nullptr) {
            n->detach_cb(n->cb_ctx);
        }
        mb_nic_unregister(&n->nic);
    }
}

static void sm_nic_destroy(void *MB_NULLABLE drv_state) {
    spacemit_nic_t *n = (spacemit_nic_t *)drv_state;
    if (n != nullptr) {
        if (n->unit < SM_NIC_MAX_UNITS && g_sm_nics[n->unit] == n) {
            g_sm_nics[n->unit] = nullptr;
        }
        mb_kfree(n, sizeof(spacemit_nic_t), alignof(spacemit_nic_t));
    }
}

static const mb_lease_ops_t g_sm_nic_lease_ops = {
    .name = "spacemit-nic",
    .destroy = sm_nic_destroy,
};

mb_errno_t mb_spacemit_nic_attach(const mb_graph_t *MB_NONNULL g, const mb_block_t *MB_NONNULL blk,
                                  mb_lease_t *MB_NULLABLE parent_lease) {
    if (g_sm_nic_count >= SM_NIC_MAX_UNITS) {
        return MB_ENOMEM;
    }
    const mb_reg_range_t *r0 = mb_graph_block_range(g, blk, 0U);
    if (r0 == nullptr || r0->base == 0ULL) {
        return MB_ENOENT;
    }

    uint32_t unit = g_sm_nic_count;
    bool is_dwmac = (blk->sub_model == MB_NIC_SNPS_DWMAC);
    char ifname[16];
    mb_snprintf(ifname, sizeof(ifname), "%s%u", is_dwmac ? "dwmac" : "emac", (unsigned int)unit);

    mb_lease_t *lease = nullptr;
    mb_errno_t err = mb_lease_create(ifname, parent_lease, &g_sm_nic_lease_ops, &lease);
    if (mb_is_err(err)) {
        return err;
    }
    spacemit_nic_t *n = (spacemit_nic_t *)mb_kmalloc(sizeof(spacemit_nic_t), alignof(spacemit_nic_t));
    if (n == nullptr) {
        mb_lease_end(lease, MB_END_FAILED);
        return MB_ENOMEM;
    }
    memset(n, 0, sizeof(*n));
    n->unit = unit;
    n->is_dwmac = is_dwmac;
    n->lease = lease;
    n->view = mb_memview_for_block(g, blk);
    mb_spin_init_rank(&n->lock, MB_RANK_NET_NIC);
    mb_lease_set_state(lease, n);
    mb_lease_set_bus_isolate_checked(lease, sm_nic_bus_isolate_checked, n);

    size_t map_sz = (r0->size < 8192ULL) ? 8192U : (size_t)r0->size;
    err = mb_lease_grant_regs(lease, "nic-mmio", (mb_paddr_t){ r0->base }, map_sz, MB_MEM_DEVICE,
                              &n->regs);
    if (mb_is_err(err)) {
        mb_lease_end(lease, MB_END_FAILED);
        return err;
    }

    /* Deassert APMU NIC reset if APMU controller is active. */
    (void)mb_spacemit_apmu_reset_nic((uint8_t)unit, false);

    size_t ring_bytes = SM_NIC_RING_LEN * 16U;
    size_t buf_bytes = SM_NIC_RING_LEN * SM_NIC_BUF_BYTES;
    if (mb_is_err(mb_dma_alloc_coherent(lease, &n->view, ring_bytes, &n->tx_ring_dma)) ||
        mb_is_err(mb_dma_alloc_coherent(lease, &n->view, ring_bytes, &n->rx_ring_dma)) ||
        mb_is_err(mb_dma_alloc_coherent(lease, &n->view, buf_bytes, &n->tx_bufs_dma)) ||
        mb_is_err(mb_dma_alloc_coherent(lease, &n->view, buf_bytes, &n->rx_bufs_dma))) {
        mb_lease_end(lease, MB_END_FAILED);
        return MB_ENOMEM;
    }

    /* Arm RX descriptors with low-RAM-clamped bus addresses. */
    for (uint32_t i = 0U; i < (uint32_t)SM_NIC_RING_LEN; i++) {
        uint64_t baddr = n->rx_bufs_dma.bus_addr.raw + (uint64_t)i * SM_NIC_BUF_BYTES;
        if (is_dwmac) {
            mb_dwmac_desc_t *r = (mb_dwmac_desc_t *)n->rx_ring_dma.cpu_va;
            (void)mb_dwmac_desc_encode(baddr, (uint16_t)SM_NIC_BUF_BYTES, false, true, &r[i]);
        } else {
            mb_spacemit_emac_desc_t *r = (mb_spacemit_emac_desc_t *)n->rx_ring_dma.cpu_va;
            (void)mb_spacemit_emac_desc_encode(baddr, (uint16_t)SM_NIC_BUF_BYTES, false, true,
                                               i + 1U == SM_NIC_RING_LEN, &r[i]);
        }
    }
    mb_dma_sync_stage(&n->rx_ring_dma, MB_DMA_TO_DEVICE, true);

    if (is_dwmac) {
        sm_w32(n, DWMAC_CH0_TX_BASE_HI, (uint32_t)(n->tx_ring_dma.bus_addr.raw >> 32));
        sm_w32(n, DWMAC_CH0_TX_BASE_LO, (uint32_t)(n->tx_ring_dma.bus_addr.raw & 0xffffffffULL));
        sm_w32(n, DWMAC_CH0_RX_BASE_HI, (uint32_t)(n->rx_ring_dma.bus_addr.raw >> 32));
        sm_w32(n, DWMAC_CH0_RX_BASE_LO, (uint32_t)(n->rx_ring_dma.bus_addr.raw & 0xffffffffULL));
        sm_w32(n, DWMAC_CH0_TX_RLEN, (uint32_t)(SM_NIC_RING_LEN - 1U));
        sm_w32(n, DWMAC_CH0_RX_RLEN, (uint32_t)(SM_NIC_RING_LEN - 1U));
        sm_w32(n, DWMAC_CH0_RX_TAIL,
               (uint32_t)((n->rx_ring_dma.bus_addr.raw + (SM_NIC_RING_LEN - 1U) * 16ULL) &
                          0xffffffffULL));
        sm_w32(n, DWMAC_CH0_TX_CTRL, 1U /* ST */);
        sm_w32(n, DWMAC_CH0_RX_CTRL, 1U /* SR */);
        sm_w32(n, DWMAC_MAC_CFG, 0x00000003U /* TE | RE */);
        sm_w32(n, DWMAC_CH0_IRQ_EN, (1U << 15) | (1U << 6) | (1U << 0));
    } else {
        sm_w32(n, EMAC_DMA_TX_BASE, (uint32_t)(n->tx_ring_dma.bus_addr.raw & 0xffffffffULL));
        sm_w32(n, EMAC_DMA_RX_BASE, (uint32_t)(n->rx_ring_dma.bus_addr.raw & 0xffffffffULL));
        sm_w32(n, EMAC_DMA_TX_CTRL, 1U);
        sm_w32(n, EMAC_DMA_RX_CTRL, 1U);
        sm_w32(n, EMAC_DMA_IRQ_EN, 0x00010041U);
    }

    if (blk->irq_count > 0U && blk->irq_nums[0] != 0U) {
        (void)mb_lease_grant_irq(lease, ifname, blk->irq_nums[0], sm_nic_irq, n);
    }

    memcpy(n->nic.name, ifname, sizeof(n->nic.name));
    mb_snprintf(n->nic.desc, sizeof(n->nic.desc), "%s",
                is_dwmac ? "SpacemiT K3 Synopsys DWMAC 5.40a" : "SpacemiT K1 Gigabit EMAC");
    n->nic.mac[0] = 0x02U;
    n->nic.mac[1] = 0x53U;
    n->nic.mac[2] = 0x4dU;
    n->nic.mac[3] = is_dwmac ? 0x03U : 0x01U;
    n->nic.mac[4] = 0x00U;
    n->nic.mac[5] = (uint8_t)(unit + 1U);
    n->nic.lease = lease;
    n->nic.ops = &g_sm_nic_ops;
    n->nic.priv = n;

    (void)mb_lease_grant_pub(lease, ifname, sm_nic_pub_revoke, n, nullptr);
    mb_lease_mark_live(lease);
    g_sm_nics[unit] = n;
    g_sm_nic_count++;
    mb_nic_register(&n->nic);
    mb_logf("  spacemit: %s ready (base=0x%llx dma_max=0x%llx noncoherent=%u)\n", ifname,
            (unsigned long long)r0->base, (unsigned long long)n->view.max_addr,
            n->view.cache_coherent ? 0U : 1U);
    return MB_OK;
}
