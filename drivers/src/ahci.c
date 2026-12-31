/* SPDX-License-Identifier: BSD-2-Clause */
/* Copyright (c) 2026, James R Kane */
/*
 * Layer 4 Zero-Raw AHCI 1.0+ PCIe Storage Driver (ada0..ada7).
 * Supports standard AHCI (0x01:0x06:0x01) AND Intel PCH SATA-in-RAID mode
 * (Dell OptiPlex 3060 8086:282a / 8086:a352 / 8086:2822) via BAR5 ABAR.
 * Operates strictly inside L3 leases and L3 DMA views with 10-step unbind.
 * Zero raw-boundary lines.
 */

#include <arch/platform.h>
#include <core/dma.h>
#include <core/exec.h>
#include <core/lease.h>
#include <core/mem.h>
#include <core/sysctl.h>
#include <drivers/ahci.h>
#include <drivers/block.h>
#include <drivers/pci.h>
#include <lib/m10_boards.h>
#include <mb/log.h>
#include <mb/mem.h>
#include <mb/mmio.h>
#include <stdatomic.h>

constexpr size_t AHCI_MAX_UNITS = 8U;
constexpr size_t AHCI_IO_BUF_BYTES = 65536U; /* 128 sectors max per DMA command */

/* HBA Generic Host Control registers (BAR5). */
constexpr uint32_t AHCI_REG_CAP = 0x00U;
constexpr uint32_t AHCI_REG_GHC = 0x04U;
constexpr uint32_t AHCI_REG_PI = 0x0cU;

constexpr uint32_t AHCI_GHC_AE = (1U << 31);
constexpr uint32_t AHCI_GHC_IE = (1U << 1);

/* Per-port registers at 0x100 + port * 0x80. */
constexpr uint32_t AHCI_PX_CLB = 0x00U;
constexpr uint32_t AHCI_PX_CLBU = 0x04U;
constexpr uint32_t AHCI_PX_FB = 0x08U;
constexpr uint32_t AHCI_PX_FBU = 0x0cU;
constexpr uint32_t AHCI_PX_IS = 0x10U;
constexpr uint32_t AHCI_PX_IE = 0x14U;
constexpr uint32_t AHCI_PX_CMD = 0x18U;
constexpr uint32_t AHCI_PX_TFD = 0x20U;
constexpr uint32_t AHCI_PX_SIG = 0x24U;
constexpr uint32_t AHCI_PX_SSTS = 0x28U;
constexpr uint32_t AHCI_PX_SERR = 0x30U;
constexpr uint32_t AHCI_PX_CI = 0x38U;

constexpr uint32_t AHCI_PXCMD_ST = (1U << 0);
constexpr uint32_t AHCI_PXCMD_FRE = (1U << 4);
constexpr uint32_t AHCI_PXCMD_FR = (1U << 14);
constexpr uint32_t AHCI_PXCMD_CR = (1U << 15);

constexpr uint32_t AHCI_SIG_ATA = 0x00000101U;

typedef struct {
    uint16_t flags; /* bits [4:0] = CFL (dwords), bit 6 = W (write) */
    uint16_t prdtl;
    uint32_t prdbc;
    uint32_t ctba;
    uint32_t ctbau;
    uint32_t rsvd[4];
} ahci_cmd_hdr_t;
static_assert(sizeof(ahci_cmd_hdr_t) == 32U);

typedef struct {
    uint32_t dba;
    uint32_t dbau;
    uint32_t rsvd;
    uint32_t dbc; /* bits [21:0] = byte count - 1 */
} ahci_prdt_t;
static_assert(sizeof(ahci_prdt_t) == 16U);

typedef struct {
    uint8_t cfis[64];
    uint8_t acmd[16];
    uint8_t rsvd[48];
    ahci_prdt_t prdt[16];
} ahci_cmd_tbl_t;
static_assert(sizeof(ahci_cmd_tbl_t) == 128U + 16U * 16U);

typedef struct {
    uint32_t unit;
    uint32_t port;
    bool raid_mode;
    mb_pci_dev_t pci;
    mb_lease_t *MB_NONNULL lease;
    mb_memview_t view;
    mb_live_regs_t regs;
    uint32_t sector_size;
    uint64_t media_size;
    char model[44];

    mb_dma_map_t clb_dma; /* 4 KiB: Command List (0..1023), FIS (1024..1279), Cmd Table (2048..4095) */
    mb_dma_map_t io_dma;  /* 64 KiB DMA I/O buffer */

    mb_spinlock_t lock;
    bool stopped MB_GUARDED_BY(lock);
    mb_block_dev_t bdev;
} ahci_port_dev_t;

static ahci_port_dev_t *MB_NULLABLE g_ahci_units[AHCI_MAX_UNITS];
static uint32_t g_ahci_count = 0U;
static bool g_ahci_any_raid = false;
static bool g_ahci_sysctl_reg = false;
static mb_lease_t *MB_NULLABLE g_ahci_sysctl_lease = nullptr;

static inline uint32_t ahci_r32(const ahci_port_dev_t *MB_NONNULL a, uint32_t off) {
    mb_live_regs_acquire(&a->regs);
    uint32_t v = mb_reg_read32(&a->regs, ((mb_reg_ro32_t){ .offset = off }));
    mb_live_regs_release(&a->regs);
    return v;
}

static inline void ahci_w32(const ahci_port_dev_t *MB_NONNULL a, uint32_t off, uint32_t val) {
    mb_live_regs_acquire(&a->regs);
    mb_reg_write32(&a->regs, ((mb_reg_rw32_t){ .offset = off }), val);
    mb_live_regs_release(&a->regs);
}

static inline uint32_t port_off(uint32_t port, uint32_t reg) {
    return 0x100U + port * 0x80U + reg;
}

static void ahci_stop_port(const ahci_port_dev_t *MB_NONNULL a) {
    uint32_t po = port_off(a->port, AHCI_PX_CMD);
    uint32_t cmd = ahci_r32(a, po);
    cmd &= ~(AHCI_PXCMD_ST | AHCI_PXCMD_FRE);
    ahci_w32(a, po, cmd);
    for (uint32_t i = 0U; i < 100000U; i++) {
        uint32_t v = ahci_r32(a, po);
        if ((v & (AHCI_PXCMD_FR | AHCI_PXCMD_CR)) == 0U) {
            break;
        }
        mb_platform_cpu_relax();
    }
}

static void ahci_start_port(const ahci_port_dev_t *MB_NONNULL a) {
    uint32_t po = port_off(a->port, AHCI_PX_CMD);
    for (uint32_t i = 0U; i < 100000U; i++) {
        if ((ahci_r32(a, po) & AHCI_PXCMD_CR) == 0U) {
            break;
        }
        mb_platform_cpu_relax();
    }
    uint32_t cmd = ahci_r32(a, po);
    cmd |= AHCI_PXCMD_FRE;
    ahci_w32(a, po, cmd);
    cmd |= AHCI_PXCMD_ST;
    ahci_w32(a, po, cmd);
}

static mb_errno_t ahci_exec_cmd(ahci_port_dev_t *MB_NONNULL a, uint8_t ata_cmd, uint64_t lba,
                                uint16_t count, bool is_write, size_t xfer_bytes)
    MB_REQUIRES(&a->lock) {
    if (a->stopped) {
        return MB_ENXIO;
    }
    /* Wait until port is not busy (BSY=0x80 | DRQ=0x08). */
    for (uint32_t i = 0U; i < 200000U; i++) {
        uint32_t tfd = ahci_r32(a, port_off(a->port, AHCI_PX_TFD));
        if ((tfd & 0x88U) == 0U) {
            break;
        }
        mb_platform_cpu_relax();
    }

    uint8_t *base = (uint8_t *)a->clb_dma.cpu_va;
    if (base == nullptr) {
        return MB_ENXIO;
    }
    ahci_cmd_hdr_t *hdr = (ahci_cmd_hdr_t *)base;
    ahci_cmd_tbl_t *tbl = (ahci_cmd_tbl_t *)(base + 2048U);
    memset(hdr, 0, sizeof(*hdr));
    memset(tbl, 0, sizeof(*tbl));

    uint64_t tbl_ba = a->clb_dma.bus_addr.raw + 2048ULL;
    hdr->flags = (uint16_t)(5U | (is_write ? (1U << 6) : 0U)); /* 5 dwords H2D FIS */
    hdr->prdtl = (xfer_bytes > 0U) ? 1U : 0U;
    hdr->ctba = (uint32_t)(tbl_ba & 0xffffffffULL);
    hdr->ctbau = (uint32_t)(tbl_ba >> 32);

    /* Construct Register Host-to-Device FIS (type 0x27). */
    tbl->cfis[0] = 0x27U;
    tbl->cfis[1] = 0x80U; /* Command bit */
    tbl->cfis[2] = ata_cmd;
    tbl->cfis[4] = (uint8_t)(lba & 0xffULL);
    tbl->cfis[5] = (uint8_t)((lba >> 8) & 0xffULL);
    tbl->cfis[6] = (uint8_t)((lba >> 16) & 0xffULL);
    tbl->cfis[7] = 0x40U; /* LBA mode */
    tbl->cfis[8] = (uint8_t)((lba >> 24) & 0xffULL);
    tbl->cfis[9] = (uint8_t)((lba >> 32) & 0xffULL);
    tbl->cfis[10] = (uint8_t)((lba >> 40) & 0xffULL);
    tbl->cfis[12] = (uint8_t)(count & 0xffU);
    tbl->cfis[13] = (uint8_t)(count >> 8);

    if (xfer_bytes > 0U) {
        uint64_t buf_ba = a->io_dma.bus_addr.raw;
        tbl->prdt[0].dba = (uint32_t)(buf_ba & 0xffffffffULL);
        tbl->prdt[0].dbau = (uint32_t)(buf_ba >> 32);
        tbl->prdt[0].dbc = (uint32_t)(xfer_bytes - 1U) | (1U << 31);
        mb_dma_sync_stage(&a->io_dma, is_write ? MB_DMA_TO_DEVICE : MB_DMA_FROM_DEVICE, true);
    }
    mb_dma_sync_stage(&a->clb_dma, MB_DMA_TO_DEVICE, true);

    ahci_w32(a, port_off(a->port, AHCI_PX_IS), 0xffffffffU);
    ahci_w32(a, port_off(a->port, AHCI_PX_CI), 1U);

    for (uint32_t spins = 0U; spins < 5000000U; spins++) {
        uint32_t ci = ahci_r32(a, port_off(a->port, AHCI_PX_CI));
        if ((ci & 1U) == 0U) {
            uint32_t is = ahci_r32(a, port_off(a->port, AHCI_PX_IS));
            ahci_w32(a, port_off(a->port, AHCI_PX_IS), is);
            if (xfer_bytes > 0U && !is_write) {
                mb_dma_sync_stage(&a->io_dma, MB_DMA_FROM_DEVICE, false);
            }
            if ((is & (1U << 30)) != 0U) { /* TFES */
                return MB_EIO;
            }
            uint32_t tfd = ahci_r32(a, port_off(a->port, AHCI_PX_TFD));
            if ((tfd & 0x01U) != 0U) { /* ERR */
                return MB_EIO;
            }
            return MB_OK;
        }
        mb_platform_cpu_relax();
    }
    return MB_ETIMEDOUT;
}

static mb_errno_t ahci_blk_io(mb_block_dev_t *MB_NONNULL dev, enum mb_blk_op op, uint64_t byte_off,
                              void *MB_NULLABLE buf, size_t len, mb_sleepable_t *MB_NONNULL ctx)
    MB_REQUIRES(ctx) {
    (void)ctx;
    ahci_port_dev_t *a = (ahci_port_dev_t *)dev->priv;
    if (a == nullptr) {
        return MB_ENXIO;
    }
    if (mb_is_err(mb_lease_enter(a->lease))) {
        return MB_ENXIO;
    }

    mb_errno_t err = MB_OK;
    if (op == MB_BLK_DISCARD) {
        mb_lease_leave(a->lease);
        return MB_ENOTSUP;
    }
    if (op == MB_BLK_FLUSH) {
        mb_spin_lock(&a->lock);
        err = ahci_exec_cmd(a, 0xeaU /* FLUSH CACHE EXT */, 0ULL, 0U, false, 0U);
        mb_spin_unlock(&a->lock);
        mb_lease_leave(a->lease);
        return err;
    }
    if (buf == nullptr || (byte_off % a->sector_size) != 0ULL || (len % a->sector_size) != 0U ||
        byte_off > a->media_size || len > a->media_size - byte_off) {
        mb_lease_leave(a->lease);
        return MB_EINVAL;
    }

    uint8_t *ubuf = (uint8_t *)buf;
    size_t done = 0U;
    while (done < len) {
        size_t chunk = len - done;
        if (chunk > AHCI_IO_BUF_BYTES) {
            chunk = AHCI_IO_BUF_BYTES;
        }
        uint64_t lba = (byte_off + done) / a->sector_size;
        uint16_t cnt = (uint16_t)(chunk / a->sector_size);

        mb_spin_lock(&a->lock);
        if (a->stopped || a->io_dma.cpu_va == nullptr) {
            mb_spin_unlock(&a->lock);
            err = MB_ENXIO;
            break;
        }
        if (op == MB_BLK_WRITE) {
            memcpy(a->io_dma.cpu_va, ubuf + done, chunk);
            err = ahci_exec_cmd(a, 0x35U /* WRITE DMA EXT */, lba, cnt, true, chunk);
        } else {
            err = ahci_exec_cmd(a, 0x25U /* READ DMA EXT */, lba, cnt, false, chunk);
            if (mb_is_ok(err)) {
                memcpy(ubuf + done, a->io_dma.cpu_va, chunk);
            }
        }
        mb_spin_unlock(&a->lock);
        if (mb_is_err(err)) {
            break;
        }
        done += chunk;
    }

    mb_lease_leave(a->lease);
    return err;
}

static const mb_block_ops_t g_ahci_blk_ops = {
    .io = ahci_blk_io,
};

static void ahci_lease_stop(mb_lease_t *MB_NONNULL lease, void *MB_NULLABLE drv_state,
                            enum mb_end_cause cause) {
    (void)lease;
    (void)cause;
    ahci_port_dev_t *a = (ahci_port_dev_t *)drv_state;
    if (a != nullptr) {
        ahci_stop_port(a);
    }
}

static void ahci_lease_fail(mb_lease_t *MB_NONNULL lease, void *MB_NULLABLE drv_state,
                            mb_errno_t err) {
    (void)lease;
    (void)err;
    ahci_port_dev_t *a = (ahci_port_dev_t *)drv_state;
    if (a != nullptr) {
        mb_spin_lock(&a->lock);
        a->stopped = true;
        mb_spin_unlock(&a->lock);
        mb_block_notify_detach(&a->bdev);
    }
}

static void ahci_lease_destroy(void *MB_NULLABLE drv_state) {
    ahci_port_dev_t *a = (ahci_port_dev_t *)drv_state;
    if (a != nullptr) {
        if (a->unit < AHCI_MAX_UNITS && g_ahci_units[a->unit] == a) {
            g_ahci_units[a->unit] = nullptr;
        }
        mb_kfree(a, sizeof(*a), alignof(ahci_port_dev_t));
    }
}

static const mb_lease_ops_t g_ahci_lease_ops = {
    .name = "ahci",
    .stop = ahci_lease_stop,
    .fail_inflight = ahci_lease_fail,
    .destroy = ahci_lease_destroy,
};

static mb_errno_t ahci_sysctl_cb(void *MB_NULLABLE opaque, uint32_t arg,
                                 mb_sysctl_req_t *MB_NONNULL req, mb_sleepable_t *MB_NONNULL ctx) {
    (void)opaque;
    (void)ctx;
    if (arg == 2U) {
        int32_t unit = -1;
        uint32_t rem = 0U;
        if (mb_sysctl_in_i32(req, &unit) && unit >= 0) {
            mb_errno_t err = mb_ahci_force_unbind((uint32_t)unit, &rem);
            if (mb_is_err(err)) {
                return err;
            }
            return mb_sysctl_out_u32(req, rem);
        }
        return mb_sysctl_out_u32(req, 0U);
    }
    uint32_t v = (arg == 0U) ? g_ahci_count : (g_ahci_any_raid ? 1U : 0U);
    return mb_sysctl_out_u32(req, v);
}

static void ahci_register_sysctls(void) {
    if (g_ahci_sysctl_reg) {
        return;
    }
    static const mb_lease_ops_t ops = { .name = "ahci-sysctl" };
    if (mb_is_err(mb_lease_create("ahci-sysctl", nullptr, &ops, &g_ahci_sysctl_lease))) {
        return;
    }
    mb_lease_mark_live(g_ahci_sysctl_lease);
    mb_sysctl_desc_t n0 = {
        .name = "hw.ahci.units",
        .descr = "Attached AHCI SATA block units (ada*)",
        .type = MB_SYSCTL_UINT,
        .flags = MB_SYSCTL_RD,
        .handler = ahci_sysctl_cb,
        .opaque = g_ahci_sysctl_lease,
        .arg = 0U,
        .lease = g_ahci_sysctl_lease,
    };
    mb_sysctl_desc_t n1 = {
        .name = "hw.ahci.raid_mode",
        .descr = "Intel PCH SATA-in-RAID mode detected (OptiPlex 3060)",
        .type = MB_SYSCTL_UINT,
        .flags = MB_SYSCTL_RD,
        .handler = ahci_sysctl_cb,
        .opaque = g_ahci_sysctl_lease,
        .arg = 1U,
        .lease = g_ahci_sysctl_lease,
    };
    mb_sysctl_desc_t n2 = {
        .name = "hw.ahci.force_unbind",
        .descr = "Force 10-step lease unbind on AHCI unit index",
        .type = MB_SYSCTL_UINT,
        .flags = MB_SYSCTL_RD | MB_SYSCTL_WR,
        .handler = ahci_sysctl_cb,
        .opaque = g_ahci_sysctl_lease,
        .arg = 2U,
        .lease = g_ahci_sysctl_lease,
    };
    (void)mb_sysctl_register(&n0, nullptr);
    (void)mb_sysctl_register(&n1, nullptr);
    (void)mb_sysctl_register(&n2, nullptr);
    g_ahci_sysctl_reg = true;
}

mb_errno_t mb_ahci_attach(const mb_pci_dev_t *MB_NONNULL pdev) {
    bool raid_mode = false;
    if (!mb_ahci_is_supported_pci(pdev->vendor_id, pdev->device_id, pdev->class_code,
                                  pdev->subclass, pdev->progif, &raid_mode)) {
        return MB_ENOTSUP;
    }
    if (pdev->bar_is_io[5] || pdev->bar_pa[5] == 0ULL) {
        return MB_ENOENT;
    }
    if (raid_mode) {
        g_ahci_any_raid = true;
    }
    ahci_register_sysctls();

    /* Probe implemented ports via a temporary controller lease window. */
    static const mb_lease_ops_t probe_ops = { .name = "ahci-probe" };
    mb_lease_t *probe_lease = nullptr;
    if (mb_is_err(mb_lease_create("ahci-probe", pdev->bus_lease, &probe_ops, &probe_lease))) {
        return MB_ENOMEM;
    }
    mb_live_regs_t abar = {};
    size_t abar_sz = (pdev->bar_size[5] >= 0x1100ULL) ? (size_t)pdev->bar_size[5] : 0x2000U;
    if (mb_is_err(mb_lease_grant_regs(probe_lease, "ahci-abar", (mb_paddr_t){ pdev->bar_pa[5] },
                                      abar_sz, MB_MEM_DEVICE, &abar))) {
        mb_lease_end(probe_lease, MB_END_FAILED);
        return MB_EIO;
    }
    mb_lease_mark_live(probe_lease);

    mb_live_regs_acquire(&abar);
    uint32_t ghc = mb_reg_read32(&abar, ((mb_reg_ro32_t){ .offset = AHCI_REG_GHC }));
    mb_reg_write32(&abar, ((mb_reg_rw32_t){ .offset = AHCI_REG_GHC }),
                   (ghc | AHCI_GHC_AE) & ~AHCI_GHC_IE);
    uint32_t pi = mb_reg_read32(&abar, ((mb_reg_ro32_t){ .offset = AHCI_REG_PI }));
    uint32_t cap = mb_reg_read32(&abar, ((mb_reg_ro32_t){ .offset = AHCI_REG_CAP }));
    mb_live_regs_release(&abar);

    uint32_t max_ports = (cap & 0x1fU) + 1U;
    uint32_t attached = 0U;

    for (uint32_t p = 0U; p < max_ports && p < 32U && g_ahci_count < AHCI_MAX_UNITS; p++) {
        if ((pi & (1U << p)) == 0U) {
            continue;
        }
        mb_live_regs_acquire(&abar);
        uint32_t ssts = mb_reg_read32(&abar, ((mb_reg_ro32_t){ .offset = port_off(p, AHCI_PX_SSTS) }));
        uint32_t sig = mb_reg_read32(&abar, ((mb_reg_ro32_t){ .offset = port_off(p, AHCI_PX_SIG) }));
        mb_live_regs_release(&abar);
        /*
         * Accept DET==3 (device present & PHY established). On firmware that did not
         * run AhciDxe (e.g. ARM64/RISC-V EDK2 or secondary PCH ports), PxSIG remains
         * 0xffffffff/0 until FRE is set and the initial D2H FIS arrives.
         */
        bool sig_ok = (sig == AHCI_SIG_ATA || sig == 0xffffffffU || sig == 0U);
        if ((ssts & 0x0fU) != 3U || !sig_ok) {
            continue;
        }

        ahci_port_dev_t *a =
            (ahci_port_dev_t *)mb_kmalloc(sizeof(ahci_port_dev_t), alignof(ahci_port_dev_t));
        if (a == nullptr) {
            continue;
        }
        memset(a, 0, sizeof(*a));
        a->unit = g_ahci_count;
        a->port = p;
        a->raid_mode = raid_mode;
        a->pci = *pdev;
        mb_spin_init_rank(&a->lock, MB_RANK_AHCI);

        char lname[24];
        mb_snprintf(lname, sizeof(lname), "ahci-ada%u", (unsigned int)a->unit);
        if (mb_is_err(mb_lease_create(lname, pdev->bus_lease, &g_ahci_lease_ops, &a->lease))) {
            mb_kfree(a, sizeof(*a), alignof(ahci_port_dev_t));
            continue;
        }
        mb_lease_set_state(a->lease, a);
        mb_lease_set_bus_isolate(a->lease, mb_pci_isolate_dev, &a->pci);

        if (mb_is_err(mb_lease_grant_regs(a->lease, "abar", (mb_paddr_t){ pdev->bar_pa[5] },
                                          abar_sz, MB_MEM_DEVICE, &a->regs))) {
            mb_lease_end(a->lease, MB_END_FAILED);
            continue;
        }

        a->view = mb_memview_for_pci(pdev->bus, pdev->dev, pdev->func);
        if (mb_is_err(mb_dma_alloc_coherent(a->lease, &a->view, 4096U, &a->clb_dma)) ||
            mb_is_err(mb_dma_alloc_coherent(a->lease, &a->view, AHCI_IO_BUF_BYTES, &a->io_dma))) {
            mb_lease_end(a->lease, MB_END_FAILED);
            continue;
        }
        memset(a->clb_dma.cpu_va, 0, 4096U);
        memset(a->io_dma.cpu_va, 0, AHCI_IO_BUF_BYTES);

        ahci_stop_port(a);
        uint64_t clb_ba = a->clb_dma.bus_addr.raw;
        uint64_t fb_ba = clb_ba + 1024ULL;
        ahci_w32(a, port_off(p, AHCI_PX_CLB), (uint32_t)(clb_ba & 0xffffffffULL));
        ahci_w32(a, port_off(p, AHCI_PX_CLBU), (uint32_t)(clb_ba >> 32));
        ahci_w32(a, port_off(p, AHCI_PX_FB), (uint32_t)(fb_ba & 0xffffffffULL));
        ahci_w32(a, port_off(p, AHCI_PX_FBU), (uint32_t)(fb_ba >> 32));
        ahci_w32(a, port_off(p, AHCI_PX_SERR), 0xffffffffU);
        ahci_w32(a, port_off(p, AHCI_PX_IS), 0xffffffffU);
        ahci_w32(a, port_off(p, AHCI_PX_IE), 0U);
        ahci_start_port(a);

        mb_spin_lock(&a->lock);
        mb_errno_t ierr = ahci_exec_cmd(a, 0xecU /* IDENTIFY DEVICE */, 0ULL, 0U, false, 512U);
        mb_spin_unlock(&a->lock);
        if (mb_is_err(ierr)) {
            mb_lease_end(a->lease, MB_END_FAILED);
            continue;
        }

        uint64_t nsec = 0ULL;
        uint32_t sec_sz = 512U;
        uint16_t id_words[256];
        memcpy(id_words, a->io_dma.cpu_va, sizeof(id_words));
        mb_ahci_identify_parse(id_words, &nsec, &sec_sz, a->model);
        if (nsec == 0ULL || sec_sz == 0U) {
            mb_lease_end(a->lease, MB_END_FAILED);
            continue;
        }

        a->sector_size = sec_sz;
        a->media_size = nsec * (uint64_t)sec_sz;
        mb_snprintf(a->bdev.name, sizeof(a->bdev.name), "ada%u", (unsigned int)a->unit);
        a->bdev.media_size = a->media_size;
        a->bdev.sector_size = a->sector_size;
        a->bdev.read_only = false;
        a->bdev.has_flush = true;
        a->bdev.lease = a->lease;
        a->bdev.ops = &g_ahci_blk_ops;
        a->bdev.priv = a;

        g_ahci_units[a->unit] = a;
        g_ahci_count++;
        attached++;
        mb_lease_mark_live(a->lease);
        mb_logf("  ahci: %s port=%u %llu MiB (%uB/sec) model='%s'%s\n", a->bdev.name,
                (unsigned int)p, (unsigned long long)(a->media_size / (1024ULL * 1024ULL)),
                (unsigned int)a->sector_size, a->model, raid_mode ? " [Intel RAID-mode]" : "");
        mb_block_notify_attach(&a->bdev);
    }

    mb_lease_end(probe_lease, MB_END_ASKED);
    return (attached > 0U) ? MB_OK : MB_ENOENT;
}

mb_errno_t mb_ahci_force_unbind(uint32_t unit, uint32_t *MB_NONNULL out_ledger_rem) {
    *out_ledger_rem = 0U;
    if (unit >= AHCI_MAX_UNITS || g_ahci_units[unit] == nullptr) {
        return MB_ENOENT;
    }
    ahci_port_dev_t *a = g_ahci_units[unit];
    mb_lease_t *l = a->lease;
    mb_lease_end(l, MB_END_GONE);
    *out_ledger_rem = mb_lease_ledger_count(l);
    return MB_OK;
}

size_t mb_ahci_count(void) {
    return g_ahci_count;
}

bool mb_ahci_any_raid_mode(void) {
    return g_ahci_any_raid;
}
