/* SPDX-License-Identifier: BSD-2-Clause */
/* Copyright (c) 2026, James R Kane */
/*
 * Layer 4 Zero-Raw SDHCI 3.0 Host Controller Driver (PCI sdhci-pci & MMIO).
 * Initializes SD/SDHC cards (CMD0/8/55+41/2/3/9/7/16) and exposes mmcsd<n>
 * block devices to GEOM via PIO data-port transfers. Zero raw-boundary lines.
 */

#include <arch/platform.h>
#include <core/exec.h>
#include <core/lease.h>
#include <core/mem.h>
#include <drivers/block.h>
#include <drivers/pci.h>
#include <drivers/sdhci.h>
#include <mb/log.h>
#include <mb/mem.h>
#include <mb/mmio.h>

constexpr size_t SDHCI_MAX_UNITS = 4U;

constexpr uint32_t SDHCI_BLKSIZE = 0x04U;
constexpr uint32_t SDHCI_BLKCNT = 0x06U;
constexpr uint32_t SDHCI_ARG = 0x08U;
constexpr uint32_t SDHCI_XFERMODE = 0x0cU;
constexpr uint32_t SDHCI_CMD = 0x0eU;
constexpr uint32_t SDHCI_RESP0 = 0x10U;
constexpr uint32_t SDHCI_RESP1 = 0x14U;
constexpr uint32_t SDHCI_RESP2 = 0x18U;
constexpr uint32_t SDHCI_RESP3 = 0x1cU;
constexpr uint32_t SDHCI_DATA = 0x20U;
constexpr uint32_t SDHCI_PRESENT = 0x24U;
constexpr uint32_t SDHCI_PWRCTL = 0x29U;
constexpr uint32_t SDHCI_CLKCTL = 0x2cU;
constexpr uint32_t SDHCI_TMOUT = 0x2eU;
constexpr uint32_t SDHCI_SWRST = 0x2fU;
constexpr uint32_t SDHCI_INTSTS = 0x30U;
constexpr uint32_t SDHCI_ERRSTS = 0x32U;
constexpr uint32_t SDHCI_INTEN = 0x34U;
constexpr uint32_t SDHCI_ERREN = 0x36U;

typedef struct {
    uint32_t unit;
    uint32_t quirks;
    mb_pci_dev_t pci;
    bool is_pci;
    mb_lease_t *MB_NONNULL lease;
    mb_live_regs_t regs;
    uint32_t rca;
    bool sdhc;
    uint64_t media_size;
    mb_spinlock_t io_lock;
    mb_block_dev_t bdev;
} sdhci_ctrl_t;

static sdhci_ctrl_t *MB_NULLABLE g_sdhci_units[SDHCI_MAX_UNITS];
static uint32_t g_sdhci_count = 0U;

static inline uint16_t sd_r16(const sdhci_ctrl_t *MB_NONNULL s, uint32_t off) {
    mb_live_regs_acquire(&s->regs);
    uint16_t v = mb_reg_read16(&s->regs, ((mb_reg_ro16_t){ .offset = off }));
    mb_live_regs_release(&s->regs);
    return v;
}

static inline uint32_t sd_r32(const sdhci_ctrl_t *MB_NONNULL s, uint32_t off) {
    mb_live_regs_acquire(&s->regs);
    uint32_t v = mb_reg_read32(&s->regs, ((mb_reg_ro32_t){ .offset = off }));
    mb_live_regs_release(&s->regs);
    return v;
}

static inline void sd_w8(const sdhci_ctrl_t *MB_NONNULL s, uint32_t off, uint8_t v) {
    mb_live_regs_acquire(&s->regs);
    mb_reg_write8(&s->regs, ((mb_reg_rw8_t){ .offset = off }), v);
    mb_live_regs_release(&s->regs);
}

static inline void sd_w16(const sdhci_ctrl_t *MB_NONNULL s, uint32_t off, uint16_t v) {
    mb_live_regs_acquire(&s->regs);
    mb_reg_write16(&s->regs, ((mb_reg_rw16_t){ .offset = off }), v);
    mb_live_regs_release(&s->regs);
}

static inline void sd_w32(const sdhci_ctrl_t *MB_NONNULL s, uint32_t off, uint32_t v) {
    mb_live_regs_acquire(&s->regs);
    mb_reg_write32(&s->regs, ((mb_reg_rw32_t){ .offset = off }), v);
    mb_live_regs_release(&s->regs);
}

static mb_errno_t sdhci_send_cmd(const sdhci_ctrl_t *MB_NONNULL s, uint8_t cmd_idx, uint32_t arg,
                                 uint16_t flags, uint32_t *MB_NULLABLE resp) {
    for (uint32_t i = 0U; i < 200000U; i++) {
        if ((sd_r32(s, SDHCI_PRESENT) & 0x03U) == 0U) {
            break;
        }
        mb_platform_cpu_relax();
    }
    sd_w16(s, SDHCI_INTSTS, 0xffffU);
    sd_w16(s, SDHCI_ERRSTS, 0xffffU);
    sd_w32(s, SDHCI_ARG, arg);
    sd_w16(s, SDHCI_CMD, (uint16_t)(((uint16_t)cmd_idx << 8) | flags));

    for (uint32_t i = 0U; i < 500000U; i++) {
        uint16_t is = sd_r16(s, SDHCI_INTSTS);
        uint16_t es = sd_r16(s, SDHCI_ERRSTS);
        if (es != 0U) {
            sd_w16(s, SDHCI_ERRSTS, es);
            sd_w8(s, SDHCI_SWRST, 0x06U); /* reset cmd + dat lines */
            return MB_EIO;
        }
        if ((is & 0x0001U /* CMD_COMPLETE */) != 0U) {
            sd_w16(s, SDHCI_INTSTS, 0x0001U);
            if (resp != nullptr) {
                resp[0] = sd_r32(s, SDHCI_RESP0);
                resp[1] = sd_r32(s, SDHCI_RESP1);
                resp[2] = sd_r32(s, SDHCI_RESP2);
                resp[3] = sd_r32(s, SDHCI_RESP3);
            }
            return MB_OK;
        }
        mb_platform_cpu_relax();
    }
    return MB_ETIMEDOUT;
}

static mb_errno_t sdhci_rw_sector(const sdhci_ctrl_t *MB_NONNULL s, bool is_write, uint64_t lba,
                                  uint8_t *MB_NONNULL buf) {
    uint32_t addr = s->sdhc ? (uint32_t)lba : (uint32_t)(lba * 512ULL);
    sd_w16(s, SDHCI_BLKSIZE, 512U);
    sd_w16(s, SDHCI_BLKCNT, 1U);
    sd_w16(s, SDHCI_XFERMODE, is_write ? 0x0000U : 0x0010U /* READ */);

    uint8_t cmd = is_write ? 24U : 17U;
    uint32_t resp[4] = {};
    mb_errno_t err = sdhci_send_cmd(s, cmd, addr, 0x003aU /* DATA|CRC|IDX|R1 */, resp);
    if (mb_is_err(err)) {
        return err;
    }

    uint16_t wait_bit = is_write ? 0x0010U /* BUF_WR_RDY */ : 0x0020U /* BUF_RD_RDY */;
    bool ready = false;
    for (uint32_t i = 0U; i < 500000U; i++) {
        uint16_t is = sd_r16(s, SDHCI_INTSTS);
        uint16_t es = sd_r16(s, SDHCI_ERRSTS);
        if (es != 0U) {
            sd_w16(s, SDHCI_ERRSTS, es);
            return MB_EIO;
        }
        if ((is & wait_bit) != 0U) {
            sd_w16(s, SDHCI_INTSTS, wait_bit);
            ready = true;
            break;
        }
        mb_platform_cpu_relax();
    }
    if (!ready) {
        return MB_ETIMEDOUT;
    }

    if (is_write) {
        for (size_t i = 0U; i < 128U; i++) {
            uint32_t w = (uint32_t)buf[i * 4U + 0U] | ((uint32_t)buf[i * 4U + 1U] << 8) |
                         ((uint32_t)buf[i * 4U + 2U] << 16) | ((uint32_t)buf[i * 4U + 3U] << 24);
            sd_w32(s, SDHCI_DATA, w);
        }
    } else {
        for (size_t i = 0U; i < 128U; i++) {
            uint32_t w = sd_r32(s, SDHCI_DATA);
            buf[i * 4U + 0U] = (uint8_t)(w & 0xffU);
            buf[i * 4U + 1U] = (uint8_t)((w >> 8) & 0xffU);
            buf[i * 4U + 2U] = (uint8_t)((w >> 16) & 0xffU);
            buf[i * 4U + 3U] = (uint8_t)((w >> 24) & 0xffU);
        }
    }

    for (uint32_t i = 0U; i < 500000U; i++) {
        uint16_t is = sd_r16(s, SDHCI_INTSTS);
        if ((is & 0x0002U /* XFER_COMPLETE */) != 0U) {
            sd_w16(s, SDHCI_INTSTS, 0x0002U);
            return MB_OK;
        }
        mb_platform_cpu_relax();
    }
    return MB_ETIMEDOUT;
}

static mb_errno_t sdhci_io(mb_block_dev_t *MB_NONNULL dev, enum mb_blk_op op, uint64_t byte_off,
                           void *MB_NULLABLE buf, size_t len, mb_sleepable_t *MB_NONNULL ctx)
    MB_REQUIRES(ctx) {
    (void)ctx;
    sdhci_ctrl_t *s = (sdhci_ctrl_t *)dev->priv;
    if (s == nullptr) {
        return MB_ENXIO;
    }
    if (op == MB_BLK_DISCARD) {
        return MB_ENOTSUP;
    }
    if (op == MB_BLK_FLUSH) {
        return MB_OK;
    }
    if (buf == nullptr || len == 0U || (byte_off & 511ULL) != 0ULL || (len & 511U) != 0U ||
        byte_off + len > dev->media_size) {
        return MB_EINVAL;
    }
    mb_errno_t gerr = mb_lease_enter(s->lease);
    if (mb_is_err(gerr)) {
        return gerr;
    }

    mb_spin_lock(&s->io_lock);
    uint8_t *ptr = (uint8_t *)buf;
    mb_errno_t err = MB_OK;
    for (size_t off = 0U; off < len; off += 512U) {
        err = sdhci_rw_sector(s, op == MB_BLK_WRITE, (byte_off + off) / 512ULL, ptr + off);
        if (mb_is_err(err)) {
            break;
        }
    }
    mb_spin_unlock(&s->io_lock);
    mb_lease_leave(s->lease);
    return err;
}

static const mb_block_ops_t g_sdhci_blk_ops = {
    .io = sdhci_io,
};

static void sdhci_pub_revoke(void *MB_NULLABLE ctx) {
    sdhci_ctrl_t *s = (sdhci_ctrl_t *)ctx;
    if (s != nullptr) {
        mb_block_notify_detach(&s->bdev);
    }
}

static void sdhci_destroy(void *MB_NULLABLE drv_state) {
    sdhci_ctrl_t *s = (sdhci_ctrl_t *)drv_state;
    if (s != nullptr) {
        if (s->unit < SDHCI_MAX_UNITS && g_sdhci_units[s->unit] == s) {
            g_sdhci_units[s->unit] = nullptr;
        }
        mb_kfree(s, sizeof(sdhci_ctrl_t), alignof(sdhci_ctrl_t));
    }
}

static const mb_lease_ops_t g_sdhci_lease_ops = {
    .name = "sdhci",
    .destroy = sdhci_destroy,
};

static mb_errno_t sdhci_init_common(sdhci_ctrl_t *MB_NONNULL s, mb_paddr_t base_pa, size_t size) {
    if (mb_is_err(mb_lease_grant_regs(s->lease, "sdhci-mmio", base_pa, size < 4096U ? 4096U : size,
                                      MB_MEM_DEVICE, &s->regs))) {
        return MB_EIO;
    }

    sd_w8(s, SDHCI_SWRST, 0x01U /* RESET_ALL */);
    for (uint32_t i = 0U; i < 100000U; i++) {
        mb_live_regs_acquire(&s->regs);
        uint8_t r = mb_reg_read8(&s->regs, ((mb_reg_ro8_t){ .offset = SDHCI_SWRST }));
        mb_live_regs_release(&s->regs);
        if ((r & 0x01U) == 0U) {
            break;
        }
        mb_platform_cpu_relax();
    }

    sd_w8(s, SDHCI_PWRCTL, 0x0fU /* 3.3V + Bus Power */);
    sd_w16(s, SDHCI_CLKCTL, 0x0001U /* Internal Clock Enable */);
    for (uint32_t i = 0U; i < 100000U; i++) {
        if ((sd_r16(s, SDHCI_CLKCTL) & 0x0002U) != 0U) {
            break;
        }
        mb_platform_cpu_relax();
    }
    sd_w16(s, SDHCI_CLKCTL, 0x0007U /* SD Clock Enable */);
    sd_w8(s, SDHCI_TMOUT, (s->quirks & MB_SDHCI_QUIRK_BROKEN_TIMEOUT) != 0U ? 0x0eU : 0x0eU);
    sd_w16(s, SDHCI_INTEN, 0xffffU);
    sd_w16(s, SDHCI_ERREN, 0xffffU);

    uint32_t pres = sd_r32(s, SDHCI_PRESENT);
    if ((pres & (1U << 16) /* CARD_INSERTED */) == 0U) {
        return MB_ENOENT;
    }

    /* SD card identification sequence. */
    uint32_t resp[4] = {};
    if (mb_is_err(sdhci_send_cmd(s, 0U, 0U, 0x0000U, nullptr))) {
        return MB_EIO;
    }
    (void)sdhci_send_cmd(s, 8U, 0x000001aaU, 0x001aU /* R7 */, resp);

    uint32_t ocr = 0U;
    for (uint32_t i = 0U; i < 200U; i++) {
        if (mb_is_err(sdhci_send_cmd(s, 55U, 0U, 0x001aU /* R1 */, resp))) {
            return MB_EIO;
        }
        if (mb_is_ok(sdhci_send_cmd(s, 41U, 0x40ff8000U, 0x0002U /* R3 */, resp))) {
            ocr = resp[0];
            if ((ocr & (1U << 31)) != 0U) {
                break;
            }
        }
        mb_platform_cpu_relax();
    }
    if ((ocr & (1U << 31)) == 0U) {
        return MB_ETIMEDOUT;
    }
    s->sdhc = (ocr & (1U << 30)) != 0U;

    if (mb_is_err(sdhci_send_cmd(s, 2U, 0U, 0x0009U /* R2 */, resp)) ||
        mb_is_err(sdhci_send_cmd(s, 3U, 0U, 0x001aU /* R6 */, resp))) {
        return MB_EIO;
    }
    s->rca = resp[0] & 0xffff0000U;

    /* CMD9 (SEND_CSD): SDHCI shifts 128-bit response right by 8 bits across RESP0..RESP3. */
    if (mb_is_ok(sdhci_send_cmd(s, 9U, s->rca, 0x0009U /* R2 */, resp))) {
        uint8_t csd_ver = (uint8_t)((resp[3] >> 22) & 0x03U);
        if (csd_ver == 1U) {
            uint64_t c_size = ((uint64_t)(resp[2] & 0x3fU) << 16) | ((uint64_t)(resp[1] >> 16) & 0xffffU);
            s->media_size = (c_size + 1ULL) * 512ULL * 1024ULL;
        } else {
            uint32_t rd_bl = (resp[2] >> 8) & 0x0fU;
            uint32_t c_size = ((resp[2] & 0x03U) << 10) | ((resp[1] >> 22) & 0x3ffU);
            uint32_t c_mult = (resp[1] >> 7) & 0x07U;
            s->media_size = ((uint64_t)c_size + 1ULL) * (1ULL << (c_mult + 2U)) * (1ULL << rd_bl);
        }
    }
    if (s->media_size == 0ULL) {
        s->media_size = 16ULL * 1024ULL * 1024ULL;
    }

    if (mb_is_err(sdhci_send_cmd(s, 7U, s->rca, 0x001bU /* R1b */, resp))) {
        return MB_EIO;
    }
    (void)sdhci_send_cmd(s, 16U, 512U, 0x001aU /* R1 */, resp);

    char devname[16];
    mb_snprintf(devname, sizeof(devname), "mmcsd%u", (unsigned int)s->unit);
    memcpy(s->bdev.name, devname, sizeof(s->bdev.name));
    s->bdev.media_size = s->media_size;
    s->bdev.sector_size = 512U;
    s->bdev.read_only = false;
    s->bdev.has_flush = true;
    s->bdev.lease = s->lease;
    s->bdev.ops = &g_sdhci_blk_ops;
    s->bdev.priv = s;

    (void)mb_lease_grant_pub(s->lease, devname, sdhci_pub_revoke, s, nullptr);
    mb_lease_mark_live(s->lease);
    g_sdhci_units[s->unit] = s;
    g_sdhci_count++;

    mb_logf("  sdhci: %s %s (%llu MiB, 512B sectors)\n", devname, s->sdhc ? "SDHC" : "SD",
            (unsigned long long)(s->media_size >> 20));
    mb_block_notify_attach(&s->bdev);
    return MB_OK;
}

mb_errno_t mb_sdhci_attach_pci(const mb_pci_dev_t *MB_NONNULL d) {
    if (g_sdhci_count >= SDHCI_MAX_UNITS || d->bar_is_io[0] || d->bar_pa[0] == 0ULL) {
        return MB_ENOENT;
    }
    uint32_t unit = g_sdhci_count;
    char name[16];
    mb_snprintf(name, sizeof(name), "sdhci%u", (unsigned int)unit);

    mb_lease_t *lease = nullptr;
    mb_errno_t err = mb_lease_create(name, d->bus_lease, &g_sdhci_lease_ops, &lease);
    if (mb_is_err(err)) {
        return err;
    }
    sdhci_ctrl_t *s = (sdhci_ctrl_t *)mb_kmalloc(sizeof(sdhci_ctrl_t), alignof(sdhci_ctrl_t));
    if (s == nullptr) {
        mb_lease_end(lease, MB_END_FAILED);
        return MB_ENOMEM;
    }
    memset(s, 0, sizeof(*s));
    s->unit = unit;
    s->pci = *d;
    s->is_pci = true;
    s->lease = lease;
    mb_spin_init_rank(&s->io_lock, MB_RANK_SDHCI);
    mb_lease_set_state(lease, s);
    mb_lease_set_bus_isolate(lease, mb_pci_isolate_dev, &s->pci);

    err = sdhci_init_common(s, (mb_paddr_t){ d->bar_pa[0] }, (size_t)d->bar_size[0]);
    if (mb_is_err(err)) {
        mb_lease_end(lease, MB_END_FAILED);
        return err;
    }
    return MB_OK;
}

mb_errno_t mb_sdhci_attach_mmio_quirks(mb_paddr_t base_pa, size_t size,
                                       mb_lease_t *MB_NULLABLE parent_lease, uint32_t quirks) {
    if (g_sdhci_count >= SDHCI_MAX_UNITS || base_pa.raw == 0ULL) {
        return MB_ENOENT;
    }
    uint32_t unit = g_sdhci_count;
    char name[16];
    mb_snprintf(name, sizeof(name), "sdhci%u", (unsigned int)unit);

    mb_lease_t *lease = nullptr;
    mb_errno_t err = mb_lease_create(name, parent_lease, &g_sdhci_lease_ops, &lease);
    if (mb_is_err(err)) {
        return err;
    }
    sdhci_ctrl_t *s = (sdhci_ctrl_t *)mb_kmalloc(sizeof(sdhci_ctrl_t), alignof(sdhci_ctrl_t));
    if (s == nullptr) {
        mb_lease_end(lease, MB_END_FAILED);
        return MB_ENOMEM;
    }
    memset(s, 0, sizeof(*s));
    s->unit = unit;
    s->quirks = quirks;
    s->is_pci = false;
    s->lease = lease;
    mb_spin_init_rank(&s->io_lock, MB_RANK_SDHCI);
    mb_lease_set_state(lease, s);

    err = sdhci_init_common(s, base_pa, size);
    if (mb_is_err(err)) {
        mb_lease_end(lease, MB_END_FAILED);
        return err;
    }
    return MB_OK;
}

mb_errno_t mb_sdhci_attach_mmio(mb_paddr_t base_pa, size_t size,
                                mb_lease_t *MB_NULLABLE parent_lease) {
    return mb_sdhci_attach_mmio_quirks(base_pa, size, parent_lease, 0U);
}

size_t mb_sdhci_count(void) {
    size_t n = 0U;
    for (size_t i = 0U; i < SDHCI_MAX_UNITS; i++) {
        if (g_sdhci_units[i] != nullptr) {
            n++;
        }
    }
    return n;
}
