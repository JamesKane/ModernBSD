/* SPDX-License-Identifier: BSD-2-Clause */
/* Copyright (c) 2026, James R Kane */
/*
 * Layer 4 Zero-Raw PCIe ECAM Bus Driver (docs/design/08-drivers.md).
 * Enumerates bus 0 via power-checked mb_live_regs_t, configures MSI-X with
 * automatic PCI INTx fallback, and implements Step 5 bus isolation.
 * Zero raw-boundary lines.
 */

#include <core/lease.h>
#include <drivers/block.h>
#include <drivers/net.h>
#include <drivers/pci.h>
#include <mb/log.h>
#include <mb/mem.h>
#include <mb/mmio.h>

static mb_block_attach_fn_t g_blk_on_attach = nullptr;
static mb_block_detach_fn_t g_blk_on_detach = nullptr;

void mb_block_set_callbacks(mb_block_attach_fn_t MB_NULLABLE on_attach,
                            mb_block_detach_fn_t MB_NULLABLE on_detach) {
    g_blk_on_attach = on_attach;
    g_blk_on_detach = on_detach;
}

void mb_block_notify_attach(mb_block_dev_t *MB_NONNULL dev) {
    if (g_blk_on_attach != nullptr) {
        g_blk_on_attach(dev);
    }
}

void mb_block_notify_detach(mb_block_dev_t *MB_NONNULL dev) {
    if (g_blk_on_detach != nullptr) {
        g_blk_on_detach(dev);
    }
}

static const mb_lease_ops_t g_pci_bus_lease_ops = {
    .name = "pci-host",
    .stop = nullptr,
    .fail_inflight = nullptr,
    .destroy = nullptr,
};

static mb_lease_t *MB_NULLABLE g_pci_bus_lease = nullptr;
static mb_pci_dev_t g_pci_devs[32];
static size_t g_pci_dev_count = 0U;

uint8_t mb_pci_cfg_read8(const mb_pci_dev_t *MB_NONNULL d, uint16_t off) {
    mb_live_regs_acquire(&d->cfg_regs);
    uint8_t v = mb_reg_read8(&d->cfg_regs, ((mb_reg_ro8_t){ .offset = off }));
    mb_live_regs_release(&d->cfg_regs);
    return v;
}

uint16_t mb_pci_cfg_read16(const mb_pci_dev_t *MB_NONNULL d, uint16_t off) {
    mb_live_regs_acquire(&d->cfg_regs);
    uint16_t v = mb_reg_read16(&d->cfg_regs, ((mb_reg_ro16_t){ .offset = off }));
    mb_live_regs_release(&d->cfg_regs);
    return v;
}

uint32_t mb_pci_cfg_read32(const mb_pci_dev_t *MB_NONNULL d, uint16_t off) {
    mb_live_regs_acquire(&d->cfg_regs);
    uint32_t v = mb_reg_read32(&d->cfg_regs, ((mb_reg_ro32_t){ .offset = off }));
    mb_live_regs_release(&d->cfg_regs);
    return v;
}

void mb_pci_cfg_write16(const mb_pci_dev_t *MB_NONNULL d, uint16_t off, uint16_t val) {
    mb_live_regs_acquire(&d->cfg_regs);
    mb_reg_write16(&d->cfg_regs, ((mb_reg_rw16_t){ .offset = off }), val);
    mb_live_regs_release(&d->cfg_regs);
}

void mb_pci_cfg_write32(const mb_pci_dev_t *MB_NONNULL d, uint16_t off, uint32_t val) {
    mb_live_regs_acquire(&d->cfg_regs);
    mb_reg_write32(&d->cfg_regs, ((mb_reg_rw32_t){ .offset = off }), val);
    mb_live_regs_release(&d->cfg_regs);
}

void mb_pci_isolate_dev(void *MB_NULLABLE pci_dev_ctx) {
    const mb_pci_dev_t *d = (const mb_pci_dev_t *)pci_dev_ctx;
    if (d == nullptr) {
        return;
    }
    /* Clear Bus Master Enable (bit 2) & Memory Space (bit 1), disable INTx (bit 10). */
    uint16_t cmd = mb_pci_cfg_read16(d, 0x04U);
    cmd = (uint16_t)((cmd & ~0x0006U) | 0x0400U);
    mb_pci_cfg_write16(d, 0x04U, cmd);
}

static uint16_t pci_find_cap(const mb_pci_dev_t *MB_NONNULL d, uint8_t target_id) {
    uint16_t status = mb_pci_cfg_read16(d, 0x06U);
    if ((status & (1U << 4)) == 0U) {
        return 0U;
    }
    uint8_t ptr = (uint8_t)(mb_pci_cfg_read8(d, 0x34U) & 0xfcU);
    for (uint32_t hops = 0U; hops < 48U && ptr >= 0x40U; hops++) {
        uint8_t id = mb_pci_cfg_read8(d, ptr);
        if (id == target_id) {
            return ptr;
        }
        ptr = (uint8_t)(mb_pci_cfg_read8(d, (uint16_t)(ptr + 1U)) & 0xfcU);
    }
    return 0U;
}

mb_errno_t mb_pci_setup_irq(const mb_pci_dev_t *MB_NONNULL d, mb_lease_t *MB_NONNULL lease,
                            const char *MB_NONNULL name, mb_irq_handler_fn_t MB_NONNULL fn,
                            void *MB_NULLABLE ctx, bool *MB_NONNULL out_is_msix) {
    *out_is_msix = false;

    /* 1. Try MSI-X if device exposes cap 0x11 and platform supports MSI allocation. */
    uint16_t msix_cap = pci_find_cap(d, 0x11U);
    if (msix_cap != 0U) {
        uint32_t tbl_info = mb_pci_cfg_read32(d, (uint16_t)(msix_cap + 4U));
        uint8_t bir = (uint8_t)(tbl_info & 0x7U);
        uint32_t tbl_off = tbl_info & ~0x7U;
        uint32_t dev_id = ((uint32_t)d->bus << 8) | ((uint32_t)d->dev << 3) | (uint32_t)d->func;
        uint64_t msg_addr = 0ULL;
        uint32_t msg_data = 0U;
        uint32_t irq_tok = 0U;
        if (bir < 6U && !d->bar_is_io[bir] && d->bar_pa[bir] != 0ULL &&
            mb_bus_msi_alloc(dev_id, &msg_addr, &msg_data, &irq_tok)) {
            mb_live_regs_t msix_regs = {};
            mb_errno_t err = mb_lease_grant_regs(lease, "msix-tbl",
                                                 (mb_paddr_t){ d->bar_pa[bir] + tbl_off }, 4096U,
                                                 MB_MEM_DEVICE, &msix_regs);
            if (mb_is_ok(err)) {
                err = mb_lease_grant_irq(lease, name, irq_tok, fn, ctx);
                if (mb_is_ok(err)) {
                    /* Program MSI-X Entry 0 and enable MSI-X (masking INTx). */
                    mb_live_regs_acquire(&msix_regs);
                    mb_reg_write32(&msix_regs, ((mb_reg_rw32_t){ .offset = 0x00U }),
                                   (uint32_t)(msg_addr & 0xffffffffULL));
                    mb_reg_write32(&msix_regs, ((mb_reg_rw32_t){ .offset = 0x04U }),
                                   (uint32_t)(msg_addr >> 32));
                    mb_reg_write32(&msix_regs, ((mb_reg_rw32_t){ .offset = 0x08U }), msg_data);
                    mb_reg_write32(&msix_regs, ((mb_reg_rw32_t){ .offset = 0x0cU }), 0U);
                    mb_live_regs_release(&msix_regs);

                    uint16_t ctrl = mb_pci_cfg_read16(d, (uint16_t)(msix_cap + 2U));
                    ctrl = (uint16_t)((ctrl & ~(1U << 14)) | (1U << 15));
                    mb_pci_cfg_write16(d, (uint16_t)(msix_cap + 2U), ctrl);

                    uint16_t cmd = mb_pci_cfg_read16(d, 0x04U);
                    mb_pci_cfg_write16(d, 0x04U, (uint16_t)(cmd | 0x0400U));
                    *out_is_msix = true;
                    return MB_OK;
                }
            }
        }
    }

    /* 2. Automatic fallback to PCI INTx (IOAPIC / GICv3 SPI / RV64 PLIC). */
    uint16_t cmd = mb_pci_cfg_read16(d, 0x04U);
    mb_pci_cfg_write16(d, 0x04U, (uint16_t)(cmd & ~0x0400U));
    uint32_t intx_irq = mb_bus_pci_intx_irq(d->dev, d->irq_pin);
    return mb_lease_grant_irq(lease, name, intx_irq, fn, ctx);
}

static void probe_bars(mb_pci_dev_t *MB_NONNULL d) {
    uint16_t saved_cmd = mb_pci_cfg_read16(d, 0x04U);
    mb_pci_cfg_write16(d, 0x04U, (uint16_t)(saved_cmd & ~0x0003U));
    for (uint32_t b = 0U; b < 6U; b++) {
        uint16_t off = (uint16_t)(0x10U + b * 4U);
        uint32_t orig = mb_pci_cfg_read32(d, off);
        if ((orig & 1U) != 0U) {
            d->bar_is_io[b] = true;
            d->bar_pa[b] = orig & ~3U;
            continue;
        }
        bool is64 = ((orig >> 1) & 3U) == 2U && (b + 1U < 6U);
        uint32_t orig_hi = is64 ? mb_pci_cfg_read32(d, (uint16_t)(off + 4U)) : 0U;

        mb_pci_cfg_write32(d, off, 0xffffffffU);
        if (is64) {
            mb_pci_cfg_write32(d, (uint16_t)(off + 4U), 0xffffffffU);
        }
        uint32_t sz_lo = mb_pci_cfg_read32(d, off) & ~0xfU;
        uint32_t sz_hi = is64 ? mb_pci_cfg_read32(d, (uint16_t)(off + 4U)) : 0xffffffffU;
        mb_pci_cfg_write32(d, off, orig);
        if (is64) {
            mb_pci_cfg_write32(d, (uint16_t)(off + 4U), orig_hi);
        }

        uint64_t pa = ((uint64_t)orig_hi << 32) | (uint64_t)(orig & ~0xfU);
        uint64_t mask = ((uint64_t)sz_hi << 32) | (uint64_t)sz_lo;
        uint64_t sz = (mask != 0ULL) ? (~mask + 1ULL) : 0ULL;
        d->bar_is_io[b] = false;
        d->bar_pa[b] = pa;
        d->bar_size[b] = sz;
        if (is64) {
            b++;
        }
    }
    mb_pci_cfg_write16(d, 0x04U, (uint16_t)(saved_cmd | 0x0006U));
}

mb_errno_t mb_pci_init(mb_paddr_t ecam_pa, uint64_t ecam_size) {
    if (ecam_pa.raw == 0ULL || ecam_size < 0x100000ULL) {
        return MB_ENOENT;
    }
    mb_errno_t err = mb_lease_create("pci-host", nullptr, &g_pci_bus_lease_ops, &g_pci_bus_lease);
    if (mb_is_err(err)) {
        return err;
    }

    /* Map bus 0 ECAM (32 devices x 8 functions x 4 KiB = 1 MiB). */
    mb_live_regs_t bus0_ecam = {};
    err = mb_lease_grant_regs(g_pci_bus_lease, "ecam-bus0", ecam_pa, 0x100000U, MB_MEM_DEVICE,
                              &bus0_ecam);
    if (mb_is_err(err)) {
        mb_lease_end(g_pci_bus_lease, MB_END_FAILED);
        return err;
    }
    mb_lease_mark_live(g_pci_bus_lease);

    g_pci_dev_count = 0U;
    for (uint8_t dev = 0U; dev < 32U; dev++) {
        for (uint8_t func = 0U; func < 8U; func++) {
            uint64_t fn_off = ((uint64_t)dev << 15) | ((uint64_t)func << 12);
            mb_live_regs_t fn_regs = {
                .base = { bus0_ecam.base.raw + fn_off },
                .size = 4096U,
            };
            mb_live_regs_acquire(&fn_regs);
            uint16_t vid = mb_reg_read16(&fn_regs, ((mb_reg_ro16_t){ .offset = 0x00U }));
            uint16_t did = mb_reg_read16(&fn_regs, ((mb_reg_ro16_t){ .offset = 0x02U }));
            uint8_t hdr = mb_reg_read8(&fn_regs, ((mb_reg_ro8_t){ .offset = 0x0eU }));
            mb_live_regs_release(&fn_regs);
            if (vid == 0xffffU || vid == 0x0000U) {
                if (func == 0U) {
                    break;
                }
                continue;
            }
            if ((hdr & 0x7fU) != 0U) {
                if (func == 0U && (hdr & 0x80U) == 0U) {
                    break;
                }
                continue;
            }
            if (g_pci_dev_count >= 32U) {
                break;
            }
            mb_pci_dev_t *pd = &g_pci_devs[g_pci_dev_count++];
            memset(pd, 0, sizeof(*pd));
            pd->bus = 0U;
            pd->dev = dev;
            pd->func = func;
            pd->vendor_id = vid;
            pd->device_id = did;
            pd->cfg_regs = fn_regs;
            pd->bus_lease = g_pci_bus_lease;
            pd->class_code = mb_pci_cfg_read8(pd, 0x0bU);
            pd->subclass = mb_pci_cfg_read8(pd, 0x0aU);
            pd->irq_pin = mb_pci_cfg_read8(pd, 0x3dU);
            probe_bars(pd);

            if (vid == 0x1af4U && (did == 0x1001U || did == 0x1042U)) {
                (void)mb_virtio_blk_attach(pd);
            } else if (vid == 0x1af4U && (did == 0x1005U || did == 0x1044U)) {
                (void)mb_virtio_rng_attach(pd);
            } else if (vid == 0x1af4U && (did == 0x1000U || did == 0x1041U)) {
                (void)mb_virtio_net_attach(pd);
            }

            if (func == 0U && (hdr & 0x80U) == 0U) {
                break;
            }
        }
    }
    return MB_OK;
}
