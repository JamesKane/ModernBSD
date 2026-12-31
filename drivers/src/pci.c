/* SPDX-License-Identifier: BSD-2-Clause */
/* Copyright (c) 2026, James R Kane */
/*
 * Layer 4 Zero-Raw PCIe ECAM Bus Driver (docs/design/08-drivers.md).
 * Enumerates bus 0 and downstream bridge buses via power-checked mb_live_regs_t,
 * attaches virtio, NVMe, Intel e1000e/igb/igc, Realtek rge, USB xHCI, and PCI
 * SDHCI drivers, configures MSI-X with INTx fallback, and implements Step 5
 * bus isolation (including hardware IOMMU detachment). Zero raw-boundary lines.
 */

#include <core/iommu.h>
#include <core/lease.h>
#include <drivers/accel.h>
#include <drivers/ahci.h>
#include <drivers/block.h>
#include <drivers/input.h>
#include <drivers/net.h>
#include <drivers/nvme.h>
#include <drivers/pci.h>
#include <drivers/sdhci.h>
#include <drivers/sound.h>
#include <drivers/usb.h>
#include <lib/m10_boards.h>
#include <lib/m11_dev.h>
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

constexpr size_t PCI_MAX_DEVS = 128U;
static mb_lease_t *MB_NULLABLE g_pci_bus_lease = nullptr;
static mb_pci_dev_t g_pci_devs[PCI_MAX_DEVS];
static size_t g_pci_dev_count = 0U;
static uint32_t g_pci_hda_units = 0U;
static uint32_t g_pci_xhci_units = 0U;

size_t mb_pci_dev_count(void) {
    return g_pci_dev_count;
}

const mb_pci_dev_t *MB_NULLABLE mb_pci_dev_get(size_t idx) {
    if (idx >= g_pci_dev_count) {
        return nullptr;
    }
    return &g_pci_devs[idx];
}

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
    mb_iommu_detach_pci(d->bus, d->dev, d->func);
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

static void set_drv_name(mb_pci_dev_t *MB_NONNULL pd, const char *MB_NONNULL name, uint32_t unit) {
    size_t nl = strnlen(name, sizeof(pd->driver_name) - 1U);
    memcpy(pd->driver_name, name, nl);
    pd->driver_name[nl] = '\0';
    pd->driver_unit = unit;
}

static bool is_intel_nic(uint16_t vid, uint16_t did) {
    if (vid != 0x8086U) {
        return false;
    }
    switch (did) {
    case 0x10d3U: /* 82574L e1000e */
    case 0x100eU: /* 82540EM */
    case 0x100fU: /* 82545EM */
    case 0x10c9U: /* 82576 igb */
    case 0x1533U: /* I210 igb */
    case 0x15f2U: /* I225-LM igc */
    case 0x15f3U: /* I225-V igc */
    case 0x125bU: /* I226-LM igc */
    case 0x125cU: /* I226-V igc */
        return true;
    default:
        return false;
    }
}

static bool bus_visited(const uint64_t visited[MB_NONNULL static 4], uint8_t bus) {
    return (visited[bus >> 6] & (1ULL << (bus & 63U))) != 0ULL;
}

static void mark_bus_visited(uint64_t visited[MB_NONNULL static 4], uint8_t bus) {
    visited[bus >> 6] |= (1ULL << (bus & 63U));
}

static void scan_pci_bus(uint8_t bus, mb_paddr_t ecam_pa, uint32_t max_bus,
                         uint64_t visited[MB_NONNULL static 4]) {
    if ((uint32_t)bus >= max_bus || bus_visited(visited, bus) || g_pci_bus_lease == nullptr) {
        return;
    }
    mark_bus_visited(visited, bus);

    /* Map just this bus's 1 MiB ECAM slice on demand so 256-bus systems (e.g. AM5 B650E
     * internal PCIe root bridges on high bus numbers) don't exhaust kernel dynamic VA. */
    char bname[16];
    mb_snprintf(bname, sizeof(bname), "ecam-b%u", (unsigned int)bus);
    mb_live_regs_t bus_regs = {};
    if (mb_is_err(mb_lease_grant_regs(g_pci_bus_lease, bname,
                                      (mb_paddr_t){ ecam_pa.raw + ((uint64_t)bus << 20) },
                                      0x100000U, MB_MEM_DEVICE, &bus_regs))) {
        return;
    }

    for (uint8_t dev = 0U; dev < 32U; dev++) {
        for (uint8_t func = 0U; func < 8U; func++) {
            uint64_t fn_off = ((uint64_t)dev << 15) | ((uint64_t)func << 12);
            mb_live_regs_t fn_regs = {
                .base = { bus_regs.base.raw + fn_off },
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
            if (g_pci_dev_count >= PCI_MAX_DEVS) {
                break;
            }
            mb_pci_dev_t *pd = &g_pci_devs[g_pci_dev_count++];
            memset(pd, 0, sizeof(*pd));
            pd->bus = bus;
            pd->dev = dev;
            pd->func = func;
            pd->vendor_id = vid;
            pd->device_id = did;
            pd->hdr_type = hdr & 0x7fU;
            pd->cfg_regs = fn_regs;
            pd->bus_lease = g_pci_bus_lease;
            pd->rev_id = mb_pci_cfg_read8(pd, 0x08U);
            pd->progif = mb_pci_cfg_read8(pd, 0x09U);
            pd->subclass = mb_pci_cfg_read8(pd, 0x0aU);
            pd->class_code = mb_pci_cfg_read8(pd, 0x0bU);
            pd->irq_pin = mb_pci_cfg_read8(pd, 0x3dU);
            set_drv_name(pd, "none", 0U);

            if (pd->hdr_type == 1U) {
                set_drv_name(pd, "pcib", bus);
                uint8_t sec_bus = mb_pci_cfg_read8(pd, 0x19U);
                if (sec_bus > bus && (uint32_t)sec_bus < max_bus) {
                    scan_pci_bus(sec_bus, ecam_pa, max_bus, visited);
                }
                if (func == 0U && (hdr & 0x80U) == 0U) {
                    break;
                }
                continue;
            }
            if (pd->hdr_type != 0U) {
                if (func == 0U && (hdr & 0x80U) == 0U) {
                    break;
                }
                continue;
            }

            pd->subvendor_id = mb_pci_cfg_read16(pd, 0x2cU);
            pd->subdevice_id = mb_pci_cfg_read16(pd, 0x2eU);
            probe_bars(pd);

            if (pd->class_code == 0x06U && pd->subclass == 0x00U) {
                set_drv_name(pd, "hostb", 0U);
            } else if (vid == 0x1af4U && (did == 0x1001U || did == 0x1042U)) {
                if (mb_is_ok(mb_virtio_blk_attach(pd))) {
                    set_drv_name(pd, "virtio_pci", 0U);
                }
            } else if (vid == 0x1af4U && (did == 0x1005U || did == 0x1044U)) {
                if (mb_is_ok(mb_virtio_rng_attach(pd))) {
                    set_drv_name(pd, "virtio_pci", 1U);
                }
            } else if (vid == 0x1af4U && (did == 0x1000U || did == 0x1041U)) {
                if (mb_is_ok(mb_virtio_net_attach(pd))) {
                    set_drv_name(pd, "virtio_pci", 2U);
                }
            } else if (vid == 0x1af4U && did == 0x1050U) {
                if (mb_is_ok(mb_virtio_gpu_attach(pd))) {
                    set_drv_name(pd, "virtio_gpu", 0U);
                }
            } else if (vid == 0x1af4U && did == 0x1052U) {
                uint32_t u = (uint32_t)mb_input_count();
                if (mb_is_ok(mb_virtio_input_attach(pd))) {
                    set_drv_name(pd, "virtio_input", u);
                }
            } else if (vid == 0x1af4U && did == 0x1059U) {
                if (mb_is_ok(mb_virtio_snd_attach(pd))) {
                    set_drv_name(pd, "virtio_snd", 0U);
                }
            } else if (pd->class_code == 0x04U && pd->subclass == 0x03U) {
                if (mb_is_ok(mb_hda_attach(pd))) {
                    set_drv_name(pd, "hdac", g_pci_hda_units++);
                }
            } else if (pd->class_code == 0x01U && pd->subclass == 0x08U && pd->progif == 0x02U) {
                uint32_t u = (uint32_t)mb_nvme_count();
                if (mb_is_ok(mb_nvme_attach(pd))) {
                    set_drv_name(pd, "nvme", u);
                }
            } else if (mb_ahci_is_supported_pci(vid, did, pd->class_code, pd->subclass, pd->progif,
                                                nullptr)) {
                uint32_t u = (uint32_t)mb_ahci_count();
                if (mb_is_ok(mb_ahci_attach(pd))) {
                    set_drv_name(pd, "ahci", u);
                }
            } else if (is_intel_nic(vid, did)) {
                if (mb_is_ok(mb_e1000_attach(pd))) {
                    const char *dn = (did == 0x10c9U || did == 0x1533U)
                                         ? "igb"
                                         : ((did == 0x15f2U || did == 0x15f3U || did == 0x125bU ||
                                             did == 0x125cU)
                                                ? "igc"
                                                : "em");
                    set_drv_name(pd, dn, 0U);
                }
            } else if (mb_rge_is_supported_pci(vid, did)) {
                if (mb_is_ok(mb_rge_attach(pd))) {
                    set_drv_name(pd, (did == 0x8168U) ? "re" : "rge", 0U);
                }
            } else if ((vid == 0x14e4U && (did == 0x1682U || did == 0x16b4U || did == 0x165fU)) ||
                       (vid == 0x1179U && (did == 0x021fU || did == 0x0220U))) {
                if (mb_is_ok(mb_bge_attach(pd))) {
                    set_drv_name(pd, (vid == 0x1179U) ? "tc" : "bge", 0U);
                }
            } else if (pd->class_code == 0x0cU && pd->subclass == 0x03U && pd->progif == 0x30U) {
                if (mb_is_ok(mb_xhci_attach(pd))) {
                    set_drv_name(pd, "xhci", g_pci_xhci_units++);
                }
            } else if (pd->class_code == 0x08U && pd->subclass == 0x05U) {
                uint32_t u = (uint32_t)mb_sdhci_count();
                if (mb_is_ok(mb_sdhci_attach_pci(pd))) {
                    set_drv_name(pd, "sdhci_pci", u);
                }
            } else if (mb_nv_match_pci(vid, did, nullptr)) {
                /* Identify NVIDIA Ada/Blackwell (e.g. RTX 5070 Ti) cleanly without
                 * disturbing UEFI GOP simpledrm until Track G7 (Nova) attaches. */
                set_drv_name(pd, "vgapci", 0U);
            }

            if (func == 0U && (hdr & 0x80U) == 0U) {
                break;
            }
        }
    }
}

mb_errno_t mb_pci_init(mb_paddr_t ecam_pa, uint64_t ecam_size) {
    if (ecam_pa.raw == 0ULL || ecam_size < 0x100000ULL) {
        return MB_ENOENT;
    }
    mb_errno_t err = mb_lease_create("pci-host", nullptr, &g_pci_bus_lease_ops, &g_pci_bus_lease);
    if (mb_is_err(err)) {
        return err;
    }

    uint32_t max_bus = (uint32_t)(ecam_size / 0x100000ULL);
    if (max_bus > 256U) {
        max_bus = 256U;
    }
    mb_lease_mark_live(g_pci_bus_lease);

    g_pci_dev_count = 0U;
    g_pci_hda_units = 0U;
    g_pci_xhci_units = 0U;
    uint64_t visited[4] = {};
    scan_pci_bus(0U, ecam_pa, max_bus, visited);
    return MB_OK;
}

constexpr size_t PCI_MAX_DYN_DRIVERS = 16U;

typedef struct {
    bool active;
    const mb_pci_driver_ops_t *MB_NULLABLE ops;
    mb_lease_t *MB_NULLABLE mod_lease;
} pci_dyn_drv_t;

static pci_dyn_drv_t g_pci_dyn_drvs[PCI_MAX_DYN_DRIVERS];

mb_errno_t mb_pci_register_driver(const mb_pci_driver_ops_t *MB_NONNULL drv,
                                  mb_lease_t *MB_NONNULL mod_lease) {
    if (drv->name == nullptr || drv->match == nullptr || drv->attach == nullptr) {
        return MB_EINVAL;
    }
    int slot = -1;
    for (size_t i = 0U; i < PCI_MAX_DYN_DRIVERS; i++) {
        if (!g_pci_dyn_drvs[i].active) {
            slot = (int)i;
            break;
        }
    }
    if (slot < 0) {
        return MB_ENOMEM;
    }
    g_pci_dyn_drvs[slot].active = true;
    g_pci_dyn_drvs[slot].ops = drv;
    g_pci_dyn_drvs[slot].mod_lease = mod_lease;

    uint32_t unit = 0U;
    for (size_t i = 0U; i < g_pci_dev_count; i++) {
        mb_pci_dev_t *pd = &g_pci_devs[i];
        if (pd->driver_name[0] != '\0' && strcmp(pd->driver_name, "none") != 0 &&
            strcmp(pd->driver_name, "vgapci") != 0) {
            continue;
        }
        if (drv->match(pd)) {
            mb_lease_t *dev_lease = nullptr;
            if (mb_is_ok(drv->attach(pd, mod_lease, &dev_lease))) {
                set_drv_name(pd, drv->name, unit++);
            }
        }
    }
    return MB_OK;
}

void mb_pci_unregister_driver(const mb_pci_driver_ops_t *MB_NONNULL drv) {
    for (size_t i = 0U; i < PCI_MAX_DYN_DRIVERS; i++) {
        if (g_pci_dyn_drvs[i].active && g_pci_dyn_drvs[i].ops == drv) {
            g_pci_dyn_drvs[i].active = false;
            g_pci_dyn_drvs[i].ops = nullptr;
            g_pci_dyn_drvs[i].mod_lease = nullptr;
            break;
        }
    }
    for (size_t i = 0U; i < g_pci_dev_count; i++) {
        if (strcmp(g_pci_devs[i].driver_name, drv->name) == 0) {
            set_drv_name(&g_pci_devs[i], "none", 0U);
        }
    }
}
