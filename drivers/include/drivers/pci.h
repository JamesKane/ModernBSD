/* SPDX-License-Identifier: BSD-2-Clause */
/* Copyright (c) 2026, James R Kane */
/*
 * Layer 4 PCIe ECAM Bus & Driver Enumeration Interface (virtio, NVMe, Intel
 * e1000e/igb/igc, Realtek rge, USB xHCI, PCI SDHCI). Zero raw-boundary lines.
 */

#ifndef MB_DRIVERS_PCI_H
#define MB_DRIVERS_PCI_H

#include <core/lease.h>
#include <mb/types.h>

typedef struct {
    uint8_t bus;
    uint8_t dev;
    uint8_t func;
    uint16_t vendor_id;
    uint16_t device_id;
    uint16_t subvendor_id;
    uint16_t subdevice_id;
    uint8_t class_code;
    uint8_t subclass;
    uint8_t progif;
    uint8_t rev_id;
    uint8_t hdr_type;
    uint8_t irq_pin;
    uint64_t bar_pa[6];
    uint64_t bar_size[6];
    bool bar_is_io[6];
    char driver_name[16];
    uint32_t driver_unit;
    mb_live_regs_t cfg_regs; /* 4 KiB ECAM window for this BDF */
    mb_lease_t *MB_NONNULL bus_lease;
} mb_pci_dev_t;

/* Enumerate PCIe bus(es) from ECAM base physical address and attach drivers. */
[[nodiscard]] mb_errno_t mb_pci_init(mb_paddr_t ecam_pa, uint64_t ecam_size);

/* Enumerated PCI device inventory (for /dev/pci PCIOCGETCONF & devinfo). */
size_t mb_pci_dev_count(void);
const mb_pci_dev_t *MB_NULLABLE mb_pci_dev_get(size_t idx);

/* PCI config space helpers (zero raw-boundary; capability-checked via cfg_regs). */
uint8_t mb_pci_cfg_read8(const mb_pci_dev_t *MB_NONNULL d, uint16_t off);
uint16_t mb_pci_cfg_read16(const mb_pci_dev_t *MB_NONNULL d, uint16_t off);
uint32_t mb_pci_cfg_read32(const mb_pci_dev_t *MB_NONNULL d, uint16_t off);
void mb_pci_cfg_write16(const mb_pci_dev_t *MB_NONNULL d, uint16_t off, uint16_t val);
void mb_pci_cfg_write32(const mb_pci_dev_t *MB_NONNULL d, uint16_t off, uint32_t val);

/* Configure MSI-X (if supported) or fall back to PCI INTx; grants IRQ on lease. */
[[nodiscard]] mb_errno_t mb_pci_setup_irq(const mb_pci_dev_t *MB_NONNULL d,
                                          mb_lease_t *MB_NONNULL lease,
                                          const char *MB_NONNULL name,
                                          mb_irq_handler_fn_t MB_NONNULL fn, void *MB_NULLABLE ctx,
                                          bool *MB_NONNULL out_is_msix);

/* Bus isolation callback for Step 5 of mb_lease_end (disables BME/MMIO + detaches IOMMU). */
void mb_pci_isolate_dev(void *MB_NULLABLE pci_dev_ctx);

/*
 * M3 Forced Unbind test trigger: runs the 10-step lease ending on vtbd<unit>
 * under active load and returns the remaining ledger entry count (must be 0!).
 */
[[nodiscard]] mb_errno_t mb_pci_force_unbind_blk(uint32_t unit,
                                                 uint32_t *MB_NONNULL out_ledger_rem);

/* Dynamic PCI driver registration for loadable .ko modules (Track K1 / GPU drivers). */
typedef struct mb_pci_driver_ops {
    const char *MB_NONNULL name;
    bool (*MB_NONNULL match)(const mb_pci_dev_t *MB_NONNULL dev);
    mb_errno_t (*MB_NONNULL attach)(const mb_pci_dev_t *MB_NONNULL dev,
                                    mb_lease_t *MB_NONNULL parent_lease,
                                    mb_lease_t *MB_NULLABLE *MB_NULLABLE out_dev_lease);
} mb_pci_driver_ops_t;

[[nodiscard]] mb_errno_t mb_pci_register_driver(const mb_pci_driver_ops_t *MB_NONNULL drv,
                                                mb_lease_t *MB_NONNULL mod_lease);
void mb_pci_unregister_driver(const mb_pci_driver_ops_t *MB_NONNULL drv);

/* Internal driver probe hooks called by pci.c during enumeration. */
[[nodiscard]] mb_errno_t mb_virtio_blk_attach(const mb_pci_dev_t *MB_NONNULL d);
[[nodiscard]] mb_errno_t mb_virtio_rng_attach(const mb_pci_dev_t *MB_NONNULL d);

#endif /* MB_DRIVERS_PCI_H */
