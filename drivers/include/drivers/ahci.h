/* SPDX-License-Identifier: BSD-2-Clause */
/* Copyright (c) 2026, James R Kane */
/*
 * Layer 4 Zero-Raw AHCI SATA PCIe Storage Driver (ada0..ada7), supporting
 * standard AHCI (01:06:01) and Intel PCH SATA-in-RAID mode (OptiPlex 3060).
 */

#ifndef MB_DRIVERS_AHCI_H
#define MB_DRIVERS_AHCI_H

#include <drivers/pci.h>
#include <mb/types.h>

[[nodiscard]] mb_errno_t mb_ahci_attach(const mb_pci_dev_t *MB_NONNULL pdev);
[[nodiscard]] mb_errno_t mb_ahci_force_unbind(uint32_t unit, uint32_t *MB_NONNULL out_ledger_rem);
size_t mb_ahci_count(void);
bool mb_ahci_any_raid_mode(void);

#endif /* MB_DRIVERS_AHCI_H */
