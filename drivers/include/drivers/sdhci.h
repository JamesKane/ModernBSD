/* SPDX-License-Identifier: BSD-2-Clause */
/* Copyright (c) 2026, James R Kane */
/*
 * Layer 4 Zero-Raw SDHCI 3.0 Storage Driver Interface (mmcsd0..mmcsdN).
 */

#ifndef MB_DRIVERS_SDHCI_H
#define MB_DRIVERS_SDHCI_H

#include <drivers/pci.h>
#include <mb/types.h>

constexpr uint32_t MB_SDHCI_QUIRK_BROKEN_PRESET = (1U << 0);
constexpr uint32_t MB_SDHCI_QUIRK_BROKEN_TIMEOUT = (1U << 1);

[[nodiscard]] mb_errno_t mb_sdhci_attach_pci(const mb_pci_dev_t *MB_NONNULL d);
[[nodiscard]] mb_errno_t mb_sdhci_attach_mmio(mb_paddr_t base_pa, size_t size,
                                              mb_lease_t *MB_NULLABLE parent_lease);
[[nodiscard]] mb_errno_t mb_sdhci_attach_mmio_quirks(mb_paddr_t base_pa, size_t size,
                                                     mb_lease_t *MB_NULLABLE parent_lease,
                                                     uint32_t quirks);
size_t mb_sdhci_count(void);

#endif /* MB_DRIVERS_SDHCI_H */
