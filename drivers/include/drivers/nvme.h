/* SPDX-License-Identifier: BSD-2-Clause */
/* Copyright (c) 2026, James R Kane */
/*
 * Layer 4 Zero-Raw NVMe 1.4 PCIe Storage Driver Interface (nda0..ndaN).
 */

#ifndef MB_DRIVERS_NVME_H
#define MB_DRIVERS_NVME_H

#include <drivers/pci.h>
#include <mb/types.h>

[[nodiscard]] mb_errno_t mb_nvme_attach(const mb_pci_dev_t *MB_NONNULL d);
size_t mb_nvme_count(void);
const char *MB_NULLABLE mb_nvme_model(size_t unit);
[[nodiscard]] mb_errno_t mb_nvme_force_unbind(uint32_t unit,
                                              uint32_t *MB_NONNULL out_ledger_rem);

#endif /* MB_DRIVERS_NVME_H */
