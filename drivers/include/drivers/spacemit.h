/* SPDX-License-Identifier: BSD-2-Clause */
/* Copyright (c) 2026, James R Kane */
/*
 * Layer 4 Zero-Raw SpacemiT K1 (Orange Pi RV2) & K3 (BPI-SM10) SoC Platform
 * Drivers: APMU Clock/Reset Controller, K1 EMAC, and K3 Synopsys DWMAC 5.40a
 * (docs/lld/devices-without-iommu.md). Zero raw-boundary lines.
 */

#ifndef MB_DRIVERS_SPACEMIT_H
#define MB_DRIVERS_SPACEMIT_H

#include <core/lease.h>
#include <machine/graph.h>
#include <mb/types.h>

[[nodiscard]] mb_errno_t mb_spacemit_apmu_attach(const mb_graph_t *MB_NONNULL g,
                                                 const mb_block_t *MB_NONNULL blk,
                                                 mb_lease_t *MB_NULLABLE parent_lease);
[[nodiscard]] mb_errno_t mb_spacemit_apmu_enable_sdh(uint8_t idx);
bool mb_spacemit_apmu_reset_nic(uint8_t idx, bool assert_rst);

[[nodiscard]] mb_errno_t mb_spacemit_nic_attach(const mb_graph_t *MB_NONNULL g,
                                                const mb_block_t *MB_NONNULL blk,
                                                mb_lease_t *MB_NULLABLE parent_lease);

#endif /* MB_DRIVERS_SPACEMIT_H */
