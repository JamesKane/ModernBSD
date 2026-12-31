/* SPDX-License-Identifier: BSD-2-Clause */
/* Copyright (c) 2026, James R Kane */
/*
 * Layer 4 Zero-Raw Apple SMC (APP0001, I/O 0x300-0x31f) & Mac Pro 6,1 Unified
 * Thermal Core Driver (1x Xeon E5 v2 + 2x FirePro D700 + 1x SMC fan) plus
 * M10 board telemetry (Z690 hybrid P/E detection).
 */

#ifndef MB_DRIVERS_ASMC_H
#define MB_DRIVERS_ASMC_H

#include <core/lease.h>
#include <machine/graph.h>
#include <mb/types.h>

[[nodiscard]] mb_errno_t mb_asmc_init(const mb_graph_t *MB_NONNULL g,
                                      mb_lease_t *MB_NULLABLE parent_lease);
void mb_asmc_shutdown_restore_auto(void);
[[nodiscard]] mb_errno_t mb_macpro61_selftest(void);

#endif /* MB_DRIVERS_ASMC_H */
