/* SPDX-License-Identifier: BSD-2-Clause */
/* Copyright (c) 2026, James R Kane */
/*
 * Layer 4 Zero-Raw StarFive VisionFive 2 (JH7110) SoC Driver:
 *   - SiFive L2 Composable Cache (0x02010000) flush64 DMA hook (no Zicbom/Svpbmt)
 *   - JH7110 PMU (0x17030000) power-domain sequencer (blocks domains 0/1 off)
 *   - JH7110 DVFS 1500 MHz PMIC voltage interlock & temperature sensor
 */

#ifndef MB_DRIVERS_JH7110_H
#define MB_DRIVERS_JH7110_H

#include <core/lease.h>
#include <machine/graph.h>
#include <mb/types.h>

[[nodiscard]] mb_errno_t mb_jh7110_init(const mb_graph_t *MB_NONNULL g,
                                        mb_lease_t *MB_NULLABLE parent_lease);
[[nodiscard]] mb_errno_t mb_jh7110_selftest(void);

#endif /* MB_DRIVERS_JH7110_H */
