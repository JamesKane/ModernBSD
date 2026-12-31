/* SPDX-License-Identifier: BSD-2-Clause */
/* Copyright (c) 2026, James R Kane */
/*
 * Layer 4 Zero-Raw M11 Development Machine (ASRock B650E Taichi Lite +
 * Ryzen 7 9700X + RTX 5070 Ti + Granite Ridge iGPU + ITE Super I/O) Driver.
 */

#ifndef MB_DRIVERS_B650E_H
#define MB_DRIVERS_B650E_H

#include <core/lease.h>
#include <machine/graph.h>
#include <mb/types.h>

[[nodiscard]] mb_errno_t mb_b650e_init(const mb_graph_t *MB_NONNULL g,
                                       mb_lease_t *MB_NONNULL parent_lease);

#endif /* MB_DRIVERS_B650E_H */
