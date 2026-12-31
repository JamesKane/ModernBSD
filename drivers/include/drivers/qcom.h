/* SPDX-License-Identifier: BSD-2-Clause */
/* Copyright (c) 2026, James R Kane */
/*
 * Layer 4 Zero-Raw Qualcomm SC8280XP Services Driver (Radxa Dragon Q8B)
 * (docs/lld/qualcomm-services.md).
 */

#ifndef MB_DRIVERS_QCOM_H
#define MB_DRIVERS_QCOM_H

#include <core/lease.h>
#include <machine/graph.h>
#include <mb/types.h>

[[nodiscard]] mb_errno_t mb_qcom_services_init(const mb_graph_t *MB_NONNULL g,
                                               mb_lease_t *MB_NULLABLE parent_lease);
[[nodiscard]] mb_errno_t mb_qcom_services_selftest(void);

#endif /* MB_DRIVERS_QCOM_H */
