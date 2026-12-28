/* SPDX-License-Identifier: BSD-2-Clause */
/* Copyright (c) 2026, James R Kane */
/* Negative probe: MUST FAIL TO COMPILE — missing nullability specifier in public header. */

#include "probe_neg_nullability.h"

int neg_unannotated(const uint32_t *MB_NONNULL ok, const uint32_t *missing) {
    return (int)(*ok + *missing);
}
