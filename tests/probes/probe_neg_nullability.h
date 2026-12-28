/* SPDX-License-Identifier: BSD-2-Clause */
/* Copyright (c) 2026, James R Kane */
/* Negative probe header: missing nullability annotation on second pointer parameter. */

#ifndef MB_PROBE_NEG_NULLABILITY_H
#define MB_PROBE_NEG_NULLABILITY_H

#include <mb/types.h>

int neg_unannotated(const uint32_t *MB_NONNULL ok, const uint32_t *missing);

#endif
