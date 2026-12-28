/* SPDX-License-Identifier: BSD-2-Clause */
/* Copyright (c) 2026, James R Kane */
/* Negative probe: MUST FAIL TO COMPILE — floating point forbidden in kernel (-mgeneral-regs-only). */

#include <mb/types.h>

double neg_fp_add(double a, double b);
double neg_fp_add(double a, double b) {
    return a + b;
}
