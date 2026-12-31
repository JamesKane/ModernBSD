/* SPDX-License-Identifier: BSD-2-Clause */
/* Copyright (c) 2026, James R Kane */
/*
 * Self-hosted native FreeBSD entry point for ModernBSD's source-policy checker
 * (`tools/mb/check.c` + `tools/mb/util.c`), run natively inside ModernBSD
 * during Milestone M11 self-hosted development verification.
 */

#include "mb.h"

int main(void) {
    return cmd_check();
}
