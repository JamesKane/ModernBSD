/* SPDX-License-Identifier: BSD-2-Clause */
/* Copyright (c) 2026, James R Kane */
/*
 * Minimal L1 architecture C stub for M0 toolchain bring-up.
 */

#include <arch/boot.h>

[[noreturn]] void arch_halt_forever(void) {
    for (;;) {
    }
}
