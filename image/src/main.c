/* SPDX-License-Identifier: BSD-2-Clause */
/* Copyright (c) 2026, James R Kane */
/*
 * Minimal M0 kernel entry point verifying freestanding C23 cross-linking
 * across amd64, arm64, and riscv64. Replaced with early serial/framebuffer
 * output and FreeBSD BootInfo parsing in M0 Step 2.
 */

#include <arch/boot.h>

[[noreturn]] void kernel_main(uint64_t boot_arg) {
    (void)boot_arg;
    arch_halt_forever();
}
