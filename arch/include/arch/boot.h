/* SPDX-License-Identifier: BSD-2-Clause */
/* Copyright (c) 2026, James R Kane */
/*
 * L1 Architecture boot interface (docs/design/02-arch-boot.md).
 */

#ifndef MB_ARCH_BOOT_H
#define MB_ARCH_BOOT_H

#include <mb/types.h>

/* Kernel entry invoked by arch/<isa>/start.S once a safe boot stack is active. */
[[noreturn]] void kernel_main(uint64_t boot_arg);

/* Halt the current CPU indefinitely (M0 stub until panic/poweroff land in M1). */
[[noreturn]] void arch_halt_forever(void);

#endif /* MB_ARCH_BOOT_H */
