/* SPDX-License-Identifier: BSD-2-Clause */
/* Copyright (c) 2026, James R Kane */
/*
 * L1 Architecture boot interface (docs/design/02-arch-boot.md).
 */

#ifndef MB_ARCH_BOOT_H
#define MB_ARCH_BOOT_H

#include <mb/types.h>

/* Kernel entry invoked by arch/<isa>/start.S once bootstrap paging & stack are active. */
[[noreturn]] void kernel_main(uint64_t metadata_va, uint64_t kernend_va, uint64_t phys_base);

/* Halt the current CPU indefinitely. */
[[noreturn]] void arch_halt_forever(void);

/* Early serial console primitives (available immediately upon entering C23). */
void arch_early_putc(uint8_t byte);
void arch_early_puts(const char *MB_NONNULL s);
void arch_early_put_hex(uint64_t val);
void arch_early_put_dec(uint64_t val);
void arch_early_console_set_va(uint64_t mmio_va);
uint64_t arch_early_console_phys(void);

/* Architecture name string ("amd64", "arm64", "riscv64"). */
const char *MB_NONNULL arch_isa_name(void);

/* IRQ mask/restore hooks for foundation spinlocks (L1 implementation). */
uint64_t arch_irq_save_disable(void);
void arch_irq_restore(uint64_t saved);
void arch_cpu_relax(void);

#endif /* MB_ARCH_BOOT_H */
