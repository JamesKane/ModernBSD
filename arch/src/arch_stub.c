/* SPDX-License-Identifier: BSD-2-Clause */
/* Copyright (c) 2026, James R Kane */
/*
 * L1 early serial console, CPU relax, and interrupt save/restore primitives.
 * Raw hardware access is isolated here (layer 1) and counted in raw-boundary.tsv.
 */

#include <arch/boot.h>
#include <mb/log.h>
#include <mb/sync.h>

uint64_t mb_platform_irq_save(void) {
    return arch_irq_save_disable();
}

void mb_platform_irq_restore(uint64_t saved) {
    arch_irq_restore(saved);
}

void mb_platform_cpu_relax(void) {
    arch_cpu_relax();
}

__attribute__((weak)) void mb_platform_log_write(const char *MB_NONNULL buf, size_t len) {
    for (size_t i = 0; i < len; i++) {
        if (buf[i] == '\n') {
            arch_early_putc('\r');
        }
        arch_early_putc((uint8_t)buf[i]);
    }
}

__attribute__((weak)) [[noreturn]] void mb_platform_panic(const char *MB_NONNULL msg) {
    arch_early_puts("PANIC: ");
    arch_early_puts(msg);
    arch_early_puts("\nMB_BOOT_FAIL\n");
    arch_halt_forever();
}

__attribute__((weak)) void mb_platform_lock_check_acquire(uint8_t rank) {
    (void)rank;
}

__attribute__((weak)) void mb_platform_lock_check_release(uint8_t rank) {
    (void)rank;
}

__attribute__((weak)) void mb_platform_post_irq_enable(void) {
}

#if defined(__aarch64__)
static uint64_t g_arm64_early_uart_va = 0x09000000ULL;
#endif

void arch_early_console_set_va(uint64_t mmio_va) {
#if defined(__aarch64__)
    g_arm64_early_uart_va = mmio_va;
#else
    (void)mmio_va;
#endif
}

uint64_t arch_early_console_phys(void) {
#if defined(__aarch64__)
    return 0x09000000ULL;
#else
    return 0ULL;
#endif
}

void arch_early_putc(uint8_t byte) {
#if defined(__x86_64__)
    uint8_t status = 0;
    do {
        /* Sound: COM1 LSR port 0x3fd is the standard PC/QEMU q35 early UART status port. */
        __asm__ volatile("inb %1, %0" : "=a"(status) : "Nd"((uint16_t)0x3fd));
    } while ((status & 0x20U) == 0U);
    /* Sound: COM1 THR port 0x3f8 transmits one byte once LSR bit 5 (THRE) is set. */
    __asm__ volatile("outb %0, %1" : : "a"(byte), "Nd"((uint16_t)0x3f8));
#elif defined(__aarch64__)
    /* Sound: QEMU virt PL011 UART MMIO base (identity-mapped early, remapped after table switch). */
    volatile uint32_t *uart = MB_RAW_PTR_FROM_ADDR(volatile uint32_t *, g_arm64_early_uart_va);
    while ((uart[0x18U / 4U] & 0x20U) != 0U) {
    }
    uart[0] = byte;
#elif defined(__riscv)
    /* Sound: SBI DBCN calling convention pins arguments to a0/a1/a6/a7 registers. */
    register unsigned long a0 __asm__("a0") = byte;
    /* Sound: SBI DBCN returns value in a1 register. */
    register unsigned long a1 __asm__("a1");
    /* Sound: SBI DBCN function ID 2 (write byte) in a6 register. */
    register unsigned long a6 __asm__("a6") = 2UL;
    /* Sound: SBI DBCN extension ID 0x4442434e in a7 register. */
    register unsigned long a7 __asm__("a7") = 0x4442434eUL;
    /* Sound: RISC-V SBI DBCN extension (EID 0x4442434e, FID 2) writes one console byte. */
    __asm__ volatile("ecall" : "+r"(a0), "=r"(a1) : "r"(a6), "r"(a7) : "memory");
#else
#error "Unsupported ISA"
#endif
}

void arch_early_puts(const char *MB_NONNULL s) {
    for (size_t i = 0; s[i] != '\0'; i++) {
        if (s[i] == '\n') {
            arch_early_putc('\r');
        }
        arch_early_putc((uint8_t)s[i]);
    }
}

void arch_early_put_hex(uint64_t val) {
    static const char k_hex[] = "0123456789abcdef";
    arch_early_puts("0x");
    bool started = false;
    for (int shift = 60; shift >= 0; shift -= 4) {
        uint8_t nib = (uint8_t)((val >> (unsigned int)shift) & 0xfULL);
        if (nib != 0U || started || shift == 0) {
            started = true;
            arch_early_putc((uint8_t)k_hex[nib]);
        }
    }
}

void arch_early_put_dec(uint64_t val) {
    char buf[24];
    size_t n = 0;
    if (val == 0) {
        arch_early_putc('0');
        return;
    }
    while (val > 0 && n < sizeof(buf)) {
        buf[n++] = (char)('0' + (val % 10ULL));
        val /= 10ULL;
    }
    while (n > 0) {
        arch_early_putc((uint8_t)buf[--n]);
    }
}

const char *MB_NONNULL arch_isa_name(void) {
#if defined(__x86_64__)
    return "amd64";
#elif defined(__aarch64__)
    return "arm64";
#elif defined(__riscv)
    return "riscv64";
#else
#error "Unsupported ISA"
#endif
}

uint64_t arch_irq_save_disable(void) {
    uint64_t flags = 0;
#if defined(__x86_64__)
    /* Sound: saves RFLAGS and clears IF atomically on the current CPU. */
    __asm__ volatile("pushfq; popq %0; cli" : "=r"(flags) : : "memory");
#elif defined(__aarch64__)
    /* Sound: saves DAIF and masks IRQ/FIQ on the current CPU. */
    __asm__ volatile("mrs %0, daif; msr daifset, #0x3" : "=r"(flags) : : "memory");
#elif defined(__riscv)
    /* Sound: clears SSTATUS.SIE and returns prior SSTATUS atomically. */
    __asm__ volatile("csrrci %0, sstatus, 2" : "=r"(flags) : : "memory");
#endif
    return flags;
}

void arch_irq_restore(uint64_t saved) {
#if defined(__x86_64__)
    if ((saved & (1ULL << 9)) != 0ULL) {
        /* Sound: restores previously enabled IF bit on the current CPU. */
        __asm__ volatile("sti" : : : "memory");
    }
#elif defined(__aarch64__)
    /* Sound: restores prior DAIF mask saved by arch_irq_save_disable. */
    __asm__ volatile("msr daif, %0" : : "r"(saved) : "memory");
#elif defined(__riscv)
    if ((saved & 2ULL) != 0ULL) {
        /* Sound: restores prior SSTATUS.SIE bit saved by arch_irq_save_disable. */
        __asm__ volatile("csrsi sstatus, 2" : : : "memory");
    }
#endif
}

void arch_cpu_relax(void) {
#if defined(__x86_64__)
    /* Sound: architectural spin-wait hint (PAUSE). */
    __asm__ volatile("pause" : : : "memory");
#elif defined(__aarch64__)
    /* Sound: architectural spin-wait hint (YIELD). */
    __asm__ volatile("yield" : : : "memory");
#elif defined(__riscv)
    /* Sound: memory fence/noop spin-wait hint on RV64IMAC baseline. */
    __asm__ volatile("" : : : "memory");
#endif
}

[[noreturn]] void arch_halt_forever(void) {
    for (;;) {
#if defined(__x86_64__)
        /* Sound: terminal halt loop in L1. */
        __asm__ volatile("cli; hlt");
#elif defined(__aarch64__)
        /* Sound: terminal wait-for-event halt loop in L1. */
        __asm__ volatile("msr daifset, #0xf; wfi");
#elif defined(__riscv)
        /* Sound: terminal wait-for-interrupt halt loop in L1. */
        __asm__ volatile("csrci sstatus, 2; wfi");
#endif
    }
}
