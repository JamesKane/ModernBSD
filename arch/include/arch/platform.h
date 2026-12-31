/* SPDX-License-Identifier: BSD-2-Clause */
/* Copyright (c) 2026, James R Kane */
/*
 * L1 Hardware Platform Interface: interrupt controllers, per-CPU timers,
 * monotonic counter, IPIs, secondary CPU bringup, and serial input.
 */

#ifndef MB_ARCH_PLATFORM_H
#define MB_ARCH_PLATFORM_H

#include <arch/percpu.h>
#include <mb/types.h>

/* Normalized architectural IRQ/IPI codes returned by arch_intc_ack(). */
constexpr uint32_t MB_IRQ_SPURIOUS = 0xffffffffU;
constexpr uint32_t MB_IRQ_TIMER = 0xfffffffeU;
constexpr uint32_t MB_IRQ_IPI_RESCHED = 0xfffffffdU;
constexpr uint32_t MB_IRQ_IPI_SHOOTDOWN = 0xfffffffcU;
constexpr uint32_t MB_IRQ_IPI_STOP = 0xfffffffbU;

enum mb_ipi_kind : uint8_t {
    MB_IPI_RESCHED = 0,
    MB_IPI_SHOOTDOWN = 1,
    MB_IPI_STOP = 2,
};

typedef struct {
    uint64_t lapic_va;
    uint64_t ioapic_va;
    uint64_t gicd_va;
    uint64_t gicr_va;
    uint64_t gicr_size;
    uint64_t gic_its_va;
    uint64_t gic_its_pa;
    uint64_t gic_its_mem_va; /* 256 KiB (order 6) physically contiguous zeroed RAM for ITS/LPIs */
    uint64_t gic_its_mem_pa;
    uint64_t plic_va;
    uint64_t aplic_va;
    uint64_t imsic_va;
    uint32_t bsp_hw_id;
    uint32_t timer_irq;
    bool has_legacy_8259;
    bool has_aia;
} mb_intc_cfg_t;

typedef struct {
    uint64_t hpet_va;
    uint32_t pm_timer_port;
    uint64_t freq_hz;
    bool has_sstc;
} mb_timer_cfg_t;

typedef void (*mb_ap_entry_fn_t)(uint32_t cpu_id);

/* Interrupt controller & IPIs. */
void arch_intc_init_bsp(const mb_intc_cfg_t *MB_NONNULL cfg);
void arch_intc_init_ap(uint32_t cpu_id);
void arch_intc_enable_irq(uint32_t irq_num);
void arch_intc_disable_irq(uint32_t irq_num);
bool arch_msi_alloc(uint32_t pci_dev_id, uint64_t *MB_NONNULL out_msg_addr,
                    uint32_t *MB_NONNULL out_msg_data, uint32_t *MB_NONNULL out_irq_token);
uint32_t arch_pci_intx_irq(uint8_t dev, uint8_t pin);
uint32_t arch_intc_ack(uint32_t trap_vector);
void arch_intc_eoi(uint32_t irq_token);
void arch_ipi_send(uint32_t target_cpu, uint32_t target_hw_id, enum mb_ipi_kind kind);
uint32_t arch_ipi_take_pending(uint32_t cpu_id);

/* Monotonic counter & per-CPU one-shot timer. */
void arch_timer_init_bsp(const mb_timer_cfg_t *MB_NONNULL cfg);
void arch_timer_init_ap(void);
uint64_t arch_ticks_now(void);
uint64_t arch_ticks_freq(void);
void arch_timer_arm_oneshot(uint64_t delta_ticks);
void arch_timer_ack(void);

/* Secondary CPU bringup & per-CPU initialization. */
void arch_set_image_bases(uint64_t va_base, uint64_t pa_base);
void arch_cpu_ap_init(uint32_t cpu_id, uint32_t hw_id, uint64_t estack_top);
[[nodiscard]] mb_errno_t arch_smp_start_cpu(uint32_t cpu_id, uint64_t hw_id, uint64_t stack_top,
                                            uint64_t kernel_root_pa,
                                            mb_ap_entry_fn_t MB_NONNULL entry, uint8_t peer_model);

/* Synchronization / idle / console input / firmware conduit helpers. */
void arch_irq_enable(void);
void arch_irq_disable(void);
bool arch_irq_is_enabled(void);
void arch_idle_wait(void);
void arch_fence_after_seq_cst(void);
void arch_console_set_mmio(uint64_t va, uint8_t uart_model);
int arch_console_getc_nonblock(void);
typedef struct {
    uint64_t x0;
    uint64_t x1;
    uint64_t x2;
    uint64_t x3;
    uint64_t x6;
} mb_smc_res_t;

int64_t arch_smc_call(uint64_t fid, uint64_t a1, uint64_t a2, uint64_t a3);
void arch_smc_call6(uint64_t x0, uint64_t x1, uint64_t x2, uint64_t x3, uint64_t x4, uint64_t x5,
                    uint64_t x6, mb_smc_res_t *MB_NONNULL out);
uint8_t arch_ioport_in8(uint16_t port);
void arch_ioport_out8(uint16_t port, uint8_t val);
/* Returns 0x40 (P-core), 0x20 (E-core) on x86 hybrid CPUs, or 0 otherwise. */
uint8_t arch_x86_cpuid_hybrid_type(void);
/* Returns true on AuthenticAMD x86 CPUs and outputs decoded family/model/stepping. */
bool arch_x86_cpuid_amd_family(uint32_t *MB_NULLABLE out_family, uint32_t *MB_NULLABLE out_model,
                               uint32_t *MB_NULLABLE out_stepping);
void arch_riscv_configure_extensions(uint64_t common_isa, uint32_t cbo_line_bytes);
bool arch_riscv_has_zicbom(void);
bool arch_riscv_has_sstc(void);
bool arch_riscv_has_aia(void);

#endif /* MB_ARCH_PLATFORM_H */
