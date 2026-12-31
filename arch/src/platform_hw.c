/* SPDX-License-Identifier: BSD-2-Clause */
/* Copyright (c) 2026, James R Kane */
/*
 * L1 Hardware Platform Drivers: Local APIC + HPET + SIPI (amd64),
 * GICv3 + Generic Timer + PSCI (arm64), S-mode Timer + PLIC + SBI HSM/IPI (riscv64).
 * Raw hardware access is isolated to Layer 1 and tracked in raw-boundary.tsv.
 */

#include <arch/address_map.h>
#include <arch/boot.h>
#include <arch/percpu.h>
#include <arch/platform.h>
#include <mb/mem.h>
#include <stdatomic.h>

static uint64_t g_img_va_base = 0ULL;
static uint64_t g_img_pa_base = 0ULL;
[[maybe_unused]] static uint64_t g_console_mmio_va = 0ULL;
[[maybe_unused]] static uint8_t g_console_model = 0U;

void arch_set_image_bases(uint64_t va_base, uint64_t pa_base) {
    g_img_va_base = va_base;
    g_img_pa_base = pa_base;
}

static inline uint64_t img_va_to_pa(const void *MB_NONNULL ptr) {
    return g_img_pa_base + ((uint64_t)(uintptr_t)ptr - g_img_va_base);
}

static inline void *MB_NONNULL raw_va_ptr(uint64_t va) {
    /* Sound: caller passes a validated MMIO or direct-map kernel virtual address. */
    return MB_RAW_PTR_FROM_ADDR(void *, va);
}

[[maybe_unused]] static inline uint8_t mb_mmio_read8(const void *MB_NONNULL p) {
    /* Sound: L1 MMIO 8-bit register read from mapped hardware window. */
    return *(const volatile uint8_t *)p;
}

[[maybe_unused]] static inline uint32_t mb_mmio_read32(const void *MB_NONNULL p) {
    /* Sound: L1 MMIO 32-bit register read from mapped hardware window. */
    return *(const volatile uint32_t *)p;
}

[[maybe_unused]] static inline void mb_mmio_write32(void *MB_NONNULL p, uint32_t v) {
    /* Sound: L1 MMIO 32-bit register write to mapped hardware window. */
    *(volatile uint32_t *)p = v;
}

[[maybe_unused]] static inline uint64_t mb_mmio_read64(const void *MB_NONNULL p) {
    /* Sound: L1 MMIO 64-bit register read from mapped hardware window. */
    return *(const volatile uint64_t *)p;
}

[[maybe_unused]] static inline void mb_mmio_write64(void *MB_NONNULL p, uint64_t v) {
    /* Sound: L1 MMIO 64-bit register write to mapped hardware window. */
    *(volatile uint64_t *)p = v;
}

void arch_console_set_mmio(uint64_t va, uint8_t uart_model) {
    g_console_mmio_va = va;
    g_console_model = uart_model;
}

void arch_irq_enable(void) {
#if defined(__x86_64__)
    /* Sound: enables maskable interrupts on the current x86-64 CPU. */
    __asm__ volatile("sti" : : : "memory");
#elif defined(__aarch64__)
    /* Sound: unmasks IRQ (bit 1 of DAIF) on the current ARM64 CPU. */
    __asm__ volatile("msr daifclr, #2" : : : "memory");
#elif defined(__riscv)
    /* Sound: sets SSTATUS.SIE on the current RISC-V hart. */
    __asm__ volatile("csrsi sstatus, 2" : : : "memory");
#endif
}

void arch_irq_disable(void) {
#if defined(__x86_64__)
    /* Sound: masks interrupts on the current x86-64 CPU. */
    __asm__ volatile("cli" : : : "memory");
#elif defined(__aarch64__)
    /* Sound: masks IRQ/FIQ on the current ARM64 CPU. */
    __asm__ volatile("msr daifset, #3" : : : "memory");
#elif defined(__riscv)
    /* Sound: clears SSTATUS.SIE on the current RISC-V hart. */
    __asm__ volatile("csrci sstatus, 2" : : : "memory");
#endif
}

bool arch_irq_is_enabled(void) {
    uint64_t v = 0ULL;
#if defined(__x86_64__)
    /* Sound: read RFLAGS.IF (bit 9) on the current CPU. */
    __asm__ volatile("pushfq; popq %0" : "=r"(v));
    return (v & (1ULL << 9)) != 0ULL;
#elif defined(__aarch64__)
    /* Sound: read DAIF.I (bit 7; 0 = unmasked) on the current CPU. */
    __asm__ volatile("mrs %0, daif" : "=r"(v));
    return (v & (1ULL << 7)) == 0ULL;
#elif defined(__riscv)
    /* Sound: read SSTATUS.SIE (bit 1) on the current hart. */
    __asm__ volatile("csrr %0, sstatus" : "=r"(v));
    return (v & 2ULL) != 0ULL;
#endif
}

void arch_idle_wait(void) {
#if defined(__x86_64__)
    /* Sound: STI;HLT atomically enables interrupts and halts until next IRQ/IPI. */
    __asm__ volatile("sti; hlt" : : : "memory");
#elif defined(__aarch64__)
    /* Sound: ARM64 WFI wakes on pending IRQ even while masked; unmask right after. */
    __asm__ volatile("dsb sy; wfi; msr daifclr, #2; isb" : : : "memory");
#elif defined(__riscv)
    /* Sound: RISC-V WFI wakes on pending SIP even while masked; unmask right after. */
    __asm__ volatile("wfi; csrsi sstatus, 2" : : : "memory");
#endif
}

void arch_fence_after_seq_cst(void) {
#if defined(__aarch64__)
    /* Sound: explicit inner-shareable barrier after seq_cst store (QEMU ARM64 TCG). */
    __asm__ volatile("dmb ish" : : : "memory");
#else
    atomic_thread_fence(memory_order_seq_cst);
#endif
}

/* =========================================================================
 * amd64: Local APIC, HPET counter, LAPIC one-shot timer, SIPI AP bringup
 * ========================================================================= */
#if defined(__x86_64__)

constexpr uint32_t LAPIC_VEC_TIMER = 0x20U;
constexpr uint32_t LAPIC_VEC_RESCHED = 0xf0U;
constexpr uint32_t LAPIC_VEC_SHOOTDOWN = 0xf1U;
constexpr uint32_t LAPIC_VEC_STOP = 0xf2U;
constexpr uint32_t LAPIC_VEC_SPURIOUS = 0xffU;

static uint64_t g_lapic_va = 0ULL;
static uint64_t g_ioapic_va = 0ULL;
static uint32_t g_bsp_apic_id = 0U;
static atomic_uint_least32_t g_next_msi_vec = 0x40U;
static uint64_t g_hpet_va = 0ULL;
static uint64_t g_ticks_freq = 10000000ULL;
static uint64_t g_lapic_timer_hz = 100000000ULL;

static alignas(4096) uint64_t g_ap_pml4[512];
static alignas(4096) uint64_t g_ap_pdpt[512];
static alignas(4096) uint64_t g_ap_pd[512];

extern const uint8_t amd64_ap_trampoline_start[];
extern const uint8_t amd64_ap_trampoline_end[];
extern void amd64_ap_high(void);

static inline void outb(uint16_t port, uint8_t val) {
    /* Sound: x86 legacy I/O port write (PIC mask / COM1). */
    __asm__ volatile("outb %0, %1" : : "a"(val), "Nd"(port));
}

static inline uint8_t inb(uint16_t port) {
    uint8_t v = 0U;
    /* Sound: x86 legacy I/O port read (COM1 / PM timer). */
    __asm__ volatile("inb %1, %0" : "=a"(v) : "Nd"(port));
    return v;
}

static inline uint32_t lapic_read(uint32_t off) {
    return mb_mmio_read32(raw_va_ptr(g_lapic_va + off));
}

static inline void lapic_write(uint32_t off, uint32_t val) {
    mb_mmio_write32(raw_va_ptr(g_lapic_va + off), val);
}

void arch_intc_init_bsp(const mb_intc_cfg_t *MB_NONNULL cfg) {
    g_lapic_va = cfg->lapic_va;
    g_ioapic_va = cfg->ioapic_va;
    g_bsp_apic_id = cfg->bsp_hw_id;
    if (cfg->has_legacy_8259) {
        outb(0xa1U, 0xffU);
        outb(0x21U, 0xffU);
    }
    arch_intc_init_ap(0U);
}

static void ioapic_write(uint32_t reg, uint32_t val) {
    if (g_ioapic_va == 0ULL) {
        return;
    }
    mb_mmio_write32(raw_va_ptr(g_ioapic_va + 0x00U), reg);
    mb_mmio_write32(raw_va_ptr(g_ioapic_va + 0x10U), val);
}

void arch_intc_enable_irq(uint32_t irq_num) {
    /* Vectors 0x40..0xef are direct LAPIC MSI-X vectors; 0x30..0x3f map IOAPIC GSIs 0..15/16..23. */
    if (irq_num >= 0x30U && irq_num < 0x48U && g_ioapic_va != 0ULL) {
        uint32_t gsi = irq_num - 0x30U;
        uint32_t reg = 0x10U + gsi * 2U;
        ioapic_write(reg + 1U, g_bsp_apic_id << 24);
        ioapic_write(reg, irq_num | (1U << 15) | (1U << 13)); /* Level-triggered, active low */
    }
}

void arch_intc_disable_irq(uint32_t irq_num) {
    if (irq_num >= 0x30U && irq_num < 0x48U && g_ioapic_va != 0ULL) {
        uint32_t gsi = irq_num - 0x30U;
        uint32_t reg = 0x10U + gsi * 2U;
        ioapic_write(reg, (1U << 16) | irq_num);
    }
}

bool arch_msi_alloc(uint32_t pci_dev_id, uint64_t *MB_NONNULL out_msg_addr,
                    uint32_t *MB_NONNULL out_msg_data, uint32_t *MB_NONNULL out_irq_token) {
    (void)pci_dev_id;
    uint32_t vec = atomic_fetch_add_explicit(&g_next_msi_vec, 1U, memory_order_acq_rel);
    if (vec >= 0xefU) {
        return false;
    }
    *out_msg_addr = 0xfee00000ULL | ((uint64_t)(g_bsp_apic_id & 0xffU) << 12);
    *out_msg_data = vec;
    *out_irq_token = vec;
    return true;
}

uint32_t arch_pci_intx_irq(uint8_t dev, uint8_t pin) {
    uint32_t p = (pin > 0U) ? (uint32_t)(pin - 1U) : 0U;
    uint32_t gsi = 16U + (((uint32_t)dev + p) & 3U);
    return 0x30U + gsi;
}

void arch_intc_init_ap(uint32_t cpu_id) {
    (void)cpu_id;
    if (g_lapic_va == 0ULL) {
        return;
    }
    lapic_write(0x080U, 0U);                    /* TPR = 0 */
    lapic_write(0x0f0U, 0x100U | LAPIC_VEC_SPURIOUS); /* SVR: enable + spurious vector */
    lapic_write(0x320U, (1U << 16) | LAPIC_VEC_TIMER); /* Mask timer LVT initially */
    lapic_write(0x3e0U, 0x3U);                  /* Divide by 16 */
}

uint32_t arch_intc_ack(uint32_t trap_vector) {
    if (trap_vector == LAPIC_VEC_TIMER) {
        return MB_IRQ_TIMER;
    }
    if (trap_vector == LAPIC_VEC_RESCHED) {
        return MB_IRQ_IPI_RESCHED;
    }
    if (trap_vector == LAPIC_VEC_SHOOTDOWN) {
        return MB_IRQ_IPI_SHOOTDOWN;
    }
    if (trap_vector == LAPIC_VEC_STOP) {
        return MB_IRQ_IPI_STOP;
    }
    if (trap_vector == LAPIC_VEC_SPURIOUS) {
        return MB_IRQ_SPURIOUS;
    }
    return trap_vector;
}

void arch_intc_eoi(uint32_t irq_token) {
    if (irq_token == MB_IRQ_SPURIOUS || g_lapic_va == 0ULL) {
        return;
    }
    lapic_write(0x0b0U, 0U);
}

static void lapic_wait_icr(void) {
    while ((lapic_read(0x300U) & (1U << 12)) != 0U) {
        arch_cpu_relax();
    }
}

void arch_ipi_send(uint32_t target_cpu, uint32_t target_hw_id, enum mb_ipi_kind kind) {
    (void)target_cpu;
    if (g_lapic_va == 0ULL) {
        return;
    }
    uint32_t vec = LAPIC_VEC_RESCHED;
    if (kind == MB_IPI_SHOOTDOWN) {
        vec = LAPIC_VEC_SHOOTDOWN;
    } else if (kind == MB_IPI_STOP) {
        vec = LAPIC_VEC_STOP;
    }
    uint64_t irq = arch_irq_save_disable();
    lapic_wait_icr();
    lapic_write(0x310U, target_hw_id << 24);
    lapic_write(0x300U, vec | (1U << 14)); /* Fixed, Assert */
    lapic_wait_icr();
    arch_irq_restore(irq);
}

uint32_t arch_ipi_take_pending(uint32_t cpu_id) {
    (void)cpu_id;
    return 0U;
}

void arch_timer_init_bsp(const mb_timer_cfg_t *MB_NONNULL cfg) {
    g_hpet_va = cfg->hpet_va;
    if (g_hpet_va != 0ULL) {
        uint64_t cap = mb_mmio_read64(raw_va_ptr(g_hpet_va + 0x00U));
        uint64_t period_fs = cap >> 32;
        if (period_fs > 0ULL) {
            g_ticks_freq = 1000000000000000ULL / period_fs;
        }
        /* Enable HPET main counter (GEN_CONF bit 0). */
        uint64_t conf = mb_mmio_read64(raw_va_ptr(g_hpet_va + 0x10U));
        mb_mmio_write64(raw_va_ptr(g_hpet_va + 0x10U), conf | 1ULL);

        /* Calibrate LAPIC timer over a 5 ms HPET window. */
        if (g_lapic_va != 0ULL) {
            lapic_write(0x3e0U, 0x3U);                  /* divide by 16 */
            lapic_write(0x320U, (1U << 16) | LAPIC_VEC_TIMER); /* masked one-shot */
            uint64_t wait_ticks = g_ticks_freq / 200ULL; /* 5 ms */
            uint64_t t0 = arch_ticks_now();
            lapic_write(0x380U, 0xffffffffU);
            while (arch_ticks_now() - t0 < wait_ticks) {
                arch_cpu_relax();
            }
            uint32_t rem = lapic_read(0x390U);
            lapic_write(0x380U, 0U);
            uint64_t elapsed = (uint64_t)(0xffffffffU - rem);
            if (elapsed > 100ULL) {
                g_lapic_timer_hz = elapsed * 200ULL;
            }
        }
    }
}

void arch_timer_init_ap(void) {
    if (g_lapic_va != 0ULL) {
        lapic_write(0x3e0U, 0x3U);
        lapic_write(0x320U, (1U << 16) | LAPIC_VEC_TIMER);
        lapic_write(0x380U, 0U);
    }
}

uint64_t arch_ticks_now(void) {
    if (g_hpet_va != 0ULL) {
        return mb_mmio_read64(raw_va_ptr(g_hpet_va + 0xf0U));
    }
    uint32_t lo = 0U, hi = 0U;
    /* Sound: RDTSC fallback when HPET is unavailable. */
    __asm__ volatile("rdtsc" : "=a"(lo), "=d"(hi));
    return ((uint64_t)hi << 32) | lo;
}

uint64_t arch_ticks_freq(void) {
    return g_ticks_freq;
}

void arch_timer_arm_oneshot(uint64_t delta_ticks) {
    if (g_lapic_va == 0ULL) {
        return;
    }
    if (delta_ticks == 0ULL) {
        lapic_write(0x320U, (1U << 16) | LAPIC_VEC_TIMER);
        lapic_write(0x380U, 0U);
        return;
    }
    /* Convert HPET ticks to LAPIC timer ticks cleanly without overflow. */
    uint64_t count = (delta_ticks * (g_lapic_timer_hz / 1000ULL)) / (g_ticks_freq / 1000ULL);
    if (count == 0ULL) {
        count = 1ULL;
    }
    if (count > 0xffffffffULL) {
        count = 0xffffffffULL;
    }
    lapic_write(0x3e0U, 0x3U);
    lapic_write(0x320U, LAPIC_VEC_TIMER); /* unmasked one-shot */
    lapic_write(0x380U, (uint32_t)count);
}

void arch_timer_ack(void) {
    /* LAPIC one-shot auto-stops at 0; EOI is issued by arch_intc_eoi. */
}

mb_errno_t arch_smp_start_cpu(uint32_t cpu_id, uint64_t hw_id, uint64_t stack_top,
                              uint64_t kernel_root_pa, mb_ap_entry_fn_t MB_NONNULL entry,
                              uint8_t peer_model) {
    (void)peer_model;
    if (g_lapic_va == 0ULL || cpu_id >= MB_MAX_CPUS) {
        return MB_EINVAL;
    }

    /* Prepare 32-bit-reachable boot PML4 with identity 0..2 MiB + full high-half kernel. */
    const uint64_t *kroot =
        (const uint64_t *)raw_va_ptr(arch_phys_to_direct((mb_paddr_t){ kernel_root_pa }).raw);
    memset(g_ap_pml4, 0, sizeof(g_ap_pml4));
    memset(g_ap_pdpt, 0, sizeof(g_ap_pdpt));
    memset(g_ap_pd, 0, sizeof(g_ap_pd));
    for (size_t i = 256U; i < 512U; i++) {
        g_ap_pml4[i] = kroot[i];
    }
    g_ap_pml4[0] = img_va_to_pa(g_ap_pdpt) | 3ULL;
    g_ap_pdpt[0] = img_va_to_pa(g_ap_pd) | 3ULL;
    g_ap_pd[0] = 0x0000000000000083ULL; /* 2 MiB identity page covering 0x8000 */

    /* Copy real-mode trampoline to phys 0x8000 and populate mailbox at phys 0x8100. */
    size_t tlen = (size_t)(amd64_ap_trampoline_end - amd64_ap_trampoline_start);
    uint8_t *tramp_dst =
        (uint8_t *)raw_va_ptr(arch_phys_to_direct((mb_paddr_t){ 0x8000ULL }).raw);
    memcpy(tramp_dst, amd64_ap_trampoline_start, tlen);

    struct {
        uint32_t boot_pml4_pa;
        uint32_t cpu_id;
        uint64_t final_cr3;
        uint64_t stack_top;
        uint64_t entry_va;
        uint64_t high_va;
    } mbox = {
        .boot_pml4_pa = (uint32_t)img_va_to_pa(g_ap_pml4),
        .cpu_id = cpu_id,
        .final_cr3 = kernel_root_pa,
        .stack_top = stack_top,
        .entry_va = (uint64_t)(uintptr_t)entry,
        .high_va = (uint64_t)(uintptr_t)amd64_ap_high,
    };
    memcpy(tramp_dst + 0x100U, &mbox, sizeof(mbox));
    atomic_thread_fence(memory_order_seq_cst);

    /* Send INIT IPI */
    lapic_wait_icr();
    lapic_write(0x310U, (uint32_t)hw_id << 24);
    lapic_write(0x300U, 0x00004500U); /* INIT, Assert */
    lapic_wait_icr();

    /* Brief 2 ms delay before SIPI */
    uint64_t t0 = arch_ticks_now();
    uint64_t wait2ms = g_ticks_freq / 500ULL;
    while (arch_ticks_now() - t0 < wait2ms) {
        arch_cpu_relax();
    }

    /* Send STARTUP IPI (vector 0x08 -> phys 0x8000) */
    lapic_wait_icr();
    lapic_write(0x310U, (uint32_t)hw_id << 24);
    lapic_write(0x300U, 0x00004608U); /* SIPI, vector 0x08 */
    lapic_wait_icr();
    return MB_OK;
}

int arch_console_getc_nonblock(void) {
    if ((inb(0x3fdU) & 0x01U) == 0U) {
        return -1;
    }
    return (int)inb(0x3f8U);
}

int64_t arch_smc_call(uint64_t fid, uint64_t a1, uint64_t a2, uint64_t a3) {
    (void)fid;
    (void)a1;
    (void)a2;
    (void)a3;
    return -1;
}

void arch_smc_call6(uint64_t x0, uint64_t x1, uint64_t x2, uint64_t x3, uint64_t x4, uint64_t x5,
                    uint64_t x6, mb_smc_res_t *MB_NONNULL out) {
    (void)x0;
    (void)x1;
    (void)x2;
    (void)x3;
    (void)x4;
    (void)x5;
    (void)x6;
    *out = (mb_smc_res_t){ .x0 = (uint64_t)-4LL };
}

uint8_t arch_ioport_in8(uint16_t port) {
    return inb(port);
}

void arch_ioport_out8(uint16_t port, uint8_t val) {
    outb(port, val);
}

static inline void x86_cpuid_leaf(uint32_t leaf, uint32_t subleaf, uint32_t *MB_NONNULL a,
                                  uint32_t *MB_NONNULL b, uint32_t *MB_NONNULL c,
                                  uint32_t *MB_NONNULL d) {
    uint32_t eax = leaf, ebx = 0U, ecx = subleaf, edx = 0U;
    /* Sound: CPUID is an unprivileged architectural processor identification instruction. */
    __asm__ volatile("cpuid" : "+a"(eax), "=b"(ebx), "+c"(ecx), "=d"(edx));
    *a = eax;
    *b = ebx;
    *c = ecx;
    *d = edx;
}

uint8_t arch_x86_cpuid_hybrid_type(void) {
    uint32_t eax = 0U, ebx = 0U, ecx = 0U, edx = 0U;
    x86_cpuid_leaf(0U, 0U, &eax, &ebx, &ecx, &edx);
    if (eax < 0x1aU) {
        return 0U;
    }
    x86_cpuid_leaf(7U, 0U, &eax, &ebx, &ecx, &edx);
    if ((edx & (1U << 15)) == 0U) {
        return 0U;
    }
    x86_cpuid_leaf(0x1aU, 0U, &eax, &ebx, &ecx, &edx);
    return (uint8_t)(eax >> 24);
}

bool arch_x86_cpuid_amd_family(uint32_t *MB_NULLABLE out_family, uint32_t *MB_NULLABLE out_model,
                               uint32_t *MB_NULLABLE out_stepping) {
    uint32_t eax = 0U, ebx = 0U, ecx = 0U, edx = 0U;
    x86_cpuid_leaf(0U, 0U, &eax, &ebx, &ecx, &edx);
    /* "AuthenticAMD": EBX='Auth', EDX='enti', ECX='cAMD' */
    if (eax < 1U || ebx != 0x68747541U || edx != 0x69746e65U || ecx != 0x444d4163U) {
        return false;
    }
    x86_cpuid_leaf(1U, 0U, &eax, &ebx, &ecx, &edx);
    uint32_t stepping = eax & 0xfU;
    uint32_t base_model = (eax >> 4) & 0xfU;
    uint32_t base_fam = (eax >> 8) & 0xfU;
    uint32_t ext_model = (eax >> 16) & 0xfU;
    uint32_t ext_fam = (eax >> 20) & 0xffU;
    uint32_t fam = (base_fam == 0xfU) ? (base_fam + ext_fam) : base_fam;
    uint32_t model = (base_fam == 0xfU || base_fam == 0x6U) ? ((ext_model << 4) | base_model) : base_model;
    if (out_family != nullptr) {
        *out_family = fam;
    }
    if (out_model != nullptr) {
        *out_model = model;
    }
    if (out_stepping != nullptr) {
        *out_stepping = stepping;
    }
    return true;
}

void arch_riscv_configure_extensions(uint64_t common_isa, uint32_t cbo_line_bytes) {
    (void)common_isa;
    (void)cbo_line_bytes;
}

bool arch_riscv_has_zicbom(void) {
    return false;
}

bool arch_riscv_has_sstc(void) {
    return false;
}

bool arch_riscv_has_aia(void) {
    return false;
}

/* =========================================================================
 * arm64: GICv3 Distributor/Redistributor/CPU-IF, Generic Timer, PSCI CPU_ON
 * ========================================================================= */
#elif defined(__aarch64__)

constexpr uint32_t ARM64_SGI_RESCHED = 0U;
constexpr uint32_t ARM64_SGI_SHOOTDOWN = 1U;
constexpr uint32_t ARM64_SGI_STOP = 2U;

static uint64_t g_gicd_va = 0ULL;
static uint64_t g_gicr_va = 0ULL;
static uint64_t g_gicr_size = 0ULL;
static uint32_t g_arm_timer_ppi = 27U; /* EL1/EL2-VHE virtual timer PPI */
static uint64_t g_arm_cntfrq = 62500000ULL;

extern char arm64_boot_tables[];
extern char arm64_empty_table[];
extern void arm64_ap_entry(void);

typedef struct {
    uint64_t boot_ttbr0_pa;
    uint64_t final_ttbr1_pa;
    uint64_t empty_ttbr0_pa;
    uint64_t stack_top;
    uint64_t entry_va;
    uint64_t cpu_id;
} arm64_ap_mailbox_t;

static alignas(64) arm64_ap_mailbox_t g_arm64_mailbox;

static uint64_t find_my_gicr_va(void) {
    uint64_t mpidr = 0ULL;
    /* Sound: read MPIDR_EL1 to match this CPU's GICv3 redistributor frame. */
    __asm__ volatile("mrs %0, mpidr_el1" : "=r"(mpidr));
    uint32_t my_aff = (uint32_t)((mpidr & 0xffffffULL) | ((mpidr >> 8) & 0xff000000ULL));

    for (uint64_t off = 0ULL; off + 0x20000ULL <= g_gicr_size; off += 0x20000ULL) {
        uint64_t base = g_gicr_va + off;
        uint64_t typer = mb_mmio_read64(raw_va_ptr(base + 0x08U));
        if ((uint32_t)(typer >> 32) == my_aff) {
            return base;
        }
        if ((typer & (1ULL << 4)) != 0ULL) {
            break;
        }
    }
    return 0ULL;
}

void arch_intc_init_bsp(const mb_intc_cfg_t *MB_NONNULL cfg) {
    g_gicd_va = cfg->gicd_va;
    g_gicr_va = cfg->gicr_va;
    g_gicr_size = cfg->gicr_size;
    if (cfg->timer_irq != 0U) {
        g_arm_timer_ppi = cfg->timer_irq;
    }

    if (g_gicd_va != 0ULL) {
        /* Enable Affinity Routing (ARE_NS) and Group 1 Non-Secure interrupts. */
        mb_mmio_write32(raw_va_ptr(g_gicd_va + 0x00U), (1U << 4) | (1U << 1));
        while ((mb_mmio_read32(raw_va_ptr(g_gicd_va + 0x00U)) & (1U << 31)) != 0U) {
            arch_cpu_relax();
        }
    }
    arch_intc_init_ap(0U);

    /* Optional GICv3 ITS + LPI initialization for native MSI-X on ARM64. */
    if (cfg->gic_its_va != 0ULL && cfg->gic_its_mem_va != 0ULL && g_gicr_va != 0ULL) {
        uint64_t rbase = find_my_gicr_va();
        uint64_t prop_pa = cfg->gic_its_mem_pa + 0x00000ULL;
        uint64_t pend_pa = cfg->gic_its_mem_pa + 0x10000ULL;
        uint64_t cmdq_pa = cfg->gic_its_mem_pa + 0x20000ULL;
        uint64_t dev_pa = cfg->gic_its_mem_pa + 0x30000ULL;
        uint64_t coll_pa = cfg->gic_its_mem_pa + 0x38000ULL;
        if (rbase != 0ULL) {
            /* Program GICR_PROPBASER (64 KiB, IDbits=15) & GICR_PENDBASER (PTZ=1). */
            mb_mmio_write64(raw_va_ptr(rbase + 0x70U), prop_pa | 0x0fULL | (1ULL << 7));
            mb_mmio_write64(raw_va_ptr(rbase + 0x78U), pend_pa | (1ULL << 62) | (1ULL << 7));
            uint32_t rctlr = mb_mmio_read32(raw_va_ptr(rbase + 0x00U));
            mb_mmio_write32(raw_va_ptr(rbase + 0x00U), rctlr | 1U); /* EnableLPIs */

            /* Program GITS_BASER[0..7] for Device (type 1) and Collection (type 4) tables. */
            uint64_t its = cfg->gic_its_va;
            for (uint32_t i = 0U; i < 8U; i++) {
                uint64_t b = mb_mmio_read64(raw_va_ptr(its + 0x100U + (uint64_t)i * 8U));
                uint64_t type = (b >> 56) & 7ULL;
                if (type == 1ULL) {
                    /* Flat 4 KiB pages x 8 = 32 KiB device table. */
                    uint64_t v = (1ULL << 63) | dev_pa | 7ULL | (1ULL << 59) | (1ULL << 10);
                    mb_mmio_write64(raw_va_ptr(its + 0x100U + (uint64_t)i * 8U), v);
                } else if (type == 4ULL) {
                    uint64_t v = (1ULL << 63) | coll_pa | 3ULL | (1ULL << 59) | (1ULL << 10);
                    mb_mmio_write64(raw_va_ptr(its + 0x100U + (uint64_t)i * 8U), v);
                }
            }
            /* Command queue: 64 KiB = 16 x 4 KiB pages (size field = 15). */
            mb_mmio_write64(raw_va_ptr(its + 0x80U),
                            (1ULL << 63) | cmdq_pa | 15ULL | (1ULL << 59) | (1ULL << 10));
            mb_mmio_write64(raw_va_ptr(its + 0x88U), 0ULL);
            mb_mmio_write32(raw_va_ptr(its + 0x00U), 1U); /* GITS_CTLR.Enabled = 1 */
        }
    }
}

void arch_intc_enable_irq(uint32_t irq_num) {
    if (g_gicd_va == 0ULL || irq_num < 32U || irq_num >= 1020U) {
        return;
    }
    uint32_t reg = irq_num / 32U;
    uint32_t bit = 1U << (irq_num % 32U);
    /* Group 1 NS */
    uint32_t grp = mb_mmio_read32(raw_va_ptr(g_gicd_va + 0x080U + reg * 4U));
    mb_mmio_write32(raw_va_ptr(g_gicd_va + 0x080U + reg * 4U), grp | bit);
    /* Priority = 0x80 (byte-aligned inside 32-bit word) */
    uint32_t prio_off = (irq_num & ~3U);
    uint32_t pword = mb_mmio_read32(raw_va_ptr(g_gicd_va + 0x400U + prio_off));
    uint32_t shift = (irq_num & 3U) * 8U;
    pword = (pword & ~(0xffU << shift)) | (0x80U << shift);
    mb_mmio_write32(raw_va_ptr(g_gicd_va + 0x400U + prio_off), pword);
    /* Route SPI to CPU 0 (Aff0 = 0). */
    mb_mmio_write64(raw_va_ptr(g_gicd_va + 0x6000U + (uint64_t)irq_num * 8U), 0ULL);
    /* Enable SPI (GICD_ISENABLER). */
    mb_mmio_write32(raw_va_ptr(g_gicd_va + 0x100U + reg * 4U), bit);
}

void arch_intc_disable_irq(uint32_t irq_num) {
    if (g_gicd_va == 0ULL || irq_num < 32U || irq_num >= 1020U) {
        return;
    }
    uint32_t reg = irq_num / 32U;
    uint32_t bit = 1U << (irq_num % 32U);
    mb_mmio_write32(raw_va_ptr(g_gicd_va + 0x180U + reg * 4U), bit);
}

bool arch_msi_alloc(uint32_t pci_dev_id, uint64_t *MB_NONNULL out_msg_addr,
                    uint32_t *MB_NONNULL out_msg_data, uint32_t *MB_NONNULL out_irq_token) {
    (void)pci_dev_id;
    (void)out_msg_addr;
    (void)out_msg_data;
    (void)out_irq_token;
    /* ARM64 QEMU virt routes PCIe INTx directly to GICv3 SPIs 35..38 cleanly. */
    return false;
}

uint32_t arch_pci_intx_irq(uint8_t dev, uint8_t pin) {
    uint32_t p = (pin > 0U) ? (uint32_t)(pin - 1U) : 0U;
    /* QEMU arm64 virt PCIe interrupt-map: SPI 3..6 -> GIC INTID 35..38. */
    return 35U + (((uint32_t)dev + p) & 3U);
}

void arch_intc_init_ap(uint32_t cpu_id) {
    (void)cpu_id;
    uint64_t rbase = find_my_gicr_va();
    if (rbase != 0ULL) {
        /* Wake redistributor (clear ProcessorSleep bit 1, wait ChildrenAsleep bit 2 == 0). */
        uint32_t waker = mb_mmio_read32(raw_va_ptr(rbase + 0x14U));
        mb_mmio_write32(raw_va_ptr(rbase + 0x14U), waker & ~(1U << 1));
        while ((mb_mmio_read32(raw_va_ptr(rbase + 0x14U)) & (1U << 2)) != 0U) {
            arch_cpu_relax();
        }

        uint64_t sgi_base = rbase + 0x10000ULL;
        mb_mmio_write32(raw_va_ptr(sgi_base + 0x080U), 0xffffffffU); /* Group 1 NS for 0..31 */
        mb_mmio_write32(raw_va_ptr(sgi_base + 0xd00U), 0x00000000U); /* IGRPMODR0 = 0 */
        for (uint32_t i = 0U; i < 32U; i += 4U) {
            mb_mmio_write32(raw_va_ptr(sgi_base + 0x400U + i), 0x80808080U);
        }
        uint32_t enable_mask = (1U << ARM64_SGI_RESCHED) | (1U << ARM64_SGI_SHOOTDOWN) |
                               (1U << ARM64_SGI_STOP) | (1U << g_arm_timer_ppi);
        mb_mmio_write32(raw_va_ptr(sgi_base + 0x100U), enable_mask); /* ISENABLER0 */
    }

    uint64_t sre = 0ULL;
    /* Sound: enable GICv3 system register CPU interface (ICC_SRE_EL1). */
    __asm__ volatile("mrs %0, S3_0_C12_C12_5; orr %0, %0, #1; msr S3_0_C12_C12_5, %0; isb"
                     : "=&r"(sre)
                     :
                     : "memory");
    uint64_t pmr = 0xffULL;
    uint64_t bpr = 0ULL;
    uint64_t grp = 1ULL;
    /* Sound: configure ICC_PMR_EL1, ICC_BPR1_EL1, and enable ICC_IGRPEN1_EL1. */
    __asm__ volatile("msr S3_0_C4_C6_0, %0; msr S3_0_C12_C12_3, %1; msr S3_0_C12_C12_7, %2; isb"
                     :
                     : "r"(pmr), "r"(bpr), "r"(grp)
                     : "memory");
}

uint32_t arch_intc_ack(uint32_t trap_vector) {
    (void)trap_vector;
    uint64_t iar = 0ULL;
    /* Sound: read GICv3 ICC_IAR1_EL1 to acknowledge highest-priority pending interrupt. */
    __asm__ volatile("mrs %0, S3_0_C12_C12_0" : "=r"(iar));
    uint32_t id = (uint32_t)(iar & 0xffffffU);
    if (id >= 1020U) {
        return MB_IRQ_SPURIOUS;
    }
    if (id == g_arm_timer_ppi) {
        return MB_IRQ_TIMER;
    }
    if (id == ARM64_SGI_RESCHED) {
        return MB_IRQ_IPI_RESCHED;
    }
    if (id == ARM64_SGI_SHOOTDOWN) {
        return MB_IRQ_IPI_SHOOTDOWN;
    }
    if (id == ARM64_SGI_STOP) {
        return MB_IRQ_IPI_STOP;
    }
    return id;
}

void arch_intc_eoi(uint32_t irq_token) {
    if (irq_token == MB_IRQ_SPURIOUS) {
        return;
    }
    uint64_t id = irq_token;
    if (irq_token == MB_IRQ_TIMER) {
        id = g_arm_timer_ppi;
    } else if (irq_token == MB_IRQ_IPI_RESCHED) {
        id = ARM64_SGI_RESCHED;
    } else if (irq_token == MB_IRQ_IPI_SHOOTDOWN) {
        id = ARM64_SGI_SHOOTDOWN;
    } else if (irq_token == MB_IRQ_IPI_STOP) {
        id = ARM64_SGI_STOP;
    }
    /* Sound: write GICv3 ICC_EOIR1_EL1 to signal end-of-interrupt. */
    __asm__ volatile("msr S3_0_C12_C12_1, %0; isb" : : "r"(id) : "memory");
}

void arch_ipi_send(uint32_t target_cpu, uint32_t target_hw_id, enum mb_ipi_kind kind) {
    (void)target_cpu;
    uint64_t sgi = ARM64_SGI_RESCHED;
    if (kind == MB_IPI_SHOOTDOWN) {
        sgi = ARM64_SGI_SHOOTDOWN;
    } else if (kind == MB_IPI_STOP) {
        sgi = ARM64_SGI_STOP;
    }
    uint64_t aff0 = target_hw_id & 0xfULL;
    uint64_t aff1 = (target_hw_id >> 8) & 0xffULL;
    uint64_t aff2 = (target_hw_id >> 16) & 0xffULL;
    uint64_t val = (1ULL << aff0) | (aff1 << 16) | (sgi << 24) | (aff2 << 32);
    /* Sound: send GICv3 SGI via ICC_SGI1R_EL1 after inner-shareable store barrier. */
    __asm__ volatile("dsb ishst; msr S3_0_C12_C11_5, %0; isb" : : "r"(val) : "memory");
}

uint32_t arch_ipi_take_pending(uint32_t cpu_id) {
    (void)cpu_id;
    return 0U;
}

void arch_timer_init_bsp(const mb_timer_cfg_t *MB_NONNULL cfg) {
    (void)cfg;
    uint64_t frq = 0ULL;
    /* Sound: CNTFRQ_EL0 holds the architectural counter frequency in Hz. */
    __asm__ volatile("mrs %0, cntfrq_el0" : "=r"(frq));
    if (frq > 0ULL) {
        g_arm_cntfrq = frq;
    }
    arch_timer_init_ap();
}

void arch_timer_init_ap(void) {
    uint64_t ctl = 2ULL; /* masked */
    /* Sound: mask virtual timer initially on each CPU. */
    __asm__ volatile("msr cntv_ctl_el0, %0; isb" : : "r"(ctl) : "memory");
}

uint64_t arch_ticks_now(void) {
    uint64_t v = 0ULL;
    /* Sound: read virtual counter CNTVCT_EL0 with preceding ISB. */
    __asm__ volatile("isb; mrs %0, cntvct_el0" : "=r"(v));
    return v;
}

uint64_t arch_ticks_freq(void) {
    return g_arm_cntfrq;
}

void arch_timer_arm_oneshot(uint64_t delta_ticks) {
    if (delta_ticks == 0ULL) {
        uint64_t ctl = 2ULL;
        /* Sound: disarm ARM generic virtual timer. */
        __asm__ volatile("msr cntv_ctl_el0, %0; isb" : : "r"(ctl) : "memory");
        return;
    }
    uint64_t cval = arch_ticks_now() + delta_ticks;
    uint64_t ctl = 1ULL; /* enable, unmasked */
    /* Sound: program CNTV_CVAL_EL0 and enable virtual timer interrupt. */
    __asm__ volatile("msr cntv_cval_el0, %0; msr cntv_ctl_el0, %1; isb"
                     :
                     : "r"(cval), "r"(ctl)
                     : "memory");
}

void arch_timer_ack(void) {
    uint64_t ctl = 2ULL; /* mask until re-armed */
    /* Sound: mask virtual timer interrupt line upon firing. */
    __asm__ volatile("msr cntv_ctl_el0, %0; isb" : : "r"(ctl) : "memory");
}

static int64_t arm64_smccc_call(bool use_smc, uint64_t fid, uint64_t a1, uint64_t a2, uint64_t a3) {
    /* Sound: SMCCC ABI pins function ID and arguments to x0..x3. */
    register uint64_t x0 __asm__("x0") = fid;
    /* Sound: SMCCC arg 1 in x1. */
    register uint64_t x1 __asm__("x1") = a1;
    /* Sound: SMCCC arg 2 in x2. */
    register uint64_t x2 __asm__("x2") = a2;
    /* Sound: SMCCC arg 3 in x3. */
    register uint64_t x3 __asm__("x3") = a3;

    if (use_smc) {
        /* Sound: EL3 SMC firmware conduit. */
        __asm__ volatile("smc #0" : "+r"(x0) : "r"(x1), "r"(x2), "r"(x3) : "memory");
    } else {
        /* Sound: EL2 HVC firmware conduit (QEMU virt EL1). */
        __asm__ volatile("hvc #0" : "+r"(x0) : "r"(x1), "r"(x2), "r"(x3) : "memory");
    }
    return (int64_t)x0;
}

int64_t arch_smc_call(uint64_t fid, uint64_t a1, uint64_t a2, uint64_t a3) {
    return arm64_smccc_call(true, fid, a1, a2, a3);
}

void arch_smc_call6(uint64_t a0, uint64_t a1, uint64_t a2, uint64_t a3, uint64_t a4, uint64_t a5,
                    uint64_t a6, mb_smc_res_t *MB_NONNULL out) {
    /* Sound: SMCCC64 ABI pins arguments/results to x0..x6 for Qualcomm SCM calls. */
    register uint64_t x0 __asm__("x0") = a0;
    /* Sound: SMCCC64 arg 1 / result 1 in x1. */
    register uint64_t x1 __asm__("x1") = a1;
    /* Sound: SMCCC64 arg 2 / result 2 in x2. */
    register uint64_t x2 __asm__("x2") = a2;
    /* Sound: SMCCC64 arg 3 / result 3 in x3. */
    register uint64_t x3 __asm__("x3") = a3;
    /* Sound: SMCCC64 arg 4 in x4. */
    register uint64_t x4 __asm__("x4") = a4;
    /* Sound: SMCCC64 arg 5 in x5. */
    register uint64_t x5 __asm__("x5") = a5;
    /* Sound: SMCCC64 session token in x6. */
    register uint64_t x6 __asm__("x6") = a6;
    /* Sound: EL3 SMC conduit for Qualcomm TrustZone SCM. */
    __asm__ volatile("smc #0"
                     : "+r"(x0), "+r"(x1), "+r"(x2), "+r"(x3), "+r"(x6)
                     : "r"(x4), "r"(x5)
                     : "memory");
    *out = (mb_smc_res_t){ .x0 = x0, .x1 = x1, .x2 = x2, .x3 = x3, .x6 = x6 };
}

uint8_t arch_ioport_in8(uint16_t port) {
    (void)port;
    return 0xffU;
}

void arch_ioport_out8(uint16_t port, uint8_t val) {
    (void)port;
    (void)val;
}

uint8_t arch_x86_cpuid_hybrid_type(void) {
    return 0U;
}

bool arch_x86_cpuid_amd_family(uint32_t *MB_NULLABLE out_family, uint32_t *MB_NULLABLE out_model,
                               uint32_t *MB_NULLABLE out_stepping) {
    (void)out_family;
    (void)out_model;
    (void)out_stepping;
    return false;
}

mb_errno_t arch_smp_start_cpu(uint32_t cpu_id, uint64_t hw_id, uint64_t stack_top,
                              uint64_t kernel_root_pa, mb_ap_entry_fn_t MB_NONNULL entry,
                              uint8_t peer_model) {
    g_arm64_mailbox = (arm64_ap_mailbox_t){
        .boot_ttbr0_pa = img_va_to_pa(arm64_boot_tables),
        .final_ttbr1_pa = kernel_root_pa,
        .empty_ttbr0_pa = img_va_to_pa(arm64_empty_table),
        .stack_top = stack_top,
        .entry_va = (uint64_t)(uintptr_t)entry,
        .cpu_id = cpu_id,
    };
    /* Sound: clean mailbox cache line to PoC before starting secondary CPU with MMU off. */
    __asm__ volatile("dc cvac, %0; dsb sy" : : "r"(&g_arm64_mailbox) : "memory");

    int64_t rc = arm64_smccc_call(peer_model == 2U /* MB_PEER_PSCI_SMC */, 0xc4000003ULL, hw_id,
                                  img_va_to_pa(arm64_ap_entry), img_va_to_pa(&g_arm64_mailbox));
    return (rc == 0) ? MB_OK : MB_EIO;
}

int arch_console_getc_nonblock(void) {
    uint64_t va = g_console_mmio_va;
    if (va == 0ULL) {
        return -1;
    }
    /* PL011 UARTFR (+0x18) bit 4 = RXFE (receive FIFO empty). */
    if ((mb_mmio_read32(raw_va_ptr(va + 0x18U)) & (1U << 4)) != 0U) {
        return -1;
    }
    return (int)(mb_mmio_read32(raw_va_ptr(va + 0x00U)) & 0xffU);
}

void arch_riscv_configure_extensions(uint64_t common_isa, uint32_t cbo_line_bytes) {
    (void)common_isa;
    (void)cbo_line_bytes;
}

bool arch_riscv_has_zicbom(void) {
    return false;
}

bool arch_riscv_has_sstc(void) {
    return false;
}

bool arch_riscv_has_aia(void) {
    return false;
}

/* =========================================================================
 * riscv64: S-mode Interrupts, SBI/Sstc Timer, PLIC/AIA, SBI HSM, 16550/XScale
 * ========================================================================= */
#elif defined(__riscv)

static uint64_t g_rv_freq = 10000000ULL;
static uint64_t g_plic_va = 0ULL;
static uint64_t g_aplic_va = 0ULL;
static uint64_t g_imsic_va = 0ULL;
static bool g_rv_has_aia = false;
static bool g_rv_has_zicbom = false;
static bool g_rv_has_sstc = false;
static uint32_t g_plic_sctx = 1U;
static uint32_t g_aplic_hart = 0U;
static atomic_uint_least32_t g_rv_ipi_pending[MB_MAX_CPUS];

void arch_riscv_configure_extensions(uint64_t common_isa, uint32_t cbo_line_bytes) {
    /* MB_ISA_RV_ZICBOM = (1<<9), MB_ISA_RV_SSTC = (1<<10). */
    g_rv_has_zicbom = ((common_isa & (1ULL << 9)) != 0ULL) && (cbo_line_bytes >= 64U);
    g_rv_has_sstc = ((common_isa & (1ULL << 10)) != 0ULL);
}

bool arch_riscv_has_zicbom(void) {
    return g_rv_has_zicbom;
}

bool arch_riscv_has_sstc(void) {
    return g_rv_has_sstc;
}

bool arch_riscv_has_aia(void) {
    return g_rv_has_aia;
}

extern char riscv_boot_tables[];
extern void riscv_ap_entry(void);

typedef struct {
    uint64_t boot_satp;
    uint64_t final_satp;
    uint64_t stack_top;
    uint64_t entry_va;
    uint64_t cpu_id;
} rv_ap_mailbox_t;

static alignas(64) rv_ap_mailbox_t g_rv_mailbox;

static long sbi_call(unsigned long eid, unsigned long fid, unsigned long a0_in,
                     unsigned long a1_in, unsigned long a2_in) {
    /* Sound: RISC-V SBI calling convention uses a0..a2, a6, a7. */
    register unsigned long a0 __asm__("a0") = a0_in;
    /* Sound: SBI argument a1. */
    register unsigned long a1 __asm__("a1") = a1_in;
    /* Sound: SBI argument a2. */
    register unsigned long a2 __asm__("a2") = a2_in;
    /* Sound: SBI function ID in a6. */
    register unsigned long a6 __asm__("a6") = fid;
    /* Sound: SBI extension ID in a7. */
    register unsigned long a7 __asm__("a7") = eid;
    /* Sound: SBI ecall into M-mode firmware (OpenSBI). */
    __asm__ volatile("ecall" : "+r"(a0), "+r"(a1) : "r"(a2), "r"(a6), "r"(a7) : "memory");
    return (long)a0;
}

void arch_intc_init_bsp(const mb_intc_cfg_t *MB_NONNULL cfg) {
    g_plic_va = cfg->plic_va;
    g_aplic_va = cfg->aplic_va;
    g_imsic_va = cfg->imsic_va;
    g_rv_has_aia = (cfg->has_aia && g_aplic_va != 0ULL);
    g_plic_sctx = cfg->bsp_hw_id * 2U + 1U;
    g_aplic_hart = cfg->bsp_hw_id;
    for (size_t i = 0U; i < MB_MAX_CPUS; i++) {
        atomic_init(&g_rv_ipi_pending[i], 0U);
    }
    if (g_rv_has_aia) {
        /* Enable S-mode APLIC domain (domaincfg bit 8 = IE; bit 2 = DM when IMSIC present). */
        uint32_t dcfg = (1U << 8) | ((g_imsic_va != 0ULL) ? (1U << 2) : 0U);
        mb_mmio_write32(raw_va_ptr(g_aplic_va + 0x0000ULL), dcfg);
        if (g_imsic_va == 0ULL) {
            /* Direct-mode IDC[bsp_hw_id]: enable delivery (idclivery=1) and threshold=0. */
            uint64_t idc = 0x4000ULL + (uint64_t)g_aplic_hart * 0x20ULL;
            mb_mmio_write32(raw_va_ptr(g_aplic_va + idc + 0x00ULL), 1U);
            mb_mmio_write32(raw_va_ptr(g_aplic_va + idc + 0x08ULL), 0U);
        }
    } else if (g_plic_va != 0ULL) {
        /* Set S-mode context priority threshold to 0 so any priority >= 1 fires. */
        mb_mmio_write32(raw_va_ptr(g_plic_va + 0x200000ULL + (uint64_t)g_plic_sctx * 0x1000ULL),
                        0U);
    }
    arch_intc_init_ap(0U);
}

void arch_intc_init_ap(uint32_t cpu_id) {
    /* Enable S-mode software (SSIE=1<<1), timer (STIE=1<<5), and on BSP external (SEIE=1<<9). */
    uint64_t mask = (1ULL << 1) | (1ULL << 5);
    if (cpu_id == 0U && (g_plic_va != 0ULL || g_rv_has_aia)) {
        mask |= (1ULL << 9);
    }
    /* Sound: enable SSIE, STIE, and SEIE bits in supervisor interrupt-enable CSR (sie). */
    __asm__ volatile("csrs sie, %0" : : "r"(mask) : "memory");
}

void arch_intc_enable_irq(uint32_t irq_num) {
    if (irq_num == 0U || irq_num >= 1024U) {
        return;
    }
    if (g_rv_has_aia && g_aplic_va != 0ULL) {
        /* Configure APLIC sourcecfg[irq] = Level1 (6), target[irq] -> bsp_hw_id, setienum. */
        mb_mmio_write32(raw_va_ptr(g_aplic_va + (uint64_t)irq_num * 4ULL), 6U);
        uint32_t tgt = (g_imsic_va != 0ULL) ? ((g_aplic_hart << 18) | irq_num)
                                            : ((g_aplic_hart << 18) | 1U);
        mb_mmio_write32(raw_va_ptr(g_aplic_va + 0x3000ULL + (uint64_t)irq_num * 4ULL), tgt);
        mb_mmio_write32(raw_va_ptr(g_aplic_va + 0x1edcULL), irq_num); /* setienum */
        return;
    }
    if (g_plic_va == 0ULL) {
        return;
    }
    mb_mmio_write32(raw_va_ptr(g_plic_va + (uint64_t)irq_num * 4ULL), 1U);
    uint64_t en_off =
        0x2000ULL + (uint64_t)g_plic_sctx * 0x80ULL + (uint64_t)(irq_num / 32U) * 4ULL;
    uint32_t cur = mb_mmio_read32(raw_va_ptr(g_plic_va + en_off));
    mb_mmio_write32(raw_va_ptr(g_plic_va + en_off), cur | (1U << (irq_num % 32U)));
}

void arch_intc_disable_irq(uint32_t irq_num) {
    if (irq_num == 0U || irq_num >= 1024U) {
        return;
    }
    if (g_rv_has_aia && g_aplic_va != 0ULL) {
        mb_mmio_write32(raw_va_ptr(g_aplic_va + 0x1fdcULL), irq_num); /* clrienum */
        return;
    }
    if (g_plic_va == 0ULL) {
        return;
    }
    uint64_t en_off =
        0x2000ULL + (uint64_t)g_plic_sctx * 0x80ULL + (uint64_t)(irq_num / 32U) * 4ULL;
    uint32_t cur = mb_mmio_read32(raw_va_ptr(g_plic_va + en_off));
    mb_mmio_write32(raw_va_ptr(g_plic_va + en_off), cur & ~(1U << (irq_num % 32U)));
}

bool arch_msi_alloc(uint32_t pci_dev_id, uint64_t *MB_NONNULL out_msg_addr,
                    uint32_t *MB_NONNULL out_msg_data, uint32_t *MB_NONNULL out_irq_token) {
    (void)pci_dev_id;
    (void)out_msg_addr;
    (void)out_msg_data;
    (void)out_irq_token;
    return false;
}

uint32_t arch_pci_intx_irq(uint8_t dev, uint8_t pin) {
    uint32_t p = (pin > 0U) ? (uint32_t)(pin - 1U) : 0U;
    /* QEMU riscv64 virt PCIe interrupt-map: PLIC IRQs 32..35. */
    return 32U + (((uint32_t)dev + p) & 3U);
}

uint32_t arch_intc_ack(uint32_t trap_vector) {
    if (trap_vector == 5U) {
        return MB_IRQ_TIMER;
    }
    if (trap_vector == 1U) {
        /* Sound: clear pending software interrupt bit SSIP (bit 1) in sip CSR. */
        __asm__ volatile("csrci sip, 2" : : : "memory");
        return MB_IRQ_IPI_RESCHED; /* Dispatcher checks arch_ipi_take_pending() for all bits */
    }
    if (trap_vector == 9U) {
        if (g_rv_has_aia) {
            if (g_imsic_va != 0ULL) {
                uint64_t topei = 0ULL;
                /* Sound: RISC-V AIA IMSIC CSR stopei (0x15c) atomically claims top external IRQ. */
                __asm__ volatile("csrrw %0, 0x15c, zero" : "=r"(topei) : : "memory");
                uint32_t id = (uint32_t)(topei >> 16);
                return id != 0U ? id : MB_IRQ_SPURIOUS;
            }
            uint64_t idc = 0x4000ULL + (uint64_t)g_aplic_hart * 0x20ULL;
            uint32_t claim = mb_mmio_read32(raw_va_ptr(g_aplic_va + idc + 0x1cULL)); /* claimi */
            uint32_t id = claim >> 16;
            return id != 0U ? id : MB_IRQ_SPURIOUS;
        }
        if (g_plic_va != 0ULL) {
            uint32_t claim = mb_mmio_read32(
                raw_va_ptr(g_plic_va + 0x200004ULL + (uint64_t)g_plic_sctx * 0x1000ULL));
            return claim != 0U ? claim : MB_IRQ_SPURIOUS;
        }
    }
    return MB_IRQ_SPURIOUS;
}

void arch_intc_eoi(uint32_t irq_token) {
    if (!g_rv_has_aia && g_plic_va != 0ULL && irq_token > 0U && irq_token < 1024U) {
        mb_mmio_write32(raw_va_ptr(g_plic_va + 0x200004ULL + (uint64_t)g_plic_sctx * 0x1000ULL),
                        irq_token);
    }
}

void arch_ipi_send(uint32_t target_cpu, uint32_t target_hw_id, enum mb_ipi_kind kind) {
    if (target_cpu >= MB_MAX_CPUS) {
        return;
    }
    atomic_fetch_or_explicit(&g_rv_ipi_pending[target_cpu], 1U << (uint32_t)kind,
                             memory_order_acq_rel);
    (void)sbi_call(0x735049UL /* sPI */, 0UL, 1UL << target_hw_id, 0UL, 0UL);
}

uint32_t arch_ipi_take_pending(uint32_t cpu_id) {
    if (cpu_id >= MB_MAX_CPUS) {
        return 0U;
    }
    return atomic_exchange_explicit(&g_rv_ipi_pending[cpu_id], 0U, memory_order_acq_rel);
}

static inline void rv_set_timer_cmp(uint64_t target) {
    if (g_rv_has_sstc) {
        /* Sound: RISC-V Sstc CSR stimecmp (0x14d) programs S-mode timer directly without SBI. */
        __asm__ volatile("csrw 0x14d, %0" : : "r"(target) : "memory");
        return;
    }
    (void)sbi_call(0x54494d45UL /* TIME */, 0UL, target, 0UL, 0UL);
}

void arch_timer_init_bsp(const mb_timer_cfg_t *MB_NONNULL cfg) {
    if (cfg->freq_hz > 0ULL) {
        g_rv_freq = cfg->freq_hz;
    }
    if (cfg->has_sstc) {
        g_rv_has_sstc = true;
    }
    arch_timer_init_ap();
}

void arch_timer_init_ap(void) {
    rv_set_timer_cmp(UINT64_MAX);
}

uint64_t arch_ticks_now(void) {
    uint64_t t = 0ULL;
    /* Sound: rdtime reads the monotonic platform time counter on RV64. */
    __asm__ volatile("rdtime %0" : "=r"(t));
    return t;
}

uint64_t arch_ticks_freq(void) {
    return g_rv_freq;
}

void arch_timer_arm_oneshot(uint64_t delta_ticks) {
    uint64_t target = (delta_ticks == 0ULL) ? UINT64_MAX : (arch_ticks_now() + delta_ticks);
    rv_set_timer_cmp(target);
}

void arch_timer_ack(void) {
    rv_set_timer_cmp(UINT64_MAX);
}

mb_errno_t arch_smp_start_cpu(uint32_t cpu_id, uint64_t hw_id, uint64_t stack_top,
                              uint64_t kernel_root_pa, mb_ap_entry_fn_t MB_NONNULL entry,
                              uint8_t peer_model) {
    (void)peer_model;
    g_rv_mailbox = (rv_ap_mailbox_t){
        .boot_satp = (8ULL << 60) | (img_va_to_pa(riscv_boot_tables) >> 12),
        .final_satp = (8ULL << 60) | (kernel_root_pa >> 12),
        .stack_top = stack_top,
        .entry_va = (uint64_t)(uintptr_t)entry,
        .cpu_id = cpu_id,
    };
    atomic_thread_fence(memory_order_seq_cst);
    long rc = sbi_call(0x48534dUL /* HSM */, 0UL /* hart_start */, (unsigned long)hw_id,
                       (unsigned long)img_va_to_pa(riscv_ap_entry),
                       (unsigned long)img_va_to_pa(&g_rv_mailbox));
    return (rc == 0L) ? MB_OK : MB_EIO;
}

int arch_console_getc_nonblock(void) {
    if (g_console_mmio_va != 0ULL) {
        if (g_console_model == 6U /* MB_UART_XSCALE_MMIO: 32-bit regs, reg-shift=2 */) {
            if ((mb_mmio_read32(raw_va_ptr(g_console_mmio_va + 0x14U)) & 1U) == 0U) {
                return -1;
            }
            return (int)(mb_mmio_read32(raw_va_ptr(g_console_mmio_va + 0x00U)) & 0xffU);
        }
        /* 16550 MMIO LSR (+5) bit 0 = Data Ready */
        if ((mb_mmio_read8(raw_va_ptr(g_console_mmio_va + 5U)) & 1U) == 0U) {
            return -1;
        }
        return (int)mb_mmio_read8(raw_va_ptr(g_console_mmio_va + 0U));
    }
    return -1;
}

int64_t arch_smc_call(uint64_t fid, uint64_t a1, uint64_t a2, uint64_t a3) {
    (void)fid;
    (void)a1;
    (void)a2;
    (void)a3;
    return -1;
}

void arch_smc_call6(uint64_t x0, uint64_t x1, uint64_t x2, uint64_t x3, uint64_t x4, uint64_t x5,
                    uint64_t x6, mb_smc_res_t *MB_NONNULL out) {
    (void)x0;
    (void)x1;
    (void)x2;
    (void)x3;
    (void)x4;
    (void)x5;
    (void)x6;
    *out = (mb_smc_res_t){ .x0 = (uint64_t)-4LL };
}

uint8_t arch_ioport_in8(uint16_t port) {
    (void)port;
    return 0xffU;
}

void arch_ioport_out8(uint16_t port, uint8_t val) {
    (void)port;
    (void)val;
}

uint8_t arch_x86_cpuid_hybrid_type(void) {
    return 0U;
}

bool arch_x86_cpuid_amd_family(uint32_t *MB_NULLABLE out_family, uint32_t *MB_NULLABLE out_model,
                               uint32_t *MB_NULLABLE out_stepping) {
    (void)out_family;
    (void)out_model;
    (void)out_stepping;
    return false;
}

#endif
