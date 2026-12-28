/* SPDX-License-Identifier: BSD-2-Clause */
/* Copyright (c) 2026, James R Kane */
/*
 * Per-CPU register management and CPU 0 GDT/TSS/IDT/vector initialization.
 */

#include <arch/address_map.h>
#include <arch/boot.h>
#include <arch/percpu.h>
#include <arch/platform.h>
#include <mb/mem.h>

uint64_t mb_direct_map_phys_base = 0ULL;

static alignas(64) mb_percpu_t g_percpus[MB_MAX_CPUS];
static alignas(32768) uint8_t g_cpu0_emergency_slot[32768];

#if defined(__x86_64__)
struct amd64_tss {
    uint32_t reserved0;
    uint64_t rsp0;
    uint64_t rsp1;
    uint64_t rsp2;
    uint64_t reserved1;
    uint64_t ist[7];
    uint64_t reserved2;
    uint16_t reserved3;
    uint16_t iomap_base;
} __attribute__((packed));

struct amd64_idt_entry {
    uint16_t off_lo;
    uint16_t selector;
    uint8_t ist;
    uint8_t type_attr;
    uint16_t off_mid;
    uint32_t off_hi;
    uint32_t zero;
} __attribute__((packed));

struct amd64_desc_ptr {
    uint16_t limit;
    uint64_t base;
} __attribute__((packed));

static alignas(16) uint64_t g_gdt[MB_MAX_CPUS][7];
static alignas(16) struct amd64_tss g_tss[MB_MAX_CPUS];
static alignas(16) struct amd64_idt_entry g_idt[256];
static struct amd64_desc_ptr g_idtr;

extern const uint64_t amd64_trap_stub_table[256];
extern void amd64_load_cpu_tables(const void *MB_NONNULL gdtr, uint16_t tss_sel,
                                  uint64_t gs_base);
extern void amd64_lidt(const void *MB_NONNULL idtr);

static void amd64_init_gdt_tss(uint64_t *MB_NONNULL gdt, struct amd64_tss *MB_NONNULL tss,
                               uint64_t estack_top, struct amd64_desc_ptr *MB_NONNULL gdtr_out) {
    memset(gdt, 0, 7U * sizeof(uint64_t));
    memset(tss, 0, sizeof(*tss));
    tss->ist[0] = estack_top; /* IST1: double fault / NMI emergency stack */
    tss->iomap_base = (uint16_t)sizeof(*tss);

    gdt[1] = 0x00af9a000000ffffULL; /* 0x08: 64-bit kernel code */
    gdt[2] = 0x00cf92000000ffffULL; /* 0x10: kernel data */
    gdt[3] = 0x00cff2000000ffffULL; /* 0x18: user data */
    gdt[4] = 0x00affa000000ffffULL; /* 0x20: 64-bit user code */

    uint64_t base = (uint64_t)(uintptr_t)tss;
    uint64_t lim = sizeof(*tss) - 1ULL;
    gdt[5] = (lim & 0xffffULL) | ((base & 0xffffffULL) << 16) | (0x89ULL << 40) |
             (((lim >> 16) & 0xfULL) << 48) | (((base >> 24) & 0xffULL) << 56);
    gdt[6] = base >> 32;

    gdtr_out->limit = (uint16_t)(7U * sizeof(uint64_t) - 1U);
    gdtr_out->base = (uint64_t)(uintptr_t)gdt;
}

static void amd64_init_idt(void) {
    for (size_t i = 0; i < 256U; i++) {
        uint64_t addr = amd64_trap_stub_table[i];
        g_idt[i] = (struct amd64_idt_entry){
            .off_lo = (uint16_t)(addr & 0xffffU),
            .selector = 0x08U,
            .ist = (i == 8U || i == 2U) ? 1U : 0U,
            .type_attr = 0x8eU, /* interrupt gate, DPL 0, present */
            .off_mid = (uint16_t)((addr >> 16) & 0xffffU),
            .off_hi = (uint32_t)(addr >> 32),
            .zero = 0U,
        };
    }
    g_idtr.limit = (uint16_t)(sizeof(g_idt) - 1U);
    g_idtr.base = (uint64_t)(uintptr_t)g_idt;
}
#elif defined(__aarch64__)
extern void arm64_vectors(void);
#elif defined(__riscv)
extern void riscv_trap_vector(void);
#endif

mb_percpu_t *MB_NONNULL arch_percpu(void) {
    mb_percpu_t *p = nullptr;
#if defined(__x86_64__)
    /* Sound: %gs:0 holds percpu->self installed by arch_cpu0_init / secondary start. */
    __asm__ volatile("movq %%gs:0, %0" : "=r"(p));
#elif defined(__aarch64__)
    /* Sound: TPIDR_EL1 holds the current CPU's mb_percpu_t pointer. */
    __asm__ volatile("mrs %0, tpidr_el1" : "=r"(p));
#elif defined(__riscv)
    /* Sound: tp holds the current hart's mb_percpu_t pointer. */
    __asm__ volatile("mv %0, tp" : "=r"(p));
#endif
    return p;
}

uint32_t arch_cpu_id(void) {
    return arch_percpu()->cpu_id;
}

uint32_t arch_hw_cpu_id(void) {
    return arch_percpu()->hw_id_low;
}

void *MB_NULLABLE arch_current_thread(void) {
    void *t = nullptr;
#if defined(__x86_64__)
    /* Sound: single atomic load from %gs:8 (current thread pointer). */
    __asm__("movq %%gs:8, %0" : "=r"(t));
#elif defined(__aarch64__)
    /* Sound: SP_EL0 caches current thread pointer in kernel mode (1 instruction). */
    __asm__("mrs %0, sp_el0" : "=r"(t));
#elif defined(__riscv)
    /* Sound: single load from 8(tp) (current thread pointer). */
    __asm__("ld %0, 8(tp)" : "=r"(t));
#endif
    return t;
}

void arch_set_current_thread(void *MB_NULLABLE thread, uint64_t stack_top) {
    mb_percpu_t *pc = arch_percpu();
    pc->thread = thread;
    pc->kernel_stack_top = stack_top;
#if defined(__x86_64__)
    if (pc->port != nullptr) {
        ((struct amd64_tss *)pc->port)->rsp0 = stack_top;
    }
#elif defined(__aarch64__)
    /* Sound: keep SP_EL0 synchronized with percpu->thread. */
    __asm__ volatile("msr sp_el0, %0" : : "r"(thread) : "memory");
#endif
}

static void install_cpu_state(uint32_t cpu_id, uint32_t hw_id, uint64_t estack_top,
                              bool is_bsp) {
    mb_percpu_t *pc = &g_percpus[cpu_id];
    memset(pc, 0, sizeof(*pc));
    pc->self = pc;
    pc->cpu_id = cpu_id;
    pc->hw_id_low = hw_id;
    pc->emergency_stack_top = estack_top;

#if defined(__x86_64__)
    pc->port = &g_tss[cpu_id];
    struct amd64_desc_ptr gdtr = {};
    amd64_init_gdt_tss(g_gdt[cpu_id], &g_tss[cpu_id], pc->emergency_stack_top, &gdtr);
    if (is_bsp) {
        amd64_init_idt();
    }
    amd64_load_cpu_tables(&gdtr, 0x28U, (uint64_t)(uintptr_t)pc);
    amd64_lidt(&g_idtr);
#elif defined(__aarch64__)
    (void)is_bsp;
    /* Sound: install TPIDR_EL1, clear SP_EL0, and point VBAR_EL1 at arm64_vectors. */
    __asm__ volatile("msr tpidr_el1, %0; msr sp_el0, xzr; msr vbar_el1, %1; isb"
                     :
                     : "r"(pc), "r"(arm64_vectors)
                     : "memory");
#elif defined(__riscv)
    (void)is_bsp;
    /* Sound: install tp = pc, sscratch = 0, stvec = riscv_trap_vector. */
    __asm__ volatile("mv tp, %0; csrw sscratch, zero; csrw stvec, %1"
                     :
                     : "r"(pc), "r"(riscv_trap_vector)
                     : "memory");
#endif
}

void arch_cpu0_init(void) {
    uint32_t hw_id = 0U;
#if defined(__x86_64__)
    uint32_t eax = 1U, ebx = 0U, ecx = 0U, edx = 0U;
    /* Sound: CPUID leaf 1 returns initial APIC ID in EBX[31:24]. */
    __asm__ volatile("cpuid" : "+a"(eax), "=b"(ebx), "+c"(ecx), "=d"(edx));
    hw_id = ebx >> 24;
#elif defined(__aarch64__)
    uint64_t mpidr = 0;
    /* Sound: MPIDR_EL1 identifies the boot core hardware ID. */
    __asm__ volatile("mrs %0, mpidr_el1" : "=r"(mpidr));
    hw_id = (uint32_t)(mpidr & 0xffffffULL);
#endif
    uint64_t estack =
        (uint64_t)(uintptr_t)(g_cpu0_emergency_slot + sizeof(g_cpu0_emergency_slot) - 16U);
    install_cpu_state(0U, hw_id, estack, true);
}

void arch_cpu_ap_init(uint32_t cpu_id, uint32_t hw_id, uint64_t estack_top) {
    if (cpu_id == 0U || cpu_id >= MB_MAX_CPUS) {
        return;
    }
    install_cpu_state(cpu_id, hw_id, estack_top, false);
}
