/* SPDX-License-Identifier: BSD-2-Clause */
/* Copyright (c) 2026, James R Kane */
/*
 * Active ISA MMU layout selection and hardware TLB invalidation primitives.
 */

#include <arch/mmu.h>
#include <stdatomic.h>

mb_mmu_layout_t arch_mmu_active_layout(void) {
#if defined(__x86_64__)
    uint32_t eax = 0x80000001U, ebx = 0U, ecx = 0U, edx = 0U;
    /* Sound: CPUID extended leaf 0x80000001 bit 26 reports 1 GiB page support. */
    __asm__ volatile("cpuid" : "+a"(eax), "=b"(ebx), "+c"(ecx), "=d"(edx));
    return arch_mmu_layout_amd64((edx & (1U << 26)) != 0U);
#elif defined(__aarch64__)
    return arch_mmu_layout_arm64();
#elif defined(__riscv)
    return arch_mmu_layout_riscv64(false);
#endif
}

bool arch_mmu_uses_ipi_shootdown(void) {
#if defined(__x86_64__)
    return true;
#else
    return false;
#endif
}

void arch_tlb_invl_local(mb_kvaddr_t va, size_t pages) {
    if (pages > 32U) {
        arch_tlb_invl_all_local();
        return;
    }
    for (size_t i = 0; i < pages; i++) {
        uint64_t addr = va.raw + i * 4096ULL;
#if defined(__x86_64__)
        /* Sound: invlpg invalidates one 4 KiB translation on the current CPU. */
        __asm__ volatile("invlpg (%0)" : : "r"(addr) : "memory");
#elif defined(__aarch64__)
        uint64_t page_arg = (addr >> 12) & 0x00000fffffffffffULL;
        /* Sound: TLBI VAAE1 invalidates one VA page on the current CPU. */
        __asm__ volatile("dsb nshst; tlbi vaae1, %0; dsb nsh; isb" : : "r"(page_arg) : "memory");
#elif defined(__riscv)
        /* Sound: sfence.vma invalidates one VA page on the current hart. */
        __asm__ volatile("sfence.vma %0, zero" : : "r"(addr) : "memory");
#endif
    }
}

void arch_tlb_invl_all_local(void) {
#if defined(__x86_64__)
    uint64_t cr3 = 0;
    /* Sound: CR3 reload flushes non-global TLB entries on the current CPU. */
    __asm__ volatile("movq %%cr3, %0; movq %0, %%cr3" : "=r"(cr3) : : "memory");
#elif defined(__aarch64__)
    /* Sound: TLBI VMALLE1 flushes all EL1 translations on the current CPU. */
    __asm__ volatile("dsb nshst; tlbi vmalle1; dsb nsh; isb" : : : "memory");
#elif defined(__riscv)
    /* Sound: sfence.vma flushes all translations on the current hart. */
    __asm__ volatile("sfence.vma" : : : "memory");
#endif
}

void arch_mmu_publish(mb_kvaddr_t va, size_t pages) {
#if defined(__x86_64__)
    (void)va;
    (void)pages;
#elif defined(__aarch64__)
    (void)va;
    (void)pages;
    /* Sound: ensures new page-table stores are visible to inner-shareable walkers. */
    __asm__ volatile("dsb ishst; isb" : : : "memory");
#elif defined(__riscv)
    arch_tlb_invl_local(va, pages);
#endif
}

void arch_tlb_invl_remote(mb_kvaddr_t va, size_t pages, const mb_cpu_set_t *MB_NONNULL cpus) {
    (void)cpus;
#if defined(__x86_64__)
    arch_tlb_invl_local(va, pages);
#elif defined(__aarch64__)
    if (pages > 32U) {
        /* Sound: broadcast inner-shareable TLB flush across all CPUs. */
        __asm__ volatile("dsb ishst; tlbi vmalle1is; dsb ish; isb" : : : "memory");
    } else {
        /* Sound: broadcast inner-shareable per-page TLB flush across all CPUs. */
        __asm__ volatile("dsb ishst" : : : "memory");
        for (size_t i = 0; i < pages; i++) {
            uint64_t page_arg = ((va.raw + i * 4096ULL) >> 12) & 0x00000fffffffffffULL;
            /* Sound: TLBI VAAE1IS broadcasts page invalidation across the inner-shareable domain. */
            __asm__ volatile("tlbi vaae1is, %0" : : "r"(page_arg) : "memory");
        }
        /* Sound: wait for inner-shareable TLB invalidations to complete before reusing memory. */
        __asm__ volatile("dsb ish; isb" : : : "memory");
    }
#elif defined(__riscv)
    arch_tlb_invl_local(va, pages);
    /* SBI RFNC extension (EID 0x52464e43, FID 1 = remote_sfence_vma) across target harts. */
    /* Sound: SBI RFNC calling convention uses a0..a7 registers. */
    register unsigned long a0 __asm__("a0") = (unsigned long)cpus->words[0];
    /* Sound: hart_mask_base = 0 in a1. */
    register unsigned long a1 __asm__("a1") = 0UL;
    /* Sound: start_addr in a2. */
    register unsigned long a2 __asm__("a2") = (unsigned long)va.raw;
    /* Sound: size in bytes in a3. */
    register unsigned long a3 __asm__("a3") = (unsigned long)(pages * 4096ULL);
    /* Sound: FID 1 = sbi_remote_sfence_vma in a6. */
    register unsigned long a6 __asm__("a6") = 1UL;
    /* Sound: EID 0x52464e43 (RFNC) in a7. */
    register unsigned long a7 __asm__("a7") = 0x52464e43UL;
    /* Sound: SBI remote_sfence_vma flushes target harts synchronously. */
    __asm__ volatile("ecall"
                     : "+r"(a0), "+r"(a1)
                     : "r"(a2), "r"(a3), "r"(a6), "r"(a7)
                     : "memory");
#endif
}

void arch_icache_sync(mb_kvaddr_t va, size_t len) {
#if defined(__x86_64__)
    (void)va;
    (void)len;
#elif defined(__aarch64__)
    uint64_t start = va.raw & ~63ULL;
    uint64_t end = va.raw + len;
    for (uint64_t p = start; p < end; p += 64ULL) {
        /* Sound: clean data cache line to Point of Unification before instruction fetch. */
        __asm__ volatile("dc cvau, %0" : : "r"(p) : "memory");
    }
    /* Sound: ensure D-cache cleans complete and broadcast I-cache invalidation across CPUs. */
    __asm__ volatile("dsb ish; ic ialluis; dsb ish; isb" : : : "memory");
#elif defined(__riscv)
    (void)va;
    (void)len;
    /* Sound: fence.i synchronizes instruction fetch stream on local hart. */
    __asm__ volatile("fence.i" : : : "memory");
    /* Sound: SBI RFNC calling convention uses a0..a7 registers. */
    register unsigned long a0 __asm__("a0") = 0UL;
    /* Sound: hart_mask_base = -1 broadcasts remote_fence_i to all online harts. */
    register unsigned long a1 __asm__("a1") = ~0UL;
    /* Sound: FID 0 = sbi_remote_fence_i in a6. */
    register unsigned long a6 __asm__("a6") = 0UL;
    /* Sound: EID 0x52464e43 (RFNC) in a7. */
    register unsigned long a7 __asm__("a7") = 0x52464e43UL;
    /* Sound: SBI remote_fence_i synchronizes instruction caches across all harts. */
    __asm__ volatile("ecall" : "+r"(a0), "+r"(a1) : "r"(a6), "r"(a7) : "memory");
#endif
}

[[maybe_unused]] static mb_ext_dcache_flush_fn_t g_ext_dcache_fn = nullptr;
[[maybe_unused]] static void *MB_NULLABLE g_ext_dcache_ctx = nullptr;

void arch_register_ext_dcache_flush(mb_ext_dcache_flush_fn_t MB_NULLABLE fn,
                                    void *MB_NULLABLE ctx) {
    g_ext_dcache_fn = fn;
    g_ext_dcache_ctx = ctx;
}

void arch_dcache_sync_pa(mb_kvaddr_t va, mb_paddr_t pa, size_t len, uint8_t cache_op,
                         uint32_t line_size, bool has_zicbom) {
    if (len == 0U || cache_op == 0U) {
        return;
    }
    uint64_t step = (line_size >= 64U && line_size <= 4096U) ? (uint64_t)line_size : 64ULL;
    uint64_t mask = step - 1ULL;
    uint64_t start = va.raw & ~mask;
    uint64_t end = va.raw + len;
    if (end < va.raw) {
        return;
    }
#if defined(__x86_64__)
    (void)pa;
    (void)start;
    (void)end;
    (void)has_zicbom;
    atomic_thread_fence(memory_order_seq_cst);
#elif defined(__aarch64__)
    (void)pa;
    (void)has_zicbom;
    for (uint64_t p = start; p < end; p += step) {
        if (cache_op == 1U) {
            /* Sound: clean data cache line to Point of Coherency before TO_DEVICE DMA. */
            __asm__ volatile("dc cvac, %0" : : "r"(p) : "memory");
        } else {
            /* Sound: clean+invalidate data cache line to PoC for FROM_DEVICE/BIDIR DMA. */
            __asm__ volatile("dc civac, %0" : : "r"(p) : "memory");
        }
    }
    /* Sound: ensure all data cache maintenance ops complete before device/CPU access. */
    __asm__ volatile("dsb sy" : : : "memory");
#elif defined(__riscv)
    if (has_zicbom) {
        (void)pa;
        for (uint64_t p = start; p < end; p += step) {
            if (cache_op == 1U) {
                /* Sound: RISC-V Zicbom cbo.clean (0x0f, funct3=2, imm=1) to PoC before DMA. */
                __asm__ volatile(".insn i 0x0f, 2, x0, 1(%0)" : : "r"(p) : "memory");
            } else if (cache_op == 2U) {
                /* Sound: RISC-V Zicbom cbo.inval (0x0f, funct3=2, imm=0) after FROM_DEVICE DMA. */
                __asm__ volatile(".insn i 0x0f, 2, x0, 0(%0)" : : "r"(p) : "memory");
            } else {
                /* Sound: RISC-V Zicbom cbo.flush (0x0f, funct3=2, imm=2) for BIDIR/pre-RX DMA. */
                __asm__ volatile(".insn i 0x0f, 2, x0, 2(%0)" : : "r"(p) : "memory");
            }
        }
    } else if (g_ext_dcache_fn != nullptr && pa.raw != 0ULL) {
        g_ext_dcache_fn(pa, len, cache_op, g_ext_dcache_ctx);
    }
    atomic_thread_fence(memory_order_seq_cst);
#endif
}

void arch_dcache_sync(mb_kvaddr_t va, size_t len, uint8_t cache_op, uint32_t line_size,
                      bool has_zicbom) {
    arch_dcache_sync_pa(va, (mb_paddr_t){ 0ULL }, len, cache_op, line_size, has_zicbom);
}
