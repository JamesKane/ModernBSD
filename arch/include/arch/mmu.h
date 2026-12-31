/* SPDX-License-Identifier: BSD-2-Clause */
/* Copyright (c) 2026, James R Kane */
/*
 * Per-ISA page-table layout descriptors (all three compiled on every build &
 * tested on the host) plus hardware TLB & table-switch primitives.
 */

#ifndef MB_ARCH_MMU_H
#define MB_ARCH_MMU_H

#include <mb/types.h>

enum mb_prot : uint8_t {
    MB_PROT_RO = 0,
    MB_PROT_RW = 1,
    MB_PROT_RX = 2,
};

enum mb_memtype : uint8_t {
    MB_MEM_NORMAL = 0,
    MB_MEM_WC = 1,
    MB_MEM_DEVICE = 2,
};

enum mb_pte_kind : uint8_t {
    MB_PTE_NONE = 0,
    MB_PTE_TABLE = 1,
    MB_PTE_LEAF = 2,
};

typedef struct {
    enum mb_pte_kind kind;
    mb_paddr_t pa;
    enum mb_prot prot;
    enum mb_memtype memtype;
    bool user;
    bool global;
} mb_pte_decoded_t;

typedef struct {
    uint8_t top_level; /* 3 on amd64/arm64 (4-level), 2 on riscv64 (Sv39 3-level) */
    bool allow_1g_leaf;
    bool has_svpbmt;
    uint64_t (*MB_NONNULL make_table)(mb_paddr_t pa);
    bool (*MB_NONNULL make_leaf)(mb_paddr_t pa, uint8_t level, enum mb_prot prot,
                                 enum mb_memtype type, bool user, bool global,
                                 uint64_t *MB_NONNULL out_pte);
    mb_pte_decoded_t (*MB_NONNULL decode)(uint64_t pte, uint8_t level);
} mb_mmu_layout_t;

/* All three ISA layouts are always available for host unit testing. */
mb_mmu_layout_t arch_mmu_layout_amd64(bool allow_1g);
mb_mmu_layout_t arch_mmu_layout_arm64(void);
mb_mmu_layout_t arch_mmu_layout_riscv64(bool has_svpbmt);

/* Active ISA layout & hardware TLB operations (implemented in kernel L1). */
mb_mmu_layout_t arch_mmu_active_layout(void);
bool arch_mmu_uses_ipi_shootdown(void);
void arch_table_switch(uint64_t root_pa);
void arch_mmu_publish(mb_kvaddr_t va, size_t pages);
void arch_tlb_invl_local(mb_kvaddr_t va, size_t pages);
void arch_tlb_invl_all_local(void);
void arch_tlb_invl_remote(mb_kvaddr_t va, size_t pages, const mb_cpu_set_t *MB_NONNULL cpus);
void arch_icache_sync(mb_kvaddr_t va, size_t len);
typedef void (*mb_ext_dcache_flush_fn_t)(mb_paddr_t pa, size_t len, uint8_t cache_op,
                                         void *MB_NULLABLE ctx);

/* Data-cache coherence sync for non-coherent DMA (cache_op: 0=none, 1=clean, 2=inval, 3=flush). */
void arch_dcache_sync(mb_kvaddr_t va, size_t len, uint8_t cache_op, uint32_t line_size,
                      bool has_zicbom);
void arch_dcache_sync_pa(mb_kvaddr_t va, mb_paddr_t pa, size_t len, uint8_t cache_op,
                         uint32_t line_size, bool has_zicbom);
void arch_register_ext_dcache_flush(mb_ext_dcache_flush_fn_t MB_NULLABLE fn,
                                    void *MB_NULLABLE ctx);

#endif /* MB_ARCH_MMU_H */
