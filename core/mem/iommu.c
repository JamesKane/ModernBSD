/* SPDX-License-Identifier: BSD-2-Clause */
/* Copyright (c) 2026, James R Kane */
/*
 * Layer 3 Hardware IOMMU Implementation: Intel VT-d, AMD-Vi, and ARM SMMUv3
 * backends using L3 lease-granted MMIO and 4-level I/O page tables
 * (docs/lld/iommu.md). Zero raw-boundary lines.
 */

#include <core/iommu.h>
#include <core/lease.h>
#include <core/mem.h>
#include <mb/log.h>
#include <mb/mem.h>
#include <mb/mmio.h>
#include <mb/sync.h>
#include <stdatomic.h>

constexpr size_t IOMMU_MAX_DOMAINS = 32U;
constexpr uint64_t IOMMU_IOVA_BASE = 0x100000000ULL; /* Above 4 GiB: never collides with MSI doorbells */
constexpr uint64_t IOMMU_IOVA_LIMIT = 0x4000000000ULL; /* Fits both 39-bit and 48-bit AGAW */

/* ---------------- Intel VT-d Registers ---------------- */
constexpr mb_reg_ro32_t VTD_VER = { .offset = 0x000U };
constexpr mb_reg_ro64_t VTD_CAP = { .offset = 0x008U };
constexpr mb_reg_ro64_t VTD_ECAP = { .offset = 0x010U };
constexpr mb_reg_wo32_t VTD_GCMD = { .offset = 0x018U };
constexpr mb_reg_ro32_t VTD_GSTS = { .offset = 0x01cU };
constexpr mb_reg_rw64_t VTD_RTADDR = { .offset = 0x020U };
constexpr mb_reg_rw64_t VTD_CCMD = { .offset = 0x028U };

/* ---------------- AMD-Vi Registers ---------------- */
constexpr mb_reg_rw64_t AMDVI_DEVTAB_BASE = { .offset = 0x0000U };
constexpr mb_reg_rw64_t AMDVI_CMDBUF_BASE = { .offset = 0x0008U };
constexpr mb_reg_rw64_t AMDVI_EVTLOG_BASE = { .offset = 0x0010U };
constexpr mb_reg_rw64_t AMDVI_CONTROL = { .offset = 0x0018U };
constexpr mb_reg_rw64_t AMDVI_CMD_HEAD = { .offset = 0x2000U };
constexpr mb_reg_rw64_t AMDVI_CMD_TAIL = { .offset = 0x2008U };
constexpr mb_reg_rw64_t AMDVI_EVT_HEAD = { .offset = 0x2010U };
constexpr mb_reg_rw64_t AMDVI_EVT_TAIL = { .offset = 0x2018U };

/* ---------------- ARM SMMUv3 Registers ---------------- */
constexpr mb_reg_ro32_t SMMU_IDR0 = { .offset = 0x000U };
constexpr mb_reg_ro32_t SMMU_IDR1 = { .offset = 0x004U };
constexpr mb_reg_ro32_t SMMU_IDR5 = { .offset = 0x014U };
constexpr mb_reg_rw32_t SMMU_CR0 = { .offset = 0x020U };
constexpr mb_reg_ro32_t SMMU_CR0ACK = { .offset = 0x024U };
constexpr mb_reg_rw32_t SMMU_CR1 = { .offset = 0x028U };
constexpr mb_reg_rw32_t SMMU_CR2 = { .offset = 0x02cU };
constexpr mb_reg_rw64_t SMMU_STRTAB_BASE = { .offset = 0x080U };
constexpr mb_reg_rw32_t SMMU_STRTAB_CFG = { .offset = 0x088U };
constexpr mb_reg_rw64_t SMMU_CMDQ_BASE = { .offset = 0x090U };
constexpr mb_reg_rw32_t SMMU_CMDQ_PROD = { .offset = 0x098U };
constexpr mb_reg_rw32_t SMMU_CMDQ_CONS = { .offset = 0x09cU };
constexpr mb_reg_rw64_t SMMU_EVENTQ_BASE = { .offset = 0x0a0U };
constexpr mb_reg_rw32_t SMMU_EVENTQ_PROD = { .offset = 0x100a8U };
constexpr mb_reg_rw32_t SMMU_EVENTQ_CONS = { .offset = 0x100acU };

/* ---------------- RISC-V IOMMU Registers (v1.0 Spec) ---------------- */
constexpr mb_reg_ro64_t RVIOMMU_CAP = { .offset = 0x000U };
constexpr mb_reg_rw32_t RVIOMMU_FCTL = { .offset = 0x008U };
constexpr mb_reg_rw64_t RVIOMMU_DDTP = { .offset = 0x010U };
constexpr mb_reg_rw64_t RVIOMMU_CQB = { .offset = 0x018U };
constexpr mb_reg_rw32_t RVIOMMU_CQH = { .offset = 0x020U };
constexpr mb_reg_rw32_t RVIOMMU_CQT = { .offset = 0x024U };
constexpr mb_reg_rw64_t RVIOMMU_FQB = { .offset = 0x028U };
constexpr mb_reg_rw32_t RVIOMMU_FQH = { .offset = 0x030U };
constexpr mb_reg_rw32_t RVIOMMU_FQT = { .offset = 0x034U };
constexpr mb_reg_rw32_t RVIOMMU_CQCSR = { .offset = 0x048U };
constexpr mb_reg_rw32_t RVIOMMU_FQCSR = { .offset = 0x04cU };

typedef struct {
    bool active;
    uint16_t domain_id;
    mb_paddr_t pt_root_pa; /* 4-level I/O page table root */
    mb_paddr_t cd_pa;      /* ARM SMMUv3 64-byte Context Descriptor page */
    uint64_t next_iova;
    uint64_t mapped_pages;
} iommu_domain_t;

typedef struct {
    mb_spinlock_t lock;
    enum mb_iommu_backend backend;
    bool enabled;
    uint64_t reg_base;
    mb_lease_t *MB_NULLABLE lease;
    mb_live_regs_t regs;

    /* Intel VT-d state */
    mb_paddr_t vtd_root_pa;
    mb_paddr_t vtd_ctx_pa[8]; /* context tables for PCI buses 0..7 */
    uint32_t vtd_iotlb_off;
    uint32_t vtd_agaw; /* 1=39-bit (3-level), 2=48-bit (4-level) */

    /* AMD-Vi state */
    mb_paddr_t amd_devtab_pa;
    mb_paddr_t amd_cmdbuf_pa;
    mb_paddr_t amd_evtlog_pa;
    uint32_t amd_cmd_tail;

    /* ARM SMMUv3 state */
    mb_paddr_t smmu_strtab_pa;
    mb_paddr_t smmu_cmdq_pa;
    mb_paddr_t smmu_evtq_pa;
    mb_paddr_t smmu_its_doorbell_pa;
    uint32_t smmu_cmdq_prod;
    uint32_t smmu_oas;

    /* RISC-V IOMMU state */
    mb_paddr_t rv_ddt_pa;
    mb_paddr_t rv_cq_pa;
    mb_paddr_t rv_fq_pa;
    uint32_t rv_cq_tail;
    bool rv_sv48;

    iommu_domain_t domains[IOMMU_MAX_DOMAINS] MB_GUARDED_BY(lock);
    uint16_t bdf_domain[256] MB_GUARDED_BY(lock); /* bus 0 dev<<3|func -> domain_id */

    uint64_t mapped_pages MB_GUARDED_BY(lock);
    uint64_t unmapped_pages MB_GUARDED_BY(lock);
    uint64_t iotlb_flushes MB_GUARDED_BY(lock);
} iommu_ctrl_t;

static iommu_ctrl_t g_iommu = {
    .lock = MB_SPINLOCK_INIT_RANK(MB_RANK_IOMMU),
};

static const mb_lease_ops_t g_iommu_lease_ops = {
    .name = "iommu",
};

static bool alloc_zero_page(mb_paddr_t *MB_NONNULL out_pa) {
    mb_paddr_t pa = {};
    if (!mb_frame_alloc(MB_USE_PAGETABLE, &pa)) {
        return false;
    }
    memset(mb_mem_phys_to_va(pa), 0, 4096U);
    *out_pa = pa;
    return true;
}

static bool alloc_zero_pages(uint32_t order, mb_paddr_t *MB_NONNULL out_pa) {
    mb_paddr_t pa = {};
    if (!mb_frame_alloc_order(order, MB_USE_PAGETABLE, &pa)) {
        return false;
    }
    memset(mb_mem_phys_to_va(pa), 0, (size_t)4096U << order);
    *out_pa = pa;
    return true;
}

/* ---------------- Hardware IOTLB / Cache Invalidation ---------------- */

static void vtd_flush_context_and_iotlb(iommu_ctrl_t *MB_NONNULL ic)
    MB_NO_THREAD_SAFETY_ANALYSIS {
    mb_reg_write64(&ic->regs, VTD_CCMD, (1ULL << 63) | (1ULL << 61) /* Global context inv */);
    for (uint32_t i = 0U; i < 100000U; i++) {
        if ((mb_reg_read64(&ic->regs, VTD_CCMD) & (1ULL << 63)) == 0ULL) {
            break;
        }
        mb_platform_cpu_relax();
    }
    mb_reg_rw64_t iotlb_reg = { .offset = ic->vtd_iotlb_off + 8U };
    mb_reg_write64(&ic->regs, iotlb_reg,
                   (1ULL << 63) | (1ULL << 60) | (1ULL << 49) | (1ULL << 48));
    for (uint32_t i = 0U; i < 100000U; i++) {
        if ((mb_reg_read64(&ic->regs, iotlb_reg) & (1ULL << 63)) == 0ULL) {
            break;
        }
        mb_platform_cpu_relax();
    }
}

static void amdvi_submit_cmd(iommu_ctrl_t *MB_NONNULL ic, uint32_t dw0, uint32_t dw1, uint32_t dw2,
                             uint32_t dw3) MB_NO_THREAD_SAFETY_ANALYSIS {
    uint32_t *ring = (uint32_t *)mb_mem_phys_to_va(ic->amd_cmdbuf_pa);
    uint32_t idx = (ic->amd_cmd_tail / 16U) & 255U;
    ring[idx * 4U + 0U] = dw0;
    ring[idx * 4U + 1U] = dw1;
    ring[idx * 4U + 2U] = dw2;
    ring[idx * 4U + 3U] = dw3;
    atomic_thread_fence(memory_order_seq_cst);
    ic->amd_cmd_tail = (ic->amd_cmd_tail + 16U) & 4095U;
    mb_reg_write64(&ic->regs, AMDVI_CMD_TAIL, ic->amd_cmd_tail);
    for (uint32_t i = 0U; i < 100000U; i++) {
        if ((mb_reg_read64(&ic->regs, AMDVI_CMD_HEAD) & 0x7fff0ULL) == ic->amd_cmd_tail) {
            break;
        }
        mb_platform_cpu_relax();
    }
}

static void smmu_submit_cmd(iommu_ctrl_t *MB_NONNULL ic, uint64_t dw0, uint64_t dw1)
    MB_NO_THREAD_SAFETY_ANALYSIS {
    uint64_t *q = (uint64_t *)mb_mem_phys_to_va(ic->smmu_cmdq_pa);
    uint32_t idx = ic->smmu_cmdq_prod & 255U;
    q[idx * 2U + 0U] = dw0;
    q[idx * 2U + 1U] = dw1;
    atomic_thread_fence(memory_order_seq_cst);
    ic->smmu_cmdq_prod = (ic->smmu_cmdq_prod + 1U) & 511U; /* wrap bit at bit 8 */
    mb_reg_write32(&ic->regs, SMMU_CMDQ_PROD, ic->smmu_cmdq_prod);
    for (uint32_t i = 0U; i < 100000U; i++) {
        if ((mb_reg_read32(&ic->regs, SMMU_CMDQ_CONS) & 511U) == ic->smmu_cmdq_prod) {
            break;
        }
        mb_platform_cpu_relax();
    }
}

static void rviommu_submit_cmd(iommu_ctrl_t *MB_NONNULL ic, uint64_t dw0, uint64_t dw1)
    MB_NO_THREAD_SAFETY_ANALYSIS {
    uint64_t *q = (uint64_t *)mb_mem_phys_to_va(ic->rv_cq_pa);
    uint32_t idx = ic->rv_cq_tail & 255U;
    q[idx * 2U + 0U] = dw0;
    q[idx * 2U + 1U] = dw1;
    atomic_thread_fence(memory_order_seq_cst);
    ic->rv_cq_tail = (ic->rv_cq_tail + 1U) & 255U;
    mb_reg_write32(&ic->regs, RVIOMMU_CQT, ic->rv_cq_tail);
    for (uint32_t i = 0U; i < 100000U; i++) {
        if ((mb_reg_read32(&ic->regs, RVIOMMU_CQH) & 255U) == ic->rv_cq_tail) {
            break;
        }
        mb_platform_cpu_relax();
    }
}

static void iommu_flush_iotlb_locked(iommu_ctrl_t *MB_NONNULL ic, uint16_t dom_id)
    MB_REQUIRES(ic->lock) {
    atomic_thread_fence(memory_order_seq_cst);
    switch (ic->backend) {
    case MB_IOMMU_BACKEND_VTD:
        vtd_flush_context_and_iotlb(ic);
        break;
    case MB_IOMMU_BACKEND_AMDVI:
        /* INVALIDATE_IOMMU_PAGES (opcode 0x03) for domain + S=1, PDE=1 */
        amdvi_submit_cmd(ic, 0U, (0x03U << 28) | (uint32_t)dom_id, 0xfffff000U | 3U, 0x7fffffffU);
        break;
    case MB_IOMMU_BACKEND_SMMUV3:
        /* CMD_TLBI_NH_ALL (0x10) + CMD_SYNC (0x46, CS=SIG_NONE) */
        smmu_submit_cmd(ic, 0x10ULL, 0ULL);
        smmu_submit_cmd(ic, 0x46ULL, 0ULL);
        break;
    case MB_IOMMU_BACKEND_RISCV:
        /* IOTINVAL.VMA (opcode=1, func3=0) + IOFENCE.C (opcode=2, func3=0, PR|PW) */
        rviommu_submit_cmd(ic, 0x01ULL | ((uint64_t)dom_id << 40), 0ULL);
        rviommu_submit_cmd(ic, 0x02ULL | (1ULL << 11) | (1ULL << 12), 0ULL);
        break;
    case MB_IOMMU_BACKEND_NONE:
        return;
    }
    ic->iotlb_flushes++;
}

/* ---------------- 4-Level I/O Page Table Walker ---------------- */

static uint64_t make_dir_pte(enum mb_iommu_backend be, mb_paddr_t next_pa) {
    uint64_t base = next_pa.raw & ~0xfffULL;
    switch (be) {
    case MB_IOMMU_BACKEND_VTD:
        return base | 0x3ULL; /* R|W */
    case MB_IOMMU_BACKEND_AMDVI:
        return base | (1ULL << 0) /* PR */ | (1ULL << 61) /* IR */ | (1ULL << 62) /* IW */;
    case MB_IOMMU_BACKEND_SMMUV3:
        return base | 0x3ULL; /* Table descriptor */
    case MB_IOMMU_BACKEND_RISCV:
        return ((next_pa.raw >> 12) << 10) | 1ULL; /* Sv39/Sv48 non-leaf: V=1, R=W=X=0 */
    case MB_IOMMU_BACKEND_NONE:
        return 0ULL;
    }
    return 0ULL;
}

static uint64_t make_leaf_pte(enum mb_iommu_backend be, mb_paddr_t frame_pa, bool allow_r,
                              bool allow_w) {
    uint64_t base = frame_pa.raw & ~0xfffULL;
    switch (be) {
    case MB_IOMMU_BACKEND_VTD:
        return base | (allow_r ? 1ULL : 0ULL) | (allow_w ? 2ULL : 0ULL);
    case MB_IOMMU_BACKEND_AMDVI:
        /* PR=1, NextLevel=0 (4 KiB leaf), IR=bit61, IW=bit62 */
        return base | 1ULL | (allow_r ? (1ULL << 61) : 0ULL) | (allow_w ? (1ULL << 62) : 0ULL);
    case MB_IOMMU_BACKEND_SMMUV3:
        /* ARMv8 Stage-1 4 KiB page: Valid|Page(3), AF(1<<10), SH=IS(3<<8),
         * AP[1]=EL0/unpriv DMA(1<<6), AP[2]=RO(2<<6) when !allow_w. */
        return base | 0x3ULL | (1ULL << 10) | (3ULL << 8) | (1ULL << 6) |
               (!allow_w ? (2ULL << 6) : 0ULL);
    case MB_IOMMU_BACKEND_RISCV:
        /* RISC-V Sv39/Sv48 leaf PTE: PPN<<10 | V(1) | R(2) | W(4) | A(64) | D(128). */
        return ((frame_pa.raw >> 12) << 10) | 1ULL | (allow_r ? 2ULL : 0ULL) |
               (allow_w ? 4ULL : 0ULL) | (1ULL << 6) | (1ULL << 7);
    case MB_IOMMU_BACKEND_NONE:
        return 0ULL;
    }
    return 0ULL;
}

static bool iommu_pt_set_4k(enum mb_iommu_backend be, uint32_t levels, mb_paddr_t root_pa,
                            uint64_t iova, uint64_t leaf_pte, bool alloc_missing) {
    mb_paddr_t cur_pa = root_pa;
    for (int lvl = (int)levels - 1; lvl >= 1; lvl--) {
        uint64_t *tbl = (uint64_t *)mb_mem_phys_to_va(cur_pa);
        size_t idx = (size_t)((iova >> (12 + lvl * 9)) & 0x1ffULL);
        uint64_t entry = tbl[idx];
        if ((entry & 1ULL) == 0ULL) {
            if (!alloc_missing) {
                return true;
            }
            mb_paddr_t nxt = {};
            if (!alloc_zero_page(&nxt)) {
                return false;
            }
            uint64_t dpte = make_dir_pte(be, nxt);
            if (be == MB_IOMMU_BACKEND_AMDVI) {
                /* AMD-Vi NextLevel field in bits 11..9 indicates child table level (1..3). */
                dpte |= ((uint64_t)lvl << 9);
            }
            tbl[idx] = dpte;
            cur_pa = nxt;
        } else {
            if (be == MB_IOMMU_BACKEND_RISCV) {
                cur_pa = (mb_paddr_t){ ((entry >> 10) & 0x00000fffffffffffULL) << 12 };
            } else {
                cur_pa = (mb_paddr_t){ entry & 0x000ffffffffff000ULL };
            }
        }
    }
    uint64_t *leaf_tbl = (uint64_t *)mb_mem_phys_to_va(cur_pa);
    size_t lidx = (size_t)((iova >> 12) & 0x1ffULL);
    leaf_tbl[lidx] = leaf_pte;
    return true;
}

/* ---------------- Backend Hardware Bringup ---------------- */

static bool iommu_init_vtd(iommu_ctrl_t *MB_NONNULL ic) MB_NO_THREAD_SAFETY_ANALYSIS {
    uint32_t ver = mb_reg_read32(&ic->regs, VTD_VER);
    uint64_t cap = mb_reg_read64(&ic->regs, VTD_CAP);
    uint64_t ecap = mb_reg_read64(&ic->regs, VTD_ECAP);
    if (ver == 0xffffffffU || cap == UINT64_MAX) {
        return false;
    }
    ic->vtd_iotlb_off = (uint32_t)(((ecap >> 8) & 0x3ffULL) * 16ULL);
    /* Prefer 48-bit 4-level SLPT (SAGAW bit 2 -> AGAW=2); fall back to 39-bit (bit 1 -> AGAW=1). */
    uint32_t sagaw = (uint32_t)((cap >> 8) & 0x1fU);
    if ((sagaw & (1U << 2)) != 0U) {
        ic->vtd_agaw = 2U;
    } else if ((sagaw & (1U << 1)) != 0U) {
        ic->vtd_agaw = 1U;
    } else {
        return false;
    }
    if (!alloc_zero_page(&ic->vtd_root_pa)) {
        return false;
    }

    mb_reg_write64(&ic->regs, VTD_RTADDR, ic->vtd_root_pa.raw);
    mb_reg_write32(&ic->regs, VTD_GCMD, 1U << 30 /* SRTP */);
    for (uint32_t i = 0U; i < 100000U; i++) {
        if ((mb_reg_read32(&ic->regs, VTD_GSTS) & (1U << 30)) != 0U) {
            break;
        }
        mb_platform_cpu_relax();
    }
    vtd_flush_context_and_iotlb(ic);
    mb_reg_write32(&ic->regs, VTD_GCMD, 1U << 31 /* TE */);
    for (uint32_t i = 0U; i < 100000U; i++) {
        if ((mb_reg_read32(&ic->regs, VTD_GSTS) & (1U << 31)) != 0U) {
            break;
        }
        mb_platform_cpu_relax();
    }
    bool tes = (mb_reg_read32(&ic->regs, VTD_GSTS) & (1U << 31)) != 0U;
    if (tes) {
        mb_logf("  iommu: Intel VT-d enabled (base=0x%llx ver=%u.%u agaw=%u-level)\n",
                (unsigned long long)ic->reg_base, (unsigned)((ver >> 4) & 0xfU),
                (unsigned)(ver & 0xfU), (unsigned)(ic->vtd_agaw == 2U ? 4U : 3U));
    }
    return tes;
}

static bool iommu_init_amdvi(iommu_ctrl_t *MB_NONNULL ic) MB_NO_THREAD_SAFETY_ANALYSIS {
    /* 16 KiB Device Table (512 entries covering bus 0..1), 4 KiB CmdBuf, 4 KiB EvtLog. */
    if (!alloc_zero_pages(2U, &ic->amd_devtab_pa) || !alloc_zero_page(&ic->amd_cmdbuf_pa) ||
        !alloc_zero_page(&ic->amd_evtlog_pa)) {
        return false;
    }
    /* Disable before configuring. */
    mb_reg_write64(&ic->regs, AMDVI_CONTROL, 0ULL);
    mb_reg_write64(&ic->regs, AMDVI_DEVTAB_BASE, (ic->amd_devtab_pa.raw & ~0xfffULL) | 3ULL);
    mb_reg_write64(&ic->regs, AMDVI_CMDBUF_BASE,
                   (ic->amd_cmdbuf_pa.raw & ~0xfffULL) | (8ULL << 56));
    mb_reg_write64(&ic->regs, AMDVI_EVTLOG_BASE,
                   (ic->amd_evtlog_pa.raw & ~0xfffULL) | (8ULL << 56));
    mb_reg_write64(&ic->regs, AMDVI_CMD_HEAD, 0ULL);
    mb_reg_write64(&ic->regs, AMDVI_CMD_TAIL, 0ULL);
    mb_reg_write64(&ic->regs, AMDVI_EVT_HEAD, 0ULL);
    mb_reg_write64(&ic->regs, AMDVI_EVT_TAIL, 0ULL);
    ic->amd_cmd_tail = 0U;

    /* Enable IommuEn (bit 0) + EventLogEn (bit 2) + CmdBufEn (bit 12). */
    mb_reg_write64(&ic->regs, AMDVI_CONTROL, (1ULL << 0) | (1ULL << 2) | (1ULL << 12));
    mb_logf("  iommu: AMD-Vi enabled (base=0x%llx 4-level)\n", (unsigned long long)ic->reg_base);
    return true;
}

static bool iommu_init_smmuv3(iommu_ctrl_t *MB_NONNULL ic) MB_NO_THREAD_SAFETY_ANALYSIS {
    uint32_t idr0 = mb_reg_read32(&ic->regs, SMMU_IDR0);
    uint32_t idr1 = mb_reg_read32(&ic->regs, SMMU_IDR1);
    uint32_t idr5 = mb_reg_read32(&ic->regs, SMMU_IDR5);
    if (idr0 == 0xffffffffU || (idr0 & (1U << 1) /* S1P */) == 0U) {
        return false;
    }
    (void)idr1;
    uint32_t oas = idr5 & 7U;
    ic->smmu_oas = (oas > 5U) ? 5U : oas;
    /* Linear Stream Table: 256 STEs (LOG2SIZE=8) * 64B = 16 KiB (order 2). */
    if (!alloc_zero_pages(2U, &ic->smmu_strtab_pa) || !alloc_zero_page(&ic->smmu_cmdq_pa) ||
        !alloc_zero_page(&ic->smmu_evtq_pa)) {
        return false;
    }
    /* Put SMMU into disabled state before programming bases. */
    mb_reg_write32(&ic->regs, SMMU_CR0, 0U);
    for (uint32_t i = 0U; i < 100000U; i++) {
        if (mb_reg_read32(&ic->regs, SMMU_CR0ACK) == 0U) {
            break;
        }
        mb_platform_cpu_relax();
    }
    /* Inner-shareable WBWA cacheability for table/queue accesses. */
    mb_reg_write32(&ic->regs, SMMU_CR1, (3U << 10) | (1U << 8) | (1U << 6) | (3U << 4) | (1U << 2) | 1U);
    mb_reg_write32(&ic->regs, SMMU_CR2, (1U << 2) /* PTM */ | (1U << 1) /* RECINVSID */);

    mb_reg_write64(&ic->regs, SMMU_STRTAB_BASE, (1ULL << 62) /* RA */ | ic->smmu_strtab_pa.raw);
    mb_reg_write32(&ic->regs, SMMU_STRTAB_CFG, 8U /* Linear, LOG2SIZE=8 (256 STEs) */);

    /* CMDQ: 256 entries (LOG2SIZE=8), EVENTQ: 128 entries (LOG2SIZE=7). */
    mb_reg_write64(&ic->regs, SMMU_CMDQ_BASE, (1ULL << 62) | ic->smmu_cmdq_pa.raw | 8ULL);
    mb_reg_write32(&ic->regs, SMMU_CMDQ_PROD, 0U);
    mb_reg_write32(&ic->regs, SMMU_CMDQ_CONS, 0U);
    mb_reg_write64(&ic->regs, SMMU_EVENTQ_BASE, (1ULL << 62) | ic->smmu_evtq_pa.raw | 7ULL);
    mb_reg_write32(&ic->regs, SMMU_EVENTQ_PROD, 0U);
    mb_reg_write32(&ic->regs, SMMU_EVENTQ_CONS, 0U);
    ic->smmu_cmdq_prod = 0U;

    /* Enable CMDQ + EVENTQ first, invalidate all caches, then enable SMMUEN. */
    uint32_t cr0_q = (1U << 3) /* CMDQEN */ | (1U << 2) /* EVENTQEN */;
    mb_reg_write32(&ic->regs, SMMU_CR0, cr0_q);
    for (uint32_t i = 0U; i < 100000U; i++) {
        if (mb_reg_read32(&ic->regs, SMMU_CR0ACK) == cr0_q) {
            break;
        }
        mb_platform_cpu_relax();
    }
    /* CMD_CFGI_ALL (0x04) + CMD_TLBI_NH_ALL (0x10) + CMD_SYNC (0x46) */
    smmu_submit_cmd(ic, 0x04ULL, 31ULL);
    smmu_submit_cmd(ic, 0x10ULL, 0ULL);
    smmu_submit_cmd(ic, 0x46ULL, 0ULL);

    uint32_t cr0_en = cr0_q | 1U /* SMMUEN */;
    mb_reg_write32(&ic->regs, SMMU_CR0, cr0_en);
    for (uint32_t i = 0U; i < 100000U; i++) {
        if (mb_reg_read32(&ic->regs, SMMU_CR0ACK) == cr0_en) {
            break;
        }
        mb_platform_cpu_relax();
    }
    bool ok = (mb_reg_read32(&ic->regs, SMMU_CR0ACK) & 1U) != 0U;
    if (ok) {
        mb_logf("  iommu: ARM SMMUv3 enabled (base=0x%llx linear 256-STE 4-level oas=%u)\n",
                (unsigned long long)ic->reg_base, (unsigned int)ic->smmu_oas);
    }
    return ok;
}

static bool iommu_init_riscv(iommu_ctrl_t *MB_NONNULL ic) MB_NO_THREAD_SAFETY_ANALYSIS {
    uint64_t cap = mb_reg_read64(&ic->regs, RVIOMMU_CAP);
    if (cap == 0ULL || cap == UINT64_MAX) {
        return false;
    }
    ic->rv_sv48 = (cap & (1ULL << 10) /* Sv48 */) != 0ULL;
    /* 1-level base-format DDT (128 entries x 32B = 4 KiB), 4 KiB CQ (256 entries), 4 KiB FQ. */
    if (!alloc_zero_page(&ic->rv_ddt_pa) || !alloc_zero_page(&ic->rv_cq_pa) ||
        !alloc_zero_page(&ic->rv_fq_pa)) {
        return false;
    }
    mb_reg_write32(&ic->regs, RVIOMMU_FCTL, 0U);
    mb_reg_write64(&ic->regs, RVIOMMU_CQB, ((ic->rv_cq_pa.raw >> 12) << 10) | 7ULL /* 256 */);
    mb_reg_write32(&ic->regs, RVIOMMU_CQH, 0U);
    mb_reg_write32(&ic->regs, RVIOMMU_CQT, 0U);
    mb_reg_write32(&ic->regs, RVIOMMU_CQCSR, 1U /* CQEN */);
    mb_reg_write64(&ic->regs, RVIOMMU_FQB, ((ic->rv_fq_pa.raw >> 12) << 10) | 6ULL /* 128 */);
    mb_reg_write32(&ic->regs, RVIOMMU_FQH, 0U);
    mb_reg_write32(&ic->regs, RVIOMMU_FQT, 0U);
    mb_reg_write32(&ic->regs, RVIOMMU_FQCSR, 1U /* FQEN */);
    ic->rv_cq_tail = 0U;

    /* Program DDTP = 1LVL (mode=2) | PPN. */
    mb_reg_write64(&ic->regs, RVIOMMU_DDTP, ((ic->rv_ddt_pa.raw >> 12) << 10) | 2ULL);
    for (uint32_t i = 0U; i < 100000U; i++) {
        if ((mb_reg_read64(&ic->regs, RVIOMMU_DDTP) & (1ULL << 4) /* BUSY */) == 0ULL) {
            break;
        }
        mb_platform_cpu_relax();
    }
    /* IODIR.INVAL_DDT (opcode=3, func3=0) + IOFENCE.C */
    rviommu_submit_cmd(ic, 0x03ULL, 0ULL);
    rviommu_submit_cmd(ic, 0x02ULL | (1ULL << 11) | (1ULL << 12), 0ULL);
    mb_logf("  iommu: RISC-V IOMMU enabled (base=0x%llx %s 1-level DDT)\n",
            (unsigned long long)ic->reg_base, ic->rv_sv48 ? "Sv48" : "Sv39");
    return true;
}

/* ---------------- Public L3 IOMMU API ---------------- */

void mb_iommu_init(const mb_graph_t *MB_NONNULL g) {
    const mb_block_t *blk = mb_graph_find_first(g, MB_BLK_IOMMU, 0U);
    if (blk == nullptr) {
        return;
    }
    const mb_reg_range_t *rr = mb_graph_block_range(g, blk, 0U);
    if (rr == nullptr || rr->base == 0ULL || rr->size < 0x1000ULL) {
        return;
    }

    mb_lease_t *lease = nullptr;
    if (mb_is_err(mb_lease_create(blk->name, nullptr, &g_iommu_lease_ops, &lease)) ||
        lease == nullptr) {
        return;
    }
    mb_live_regs_t live = {};
    if (mb_is_err(mb_lease_grant_regs(lease, "iommu-mmio", (mb_paddr_t){ rr->base }, rr->size,
                                      MB_MEM_DEVICE, &live))) {
        mb_lease_end(lease, MB_END_FAILED);
        return;
    }
    mb_lease_mark_live(lease);

    mb_spin_lock(&g_iommu.lock);
    g_iommu.lease = lease;
    g_iommu.regs = live;
    g_iommu.reg_base = rr->base;
    g_iommu.enabled = false;
    g_iommu.backend = MB_IOMMU_BACKEND_NONE;

    bool ok = false;
    if (blk->sub_model == MB_IOMMU_MODEL_VTD) {
        g_iommu.backend = MB_IOMMU_BACKEND_VTD;
        ok = iommu_init_vtd(&g_iommu);
    } else if (blk->sub_model == MB_IOMMU_MODEL_AMDVI) {
        g_iommu.backend = MB_IOMMU_BACKEND_AMDVI;
        ok = iommu_init_amdvi(&g_iommu);
    } else if (blk->sub_model == MB_IOMMU_MODEL_SMMUV3) {
        g_iommu.backend = MB_IOMMU_BACKEND_SMMUV3;
        const mb_block_t *its = mb_graph_find_first(g, MB_BLK_INTC, MB_INTC_GICV3_ITS);
        if (its != nullptr) {
            const mb_reg_range_t *ir = mb_graph_block_range(g, its, 0U);
            if (ir != nullptr && ir->base != 0ULL) {
                g_iommu.smmu_its_doorbell_pa = (mb_paddr_t){ (ir->base + 0x10000ULL) & ~0xfffULL };
            }
        }
        ok = iommu_init_smmuv3(&g_iommu);
    } else if (blk->sub_model == MB_IOMMU_MODEL_RISCV) {
        g_iommu.backend = MB_IOMMU_BACKEND_RISCV;
        ok = iommu_init_riscv(&g_iommu);
    }
    g_iommu.enabled = ok;
    if (!ok) {
        g_iommu.backend = MB_IOMMU_BACKEND_NONE;
    }
    mb_spin_unlock(&g_iommu.lock);
}

bool mb_iommu_active(void) {
    mb_spin_lock(&g_iommu.lock);
    bool en = g_iommu.enabled;
    mb_spin_unlock(&g_iommu.lock);
    return en;
}

mb_errno_t mb_iommu_attach_pci(uint8_t bus, uint8_t dev, uint8_t func,
                               uint16_t *MB_NONNULL out_domain_id) {
    *out_domain_id = 0U;
    mb_spin_lock(&g_iommu.lock);
    if (!g_iommu.enabled) {
        mb_spin_unlock(&g_iommu.lock);
        return MB_OK;
    }
    uint16_t devfn = (uint16_t)(((uint32_t)dev << 3) | ((uint32_t)func & 7U));
    if (bus == 0U && g_iommu.bdf_domain[devfn] != 0U) {
        *out_domain_id = g_iommu.bdf_domain[devfn];
        mb_spin_unlock(&g_iommu.lock);
        return MB_OK;
    }

    size_t slot = IOMMU_MAX_DOMAINS;
    for (size_t i = 1U; i < IOMMU_MAX_DOMAINS; i++) {
        if (!g_iommu.domains[i].active) {
            slot = i;
            break;
        }
    }
    if (slot == IOMMU_MAX_DOMAINS) {
        mb_spin_unlock(&g_iommu.lock);
        return MB_ENOMEM;
    }
    mb_paddr_t pt_root = {};
    if (!alloc_zero_page(&pt_root)) {
        mb_spin_unlock(&g_iommu.lock);
        return MB_ENOMEM;
    }
    uint16_t dom_id = (uint16_t)slot;
    g_iommu.domains[slot] = (iommu_domain_t){
        .active = true,
        .domain_id = dom_id,
        .pt_root_pa = pt_root,
        .next_iova = IOMMU_IOVA_BASE,
    };

    if (g_iommu.backend == MB_IOMMU_BACKEND_VTD && bus < 8U) {
        /* Identity-map write-only LAPIC MSI-X doorbell page (0xFEE00000) when IRE=0. */
        uint32_t lvls = (g_iommu.vtd_agaw == 1U) ? 3U : 4U;
        uint64_t msi_pte = make_leaf_pte(MB_IOMMU_BACKEND_VTD, (mb_paddr_t){ 0xfee00000ULL },
                                         false, true);
        (void)iommu_pt_set_4k(MB_IOMMU_BACKEND_VTD, lvls, pt_root, 0xfee00000ULL, msi_pte, true);

        if (g_iommu.vtd_ctx_pa[bus].raw == 0ULL) {
            mb_paddr_t cpa = {};
            if (!alloc_zero_page(&cpa)) {
                g_iommu.domains[slot].active = false;
                mb_spin_unlock(&g_iommu.lock);
                return MB_ENOMEM;
            }
            g_iommu.vtd_ctx_pa[bus] = cpa;
            uint64_t *rt = (uint64_t *)mb_mem_phys_to_va(g_iommu.vtd_root_pa);
            rt[bus * 2U + 0U] = (cpa.raw & ~0xfffULL) | 1ULL;
            rt[bus * 2U + 1U] = 0ULL;
        }
        uint64_t *ct = (uint64_t *)mb_mem_phys_to_va(g_iommu.vtd_ctx_pa[bus]);
        ct[devfn * 2U + 0U] = (pt_root.raw & ~0xfffULL) | 1ULL; /* Present, multi-level SLPT */
        ct[devfn * 2U + 1U] = ((uint64_t)g_iommu.vtd_agaw & 7ULL) | ((uint64_t)dom_id << 8);
        vtd_flush_context_and_iotlb(&g_iommu);
    } else if (g_iommu.backend == MB_IOMMU_BACKEND_AMDVI) {
        /* Identity-map write-only LAPIC MSI-X doorbell page (0xFEE00000). */
        uint64_t msi_pte = make_leaf_pte(MB_IOMMU_BACKEND_AMDVI, (mb_paddr_t){ 0xfee00000ULL },
                                         false, true);
        (void)iommu_pt_set_4k(MB_IOMMU_BACKEND_AMDVI, 4U, pt_root, 0xfee00000ULL, msi_pte, true);

        uint16_t devid = (uint16_t)(((uint16_t)bus << 8) | devfn);
        if (devid < 512U) {
            uint64_t *dte = (uint64_t *)mb_mem_phys_to_va(g_iommu.amd_devtab_pa) + (size_t)devid * 4U;
            dte[0] = (1ULL << 0) /* V */ | (1ULL << 1) /* TV */ | (4ULL << 9) /* 4-level */ |
                     (pt_root.raw & 0x000ffffffffff000ULL) | (1ULL << 61) /* IR */ |
                     (1ULL << 62) /* IW */;
            dte[1] = (uint64_t)dom_id;
            dte[2] = 0ULL;
            dte[3] = 0ULL;
            /* INVALIDATE_DEVTAB_ENTRY (0x02) */
            amdvi_submit_cmd(&g_iommu, devid, 0x02U << 28, 0U, 0U);
        }
    } else if (g_iommu.backend == MB_IOMMU_BACKEND_SMMUV3) {
        if (g_iommu.smmu_its_doorbell_pa.raw != 0ULL) {
            uint64_t msi_pte = make_leaf_pte(MB_IOMMU_BACKEND_SMMUV3,
                                             g_iommu.smmu_its_doorbell_pa, false, true);
            (void)iommu_pt_set_4k(MB_IOMMU_BACKEND_SMMUV3, 4U, pt_root,
                                  g_iommu.smmu_its_doorbell_pa.raw, msi_pte, true);
        }
        uint32_t sid = ((uint32_t)bus << 8) | devfn;
        if (sid < 256U) {
            mb_paddr_t cd_pa = {};
            if (!alloc_zero_page(&cd_pa)) {
                g_iommu.domains[slot].active = false;
                mb_spin_unlock(&g_iommu.lock);
                return MB_ENOMEM;
            }
            g_iommu.domains[slot].cd_pa = cd_pa;
            uint64_t *cd = (uint64_t *)mb_mem_phys_to_va(cd_pa);
            cd[1] = pt_root.raw & 0x000ffffffffff000ULL;
            cd[2] = 0ULL;
            cd[3] = 0xffULL; /* MAIR0 attr0 = Normal WBWA */
            atomic_thread_fence(memory_order_seq_cst);
            cd[0] = (16ULL << 0) /* T0SZ=16 (48-bit) */ | (0ULL << 6) /* TG0=4K */ |
                    (1ULL << 8) /* IR0=WBWA */ | (1ULL << 10) /* OR0=WBWA */ |
                    (3ULL << 12) /* SH0=IS */ | (1ULL << 30) /* EPD1=1 */ |
                    (1ULL << 31) /* V=1 */ | ((uint64_t)g_iommu.smmu_oas << 32) /* IPS */ |
                    (1ULL << 35) /* AFFD=1 */ | (1ULL << 41) /* AA64=1 */ |
                    (1ULL << 45) /* R=1 */ | (1ULL << 46) /* A=1 */ |
                    (1ULL << 47) /* ASET=1 */ | ((uint64_t)dom_id << 48);

            uint64_t *ste = (uint64_t *)mb_mem_phys_to_va(g_iommu.smmu_strtab_pa) + (size_t)sid * 8U;
            ste[1] = (1ULL << 2) /* S1CIR=WBRA */ | (1ULL << 4) /* S1COR=WBRA */ |
                     (3ULL << 6) /* S1CSH=IS */;
            ste[2] = 0ULL;
            ste[3] = 0ULL;
            ste[4] = 0ULL;
            ste[5] = 0ULL;
            ste[6] = 0ULL;
            ste[7] = 0ULL;
            atomic_thread_fence(memory_order_seq_cst);
            ste[0] = 1ULL /* Valid */ | (5ULL << 1) /* Config=Stage1 translate */ |
                     (cd_pa.raw & 0x000fffffffffffc0ULL);
            atomic_thread_fence(memory_order_seq_cst);
            /* CMD_CFGI_STE (0x03) + CMD_CFGI_CD (0x05) + CMD_SYNC (0x46) */
            smmu_submit_cmd(&g_iommu, 0x03ULL | ((uint64_t)sid << 32), 1ULL);
            smmu_submit_cmd(&g_iommu, 0x05ULL | ((uint64_t)sid << 32), 1ULL);
            smmu_submit_cmd(&g_iommu, 0x46ULL, 0ULL);
        }
    } else if (g_iommu.backend == MB_IOMMU_BACKEND_RISCV) {
        uint32_t did = ((uint32_t)bus << 8) | devfn;
        if (did < 128U) {
            uint64_t *dc = (uint64_t *)mb_mem_phys_to_va(g_iommu.rv_ddt_pa) + (size_t)did * 4U;
            uint64_t mode = g_iommu.rv_sv48 ? 9ULL : 8ULL; /* Sv48 / Sv39 */
            dc[0] = 1ULL /* TC.V = 1 */;
            dc[1] = 0ULL; /* iohgatp = bare */
            dc[2] = ((uint64_t)dom_id << 12); /* ta: PSCID */
            dc[3] = (mode << 60) | (pt_root.raw >> 12); /* fsc: S-stage satp */
            atomic_thread_fence(memory_order_seq_cst);
            rviommu_submit_cmd(&g_iommu, 0x03ULL | (1ULL << 11) | ((uint64_t)did << 40), 0ULL);
            rviommu_submit_cmd(&g_iommu, 0x02ULL | (1ULL << 11) | (1ULL << 12), 0ULL);
        }
    }

    if (bus == 0U) {
        g_iommu.bdf_domain[devfn] = dom_id;
    }
    *out_domain_id = dom_id;
    mb_spin_unlock(&g_iommu.lock);
    return MB_OK;
}

void mb_iommu_detach_pci(uint8_t bus, uint8_t dev, uint8_t func) {
    mb_spin_lock(&g_iommu.lock);
    if (!g_iommu.enabled) {
        mb_spin_unlock(&g_iommu.lock);
        return;
    }
    uint16_t devfn = (uint16_t)(((uint32_t)dev << 3) | ((uint32_t)func & 7U));
    uint16_t dom_id = (bus == 0U) ? g_iommu.bdf_domain[devfn] : 0U;
    if (g_iommu.backend == MB_IOMMU_BACKEND_VTD && bus < 8U && g_iommu.vtd_ctx_pa[bus].raw != 0ULL) {
        uint64_t *ct = (uint64_t *)mb_mem_phys_to_va(g_iommu.vtd_ctx_pa[bus]);
        ct[devfn * 2U + 0U] = 0ULL;
        ct[devfn * 2U + 1U] = 0ULL;
    } else if (g_iommu.backend == MB_IOMMU_BACKEND_AMDVI) {
        uint16_t devid = (uint16_t)(((uint16_t)bus << 8) | devfn);
        if (devid < 512U) {
            uint64_t *dte = (uint64_t *)mb_mem_phys_to_va(g_iommu.amd_devtab_pa) + (size_t)devid * 4U;
            dte[0] = 0ULL;
            dte[1] = 0ULL;
            amdvi_submit_cmd(&g_iommu, devid, 0x02U << 28, 0U, 0U);
        }
    } else if (g_iommu.backend == MB_IOMMU_BACKEND_SMMUV3) {
        uint32_t sid = ((uint32_t)bus << 8) | devfn;
        if (sid < 256U) {
            uint64_t *ste = (uint64_t *)mb_mem_phys_to_va(g_iommu.smmu_strtab_pa) + (size_t)sid * 8U;
            ste[0] = 0ULL;
            ste[1] = 0ULL;
            smmu_submit_cmd(&g_iommu, 0x03ULL | ((uint64_t)sid << 32), 1ULL);
        }
    } else if (g_iommu.backend == MB_IOMMU_BACKEND_RISCV) {
        uint32_t did = ((uint32_t)bus << 8) | devfn;
        if (did < 128U) {
            uint64_t *dc = (uint64_t *)mb_mem_phys_to_va(g_iommu.rv_ddt_pa) + (size_t)did * 4U;
            dc[0] = 0ULL;
            dc[3] = 0ULL;
            rviommu_submit_cmd(&g_iommu, 0x03ULL | (1ULL << 11) | ((uint64_t)did << 40), 0ULL);
        }
    }
    iommu_flush_iotlb_locked(&g_iommu, dom_id);
    if (bus == 0U) {
        g_iommu.bdf_domain[devfn] = 0U;
    }
    mb_spin_unlock(&g_iommu.lock);
}

mb_errno_t mb_iommu_map_pages(uint16_t domain_id, mb_paddr_t pa, size_t npages, bool allow_read,
                              bool allow_write, uint64_t *MB_NONNULL out_iova) {
    *out_iova = 0ULL;
    if (npages == 0U || domain_id == 0U || domain_id >= IOMMU_MAX_DOMAINS) {
        return MB_EINVAL;
    }
    mb_spin_lock(&g_iommu.lock);
    if (!g_iommu.enabled || !g_iommu.domains[domain_id].active) {
        mb_spin_unlock(&g_iommu.lock);
        return MB_ENODEV;
    }
    iommu_domain_t *dom = &g_iommu.domains[domain_id];
    uint64_t bytes = (uint64_t)npages * 4096ULL;
    if (dom->next_iova + bytes + 4096ULL >= IOMMU_IOVA_LIMIT) {
        dom->next_iova = IOMMU_IOVA_BASE;
    }
    uint64_t iova = dom->next_iova;
    /* Leave one unmapped 4 KiB guard page between DMA mappings! */
    dom->next_iova += bytes + 4096ULL;

    uint32_t levels = ((g_iommu.backend == MB_IOMMU_BACKEND_VTD && g_iommu.vtd_agaw == 1U) ||
                       (g_iommu.backend == MB_IOMMU_BACKEND_RISCV && !g_iommu.rv_sv48))
                          ? 3U
                          : 4U;
    for (size_t i = 0U; i < npages; i++) {
        uint64_t pte = make_leaf_pte(g_iommu.backend, (mb_paddr_t){ pa.raw + i * 4096ULL },
                                     allow_read, allow_write);
        if (!iommu_pt_set_4k(g_iommu.backend, levels, dom->pt_root_pa, iova + i * 4096ULL, pte,
                             true)) {
            mb_spin_unlock(&g_iommu.lock);
            return MB_ENOMEM;
        }
    }
    dom->mapped_pages += npages;
    g_iommu.mapped_pages += npages;
    iommu_flush_iotlb_locked(&g_iommu, domain_id);
    mb_spin_unlock(&g_iommu.lock);

    *out_iova = iova;
    return MB_OK;
}

void mb_iommu_unmap_pages(uint16_t domain_id, uint64_t iova, size_t npages) {
    if (npages == 0U || domain_id == 0U || domain_id >= IOMMU_MAX_DOMAINS || iova == 0ULL) {
        return;
    }
    mb_spin_lock(&g_iommu.lock);
    if (!g_iommu.enabled || !g_iommu.domains[domain_id].active) {
        mb_spin_unlock(&g_iommu.lock);
        return;
    }
    iommu_domain_t *dom = &g_iommu.domains[domain_id];
    uint32_t levels = ((g_iommu.backend == MB_IOMMU_BACKEND_VTD && g_iommu.vtd_agaw == 1U) ||
                       (g_iommu.backend == MB_IOMMU_BACKEND_RISCV && !g_iommu.rv_sv48))
                          ? 3U
                          : 4U;
    for (size_t i = 0U; i < npages; i++) {
        (void)iommu_pt_set_4k(g_iommu.backend, levels, dom->pt_root_pa, iova + i * 4096ULL, 0ULL,
                              false);
    }
    g_iommu.unmapped_pages += npages;
    /* Synchronous IOTLB invalidation BEFORE caller frees physical frames! */
    iommu_flush_iotlb_locked(&g_iommu, domain_id);
    mb_spin_unlock(&g_iommu.lock);
}

void mb_iommu_get_stats(mb_iommu_stats_t *MB_NONNULL out) {
    memset(out, 0, sizeof(*out));
    mb_spin_lock(&g_iommu.lock);
    out->backend = g_iommu.backend;
    out->enabled = g_iommu.enabled;
    out->reg_base = g_iommu.reg_base;
    out->mapped_pages = g_iommu.mapped_pages;
    out->unmapped_pages = g_iommu.unmapped_pages;
    out->iotlb_flushes = g_iommu.iotlb_flushes;
    uint32_t doms = 0U;
    for (size_t i = 1U; i < IOMMU_MAX_DOMAINS; i++) {
        if (g_iommu.domains[i].active) {
            doms++;
        }
    }
    out->active_domains = doms;
    mb_spin_unlock(&g_iommu.lock);
}
