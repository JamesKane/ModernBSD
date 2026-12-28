/* SPDX-License-Identifier: BSD-2-Clause */
/* Copyright (c) 2026, James R Kane */
/*
 * Pure C23 page-table entry encoders & decoders for amd64, arm64, and riscv64
 * (Sv39). All three compile on every ISA and on the host (docs/lld/kernel-layout.md).
 */

#include <arch/mmu.h>

/* ---------------- amd64 (4-level, 48-bit) ---------------- */

constexpr uint64_t AMD64_PTE_P = 1ULL << 0;
constexpr uint64_t AMD64_PTE_W = 1ULL << 1;
constexpr uint64_t AMD64_PTE_U = 1ULL << 2;
constexpr uint64_t AMD64_PTE_PWT = 1ULL << 3;
constexpr uint64_t AMD64_PTE_PCD = 1ULL << 4;
constexpr uint64_t AMD64_PTE_A = 1ULL << 5;
constexpr uint64_t AMD64_PTE_D = 1ULL << 6;
constexpr uint64_t AMD64_PTE_PS = 1ULL << 7;
constexpr uint64_t AMD64_PTE_G = 1ULL << 8;
constexpr uint64_t AMD64_PTE_NX = 1ULL << 63;
constexpr uint64_t AMD64_ADDR_MASK = 0x000ffffffffff000ULL;

static uint64_t amd64_make_table(mb_paddr_t pa) {
    return (pa.raw & AMD64_ADDR_MASK) | AMD64_PTE_P | AMD64_PTE_W | AMD64_PTE_U;
}

static bool leaf_pa_aligned(mb_paddr_t pa, uint8_t level) {
    uint64_t mask = (1ULL << (12U + 9U * (uint32_t)level)) - 1ULL;
    return (pa.raw & mask) == 0ULL;
}

static bool amd64_make_leaf_common(mb_paddr_t pa, uint8_t level, enum mb_prot prot,
                                   enum mb_memtype type, bool user, bool global, bool allow_1g,
                                   uint64_t *MB_NONNULL out_pte) {
    if (level > 2U || (level == 2U && !allow_1g) || !leaf_pa_aligned(pa, level)) {
        return false;
    }
    uint64_t pte = (pa.raw & AMD64_ADDR_MASK) | AMD64_PTE_P | AMD64_PTE_A;
    if (level > 0U) {
        pte |= AMD64_PTE_PS;
    }
    switch (prot) {
    case MB_PROT_RO:
        pte |= AMD64_PTE_NX;
        break;
    case MB_PROT_RW:
        pte |= AMD64_PTE_W | AMD64_PTE_D | AMD64_PTE_NX;
        break;
    case MB_PROT_RX:
        break;
    }
    if (user) {
        pte |= AMD64_PTE_U;
    } else if (global) {
        pte |= AMD64_PTE_G;
    }
    switch (type) {
    case MB_MEM_NORMAL:
        break;
    case MB_MEM_WC:
        pte |= AMD64_PTE_PWT; /* PAT index 1 = WC */
        break;
    case MB_MEM_DEVICE:
        pte |= AMD64_PTE_PCD | AMD64_PTE_PWT; /* UC */
        break;
    }
    *out_pte = pte;
    return true;
}

static bool amd64_make_leaf_1g(mb_paddr_t pa, uint8_t level, enum mb_prot prot,
                               enum mb_memtype type, bool user, bool global,
                               uint64_t *MB_NONNULL out_pte) {
    return amd64_make_leaf_common(pa, level, prot, type, user, global, true, out_pte);
}

static bool amd64_make_leaf_no1g(mb_paddr_t pa, uint8_t level, enum mb_prot prot,
                                 enum mb_memtype type, bool user, bool global,
                                 uint64_t *MB_NONNULL out_pte) {
    return amd64_make_leaf_common(pa, level, prot, type, user, global, false, out_pte);
}

static mb_pte_decoded_t amd64_decode(uint64_t pte, uint8_t level) {
    mb_pte_decoded_t d = { .kind = MB_PTE_NONE };
    if ((pte & AMD64_PTE_P) == 0ULL) {
        return d;
    }
    d.pa.raw = pte & AMD64_ADDR_MASK;
    if (level > 0U && (pte & AMD64_PTE_PS) == 0ULL) {
        d.kind = MB_PTE_TABLE;
        return d;
    }
    d.kind = MB_PTE_LEAF;
    if ((pte & AMD64_PTE_W) != 0ULL) {
        d.prot = MB_PROT_RW;
    } else if ((pte & AMD64_PTE_NX) == 0ULL) {
        d.prot = MB_PROT_RX;
    } else {
        d.prot = MB_PROT_RO;
    }
    d.user = (pte & AMD64_PTE_U) != 0ULL;
    d.global = (pte & AMD64_PTE_G) != 0ULL;
    if ((pte & AMD64_PTE_PCD) != 0ULL) {
        d.memtype = MB_MEM_DEVICE;
    } else if ((pte & AMD64_PTE_PWT) != 0ULL) {
        d.memtype = MB_MEM_WC;
    } else {
        d.memtype = MB_MEM_NORMAL;
    }
    return d;
}

mb_mmu_layout_t arch_mmu_layout_amd64(bool allow_1g) {
    return (mb_mmu_layout_t){
        .top_level = 3U,
        .allow_1g_leaf = allow_1g,
        .has_svpbmt = false,
        .make_table = amd64_make_table,
        .make_leaf = allow_1g ? amd64_make_leaf_1g : amd64_make_leaf_no1g,
        .decode = amd64_decode,
    };
}

/* ---------------- arm64 (4-level, 48-bit) ---------------- */

constexpr uint64_t ARM64_PTE_VALID = 1ULL << 0;
constexpr uint64_t ARM64_PTE_TABLE = 1ULL << 1; /* also page bit at level 0 */
constexpr uint64_t ARM64_PTE_AF = 1ULL << 10;
constexpr uint64_t ARM64_PTE_SH_INNER = 3ULL << 8;
constexpr uint64_t ARM64_PTE_NG = 1ULL << 11;
constexpr uint64_t ARM64_PTE_AP_USER = 1ULL << 6;
constexpr uint64_t ARM64_PTE_AP_RO = 1ULL << 7;
constexpr uint64_t ARM64_PTE_PXN = 1ULL << 53;
constexpr uint64_t ARM64_PTE_UXN = 1ULL << 54;
constexpr uint64_t ARM64_ADDR_MASK = 0x0000fffffffff000ULL;
constexpr uint64_t ARM64_MAIR_NORMAL = 0ULL;
constexpr uint64_t ARM64_MAIR_DEVICE = 1ULL;
constexpr uint64_t ARM64_MAIR_WC = 2ULL;

static uint64_t arm64_make_table(mb_paddr_t pa) {
    return (pa.raw & ARM64_ADDR_MASK) | ARM64_PTE_VALID | ARM64_PTE_TABLE;
}

static bool arm64_make_leaf(mb_paddr_t pa, uint8_t level, enum mb_prot prot, enum mb_memtype type,
                            bool user, bool global, uint64_t *MB_NONNULL out_pte) {
    if (level > 2U || !leaf_pa_aligned(pa, level)) {
        return false;
    }
    uint64_t pte = (pa.raw & ARM64_ADDR_MASK) | ARM64_PTE_VALID | ARM64_PTE_AF;
    if (level == 0U) {
        pte |= ARM64_PTE_TABLE; /* L3 page descriptor has bits[1:0] == 11 */
    }
    switch (type) {
    case MB_MEM_NORMAL:
        pte |= (ARM64_MAIR_NORMAL << 2) | ARM64_PTE_SH_INNER;
        break;
    case MB_MEM_WC:
        pte |= (ARM64_MAIR_WC << 2) | ARM64_PTE_SH_INNER;
        break;
    case MB_MEM_DEVICE:
        pte |= (ARM64_MAIR_DEVICE << 2);
        break;
    }
    switch (prot) {
    case MB_PROT_RO:
        pte |= ARM64_PTE_AP_RO | ARM64_PTE_PXN | ARM64_PTE_UXN;
        break;
    case MB_PROT_RW:
        pte |= ARM64_PTE_PXN | ARM64_PTE_UXN;
        break;
    case MB_PROT_RX:
        pte |= ARM64_PTE_AP_RO | (user ? ARM64_PTE_PXN : ARM64_PTE_UXN);
        break;
    }
    if (user) {
        pte |= ARM64_PTE_AP_USER | ARM64_PTE_NG;
    } else if (!global) {
        pte |= ARM64_PTE_NG;
    }
    *out_pte = pte;
    return true;
}

static mb_pte_decoded_t arm64_decode(uint64_t pte, uint8_t level) {
    mb_pte_decoded_t d = { .kind = MB_PTE_NONE };
    if ((pte & ARM64_PTE_VALID) == 0ULL) {
        return d;
    }
    d.pa.raw = pte & ARM64_ADDR_MASK;
    if (level > 0U && (pte & ARM64_PTE_TABLE) != 0ULL) {
        d.kind = MB_PTE_TABLE;
        return d;
    }
    d.kind = MB_PTE_LEAF;
    d.user = (pte & ARM64_PTE_AP_USER) != 0ULL;
    d.global = (pte & ARM64_PTE_NG) == 0ULL;
    bool ro = (pte & ARM64_PTE_AP_RO) != 0ULL;
    bool exec = d.user ? ((pte & ARM64_PTE_UXN) == 0ULL) : ((pte & ARM64_PTE_PXN) == 0ULL);
    if (!ro) {
        d.prot = MB_PROT_RW;
    } else if (exec) {
        d.prot = MB_PROT_RX;
    } else {
        d.prot = MB_PROT_RO;
    }
    uint64_t attr = (pte >> 2) & 7ULL;
    if (attr == ARM64_MAIR_DEVICE) {
        d.memtype = MB_MEM_DEVICE;
    } else if (attr == ARM64_MAIR_WC) {
        d.memtype = MB_MEM_WC;
    } else {
        d.memtype = MB_MEM_NORMAL;
    }
    return d;
}

mb_mmu_layout_t arch_mmu_layout_arm64(void) {
    return (mb_mmu_layout_t){
        .top_level = 3U,
        .allow_1g_leaf = true,
        .has_svpbmt = false,
        .make_table = arm64_make_table,
        .make_leaf = arm64_make_leaf,
        .decode = arm64_decode,
    };
}

/* ---------------- riscv64 (Sv39, 3-level) ---------------- */

constexpr uint64_t RV_PTE_V = 1ULL << 0;
constexpr uint64_t RV_PTE_R = 1ULL << 1;
constexpr uint64_t RV_PTE_W = 1ULL << 2;
constexpr uint64_t RV_PTE_X = 1ULL << 3;
constexpr uint64_t RV_PTE_U = 1ULL << 4;
constexpr uint64_t RV_PTE_G = 1ULL << 5;
constexpr uint64_t RV_PTE_A = 1ULL << 6;
constexpr uint64_t RV_PTE_D = 1ULL << 7;
constexpr uint64_t RV_PBMT_NC = 1ULL << 61;
constexpr uint64_t RV_PBMT_IO = 2ULL << 61;
constexpr uint64_t RV_PPN_MASK = 0x003ffffffffffc00ULL;

static uint64_t rv_make_table(mb_paddr_t pa) {
    return ((pa.raw >> 12) << 10) | RV_PTE_V;
}

static bool rv_make_leaf_common(mb_paddr_t pa, uint8_t level, enum mb_prot prot,
                                enum mb_memtype type, bool user, bool global, bool has_svpbmt,
                                uint64_t *MB_NONNULL out_pte) {
    if (level > 2U || !leaf_pa_aligned(pa, level)) {
        return false;
    }
    if (!has_svpbmt && type == MB_MEM_WC) {
        return false;
    }
    uint64_t pte = ((pa.raw >> 12) << 10) | RV_PTE_V | RV_PTE_R | RV_PTE_A;
    switch (prot) {
    case MB_PROT_RO:
        break;
    case MB_PROT_RW:
        pte |= RV_PTE_W | RV_PTE_D;
        break;
    case MB_PROT_RX:
        pte |= RV_PTE_X;
        break;
    }
    if (user) {
        pte |= RV_PTE_U;
    } else if (global) {
        pte |= RV_PTE_G;
    }
    if (has_svpbmt) {
        switch (type) {
        case MB_MEM_NORMAL:
            break;
        case MB_MEM_WC:
            pte |= RV_PBMT_NC;
            break;
        case MB_MEM_DEVICE:
            pte |= RV_PBMT_IO;
            break;
        }
    }
    *out_pte = pte;
    return true;
}

static bool rv_make_leaf_plain(mb_paddr_t pa, uint8_t level, enum mb_prot prot,
                               enum mb_memtype type, bool user, bool global,
                               uint64_t *MB_NONNULL out_pte) {
    return rv_make_leaf_common(pa, level, prot, type, user, global, false, out_pte);
}

static bool rv_make_leaf_pbmt(mb_paddr_t pa, uint8_t level, enum mb_prot prot,
                              enum mb_memtype type, bool user, bool global,
                              uint64_t *MB_NONNULL out_pte) {
    return rv_make_leaf_common(pa, level, prot, type, user, global, true, out_pte);
}

static mb_pte_decoded_t rv_decode(uint64_t pte, uint8_t level) {
    (void)level;
    mb_pte_decoded_t d = { .kind = MB_PTE_NONE };
    if ((pte & RV_PTE_V) == 0ULL) {
        return d;
    }
    d.pa.raw = ((pte & RV_PPN_MASK) >> 10) << 12;
    if ((pte & (RV_PTE_R | RV_PTE_W | RV_PTE_X)) == 0ULL) {
        d.kind = MB_PTE_TABLE;
        return d;
    }
    d.kind = MB_PTE_LEAF;
    if ((pte & RV_PTE_W) != 0ULL) {
        d.prot = MB_PROT_RW;
    } else if ((pte & RV_PTE_X) != 0ULL) {
        d.prot = MB_PROT_RX;
    } else {
        d.prot = MB_PROT_RO;
    }
    d.user = (pte & RV_PTE_U) != 0ULL;
    d.global = (pte & RV_PTE_G) != 0ULL;
    uint64_t pbmt = (pte >> 61) & 3ULL;
    if (pbmt == 2ULL) {
        d.memtype = MB_MEM_DEVICE;
    } else if (pbmt == 1ULL) {
        d.memtype = MB_MEM_WC;
    } else {
        d.memtype = MB_MEM_NORMAL;
    }
    return d;
}

mb_mmu_layout_t arch_mmu_layout_riscv64(bool has_svpbmt) {
    return (mb_mmu_layout_t){
        .top_level = 2U,
        .allow_1g_leaf = true,
        .has_svpbmt = has_svpbmt,
        .make_table = rv_make_table,
        .make_leaf = has_svpbmt ? rv_make_leaf_pbmt : rv_make_leaf_plain,
        .decode = rv_decode,
    };
}
