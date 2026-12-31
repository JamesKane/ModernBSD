/* SPDX-License-Identifier: BSD-2-Clause */
/* Copyright (c) 2026, James R Kane */
/*
 * Layer 2 Pure C23 Non-IOMMU DMA Safety, RISC-V ISA Parsing, and SpacemiT
 * K1/K3 Hardware Encoders (docs/lld/devices-without-iommu.md).
 * Zero raw-boundary lines; zero heap; zero floating point.
 */

#include <lib/dma_safety.h>
#include <mb/mem.h>
#include <stdckdint.h>

static uint32_t sanitize_cache_line(uint32_t line_bytes) {
    if (line_bytes < 64U) {
        return 64U;
    }
    if (line_bytes > 4096U) {
        return 4096U;
    }
    /* Round up to power of two. */
    uint32_t p = 64U;
    while (p < line_bytes && p < 4096U) {
        p <<= 1;
    }
    return p;
}

mb_dma_policy_t mb_dma_resolve_policy(bool has_iommu, bool cache_coherent, bool has_reset_iso,
                                      uint64_t bus_offset, uint64_t max_addr,
                                      uint32_t cache_line_bytes) {
    enum mb_dma_iso_mode mode = MB_DMA_ISO_UNTRUSTED;
    if (has_iommu) {
        mode = MB_DMA_ISO_IOMMU;
    } else if (has_reset_iso) {
        mode = MB_DMA_ISO_BOUNCE_RESET;
    }
    uint64_t effective_max = (max_addr == 0ULL) ? UINT64_MAX : max_addr;
    return (mb_dma_policy_t){
        .bus_offset = bus_offset,
        .max_addr = effective_max,
        .cache_line_bytes = sanitize_cache_line(cache_line_bytes),
        .iso_mode = mode,
        .cache_coherent = cache_coherent,
        .has_iommu = has_iommu,
        .force_bounce = (!has_iommu) || (!cache_coherent) || (effective_max < UINT64_MAX),
    };
}

enum mb_cache_op mb_dma_plan_sync(const mb_dma_policy_t *MB_NONNULL policy, uint8_t dir,
                                  bool is_pre_dma) {
    if (policy->cache_coherent) {
        return MB_CACHE_OP_NONE;
    }
    if (is_pre_dma) {
        switch (dir) {
        case MB_DMA_DIR_TO_DEV:
            return MB_CACHE_OP_CLEAN;
        case MB_DMA_DIR_FROM_DEV:
            /* Clean+invalidate before device DMA so dirty CPU lines cannot evict mid-DMA. */
            return MB_CACHE_OP_CLEAN_INVALIDATE;
        case MB_DMA_DIR_BIDIR:
        default:
            return MB_CACHE_OP_CLEAN_INVALIDATE;
        }
    } else {
        switch (dir) {
        case MB_DMA_DIR_TO_DEV:
            /* Device only read RAM; no post-DMA invalidation needed. */
            return MB_CACHE_OP_NONE;
        case MB_DMA_DIR_FROM_DEV:
            return MB_CACHE_OP_INVALIDATE;
        case MB_DMA_DIR_BIDIR:
        default:
            return MB_CACHE_OP_INVALIDATE;
        }
    }
}

size_t mb_dma_align_bounce_size(size_t len, uint32_t cache_line_bytes) {
    if (len == 0U) {
        return 0U;
    }
    uint32_t align = sanitize_cache_line(cache_line_bytes);
    size_t add = (size_t)align - 1U;
    size_t sum = 0U;
    if (ckd_add(&sum, len, add)) {
        return 0U;
    }
    return sum & ~add;
}

bool mb_dma_range_reachable(uint64_t pa, uint64_t bus_offset, size_t len, uint64_t max_addr) {
    if (len == 0U) {
        return false;
    }
    uint64_t bstart = 0ULL;
    if (ckd_add(&bstart, pa, bus_offset)) {
        return false;
    }
    uint64_t bend = 0ULL;
    if (ckd_add(&bend, bstart, (uint64_t)len - 1ULL)) {
        return false;
    }
    return bend <= max_addr;
}

uint64_t mb_dma_max_phys_addr(uint64_t bus_offset, uint64_t max_addr) {
    if (max_addr <= bus_offset) {
        return 0ULL;
    }
    return max_addr - bus_offset;
}

void mb_dma_quarantine_init(mb_dma_quarantine_state_t *MB_NONNULL st, uint64_t max_frames) {
    memset(st, 0, sizeof(*st));
    st->max_quarantined_frames =
        (max_frames == 0ULL) ? MB_DMA_QUARANTINE_DEFAULT_MAX_FRAMES : max_frames;
}

bool mb_dma_quarantine_can_alloc(mb_dma_quarantine_state_t *MB_NONNULL st,
                                 const mb_dma_policy_t *MB_NONNULL policy, uint64_t req_frames) {
    /* Hardware IOMMU devices are fully isolated and unaffected by non-IOMMU quarantine ceiling. */
    if (policy->has_iommu) {
        return true;
    }
    if (req_frames == 0U) {
        return false;
    }
    if (st->quarantined_frames >= st->max_quarantined_frames) {
        st->ceiling_tripped = true;
        st->rejected_allocs++;
        return false;
    }
    uint64_t projected = 0ULL;
    if (ckd_add(&projected, st->quarantined_frames, req_frames) ||
        projected > st->max_quarantined_frames) {
        st->ceiling_tripped = true;
        st->rejected_allocs++;
        return false;
    }
    return true;
}

void mb_dma_quarantine_record(mb_dma_quarantine_state_t *MB_NONNULL st, uint64_t frames) {
    uint64_t next = 0ULL;
    if (ckd_add(&next, st->quarantined_frames, frames)) {
        st->quarantined_frames = UINT64_MAX;
    } else {
        st->quarantined_frames = next;
    }
    st->quarantine_events++;
    if (st->quarantined_frames >= st->max_quarantined_frames) {
        st->ceiling_tripped = true;
    }
}

void mb_dma_quarantine_record_bounce(mb_dma_quarantine_state_t *MB_NONNULL st, size_t bytes) {
    st->bounce_allocs++;
    uint64_t next = 0ULL;
    if (!ckd_add(&next, st->bounce_bytes, (uint64_t)bytes)) {
        st->bounce_bytes = next;
    }
}

void mb_dma_quarantine_record_cache_op(mb_dma_quarantine_state_t *MB_NONNULL st) {
    st->cache_ops++;
}

/* ---------------- Pure RISC-V FDT ISA Parsers ---------------- */

static char ascii_lower(char c) {
    if (c >= 'A' && c <= 'Z') {
        return (char)(c + ('a' - 'A'));
    }
    return c;
}

static bool token_eq_ci(const char *MB_NONNULL tok, size_t len, const char *MB_NONNULL lit) {
    size_t llen = strlen(lit);
    if (len != llen) {
        return false;
    }
    for (size_t i = 0U; i < len; i++) {
        if (ascii_lower(tok[i]) != lit[i]) {
            return false;
        }
    }
    return true;
}

static uint64_t map_riscv_ext_token(const char *MB_NONNULL tok, size_t len) {
    if (len == 1U) {
        switch (ascii_lower(tok[0])) {
        case 'i':
            return MB_ISA_RV_I;
        case 'm':
            return MB_ISA_RV_M;
        case 'a':
            return MB_ISA_RV_A;
        case 'f':
            return MB_ISA_RV_F;
        case 'd':
            return MB_ISA_RV_D;
        case 'c':
            return MB_ISA_RV_C;
        case 'b':
            return MB_ISA_RV_B;
        case 'v':
            return MB_ISA_RV_V;
        case 'h':
            return MB_ISA_RV_H;
        case 'g':
            return MB_ISA_RV_I | MB_ISA_RV_M | MB_ISA_RV_A | MB_ISA_RV_F | MB_ISA_RV_D;
        default:
            return 0ULL;
        }
    }
    if (token_eq_ci(tok, len, "zicbom")) {
        return MB_ISA_RV_ZICBOM;
    }
    if (token_eq_ci(tok, len, "sstc")) {
        return MB_ISA_RV_SSTC;
    }
    if (token_eq_ci(tok, len, "svpbmt")) {
        return MB_ISA_RV_SVPBMT;
    }
    if (token_eq_ci(tok, len, "svinval")) {
        return MB_ISA_RV_SVINVAL;
    }
    if (token_eq_ci(tok, len, "svnapot")) {
        return MB_ISA_RV_SVNAPOT;
    }
    if (token_eq_ci(tok, len, "zicond")) {
        return MB_ISA_RV_ZICOND;
    }
    if (token_eq_ci(tok, len, "zba") || token_eq_ci(tok, len, "zbb") ||
        token_eq_ci(tok, len, "zbc") || token_eq_ci(tok, len, "zbs")) {
        return MB_ISA_RV_B;
    }
    /* SpacemiT K1/K3 AI-matrix / IME extensions (xsmt, xspacemit, xime, xmatrix). */
    if (token_eq_ci(tok, len, "xsmt") || token_eq_ci(tok, len, "xspacemit") ||
        token_eq_ci(tok, len, "xime") || token_eq_ci(tok, len, "xmatrix") ||
        token_eq_ci(tok, len, "xsmtvdot")) {
        return MB_ISA_RV_AI_MATRIX;
    }
    return 0ULL;
}

uint64_t mb_riscv_parse_isa_str(const char *MB_NONNULL isa, size_t len) {
    if (len < 4U) {
        return 0ULL;
    }
    if (ascii_lower(isa[0]) != 'r' || ascii_lower(isa[1]) != 'v') {
        return 0ULL;
    }
    size_t pos = 2U;
    if (pos + 2U <= len && ((isa[pos] == '6' && isa[pos + 1U] == '4') ||
                            (isa[pos] == '3' && isa[pos + 1U] == '2'))) {
        pos += 2U;
    }
    uint64_t bits = 0ULL;
    /* Single-letter base/standard extensions before first '_'. */
    while (pos < len && isa[pos] != '\0' && isa[pos] != '_') {
        char c = ascii_lower(isa[pos]);
        if (c == 'z' || c == 's' || c == 'x') {
            break;
        }
        if (c >= 'a' && c <= 'z') {
            bits |= map_riscv_ext_token(&isa[pos], 1U);
        }
        pos++;
    }
    /* Multi-letter extensions separated by '_'. */
    while (pos < len && isa[pos] != '\0') {
        while (pos < len && isa[pos] == '_') {
            pos++;
        }
        size_t start = pos;
        while (pos < len && isa[pos] != '\0' && isa[pos] != '_') {
            pos++;
        }
        size_t tlen = pos - start;
        /* Strip optional trailing version digits (e.g. "2p0" or "1p0"). */
        while (tlen > 1U && ((isa[start + tlen - 1U] >= '0' && isa[start + tlen - 1U] <= '9') ||
                             (isa[start + tlen - 1U] == 'p' && tlen > 2U &&
                              isa[start + tlen - 2U] >= '0' && isa[start + tlen - 2U] <= '9'))) {
            tlen--;
        }
        if (tlen > 0U) {
            bits |= map_riscv_ext_token(isa + start, tlen);
        }
    }
    return bits;
}

uint64_t mb_riscv_parse_ext_list(const uint8_t *MB_NULLABLE raw, size_t len) {
    if (raw == nullptr || len == 0U) {
        return 0ULL;
    }
    uint64_t bits = 0ULL;
    size_t i = 0U;
    while (i < len) {
        size_t start = i;
        while (i < len && raw[i] != 0U) {
            i++;
        }
        size_t tlen = i - start;
        if (tlen > 0U) {
            bits |= map_riscv_ext_token((const char *)(raw + start), tlen);
        }
        i++;
    }
    return bits;
}

/* ---------------- Pure SpacemiT K1/K3 Hardware Encoders ---------------- */

uint32_t mb_spacemit_apmu_clk_word(uint32_t cur, uint8_t div_val, uint8_t div_shift,
                                   uint8_t div_bits, uint8_t mux_val, uint8_t mux_shift,
                                   uint8_t mux_bits, uint8_t gate_bit, bool enable,
                                   uint8_t rst_bit, bool deassert_rst) {
    uint32_t v = cur;
    if (div_bits > 0U && div_bits <= 8U && div_shift + div_bits <= 32U) {
        uint32_t mask = ((1U << div_bits) - 1U) << div_shift;
        v = (v & ~mask) | (((uint32_t)div_val << div_shift) & mask);
    }
    if (mux_bits > 0U && mux_bits <= 8U && mux_shift + mux_bits <= 32U) {
        uint32_t mask = ((1U << mux_bits) - 1U) << mux_shift;
        v = (v & ~mask) | (((uint32_t)mux_val << mux_shift) & mask);
    }
    if (gate_bit < 32U) {
        if (enable) {
            v |= (1U << gate_bit);
        } else {
            v &= ~(1U << gate_bit);
        }
    }
    if (rst_bit < 32U) {
        if (deassert_rst) {
            v |= (1U << rst_bit);
        } else {
            v &= ~(1U << rst_bit);
        }
    }
    return v;
}

mb_errno_t mb_spacemit_emac_desc_encode(uint64_t bus_addr, uint16_t len, bool is_tx, bool own_hw,
                                        bool ring_end, mb_spacemit_emac_desc_t *MB_NONNULL out) {
    /* SpacemiT K1 EMAC DMA is strictly 32-bit addressed. */
    if (bus_addr > 0xffffffffULL || len == 0U || len > 0x0fffU) {
        return MB_EINVAL;
    }
    out->status = own_hw ? (1U << 31) : 0U;
    uint32_t ctrl = (uint32_t)len & 0x0fffU;
    if (ring_end) {
        ctrl |= (1U << 25); /* END_OF_RING */
    }
    if (is_tx) {
        ctrl |= (1U << 29) | (1U << 30) | (1U << 31); /* FIRST | LAST | IC */
    }
    out->ctrl = ctrl;
    out->buf1_addr = (uint32_t)bus_addr;
    out->buf2_addr = 0U;
    return MB_OK;
}

bool mb_spacemit_emac_desc_hw_owned(const mb_spacemit_emac_desc_t *MB_NONNULL d) {
    return (d->status & (1U << 31)) != 0U;
}

uint16_t mb_spacemit_emac_desc_rx_len(const mb_spacemit_emac_desc_t *MB_NONNULL d) {
    return (uint16_t)((d->status >> 16) & 0x3fffU);
}

mb_errno_t mb_dwmac_desc_encode(uint64_t bus_addr, uint16_t len, bool is_tx, bool own_hw,
                                mb_dwmac_desc_t *MB_NONNULL out) {
    if (len == 0U || len > 0x3fffU) {
        return MB_EINVAL;
    }
    out->des0 = (uint32_t)(bus_addr & 0xffffffffULL);
    out->des1 = (uint32_t)(bus_addr >> 32);
    if (is_tx) {
        out->des2 = ((uint32_t)len & 0x3fffU) | (1U << 31); /* IOC */
        out->des3 = ((uint32_t)len & 0x7fffU) | (1U << 29) | (1U << 28) |
                    (own_hw ? (1U << 31) : 0U); /* FD | LD | OWN */
    } else {
        out->des2 = 0U;
        out->des3 = (1U << 24) | (1U << 30) | (own_hw ? (1U << 31) : 0U); /* BUF1V | IOC | OWN */
    }
    return MB_OK;
}

bool mb_dwmac_desc_hw_owned(const mb_dwmac_desc_t *MB_NONNULL d) {
    return (d->des3 & (1U << 31)) != 0U;
}

uint16_t mb_dwmac_desc_rx_len(const mb_dwmac_desc_t *MB_NONNULL d) {
    return (uint16_t)(d->des3 & 0x7fffU);
}

uint32_t mb_aplic_sourcecfg_word(enum mb_aplic_sm sm, bool delegate, uint16_t child_idx) {
    if (delegate) {
        return (1U << 10) | ((uint32_t)child_idx & 0x3ffU);
    }
    return (uint32_t)sm & 0x7U;
}
