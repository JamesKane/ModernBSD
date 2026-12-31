/* SPDX-License-Identifier: BSD-2-Clause */
/* Copyright (c) 2026, James R Kane */
/*
 * Layer 2 Pure C23 Non-IOMMU DMA Safety, RISC-V ISA Parsing, and SpacemiT
 * K1/K3 Register/Descriptor Helpers (docs/lld/devices-without-iommu.md).
 * Zero raw-boundary lines; zero heap; host-testable and fuzzable.
 */

#ifndef MB_LIB_DMA_SAFETY_H
#define MB_LIB_DMA_SAFETY_H

#include <mb/types.h>

/* ---------------- Per-Hart RISC-V ISA Feature Bitmask ---------------- */
constexpr uint64_t MB_ISA_RV_I = (1ULL << 0);
constexpr uint64_t MB_ISA_RV_M = (1ULL << 1);
constexpr uint64_t MB_ISA_RV_A = (1ULL << 2);
constexpr uint64_t MB_ISA_RV_F = (1ULL << 3);
constexpr uint64_t MB_ISA_RV_D = (1ULL << 4);
constexpr uint64_t MB_ISA_RV_C = (1ULL << 5);
constexpr uint64_t MB_ISA_RV_B = (1ULL << 6);         /* Zba/Zbb/Zbc/Zbs */
constexpr uint64_t MB_ISA_RV_V = (1ULL << 7);         /* RVV 1.0 Vector */
constexpr uint64_t MB_ISA_RV_H = (1ULL << 8);         /* Hypervisor */
constexpr uint64_t MB_ISA_RV_ZICBOM = (1ULL << 9);    /* Cache Block Management */
constexpr uint64_t MB_ISA_RV_SSTC = (1ULL << 10);     /* S-mode stimecmp timer */
constexpr uint64_t MB_ISA_RV_SVPBMT = (1ULL << 11);   /* Page-Based Memory Types */
constexpr uint64_t MB_ISA_RV_SVINVAL = (1ULL << 12);  /* Fine-grained TLB invl */
constexpr uint64_t MB_ISA_RV_AI_MATRIX = (1ULL << 13);/* SpacemiT IME / AI-matrix */
constexpr uint64_t MB_ISA_RV_ZICOND = (1ULL << 14);   /* Conditional zero ops */
constexpr uint64_t MB_ISA_RV_SVNAPOT = (1ULL << 15);  /* Naturally aligned POT */

/* ---------------- DMA Isolation & Non-Coherent Cache Policy ---------------- */
enum mb_dma_iso_mode : uint8_t {
    MB_DMA_ISO_IOMMU = 0,        /* Hardware IOMMU translation domain */
    MB_DMA_ISO_BOUNCE_RESET = 1, /* No IOMMU; proven bus/APMU reset required on teardown */
    MB_DMA_ISO_UNTRUSTED = 2,    /* No IOMMU & no proven reset; always quarantine on teardown */
};

enum mb_cache_op : uint8_t {
    MB_CACHE_OP_NONE = 0,
    MB_CACHE_OP_CLEAN = 1,
    MB_CACHE_OP_INVALIDATE = 2,
    MB_CACHE_OP_CLEAN_INVALIDATE = 3,
};

/* Mirrors enum mb_dma_dir in core/dma.h (0=TO_DEV, 1=FROM_DEV, 2=BIDIR). */
constexpr uint8_t MB_DMA_DIR_TO_DEV = 0U;
constexpr uint8_t MB_DMA_DIR_FROM_DEV = 1U;
constexpr uint8_t MB_DMA_DIR_BIDIR = 2U;

constexpr uint64_t MB_DMA_QUARANTINE_DEFAULT_MAX_FRAMES = 2048ULL; /* 8 MiB */

typedef struct {
    uint64_t bus_offset;
    uint64_t max_addr;
    uint32_t cache_line_bytes;
    enum mb_dma_iso_mode iso_mode;
    bool cache_coherent;
    bool has_iommu;
    bool force_bounce;
} mb_dma_policy_t;

typedef struct {
    uint64_t max_quarantined_frames;
    uint64_t quarantined_frames;
    uint64_t quarantine_events;
    uint64_t rejected_allocs;
    uint64_t bounce_allocs;
    uint64_t bounce_bytes;
    uint64_t cache_ops;
    bool ceiling_tripped;
} mb_dma_quarantine_state_t;

/* Resolve typed DMA policy from machine-graph / hardware properties. */
mb_dma_policy_t mb_dma_resolve_policy(bool has_iommu, bool cache_coherent, bool has_reset_iso,
                                      uint64_t bus_offset, uint64_t max_addr,
                                      uint32_t cache_line_bytes);

/* Determine exact cache maintenance op for pre-DMA or post-DMA sync. */
enum mb_cache_op mb_dma_plan_sync(const mb_dma_policy_t *MB_NONNULL policy, uint8_t dir,
                                  bool is_pre_dma);

/* Round transfer length up to cache_line_bytes boundary with overflow check (0 on error). */
size_t mb_dma_align_bounce_size(size_t len, uint32_t cache_line_bytes);

/* True iff [pa + bus_offset, pa + bus_offset + len - 1] fits without overflow <= max_addr. */
bool mb_dma_range_reachable(uint64_t pa, uint64_t bus_offset, size_t len, uint64_t max_addr);

/* Compute maximum allowable physical address for a given bus_offset and max_addr. */
uint64_t mb_dma_max_phys_addr(uint64_t bus_offset, uint64_t max_addr);

/* Quarantine state machine & ceiling enforcement. */
void mb_dma_quarantine_init(mb_dma_quarantine_state_t *MB_NONNULL st, uint64_t max_frames);
bool mb_dma_quarantine_can_alloc(mb_dma_quarantine_state_t *MB_NONNULL st,
                                 const mb_dma_policy_t *MB_NONNULL policy, uint64_t req_frames);
void mb_dma_quarantine_record(mb_dma_quarantine_state_t *MB_NONNULL st, uint64_t frames);
void mb_dma_quarantine_record_bounce(mb_dma_quarantine_state_t *MB_NONNULL st, size_t bytes);
void mb_dma_quarantine_record_cache_op(mb_dma_quarantine_state_t *MB_NONNULL st);

/* ---------------- Pure RISC-V FDT ISA Parsers ---------------- */

/* Parse a RISC-V ISA string (e.g. "rv64imafdcbv_zicbom_sstc_svpbmt") into MB_ISA_RV_* bits. */
uint64_t mb_riscv_parse_isa_str(const char *MB_NONNULL isa, size_t len);

/* Parse an FDT NUL-separated "riscv,isa-extensions" property into MB_ISA_RV_* bits. */
uint64_t mb_riscv_parse_ext_list(const uint8_t *MB_NULLABLE raw, size_t len);

/* ---------------- Pure SpacemiT K1/K3 Hardware Encoders ---------------- */

/* SpacemiT K1/K3 APMU clock/reset control word (FreeBSD sys/dev/clk/spacemit/k1_apmu.c). */
uint32_t mb_spacemit_apmu_clk_word(uint32_t cur, uint8_t div_val, uint8_t div_shift,
                                   uint8_t div_bits, uint8_t mux_val, uint8_t mux_shift,
                                   uint8_t mux_bits, uint8_t gate_bit, bool enable,
                                   uint8_t rst_bit, bool deassert_rst);

/* SpacemiT K1 EMAC DMA descriptor (16 bytes, 32-bit bus address). */
typedef struct {
    uint32_t status;
    uint32_t ctrl;
    uint32_t buf1_addr;
    uint32_t buf2_addr;
} mb_spacemit_emac_desc_t;

static_assert(sizeof(mb_spacemit_emac_desc_t) == 16U);

[[nodiscard]] mb_errno_t mb_spacemit_emac_desc_encode(uint64_t bus_addr, uint16_t len, bool is_tx,
                                                      bool own_hw, bool ring_end,
                                                      mb_spacemit_emac_desc_t *MB_NONNULL out);
bool mb_spacemit_emac_desc_hw_owned(const mb_spacemit_emac_desc_t *MB_NONNULL d);
uint16_t mb_spacemit_emac_desc_rx_len(const mb_spacemit_emac_desc_t *MB_NONNULL d);

/* SpacemiT K3 Synopsys DWMAC 5.40a normal descriptor (16 bytes, 64-bit bus address). */
typedef struct {
    uint32_t des0;
    uint32_t des1;
    uint32_t des2;
    uint32_t des3;
} mb_dwmac_desc_t;

static_assert(sizeof(mb_dwmac_desc_t) == 16U);

[[nodiscard]] mb_errno_t mb_dwmac_desc_encode(uint64_t bus_addr, uint16_t len, bool is_tx,
                                              bool own_hw, mb_dwmac_desc_t *MB_NONNULL out);
bool mb_dwmac_desc_hw_owned(const mb_dwmac_desc_t *MB_NONNULL d);
uint16_t mb_dwmac_desc_rx_len(const mb_dwmac_desc_t *MB_NONNULL d);

/* RISC-V AIA APLIC sourcecfg register value for delivery mode (detached/edge/level). */
enum mb_aplic_sm : uint8_t {
    MB_APLIC_SM_INACTIVE = 0,
    MB_APLIC_SM_DETACHED = 1,
    MB_APLIC_SM_EDGE_RISE = 4,
    MB_APLIC_SM_EDGE_FALL = 5,
    MB_APLIC_SM_LEVEL_HIGH = 6,
    MB_APLIC_SM_LEVEL_LOW = 7,
};

uint32_t mb_aplic_sourcecfg_word(enum mb_aplic_sm sm, bool delegate, uint16_t child_idx);

#endif /* MB_LIB_DMA_SAFETY_H */
