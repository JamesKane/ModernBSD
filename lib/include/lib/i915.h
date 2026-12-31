/* SPDX-License-Identifier: BSD-2-Clause */
/* Copyright (c) 2026, James R Kane */
/*
 * Layer 2 Pure Intel Gen 9.5 (UHD Graphics 630 / Coffee Lake & Kaby Lake)
 * Hardware Engine (docs/lld/i915.md).
 *
 * Zero raw-boundary lines, zero dynamic allocation, zero floating-point.
 * Sourced cleanly from AbyssBSD-v2's MIT/BSD-2-Clause i915 specification and
 * Intel's public PRMs / MIT i915_drm.h UAPI.
 */

#ifndef MB_LIB_I915_H
#define MB_LIB_I915_H

#include <mb/types.h>

/* ---------------- PCI & Hardware Constants ---------------- */

constexpr uint16_t MB_I915_VENDOR_INTEL = 0x8086U;
constexpr uint16_t MB_I915_DEV_CFL_S_GT2 = 0x3e91U;  /* OptiPlex 3060 UHD 630 */
constexpr uint16_t MB_I915_DEV_CFL_S_GT2B = 0x3e92U; /* Coffee Lake-S GT2 */
constexpr uint16_t MB_I915_DEV_CFL_S_GT2C = 0x3e98U; /* Coffee Lake-S GT2 (9th) */
constexpr uint16_t MB_I915_DEV_CFL_H_GT2 = 0x3e9bU;  /* Coffee Lake-H GT2 */
constexpr uint16_t MB_I915_DEV_KBL_S_GT2 = 0x5912U;  /* Kaby Lake-S GT2 HD 630 */

constexpr uint64_t MB_I915_PAGE = 4096ULL;
constexpr uint64_t MB_I915_BAR0_LEN = 0x1000000ULL; /* 16 MiB: 8 MiB regs + 8 MiB GGTT */
constexpr uint32_t MB_I915_GGTT_OFFSET = 0x800000U; /* Upper 8 MiB of BAR 0 */
constexpr uint64_t MB_I915_PPGTT_END = 1ULL << 48;  /* 48-bit per-context address space */
constexpr uint64_t MB_I915_LOW_END = (1ULL << 32) - MB_I915_PAGE;

constexpr uint32_t MB_I915_DDB_BLOCKS = 892U;
constexpr size_t MB_I915_WM_LEVELS = 8U;
constexpr size_t MB_I915_MAX_PIPES = 3U;
constexpr size_t MB_I915_MAX_PLANES = 4U;
constexpr size_t MB_I915_MAX_PORTS = 5U;
constexpr size_t MB_I915_OPREGION_LEN = 0x2000U;
constexpr size_t MB_I915_SOUND_ELD_WORDS = 21U;

/* i915 DRM driver ioctl numbers (DRM_COMMAND_BASE 0x40 + offset). */
constexpr uint8_t MB_I915_NR_GETPARAM = 0x46U;
constexpr uint8_t MB_I915_NR_BUSY = 0x57U;
constexpr uint8_t MB_I915_NR_THROTTLE = 0x58U;
constexpr uint8_t MB_I915_NR_CREATE = 0x5bU;
constexpr uint8_t MB_I915_NR_PREAD = 0x5cU;
constexpr uint8_t MB_I915_NR_PWRITE = 0x5dU;
constexpr uint8_t MB_I915_NR_MMAP = 0x5eU;
constexpr uint8_t MB_I915_NR_SET_DOMAIN = 0x5fU;
constexpr uint8_t MB_I915_NR_SW_FINISH = 0x60U;
constexpr uint8_t MB_I915_NR_SET_TILING = 0x61U;
constexpr uint8_t MB_I915_NR_GET_TILING = 0x62U;
constexpr uint8_t MB_I915_NR_GET_APERTURE = 0x63U;
constexpr uint8_t MB_I915_NR_MMAP_OFFSET = 0x64U;
constexpr uint8_t MB_I915_NR_PIPE_OF_CRTC = 0x65U;
constexpr uint8_t MB_I915_NR_MADVISE = 0x66U;
constexpr uint8_t MB_I915_NR_EXECBUFFER2 = 0x69U;
constexpr uint8_t MB_I915_NR_WAIT = 0x6cU;
constexpr uint8_t MB_I915_NR_CONTEXT_CREATE = 0x6dU;
constexpr uint8_t MB_I915_NR_CONTEXT_DESTROY = 0x6eU;
constexpr uint8_t MB_I915_NR_SET_CACHING = 0x6fU;
constexpr uint8_t MB_I915_NR_GET_CACHING = 0x70U;
constexpr uint8_t MB_I915_NR_REG_READ = 0x71U;
constexpr uint8_t MB_I915_NR_GET_RESET_STATS = 0x72U;
constexpr uint8_t MB_I915_NR_USERPTR = 0x73U;
constexpr uint8_t MB_I915_NR_CONTEXT_GETPARAM = 0x74U;
constexpr uint8_t MB_I915_NR_CONTEXT_SETPARAM = 0x75U;
constexpr uint8_t MB_I915_NR_PERF_OPEN = 0x76U;
constexpr uint8_t MB_I915_NR_QUERY = 0x79U;
constexpr uint8_t MB_I915_NR_VM_CREATE = 0x7aU;
constexpr uint8_t MB_I915_NR_VM_DESTROY = 0x7bU;
constexpr uint8_t MB_I915_NR_CREATE_EXT = 0x7cU;

/* Execbuffer2 flags (I915_EXEC_*). */
constexpr uint64_t MB_I915_EXEC_ENGINE_MASK = 0x3fULL;
constexpr uint64_t MB_I915_EXEC_SOL_RESET = 1ULL << 8;
constexpr uint64_t MB_I915_EXEC_SECURE = 1ULL << 9;
constexpr uint64_t MB_I915_EXEC_NO_RELOC = 1ULL << 11;
constexpr uint64_t MB_I915_EXEC_HANDLE_LUT = 1ULL << 12;
constexpr uint64_t MB_I915_EXEC_VIDEO_MASK = 3ULL << 13;
constexpr uint64_t MB_I915_EXEC_FENCE_IN = 1ULL << 16;
constexpr uint64_t MB_I915_EXEC_FENCE_OUT = 1ULL << 17;
constexpr uint64_t MB_I915_EXEC_BATCH_FIRST = 1ULL << 18;
constexpr uint64_t MB_I915_EXEC_FENCE_ARRAY = 1ULL << 19;
constexpr uint64_t MB_I915_EXEC_EXTENSIONS = 1ULL << 21;
constexpr uint64_t MB_I915_EXEC_REFUSED = (3ULL << 6) | (1ULL << 15) | (1ULL << 20) | (~0ULL << 22);

/* Exec object flags (EXEC_OBJECT_*). */
constexpr uint64_t MB_I915_OBJ_NEEDS_GLOBAL = 1ULL << 1;
constexpr uint64_t MB_I915_OBJ_WRITE = 1ULL << 2;
constexpr uint64_t MB_I915_OBJ_HIGH = 1ULL << 3;
constexpr uint64_t MB_I915_OBJ_PINNED = 1ULL << 4;
constexpr uint64_t MB_I915_OBJ_PAD = 1ULL << 5;
constexpr uint64_t MB_I915_OBJ_ASYNC = 1ULL << 6;
constexpr uint64_t MB_I915_OBJ_REFUSED = MB_I915_OBJ_NEEDS_GLOBAL | (~0ULL << 8);

/* Exec fence flags (I915_EXEC_FENCE_*). */
constexpr uint32_t MB_I915_FENCE_WAIT = 1U;
constexpr uint32_t MB_I915_FENCE_SIGNAL = 2U;

/* Context parameter IDs (I915_CONTEXT_PARAM_*). */
constexpr uint64_t MB_I915_CTX_PARAM_GTT_SIZE = 3ULL;
constexpr uint64_t MB_I915_CTX_PARAM_NO_ERR_CAP = 4ULL;
constexpr uint64_t MB_I915_CTX_PARAM_BANNABLE = 5ULL;
constexpr uint64_t MB_I915_CTX_PARAM_PRIORITY = 6ULL;
constexpr uint64_t MB_I915_CTX_PARAM_SSEU = 7ULL;
constexpr uint64_t MB_I915_CTX_PARAM_RECOVERABLE = 8ULL;
constexpr uint64_t MB_I915_CTX_PARAM_VM = 9ULL;
constexpr uint64_t MB_I915_CTX_PARAM_ENGINES = 0xaULL;
constexpr uint64_t MB_I915_CTX_PARAM_PERSISTENCE = 0xbULL;
constexpr uint64_t MB_I915_CTX_PARAM_PROTECTED = 0xdULL;

constexpr uint32_t MB_I915_CTX_FLAG_USE_EXT = 1U;
constexpr uint32_t MB_I915_CTX_FLAG_SINGLE_TL = 2U;

/* Key Gen 9.5 MMIO registers. */
constexpr uint32_t MB_I915_REG_RCS_TIMESTAMP = 0x2358U;
constexpr uint32_t MB_I915_REG_SKL_FUSE_STATUS = 0x42000U;
constexpr uint32_t MB_I915_REG_SKL_DFSM = 0x51000U;
constexpr uint32_t MB_I915_REG_CDCLK_CTL = 0x46000U;
constexpr uint32_t MB_I915_REG_LCPLL1_CTL = 0x46010U;
constexpr uint32_t MB_I915_REG_DPLL_CTRL1 = 0x6c058U;
constexpr uint32_t MB_I915_REG_SOUND_MONITORS = 0x650c0U;
constexpr uint32_t MB_I915_REG_SOUND_LINK_CLK = 0x650b4U;
constexpr uint32_t MB_I915_REG_FUSE_SSEU = 0x9120U;
constexpr uint32_t MB_I915_REG_EU_DISABLE0 = 0x9134U;
constexpr uint32_t MB_I915_REG_RESET_CTL = 0x941cU;
constexpr uint32_t MB_I915_REG_RC6_CONTROL = 0xa090U;
constexpr uint32_t MB_I915_REG_RC6_STATE = 0xa094U;
constexpr uint32_t MB_I915_REG_RC6_GATES = 0xa210U;
constexpr uint32_t MB_I915_REG_RC6_KEPT = 0x8504U;
constexpr uint32_t MB_I915_REG_RC6_SLEPT = 0x138108U;
constexpr uint32_t MB_I915_REG_RPS_REQUEST = 0xa008U;
constexpr uint32_t MB_I915_REG_RPS_STATUS = 0xa01cU;
constexpr uint32_t MB_I915_REG_RPS_LIMITS = 0x145998U;

/* MI / Blitter opcodes used in rings and simulator. */
constexpr uint32_t MB_I915_MI_NOOP = 0x00000000U;
constexpr uint32_t MB_I915_MI_USER_INTERRUPT = 0x02U << 23;
constexpr uint32_t MB_I915_MI_ARB_CHECK = 0x05U << 23;
constexpr uint32_t MB_I915_MI_ARB_OFF = 0x08U << 23;
constexpr uint32_t MB_I915_MI_ARB_ON = (0x08U << 23) | 1U;
constexpr uint32_t MB_I915_MI_BATCH_BUFFER_END = 0x0aU << 23;
constexpr uint32_t MB_I915_MI_STORE_DATA_IMM = (0x20U << 23) | 2U;
constexpr uint32_t MB_I915_MI_LOAD_REGISTER_IMM = 0x22U << 23;
constexpr uint32_t MB_I915_MI_FLUSH_DW = (0x26U << 23) | 2U;
constexpr uint32_t MB_I915_MI_COPY_MEM_MEM = (0x2eU << 23) | 3U;
constexpr uint32_t MB_I915_MI_BATCH_BUFFER_START = (0x31U << 23) | 1U;
constexpr uint32_t MB_I915_MI_BATCH_PPGTT = 1U << 8;

/* ---------------- Core Enums ---------------- */

enum mb_i915_chip : uint8_t {
    MB_I915_CHIP_CFL_S_GT2 = 0,
    MB_I915_CHIP_CFL_H_GT2 = 1,
    MB_I915_CHIP_KBL_S_GT2 = 2,
};

enum mb_i915_engine : uint8_t {
    MB_I915_ENG_RENDER = 0,  /* RCS0, class 0, base 0x02000 */
    MB_I915_ENG_COPY = 1,    /* BCS0, class 1, base 0x22000 */
    MB_I915_ENG_VIDEO = 2,   /* VCS0, class 2, base 0x12000 */
    MB_I915_ENG_ENHANCE = 3, /* VECS0, class 3, base 0x1a000 */
};

constexpr size_t MB_I915_ENGINE_COUNT = 4U;

enum mb_i915_port : uint8_t {
    MB_I915_PORT_A = 0,
    MB_I915_PORT_B = 1,
    MB_I915_PORT_C = 2,
    MB_I915_PORT_D = 3,
    MB_I915_PORT_E = 4,
};

enum mb_i915_dp_rate : uint8_t {
    MB_I915_DP_RBR = 0,  /* 1.62 Gbps */
    MB_I915_DP_HBR = 1,  /* 2.70 Gbps */
    MB_I915_DP_HBR2 = 2, /* 5.40 Gbps */
    MB_I915_DP_HBR3 = 3, /* 8.10 Gbps */
};

enum mb_i915_tiling : uint8_t {
    MB_I915_TILING_LINEAR = 0,
    MB_I915_TILING_X = 1,
    MB_I915_TILING_Y = 2,
    MB_I915_TILING_Y_CCS = 3,
};

enum mb_i915_check_res : uint8_t {
    MB_I915_CHECK_OK = 0,
    MB_I915_CHECK_BROKEN = 1,
    MB_I915_CHECK_FORBIDDEN = 2,
    MB_I915_CHECK_UNREADABLE = 3,
};

/* ---------------- PCI & Engine Helpers ---------------- */

[[nodiscard]] bool mb_i915_match_pci(uint16_t vendor_id, uint16_t device_id,
                                     enum mb_i915_chip *MB_NULLABLE out_chip);
const char *MB_NONNULL mb_i915_chip_name(enum mb_i915_chip chip);
uint32_t mb_i915_engine_mmio_base(enum mb_i915_engine eng);
const char *MB_NONNULL mb_i915_engine_name(enum mb_i915_engine eng);
uint16_t mb_i915_engine_class(enum mb_i915_engine eng);
size_t mb_i915_engine_lrc_pages(enum mb_i915_engine eng);
[[nodiscard]] bool mb_i915_engine_from_class(uint16_t cls, uint16_t instance,
                                             enum mb_i915_engine *MB_NONNULL out_eng);

/* ---------------- GGTT & Stolen-Memory Handover ---------------- */

typedef struct {
    uint32_t surface_offset;
    uint32_t pitch;
    uint32_t height;
} mb_i915_fw_plane_t;

typedef struct {
    uint32_t keep_start;
    uint32_t keep_end;
    uint64_t scratch_pa;
} mb_i915_ggtt_handover_t;

enum mb_i915_ggtt_target : uint8_t {
    MB_I915_GGTT_INVALID = 0,
    MB_I915_GGTT_RANGE = 1,
    MB_I915_GGTT_PAGE = 2,
};

typedef struct {
    uint32_t first;
    uint32_t count;
    enum mb_i915_ggtt_target target;
    uint64_t base_pa;
} mb_i915_ggtt_run_t;

uint32_t mb_i915_ggtt_entries(uint16_t gmch_ctrl);
uint64_t mb_i915_ggtt_stolen_bytes(uint16_t gmch_ctrl);
[[nodiscard]] bool mb_i915_ggtt_entry(uint64_t pa, uint64_t *MB_NONNULL out_pte);
[[nodiscard]] mb_errno_t mb_i915_ggtt_handover(const mb_i915_fw_plane_t *MB_NULLABLE planes,
                                               size_t plane_count, uint64_t stolen_start,
                                               uint64_t stolen_end,
                                               bool (*MB_NONNULL read_pte)(void *MB_NULLABLE ctx,
                                                                           uint32_t idx,
                                                                           uint64_t *MB_NONNULL out),
                                               void *MB_NULLABLE ctx,
                                               mb_i915_ggtt_handover_t *MB_NONNULL out);
size_t mb_i915_ggtt_runs(const uint64_t *MB_NONNULL entries, size_t count,
                         mb_i915_ggtt_run_t *MB_NONNULL out_runs, size_t max_runs,
                         bool *MB_NULLABLE out_all);

/* ---------------- 4-Level 48-Bit Per-Context PPGTT ---------------- */

constexpr uint64_t MB_I915_PTE_PRESENT = 1ULL << 0;
constexpr uint64_t MB_I915_PTE_WRITABLE = 1ULL << 1;
constexpr uint64_t MB_I915_PTE_UNCACHED = (1ULL << 3) | (1ULL << 4);
constexpr uint64_t MB_I915_PTE_CACHED = 1ULL << 7;
constexpr uint64_t MB_I915_PTE_TABLE = MB_I915_PTE_PRESENT | MB_I915_PTE_WRITABLE;
constexpr uint64_t MB_I915_PTE_ADDR_MASK = 0x0000007ffffff000ULL;

typedef struct {
    void *MB_NULLABLE ctx;
    mb_errno_t (*MB_NONNULL alloc_table)(void *MB_NULLABLE ctx, uint64_t *MB_NONNULL out_pa);
    uint64_t (*MB_NONNULL read_entry)(void *MB_NULLABLE ctx, uint64_t table_pa, uint32_t idx);
    void (*MB_NONNULL write_entry)(void *MB_NULLABLE ctx, uint64_t table_pa, uint32_t idx,
                                   uint64_t val);
} mb_i915_tbl_ops_t;

typedef struct {
    uint64_t level_pte[4]; /* [0]=leaf zeroes RO, [1..3]=shared nowhere PD/PDP/PML4 */
    uint64_t zeroes_pa;
} mb_i915_nowhere_t;

typedef struct {
    bool writable;
    bool cached;
} mb_i915_ppgtt_access_t;

uint64_t mb_i915_ppgtt_page_pte(uint64_t pa, mb_i915_ppgtt_access_t acc);
[[nodiscard]] mb_errno_t mb_i915_ppgtt_init_nowhere(const mb_i915_tbl_ops_t *MB_NONNULL ops,
                                                    uint64_t zeroes_pa,
                                                    mb_i915_nowhere_t *MB_NONNULL out);
[[nodiscard]] mb_errno_t mb_i915_ppgtt_create(const mb_i915_tbl_ops_t *MB_NONNULL ops,
                                              const mb_i915_nowhere_t *MB_NONNULL nowhere,
                                              uint64_t *MB_NONNULL out_root_pa);
[[nodiscard]] mb_errno_t mb_i915_ppgtt_map(const mb_i915_tbl_ops_t *MB_NONNULL ops,
                                           const mb_i915_nowhere_t *MB_NONNULL nowhere,
                                           uint64_t root_pa, uint64_t va,
                                           const uint64_t *MB_NONNULL pas, size_t page_count,
                                           mb_i915_ppgtt_access_t acc);
void mb_i915_ppgtt_unmap(const mb_i915_tbl_ops_t *MB_NONNULL ops,
                         const mb_i915_nowhere_t *MB_NONNULL nowhere, uint64_t root_pa,
                         uint64_t va, size_t page_count);
uint64_t mb_i915_ppgtt_walk(const mb_i915_tbl_ops_t *MB_NONNULL ops, uint64_t root_pa, uint64_t va);
uint64_t mb_i915_canonical_va(uint64_t va);
[[nodiscard]] bool mb_i915_plain_va(uint64_t canonical_va, uint64_t *MB_NONNULL out_va);

/* ---------------- OpRegion & Video BIOS Table (VBT) ---------------- */

typedef struct {
    enum mb_i915_port port;
    bool hdmi;
    bool display_port;
    bool internal;
    bool has_ddc;
    uint8_t ddc_pin;
    bool has_aux;
    enum mb_i915_port aux_port;
    bool has_hdmi_level;
    uint8_t hdmi_level;
    bool has_hdmi_boost;
    uint8_t hdmi_boost;
    bool has_dp_boost;
    uint8_t dp_boost;
    enum mb_i915_dp_rate dp_rate;
} mb_i915_vbt_output_t;

typedef struct {
    uint16_t version;
    size_t output_count;
    mb_i915_vbt_output_t outputs[MB_I915_MAX_PORTS];
} mb_i915_vbt_t;

[[nodiscard]] mb_errno_t mb_i915_vbt_parse(const uint8_t *MB_NONNULL buf, size_t len,
                                           mb_i915_vbt_t *MB_NONNULL out);
[[nodiscard]] mb_errno_t mb_i915_vbt_from_opregion(const uint8_t *MB_NONNULL region, size_t len,
                                                   mb_i915_vbt_t *MB_NONNULL out);
size_t mb_i915_vbt_build_optiplex(uint8_t *MB_NONNULL out_opregion, size_t cap);

/* ---------------- Display Clocks (CDCLK), HDMI WRPLL & Watermarks ---------------- */

typedef struct {
    uint32_t cfgcr1;
    uint32_t cfgcr2;
} mb_i915_wrpll_t;

uint32_t mb_i915_cdclk_most(bool fast_pll_8640, uint32_t skl_dfsm);
uint32_t mb_i915_cdclk_enough(bool fast_pll_8640, uint32_t pixel_khz);
[[nodiscard]] bool mb_i915_cdclk_ctl_encode(bool fast_pll_8640, uint32_t khz,
                                            uint32_t *MB_NONNULL out_sel_dec);
[[nodiscard]] bool mb_i915_wrpll_hdmi(uint32_t pixel_khz, mb_i915_wrpll_t *MB_NONNULL out);
uint64_t mb_i915_wrpll_freq_hz(mb_i915_wrpll_t d);

typedef struct {
    bool active;
    uint32_t width;
    uint32_t height;
    uint32_t bytes_per_pixel;
    enum mb_i915_tiling tiling;
} mb_i915_wm_load_t;

typedef struct {
    uint32_t pixel_khz;
    uint32_t htotal;
    uint32_t vblank;
} mb_i915_wm_timing_t;

typedef struct {
    bool enabled;
    uint32_t blocks;
    uint32_t lines;
} mb_i915_wm_level_t;

typedef struct {
    uint32_t start;
    uint32_t end;
    mb_i915_wm_level_t levels[MB_I915_WM_LEVELS];
} mb_i915_wm_share_t;

typedef struct {
    mb_i915_wm_share_t planes[MB_I915_MAX_PLANES];
    size_t plane_count;
    mb_i915_wm_share_t cursor;
    bool memory_clock_may_change;
} mb_i915_wm_result_t;

[[nodiscard]] bool mb_i915_large_dimms(uint32_t ch0, uint32_t ch1);
void mb_i915_ddb_split(const uint32_t *MB_NONNULL pipe_widths, size_t pipe_count,
                       uint32_t *MB_NONNULL out_starts, uint32_t *MB_NONNULL out_ends);
[[nodiscard]] bool mb_i915_wm_share(uint32_t part_start, uint32_t part_end, bool alone,
                                    const mb_i915_wm_timing_t *MB_NONNULL timing,
                                    const uint32_t *MB_NONNULL latency_us,
                                    const mb_i915_wm_load_t *MB_NONNULL planes, size_t plane_count,
                                    const mb_i915_wm_load_t *MB_NULLABLE cursor,
                                    mb_i915_wm_result_t *MB_NONNULL out);
uint32_t mb_i915_wm_level_reg(mb_i915_wm_level_t lv);
uint32_t mb_i915_wm_share_reg(const mb_i915_wm_share_t *MB_NONNULL sh);

/* ---------------- HDMI / DP HDA Audio Bridge ---------------- */

typedef struct {
    uint32_t words[MB_I915_SOUND_ELD_WORDS];
} mb_i915_sound_eld_t;

[[nodiscard]] bool mb_i915_sound_pack_eld(const uint8_t *MB_NONNULL data, size_t len,
                                          mb_i915_sound_eld_t *MB_NONNULL out);
uint32_t mb_i915_sound_clock_reg(bool is_dp, uint32_t hdmi_pixel_khz);

/* ---------------- Copy-Engine (BCS) Command Checker ---------------- */

typedef struct {
    size_t word_count;
    bool has_back_jump;
    size_t jump_addr_word;
    size_t jump_target_word;
} mb_i915_bcs_checked_t;

[[nodiscard]] bool mb_i915_bcs_reg_allowed(uint32_t reg_off);
[[nodiscard]] enum mb_i915_check_res mb_i915_bcs_check(const uint32_t *MB_NONNULL src_words,
                                                       size_t src_count, uint64_t batch_va,
                                                       uint32_t *MB_NONNULL dst_words,
                                                       size_t dst_cap,
                                                       mb_i915_bcs_checked_t *MB_NONNULL out);
void mb_i915_bcs_settle(uint32_t *MB_NONNULL words, const mb_i915_bcs_checked_t *MB_NONNULL chk,
                        uint64_t shadow_va);

/* ---------------- Workarounds, SSEU Topology & i915 Query Codecs ---------------- */

typedef struct {
    uint32_t slices;
    uint32_t subslices;
    uint8_t units[3][4];
} mb_i915_shape_t;

typedef struct {
    uint32_t reg;
    uint32_t clear_mask;
    uint32_t set_mask;
} mb_i915_wa_fix_t;

[[nodiscard]] bool mb_i915_shape_decode(uint32_t fuse_9120, const uint32_t *MB_NONNULL eu_disable,
                                        mb_i915_shape_t *MB_NONNULL out);
uint32_t mb_i915_shape_eu_count(const mb_i915_shape_t *MB_NONNULL shape);
uint32_t mb_i915_shape_power_rpcs(const mb_i915_shape_t *MB_NONNULL shape);
size_t mb_i915_wa_chip_list(const mb_i915_shape_t *MB_NONNULL shape,
                            mb_i915_wa_fix_t *MB_NONNULL out, size_t cap);
size_t mb_i915_wa_display_list(mb_i915_wa_fix_t *MB_NONNULL out, size_t cap);
size_t mb_i915_wa_render_list(mb_i915_wa_fix_t *MB_NONNULL out, size_t cap);
size_t mb_i915_wa_context_lri(uint32_t *MB_NONNULL out_words, size_t cap);
size_t mb_i915_query_encode_topology(const mb_i915_shape_t *MB_NONNULL shape,
                                     uint8_t *MB_NONNULL out, size_t cap);
size_t mb_i915_query_encode_engines(uint8_t *MB_NONNULL out, size_t cap);
size_t mb_i915_query_encode_regions(uint64_t sysmem_bytes, uint8_t *MB_NONNULL out, size_t cap);

/* ---------------- LRC Context Image & Execlist 2-Slot Priority Queue ---------------- */

constexpr size_t MB_I915_LRC_STATE_WORDS = 1024U;
constexpr size_t MB_I915_QUEUE_MAX_SLOTS = 32U;
constexpr uint32_t MB_I915_CSB_WAS_IDLE = 1U << 0;
constexpr uint32_t MB_I915_CSB_PREEMPTED = 1U << 1;

typedef struct {
    uint32_t ring_ggtt;
    uint32_t ring_bytes;
    uint64_t ppgtt_root;
    bool has_indirect;
    uint32_t indirect_ggtt;
    uint32_t indirect_bytes;
    uint32_t rpcs_power;
} mb_i915_lrc_start_t;

void mb_i915_lrc_prepare(uint32_t *MB_NONNULL image_words, size_t total_words,
                         enum mb_i915_engine eng, const mb_i915_lrc_start_t *MB_NONNULL start,
                         bool blank);
void mb_i915_lrc_rewind(uint32_t *MB_NONNULL image_words, uint32_t head);
void mb_i915_lrc_set_tail(uint32_t *MB_NONNULL image_words, uint32_t tail);
uint64_t mb_i915_lrc_descriptor(uint32_t image_ggtt, uint32_t ctx_id, bool reload);

typedef struct {
    bool used;
    uint32_t ctx_id;
    int32_t priority;
    bool has_filled;
    uint32_t filled_seqno;
    uint32_t filled_end;
    uint32_t filled_spare;
    bool has_told;
    uint32_t told_tail;
    uint32_t stored_seqno;
    uint64_t turn;
    bool barred;
    bool has_raised;
    uint32_t raised_seqno;
    int32_t raised_prio;
} mb_i915_qslot_t;

typedef struct {
    mb_i915_qslot_t slots[MB_I915_QUEUE_MAX_SLOTS];
    bool has_running[2];
    uint32_t running[2];
    bool has_given;
    bool given_present[2];
    uint32_t given[2];
    uint64_t clock;
} mb_i915_queue_t;

typedef struct {
    bool present;
    uint32_t slot;
    uint32_t tail;
    bool reload;
} mb_i915_told_t;

[[nodiscard]] bool mb_i915_seqno_done(uint32_t stored, uint32_t target);
void mb_i915_queue_init(mb_i915_queue_t *MB_NONNULL q);
[[nodiscard]] mb_errno_t mb_i915_queue_add(mb_i915_queue_t *MB_NONNULL q, uint32_t ctx_id,
                                           int32_t priority, uint32_t *MB_NONNULL out_slot);
[[nodiscard]] bool mb_i915_queue_remove(mb_i915_queue_t *MB_NONNULL q, uint32_t slot);
void mb_i915_queue_fill(mb_i915_queue_t *MB_NONNULL q, uint32_t slot, uint32_t seqno,
                        uint32_t end_off, uint32_t spare_off);
void mb_i915_queue_store_progress(mb_i915_queue_t *MB_NONNULL q, uint32_t slot, uint32_t seqno);
void mb_i915_queue_set_priority(mb_i915_queue_t *MB_NONNULL q, uint32_t slot, int32_t priority);
[[nodiscard]] bool mb_i915_queue_raise(mb_i915_queue_t *MB_NONNULL q, uint32_t slot, uint32_t seqno,
                                       int32_t priority);
void mb_i915_queue_bar(mb_i915_queue_t *MB_NONNULL q, uint32_t slot);
[[nodiscard]] bool mb_i915_queue_next_list(mb_i915_queue_t *MB_NONNULL q,
                                           mb_i915_told_t *MB_NONNULL out_list);
[[nodiscard]] mb_errno_t mb_i915_queue_event(mb_i915_queue_t *MB_NONNULL q, uint32_t csb_status);
[[nodiscard]] bool mb_i915_queue_turn_over(mb_i915_queue_t *MB_NONNULL q);
[[nodiscard]] bool mb_i915_queue_is_idle(const mb_i915_queue_t *MB_NONNULL q);
void mb_i915_queue_reset_running(mb_i915_queue_t *MB_NONNULL q);

/* ---------------- RPS Frequency Governor & Manual RC6 Sleep ---------------- */

typedef struct {
    uint8_t slowest;   /* 21 = 350 MHz on CFL-S GT2 */
    uint8_t efficient; /* 21 = 350 MHz */
    uint8_t sure;      /* 21 = 350 MHz */
    uint8_t fastest;   /* 66 = 1100 MHz */
} mb_i915_rps_limits_t;

typedef struct {
    mb_i915_rps_limits_t limits;
    uint8_t speed;
    int16_t step;
    bool awake;
    uint64_t at_ns;
    uint64_t busy_ns[MB_I915_ENGINE_COUNT];
    uint64_t every_ms;
} mb_i915_rps_t;

uint32_t mb_i915_rps_mhz(uint8_t speed);
void mb_i915_rps_init(mb_i915_rps_t *MB_NONNULL g, mb_i915_rps_limits_t limits);
uint8_t mb_i915_rps_asked(const mb_i915_rps_t *MB_NONNULL g);
[[nodiscard]] bool mb_i915_rps_look(mb_i915_rps_t *MB_NONNULL g, uint64_t now_ns,
                                    const uint64_t *MB_NONNULL busy_ns, bool works,
                                    bool hurry, uint8_t *MB_NONNULL out_speed);

typedef struct {
    bool enabled;
    bool sleeping;
    bool spoilt;
    uint32_t kept_reg;
    uint32_t sleep_entries;
    uint32_t wake_exits;
    uint64_t slept_us;
} mb_i915_rc6_t;

[[nodiscard]] bool mb_i915_rc6_is_spoilt(uint32_t kept_reg);
uint64_t mb_i915_rc6_micros(uint32_t before, uint32_t now);
void mb_i915_rc6_init(mb_i915_rc6_t *MB_NONNULL rc6, uint32_t kept_reg);
[[nodiscard]] bool mb_i915_rc6_enter(mb_i915_rc6_t *MB_NONNULL rc6, bool all_engines_idle);
void mb_i915_rc6_exit(mb_i915_rc6_t *MB_NONNULL rc6, uint64_t elapsed_us);

/* ---------------- Register-Faithful Gen 9.5 Hardware Simulator ---------------- */

constexpr size_t MB_I915_SIM_MAX_TABLES = 256U;
constexpr size_t MB_I915_SIM_MEM_PAGES = 256U;
constexpr uint64_t MB_I915_SIM_TBL_BASE = 0x40000000ULL;
constexpr uint64_t MB_I915_SIM_MEM_BASE = 0x80000000ULL;

typedef struct {
    uint64_t entries[512];
} mb_i915_sim_table_t;

typedef struct {
    enum mb_i915_chip chip;
    uint16_t device_id;
    uint8_t revision;
    uint16_t gmch_ctrl;
    uint32_t stolen_base;
    mb_i915_shape_t shape;
    mb_i915_vbt_t vbt;
    mb_i915_rps_t rps;
    mb_i915_rc6_t rc6;
    mb_i915_nowhere_t nowhere;

    /* Page tables & simulated DMA backing RAM. */
    mb_i915_sim_table_t tables[MB_I915_SIM_MAX_TABLES];
    size_t table_used;
    uint8_t mem[MB_I915_SIM_MEM_PAGES * MB_I915_PAGE];

    /* Display & audio telemetry. */
    uint32_t cdclk_khz;
    uint32_t pipe_frames[MB_I915_MAX_PIPES];
    uint32_t pipe_crc[MB_I915_MAX_PIPES][5];
    uint32_t sound_monitors;
    uint32_t sound_clock[MB_I915_MAX_PIPES];
    mb_i915_sound_eld_t sound_eld[MB_I915_MAX_PIPES];

    /* Engine counters & reset state. */
    uint64_t timestamp_ticks;
    uint64_t irq_count;
    uint32_t engine_jobs[MB_I915_ENGINE_COUNT];
    uint32_t engine_resets[MB_I915_ENGINE_COUNT];
    uint32_t total_resets;
    uint32_t gpu_resets;
    uint32_t consecutive_empty_resets;
    bool wedged;
    uint32_t wa_failures;
    uint32_t bcs_gprs[32]; /* 0x22600..0x2267c */
    uint32_t scratch_regs[16];
} mb_i915_sim_t;

void mb_i915_sim_init(mb_i915_sim_t *MB_NONNULL sim, enum mb_i915_chip chip);
void mb_i915_sim_tbl_ops(mb_i915_sim_t *MB_NONNULL sim, mb_i915_tbl_ops_t *MB_NONNULL out);
[[nodiscard]] bool mb_i915_sim_read_va(const mb_i915_sim_t *MB_NONNULL sim, uint64_t root_pa,
                                       uint64_t va, uint32_t *MB_NONNULL out_val);
[[nodiscard]] bool mb_i915_sim_write_va(mb_i915_sim_t *MB_NONNULL sim, uint64_t root_pa,
                                        uint64_t va, uint32_t val);
[[nodiscard]] mb_errno_t mb_i915_sim_exec_batch(mb_i915_sim_t *MB_NONNULL sim,
                                                enum mb_i915_engine eng, uint64_t root_pa,
                                                uint64_t batch_va, size_t max_words,
                                                bool *MB_NONNULL out_hung);
void mb_i915_sim_engine_reset(mb_i915_sim_t *MB_NONNULL sim, enum mb_i915_engine eng);
void mb_i915_sim_gpu_reset(mb_i915_sim_t *MB_NONNULL sim);
uint32_t mb_i915_sim_compute_crc(const uint8_t *MB_NONNULL data, size_t len);

#endif /* MB_LIB_I915_H */
