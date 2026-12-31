/* SPDX-License-Identifier: BSD-2-Clause */
/* Copyright (c) 2026, James R Kane */
/*
 * Layer 2 Pure C23 Qualcomm Adreno 690 (SC8280XP) GPU & MDSS v8.1 Display
 * Engine (docs/lld/adreno.md, Track G6).
 *
 * Clean-room implementation from ../chinese-wall/specs/adreno-a690 and
 * ../chinese-wall/specs/qcom-mdss-dpu. Zero raw-boundary lines, zero heap,
 * zero floating-point, host ASan/UBSan + libFuzzer testable.
 */

#ifndef MB_LIB_ADRENO_H
#define MB_LIB_ADRENO_H

#include <mb/types.h>

/* ---------------- Adreno 690 Hardware Identity & Base Addresses ---------------- */

constexpr uint32_t MB_ADRENO_A690_CHIP_ID = 0x06090000U;
constexpr uint32_t MB_ADRENO_A690_CHIP_ID_REV1 = 0x06090001U;
constexpr uint64_t MB_ADRENO_A690_PARAM_CHIP_ID = 0x0000ffff06090000ULL;
constexpr uint64_t MB_ADRENO_A690_GMEM_SIZE = 0x00400000ULL; /* 4 MiB */
constexpr uint64_t MB_ADRENO_A690_GMEM_BASE = 0x00000000ULL;
constexpr uint64_t MB_ADRENO_A690_UCHE_TRAP_BASE = 0x00001ffffffff000ULL;
constexpr uint64_t MB_ADRENO_A690_VA_START = 0x0000000100000000ULL;     /* 4 GiB */
constexpr uint64_t MB_ADRENO_A690_VA_SIZE = 0x0000ffff00000000ULL;      /* 256 TiB - 4 GiB */
constexpr uint32_t MB_ADRENO_A690_HBB = 16U;
constexpr uint32_t MB_ADRENO_A690_UBWC_SWIZZLE = 0x6U;
constexpr uint32_t MB_ADRENO_A690_MACROTILE = 1U;
constexpr uint32_t MB_ADRENO_A690_MAX_FREQ_HZ = 690000000U;
constexpr uint32_t MB_ADRENO_XO_FREQ_HZ = 19200000U;

/* SC8280XP Physical Bases */
constexpr uint64_t MB_ADRENO_PHYS_GFX3D = 0x03d00000ULL;
constexpr uint64_t MB_ADRENO_SIZE_GFX3D = 0x00060000ULL;
constexpr uint64_t MB_ADRENO_PHYS_GMU_WIN = 0x03d60000ULL;
constexpr uint64_t MB_ADRENO_SIZE_GMU_WIN = 0x00040000ULL;
constexpr uint64_t MB_ADRENO_PHYS_GMU = 0x03d6a000ULL;
constexpr uint64_t MB_ADRENO_PHYS_RSCC_ALIAS = 0x03d8c000ULL;
constexpr uint64_t MB_ADRENO_PHYS_GPUCC = 0x03d90000ULL;
constexpr uint64_t MB_ADRENO_SIZE_GPUCC = 0x00009000ULL;
constexpr uint64_t MB_ADRENO_PHYS_SMMU = 0x03da0000ULL;
constexpr uint64_t MB_ADRENO_PHYS_ZAP_CARVEOUT = 0x8bf00000ULL;
constexpr uint32_t MB_ADRENO_ZAP_PAS_ID = 13U;

/* SC8280XP GICv3 GSIVs */
constexpr uint32_t MB_ADRENO_GSIV_RBBM = 332U;
constexpr uint32_t MB_ADRENO_GSIV_GMU_HFI = 336U;
constexpr uint32_t MB_ADRENO_GSIV_GMU_AO = 337U;

/* GPUCC GDSC & Clock Offsets (from 0x03d90000) */
constexpr uint32_t MB_GPUCC_GX_GDSCR = 0x100cU;
constexpr uint32_t MB_GPUCC_CX_GDSCR = 0x106cU;
constexpr uint32_t MB_GPUCC_AHB_CBCR = 0x1078U;
constexpr uint32_t MB_GPUCC_CX_GMU_CBCR = 0x1098U;
constexpr uint32_t MB_GPUCC_CXO_CBCR = 0x109cU;
constexpr uint32_t MB_GPUCC_HUB_CX_INT_CBCR = 0x1204U;
constexpr uint32_t MB_GPUCC_SMMU_VOTE_CBCR = 0x5000U;
constexpr uint32_t MB_GDSC_SW_COLLAPSE = 1U << 0;
constexpr uint32_t MB_GDSC_RETAIN_FF = 1U << 11;
constexpr uint32_t MB_GDSC_PWR_ON = 1U << 31;

/* GMU ITCM/DTCM & IOVA Map */
constexpr uint32_t MB_GMU_ITCM_BASE = 0x00000000U;
constexpr uint32_t MB_GMU_ITCM_SIZE = 0x00004000U; /* 16 KiB */
constexpr uint32_t MB_GMU_DTCM_BASE = 0x10004000U;
constexpr uint32_t MB_GMU_DTCM_SIZE = 0x00004000U; /* 16 KiB */
constexpr uint32_t MB_GMU_IOVA_ICACHE = 0x00004000U;
constexpr uint32_t MB_GMU_SIZE_ICACHE = 0x00ffc000U;
constexpr uint32_t MB_GMU_IOVA_DUMMY = 0x60000000U;
constexpr uint32_t MB_GMU_SIZE_DUMMY = 0x00004000U;
constexpr uint32_t MB_GMU_IOVA_DEBUG = 0x60400000U;
constexpr uint32_t MB_GMU_SIZE_DEBUG = 0x00007000U;
constexpr uint32_t MB_GMU_IOVA_LOG = 0x60010000U;
constexpr uint32_t MB_GMU_IOVA_HFI = 0x60020000U;

/* GMU HFI v2 Constants */
constexpr uint32_t MB_HFI_PAD_MAGIC = 0xfafafafaU;
constexpr size_t MB_HFI_RING_DWORDS = 1024U;
constexpr uint8_t MB_HFI_MSG_BW_TABLE = 3U;
constexpr uint8_t MB_HFI_MSG_PERF_TABLE = 4U;
constexpr uint8_t MB_HFI_MSG_START = 10U;
constexpr uint8_t MB_HFI_MSG_FEATURE_CTRL = 11U;
constexpr uint8_t MB_HFI_MSG_CORE_FW_START = 14U;
constexpr uint8_t MB_HFI_MSG_GX_BW_PERF_VOTE = 30U;
constexpr uint8_t MB_HFI_MSG_PREPARE_SLUMBER = 33U;
constexpr uint8_t MB_HFI_F2H_MSG_ERROR = 100U;
constexpr uint8_t MB_HFI_F2H_MSG_ACK = 126U;
constexpr uint32_t MB_HFI_FEATURE_IFPC = 9U;
constexpr uint32_t MB_HFI_IFPC_HYST = 0x1680U;

/* CP PM4 Opcodes & Ring Constants */
constexpr size_t MB_ADRENO_NR_RINGS = 4U;
constexpr uint32_t MB_ADRENO_PRIORITIES = 12U; /* 4 rings * 3 prio levels */
constexpr uint32_t MB_ADRENO_RB_DWORDS = 8192U; /* 32 KiB */
constexpr uint32_t MB_ADRENO_CP_RB_CNTL_VAL = 0x0000020cU;
constexpr uint32_t MB_ADRENO_PREEMPT_MAGIC = 0xae399d6eU;
constexpr uint32_t MB_ADRENO_SMMU_INFO_MAGIC = 0x241350d5U;
constexpr uint32_t MB_ADRENO_SMMU_ASID_SENTINEL = 0xdecafbadU;
constexpr uint32_t MB_ADRENO_PREEMPT_CNTL_VAL = 0x00000341U;
constexpr uint32_t MB_ADRENO_CP_PROTECT_CNTL_VAL = 0x0000000bU;
constexpr uint32_t MB_ADRENO_PKT7_SET_SECURE_MODE_HDR = 0x70668001U;

constexpr uint8_t MB_PM4_CP_NOP = 0x10U;
constexpr uint8_t MB_PM4_CP_WAIT_MEM_WRITES = 0x12U;
constexpr uint8_t MB_PM4_CP_WAIT_FOR_ME = 0x13U;
constexpr uint8_t MB_PM4_CP_WAIT_FOR_IDLE = 0x26U;
constexpr uint8_t MB_PM4_CP_MEM_WRITE = 0x3dU;
constexpr uint8_t MB_PM4_CP_INDIRECT_BUFFER = 0x3fU;
constexpr uint8_t MB_PM4_CP_EVENT_WRITE = 0x46U;
constexpr uint8_t MB_PM4_CP_ME_INIT = 0x48U;
constexpr uint8_t MB_PM4_CP_SMMU_TABLE_UPDATE = 0x53U;
constexpr uint8_t MB_PM4_CP_SET_AMBLE = 0x55U;
constexpr uint8_t MB_PM4_CP_SET_PSEUDO_REG = 0x56U;
constexpr uint8_t MB_PM4_CP_SET_PROTECTED_MODE = 0x5fU;
constexpr uint8_t MB_PM4_CP_SET_MARKER = 0x65U;
constexpr uint8_t MB_PM4_CP_SET_SECURE_MODE = 0x66U;
constexpr uint8_t MB_PM4_CP_CONTEXT_SWITCH_YIELD = 0x6bU;

/* MDSS v8.1 / DPU1 / DP / DISP_CC / QMP V5 Constants */
constexpr uint64_t MB_MDSS0_PHYS_BASE = 0x0ae00000ULL;
constexpr uint64_t MB_MDSS0_DISP_CC_BASE = 0x0af00000ULL;
constexpr uint64_t MB_MDSS0_UEFI_FB_PA = 0xc6200000ULL;
constexpr uint32_t MB_MDSS_HW_VER_8_1 = 0x80010000U;
constexpr uint32_t MB_MDSS_UBWC_DEC_4_0 = 0x40000300U;
constexpr uint32_t MB_MDSS_Q8B_UEFI_UBWC_STATIC = 0x0000001eU;
constexpr uint32_t MB_MDSS_DPU_MAX_MIXER_W = 2560U;
constexpr uint32_t MB_MDSS_SSPP_MAX_ADDR_BITS = 32U;
constexpr uint32_t MB_MDSS_GSIV_MDSS0 = 115U;
constexpr uint32_t MB_MDSS_SMMU_SID_MDSS0 = 0x0800U;

/* ---------------- DRM/MSM v1.13.0 UAPI Constants & Wire Structs ---------------- */

constexpr uint32_t MB_MSM_PIPE_3D0 = 0x00000010U;

/* DRM command offsets relative to DRM_COMMAND_BASE (0x40) */
constexpr uint8_t MB_DRM_NR_MSM_GET_PARAM = 0x40U;
constexpr uint8_t MB_DRM_NR_MSM_SET_PARAM = 0x41U;
constexpr uint8_t MB_DRM_NR_MSM_GEM_NEW = 0x42U;
constexpr uint8_t MB_DRM_NR_MSM_GEM_INFO = 0x43U;
constexpr uint8_t MB_DRM_NR_MSM_GEM_CPU_PREP = 0x44U;
constexpr uint8_t MB_DRM_NR_MSM_GEM_CPU_FINI = 0x45U;
constexpr uint8_t MB_DRM_NR_MSM_GEM_SUBMIT = 0x46U;
constexpr uint8_t MB_DRM_NR_MSM_WAIT_FENCE = 0x47U;
constexpr uint8_t MB_DRM_NR_MSM_GEM_MADVISE = 0x48U;
constexpr uint8_t MB_DRM_NR_MSM_SUBMITQUEUE_NEW = 0x4aU;
constexpr uint8_t MB_DRM_NR_MSM_SUBMITQUEUE_CLOSE = 0x4bU;
constexpr uint8_t MB_DRM_NR_MSM_SUBMITQUEUE_QUERY = 0x4cU;
constexpr uint8_t MB_DRM_NR_MSM_VM_BIND = 0x4dU;
constexpr uint8_t MB_DRM_NR_MSM_PERFCNTR_CONFIG = 0x4eU;

/* MSM_PARAM_* IDs */
constexpr uint32_t MB_MSM_PARAM_GPU_ID = 0x01U;
constexpr uint32_t MB_MSM_PARAM_GMEM_SIZE = 0x02U;
constexpr uint32_t MB_MSM_PARAM_CHIP_ID = 0x03U;
constexpr uint32_t MB_MSM_PARAM_MAX_FREQ = 0x04U;
constexpr uint32_t MB_MSM_PARAM_TIMESTAMP = 0x05U;
constexpr uint32_t MB_MSM_PARAM_GMEM_BASE = 0x06U;
constexpr uint32_t MB_MSM_PARAM_PRIORITIES = 0x07U;
constexpr uint32_t MB_MSM_PARAM_PP_PGTABLE = 0x08U;
constexpr uint32_t MB_MSM_PARAM_FAULTS = 0x09U;
constexpr uint32_t MB_MSM_PARAM_SUSPENDS = 0x0aU;
constexpr uint32_t MB_MSM_PARAM_SYSPROF = 0x0bU;
constexpr uint32_t MB_MSM_PARAM_COMM = 0x0cU;
constexpr uint32_t MB_MSM_PARAM_CMDLINE = 0x0dU;
constexpr uint32_t MB_MSM_PARAM_VA_START = 0x0eU;
constexpr uint32_t MB_MSM_PARAM_VA_SIZE = 0x0fU;
constexpr uint32_t MB_MSM_PARAM_HIGHEST_BANK_BIT = 0x10U;
constexpr uint32_t MB_MSM_PARAM_RAYTRACING = 0x11U;
constexpr uint32_t MB_MSM_PARAM_UBWC_SWIZZLE = 0x12U;
constexpr uint32_t MB_MSM_PARAM_MACROTILE_MODE = 0x13U;
constexpr uint32_t MB_MSM_PARAM_UCHE_TRAP_BASE = 0x14U;
constexpr uint32_t MB_MSM_PARAM_HAS_PRR = 0x15U;
constexpr uint32_t MB_MSM_PARAM_EN_VM_BIND = 0x16U;
constexpr uint32_t MB_MSM_PARAM_AQE = 0x17U;

/* MSM_BO_* flags */
constexpr uint32_t MB_MSM_BO_SCANOUT = 0x00000001U;
constexpr uint32_t MB_MSM_BO_GPU_READONLY = 0x00000002U;
constexpr uint32_t MB_MSM_BO_NO_SHARE = 0x00000004U;
constexpr uint32_t MB_MSM_BO_CACHED = 0x00010000U;
constexpr uint32_t MB_MSM_BO_WC = 0x00020000U;
constexpr uint32_t MB_MSM_BO_UNCACHED = 0x00040000U;
constexpr uint32_t MB_MSM_BO_CACHED_COHERENT = 0x00080000U;

/* MSM_INFO_* ops */
constexpr uint32_t MB_MSM_INFO_GET_OFFSET = 0x00U;
constexpr uint32_t MB_MSM_INFO_GET_IOVA = 0x01U;
constexpr uint32_t MB_MSM_INFO_SET_NAME = 0x02U;
constexpr uint32_t MB_MSM_INFO_GET_NAME = 0x03U;
constexpr uint32_t MB_MSM_INFO_SET_IOVA = 0x04U;
constexpr uint32_t MB_MSM_INFO_GET_FLAGS = 0x05U;

/* MSM_PREP_*, MSM_MADV_*, MSM_SUBMIT_*, MSM_VM_BIND_* */
constexpr uint32_t MB_MSM_PREP_READ = 0x01U;
constexpr uint32_t MB_MSM_PREP_WRITE = 0x02U;
constexpr uint32_t MB_MSM_PREP_NOSYNC = 0x04U;
constexpr uint32_t MB_MSM_MADV_WILLNEED = 0U;
constexpr uint32_t MB_MSM_MADV_DONTNEED = 1U;
constexpr uint32_t MB_MSM_SUBMIT_NO_IMPLICIT = 0x80000000U;
constexpr uint32_t MB_MSM_SUBMIT_FENCE_FD_IN = 0x40000000U;
constexpr uint32_t MB_MSM_SUBMIT_FENCE_FD_OUT = 0x20000000U;
constexpr uint32_t MB_MSM_SUBMIT_SUDO = 0x10000000U;
constexpr uint32_t MB_MSM_SUBMIT_SYNCOBJ_IN = 0x08000000U;
constexpr uint32_t MB_MSM_SUBMIT_SYNCOBJ_OUT = 0x04000000U;
constexpr uint32_t MB_MSM_SUBMIT_FENCE_SN_IN = 0x02000000U;
constexpr uint32_t MB_MSM_SUBMIT_CMD_BUF = 0x01U;
constexpr uint32_t MB_MSM_SUBMIT_CMD_CTX_RESTORE_BUF = 0x02U;
constexpr uint32_t MB_MSM_SUBMIT_CMD_PREEMPT_POSTAMBLE = 0x03U;
constexpr uint32_t MB_MSM_SUBMITQUEUE_PARAM_FAULTS = 0U;
constexpr uint32_t MB_MSM_VM_BIND_FENCE_FD_IN = 0x01U;
constexpr uint32_t MB_MSM_VM_BIND_FENCE_FD_OUT = 0x02U;
constexpr uint32_t MB_MSM_VM_BIND_OP_UNMAP = 1U;
constexpr uint32_t MB_MSM_VM_BIND_OP_MAP = 2U;
constexpr uint32_t MB_MSM_VM_BIND_OP_MAP_NULL = 3U;

/* ---------------- Tagged State Enums ---------------- */

enum mb_adreno_power_state : uint8_t {
    MB_ADRENO_PWR_OFF = 0,
    MB_ADRENO_PWR_CX_ON = 1,
    MB_ADRENO_PWR_GMU_READY = 2,
    MB_ADRENO_PWR_ACTIVE = 3,
    MB_ADRENO_PWR_IFPC = 4,
    MB_ADRENO_PWR_SLUMBER = 5,
    MB_ADRENO_PWR_FAULT = 6,
};

enum mb_adreno_oob_kind : uint8_t {
    MB_ADRENO_OOB_GPU = 1,
    MB_ADRENO_OOB_PERFCOUNTER = 3,
};

enum mb_mdss_dp_rate : uint8_t {
    MB_DP_RATE_RBR = 0,  /* 162000 kHz */
    MB_DP_RATE_HBR = 1,  /* 270000 kHz */
    MB_DP_RATE_HBR2 = 2, /* 540000 kHz */
    MB_DP_RATE_HBR3 = 3, /* 810000 kHz */
};

enum mb_mdss_typec_mode : uint8_t {
    MB_TYPEC_USB3_ONLY = 1,
    MB_TYPEC_DP_4LANE = 2,
    MB_TYPEC_USB3_DP_2LANE = 3,
};

enum mb_mdss_pipe_id : uint8_t {
    MB_MDSS_PIPE_VIG0 = 0,
    MB_MDSS_PIPE_VIG1 = 1,
    MB_MDSS_PIPE_VIG2 = 2,
    MB_MDSS_PIPE_VIG3 = 3,
    MB_MDSS_PIPE_DMA0 = 4,
    MB_MDSS_PIPE_DMA1 = 5,
    MB_MDSS_PIPE_DMA2 = 6,
    MB_MDSS_PIPE_DMA3 = 7,
};

/* ---------------- Core Data Structures ---------------- */

/* ACPI \_SB.GPU0 non-overlapping sub-ranges resolved from Resource 3 + Resource 6 */
typedef struct {
    uint64_t gfx3d_base;
    uint64_t gfx3d_size;
    uint64_t gmu_base;
    uint64_t gmu_size;
    uint64_t rscc_base;
    uint64_t rscc_size;
    uint64_t gpucc_base;
    uint64_t gpucc_size;
    uint64_t smmu_base;
    uint32_t gsiv_rbbm;
    uint32_t gsiv_gmu_hfi;
    uint32_t gsiv_gmu_ao;
} mb_adreno_acpi_layout_t;

/* GMU firmware block parser result */
typedef struct {
    uint32_t total_blocks;
    uint32_t itcm_bytes;
    uint32_t dtcm_bytes;
    uint32_t icache_bytes;
    uint32_t dummy_bytes;
    uint32_t debug_bytes;
    uint32_t fw_version;
} mb_gmu_fw_summary_t;

/* Preemption hardware records (spec 03 §5.1) */
typedef struct {
    uint32_t magic;
    uint32_t info;
    uint32_t err;
    uint32_t data;
    uint32_t cntl;
    uint32_t rptr;
    uint32_t wptr;
    uint32_t pad1c;
    uint64_t rptr_addr;
    uint64_t rbase;
    uint64_t counter;
    uint64_t bv_rptr_addr;
} mb_adreno_preempt_rec_t;

typedef struct {
    uint32_t magic;
    uint32_t pad4;
    uint64_t ttbr0;
    uint32_t asid;
    uint32_t context_idr;
    uint32_t context_bank;
} mb_adreno_preempt_smmu_t;

/* MDSS v8.1 / DP / DISP_CC / QMP V5 computed register programs */
typedef struct {
    uint32_t hdisplay;
    uint32_t hsync_start;
    uint32_t hsync_end;
    uint32_t htotal;
    uint32_t vdisplay;
    uint32_t vsync_start;
    uint32_t vsync_end;
    uint32_t vtotal;
    uint32_t pclk_khz;
    uint8_t bpc;
} mb_mdss_mode_t;

typedef struct {
    uint32_t hsync_ctl;
    uint32_t vsync_period_f0;
    uint32_t vsync_pulse_f0;
    uint32_t display_v_start_f0;
    uint32_t display_v_end_f0;
    uint32_t display_hctl;
    uint32_t config;
    uint32_t config2;
    uint32_t prog_fetch_start;
    bool dual_lm;
} mb_mdss_intf_timing_t;

typedef struct {
    uint16_t m;
    uint16_t n;
    uint16_t reg_m;
    uint16_t reg_n;
    uint16_t reg_d;
    uint32_t cfg_rcgr;
    uint32_t actual_khz;
} mb_dispcc_mnd_t;

typedef struct {
    uint32_t tu_size;
    uint32_t valid_boundary_link;
    uint32_t valid_lower_boundary_link;
    uint32_t upper_boundary_count;
    uint32_t lower_boundary_count;
    uint32_t safe_to_exit_level;
    bool boundary_moderation_en;
    uint32_t reg_valid_boundary;
    uint32_t reg_valid_boundary_2;
    uint32_t reg_dp_tu;
    uint32_t reg_mainlink_levels;
    uint32_t mvid;
    uint32_t nvid;
} mb_dp_tu_cfg_t;

typedef struct {
    uint32_t dp_com_phy_mode;
    uint32_t dp_com_typec_ctrl;
    uint32_t dp_phy_mode;
    uint32_t dp_phy_pd_ctl;
    uint32_t tx_drv_lvl;
    uint32_t tx_emp_post1_lvl;
    uint8_t vco_div;
    uint32_t vco_div_khz;
} mb_qmp_v5_cfg_t;

/* ---------------- Register-Faithful Adreno 690 + MDSS v8.1 Simulator ---------------- */

constexpr size_t MB_ADRENO_SIM_VM_ENTRIES = 64U;
constexpr size_t MB_ADRENO_SIM_HFI_WORDS = 256U;

typedef struct {
    bool valid;
    uint64_t iova;
    uint64_t pa;
    uint64_t size;
    bool readonly;
    bool coherent;
} mb_adreno_smmu_map_t;

typedef struct {
    uint32_t rptr;
    uint32_t wptr;
    uint32_t completed_fence;
    uint32_t last_submitted_fence;
    uint32_t submits;
    uint32_t preempt_switches;
    mb_adreno_preempt_rec_t preempt_rec;
    mb_adreno_preempt_smmu_t preempt_smmu;
} mb_adreno_sim_ring_t;

typedef struct {
    /* Power, GPUCC, GMU */
    enum mb_adreno_power_state pwr;
    uint32_t gpucc_cx_gdscr;
    uint32_t gpucc_gx_gdscr;
    uint32_t gpucc_smmu_vote;
    uint32_t gmu_fw_version;
    uint32_t gmu_oob_gpu_refs;
    uint32_t gmu_oob_perf_refs;
    uint32_t gmu_gx_perf_idx;
    uint32_t gmu_cx_perf_idx;
    uint32_t gmu_ahb_fence_drops;
    uint32_t gmu_hfi_seq;
    uint32_t gmu_hfi_cmds;
    uint32_t gmu_hfi_acks;
    bool gmu_ifpc_enabled;
    bool gmu_hfi_ready;
    bool inject_fence_drop_once;

    /* 3D Core, CP, SMMU, Zap */
    uint32_t chip_id;
    bool secure_mode;
    bool zap_authenticated;
    bool sqe_running;
    bool smmu_stalled;
    uint64_t smmu_fault_iova;
    uint32_t total_faults;
    uint32_t suspends;
    uint32_t active_ring;
    uint32_t hwcg_programmed;
    uint32_t protect_programmed;
    uint32_t addr_mode_64b_mask;
    uint64_t always_on_ticks;
    uint64_t xo_busy_cycles;
    mb_adreno_sim_ring_t rings[MB_ADRENO_NR_RINGS];
    mb_adreno_smmu_map_t cb0_maps[MB_ADRENO_SIM_VM_ENTRIES];

    /* MDSS v8.1 + DPU1 + DP2/DP0/DP1 */
    uint32_t mdss_hw_version;
    uint32_t mdss_ubwc_static;
    uint32_t mdss_ctl2_flush;
    uint32_t mdss_sspp_vig2_addr;
    uint32_t mdss_sspp_vig2_stride;
    uint32_t mdss_vsync_count;
    uint32_t mdss_commits;
    uint32_t mdss_underruns;
    bool mdss_timing_en;
    bool dp2_link_trained;
    enum mb_mdss_dp_rate dp2_rate;
    uint8_t dp2_lanes;
    mb_mdss_mode_t active_mode;
    mb_dp_tu_cfg_t active_tu;
} mb_adreno_sim_t;

/* ---------------- Layer 2 Pure Functions ---------------- */

/* Platform / ACPI / GPUCC / SMMUv2 */
void mb_adreno_resolve_acpi_layout(mb_adreno_acpi_layout_t *MB_NONNULL out);
[[nodiscard]] uint32_t mb_adreno_gmu_byte_offset(uint32_t dword_offset_from_gfx3d);
[[nodiscard]] uint64_t mb_adreno_lucid_pll_hz(uint16_t l_val, uint16_t alpha_val, bool even_div2);
[[nodiscard]] uint32_t mb_adreno_arc_vote(uint16_t target_lvl, const uint16_t *MB_NONNULL pri,
                                          size_t pri_n, const uint16_t *MB_NONNULL sec,
                                          size_t sec_n);
[[nodiscard]] uint32_t mb_adreno_gx_opp_freq_hz(uint32_t perf_idx);
[[nodiscard]] uint32_t mb_adreno_gx_opp_level(uint32_t perf_idx);
[[nodiscard]] uint32_t mb_adreno_cx_opp_freq_hz(uint32_t perf_idx);

/* GMU Firmware & HFI v2 */
[[nodiscard]] mb_errno_t mb_adreno_parse_gmu_fw(const uint8_t *MB_NONNULL data, size_t len,
                                                mb_gmu_fw_summary_t *MB_NONNULL out);
[[nodiscard]] uint32_t mb_adreno_hfi_header(uint8_t id, uint8_t dwords, uint8_t type,
                                            uint16_t seqnum);
[[nodiscard]] mb_errno_t mb_adreno_hfi_ring_push(uint32_t *MB_NONNULL ring, uint32_t ring_dwords,
                                                 uint32_t *MB_NONNULL write_idx, uint32_t read_idx,
                                                 const uint32_t *MB_NONNULL msg, uint32_t dwords);
[[nodiscard]] mb_errno_t mb_adreno_hfi_ring_pop(const uint32_t *MB_NONNULL ring,
                                                uint32_t ring_dwords, uint32_t *MB_NONNULL read_idx,
                                                uint32_t write_idx, uint32_t *MB_NONNULL out_msg,
                                                uint32_t max_dwords,
                                                uint32_t *MB_NONNULL out_dwords);

/* CP PM4 & Preemption */
[[nodiscard]] uint32_t mb_adreno_odd_parity(uint32_t word_without_parity);
[[nodiscard]] uint32_t mb_adreno_pkt4(uint32_t reg_dword, uint8_t count);
[[nodiscard]] uint32_t mb_adreno_pkt7(uint8_t opcode, uint16_t count);
[[nodiscard]] bool mb_adreno_pkt_verify_parity(uint32_t hdr);
[[nodiscard]] mb_errno_t mb_adreno_validate_pm4_ib(const uint32_t *MB_NONNULL words,
                                                   size_t nwords);
void mb_adreno_init_preempt_records(uint32_t ring_id, uint64_t rb_iova, uint64_t shadow_iova,
                                    uint64_t memptrs_iova, uint64_t ttbr0,
                                    mb_adreno_preempt_rec_t *MB_NONNULL out_rec,
                                    mb_adreno_preempt_smmu_t *MB_NONNULL out_smmu);
[[nodiscard]] uint32_t mb_adreno_hwcg_count(void);
[[nodiscard]] uint32_t mb_adreno_protect_count(void);

/* MDSS v8.1 / DPU1 / DP / DISP_CC / QMP V5 */
[[nodiscard]] uint32_t mb_mdss_ubwc_static_reg(uint8_t swizzle, bool bank_spread, uint8_t hbb,
                                               bool macrotile_8ch);
[[nodiscard]] uint32_t mb_mdss_ctl_fetch_pipe_bit(enum mb_mdss_pipe_id pipe);
[[nodiscard]] uint32_t mb_mdss_ctl_flush_pipe_bit(enum mb_mdss_pipe_id pipe);
[[nodiscard]] mb_errno_t mb_mdss_validate_sspp_addr(uint64_t addr, uint32_t stride);
[[nodiscard]] mb_errno_t mb_mdss_calc_intf_timing(const mb_mdss_mode_t *MB_NONNULL mode,
                                                  bool widebus,
                                                  mb_mdss_intf_timing_t *MB_NONNULL out);
[[nodiscard]] mb_errno_t mb_dispcc_calc_pixel_mnd(uint32_t pclk_khz, enum mb_mdss_dp_rate rate,
                                                  bool widebus, mb_dispcc_mnd_t *MB_NONNULL out);
[[nodiscard]] mb_errno_t mb_mdss_dp_pack_aux_hdr(uint8_t request, uint32_t addr20, uint8_t size,
                                                 uint8_t out_hdr[MB_NONNULL 4],
                                                 uint32_t *MB_NONNULL out_trans_ctrl);
[[nodiscard]] mb_errno_t mb_mdss_dp_calc_tu(const mb_mdss_mode_t *MB_NONNULL mode,
                                            enum mb_mdss_dp_rate rate, uint8_t lanes,
                                            bool widebus, mb_dp_tu_cfg_t *MB_NONNULL out);
[[nodiscard]] mb_errno_t mb_mdss_qmp_v5_configure(enum mb_mdss_typec_mode mode, bool reversed,
                                                  enum mb_mdss_dp_rate rate, uint8_t swing,
                                                  uint8_t pre_emph,
                                                  mb_qmp_v5_cfg_t *MB_NONNULL out);
[[nodiscard]] uint32_t mb_mdss_dp_rate_khz(enum mb_mdss_dp_rate rate);

/* Register-Faithful Simulator API */
void mb_adreno_sim_init(mb_adreno_sim_t *MB_NONNULL sim);
[[nodiscard]] mb_errno_t mb_adreno_sim_boot(mb_adreno_sim_t *MB_NONNULL sim,
                                            const uint8_t *MB_NULLABLE gmu_fw, size_t gmu_fw_len);
[[nodiscard]] mb_errno_t mb_adreno_sim_slumber(mb_adreno_sim_t *MB_NONNULL sim);
[[nodiscard]] mb_errno_t mb_adreno_sim_oob_set(mb_adreno_sim_t *MB_NONNULL sim,
                                               enum mb_adreno_oob_kind kind);
void mb_adreno_sim_oob_clear(mb_adreno_sim_t *MB_NONNULL sim, enum mb_adreno_oob_kind kind);
[[nodiscard]] mb_errno_t mb_adreno_sim_set_freq(mb_adreno_sim_t *MB_NONNULL sim,
                                                uint32_t perf_idx);
[[nodiscard]] mb_errno_t mb_adreno_sim_fenced_write_wptr(mb_adreno_sim_t *MB_NONNULL sim,
                                                         uint32_t ring_id, uint32_t new_wptr);
[[nodiscard]] mb_errno_t mb_adreno_sim_smmu_map(mb_adreno_sim_t *MB_NONNULL sim, uint64_t iova,
                                                uint64_t pa, uint64_t size, bool readonly,
                                                bool coherent);
[[nodiscard]] mb_errno_t mb_adreno_sim_smmu_unmap(mb_adreno_sim_t *MB_NONNULL sim, uint64_t iova,
                                                  uint64_t size);
[[nodiscard]] mb_errno_t mb_adreno_sim_smmu_translate(const mb_adreno_sim_t *MB_NONNULL sim,
                                                      uint64_t iova, bool is_write,
                                                      uint64_t *MB_NONNULL out_pa);
[[nodiscard]] mb_errno_t mb_adreno_sim_submit(mb_adreno_sim_t *MB_NONNULL sim, uint32_t ring_id,
                                              const uint32_t *MB_NULLABLE ib_words,
                                              size_t ib_nwords, uint32_t *MB_NONNULL out_fence);
[[nodiscard]] mb_errno_t mb_adreno_sim_recover_hang(mb_adreno_sim_t *MB_NONNULL sim);
[[nodiscard]] mb_errno_t mb_adreno_sim_mdss_flip(mb_adreno_sim_t *MB_NONNULL sim,
                                                 uint64_t fb_addr, uint32_t stride);
void mb_adreno_sim_mdss_vsync(mb_adreno_sim_t *MB_NONNULL sim);

#endif /* MB_LIB_ADRENO_H */
