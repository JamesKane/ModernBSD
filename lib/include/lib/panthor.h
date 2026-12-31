/* SPDX-License-Identifier: BSD-2-Clause */
/* Copyright (c) 2026, James R Kane */
/*
 * Layer 2 Pure Zero-Raw Arm Mali-G720 CSF ("panthor") Hardware Engine
 * (docs/lld/panthor.md). Host-testable, fuzz-hardened, zero allocations,
 * zero floating-point, zero raw-boundary lines.
 *
 * Implements:
 *   - Register map & 32/64-bit / carry-safe counter accessors
 *   - GPU identification & feature probe (Arch 10..13)
 *   - CIX Sky1 RCSU core harvesting, ACE-Lite coherency, SYSC_ALLOC, S5 reset map
 *   - Soft reset, L2 slice power up/down, cache flushes, interrupt masks
 *   - 4-level AArch64 stage-1 4 KiB LPAE GPU MMU page tables & AS commands
 *   - Untrusted mali_csffw.bin firmware image parser (+ synthetic image builder)
 *   - 64-bit CSF command-stream ring instruction & 16-instruction job builder
 *   - CSF firmware shared interface (v3.x & v4.x): discover, config, ping, halt, CSG/CS
 *   - 10 ms turn scheduler with 100 ms starvation protection (plan + priorities)
 *   - 5 s per-queue job watchdog & 4-at-once held_back blame calculation
 *   - Register-faithful Mali-G720 CSF + LPAE MMU hardware simulator (for QEMU & host)
 */

#ifndef MB_LIB_PANTHOR_H
#define MB_LIB_PANTHOR_H

#include <mb/types.h>

/* ---------------- Register Map (Mali CSF Arch 10..13) ---------------- */

/* GPU control block */
constexpr uint32_t MB_PT_REG_GPU_ID = 0x000U;
constexpr uint32_t MB_PT_REG_L2_FEATURES = 0x004U;
constexpr uint32_t MB_PT_REG_CORE_FEATURES = 0x008U;
constexpr uint32_t MB_PT_REG_TILER_FEATURES = 0x00cU;
constexpr uint32_t MB_PT_REG_MEM_FEATURES = 0x010U;
constexpr uint32_t MB_PT_REG_MMU_FEATURES = 0x014U;
constexpr uint32_t MB_PT_REG_AS_PRESENT = 0x018U;
constexpr uint32_t MB_PT_REG_CSF_ID = 0x01cU;
constexpr uint32_t MB_PT_REG_GPU_INT = 0x020U;
constexpr uint32_t MB_PT_REG_GPU_CMD = 0x030U;
constexpr uint32_t MB_PT_REG_GPU_STATUS = 0x034U;
constexpr uint32_t MB_PT_REG_GPU_FAULT_STATUS = 0x03cU;
constexpr uint32_t MB_PT_REG_GPU_FAULT_ADDR = 0x040U;
constexpr uint32_t MB_PT_REG_L2_CONFIG = 0x048U;
constexpr uint32_t MB_PT_REG_GPU_FEATURES = 0x060U;
constexpr uint32_t MB_PT_REG_TIMESTAMP_OFFSET = 0x088U;
constexpr uint32_t MB_PT_REG_CYCLE_COUNT = 0x090U;
constexpr uint32_t MB_PT_REG_TIMESTAMP = 0x098U;
constexpr uint32_t MB_PT_REG_THREAD_MAX_THREADS = 0x0a0U;
constexpr uint32_t MB_PT_REG_THREAD_MAX_WORKGROUP_SIZE = 0x0a4U;
constexpr uint32_t MB_PT_REG_THREAD_MAX_BARRIER_SIZE = 0x0a8U;
constexpr uint32_t MB_PT_REG_THREAD_FEATURES = 0x0acU;
constexpr uint32_t MB_PT_REG_TEXTURE_FEATURES = 0x0b0U;
constexpr uint32_t MB_PT_REG_SHADER_PRESENT = 0x100U;
constexpr uint32_t MB_PT_REG_TILER_PRESENT = 0x110U;
constexpr uint32_t MB_PT_REG_L2_PRESENT = 0x120U;
constexpr uint32_t MB_PT_REG_SHADER_READY = 0x140U;
constexpr uint32_t MB_PT_REG_TILER_READY = 0x150U;
constexpr uint32_t MB_PT_REG_L2_READY = 0x160U;
constexpr uint32_t MB_PT_REG_L2_PWRON = 0x1a0U;
constexpr uint32_t MB_PT_REG_L2_PWROFF = 0x1e0U;
constexpr uint32_t MB_PT_REG_L2_PWRTRANS = 0x220U;
constexpr uint32_t MB_PT_REG_REVID = 0x280U;
constexpr uint32_t MB_PT_REG_COHERENCY_FEATURES = 0x300U;
constexpr uint32_t MB_PT_REG_COHERENCY_PROTOCOL = 0x304U;
constexpr uint32_t MB_PT_REG_SYSC_PBHA_OVERRIDE = 0x320U;
constexpr uint32_t MB_PT_REG_SYSC_ALLOC = 0x340U;

/* MCU control */
constexpr uint32_t MB_PT_REG_MCU_CONTROL = 0x700U;
constexpr uint32_t MB_PT_REG_MCU_STATUS = 0x704U;
constexpr uint32_t MB_PT_MCU_CTRL_DISABLE = 0U;
constexpr uint32_t MB_PT_MCU_CTRL_ENABLE = 1U;
constexpr uint32_t MB_PT_MCU_CTRL_AUTO = 2U;
constexpr uint32_t MB_PT_MCU_STATUS_DISABLED = 0U;
constexpr uint32_t MB_PT_MCU_STATUS_ENABLED = 1U;
constexpr uint32_t MB_PT_MCU_STATUS_HALTED = 2U;
constexpr uint32_t MB_PT_MCU_STATUS_FATAL = 3U;

/* Interrupt blocks */
constexpr uint32_t MB_PT_REG_JOB_INT = 0x1000U;
constexpr uint32_t MB_PT_REG_MMU_INT = 0x2000U;
constexpr uint32_t MB_PT_INT_RAWSTAT = 0x0U;
constexpr uint32_t MB_PT_INT_CLEAR = 0x4U;
constexpr uint32_t MB_PT_INT_MASK = 0x8U;
constexpr uint32_t MB_PT_INT_STAT = 0xcU;

/* GPU_INT bits */
constexpr uint32_t MB_PT_INT_FAULT = 1U << 0;
constexpr uint32_t MB_PT_INT_PROTM_FAULT = 1U << 1;
constexpr uint32_t MB_PT_INT_RESET_COMPLETED = 1U << 8;
constexpr uint32_t MB_PT_INT_POWER_CHANGED = 1U << 9;
constexpr uint32_t MB_PT_INT_POWER_CHANGED_ALL = 1U << 10;
constexpr uint32_t MB_PT_INT_CLEAN_CACHES_COMPLETED = 1U << 17;
constexpr uint32_t MB_PT_INT_MCU_STATUS_CHANGED = 1U << 19;
constexpr uint32_t MB_PT_GPU_FAULTS = MB_PT_INT_FAULT | MB_PT_INT_PROTM_FAULT;
constexpr uint32_t MB_PT_GPU_EVENTS = MB_PT_GPU_FAULTS | MB_PT_INT_MCU_STATUS_CHANGED;

/* JOB_INT bits */
constexpr uint32_t MB_PT_JOB_INT_GLOBAL = 1U << 31;

/* Doorbell window */
constexpr uint32_t MB_PT_DOORBELL_BASE = 0x80000U;
constexpr uint32_t MB_PT_DOORBELL_STRIDE = 0x10000U;
constexpr uint32_t MB_PT_GPU_WINDOW_MIN = 0x90000U;

/* GPU_CMD values */
constexpr uint32_t MB_PT_CMD_SOFT_RESET = 0x101U;
constexpr uint32_t MB_PT_CMD_FLUSH_CACHES = 0x04U;

/* COHERENCY_PROTOCOL values */
constexpr uint32_t MB_PT_COHERENCY_ACE_LITE = 0U;
constexpr uint32_t MB_PT_COHERENCY_NONE = 31U;
constexpr uint32_t MB_PT_COHERENCY_SHAREABLE_CACHE = 1U << 5;

/* GPU_FEATURES bits */
constexpr uint64_t MB_PT_FEATURE_RAY_INTERSECTION = 1ULL << 2;
constexpr uint64_t MB_PT_FEATURE_RAY_TRAVERSAL = 1ULL << 5;

/* MMU Address-Space slot registers */
constexpr uint32_t MB_PT_AS_BASE = 0x2400U;
constexpr uint32_t MB_PT_AS_STRIDE = 0x40U;
constexpr uint32_t MB_PT_AS_TRANSTAB = 0x00U;
constexpr uint32_t MB_PT_AS_MEMATTR = 0x08U;
constexpr uint32_t MB_PT_AS_LOCKADDR = 0x10U;
constexpr uint32_t MB_PT_AS_COMMAND = 0x18U;
constexpr uint32_t MB_PT_AS_FAULTSTATUS = 0x1cU;
constexpr uint32_t MB_PT_AS_FAULTADDRESS = 0x20U;
constexpr uint32_t MB_PT_AS_STATUS = 0x28U;
constexpr uint32_t MB_PT_AS_TRANSCFG = 0x30U;

constexpr uint32_t MB_PT_AS_CMD_UPDATE = 1U;
constexpr uint32_t MB_PT_AS_CMD_LOCK = 2U;
constexpr uint32_t MB_PT_AS_CMD_UNLOCK = 3U;

/* CIX Sky1 RCSU & system-cache constants */
constexpr uint32_t MB_PT_SKY1_RCSU_PGCTRL = 0x218U;
constexpr uint32_t MB_PT_SKY1_RCSU_FUSES = 0x304U;
constexpr uint64_t MB_PT_SKY1_FULL_SHADER_PRESENT = 0x00550555ULL;
constexpr uint32_t MB_PT_SKY1_PBHA_OVERRIDE3 = 0x22000000U;
constexpr uint64_t MB_PT_SKY1_RCSU_PA = 0x15000000ULL;
constexpr uint64_t MB_PT_SKY1_GPU_PA = 0x15010000ULL;
constexpr uint64_t MB_PT_SKY1_S5_RESET_PA = 0x16000000ULL;
constexpr uint64_t MB_PT_SKY1_SCMI_SMC_SHMEM_PA = 0x84380000ULL;
constexpr uint64_t MB_PT_SKY1_SCMI_SMC_FID = 0xc2000001ULL;
constexpr uint32_t MB_PT_SKY1_PD_GPU = 21U;
constexpr uint32_t MB_PT_SKY1_CLK_CORE = 31U;
constexpr uint32_t MB_PT_SKY1_CLK_STACKS = 32U;
constexpr uint32_t MB_PT_SKY1_CLK_200M = 272U;
constexpr uint32_t MB_PT_SKY1_CLK_400M = 30U;
constexpr uint32_t MB_PT_SKY1_RST_GPU = 9U;
constexpr uint32_t MB_PT_SKY1_RST_GPU_RCSU = 119U; /* NEVER pulse this */
constexpr uint32_t MB_PT_SKY1_IRQ_JOB = 0x10dU;
constexpr uint32_t MB_PT_SKY1_IRQ_MMU = 0x10eU;
constexpr uint32_t MB_PT_SKY1_IRQ_GPU = 0x10fU;

/* ---------------- Register & Delay Vtables ---------------- */

typedef struct {
    void *MB_NULLABLE ctx;
    uint32_t (*MB_NONNULL read32)(void *MB_NULLABLE ctx, uint32_t off);
    void (*MB_NONNULL write32)(void *MB_NULLABLE ctx, uint32_t off, uint32_t v);
} mb_panthor_regs_t;

typedef struct {
    void *MB_NULLABLE ctx;
    void (*MB_NONNULL delay_us)(void *MB_NULLABLE ctx, uint32_t us);
} mb_panthor_delay_t;

static inline uint32_t mb_pt_read32(const mb_panthor_regs_t *MB_NONNULL r, uint32_t off) {
    return r->read32(r->ctx, off);
}

static inline void mb_pt_write32(const mb_panthor_regs_t *MB_NONNULL r, uint32_t off, uint32_t v) {
    r->write32(r->ctx, off, v);
}

static inline uint64_t mb_pt_read64(const mb_panthor_regs_t *MB_NONNULL r, uint32_t off) {
    uint32_t lo = r->read32(r->ctx, off);
    uint32_t hi = r->read32(r->ctx, off + 4U);
    return ((uint64_t)hi << 32) | (uint64_t)lo;
}

static inline void mb_pt_write64(const mb_panthor_regs_t *MB_NONNULL r, uint32_t off, uint64_t v) {
    r->write32(r->ctx, off, (uint32_t)(v & 0xffffffffULL));
    r->write32(r->ctx, off + 4U, (uint32_t)(v >> 32));
}

static inline uint64_t mb_pt_read_counter(const mb_panthor_regs_t *MB_NONNULL r, uint32_t off) {
    for (uint32_t tries = 0U; tries < 64U; tries++) {
        uint32_t hi = r->read32(r->ctx, off + 4U);
        uint32_t lo = r->read32(r->ctx, off);
        if (r->read32(r->ctx, off + 4U) == hi) {
            return ((uint64_t)hi << 32) | (uint64_t)lo;
        }
    }
    uint32_t lo = r->read32(r->ctx, off);
    uint32_t hi = r->read32(r->ctx, off + 4U);
    return ((uint64_t)hi << 32) | (uint64_t)lo;
}

/* ---------------- GPU Identification & Sky1 Helpers ---------------- */

typedef struct {
    uint32_t gpu_id;
    uint32_t csf_id;
    uint32_t revid;
    uint32_t core_features;
    uint32_t l2_features;
    uint32_t tiler_features;
    uint32_t mem_features;
    uint32_t mmu_features;
    uint32_t thread_features;
    uint32_t thread_max_threads;
    uint32_t thread_max_workgroup_size;
    uint32_t thread_max_barrier_size;
    uint32_t coherency_features;
    uint32_t texture_features[4];
    uint32_t as_present;
    uint64_t gpu_features;
    uint64_t shader_present;
    uint64_t tiler_present;
    uint64_t l2_present;
} mb_panthor_info_t;

static inline uint8_t mb_pt_arch_major(uint32_t gpu_id) {
    return (uint8_t)(gpu_id >> 28);
}
static inline uint8_t mb_pt_arch_minor(uint32_t gpu_id) {
    return (uint8_t)((gpu_id >> 24) & 0xfU);
}
static inline uint8_t mb_pt_arch_rev(uint32_t gpu_id) {
    return (uint8_t)((gpu_id >> 20) & 0xfU);
}
static inline uint8_t mb_pt_product_major(uint32_t gpu_id) {
    return (uint8_t)((gpu_id >> 16) & 0xfU);
}
static inline uint8_t mb_pt_version_major(uint32_t gpu_id) {
    return (uint8_t)((gpu_id >> 12) & 0xfU);
}
static inline uint8_t mb_pt_version_minor(uint32_t gpu_id) {
    return (uint8_t)((gpu_id >> 4) & 0xffU);
}
static inline uint8_t mb_pt_version_status(uint32_t gpu_id) {
    return (uint8_t)(gpu_id & 0xfU);
}

static inline uint8_t mb_pt_info_va_bits(const mb_panthor_info_t *MB_NONNULL info) {
    uint8_t v = (uint8_t)(info->mmu_features & 0xffU);
    return (v > 48U) ? 48U : v;
}

static inline uint8_t mb_pt_info_pa_bits(const mb_panthor_info_t *MB_NONNULL info) {
    return (uint8_t)((info->mmu_features >> 8) & 0xffU);
}

static inline uint8_t mb_pt_info_l2_line_log2(const mb_panthor_info_t *MB_NONNULL info) {
    return (uint8_t)(info->l2_features & 0xffU);
}

static inline uint32_t mb_pt_popcount64(uint64_t x) {
    return (uint32_t)__builtin_popcountll(x);
}

const char *MB_NONNULL mb_panthor_product_name(const mb_panthor_info_t *MB_NONNULL info);
[[nodiscard]] mb_errno_t mb_panthor_probe(const mb_panthor_regs_t *MB_NONNULL r,
                                          mb_panthor_info_t *MB_NONNULL out);

/* Sky1 helpers */
uint64_t mb_panthor_sky1_harvested(uint64_t shader_present, uint32_t fuses);
uint32_t mb_panthor_sky1_coherency(const mb_panthor_info_t *MB_NONNULL info);
bool mb_panthor_sky1_sysc_from_pairs(const uint8_t *MB_NONNULL ids,
                                     const uint8_t *MB_NONNULL policies, size_t count,
                                     uint32_t out_words[MB_NONNULL static 8]);
void mb_panthor_sky1_program_sysc(const mb_panthor_regs_t *MB_NONNULL r);
bool mb_panthor_sky1_s5_reset_bit(uint32_t index, uint32_t *MB_NONNULL out_off,
                                  uint32_t *MB_NONNULL out_bit);

/* ---------------- GPU Control Sequences ---------------- */

typedef struct {
    uint8_t l2;
    uint8_t lsc;
    uint8_t other;
} mb_panthor_flush_t;

constexpr mb_panthor_flush_t MB_PT_FLUSH_PAGE_TABLES = { .l2 = 3U, .lsc = 3U, .other = 2U };
constexpr mb_panthor_flush_t MB_PT_FLUSH_SUSPEND = { .l2 = 1U, .lsc = 1U, .other = 0U };

void mb_panthor_mask_block(const mb_panthor_regs_t *MB_NONNULL r, uint32_t block);
void mb_panthor_unmask_block(const mb_panthor_regs_t *MB_NONNULL r, uint32_t block,
                             uint32_t events);
[[nodiscard]] mb_errno_t mb_panthor_soft_reset(const mb_panthor_regs_t *MB_NONNULL r,
                                               const mb_panthor_delay_t *MB_NONNULL d);
[[nodiscard]] mb_errno_t mb_panthor_l2_power_up(const mb_panthor_regs_t *MB_NONNULL r,
                                                const mb_panthor_delay_t *MB_NONNULL d,
                                                uint32_t coherency);
[[nodiscard]] mb_errno_t mb_panthor_l2_power_down(const mb_panthor_regs_t *MB_NONNULL r,
                                                  const mb_panthor_delay_t *MB_NONNULL d);
uint32_t mb_panthor_flush_cmd(mb_panthor_flush_t f);
[[nodiscard]] mb_errno_t mb_panthor_flush(const mb_panthor_regs_t *MB_NONNULL r,
                                          const mb_panthor_delay_t *MB_NONNULL d,
                                          mb_panthor_flush_t f);

/* ---------------- 4-Level AArch64 Stage-1 LPAE GPU MMU ---------------- */

typedef struct {
    void *MB_NULLABLE ctx;
    bool (*MB_NONNULL alloc_table)(void *MB_NULLABLE ctx, uint64_t *MB_NONNULL out_pa);
    uint64_t (*MB_NONNULL read_desc)(void *MB_NULLABLE ctx, uint64_t table_pa, size_t idx);
    void (*MB_NONNULL write_desc)(void *MB_NULLABLE ctx, uint64_t table_pa, size_t idx,
                                  uint64_t desc);
} mb_panthor_tables_t;

typedef struct {
    bool read_only;
    bool no_exec;
    bool cacheable;
} mb_panthor_map_t;

uint64_t mb_panthor_mmu_page_desc(uint64_t pa, mb_panthor_map_t m);
uint32_t mb_panthor_mmu_levels(uint8_t va_bits);
[[nodiscard]] mb_errno_t mb_panthor_mmu_map(const mb_panthor_tables_t *MB_NONNULL t, uint64_t root,
                                            uint8_t va_bits, uint64_t va, uint64_t pa, uint64_t len,
                                            mb_panthor_map_t m);
[[nodiscard]] mb_errno_t mb_panthor_mmu_unmap(const mb_panthor_tables_t *MB_NONNULL t,
                                              uint64_t root, uint8_t va_bits, uint64_t va,
                                              uint64_t len);
uint64_t mb_panthor_mmu_walk(const mb_panthor_tables_t *MB_NONNULL t, uint64_t root,
                             uint8_t va_bits, uint64_t va);
uint64_t mb_panthor_mmu_memattr(bool coherent);
uint64_t mb_panthor_mmu_transcfg(uint8_t va_bits, bool coherent);
uint64_t mb_panthor_mmu_lockaddr(uint64_t start, uint64_t end);
static inline uint32_t mb_panthor_mmu_as_reg(uint32_t slot, uint32_t reg) {
    return MB_PT_AS_BASE + slot * MB_PT_AS_STRIDE + reg;
}
[[nodiscard]] mb_errno_t mb_panthor_mmu_command(const mb_panthor_regs_t *MB_NONNULL r,
                                                const mb_panthor_delay_t *MB_NONNULL d,
                                                uint32_t slot, uint32_t cmd);
[[nodiscard]] mb_errno_t mb_panthor_mmu_enable(const mb_panthor_regs_t *MB_NONNULL r,
                                               const mb_panthor_delay_t *MB_NONNULL d,
                                               uint32_t slot, uint64_t root, uint64_t memattr,
                                               uint64_t transcfg);
[[nodiscard]] mb_errno_t mb_panthor_mmu_disable(const mb_panthor_regs_t *MB_NONNULL r,
                                                const mb_panthor_delay_t *MB_NONNULL d,
                                                uint32_t slot);
[[nodiscard]] mb_errno_t mb_panthor_mmu_lock(const mb_panthor_regs_t *MB_NONNULL r,
                                             const mb_panthor_delay_t *MB_NONNULL d, uint32_t slot,
                                             uint64_t start, uint64_t end);

/* ---------------- Firmware Binary Image Parser (mali_csffw.bin) ---------------- */

constexpr uint32_t MB_PT_FW_MAGIC = 0xc3f13a6eU;
constexpr uint32_t MB_PT_FW_SHARED_VA = 0x04000000U;
constexpr uint32_t MB_PT_FW_PAGE = 0x1000U;
constexpr size_t MB_PT_FW_MAX_SECTIONS = 16U;

constexpr uint32_t MB_PT_FW_FLAG_RD = 1U << 0;
constexpr uint32_t MB_PT_FW_FLAG_WR = 1U << 1;
constexpr uint32_t MB_PT_FW_FLAG_EX = 1U << 2;
constexpr uint32_t MB_PT_FW_FLAG_PROT = 1U << 5;
constexpr uint32_t MB_PT_FW_FLAG_SHARED = 1U << 30;
constexpr uint32_t MB_PT_FW_FLAG_ZERO = 1U << 31;

enum mb_panthor_fw_cache : uint8_t {
    MB_PANTHOR_FW_CACHE_NONE = 0,
    MB_PANTHOR_FW_CACHE_CACHED = 1,
    MB_PANTHOR_FW_CACHE_UNCACHED_COH = 2,
    MB_PANTHOR_FW_CACHE_CACHED_COH = 3,
};

typedef struct {
    uint32_t flags;
    uint32_t va_start;
    uint32_t va_end;
    uint32_t data_start;
    uint32_t data_end;
} mb_panthor_fw_section_t;

typedef struct {
    uint32_t version_hash;
    mb_panthor_fw_section_t sections[MB_PT_FW_MAX_SECTIONS];
    size_t count;
    size_t shared_idx;
    size_t skipped_protected;
    bool has_git_sha;
    size_t git_sha_start;
    size_t git_sha_end;
} mb_panthor_fw_image_t;

static inline bool mb_pt_fw_sec_cacheable(const mb_panthor_fw_section_t *MB_NONNULL s) {
    return ((s->flags >> 3) & 3U) == (uint32_t)MB_PANTHOR_FW_CACHE_CACHED;
}

size_t mb_panthor_fw_path(uint8_t arch_major, uint8_t arch_minor, char *MB_NONNULL out, size_t cap);
[[nodiscard]] mb_errno_t mb_panthor_fw_parse(const uint8_t *MB_NONNULL data, size_t len,
                                             mb_panthor_fw_image_t *MB_NONNULL out);
size_t mb_panthor_fw_build_synth(uint8_t *MB_NONNULL out, size_t cap);

/* ---------------- CSF Ring Instructions & 16-Instruction Job ---------------- */

constexpr size_t MB_PT_RING_JOB_WORDS = 16U;
constexpr uint64_t MB_PT_RING_JOB_BYTES = 128ULL;

static inline uint64_t mb_pt_cs_mov48(uint8_t reg, uint64_t imm) {
    return (0x01ULL << 56) | ((uint64_t)reg << 48) | (imm & 0xffffffffffffULL);
}
static inline uint64_t mb_pt_cs_mov32(uint8_t reg, uint32_t imm) {
    return (0x02ULL << 56) | ((uint64_t)reg << 48) | (uint64_t)imm;
}
static inline uint64_t mb_pt_cs_wait(uint16_t mask) {
    return (0x03ULL << 56) | ((uint64_t)mask << 16);
}
static inline uint64_t mb_pt_cs_call(uint8_t addr_reg, uint8_t size_reg) {
    return (0x20ULL << 56) | ((uint64_t)addr_reg << 40) | ((uint64_t)size_reg << 32);
}
static inline uint64_t mb_pt_cs_flush_cache2(uint8_t flush_id_reg) {
    return (0x24ULL << 56) | ((uint64_t)flush_id_reg << 40) | 0x233ULL;
}
static inline uint64_t mb_pt_cs_sync_add64(uint8_t addr_reg, uint8_t val_reg) {
    return (0x33ULL << 56) | ((uint64_t)addr_reg << 40) | ((uint64_t)val_reg << 32) | 1ULL;
}
static inline uint64_t mb_pt_cs_error_barrier(void) {
    return 0x2fULL << 56;
}

void mb_panthor_ring_build_job(uint32_t work_regs, uint32_t scoreboards, uint64_t stream_va,
                               uint32_t stream_size, uint64_t sync_va, uint32_t flush_id,
                               uint64_t out_words[MB_NONNULL static MB_PT_RING_JOB_WORDS]);

/* ---------------- CSF Shared Firmware Interface (v3.x & v4.x) ---------------- */

typedef struct {
    void *MB_NULLABLE ctx;
    size_t len;
    uint32_t (*MB_NONNULL read32)(void *MB_NULLABLE ctx, size_t off);
    void (*MB_NONNULL write32)(void *MB_NULLABLE ctx, size_t off, uint32_t v);
} mb_panthor_shared_t;

typedef struct {
    uint8_t major;
    uint8_t minor;
    uint16_t patch;
} mb_panthor_csf_ver_t;

typedef struct {
    mb_panthor_csf_ver_t version;
    uint32_t features;
    uint32_t instr_features;
    size_t glb_input;
    size_t glb_output;
    uint32_t groups;
    uint32_t group_stride;
    uint32_t csg_features;
    uint32_t suspend_size;
    uint32_t protm_suspend_size;
    uint32_t streams;
    uint32_t stream_stride;
    uint32_t cs_features;
} mb_panthor_csf_iface_t;

typedef struct {
    size_t input;
    size_t output;
} mb_panthor_csf_blocks_t;

typedef struct {
    uint64_t ring;
    uint32_t ring_size;
    uint64_t user_input;
    uint64_t user_output;
    uint8_t priority;
    uint8_t doorbell;
} mb_panthor_csf_stream_t;

typedef struct {
    uint64_t compute;
    uint64_t fragment;
    uint32_t tiler;
    uint8_t max_compute;
    uint8_t max_fragment;
    uint8_t max_tiler;
    uint8_t priority;
    uint32_t as_slot;
    uint64_t suspend;
    uint64_t protm_suspend;
} mb_panthor_csf_group_t;

/* CSF Global / CSG / CS offsets & flags */
constexpr uint32_t MB_PT_GLB_REQ_HALT = 1U << 0;
constexpr uint32_t MB_PT_GLB_REQ_CFG_PROGRESS_TIMER = 1U << 1;
constexpr uint32_t MB_PT_GLB_REQ_CFG_ALLOC_EN = 1U << 2;
constexpr uint32_t MB_PT_GLB_REQ_CFG_PWROFF_TIMER = 1U << 3;
constexpr uint32_t MB_PT_GLB_REQ_COUNTER_EN = 1U << 7;
constexpr uint32_t MB_PT_GLB_REQ_PING = 1U << 8;
constexpr uint32_t MB_PT_GLB_REQ_IDLE_EN = 1U << 10;
constexpr uint32_t MB_PT_GLB_REQ_STATE_MASK = 7U << 12;
constexpr uint32_t MB_PT_GLB_REQ_STATE_HALT = 1U << 12;
constexpr uint32_t MB_PT_GLB_CONFIG_BITS =
    MB_PT_GLB_REQ_CFG_ALLOC_EN | MB_PT_GLB_REQ_CFG_PWROFF_TIMER | MB_PT_GLB_REQ_CFG_PROGRESS_TIMER;
constexpr uint32_t MB_PT_GLB_IDLE = 1U << 26;

constexpr size_t MB_PT_CSG_REQ = 0x00U;
constexpr size_t MB_PT_CSG_ACK_IRQ_MASK = 0x04U;
constexpr size_t MB_PT_CSG_DB_REQ = 0x08U;
constexpr size_t MB_PT_CSG_CS_IRQ_ACK = 0x0cU;
constexpr size_t MB_PT_CSG_ALLOW_COMPUTE = 0x20U;
constexpr size_t MB_PT_CSG_ALLOW_FRAGMENT = 0x28U;
constexpr size_t MB_PT_CSG_ALLOW_OTHER = 0x30U;
constexpr size_t MB_PT_CSG_EP_REQ = 0x34U;
constexpr size_t MB_PT_CSG_EP_REQ_64 = 0x38U;
constexpr size_t MB_PT_CSG_SUSPEND_BUF = 0x40U;
constexpr size_t MB_PT_CSG_PROTM_SUSPEND_BUF = 0x48U;
constexpr size_t MB_PT_CSG_CONFIG = 0x50U;
constexpr size_t MB_PT_CSG_ACK = 0x00U;
constexpr size_t MB_PT_CSG_DB_ACK = 0x08U;
constexpr size_t MB_PT_CSG_CS_IRQ_REQ = 0x0cU;

constexpr uint32_t MB_PT_CSG_STATE_MASK = 7U;
constexpr uint32_t MB_PT_CSG_TERMINATE = 0U;
constexpr uint32_t MB_PT_CSG_START = 1U;
constexpr uint32_t MB_PT_CSG_SUSPEND = 2U;
constexpr uint32_t MB_PT_CSG_RESUME = 3U;
constexpr uint32_t MB_PT_CSG_ENDPOINT_CONFIG = 1U << 4;
constexpr uint32_t MB_PT_CSG_SYNC_UPDATE = 1U << 28;
constexpr uint32_t MB_PT_CSG_IDLE = 1U << 29;
constexpr uint32_t MB_PT_CSG_PROGRESS_TIMER = 1U << 31;
constexpr uint32_t MB_PT_CSG_EVENTS =
    MB_PT_CSG_SYNC_UPDATE | MB_PT_CSG_IDLE | MB_PT_CSG_PROGRESS_TIMER;

constexpr size_t MB_PT_CS_REQ = 0x00U;
constexpr size_t MB_PT_CS_CONFIG = 0x04U;
constexpr size_t MB_PT_CS_ACK_IRQ_MASK = 0x0cU;
constexpr size_t MB_PT_CS_BASE = 0x10U;
constexpr size_t MB_PT_CS_SIZE = 0x18U;
constexpr size_t MB_PT_CS_HEAP_START = 0x20U;
constexpr size_t MB_PT_CS_HEAP_END = 0x28U;
constexpr size_t MB_PT_CS_USER_INPUT = 0x30U;
constexpr size_t MB_PT_CS_USER_OUTPUT = 0x38U;
constexpr size_t MB_PT_CS_ACK = 0x00U;
constexpr size_t MB_PT_CS_FAULT = 0x80U;
constexpr size_t MB_PT_CS_FATAL = 0x84U;
constexpr size_t MB_PT_CS_FAULT_INFO = 0x88U;
constexpr size_t MB_PT_CS_FATAL_INFO = 0x90U;
constexpr size_t MB_PT_CS_HEAP_VT_START = 0xc0U;
constexpr size_t MB_PT_CS_HEAP_VT_END = 0xc4U;
constexpr size_t MB_PT_CS_HEAP_FRAG_END = 0xccU;
constexpr size_t MB_PT_CS_HEAP_ADDRESS = 0xd0U;

constexpr uint32_t MB_PT_CS_TILER_OOM = 1U << 26;
constexpr uint32_t MB_PT_CS_FATAL_EVENT = 1U << 30;
constexpr uint32_t MB_PT_CS_UNRECOVERABLE = 0x41U;
constexpr uint32_t MB_PT_CS_FAULT_EVENT = 1U << 31;

static inline uint32_t mb_pt_csf_work_regs(const mb_panthor_csf_iface_t *MB_NONNULL i) {
    return (i->cs_features & 0xffU) + 1U;
}

static inline bool mb_pt_csf_has_state_field(mb_panthor_csf_ver_t v) {
    return v.major > 4U || (v.major == 4U && v.minor >= 1U);
}

[[nodiscard]] mb_errno_t mb_panthor_csf_discover(const mb_panthor_shared_t *MB_NONNULL s,
                                                 mb_panthor_csf_iface_t *MB_NONNULL out);
uint32_t mb_panthor_csf_timer(uint64_t us, uint64_t core_hz);
void mb_panthor_csf_configure(const mb_panthor_shared_t *MB_NONNULL s,
                              const mb_panthor_csf_iface_t *MB_NONNULL i, uint64_t shader_present,
                              uint64_t core_hz);
void mb_panthor_csf_ping(const mb_panthor_shared_t *MB_NONNULL s,
                         const mb_panthor_csf_iface_t *MB_NONNULL i);
uint32_t mb_panthor_csf_halt_status(const mb_panthor_shared_t *MB_NONNULL s,
                                    const mb_panthor_csf_iface_t *MB_NONNULL i);
void mb_panthor_csf_request_halt(const mb_panthor_shared_t *MB_NONNULL s,
                                 const mb_panthor_csf_iface_t *MB_NONNULL i);
bool mb_panthor_csf_halted(const mb_panthor_shared_t *MB_NONNULL s,
                           const mb_panthor_csf_iface_t *MB_NONNULL i, uint32_t mcu_status);
bool mb_panthor_csf_acked(const mb_panthor_shared_t *MB_NONNULL s,
                          const mb_panthor_csf_iface_t *MB_NONNULL i, uint32_t bits);
void mb_panthor_csf_toggle(const mb_panthor_shared_t *MB_NONNULL s, size_t req_off, size_t ack_off,
                           uint32_t mask);
void mb_panthor_csf_set_field(const mb_panthor_shared_t *MB_NONNULL s, size_t req_off,
                              uint32_t mask, uint32_t val);
void mb_panthor_csf_ack_events(const mb_panthor_shared_t *MB_NONNULL s, size_t req_off,
                               size_t ack_off, uint32_t mask);
uint32_t mb_panthor_csf_events(const mb_panthor_shared_t *MB_NONNULL s, size_t req_off,
                               size_t ack_off, uint32_t mask);
void mb_panthor_csf_ring_group(const mb_panthor_shared_t *MB_NONNULL s,
                               const mb_panthor_csf_iface_t *MB_NONNULL i, uint32_t g);
bool mb_panthor_csf_ack_global_idle(const mb_panthor_shared_t *MB_NONNULL s,
                                    const mb_panthor_csf_iface_t *MB_NONNULL i);
[[nodiscard]] mb_errno_t mb_panthor_csf_csg(const mb_panthor_shared_t *MB_NONNULL s,
                                            const mb_panthor_csf_iface_t *MB_NONNULL i, uint32_t g,
                                            mb_panthor_csf_blocks_t *MB_NONNULL out);
[[nodiscard]] mb_errno_t mb_panthor_csf_cs(const mb_panthor_shared_t *MB_NONNULL s,
                                           const mb_panthor_csf_iface_t *MB_NONNULL i, uint32_t g,
                                           uint32_t j, mb_panthor_csf_blocks_t *MB_NONNULL out);
uint64_t mb_panthor_csf_read64(const mb_panthor_shared_t *MB_NONNULL s, size_t off);
void mb_panthor_csf_write64(const mb_panthor_shared_t *MB_NONNULL s, size_t off, uint64_t v);
void mb_panthor_csf_program_stream(const mb_panthor_shared_t *MB_NONNULL s,
                                   const mb_panthor_csf_blocks_t *MB_NONNULL cs,
                                   const mb_panthor_csf_stream_t *MB_NONNULL st);
void mb_panthor_csf_stop_stream(const mb_panthor_shared_t *MB_NONNULL s,
                                const mb_panthor_csf_blocks_t *MB_NONNULL cs);
uint32_t mb_panthor_csf_endpoint(const mb_panthor_csf_group_t *MB_NONNULL g);
void mb_panthor_csf_start_group(const mb_panthor_shared_t *MB_NONNULL s,
                                const mb_panthor_csf_iface_t *MB_NONNULL i,
                                const mb_panthor_csf_blocks_t *MB_NONNULL csg,
                                const mb_panthor_csf_group_t *MB_NONNULL g, uint32_t streams,
                                uint32_t state);
void mb_panthor_csf_set_priority(const mb_panthor_shared_t *MB_NONNULL s,
                                 const mb_panthor_csf_iface_t *MB_NONNULL i,
                                 const mb_panthor_csf_blocks_t *MB_NONNULL csg,
                                 const mb_panthor_csf_group_t *MB_NONNULL g);
void mb_panthor_csf_stop_group(const mb_panthor_shared_t *MB_NONNULL s,
                               const mb_panthor_csf_blocks_t *MB_NONNULL csg, uint32_t state);
bool mb_panthor_csf_csg_acked(const mb_panthor_shared_t *MB_NONNULL s,
                              const mb_panthor_csf_blocks_t *MB_NONNULL csg, uint32_t mask);
uint32_t mb_panthor_csf_csg_state(const mb_panthor_shared_t *MB_NONNULL s,
                                  const mb_panthor_csf_blocks_t *MB_NONNULL csg);

/* ---------------- 10 ms Turn Scheduler & 5 s Job Watchdog ---------------- */

constexpr uint64_t MB_PT_TICK_NS = 10000000ULL;       /* 10 ms */
constexpr uint64_t MB_PT_STARVED_NS = 100000000ULL;   /* 100 ms */
constexpr uint64_t MB_PT_LIMIT_NS = 5000000000ULL;    /* 5 s */
constexpr uint64_t MB_PT_LOOK_NS = 1000000000ULL;     /* 1 s */
constexpr size_t MB_PT_AT_ONCE = 4U;
constexpr size_t MB_PT_PLAN_MAX_ENTRIES = 64U;
constexpr size_t MB_PT_PLAN_MAX_SLOTS = 16U;

typedef struct {
    uint8_t user;
    bool has_csg;
    uint8_t csg;
    uint64_t space_file;
    uint32_t space_vm;
    bool busy;
    uint64_t ran;
} mb_panthor_plan_entry_t;

typedef struct {
    size_t slots;
    size_t spaces;
} mb_panthor_plan_room_t;

typedef struct {
    size_t order[MB_PT_PLAN_MAX_SLOTS];
    size_t count;
    bool ahead;
} mb_panthor_plan_out_t;

void mb_panthor_plan(const mb_panthor_plan_entry_t *MB_NONNULL entries, size_t count,
                     mb_panthor_plan_room_t room, uint64_t now_ns, bool full_tick, bool due,
                     mb_panthor_plan_out_t *MB_NONNULL out);
size_t mb_panthor_pick_priorities(uint16_t kept_mask, size_t n, uint8_t *MB_NONNULL out_prios);
uint8_t mb_panthor_pick_csg_priority(uint16_t taken_mask, uint8_t user_prio);

typedef struct {
    uint8_t user;
    uint8_t csg;
} mb_panthor_rank_t;

enum mb_panthor_watch_look : uint8_t {
    MB_PANTHOR_LOOK_IDLE = 0,
    MB_PANTHOR_LOOK_UNTIL = 1,
    MB_PANTHOR_LOOK_OVERDUE = 2,
};

typedef struct {
    uint64_t done;
    uint64_t at;
    uint64_t ran;
} mb_panthor_watch_t;

bool mb_panthor_held_back(mb_panthor_rank_t me, const mb_panthor_rank_t *MB_NONNULL all,
                          size_t count);
enum mb_panthor_watch_look mb_panthor_watch_look(mb_panthor_watch_t *MB_NONNULL w, uint64_t done,
                                                 uint64_t issued, bool could_run, uint64_t now_ns,
                                                 uint64_t *MB_NULLABLE out_until);

/* ---------------- Mali-G720 CSF + LPAE Hardware Simulator ---------------- */

typedef struct {
    void *MB_NULLABLE ctx;
    bool (*MB_NONNULL read_phys)(void *MB_NULLABLE ctx, uint64_t pa, void *MB_NONNULL dst,
                                 size_t len);
    bool (*MB_NONNULL write_phys)(void *MB_NULLABLE ctx, uint64_t pa, const void *MB_NONNULL src,
                                  size_t len);
} mb_panthor_phys_ops_t;

constexpr size_t MB_PT_SIM_MAX_CSG = 8U;
constexpr size_t MB_PT_SIM_MAX_CS = 8U;
constexpr size_t MB_PT_SIM_MAX_AS = 8U;
constexpr size_t MB_PT_SIM_WORK_REGS = 128U;

typedef struct {
    bool active;
    bool paused_oom;
    bool in_call;
    uint64_t ring_va;
    uint32_t ring_size;
    uint64_t user_in_va;
    uint64_t user_out_va;
    uint64_t extract;
    uint64_t job_pc;
    uint64_t job_end;
    uint64_t call_va;
    uint32_t call_pc;
    uint32_t call_len;
    uint8_t priority;
    uint8_t doorbell;
    uint64_t regs[MB_PT_SIM_WORK_REGS];
} mb_pt_sim_stream_t;

typedef struct {
    bool active;
    uint8_t csg_priority;
    uint32_t as_slot;
    uint64_t suspend_va;
    uint64_t protm_suspend_va;
    mb_pt_sim_stream_t streams[MB_PT_SIM_MAX_CS];
} mb_pt_sim_csg_t;

typedef struct {
    mb_panthor_phys_ops_t phys;
    bool dead;
    bool l2_ready;
    uint32_t coherency_proto;
    uint32_t sysc_pbha3;
    uint32_t sysc_alloc[8];
    uint32_t mcu_control;
    uint32_t mcu_status;
    uint32_t gpu_int_raw;
    uint32_t gpu_int_mask;
    uint32_t job_int_raw;
    uint32_t job_int_mask;
    uint32_t mmu_int_raw;
    uint32_t mmu_int_mask;
    uint32_t gpu_fault_status;
    uint64_t gpu_fault_addr;
    uint64_t timestamp_ticks;
    uint64_t cycle_count;
    uint64_t as_transtab[MB_PT_SIM_MAX_AS];
    uint64_t as_memattr[MB_PT_SIM_MAX_AS];
    uint64_t as_transcfg[MB_PT_SIM_MAX_AS];
    uint64_t as_lockaddr[MB_PT_SIM_MAX_AS];
    uint32_t as_faultstatus[MB_PT_SIM_MAX_AS];
    uint64_t as_faultaddr[MB_PT_SIM_MAX_AS];
    uint32_t rcsu_pgctrl;
    uint32_t rcsu_fuses;
    mb_pt_sim_csg_t csgs[MB_PT_SIM_MAX_CSG];
    void (*MB_NULLABLE on_irq)(void *MB_NULLABLE irq_ctx, uint32_t line);
    void *MB_NULLABLE irq_ctx;
} mb_panthor_sim_t;

void mb_panthor_sim_init(mb_panthor_sim_t *MB_NONNULL sim, mb_panthor_phys_ops_t phys);
mb_panthor_regs_t mb_panthor_sim_regs(mb_panthor_sim_t *MB_NONNULL sim);
void mb_panthor_sim_step(mb_panthor_sim_t *MB_NONNULL sim, uint32_t budget_insns);

#endif /* MB_LIB_PANTHOR_H */
