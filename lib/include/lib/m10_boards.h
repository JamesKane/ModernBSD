/* SPDX-License-Identifier: BSD-2-Clause */
/* Copyright (c) 2026, James R Kane */
/*
 * Layer 2 Pure Hardware Engines for Milestone M10 Remaining Boards:
 *   - Apple SMC (MacPro6,1) key/type codecs, bounded fan clamp, fail-safe
 *     sensor fault policy, and mandatory auto-fan restoration
 *   - Mac Pro 6,1 Unified Thermal Core (1x Xeon E5 v2 + 2x FirePro D700
 *     sharing one heatsink and one SMC fan)
 *   - StarFive VisionFive 2 (JH7110): SiFive L2 CCache uncached alias guard,
 *     PMU domain sequencer (blocking domains 0/1 off), 1500 MHz PMIC voltage
 *     interlock, and temperature ADC decoder
 *   - Dell OptiPlex 3060 / Intel AHCI-in-RAID mode matcher & ATA IDENTIFY parser
 *   - Z690 Alder Lake hybrid P/E core capacity mapper
 * Zero raw-boundary lines; zero heap allocations; zero floating-point.
 */

#ifndef MB_LIB_M10_BOARDS_H
#define MB_LIB_M10_BOARDS_H

#include <mb/types.h>

/* ==================== Apple SMC & Mac Pro 6,1 Thermal Core ==================== */

constexpr uint16_t MB_ASMC_PORT_DATA = 0x300U;
constexpr uint16_t MB_ASMC_PORT_CMD = 0x304U;
constexpr uint8_t MB_ASMC_CMD_READ = 0x10U;
constexpr uint8_t MB_ASMC_CMD_WRITE = 0x11U;
constexpr uint8_t MB_ASMC_CMD_KEY_IDX = 0x12U;
constexpr uint8_t MB_ASMC_CMD_KEY_INFO = 0x13U;

constexpr uint16_t MB_MACPRO61_FAN_DEFAULT_MIN = 790U;
constexpr uint16_t MB_MACPRO61_FAN_DEFAULT_MAX = 1900U;

typedef struct {
    uint16_t fw_min_rpm;
    uint16_t max_rpm;
    uint16_t target_rpm;
    uint16_t manual_mask;
    uint32_t sensor_fault_count;
    bool failsafe_hot;
    bool auto_restored;
    bool jammed;
} mb_asmc_state_t;

typedef struct {
    /* Inputs */
    int32_t cpu_temp_mc;
    int32_t gpu0_temp_mc;
    int32_t gpu1_temp_mc;
    bool sensor_fault;
    uint8_t cpu_demand_pct;
    uint8_t gpu0_demand_pct;
    uint8_t gpu1_demand_pct;
    /* Config */
    int32_t passive_mc;
    int32_t hot_mc;
    int32_t critical_mc;
    uint32_t sustainable_mw;
    uint32_t min_budget_mw;
    uint32_t max_budget_mw;
    uint16_t fan_min_rpm;
    uint16_t fan_max_rpm;
    /* Outputs */
    int32_t peak_temp_mc;
    uint32_t group_budget_mw;
    uint32_t cpu_budget_mw;
    uint32_t gpu0_budget_mw;
    uint32_t gpu1_budget_mw;
    bool gpu0_plimit;
    bool gpu1_plimit;
    uint16_t fan_target_rpm;
    uint8_t fan_pct;
    bool emergency_trip;
} mb_macpro61_core_t;

[[nodiscard]] mb_errno_t mb_asmc_decode_sp78(const uint8_t b[MB_NONNULL static 2],
                                             int32_t *MB_NONNULL out_mc);
uint16_t mb_asmc_decode_fpe2(const uint8_t b[MB_NONNULL static 2]);
void mb_asmc_encode_fpe2(uint16_t rpm, uint8_t out[MB_NONNULL static 2]);
[[nodiscard]] mb_errno_t mb_asmc_clamp_fan_rpm(int32_t req_rpm, uint16_t min_rpm, uint16_t max_rpm,
                                               uint16_t *MB_NONNULL out_rpm);
void mb_asmc_state_init(mb_asmc_state_t *MB_NONNULL st, uint16_t fw_min_rpm, uint16_t max_rpm);
[[nodiscard]] mb_errno_t mb_asmc_set_fan_manual(mb_asmc_state_t *MB_NONNULL st, uint8_t fan_idx,
                                                bool manual, int32_t target_rpm,
                                                uint16_t *MB_NONNULL out_applied_rpm);
void mb_asmc_note_sensor_result(mb_asmc_state_t *MB_NONNULL st, bool valid, int32_t temp_mc);
void mb_asmc_restore_auto(mb_asmc_state_t *MB_NONNULL st);

void mb_macpro61_core_init(mb_macpro61_core_t *MB_NONNULL c);
void mb_macpro61_core_step(mb_macpro61_core_t *MB_NONNULL c);

/* ==================== StarFive VisionFive 2 (JH7110) ==================== */

constexpr uint64_t MB_JH7110_DRAM_BASE = 0x040000000ULL;
constexpr uint64_t MB_JH7110_DRAM_END = 0x240000000ULL; /* 8 GiB window */
constexpr uint64_t MB_JH7110_UNCACHED_OFFSET = 0x400000000ULL;
constexpr uint64_t MB_JH7110_CCACHE_BASE = 0x02010000ULL;
constexpr uint32_t MB_JH7110_CCACHE_FLUSH64 = 0x200U;
constexpr uint64_t MB_JH7110_PMU_BASE = 0x17030000ULL;

constexpr uint8_t MB_JH7110_PMU_SYSTOP = 0U; /* Always-on: NEVER turn off */
constexpr uint8_t MB_JH7110_PMU_CPU = 1U;    /* Always-on: NEVER turn off */
constexpr uint8_t MB_JH7110_PMU_GPUA = 2U;
constexpr uint8_t MB_JH7110_PMU_VDEC = 3U;
constexpr uint8_t MB_JH7110_PMU_VOUT = 4U;
constexpr uint8_t MB_JH7110_PMU_ISP = 5U;
constexpr uint8_t MB_JH7110_PMU_VENC = 6U;

typedef struct {
    bool noop;
    uint32_t domain_bit;
    uint32_t sw_reg_off;    /* 0x0C (on) or 0x10 (off) */
    uint32_t enc_seq[3];    /* 0xFF, 0x05/0x0A, 0x50/0xA0 written to 0x44 */
    bool want_on;
} mb_jh7110_pmu_seq_t;

typedef struct {
    uint32_t granted_khz;
    uint32_t target_mv;
    uint8_t cpu_divider;
    bool voltage_first; /* true when ramping up */
    bool blocked_1500mhz;
} mb_jh7110_dvfs_plan_t;

[[nodiscard]] mb_errno_t mb_jh7110_uncached_alias(uint64_t pa, uint64_t *MB_NONNULL out_alias);
[[nodiscard]] mb_errno_t mb_jh7110_pmu_plan(uint8_t domain_id, bool turn_on, uint32_t cur_mode,
                                            mb_jh7110_pmu_seq_t *MB_NONNULL out);
[[nodiscard]] mb_errno_t mb_jh7110_dvfs_select(uint32_t cur_khz, uint32_t req_khz, bool pmic_ready,
                                               uint32_t dcdc2_mv, uint32_t pll0_khz,
                                               mb_jh7110_dvfs_plan_t *MB_NONNULL out);
int32_t mb_jh7110_temp_adc_to_mc(uint32_t adc_raw);

/* ==================== OptiPlex 3060 AHCI-RAID & Z690 Hybrid ==================== */

bool mb_ahci_is_supported_pci(uint16_t vid, uint16_t did, uint8_t cls, uint8_t sub, uint8_t progif,
                              bool *MB_NULLABLE out_raid_mode);
void mb_ahci_identify_parse(const uint16_t words[MB_NONNULL static 256],
                            uint64_t *MB_NONNULL out_sectors, uint32_t *MB_NONNULL out_sec_sz,
                            char model[MB_NONNULL static 41]);
uint16_t mb_x86_hybrid_capacity(uint8_t core_type);

#endif /* MB_LIB_M10_BOARDS_H */
