/* SPDX-License-Identifier: BSD-2-Clause */
/* Copyright (c) 2026, James R Kane */
/*
 * Pure C23 Power Management State Machines (docs/lld/islands.md,
 * docs/lld/thermal-budget.md):
 *   - Power islands, ordered recipes, shared step refcounting, dependency
 *     chains, break-even idle timers, and step-k failure rollback
 *   - SCMI v2.0 firmware response bounds checking & decoding
 *   - Performance domains & OPP selection
 *   - Multi-sensor thermal group PID controller, cross-engine power budget
 *     allocator, fan cooling curve, and critical emergency trip
 * Zero raw-boundary lines; zero floating-point operations.
 */

#ifndef MB_LIB_POWER_H
#define MB_LIB_POWER_H

#include <mb/types.h>

/* ---------------- Constants ---------------- */

constexpr uint16_t MB_ISLAND_NONE = 0xffffU;
constexpr size_t MB_MAX_ISLANDS = 32U;
constexpr size_t MB_MAX_ISLAND_STEPS = 12U;
constexpr size_t MB_MAX_SHARED_STEPS = 64U;

constexpr size_t MB_MAX_OPPS = 16U;
constexpr size_t MB_MAX_PERF_DOMAINS = 12U;
constexpr size_t MB_MAX_GROUP_SENSORS = 8U;
constexpr size_t MB_MAX_GROUP_DOMAINS = 8U;

/* ---------------- Power Islands ---------------- */

enum mb_island_state : uint8_t {
    MB_ISLAND_OFF = 0,
    MB_ISLAND_POWERING_UP = 1,
    MB_ISLAND_ON = 2,
    MB_ISLAND_IDLE_WAIT = 3,
    MB_ISLAND_POWERING_DOWN = 4,
    MB_ISLAND_FAILED = 5,
};

enum mb_power_step_tag : uint8_t {
    MB_PSTEP_DOMAIN = 0,
    MB_PSTEP_RAIL = 1,
    MB_PSTEP_CLOCK = 2,
    MB_PSTEP_RESET = 3,
    MB_PSTEP_REG_UPDATE = 4,
    MB_PSTEP_SETTLE_US = 5,
    MB_PSTEP_ACPI_METHOD = 6,
};

typedef struct {
    enum mb_power_step_tag tag;
    uint16_t shared_key; /* 0 = private; 1..MB_MAX_SHARED_STEPS-1 = shared refcounted */
    uint32_t id;
    uint64_t arg0;
    uint64_t arg1;
    uint64_t arg2;
} mb_power_step_t;

typedef struct {
    mb_errno_t (*MB_NULLABLE step_up)(void *MB_NULLABLE ctx, const mb_power_step_t *MB_NONNULL st);
    void (*MB_NULLABLE step_down)(void *MB_NULLABLE ctx, const mb_power_step_t *MB_NONNULL st);
    void (*MB_NULLABLE pre_power_down)(void *MB_NULLABLE ctx, uint16_t island_id);
} mb_power_step_ops_t;

typedef struct {
    char name[24];
    uint16_t parent_id;      /* MB_ISLAND_NONE for root island */
    uint64_t breakeven_us;   /* Idle delay before powering down */
    uint32_t active_mw;      /* Nominal active power draw (mW) */
    uint32_t idle_mw;        /* Nominal power draw while ON but idle (mW) */
    bool always_on;
    bool boot_on;            /* Inherited ON from UEFI/firmware at boot */
    uint8_t step_count;
    mb_power_step_t steps[MB_MAX_ISLAND_STEPS];
} mb_island_desc_t;

typedef struct {
    bool used;
    uint16_t id;
    mb_island_desc_t desc;
    enum mb_island_state state;
    uint32_t hold_count;
    uint64_t idle_deadline_us;
    uint64_t up_count;
    uint64_t down_count;
    uint64_t cancel_count;
    uint64_t fail_count;
    uint8_t failed_step;
    mb_errno_t failed_err;
} mb_island_t;

typedef struct {
    mb_island_t islands[MB_MAX_ISLANDS];
    uint16_t count;
    uint32_t shared_refs[MB_MAX_SHARED_STEPS];
    mb_power_step_ops_t ops;
    void *MB_NULLABLE ops_ctx;
} mb_island_mgr_t;

typedef struct {
    uint32_t total;
    uint32_t on_count;
    uint32_t idle_wait_count;
    uint32_t off_count;
    uint32_t failed_count;
    uint64_t total_transitions;
    uint32_t active_power_mw;
    uint32_t idle_power_mw;
} mb_island_summary_t;

void mb_island_mgr_init(mb_island_mgr_t *MB_NONNULL mgr, const mb_power_step_ops_t *MB_NULLABLE ops,
                        void *MB_NULLABLE ops_ctx);
[[nodiscard]] mb_errno_t mb_island_register(mb_island_mgr_t *MB_NONNULL mgr,
                                            const mb_island_desc_t *MB_NONNULL desc,
                                            uint16_t *MB_NONNULL out_id);
uint16_t mb_island_find_by_name(const mb_island_mgr_t *MB_NONNULL mgr, const char *MB_NONNULL name);
[[nodiscard]] mb_errno_t mb_island_hold_sync(mb_island_mgr_t *MB_NONNULL mgr, uint16_t id,
                                             uint64_t now_us);
[[nodiscard]] mb_errno_t mb_island_release_at(mb_island_mgr_t *MB_NONNULL mgr, uint16_t id,
                                              uint64_t now_us);
uint32_t mb_island_tick(mb_island_mgr_t *MB_NONNULL mgr, uint64_t now_us);
[[nodiscard]] mb_errno_t mb_island_reset_failed(mb_island_mgr_t *MB_NONNULL mgr, uint16_t id);
uint32_t mb_island_power_down_all(mb_island_mgr_t *MB_NONNULL mgr, uint64_t now_us);
void mb_island_get_stats(const mb_island_mgr_t *MB_NONNULL mgr, mb_island_summary_t *MB_NONNULL out);
const char *MB_NONNULL mb_island_state_name(enum mb_island_state st);

/* ---------------- SCMI v2.0 Reply Validation & Decoding ---------------- */

constexpr uint8_t MB_SCMI_PROTO_BASE = 0x10U;
constexpr uint8_t MB_SCMI_PROTO_POWER = 0x11U;
constexpr uint8_t MB_SCMI_PROTO_PERF = 0x13U;
constexpr uint8_t MB_SCMI_PROTO_CLOCK = 0x14U;
constexpr uint8_t MB_SCMI_PROTO_SENSOR = 0x15U;
constexpr uint8_t MB_SCMI_PROTO_RESET = 0x16U;

typedef struct {
    int32_t status;
    uint32_t header;
    size_t payload_words;
    uint32_t payload[8];
} mb_scmi_reply_t;

[[nodiscard]] mb_errno_t mb_scmi_validate_reply(const uint32_t *MB_NULLABLE words, size_t max_words,
                                                uint32_t expected_hdr, uint32_t rlen_bytes,
                                                mb_scmi_reply_t *MB_NONNULL out);
[[nodiscard]] mb_errno_t mb_scmi_decode_u32(const mb_scmi_reply_t *MB_NONNULL rep, size_t idx,
                                            uint32_t *MB_NONNULL out);
[[nodiscard]] mb_errno_t mb_scmi_decode_u64(const mb_scmi_reply_t *MB_NONNULL rep, size_t idx,
                                            uint64_t *MB_NONNULL out);
[[nodiscard]] mb_errno_t mb_scmi_decode_sensor_mc(const mb_scmi_reply_t *MB_NONNULL rep,
                                                  int32_t *MB_NONNULL out_mc);

/* ---------------- Performance Domains & Thermal Budget ---------------- */

enum mb_engine_kind : uint8_t {
    MB_ENG_CPU_PERF = 0,
    MB_ENG_CPU_MID = 1,
    MB_ENG_CPU_EFF = 2,
    MB_ENG_GPU = 3,
    MB_ENG_NPU = 4,
    MB_ENG_VPU = 5,
    MB_ENG_DISPLAY = 6,
};

enum mb_thermal_state : uint8_t {
    MB_THERM_NORMAL = 0,
    MB_THERM_PASSIVE = 1,
    MB_THERM_HOT = 2,
    MB_THERM_CRITICAL = 3,
};

typedef struct {
    uint32_t freq_khz;
    uint32_t voltage_mv;
    uint32_t power_mw;
    uint16_t capacity; /* 1..1024 */
} mb_opp_t;

typedef struct {
    bool used;
    char name[24];
    enum mb_engine_kind kind;
    uint16_t island_id;
    uint32_t scmi_perf_id;
    uint32_t weight;       /* Relative priority weight (1..1000) */
    uint8_t opp_count;
    mb_opp_t opps[MB_MAX_OPPS];

    /* Dynamic policy state */
    uint8_t demand_pct;    /* 0..100 */
    uint32_t user_min_khz;
    uint32_t user_max_khz;
    uint32_t budget_mw;    /* Current thermal budget grant */
    uint8_t cur_opp;
    uint32_t cur_freq_khz;
    uint32_t cur_power_mw;
    uint16_t cur_capacity;
} mb_perf_domain_t;

typedef struct {
    bool used;
    char name[24];
    uint32_t scmi_sensor_id;
    int32_t temp_mc;      /* Millidegrees Celsius */
    bool faulted;
    uint8_t fault_streak;
} mb_thermal_sensor_t;

typedef struct {
    char name[24];
    int32_t passive_mc;
    int32_t hot_mc;
    int32_t critical_mc;
    int32_t fan_on_mc;
    int32_t hysteresis_mc;

    uint32_t sustainable_mw;
    uint32_t min_budget_mw;
    uint32_t max_budget_mw;

    int32_t kp; /* Proportional gain (mW per °C, scaled x1) */
    int32_t ki; /* Integral gain (mW per °C*step, scaled x1/10) */
    int32_t kd; /* Derivative gain */

    enum mb_thermal_state state;
    int32_t peak_temp_mc;
    int32_t prev_temp_mc;
    int32_t integral_mc;
    uint32_t group_budget_mw;
    uint32_t allocated_mw;
    uint8_t fan_pct;
    uint32_t poll_interval_ms;
    uint64_t trip_count;
    bool emergency_shutdown;
    bool any_sensor_fault;

    uint8_t sensor_count;
    mb_thermal_sensor_t sensors[MB_MAX_GROUP_SENSORS];

    uint8_t domain_count;
    mb_perf_domain_t domains[MB_MAX_GROUP_DOMAINS];
} mb_thermal_group_t;

void mb_perf_domain_init(mb_perf_domain_t *MB_NONNULL dom, const char *MB_NONNULL name,
                         enum mb_engine_kind kind, uint16_t island_id, uint32_t scmi_perf_id,
                         uint32_t weight, const mb_opp_t *MB_NONNULL opps, uint8_t opp_count);
uint8_t mb_perf_domain_select_opp(mb_perf_domain_t *MB_NONNULL dom, bool thermally_clamped);

void mb_thermal_group_init(mb_thermal_group_t *MB_NONNULL grp, const char *MB_NONNULL name,
                           int32_t passive_mc, int32_t hot_mc, int32_t critical_mc,
                           uint32_t sustainable_mw, uint32_t min_mw, uint32_t max_mw);
[[nodiscard]] mb_errno_t mb_thermal_group_add_sensor(mb_thermal_group_t *MB_NONNULL grp,
                                                     const char *MB_NONNULL name,
                                                     uint32_t scmi_sensor_id,
                                                     int32_t initial_mc,
                                                     uint8_t *MB_NULLABLE out_idx);
[[nodiscard]] mb_errno_t mb_thermal_group_add_domain(mb_thermal_group_t *MB_NONNULL grp,
                                                     const mb_perf_domain_t *MB_NONNULL dom,
                                                     uint8_t *MB_NULLABLE out_idx);
[[nodiscard]] mb_errno_t mb_thermal_group_update_sensor(mb_thermal_group_t *MB_NONNULL grp,
                                                        uint8_t idx, int32_t temp_mc,
                                                        bool read_ok);
void mb_thermal_group_set_demand(mb_thermal_group_t *MB_NONNULL grp, uint8_t dom_idx,
                                 uint8_t demand_pct);
void mb_thermal_group_set_user_limit(mb_thermal_group_t *MB_NONNULL grp, uint8_t dom_idx,
                                     uint32_t min_khz, uint32_t max_khz);
void mb_thermal_group_step(mb_thermal_group_t *MB_NONNULL grp,
                           const mb_island_mgr_t *MB_NULLABLE islands);
void mb_thermal_group_reset_emergency(mb_thermal_group_t *MB_NONNULL grp);
const char *MB_NONNULL mb_thermal_state_name(enum mb_thermal_state st);

#endif /* MB_LIB_POWER_H */
