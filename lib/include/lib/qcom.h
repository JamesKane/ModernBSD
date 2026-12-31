/* SPDX-License-Identifier: BSD-2-Clause */
/* Copyright (c) 2026, James R Kane */
/*
 * Layer 2 Pure Qualcomm SC8280XP (Radxa Dragon Q8B) Services Engine
 * (docs/lld/qualcomm-services.md):
 *   - Command DB (0x0C0330DB) parser, ARC vlvl->hlvl resolver, synthetic builder
 *   - RPMh Apps RSC DRV 2 active TCS (AMC) state machine & VRM collision guard
 *   - TrustZone SCM SMC64 FNID/arginfo/status codec & PAS lifecycle state machine
 *   - SMEM v12 ($TOC / SIII / $PRT dual-heap) validator, lookup, allocator, socinfo
 *   - GLINK SMEM native ring & 16-byte command packet codec
 *   - EPSS 40-entry CPU DVFS LUT parser (Silver/Gold) & TSENS v2 temperature decoder
 * Zero raw-boundary lines; zero heap allocations; host-testable and fuzzable.
 */

#ifndef MB_LIB_QCOM_H
#define MB_LIB_QCOM_H

#include <mb/types.h>

constexpr uint32_t MB_QCOM_SOC_SC8280XP = 449U;
constexpr uint32_t MB_QCOM_CMD_DB_MAGIC = 0x0c0330dbU;
constexpr uint32_t MB_QCOM_SMEM_VERSION_12 = 12U;
constexpr uint16_t MB_QCOM_SMEM_CANARY = 0xa5a5U;
constexpr uint16_t MB_QCOM_SMEM_HOST_APPS = 0U;
constexpr uint16_t MB_QCOM_SMEM_HOST_ADSP = 2U;
constexpr uint16_t MB_QCOM_SMEM_HOST_CDSP = 5U;
constexpr uint16_t MB_QCOM_SMEM_HOST_GLOBAL = 0xfffeU;
constexpr uint16_t MB_QCOM_SMEM_ITEM_SOCINFO = 137U;
constexpr uint16_t MB_QCOM_SMEM_ITEM_GLINK_FIFO = 478U;
constexpr uint16_t MB_QCOM_SMEM_ITEM_GLINK_TX = 479U;
constexpr uint16_t MB_QCOM_SMEM_ITEM_GLINK_RX = 480U;

constexpr uint8_t MB_QCOM_RPMH_ACTIVE_TCS = 2U;
constexpr uint8_t MB_QCOM_RPMH_MAX_CMDS = 16U;
constexpr size_t MB_QCOM_EPSS_MAX_OPPS = 40U;

/* SC8280XP PAS IDs. */
constexpr uint32_t MB_QCOM_PAS_ADSP = 1U;
constexpr uint32_t MB_QCOM_PAS_GPU_ZAP = 13U;
constexpr uint32_t MB_QCOM_PAS_NSP0 = 18U;
constexpr uint32_t MB_QCOM_PAS_NSP1 = 30U;

/* SCM Service IDs & Command IDs. */
constexpr uint8_t MB_QCOM_SCM_SVC_BOOT = 0x01U;
constexpr uint8_t MB_QCOM_SCM_SVC_PIL = 0x02U;
constexpr uint8_t MB_QCOM_SCM_SVC_INFO = 0x06U;
constexpr uint8_t MB_QCOM_SCM_SVC_MP = 0x0cU;

constexpr uint8_t MB_QCOM_SCM_PIL_INIT_IMAGE = 0x01U;
constexpr uint8_t MB_QCOM_SCM_PIL_MEM_SETUP = 0x02U;
constexpr uint8_t MB_QCOM_SCM_PIL_AUTH_RESET = 0x05U;
constexpr uint8_t MB_QCOM_SCM_PIL_SHUTDOWN = 0x06U;
constexpr uint8_t MB_QCOM_SCM_PIL_IS_SUPPORTED = 0x07U;
constexpr uint8_t MB_QCOM_SCM_INFO_IS_AVAIL = 0x01U;

/* SCM argument type codes (2 bits each). */
constexpr uint8_t MB_QCOM_SCM_VAL = 0U;
constexpr uint8_t MB_QCOM_SCM_RO = 1U;
constexpr uint8_t MB_QCOM_SCM_RW = 2U;
constexpr uint8_t MB_QCOM_SCM_BUFVAL = 3U;

/* GLINK native command IDs. */
constexpr uint16_t MB_QCOM_GLINK_CMD_VERSION = 0U;
constexpr uint16_t MB_QCOM_GLINK_CMD_VERSION_ACK = 1U;
constexpr uint16_t MB_QCOM_GLINK_CMD_OPEN = 2U;
constexpr uint16_t MB_QCOM_GLINK_CMD_CLOSE = 3U;
constexpr uint16_t MB_QCOM_GLINK_CMD_OPEN_ACK = 4U;
constexpr uint16_t MB_QCOM_GLINK_CMD_TX_DATA = 9U;
constexpr uint16_t MB_QCOM_GLINK_CMD_RX_DONE = 11U;

enum mb_qcom_cmd_db_slave : uint8_t {
    MB_QCOM_SLV_INVALID = 0,
    MB_QCOM_SLV_ARC = 3,
    MB_QCOM_SLV_VRM = 4,
    MB_QCOM_SLV_BCM = 5,
};

enum mb_qcom_rpmh_tcs_state : uint8_t {
    MB_QCOM_TCS_IDLE = 0,
    MB_QCOM_TCS_ARMED = 1,
    MB_QCOM_TCS_INFLIGHT = 2,
    MB_QCOM_TCS_TIMED_OUT = 3,
};

enum mb_qcom_pas_state : uint8_t {
    MB_QCOM_PAS_OFF = 0,
    MB_QCOM_PAS_INIT_IMAGE = 1,
    MB_QCOM_PAS_MEM_READY = 2,
    MB_QCOM_PAS_RUNNING = 3,
    MB_QCOM_PAS_FAILED = 4,
};

enum mb_qcom_glink_ch_state : uint8_t {
    MB_QCOM_GLINK_CLOSED = 0,
    MB_QCOM_GLINK_LOCAL_OPEN = 1,
    MB_QCOM_GLINK_OPEN = 2,
    MB_QCOM_GLINK_CLOSING = 3,
};

typedef struct {
    char name[9];
    enum mb_qcom_cmd_db_slave slave_id;
    uint32_t addr;
    uint16_t aux_len;
    uint8_t aux[32];
} mb_qcom_cmd_db_entry_t;

typedef struct {
    uint32_t addr;
    uint32_t data;
    bool is_write;
    bool resp_req;
} mb_qcom_rpmh_cmd_t;

typedef struct {
    enum mb_qcom_rpmh_tcs_state state;
    uint8_t cmd_count;
    uint32_t addrs[MB_QCOM_RPMH_MAX_CMDS];
    uint32_t datas[MB_QCOM_RPMH_MAX_CMDS];
} mb_qcom_rpmh_tcs_t;

typedef struct {
    mb_qcom_rpmh_tcs_t tcs[MB_QCOM_RPMH_ACTIVE_TCS];
    uint64_t tx_total;
    uint64_t conflicts_blocked;
    uint64_t timeouts;
} mb_qcom_rpmh_ctrl_t;

typedef struct {
    uint32_t version;
    uint32_t num_partitions;
    uint32_t smem_size;
    uint32_t base_addr;
    uint16_t max_items;
} mb_qcom_smem_info_t;

typedef struct {
    uint32_t fmt;
    uint32_t id;
    uint32_t ver_major;
    uint32_t ver_minor;
    char build_id[32];
} mb_qcom_socinfo_t;

typedef struct {
    uint16_t cmd;
    uint16_t param1;
    uint32_t param2;
    uint32_t param3;
    uint32_t param4;
} mb_qcom_glink_cmd_t;

typedef struct {
    uint32_t freq_khz;
    uint16_t volt_mv;
    uint8_t l_val;
    bool src_pll;
} mb_qcom_epss_opp_t;

typedef struct {
    uint8_t count;
    mb_qcom_epss_opp_t opps[MB_QCOM_EPSS_MAX_OPPS];
} mb_qcom_epss_lut_t;

/* Command DB */
[[nodiscard]] mb_errno_t mb_qcom_cmd_db_validate(mb_span_t blob);
[[nodiscard]] mb_errno_t mb_qcom_cmd_db_lookup(mb_span_t blob, const char *MB_NONNULL name,
                                               mb_qcom_cmd_db_entry_t *MB_NONNULL out);
[[nodiscard]] mb_errno_t mb_qcom_arc_vlvl_to_hlvl(const mb_qcom_cmd_db_entry_t *MB_NONNULL entry,
                                                  uint16_t req_vlvl, uint32_t *MB_NONNULL out_hlvl);
[[nodiscard]] mb_errno_t mb_qcom_cmd_db_build_sc8280xp(uint8_t *MB_NONNULL buf, size_t cap,
                                                       size_t *MB_NONNULL out_len);

/* RPMh Apps RSC DRV 2 */
bool mb_qcom_rpmh_addr_conflicts(uint32_t addr_a, uint32_t addr_b);
uint32_t mb_qcom_rpmh_msgid(bool is_write, bool resp_req);
void mb_qcom_rpmh_init(mb_qcom_rpmh_ctrl_t *MB_NONNULL ctrl);
[[nodiscard]] mb_errno_t mb_qcom_rpmh_begin(mb_qcom_rpmh_ctrl_t *MB_NONNULL ctrl,
                                            const mb_qcom_rpmh_cmd_t *MB_NONNULL cmds,
                                            uint8_t count, uint8_t *MB_NONNULL out_tcs);
[[nodiscard]] mb_errno_t mb_qcom_rpmh_complete(mb_qcom_rpmh_ctrl_t *MB_NONNULL ctrl, uint8_t tcs_id,
                                               bool timed_out);

/* SCM SMC64 & PAS */
uint32_t mb_qcom_scm_fnid(bool atomic, uint8_t svc, uint8_t cmd);
uint32_t mb_qcom_scm_arginfo(uint8_t nargs, const uint8_t *MB_NULLABLE types);
mb_errno_t mb_qcom_scm_status_to_errno(int32_t scm_status);
[[nodiscard]] mb_errno_t mb_qcom_pas_transition(enum mb_qcom_pas_state *MB_NONNULL st,
                                                uint8_t pil_cmd);

/* SMEM v12 */
[[nodiscard]] mb_errno_t mb_qcom_smem_init_synthetic(uint8_t *MB_NONNULL buf, size_t len);
[[nodiscard]] mb_errno_t mb_qcom_smem_validate(mb_span_t smem, mb_qcom_smem_info_t *MB_NONNULL out);
[[nodiscard]] mb_errno_t mb_qcom_smem_find_item(mb_span_t smem, uint16_t remote_host,
                                                uint16_t item_id, mb_span_t *MB_NONNULL out);
[[nodiscard]] mb_errno_t mb_qcom_smem_alloc_uncached(uint8_t *MB_NONNULL smem, size_t smem_len,
                                                     uint16_t remote_host, uint16_t item_id,
                                                     uint32_t req_size,
                                                     uint32_t *MB_NONNULL out_offset);
[[nodiscard]] mb_errno_t mb_qcom_smem_parse_socinfo(mb_span_t item,
                                                    mb_qcom_socinfo_t *MB_NONNULL out);

/* GLINK Native SMEM Transport */
void mb_qcom_glink_encode_cmd(const mb_qcom_glink_cmd_t *MB_NONNULL cmd,
                              uint8_t out[MB_NONNULL static 16]);
void mb_qcom_glink_decode_cmd(const uint8_t in[MB_NONNULL static 16],
                              mb_qcom_glink_cmd_t *MB_NONNULL out);
uint32_t mb_qcom_glink_ring_used(uint32_t head, uint32_t tail, uint32_t ring_sz);
uint32_t mb_qcom_glink_ring_free(uint32_t head, uint32_t tail, uint32_t ring_sz);
[[nodiscard]] mb_errno_t mb_qcom_glink_ring_push(uint8_t *MB_NONNULL ring, uint32_t ring_sz,
                                                 uint32_t *MB_NONNULL head, uint32_t tail,
                                                 const void *MB_NONNULL data, uint32_t len);
[[nodiscard]] mb_errno_t mb_qcom_glink_ring_pop(const uint8_t *MB_NONNULL ring, uint32_t ring_sz,
                                                uint32_t head, uint32_t *MB_NONNULL tail,
                                                void *MB_NONNULL out, uint32_t len);

/* EPSS CPU DVFS & TSENS v2 */
void mb_qcom_epss_parse_lut(const uint32_t *MB_NONNULL freq_words,
                            const uint32_t *MB_NONNULL volt_words, size_t max_entries,
                            mb_qcom_epss_lut_t *MB_NONNULL out);
void mb_qcom_epss_build_sc8280xp(bool gold_cluster, uint32_t freq_words[MB_NONNULL static 40],
                                 uint32_t volt_words[MB_NONNULL static 40]);
[[nodiscard]] mb_errno_t mb_qcom_tsens_decode(uint32_t status_reg, int32_t *MB_NONNULL out_mc);

#endif /* MB_LIB_QCOM_H */
