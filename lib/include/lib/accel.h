/* SPDX-License-Identifier: BSD-2-Clause */
/* Copyright (c) 2026, James R Kane */
/*
 * Pure C23 Graphics, Display, Fence, Wound/Wait Lock, Media, and Heterogeneous
 * QoS library (docs/lld/drm-core.md, drm-buffers.md, display-chain.md,
 * media-interface.md). Compiled identically for kernel, host ASan/UBSan tests,
 * libFuzzer, and check/ concurrency models. Zero raw-boundary lines; zero FP.
 */

#ifndef MB_LIB_ACCEL_H
#define MB_LIB_ACCEL_H

#include <mb/types.h>
#include <stdatomic.h>

/* ---------------- Pixel Formats (DRM FourCC) ---------------- */

#define MB_FOURCC(a, b, c, d)                                                                      \
    ((uint32_t)(uint8_t)(a) | ((uint32_t)(uint8_t)(b) << 8) | ((uint32_t)(uint8_t)(c) << 16) |     \
     ((uint32_t)(uint8_t)(d) << 24))

constexpr uint32_t MB_FMT_XRGB8888 = MB_FOURCC('X', 'R', '2', '4');
constexpr uint32_t MB_FMT_ARGB8888 = MB_FOURCC('A', 'R', '2', '4');
constexpr uint32_t MB_FMT_NV12 = MB_FOURCC('N', 'V', '1', '2');
constexpr uint32_t MB_FMT_P010 = MB_FOURCC('P', '0', '1', '0');
constexpr uint32_t MB_FMT_YUYV = MB_FOURCC('Y', 'U', 'Y', 'V');

typedef struct {
    uint32_t fourcc;
    uint8_t planes;
    uint8_t cpp0;       /* bytes per pixel (plane 0) */
    uint8_t hsub;       /* horizontal chroma subsampling (1 or 2) */
    uint8_t vsub;       /* vertical chroma subsampling (1 or 2) */
    bool is_yuv;
} mb_fmt_info_t;

bool mb_format_lookup(uint32_t fourcc, mb_fmt_info_t *MB_NONNULL out);
[[nodiscard]] mb_errno_t mb_format_validate_surface(uint32_t fourcc, uint32_t width,
                                                    uint32_t height, uint32_t pitch0,
                                                    uint64_t *MB_NONNULL out_bytes);

/* ---------------- EDID 1.3/1.4 & DisplayPort Link Math ---------------- */

typedef struct {
    char mfg[4];
    uint16_t product_code;
    uint32_t width;
    uint32_t height;
    uint32_t pixel_clock_khz;
    uint32_t refresh_mhz; /* e.g. 60000 = 60.000 Hz */
    uint8_t version_major;
    uint8_t version_minor;
} mb_edid_info_t;

[[nodiscard]] mb_errno_t mb_edid_parse(const uint8_t *MB_NONNULL data, size_t len,
                                       mb_edid_info_t *MB_NONNULL out);

typedef struct {
    uint8_t lanes;         /* 1, 2, or 4 */
    uint32_t link_rate_mbps; /* 1620 (RBR), 2700 (HBR), 5400 (HBR2), 8100 (HBR3) */
    uint32_t required_kbps;
    uint32_t capacity_kbps;
} mb_dp_link_cfg_t;

[[nodiscard]] mb_errno_t mb_dp_calc_link(uint32_t pixel_clock_khz, uint8_t bpp, uint8_t max_lanes,
                                         uint32_t max_rate_mbps,
                                         mb_dp_link_cfg_t *MB_NONNULL out);

/* ---------------- Pure KMS Atomic Commit Validator ---------------- */

constexpr size_t MB_KMS_MAX_CRTCS = 4U;
constexpr size_t MB_KMS_MAX_PLANES = 8U;

enum mb_drm_plane_type : uint8_t {
    MB_DRM_PLANE_OVERLAY = 0,
    MB_DRM_PLANE_PRIMARY = 1,
    MB_DRM_PLANE_CURSOR = 2,
};

typedef struct {
    uint32_t crtc_id;
    bool active;
    uint32_t mode_w;
    uint32_t mode_h;
    uint32_t refresh_mhz;
} mb_kms_crtc_req_t;

typedef struct {
    uint32_t plane_id;
    uint32_t crtc_id;
    uint32_t fb_id;
    enum mb_drm_plane_type type;
    uint32_t fourcc;
    uint32_t fb_w;
    uint32_t fb_h;
    uint32_t fb_pitch;
    uint64_t fb_buf_bytes;
    uint32_t src_x;
    uint32_t src_y;
    uint32_t src_w;
    uint32_t src_h;
    int32_t crtc_x;
    int32_t crtc_y;
    uint32_t crtc_w;
    uint32_t crtc_h;
} mb_kms_plane_req_t;

typedef struct {
    uint32_t crtc_count;
    uint32_t plane_count;
    bool allow_modeset;
    bool test_only;
    mb_kms_crtc_req_t crtcs[MB_KMS_MAX_CRTCS];
    mb_kms_plane_req_t planes[MB_KMS_MAX_PLANES];
} mb_kms_atomic_req_t;

[[nodiscard]] mb_errno_t mb_kms_atomic_check(const mb_kms_atomic_req_t *MB_NONNULL req);

/* ---------------- Fence & Single-Use Completer Core ---------------- */

enum mb_fence_state : uint8_t {
    MB_FENCE_PENDING = 0,
    MB_FENCE_SIGNALLED = 1,
    MB_FENCE_FAILED = 2,
};

typedef struct {
    uint64_t seqno;
    uint32_t context_id;
    atomic_uint_least8_t state; /* enum mb_fence_state */
    atomic_int_least32_t error_code;
    atomic_uint_least64_t timestamp_ns;
    bool bug_skip_abandon_fail; /* ONLY for check/ planted-bug tests */
} mb_fence_core_t;

typedef struct {
    mb_fence_core_t *MB_NULLABLE fence;
} mb_fence_completer_core_t;

void mb_fence_core_init(mb_fence_core_t *MB_NONNULL f, uint32_t context_id, uint64_t seqno,
                        mb_fence_completer_core_t *MB_NONNULL out_comp);
bool mb_fence_core_signal(mb_fence_completer_core_t *MB_NONNULL comp, uint64_t now_ns);
bool mb_fence_core_fail(mb_fence_completer_core_t *MB_NONNULL comp, mb_errno_t err,
                        uint64_t now_ns);
void mb_fence_completer_core_drop(mb_fence_completer_core_t *MB_NONNULL comp, uint64_t now_ns);
enum mb_fence_state mb_fence_core_state(const mb_fence_core_t *MB_NONNULL f);
mb_errno_t mb_fence_core_error(const mb_fence_core_t *MB_NONNULL f);

/* ---------------- Wound/Wait Multi-Buffer Lock Core ---------------- */

typedef struct {
    uint64_t stamp;     /* monotonically increasing ticket; smaller stamp = older/higher priority */
    uint32_t holder_id; /* caller/thread ID */
    uint32_t acquired;
    bool contended;
} mb_ww_ctx_t;

typedef struct {
    bool locked;
    uint64_t owner_stamp;
    uint32_t owner_id;
    bool bug_ignore_wound; /* ONLY for check/ planted-bug tests */
} mb_ww_lock_core_t;

void mb_ww_ctx_init(mb_ww_ctx_t *MB_NONNULL ctx, uint64_t stamp, uint32_t holder_id);
void mb_ww_lock_core_init(mb_ww_lock_core_t *MB_NONNULL lk);

/*
 * Returns:
 *   MB_OK      - lock acquired
 *   MB_EALREADY - already held by this ctx
 *   MB_EBUSY   - held by a younger ticket; caller should wait
 *   MB_EDEADLK - held by an older ticket; caller MUST unwind all held locks and retry
 */
[[nodiscard]] mb_errno_t mb_ww_lock_core_try(mb_ww_lock_core_t *MB_NONNULL lk,
                                             mb_ww_ctx_t *MB_NONNULL ctx);
void mb_ww_lock_core_unlock(mb_ww_lock_core_t *MB_NONNULL lk, mb_ww_ctx_t *MB_NONNULL ctx);

/* ---------------- Display Component Aggregator ---------------- */

constexpr size_t MB_COMP_MAX = 8U;

enum mb_comp_agg_state : uint8_t {
    MB_COMP_WAITING = 0,
    MB_COMP_BOUND = 1,
    MB_COMP_TEARING = 2,
    MB_COMP_UNBOUND = 3,
};

typedef struct {
    char name[24];
    bool required;
    bool attached;
} mb_comp_slot_t;

typedef struct {
    enum mb_comp_agg_state state;
    uint8_t count;
    uint8_t required_mask;
    uint8_t attached_mask;
    uint32_t bind_gen;
    mb_comp_slot_t slots[MB_COMP_MAX];
} mb_comp_agg_t;

void mb_comp_agg_init(mb_comp_agg_t *MB_NONNULL agg);
[[nodiscard]] mb_errno_t mb_comp_agg_require(mb_comp_agg_t *MB_NONNULL agg,
                                             const char *MB_NONNULL name,
                                             uint8_t *MB_NULLABLE out_idx);
bool mb_comp_agg_attach(mb_comp_agg_t *MB_NONNULL agg, uint8_t idx);
bool mb_comp_agg_begin_detach(mb_comp_agg_t *MB_NONNULL agg, uint8_t idx);
void mb_comp_agg_finish_detach(mb_comp_agg_t *MB_NONNULL agg);
bool mb_comp_agg_is_bound(const mb_comp_agg_t *MB_NONNULL agg);

/* ---------------- Media Codec, NPU & Heterogeneous Thermal QoS ---------------- */

enum mb_media_codec : uint32_t {
    MB_CODEC_H264 = 1U,
    MB_CODEC_HEVC = 2U,
    MB_CODEC_AV1 = 3U,
    MB_CODEC_VP9 = 4U,
};

enum mb_media_qos_tier : uint8_t {
    MB_QOS_NOMINAL = 0,
    MB_QOS_PACED = 1,
    MB_QOS_DEGRADED = 2,
    MB_QOS_EMERGENCY_CLAMP = 3,
};

typedef struct {
    enum mb_media_qos_tier tier;
    uint32_t fps_cap;          /* 60, 30, 24, or 15 fps */
    uint32_t pace_delay_us;    /* inter-frame pacing under thermal pressure */
    uint8_t vpu_demand_pct;
    uint8_t gpu_demand_pct;
    uint8_t npu_demand_pct;
} mb_hetero_qos_t;

void mb_hetero_eval_qos(uint32_t group_budget_mw, uint32_t sustainable_mw, int32_t peak_temp_mc,
                        bool emergency, mb_hetero_qos_t *MB_NONNULL out);

[[nodiscard]] mb_errno_t mb_media_validate_decode(uint32_t codec, uint32_t width, uint32_t height,
                                                  uint32_t fourcc, uint32_t bitstream_bytes,
                                                  uint64_t src_buf_bytes, uint64_t dst_buf_bytes);

[[nodiscard]] mb_errno_t mb_npu_validate_job(uint32_t op_code, uint32_t tensor_bytes,
                                             uint64_t in_buf_bytes, uint64_t out_buf_bytes);

#endif /* MB_LIB_ACCEL_H */
