/* SPDX-License-Identifier: BSD-2-Clause */
/* Copyright (c) 2026, James R Kane */
/*
 * Layer 4 Zero-Raw Graphics, Display, Video Codec, and NPU Driver Interfaces
 * (docs/lld/drm-core.md, drm-buffers.md, display-chain.md, panthor.md,
 * media-interface.md). Zero raw-boundary lines.
 */

#ifndef MB_DRIVERS_ACCEL_H
#define MB_DRIVERS_ACCEL_H

#include <core/accel.h>
#include <core/lease.h>
#include <core/power.h>
#include <drivers/pci.h>
#include <lib/accel.h>
#include <machine/graph.h>
#include <mb/types.h>

/* ---------------- DRM Driver Descriptor ---------------- */

enum mb_drm_dev_kind : uint8_t {
    MB_DRM_DEV_FWFB = 0,
    MB_DRM_DEV_VIRTIO_GPU = 1,
    MB_DRM_DEV_DISPLAY = 2,
    MB_DRM_DEV_RENDER = 3,
    MB_DRM_DEV_RADEON = 4,
    MB_DRM_DEV_I915 = 5,
    MB_DRM_DEV_MSM = 6,
    MB_DRM_DEV_NOVA = 7,
};

constexpr uint32_t MB_DRM_CAP_MODESET = 1U << 0;
constexpr uint32_t MB_DRM_CAP_RENDER = 1U << 1;
constexpr uint32_t MB_DRM_CAP_PRIME = 1U << 2;
constexpr uint32_t MB_DRM_CAP_SYNCOBJ = 1U << 3;
constexpr uint32_t MB_DRM_CAP_ATOMIC = 1U << 4;
constexpr uint32_t MB_DRM_CAP_VIRGL_VENUS = 1U << 5;

typedef struct mb_drm_dev mb_drm_dev_t;

/* Per-client DRM ioctl callback context passed from L5 services/accel to L4 drivers. */
typedef struct {
    void *MB_NONNULL opaque;
    uint64_t file_id;
    bool may_prioritize;
    mb_errno_t (*MB_NONNULL copy_in)(void *MB_NONNULL opaque, void *MB_NONNULL dst,
                                     uint64_t user_addr, size_t len);
    mb_errno_t (*MB_NONNULL copy_out)(void *MB_NONNULL opaque, const void *MB_NONNULL src,
                                      uint64_t user_addr, size_t len);
    mb_errno_t (*MB_NONNULL new_gem)(void *MB_NONNULL opaque, uint64_t size,
                                     uint32_t *MB_NONNULL out_handle,
                                     mb_buffer_t *MB_NULLABLE *MB_NONNULL out_buf);
    mb_buffer_t *MB_NULLABLE (*MB_NONNULL get_gem)(void *MB_NONNULL opaque, uint32_t handle,
                                                   uint64_t *MB_NULLABLE out_mmap_off);
    mb_errno_t (*MB_NONNULL wait_syncobj)(void *MB_NONNULL opaque, uint32_t handle, bool timeline,
                                          uint64_t point, uint64_t timeout_ns,
                                          mb_sleepable_t *MB_NONNULL ctx);
    mb_errno_t (*MB_NONNULL signal_syncobj)(void *MB_NONNULL opaque, uint32_t handle, bool timeline,
                                            uint64_t point, mb_fence_t *MB_NONNULL fence);
    mb_errno_t (*MB_NONNULL alloc_syncobj)(void *MB_NONNULL opaque, mb_fence_t *MB_NULLABLE fence,
                                           uint32_t *MB_NONNULL out_handle);
    mb_errno_t (*MB_NONNULL install_sync_fd)(void *MB_NONNULL opaque, mb_fence_t *MB_NONNULL fence,
                                             int *MB_NONNULL out_fd);
    mb_errno_t (*MB_NONNULL lookup_sync_fd)(void *MB_NONNULL opaque, int fd,
                                            mb_fence_t *MB_NULLABLE *MB_NONNULL out_fence);
} mb_drm_ioctl_ctx_t;

typedef struct {
    mb_errno_t (*MB_NULLABLE atomic_commit)(mb_drm_dev_t *MB_NONNULL dev,
                                            const mb_kms_atomic_req_t *MB_NONNULL req,
                                            mb_buffer_t *MB_NULLABLE scanout_buf,
                                            mb_fence_t *MB_NULLABLE in_fence,
                                            mb_fence_t *MB_NULLABLE *MB_NULLABLE out_fence,
                                            mb_sleepable_t *MB_NONNULL ctx);
    mb_errno_t (*MB_NULLABLE gpu_submit)(mb_drm_dev_t *MB_NONNULL dev,
                                         mb_buffer_t *MB_NONNULL src_buf,
                                         mb_buffer_t *MB_NONNULL dst_buf, uint32_t frame_seq,
                                         uint32_t op_flags, mb_fence_t *MB_NULLABLE in_fence,
                                         mb_fence_t *MB_NULLABLE *MB_NONNULL out_fence,
                                         uint32_t *MB_NULLABLE out_qos_tier,
                                         uint32_t *MB_NULLABLE out_freq_khz,
                                         mb_sleepable_t *MB_NONNULL ctx);
    mb_errno_t (*MB_NULLABLE driver_ioctl)(mb_drm_dev_t *MB_NONNULL dev,
                                           const mb_drm_ioctl_ctx_t *MB_NONNULL icx, uint8_t nr,
                                           void *MB_NONNULL arg, size_t arg_len,
                                           mb_sleepable_t *MB_NONNULL ctx);
    void (*MB_NULLABLE file_closed)(mb_drm_dev_t *MB_NONNULL dev, uint64_t file_id);
    mb_errno_t (*MB_NULLABLE mmap_special)(mb_drm_dev_t *MB_NONNULL dev, uint64_t file_id,
                                           uint64_t offset, uint64_t len,
                                           mb_vm_object_t *MB_NULLABLE *MB_NONNULL out_obj,
                                           mb_sleepable_t *MB_NONNULL ctx);
} mb_drm_ops_t;

struct mb_drm_dev {
    bool active;
    bool has_card;
    bool has_render;
    bool explicit_version;
    uint32_t card_minor;
    uint32_t render_minor;
    enum mb_drm_dev_kind kind;
    uint32_t caps;
    uint16_t island_id;
    int32_t version_major;
    int32_t version_minor;
    int32_t version_patchlevel;
    char name[24];   /* Linux/Mesa DRM driver name: simpledrm, virtio_gpu, sky1_dpu, panthor */
    char desc[48];
    char busid[32];
    uint32_t mode_w;
    uint32_t mode_h;
    uint32_t refresh_mhz;
    mb_lease_t *MB_NULLABLE lease;
    const mb_drm_ops_t *MB_NONNULL ops;
    void *MB_NULLABLE drv_priv;
    /* Telemetry */
    atomic_uint_least64_t commits;
    atomic_uint_least64_t gpu_jobs;
    atomic_uint_least32_t last_frame_seq;
    atomic_uint_least32_t last_crc32;
};

/* ---------------- Media Codec (VPU) & NPU Driver Descriptors ---------------- */

typedef struct mb_media_dev mb_media_dev_t;

typedef struct {
    mb_errno_t (*MB_NONNULL decode)(mb_media_dev_t *MB_NONNULL dev, uint32_t codec, uint32_t width,
                                    uint32_t height, uint32_t fourcc, uint32_t frame_seq,
                                    uint32_t bitstream_bytes, mb_buffer_t *MB_NONNULL src_buf,
                                    mb_buffer_t *MB_NONNULL dst_buf,
                                    mb_fence_t *MB_NULLABLE in_fence,
                                    mb_fence_t *MB_NULLABLE *MB_NONNULL out_fence,
                                    uint32_t *MB_NULLABLE out_qos_tier,
                                    uint32_t *MB_NULLABLE out_freq_khz,
                                    mb_sleepable_t *MB_NONNULL ctx);
} mb_media_ops_t;

struct mb_media_dev {
    bool active;
    uint32_t unit;
    uint16_t island_id;
    uint32_t codec_mask;
    uint32_t format_mask;
    uint32_t max_width;
    uint32_t max_height;
    char name[32];
    mb_lease_t *MB_NULLABLE lease;
    const mb_media_ops_t *MB_NONNULL ops;
    void *MB_NULLABLE drv_priv;
    atomic_uint_least64_t decoded_frames;
    atomic_uint_least32_t last_frame_seq;
};

typedef struct mb_npu_dev mb_npu_dev_t;

typedef struct {
    mb_errno_t (*MB_NONNULL submit)(mb_npu_dev_t *MB_NONNULL dev, uint32_t op_code,
                                    uint32_t tensor_bytes, mb_buffer_t *MB_NONNULL in_buf,
                                    mb_buffer_t *MB_NONNULL out_buf,
                                    mb_fence_t *MB_NULLABLE in_fence,
                                    mb_fence_t *MB_NULLABLE *MB_NONNULL out_fence,
                                    uint32_t *MB_NULLABLE out_qos_tier,
                                    uint32_t *MB_NULLABLE out_freq_khz,
                                    mb_sleepable_t *MB_NONNULL ctx);
} mb_npu_ops_t;

struct mb_npu_dev {
    bool active;
    uint32_t unit;
    uint16_t island_id;
    uint32_t tops_x10;
    char name[32];
    mb_lease_t *MB_NULLABLE lease;
    const mb_npu_ops_t *MB_NONNULL ops;
    void *MB_NULLABLE drv_priv;
    atomic_uint_least64_t completed_jobs;
};

/* ---------------- L4 Accelerator Registry & Bring-Up ---------------- */

[[nodiscard]] mb_errno_t mb_accel_drm_register(mb_drm_dev_t *MB_NONNULL dev);
void mb_accel_drm_unregister(mb_drm_dev_t *MB_NONNULL dev);
size_t mb_accel_drm_count(void);
mb_drm_dev_t *MB_NULLABLE mb_accel_drm_get(size_t idx);
mb_drm_dev_t *MB_NULLABLE mb_accel_drm_find_card(uint32_t card_minor);
mb_drm_dev_t *MB_NULLABLE mb_accel_drm_find_render(uint32_t render_minor);
void mb_accel_drm_handover_fwfb(const char *MB_NONNULL new_owner);

[[nodiscard]] mb_errno_t mb_accel_media_register(mb_media_dev_t *MB_NONNULL dev);
void mb_accel_media_unregister(mb_media_dev_t *MB_NONNULL dev);
mb_media_dev_t *MB_NULLABLE mb_accel_media_get(uint32_t unit);

[[nodiscard]] mb_errno_t mb_accel_npu_register(mb_npu_dev_t *MB_NONNULL dev);
void mb_accel_npu_unregister(mb_npu_dev_t *MB_NONNULL dev);
mb_npu_dev_t *MB_NULLABLE mb_accel_npu_get(uint32_t unit);

/* Telemetry & forced mid-stream engine unbind (M8 exit test). */
typedef struct {
    uint32_t drm_count;
    uint32_t active_dmabufs;
    uint32_t active_fences;
    uint64_t zero_copy_handoffs;
    uint64_t cpu_copy_bytes;
    uint64_t vpu_frames;
    uint64_t gpu_frames;
    uint64_t disp_flips;
    uint64_t npu_jobs;
    uint8_t qos_tier;
    uint32_t fps_cap;
    uint32_t last_unbind_ledger_rem;
    bool fwfb_handed_over;
    bool vt_master_active;
} mb_accel_telemetry_t;

void mb_accel_get_telemetry(mb_accel_telemetry_t *MB_NONNULL out);
void mb_accel_format_engines(char *MB_NONNULL buf, size_t cap);
void mb_accel_set_vt_master(bool active);
[[nodiscard]] mb_errno_t mb_accel_force_unbind(const char *MB_NONNULL engine_name,
                                               uint32_t *MB_NONNULL out_ledger_rem);

/* Firmware reader bridge registered by L5 services/accel (zero upward deps). */
typedef mb_errno_t (*mb_fw_file_read_fn_t)(const char *MB_NONNULL rel_path,
                                           uint8_t *MB_NULLABLE *MB_NONNULL out_buf,
                                           size_t *MB_NONNULL out_len,
                                           mb_sleepable_t *MB_NONNULL ctx);
void mb_accel_set_fw_reader(mb_fw_file_read_fn_t MB_NULLABLE fn);
[[nodiscard]] mb_errno_t mb_accel_read_firmware(const char *MB_NONNULL rel_path,
                                                uint8_t *MB_NULLABLE *MB_NONNULL out_buf,
                                                size_t *MB_NONNULL out_len,
                                                mb_sleepable_t *MB_NONNULL ctx) MB_REQUIRES(ctx);

/* Driver entry points. */
void mb_fwfb_init(bool has_gop, uint64_t fb_pa, uint64_t fb_size, uint32_t w, uint32_t h,
                  uint32_t stride);
void mb_fwfb_retire(void);
[[nodiscard]] mb_errno_t mb_virtio_gpu_attach(const mb_pci_dev_t *MB_NONNULL pdev);
void mb_sky1_display_init(const mb_graph_t *MB_NONNULL g);
[[nodiscard]] mb_errno_t mb_sky1_display_unbind(uint32_t *MB_NONNULL out_ledger_rem);
void mb_panthor_init(const mb_graph_t *MB_NONNULL g);
[[nodiscard]] mb_errno_t mb_panthor_rebind(mb_lease_t *MB_NULLABLE parent_lease);
[[nodiscard]] mb_errno_t mb_panthor_unbind(uint32_t *MB_NONNULL out_ledger_rem);

/* Track G5 Radeon (RDNA2 + Southern Islands) loadable driver hooks. */
[[nodiscard]] mb_errno_t mb_radeon_module_load(mb_lease_t *MB_NONNULL mod_lease);
[[nodiscard]] mb_errno_t mb_radeon_module_unload(uint32_t *MB_NONNULL out_ledger_rem);
/* Track G8 Intel Gen 9.5 (i915 / UHD 630) loadable driver hooks. */
[[nodiscard]] mb_errno_t mb_i915_module_load(mb_lease_t *MB_NONNULL mod_lease);
[[nodiscard]] mb_errno_t mb_i915_module_unload(uint32_t *MB_NONNULL out_ledger_rem);
/* Track G6 Qualcomm Adreno 690 (msm) + MDSS v8.1 loadable driver hooks. */
[[nodiscard]] mb_errno_t mb_adreno_module_load(mb_lease_t *MB_NONNULL mod_lease);
[[nodiscard]] mb_errno_t mb_adreno_module_unload(uint32_t *MB_NONNULL out_ledger_rem);
/* Track G7 NVIDIA Ada/Blackwell (nova) loadable driver hooks. */
[[nodiscard]] mb_errno_t mb_nova_module_load(mb_lease_t *MB_NONNULL mod_lease);
[[nodiscard]] mb_errno_t mb_nova_module_unload(uint32_t *MB_NONNULL out_ledger_rem);
void mb_sky1_media_init(const mb_graph_t *MB_NONNULL g);
[[nodiscard]] mb_errno_t mb_sky1_vpu_unbind(uint32_t *MB_NONNULL out_ledger_rem);
[[nodiscard]] mb_errno_t mb_sky1_npu_unbind(uint32_t *MB_NONNULL out_ledger_rem);

void mb_accel_drivers_init(bool has_gop, uint64_t fb_pa, uint64_t fb_size, uint32_t fb_w,
                           uint32_t fb_h, uint32_t fb_stride, const mb_graph_t *MB_NONNULL g);

#endif /* MB_DRIVERS_ACCEL_H */
