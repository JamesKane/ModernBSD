/* SPDX-License-Identifier: BSD-2-Clause */
/* Copyright (c) 2026, James R Kane */
/*
 * Layer 5 Native C23 DRM Core, dma-buf, sync_file, Syncobj, KMS Atomic, and
 * Media/NPU Service (docs/lld/drm-core.md, drm-buffers.md, media-interface.md).
 * Zero raw-boundary lines.
 */

#ifndef MB_SERVICES_ACCEL_H
#define MB_SERVICES_ACCEL_H

#include <core/accel.h>
#include <core/exec.h>
#include <drivers/accel.h>
#include <mb/types.h>
#include <services/vfs.h>

/* ---------------- DRM / dma-buf / sync_file / Media ABI Constants ---------------- */

/* Standard DRM ioctl command numbers (type 'd' = 0x64). */
constexpr uint8_t MB_DRM_IOCTL_BASE = (uint8_t)'d';
constexpr uint8_t MB_DRM_NR_VERSION = 0x00U;
constexpr uint8_t MB_DRM_NR_GET_CAP = 0x0cU;
constexpr uint8_t MB_DRM_NR_SET_MASTER = 0x1eU;
constexpr uint8_t MB_DRM_NR_DROP_MASTER = 0x1fU;
constexpr uint8_t MB_DRM_NR_PRIME_HANDLE_TO_FD = 0x2dU;
constexpr uint8_t MB_DRM_NR_PRIME_FD_TO_HANDLE = 0x2eU;
constexpr uint8_t MB_DRM_NR_MODE_GETRESOURCES = 0xa0U;
constexpr uint8_t MB_DRM_NR_MODE_GETCRTC = 0xa1U;
constexpr uint8_t MB_DRM_NR_MODE_GETCONNECTOR = 0xa7U;
constexpr uint8_t MB_DRM_NR_MODE_ADDFB2 = 0xb8U;
constexpr uint8_t MB_DRM_NR_MODE_RMFB = 0xafU;
constexpr uint8_t MB_DRM_NR_MODE_CREATE_DUMB = 0xb2U;
constexpr uint8_t MB_DRM_NR_MODE_MAP_DUMB = 0xb3U;
constexpr uint8_t MB_DRM_NR_MODE_DESTROY_DUMB = 0xb4U;
constexpr uint8_t MB_DRM_NR_MODE_ATOMIC = 0xbcU;
constexpr uint8_t MB_DRM_NR_SYNCOBJ_CREATE = 0xbfU;
constexpr uint8_t MB_DRM_NR_SYNCOBJ_DESTROY = 0xc0U;
constexpr uint8_t MB_DRM_NR_SYNCOBJ_HANDLE_TO_FD = 0xc1U;
constexpr uint8_t MB_DRM_NR_SYNCOBJ_FD_TO_HANDLE = 0xc2U;
constexpr uint8_t MB_DRM_NR_SYNCOBJ_WAIT = 0xc3U;
constexpr uint8_t MB_DRM_NR_SYNCOBJ_RESET = 0xc4U;
constexpr uint8_t MB_DRM_NR_SYNCOBJ_SIGNAL = 0xc5U;
constexpr uint8_t MB_DRM_NR_SYNCOBJ_TIMELINE_WAIT = 0xcaU;
constexpr uint8_t MB_DRM_NR_SYNCOBJ_QUERY = 0xcbU;
constexpr uint8_t MB_DRM_NR_SYNCOBJ_TRANSFER = 0xccU;
constexpr uint8_t MB_DRM_NR_SYNCOBJ_TIMELINE_SIGNAL = 0xcdU;

/* Driver-specific command range (DRM_COMMAND_BASE = 0x40..0x9f). */
constexpr uint8_t MB_DRM_COMMAND_BASE = 0x40U;
constexpr uint8_t MB_DRM_COMMAND_END = 0xa0U;
constexpr uint8_t MB_DRM_NR_PANTHOR_DEV_QUERY = 0x40U;
constexpr uint8_t MB_DRM_NR_PANTHOR_VM_CREATE = 0x41U;
constexpr uint8_t MB_DRM_NR_PANTHOR_VM_DESTROY = 0x42U;
constexpr uint8_t MB_DRM_NR_PANTHOR_VM_BIND = 0x43U;
constexpr uint8_t MB_DRM_NR_PANTHOR_VM_GET_STATE = 0x44U;
constexpr uint8_t MB_DRM_NR_PANTHOR_BO_CREATE = 0x45U;
constexpr uint8_t MB_DRM_NR_PANTHOR_BO_MMAP_OFFSET = 0x46U;
constexpr uint8_t MB_DRM_NR_PANTHOR_GROUP_CREATE = 0x47U;
constexpr uint8_t MB_DRM_NR_PANTHOR_GROUP_DESTROY = 0x48U;
constexpr uint8_t MB_DRM_NR_PANTHOR_GROUP_SUBMIT = 0x49U;
constexpr uint8_t MB_DRM_NR_PANTHOR_GROUP_GET_STATE = 0x4aU;
constexpr uint8_t MB_DRM_NR_PANTHOR_TILER_HEAP_CREATE = 0x4bU;
constexpr uint8_t MB_DRM_NR_PANTHOR_TILER_HEAP_DESTROY = 0x4cU;
constexpr uint8_t MB_DRM_NR_PANTHOR_BO_SET_LABEL = 0x4dU;
constexpr uint8_t MB_DRM_NR_PANTHOR_SET_USER_MMIO_OFFSET = 0x4eU;
constexpr uint8_t MB_DRM_NR_MB_COMPOSITE = 0x5fU;
constexpr uint8_t MB_DRM_NR_VIRTGPU_GETPARAM = 0x43U;

/* dma-buf ('b') & sync_file ('>') ioctl command numbers. */
constexpr uint8_t MB_DMABUF_IOCTL_BASE = (uint8_t)'b';
constexpr uint8_t MB_DMABUF_NR_SYNC = 0x00U;
constexpr uint8_t MB_SYNC_IOCTL_BASE = (uint8_t)'>';
constexpr uint8_t MB_SYNC_NR_MERGE = 0x03U;
constexpr uint8_t MB_SYNC_NR_FILE_INFO = 0x04U;

/* ModernBSD Media VPU ('M') & NPU ('N') ioctl command numbers. */
constexpr uint8_t MB_MEDIA_IOCTL_BASE = (uint8_t)'M';
constexpr uint8_t MB_MEDIA_NR_QUERY_CAPS = 0x01U;
constexpr uint8_t MB_MEDIA_NR_SUBMIT_DECODE = 0x02U;
constexpr uint8_t MB_NPU_IOCTL_BASE = (uint8_t)'N';
constexpr uint8_t MB_NPU_NR_QUERY_CAPS = 0x01U;
constexpr uint8_t MB_NPU_NR_SUBMIT_JOB = 0x02U;

/* DRM_IOCTL_GET_CAP capabilities. */
constexpr uint64_t MB_DRM_CAP_ID_DUMB_BUFFER = 0x01ULL;
constexpr uint64_t MB_DRM_CAP_ID_PRIME = 0x05ULL;
constexpr uint64_t MB_DRM_CAP_ID_SYNCOBJ = 0x13ULL;
constexpr uint64_t MB_DRM_CAP_ID_SYNCOBJ_TIMELINE = 0x14ULL;
constexpr uint64_t MB_DRM_CAP_ID_ATOMIC = 0x15ULL;

/* ---------------- Kernel-Neutral Ioctl Payload Structs ---------------- */

typedef struct {
    int32_t version_major;
    int32_t version_minor;
    int32_t version_patchlevel;
    uint64_t name_len;
    uint64_t name_ua;
    uint64_t date_len;
    uint64_t date_ua;
    uint64_t desc_len;
    uint64_t desc_ua;
} mb_drm_version_t;

typedef struct {
    uint64_t capability;
    uint64_t value;
} mb_drm_get_cap_t;

typedef struct {
    uint32_t height;
    uint32_t width;
    uint32_t bpp;
    uint32_t flags;
    uint32_t handle;
    uint32_t pitch;
    uint64_t size;
} mb_drm_mode_create_dumb_t;

typedef struct {
    uint32_t handle;
    uint32_t pad;
    uint64_t offset;
} mb_drm_mode_map_dumb_t;

typedef struct {
    uint32_t handle;
} mb_drm_mode_destroy_dumb_t;

typedef struct {
    uint32_t handle;
    uint32_t flags;
    int32_t fd;
} mb_drm_prime_handle_t;

typedef struct {
    uint32_t fb_id;
    uint32_t width;
    uint32_t height;
    uint32_t pixel_format;
    uint32_t flags;
    uint32_t handles[4];
    uint32_t pitches[4];
    uint32_t offsets[4];
    uint64_t modifier[4];
} mb_drm_mode_fb_cmd2_t;

typedef struct {
    uint32_t count_fbs;
    uint32_t count_crtcs;
    uint32_t count_connectors;
    uint32_t count_encoders;
    uint32_t min_width;
    uint32_t max_width;
    uint32_t min_height;
    uint32_t max_height;
    uint32_t crtc_id;
    uint32_t connector_id;
    uint32_t encoder_id;
    uint32_t mode_w;
    uint32_t mode_h;
    uint32_t refresh_mhz;
} mb_drm_mode_res_t;

typedef struct {
    uint32_t flags;        /* bit 0 = TEST_ONLY, bit 1 = ALLOW_MODESET */
    uint32_t crtc_id;
    uint32_t fb_id;
    uint32_t src_w;
    uint32_t src_h;
    uint32_t crtc_w;
    uint32_t crtc_h;
    int32_t in_fence_fd;   /* optional sync_file FD (-1 if none) */
    int32_t out_fence_fd;  /* [out] newly installed vblank sync_file FD */
    uint32_t pad;
} mb_drm_mode_atomic_t;

typedef struct {
    uint32_t handle;
    uint32_t flags;        /* bit 0 = CREATE_SIGNALED */
} mb_drm_syncobj_create_t;

typedef struct {
    uint32_t handle;
    uint32_t flags;
    int32_t fd;
    uint32_t pad;
} mb_drm_syncobj_handle_t;

typedef struct {
    uint64_t handles_ua;
    int64_t timeout_nsec; /* absolute CLOCK_MONOTONIC deadline */
    uint32_t count_handles;
    uint32_t flags;
    uint32_t first_signaled;
    uint32_t pad;
} mb_drm_syncobj_wait_t;

typedef struct {
    uint64_t handles_ua;
    uint64_t points_ua;
    int64_t timeout_nsec;
    uint32_t count_handles;
    uint32_t flags;
    uint32_t first_signaled;
    uint32_t pad;
} mb_drm_syncobj_timeline_wait_t;

typedef struct {
    uint64_t handles_ua;
    uint32_t count_handles;
    uint32_t pad;
} mb_drm_syncobj_array_t;

typedef struct {
    uint64_t handles_ua;
    uint64_t points_ua;
    uint32_t count_handles;
    uint32_t flags;
} mb_drm_syncobj_timeline_array_t;

typedef struct {
    uint32_t src_handle;
    uint32_t dst_handle;
    uint64_t src_point;
    uint64_t dst_point;
    uint32_t flags;
    uint32_t pad;
} mb_drm_syncobj_transfer_t;

typedef struct {
    uint32_t flags;
    uint32_t vm_id;        /* [out] */
    uint64_t va_base;      /* [out] */
} mb_panthor_vm_create_t;

typedef struct {
    uint64_t size;
    uint32_t flags;
    uint32_t vm_id;
    uint32_t handle;       /* [out] GEM handle */
    uint32_t pad;
} mb_panthor_bo_create_t;

typedef struct {
    uint32_t vm_id;
    uint32_t src_handle;   /* GEM handle (or imported dma-buf handle) */
    uint32_t dst_handle;   /* GEM handle (or imported dma-buf handle) */
    uint32_t frame_seq;
    uint32_t op_flags;
    int32_t in_sync_fd;    /* optional sync_file FD (-1 if none) */
    int32_t out_sync_fd;   /* [out] completion sync_file FD */
    uint32_t applied_qos_tier; /* [out] */
    uint32_t applied_freq_khz; /* [out] */
    uint32_t pad;
} mb_panthor_submit_t;

typedef struct {
    uint64_t param;
    uint64_t value;
} mb_virtgpu_getparam_t;

typedef struct {
    uint64_t flags;        /* DMA_BUF_SYNC_READ/WRITE/START/END */
} mb_dmabuf_sync_t;

typedef struct {
    char name[32];
    int32_t fd2;
    int32_t fence;         /* [out] merged sync_file FD */
    uint32_t flags;
    uint32_t pad;
} mb_sync_merge_data_t;

/* Matches upstream Linux/FreeBSD linux/sync_file.h `struct sync_file_info` (56B). */
typedef struct {
    char name[32];
    int32_t status;        /* 0=pending, 1=signalled, <0=-errno */
    uint32_t flags;
    uint32_t num_fences;
    uint32_t pad;
    uint64_t sync_fence_info;
} mb_sync_file_info_t;

typedef struct {
    char obj_name[32];
    char driver_name[32];
    int32_t status;
    uint32_t flags;
    uint64_t timestamp_ns;
} mb_sync_fence_info_t;

/* Media VPU & NPU ioctl structs (docs/lld/media-interface.md). */
typedef struct {
    uint32_t version;
    uint32_t codec_mask;
    uint32_t format_mask;
    uint32_t max_width;
    uint32_t max_height;
    uint32_t current_opp_khz;
    uint32_t current_budget_mw;
    uint8_t qos_tier;
    uint8_t pad[3];
    char name[32];
} mb_media_caps_t;

typedef struct {
    uint32_t codec;
    uint32_t width;
    uint32_t height;
    uint32_t fourcc;
    uint32_t frame_seq;
    uint32_t bitstream_bytes;
    int32_t src_dmabuf_fd;
    int32_t dst_dmabuf_fd;
    int32_t in_sync_fd;
    int32_t out_sync_fd;
    uint32_t flags;
    uint32_t applied_qos_tier;
    uint32_t applied_freq_khz;
    uint32_t reserved;
} mb_media_decode_req_t;

typedef struct {
    uint32_t version;
    uint32_t tops_x10;
    uint32_t current_opp_khz;
    uint32_t current_budget_mw;
    uint8_t qos_tier;
    uint8_t pad[3];
    char name[32];
} mb_npu_caps_t;

typedef struct {
    uint32_t op_code;
    uint32_t tensor_bytes;
    int32_t in_dmabuf_fd;
    int32_t out_dmabuf_fd;
    int32_t in_sync_fd;
    int32_t out_sync_fd;
    uint32_t applied_qos_tier;
    uint32_t applied_freq_khz;
} mb_npu_job_req_t;

/* ---------------- L5 DRM Client & Service API ---------------- */

typedef struct mb_drm_client mb_drm_client_t;

void mb_accel_service_init(void);

[[nodiscard]] mb_errno_t mb_drm_client_open(bool is_render, uint32_t minor,
                                            mb_drm_client_t *MB_NULLABLE *MB_NONNULL out);
void mb_drm_client_retain(mb_drm_client_t *MB_NONNULL cl);
void mb_drm_client_release(mb_drm_client_t *MB_NONNULL cl);
mb_vm_object_t *MB_NULLABLE mb_drm_client_mmap_vmobj(mb_drm_client_t *MB_NONNULL cl,
                                                     uint64_t map_offset, uint64_t map_len,
                                                     mb_sleepable_t *MB_NONNULL ctx)
    MB_REQUIRES(ctx);

[[nodiscard]] mb_errno_t mb_drm_ioctl(mb_drm_client_t *MB_NONNULL cl, mb_fdtable_t *MB_NONNULL fdt,
                                      uint8_t nr, void *MB_NONNULL data, size_t data_len,
                                      size_t user_len, bool is_priv, mb_sleepable_t *MB_NONNULL ctx)
    MB_REQUIRES(ctx);

[[nodiscard]] mb_errno_t mb_dmabuf_ioctl(mb_buffer_t *MB_NONNULL buf, uint8_t nr,
                                         void *MB_NONNULL data, size_t data_len);

[[nodiscard]] mb_errno_t mb_sync_file_ioctl(mb_fence_t *MB_NONNULL f, mb_fdtable_t *MB_NONNULL fdt,
                                            uint8_t nr, void *MB_NONNULL data, size_t data_len);

[[nodiscard]] mb_errno_t mb_media_ioctl(uint32_t unit, mb_fdtable_t *MB_NONNULL fdt, uint8_t nr,
                                        void *MB_NONNULL data, size_t data_len,
                                        mb_sleepable_t *MB_NONNULL ctx) MB_REQUIRES(ctx);

[[nodiscard]] mb_errno_t mb_npu_ioctl(uint32_t unit, mb_fdtable_t *MB_NONNULL fdt, uint8_t nr,
                                      void *MB_NONNULL data, size_t data_len,
                                      mb_sleepable_t *MB_NONNULL ctx) MB_REQUIRES(ctx);

#endif /* MB_SERVICES_ACCEL_H */
