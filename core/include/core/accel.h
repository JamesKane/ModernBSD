/* SPDX-License-Identifier: BSD-2-Clause */
/* Copyright (c) 2026, James R Kane */
/*
 * Layer 3 Accelerator Core Primitives (docs/lld/drm-buffers.md):
 *   - mb_fence_t & single-use mb_fence_completer_t with mb_fence_signal_ctx_t
 *   - mb_ww_mutex_t wound/wait multi-buffer lock
 *   - mb_buffer_t unified zero-copy engine buffer (backing GEM, dma-buf, VPU,
 *     GPU, NPU, and Display scan-out surfaces)
 * Zero raw-boundary lines.
 */

#ifndef MB_CORE_ACCEL_H
#define MB_CORE_ACCEL_H

#include <core/exec.h>
#include <core/vm.h>
#include <lib/accel.h>
#include <mb/sync.h>
#include <mb/types.h>
#include <stdatomic.h>

/* ---------------- Fences & Single-Use Completers ---------------- */

typedef struct mb_fence mb_fence_t;
typedef void (*mb_fence_cb_fn_t)(mb_fence_t *MB_NONNULL fence, void *MB_NULLABLE arg);

constexpr size_t MB_FENCE_MAX_CBS = 4U;

struct mb_fence {
    mb_refcount_t refs;
    char driver_name[24];
    char timeline_name[24];
    mb_fence_core_t core;
    mb_spinlock_t lock;
    mb_wait_list_t waiters MB_GUARDED_BY(lock);
    mb_fence_cb_fn_t MB_NULLABLE cb_fn[MB_FENCE_MAX_CBS] MB_GUARDED_BY(lock);
    void *MB_NULLABLE cb_arg[MB_FENCE_MAX_CBS] MB_GUARDED_BY(lock);
    /* Optional composite fence (for SYNC_IOC_MERGE). */
    struct mb_fence *MB_NULLABLE merge_a;
    struct mb_fence *MB_NULLABLE merge_b;
};

typedef struct {
    mb_fence_t *MB_NULLABLE fence;
    mb_fence_completer_core_t core_comp;
} mb_fence_completer_t;

[[nodiscard]] mb_errno_t mb_fence_create(const char *MB_NONNULL driver_name,
                                         const char *MB_NONNULL timeline_name, uint32_t context_id,
                                         mb_fence_t *MB_NULLABLE *MB_NONNULL out_fence,
                                         mb_fence_completer_t *MB_NONNULL out_comp);
[[nodiscard]] mb_errno_t mb_fence_create_signalled(const char *MB_NONNULL driver_name,
                                                   mb_fence_t *MB_NULLABLE *MB_NONNULL out_fence);
[[nodiscard]] mb_errno_t mb_fence_merge(const char *MB_NONNULL name, mb_fence_t *MB_NONNULL a,
                                        mb_fence_t *MB_NONNULL b,
                                        mb_fence_t *MB_NULLABLE *MB_NONNULL out_fence);
void mb_fence_retain(mb_fence_t *MB_NONNULL f);
void mb_fence_release(mb_fence_t *MB_NONNULL f);

/* Fence signalling runs under mb_fence_signal_ctx_t (never sleeps). */
void mb_fence_signal(mb_fence_completer_t *MB_NONNULL comp, mb_fence_signal_ctx_t *MB_NONNULL fctx)
    MB_REQUIRES(fctx);
void mb_fence_fail(mb_fence_completer_t *MB_NONNULL comp, mb_errno_t err,
                   mb_fence_signal_ctx_t *MB_NONNULL fctx) MB_REQUIRES(fctx);
void mb_fence_completer_cleanup(mb_fence_completer_t *MB_NONNULL comp);

enum mb_fence_state mb_fence_get_state(mb_fence_t *MB_NONNULL f);
mb_errno_t mb_fence_get_error(mb_fence_t *MB_NONNULL f);
uint64_t mb_fence_get_timestamp_ns(const mb_fence_t *MB_NONNULL f);
bool mb_fence_is_done(mb_fence_t *MB_NONNULL f);
[[nodiscard]] mb_errno_t mb_fence_wait(mb_fence_t *MB_NONNULL f, uint64_t timeout_ms,
                                       mb_sleepable_t *MB_NONNULL ctx) MB_REQUIRES(ctx);
[[nodiscard]] mb_errno_t mb_fence_wait_ns(mb_fence_t *MB_NONNULL f, uint64_t timeout_ns,
                                          mb_sleepable_t *MB_NONNULL ctx) MB_REQUIRES(ctx);
void mb_fence_set_io_notify_cb(void (*MB_NULLABLE cb)(void));
uint32_t mb_fence_active_count(void);

/* ---------------- Wound/Wait Multi-Buffer Lock ---------------- */

typedef struct {
    mb_spinlock_t lock;
    mb_ww_lock_core_t core MB_GUARDED_BY(lock);
    mb_wait_list_t waiters MB_GUARDED_BY(lock);
} mb_ww_mutex_t;

void mb_ww_acquire_init(mb_ww_ctx_t *MB_NONNULL ctx);
void mb_ww_mutex_init(mb_ww_mutex_t *MB_NONNULL lk);
[[nodiscard]] mb_errno_t mb_ww_mutex_lock(mb_ww_mutex_t *MB_NONNULL lk,
                                          mb_ww_ctx_t *MB_NONNULL ww_ctx,
                                          mb_sleepable_t *MB_NONNULL sleep_ctx)
    MB_REQUIRES(sleep_ctx);
void mb_ww_mutex_unlock(mb_ww_mutex_t *MB_NONNULL lk, mb_ww_ctx_t *MB_NONNULL ww_ctx);

/* ---------------- Unified Zero-Copy Engine Buffer (mb_buffer_t) ---------------- */

enum mb_buf_backing : uint8_t {
    MB_BUF_SYSTEM = 0,
    MB_BUF_CONTIGUOUS = 1,
    MB_BUF_DEVICE_LOCAL = 2,
    MB_BUF_IMPORTED = 3,
};

constexpr size_t MB_BUF_MAX_SHARED_FENCES = 4U;

typedef struct mb_buffer {
    mb_refcount_t refs;
    uint64_t id;
    enum mb_buf_backing backing;
    uint64_t size;
    uint32_t width;
    uint32_t height;
    uint32_t pitch;
    uint32_t fourcc;
    bool coherent;
    mb_vm_object_t *MB_NONNULL vmobj;
    mb_ww_mutex_t resv_lock;
    mb_spinlock_t lock;
    mb_fence_t *MB_NULLABLE excl_fence MB_GUARDED_BY(lock);
    mb_fence_t *MB_NULLABLE shared_fences[MB_BUF_MAX_SHARED_FENCES] MB_GUARDED_BY(lock);
    uint64_t handoff_count MB_GUARDED_BY(lock);
    uint32_t last_frame_seq MB_GUARDED_BY(lock);
    uint32_t last_crc32 MB_GUARDED_BY(lock);
} mb_buffer_t;

[[nodiscard]] mb_errno_t mb_buffer_create(enum mb_buf_backing backing, uint64_t size,
                                          uint32_t width, uint32_t height, uint32_t pitch,
                                          uint32_t fourcc,
                                          mb_buffer_t *MB_NULLABLE *MB_NONNULL out);
void mb_buffer_retain(mb_buffer_t *MB_NONNULL buf);
void mb_buffer_release(mb_buffer_t *MB_NONNULL buf);
mb_vm_object_t *MB_NONNULL mb_buffer_get_vmobj(mb_buffer_t *MB_NONNULL buf);
void mb_buffer_sync_for_cpu(mb_buffer_t *MB_NONNULL buf);
void mb_buffer_sync_for_device(mb_buffer_t *MB_NONNULL buf);
void mb_buffer_set_excl_fence(mb_buffer_t *MB_NONNULL buf, mb_fence_t *MB_NULLABLE f);
mb_fence_t *MB_NULLABLE mb_buffer_get_excl_fence(mb_buffer_t *MB_NONNULL buf);
void mb_buffer_record_handoff(mb_buffer_t *MB_NONNULL buf, uint32_t frame_seq, uint32_t crc32);

/* Direct backing page access (zero-copy engine I/O to/from buffer's physical frames). */
[[nodiscard]] mb_errno_t mb_buffer_engine_read(mb_buffer_t *MB_NONNULL buf, uint64_t offset,
                                               void *MB_NONNULL dst, size_t len,
                                               mb_sleepable_t *MB_NONNULL ctx) MB_REQUIRES(ctx);
[[nodiscard]] mb_errno_t mb_buffer_engine_write(mb_buffer_t *MB_NONNULL buf, uint64_t offset,
                                                const void *MB_NONNULL src, size_t len,
                                                mb_sleepable_t *MB_NONNULL ctx) MB_REQUIRES(ctx);
[[nodiscard]] mb_errno_t mb_buffer_get_phys_pages(mb_buffer_t *MB_NONNULL buf, uint64_t first_page,
                                                  size_t page_count, uint64_t *MB_NONNULL out_pas,
                                                  mb_sleepable_t *MB_NONNULL ctx) MB_REQUIRES(ctx);
[[nodiscard]] mb_errno_t mb_vm_obj_create_page_data(const void *MB_NONNULL data, size_t len,
                                                    mb_vm_object_t *MB_NULLABLE *MB_NONNULL out,
                                                    mb_sleepable_t *MB_NONNULL ctx) MB_REQUIRES(ctx);
uint32_t mb_buffer_active_count(void);
uint64_t mb_buffer_total_handoffs(void);
uint64_t mb_buffer_total_cpu_copy_bytes(void);

#endif /* MB_CORE_ACCEL_H */
