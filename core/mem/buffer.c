/* SPDX-License-Identifier: BSD-2-Clause */
/* Copyright (c) 2026, James R Kane */
/*
 * Layer 3 Unified Zero-Copy Engine Buffer (mb_buffer_t): shared backing for
 * DRM GEM handles, dma-buf FDs, VPU decoded surfaces, Mali GPU textures, NPU
 * tensors, and Display DPU scan-out framebuffers (docs/lld/drm-buffers.md).
 * Zero raw-boundary lines.
 */

#include <core/accel.h>
#include <core/mem.h>
#include <mb/mem.h>
#include <stdatomic.h>

static atomic_uint_least64_t g_buf_next_id = 1ULL;
static atomic_uint_least32_t g_active_buffers = 0U;
static atomic_uint_least64_t g_total_handoffs = 0ULL;
static atomic_uint_least64_t g_total_cpu_copy_bytes = 0ULL;

mb_errno_t mb_buffer_create(enum mb_buf_backing backing, uint64_t size, uint32_t width,
                            uint32_t height, uint32_t pitch, uint32_t fourcc,
                            mb_buffer_t *MB_NULLABLE *MB_NONNULL out) {
    if (size == 0ULL || size > (64ULL * 1024ULL * 1024ULL)) {
        return MB_EINVAL;
    }
    uint64_t aligned_sz = (size + 4095ULL) & ~4095ULL;
    uint64_t pages = aligned_sz / 4096ULL;

    mb_vm_object_t *vmo = nullptr;
    mb_errno_t err = mb_vm_obj_create(pages, MB_VMOBJ_ANON, &vmo);
    if (mb_is_err(err) || vmo == nullptr) {
        return mb_is_err(err) ? err : MB_ENOMEM;
    }

    mb_buffer_t *b = (mb_buffer_t *)mb_kmalloc(sizeof(mb_buffer_t), alignof(mb_buffer_t));
    if (b == nullptr) {
        mb_vm_obj_release(vmo);
        return MB_ENOMEM;
    }
    memset(b, 0, sizeof(*b));
    mb_ref_init(&b->refs, 1U);
    b->id = atomic_fetch_add_explicit(&g_buf_next_id, 1ULL, memory_order_relaxed);
    b->backing = backing;
    b->size = aligned_sz;
    b->width = width;
    b->height = height;
    b->pitch = pitch;
    b->fourcc = fourcc;
    b->coherent = true;
    b->vmobj = vmo;
    mb_ww_mutex_init(&b->resv_lock);
    mb_spin_init_rank(&b->lock, MB_RANK_BUFFER);
    atomic_fetch_add_explicit(&g_active_buffers, 1U, memory_order_relaxed);
    *out = b;
    return MB_OK;
}

void mb_buffer_retain(mb_buffer_t *MB_NONNULL buf) {
    mb_ref_acquire(&buf->refs);
}

void mb_buffer_release(mb_buffer_t *MB_NONNULL buf) {
    if (!mb_ref_release(&buf->refs)) {
        return;
    }
    mb_fence_t *ef = nullptr;
    mb_fence_t *sfs[MB_BUF_MAX_SHARED_FENCES] = {};
    mb_spin_lock(&buf->lock);
    ef = buf->excl_fence;
    buf->excl_fence = nullptr;
    for (size_t i = 0U; i < MB_BUF_MAX_SHARED_FENCES; i++) {
        sfs[i] = buf->shared_fences[i];
        buf->shared_fences[i] = nullptr;
    }
    mb_spin_unlock(&buf->lock);

    if (ef != nullptr) {
        mb_fence_release(ef);
    }
    for (size_t i = 0U; i < MB_BUF_MAX_SHARED_FENCES; i++) {
        if (sfs[i] != nullptr) {
            mb_fence_release(sfs[i]);
        }
    }
    mb_vm_obj_release(buf->vmobj);
    atomic_fetch_sub_explicit(&g_active_buffers, 1U, memory_order_relaxed);
    mb_kfree(buf, sizeof(mb_buffer_t), alignof(mb_buffer_t));
}

mb_vm_object_t *MB_NONNULL mb_buffer_get_vmobj(mb_buffer_t *MB_NONNULL buf) {
    mb_vm_obj_retain(buf->vmobj);
    return buf->vmobj;
}

void mb_buffer_sync_for_cpu(mb_buffer_t *MB_NONNULL buf) {
    (void)buf;
    atomic_thread_fence(memory_order_seq_cst);
}

void mb_buffer_sync_for_device(mb_buffer_t *MB_NONNULL buf) {
    (void)buf;
    atomic_thread_fence(memory_order_seq_cst);
}

void mb_buffer_set_excl_fence(mb_buffer_t *MB_NONNULL buf, mb_fence_t *MB_NULLABLE f) {
    if (f != nullptr) {
        mb_fence_retain(f);
    }
    mb_spin_lock(&buf->lock);
    mb_fence_t *old = buf->excl_fence;
    buf->excl_fence = f;
    mb_spin_unlock(&buf->lock);
    if (old != nullptr) {
        mb_fence_release(old);
    }
}

mb_fence_t *MB_NULLABLE mb_buffer_get_excl_fence(mb_buffer_t *MB_NONNULL buf) {
    mb_spin_lock(&buf->lock);
    mb_fence_t *f = buf->excl_fence;
    if (f != nullptr) {
        mb_fence_retain(f);
    }
    mb_spin_unlock(&buf->lock);
    return f;
}

void mb_buffer_record_handoff(mb_buffer_t *MB_NONNULL buf, uint32_t frame_seq, uint32_t crc32) {
    mb_spin_lock(&buf->lock);
    buf->handoff_count++;
    buf->last_frame_seq = frame_seq;
    buf->last_crc32 = crc32;
    mb_spin_unlock(&buf->lock);
    atomic_fetch_add_explicit(&g_total_handoffs, 1ULL, memory_order_relaxed);
}

mb_errno_t mb_buffer_engine_read(mb_buffer_t *MB_NONNULL buf, uint64_t offset, void *MB_NONNULL dst,
                                 size_t len, mb_sleepable_t *MB_NONNULL ctx) MB_REQUIRES(ctx) {
    if (offset > buf->size || len > buf->size - offset) {
        return MB_EINVAL;
    }
    return mb_vm_obj_read(buf->vmobj, offset, dst, len, ctx);
}

mb_errno_t mb_buffer_engine_write(mb_buffer_t *MB_NONNULL buf, uint64_t offset,
                                  const void *MB_NONNULL src, size_t len,
                                  mb_sleepable_t *MB_NONNULL ctx) MB_REQUIRES(ctx) {
    if (offset > buf->size || len > buf->size - offset) {
        return MB_EINVAL;
    }
    return mb_vm_obj_write(buf->vmobj, offset, src, len, ctx);
}

mb_errno_t mb_buffer_get_phys_pages(mb_buffer_t *MB_NONNULL buf, uint64_t first_page,
                                    size_t page_count, uint64_t *MB_NONNULL out_pas,
                                    mb_sleepable_t *MB_NONNULL ctx) MB_REQUIRES(ctx) {
    uint64_t total_pages = buf->size >> 12;
    uint64_t end_page = 0ULL;
    if (ckd_add(&end_page, first_page, (uint64_t)page_count) || end_page > total_pages) {
        return MB_EINVAL;
    }
    for (size_t i = 0U; i < page_count; i++) {
        mb_paddr_t pa = {};
        bool writable = false;
        mb_errno_t err =
            mb_vm_obj_get_page(buf->vmobj, first_page + (uint64_t)i, true, true, &pa, &writable,
                               ctx);
        if (mb_is_err(err)) {
            return err;
        }
        out_pas[i] = pa.raw;
    }
    return MB_OK;
}

mb_errno_t mb_vm_obj_create_page_data(const void *MB_NONNULL data, size_t len,
                                      mb_vm_object_t *MB_NULLABLE *MB_NONNULL out,
                                      mb_sleepable_t *MB_NONNULL ctx) MB_REQUIRES(ctx) {
    if (len > 4096U) {
        return MB_EINVAL;
    }
    mb_vm_object_t *vmo = nullptr;
    mb_errno_t err = mb_vm_obj_create(1ULL, MB_VMOBJ_ANON, &vmo);
    if (mb_is_err(err) || vmo == nullptr) {
        return mb_is_err(err) ? err : MB_ENOMEM;
    }
    if (len > 0U) {
        err = mb_vm_obj_write(vmo, 0ULL, data, len, ctx);
        if (mb_is_err(err)) {
            mb_vm_obj_release(vmo);
            return err;
        }
    }
    *out = vmo;
    return MB_OK;
}

uint32_t mb_buffer_active_count(void) {
    return atomic_load_explicit(&g_active_buffers, memory_order_acquire);
}

uint64_t mb_buffer_total_handoffs(void) {
    return atomic_load_explicit(&g_total_handoffs, memory_order_acquire);
}

uint64_t mb_buffer_total_cpu_copy_bytes(void) {
    return atomic_load_explicit(&g_total_cpu_copy_bytes, memory_order_acquire);
}
