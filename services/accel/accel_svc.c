/* SPDX-License-Identifier: BSD-2-Clause */
/* Copyright (c) 2026, James R Kane */
/*
 * Layer 5 Native C23 DRM Core, dma-buf, sync_file, Syncobj, KMS Atomic, and
 * Media/NPU Service implementation (docs/lld/drm-core.md, drm-buffers.md,
 * media-interface.md). Zero raw-boundary lines.
 */

#include <arch/user.h>
#include <core/power.h>
#include <mb/log.h>
#include <mb/mem.h>
#include <services/accel.h>
#include <services/event.h>

constexpr size_t DRM_MAX_HANDLES = 64U;
constexpr size_t DRM_MAX_FBS = 32U;
constexpr size_t DRM_MAX_SYNCOBJS = 64U;
constexpr size_t DRM_SYNCOBJ_MAX_POINTS = 16U;
constexpr size_t DRM_FW_MAX_BYTES = 4U * 1024U * 1024U;

static atomic_uint_least64_t g_drm_next_file_id = 1ULL;

typedef struct {
    bool used;
    uint32_t handle;
    uint64_t mmap_offset;
    mb_buffer_t *MB_NULLABLE buf;
} drm_gem_slot_t;

typedef struct {
    bool used;
    uint32_t fb_id;
    uint32_t width;
    uint32_t height;
    uint32_t pitch;
    uint32_t fourcc;
    mb_buffer_t *MB_NULLABLE buf;
} drm_fb_slot_t;

typedef struct {
    bool used;
    uint64_t point;
    mb_fence_t *MB_NULLABLE fence;
} drm_timeline_pt_t;

typedef struct {
    bool used;
    uint32_t handle;
    mb_fence_t *MB_NULLABLE fence;
    bool has_shared_comp;
    mb_fence_completer_t shared_comp;
    drm_timeline_pt_t points[DRM_SYNCOBJ_MAX_POINTS];
} drm_syncobj_slot_t;

struct mb_drm_client {
    mb_refcount_t refs;
    uint64_t file_id;
    mb_spinlock_t lock;
    bool is_render;
    uint32_t minor;
    bool is_master MB_GUARDED_BY(lock);
    uint32_t next_handle MB_GUARDED_BY(lock);
    uint32_t next_fb_id MB_GUARDED_BY(lock);
    uint32_t next_syncobj MB_GUARDED_BY(lock);
    uint32_t next_vm_id MB_GUARDED_BY(lock);
    drm_gem_slot_t gems[DRM_MAX_HANDLES] MB_GUARDED_BY(lock);
    drm_fb_slot_t fbs[DRM_MAX_FBS] MB_GUARDED_BY(lock);
    drm_syncobj_slot_t syncobjs[DRM_MAX_SYNCOBJS] MB_GUARDED_BY(lock);
};

static mb_errno_t vfs_fw_read_file(const char *MB_NONNULL rel_path,
                                   uint8_t *MB_NULLABLE *MB_NONNULL out_buf,
                                   size_t *MB_NONNULL out_len, mb_sleepable_t *MB_NONNULL ctx)
    MB_REQUIRES(ctx) {
    *out_buf = nullptr;
    *out_len = 0U;
    char full[160];
    (void)mb_snprintf(full, sizeof(full), "/boot/firmware/%s", rel_path);

    mb_vnode_t *vp = nullptr;
    mb_errno_t err = mb_vfs_lookup_at(nullptr, full, true, &vp);
    if (mb_is_err(err) || vp == nullptr) {
        return mb_is_err(err) ? err : MB_ENOENT;
    }
    if (vp->vtype != MB_VREG || vp->ops->getattr == nullptr || vp->ops->read == nullptr) {
        mb_vnode_release(vp);
        return MB_ENOENT;
    }
    mb_vattr_t va = {};
    err = vp->ops->getattr(vp, &va);
    if (mb_is_err(err) || va.size == 0ULL || va.size > DRM_FW_MAX_BYTES) {
        mb_vnode_release(vp);
        return mb_is_err(err) ? err : MB_EINVAL;
    }
    size_t total = (size_t)va.size;
    uint8_t *buf = (uint8_t *)mb_kmalloc(total, 64U);
    if (buf == nullptr) {
        mb_vnode_release(vp);
        return MB_ENOMEM;
    }
    size_t got = 0U;
    while (got < total) {
        size_t chunk = 0U;
        err = vp->ops->read(vp, got, buf + got, total - got, &chunk, ctx);
        if (mb_is_err(err)) {
            mb_kfree(buf, total, 64U);
            mb_vnode_release(vp);
            return err;
        }
        if (chunk == 0U) {
            break;
        }
        got += chunk;
    }
    mb_vnode_release(vp);
    *out_buf = buf;
    *out_len = got;
    return MB_OK;
}

void mb_accel_service_init(void) {
    /* Wake kqueue / poll waiters immediately whenever any fence signals or fails. */
    mb_fence_set_io_notify_cb(mb_kq_notify_io);
    mb_accel_set_fw_reader(vfs_fw_read_file);
}

static mb_drm_dev_t *MB_NULLABLE resolve_drm_dev(const mb_drm_client_t *MB_NONNULL cl) {
    return cl->is_render ? mb_accel_drm_find_render(cl->minor) : mb_accel_drm_find_card(cl->minor);
}

mb_errno_t mb_drm_client_open(bool is_render, uint32_t minor,
                              mb_drm_client_t *MB_NULLABLE *MB_NONNULL out) {
    mb_drm_dev_t *dev = is_render ? mb_accel_drm_find_render(minor) : mb_accel_drm_find_card(minor);
    if (dev == nullptr || !dev->active) {
        return MB_ENXIO;
    }
    mb_drm_client_t *cl =
        (mb_drm_client_t *)mb_kmalloc(sizeof(mb_drm_client_t), alignof(mb_drm_client_t));
    if (cl == nullptr) {
        return MB_ENOMEM;
    }
    memset(cl, 0, sizeof(*cl));
    mb_ref_init(&cl->refs, 1U);
    cl->file_id = atomic_fetch_add_explicit(&g_drm_next_file_id, 1ULL, memory_order_relaxed);
    mb_spin_init_rank(&cl->lock, MB_RANK_ACCEL);
    cl->is_render = is_render;
    cl->minor = minor;
    mb_spin_lock(&cl->lock);
    cl->is_master = !is_render;
    cl->next_handle = 1U;
    cl->next_fb_id = 100U;
    cl->next_syncobj = 1U;
    cl->next_vm_id = 1U;
    mb_spin_unlock(&cl->lock);
    if (!is_render) {
        mb_accel_set_vt_master(false);
    }
    *out = cl;
    return MB_OK;
}

void mb_drm_client_retain(mb_drm_client_t *MB_NONNULL cl) {
    mb_ref_acquire(&cl->refs);
}

void mb_drm_client_release(mb_drm_client_t *MB_NONNULL cl) {
    if (!mb_ref_release(&cl->refs)) {
        return;
    }
    mb_drm_dev_t *dev = resolve_drm_dev(cl);
    if (dev != nullptr && dev->ops->file_closed != nullptr) {
        dev->ops->file_closed(dev, cl->file_id);
    }

    mb_buffer_t *drop_bufs[DRM_MAX_HANDLES + DRM_MAX_FBS] = {};
    size_t nb = 0U;

    mb_spin_lock(&cl->lock);
    for (size_t i = 0U; i < DRM_MAX_HANDLES; i++) {
        if (cl->gems[i].used && cl->gems[i].buf != nullptr) {
            drop_bufs[nb++] = cl->gems[i].buf;
            cl->gems[i].buf = nullptr;
            cl->gems[i].used = false;
        }
    }
    for (size_t i = 0U; i < DRM_MAX_FBS; i++) {
        if (cl->fbs[i].used && cl->fbs[i].buf != nullptr) {
            drop_bufs[nb++] = cl->fbs[i].buf;
            cl->fbs[i].buf = nullptr;
            cl->fbs[i].used = false;
        }
    }
    bool was_card = !cl->is_render;
    mb_spin_unlock(&cl->lock);

    for (;;) {
        mb_fence_t *f = nullptr;
        mb_spin_lock(&cl->lock);
        for (size_t i = 0U; i < DRM_MAX_SYNCOBJS && f == nullptr; i++) {
            if (!cl->syncobjs[i].used) {
                continue;
            }
            if (cl->syncobjs[i].has_shared_comp) {
                mb_fence_completer_t sc = cl->syncobjs[i].shared_comp;
                cl->syncobjs[i].has_shared_comp = false;
                mb_fence_signal_ctx_t sctx = {};
                mb_fence_signal_enter(&sctx);
                mb_fence_fail(&sc, MB_ECANCELED, &sctx);
                mb_fence_signal_leave(&sctx);
            }
            if (cl->syncobjs[i].fence != nullptr) {
                f = cl->syncobjs[i].fence;
                cl->syncobjs[i].fence = nullptr;
                break;
            }
            for (size_t p = 0U; p < DRM_SYNCOBJ_MAX_POINTS; p++) {
                if (cl->syncobjs[i].points[p].used && cl->syncobjs[i].points[p].fence != nullptr) {
                    f = cl->syncobjs[i].points[p].fence;
                    cl->syncobjs[i].points[p].fence = nullptr;
                    cl->syncobjs[i].points[p].used = false;
                    break;
                }
            }
            if (f == nullptr) {
                cl->syncobjs[i].used = false;
            }
        }
        mb_spin_unlock(&cl->lock);
        if (f == nullptr) {
            break;
        }
        mb_fence_release(f);
    }

    for (size_t i = 0U; i < nb; i++) {
        mb_buffer_release(drop_bufs[i]);
    }
    if (was_card) {
        mb_accel_set_vt_master(true);
    }
    mb_kfree(cl, sizeof(mb_drm_client_t), alignof(mb_drm_client_t));
}

static mb_errno_t client_insert_gem(mb_drm_client_t *MB_NONNULL cl, mb_buffer_t *MB_NONNULL buf,
                                    uint32_t *MB_NONNULL out_handle) {
    mb_buffer_retain(buf);
    mb_spin_lock(&cl->lock);
    for (size_t i = 0U; i < DRM_MAX_HANDLES; i++) {
        if (!cl->gems[i].used) {
            uint32_t h = cl->next_handle++;
            cl->gems[i].used = true;
            cl->gems[i].handle = h;
            cl->gems[i].mmap_offset = ((uint64_t)h << 24);
            cl->gems[i].buf = buf;
            *out_handle = h;
            mb_spin_unlock(&cl->lock);
            return MB_OK;
        }
    }
    mb_spin_unlock(&cl->lock);
    mb_buffer_release(buf);
    return MB_ENOSPC;
}

static mb_buffer_t *MB_NULLABLE client_lookup_gem(mb_drm_client_t *MB_NONNULL cl, uint32_t handle,
                                                  uint64_t *MB_NULLABLE out_mmap_off) {
    mb_buffer_t *b = nullptr;
    mb_spin_lock(&cl->lock);
    for (size_t i = 0U; i < DRM_MAX_HANDLES; i++) {
        if (cl->gems[i].used && cl->gems[i].handle == handle && cl->gems[i].buf != nullptr) {
            b = cl->gems[i].buf;
            mb_buffer_retain(b);
            if (out_mmap_off != nullptr) {
                *out_mmap_off = cl->gems[i].mmap_offset;
            }
            break;
        }
    }
    mb_spin_unlock(&cl->lock);
    return b;
}

mb_vm_object_t *MB_NULLABLE mb_drm_client_mmap_vmobj(mb_drm_client_t *MB_NONNULL cl,
                                                     uint64_t map_offset, uint64_t map_len,
                                                     mb_sleepable_t *MB_NONNULL ctx)
    MB_REQUIRES(ctx) {
    mb_drm_dev_t *dev = resolve_drm_dev(cl);
    if (dev != nullptr && dev->ops->mmap_special != nullptr && map_offset >= (1ULL << 43)) {
        mb_vm_object_t *special = nullptr;
        mb_errno_t err = dev->ops->mmap_special(dev, cl->file_id, map_offset, map_len, &special,
                                                ctx);
        return mb_is_ok(err) ? special : nullptr;
    }

    mb_buffer_t *b = nullptr;
    mb_spin_lock(&cl->lock);
    for (size_t i = 0U; i < DRM_MAX_HANDLES; i++) {
        if (cl->gems[i].used && cl->gems[i].mmap_offset == map_offset &&
            cl->gems[i].buf != nullptr) {
            b = cl->gems[i].buf;
            mb_buffer_retain(b);
            break;
        }
    }
    mb_spin_unlock(&cl->lock);
    if (b == nullptr) {
        return nullptr;
    }
    mb_vm_object_t *vmo = mb_buffer_get_vmobj(b);
    mb_buffer_release(b);
    return vmo;
}

static mb_fence_t *MB_NULLABLE syncobj_get_fence(mb_drm_client_t *MB_NONNULL cl, uint32_t handle,
                                                 bool timeline, uint64_t point,
                                                 bool *MB_NONNULL out_exists) {
    mb_fence_t *f = nullptr;
    *out_exists = false;
    mb_spin_lock(&cl->lock);
    for (size_t i = 0U; i < DRM_MAX_SYNCOBJS; i++) {
        if (!cl->syncobjs[i].used || cl->syncobjs[i].handle != handle) {
            continue;
        }
        *out_exists = true;
        if (timeline && point != 0ULL) {
            uint64_t best_pt = UINT64_MAX;
            for (size_t p = 0U; p < DRM_SYNCOBJ_MAX_POINTS; p++) {
                if (cl->syncobjs[i].points[p].used && cl->syncobjs[i].points[p].point >= point &&
                    cl->syncobjs[i].points[p].point <= best_pt) {
                    best_pt = cl->syncobjs[i].points[p].point;
                    f = cl->syncobjs[i].points[p].fence;
                }
            }
        } else {
            f = cl->syncobjs[i].fence;
        }
        if (f != nullptr) {
            mb_fence_retain(f);
        }
        break;
    }
    mb_spin_unlock(&cl->lock);
    return f;
}

static mb_errno_t syncobj_set_fence(mb_drm_client_t *MB_NONNULL cl, uint32_t handle, bool timeline,
                                    uint64_t point, mb_fence_t *MB_NULLABLE fence) {
    if (fence != nullptr) {
        mb_fence_retain(fence);
    }
    mb_fence_t *old = nullptr;
    bool ok = false;
    mb_spin_lock(&cl->lock);
    for (size_t i = 0U; i < DRM_MAX_SYNCOBJS; i++) {
        if (!cl->syncobjs[i].used || cl->syncobjs[i].handle != handle) {
            continue;
        }
        if (timeline && point != 0ULL) {
            size_t slot = DRM_SYNCOBJ_MAX_POINTS;
            for (size_t p = 0U; p < DRM_SYNCOBJ_MAX_POINTS; p++) {
                if (cl->syncobjs[i].points[p].used && cl->syncobjs[i].points[p].point == point) {
                    slot = p;
                    break;
                }
                if (!cl->syncobjs[i].points[p].used && slot == DRM_SYNCOBJ_MAX_POINTS) {
                    slot = p;
                }
            }
            if (slot == DRM_SYNCOBJ_MAX_POINTS) {
                /* Evict oldest completed point if full. */
                slot = 0U;
            }
            old = cl->syncobjs[i].points[slot].fence;
            cl->syncobjs[i].points[slot].used = (fence != nullptr);
            cl->syncobjs[i].points[slot].point = point;
            cl->syncobjs[i].points[slot].fence = fence;
            ok = true;
        } else {
            mb_fence_t *prev = cl->syncobjs[i].fence;
            bool complete_shared = (fence != nullptr && mb_fence_is_done(fence));
            if (complete_shared && prev != nullptr) {
                /* Complete any shared-syncobj completer attached to this fence. */
                for (size_t s = 0U; s < DRM_MAX_SYNCOBJS; s++) {
                    if (cl->syncobjs[s].used && cl->syncobjs[s].has_shared_comp &&
                        cl->syncobjs[s].fence == prev) {
                        mb_fence_completer_t sc = cl->syncobjs[s].shared_comp;
                        cl->syncobjs[s].has_shared_comp = false;
                        mb_fence_signal_ctx_t sctx = {};
                        mb_fence_signal_enter(&sctx);
                        mb_fence_signal(&sc, &sctx);
                        mb_fence_signal_leave(&sctx);
                    }
                }
            }
            old = prev;
            cl->syncobjs[i].fence = fence;
            ok = true;
        }
        break;
    }
    mb_spin_unlock(&cl->lock);
    if (old != nullptr) {
        mb_fence_release(old);
    }
    if (!ok) {
        if (fence != nullptr) {
            mb_fence_release(fence);
        }
        return MB_ENOENT;
    }
    return MB_OK;
}

typedef struct {
    mb_drm_client_t *MB_NONNULL cl;
    mb_fdtable_t *MB_NONNULL fdt;
} drm_icx_env_t;

static mb_errno_t icx_copy_in(void *MB_NONNULL opaque, void *MB_NONNULL dst, uint64_t user_addr,
                              size_t len) {
    (void)opaque;
    return arch_copyin(user_addr, dst, len);
}

static mb_errno_t icx_copy_out(void *MB_NONNULL opaque, const void *MB_NONNULL src,
                               uint64_t user_addr, size_t len) {
    (void)opaque;
    return arch_copyout(src, user_addr, len);
}

static mb_errno_t icx_new_gem(void *MB_NONNULL opaque, uint64_t size,
                              uint32_t *MB_NONNULL out_handle,
                              mb_buffer_t *MB_NULLABLE *MB_NONNULL out_buf) {
    drm_icx_env_t *env = (drm_icx_env_t *)opaque;
    mb_buffer_t *buf = nullptr;
    mb_errno_t err = mb_buffer_create(MB_BUF_SYSTEM, size, 0U, 0U, 0U, MB_FMT_XRGB8888, &buf);
    if (mb_is_err(err) || buf == nullptr) {
        return mb_is_err(err) ? err : MB_ENOMEM;
    }
    uint32_t h = 0U;
    err = client_insert_gem(env->cl, buf, &h);
    if (mb_is_err(err)) {
        mb_buffer_release(buf);
        return err;
    }
    *out_handle = h;
    *out_buf = buf;
    return MB_OK;
}

static mb_buffer_t *MB_NULLABLE icx_get_gem(void *MB_NONNULL opaque, uint32_t handle,
                                            uint64_t *MB_NULLABLE out_mmap_off) {
    drm_icx_env_t *env = (drm_icx_env_t *)opaque;
    return client_lookup_gem(env->cl, handle, out_mmap_off);
}

static mb_errno_t icx_wait_syncobj(void *MB_NONNULL opaque, uint32_t handle, bool timeline,
                                   uint64_t point, uint64_t timeout_ns,
                                   mb_sleepable_t *MB_NONNULL ctx) MB_REQUIRES(ctx) {
    drm_icx_env_t *env = (drm_icx_env_t *)opaque;
    bool exists = false;
    mb_fence_t *f = syncobj_get_fence(env->cl, handle, timeline, point, &exists);
    if (!exists) {
        return MB_ENOENT;
    }
    if (f == nullptr) {
        return MB_EINVAL;
    }
    mb_errno_t err = mb_fence_wait_ns(f, timeout_ns, ctx);
    mb_fence_release(f);
    if (err.code == MB_ETIMEDOUT.code) {
        return MB_ETIMEDOUT;
    }
    return MB_OK;
}

static mb_errno_t icx_signal_syncobj(void *MB_NONNULL opaque, uint32_t handle, bool timeline,
                                     uint64_t point, mb_fence_t *MB_NONNULL fence) {
    drm_icx_env_t *env = (drm_icx_env_t *)opaque;
    return syncobj_set_fence(env->cl, handle, timeline, point, fence);
}

static mb_errno_t icx_alloc_syncobj(void *MB_NONNULL opaque, mb_fence_t *MB_NULLABLE fence,
                                    uint32_t *MB_NONNULL out_handle) {
    drm_icx_env_t *env = (drm_icx_env_t *)opaque;
    mb_drm_client_t *cl = env->cl;
    if (fence != nullptr) {
        mb_fence_retain(fence);
    }
    mb_spin_lock(&cl->lock);
    for (size_t i = 0U; i < DRM_MAX_SYNCOBJS; i++) {
        if (!cl->syncobjs[i].used) {
            uint32_t h = cl->next_syncobj++;
            cl->syncobjs[i].used = true;
            cl->syncobjs[i].handle = h;
            cl->syncobjs[i].fence = fence;
            cl->syncobjs[i].has_shared_comp = false;
            *out_handle = h;
            mb_spin_unlock(&cl->lock);
            return MB_OK;
        }
    }
    mb_spin_unlock(&cl->lock);
    if (fence != nullptr) {
        mb_fence_release(fence);
    }
    return MB_ENOSPC;
}

static mb_errno_t lookup_sync_fd(mb_fdtable_t *MB_NONNULL fdt, int fd,
                                 mb_fence_t *MB_NULLABLE *MB_NONNULL out_fence);
static mb_errno_t install_sync_fd(mb_fdtable_t *MB_NONNULL fdt, mb_fence_t *MB_NONNULL fence,
                                  int *MB_NONNULL out_fd);

static mb_errno_t icx_install_sync_fd(void *MB_NONNULL opaque, mb_fence_t *MB_NONNULL fence,
                                      int *MB_NONNULL out_fd) {
    drm_icx_env_t *env = (drm_icx_env_t *)opaque;
    return install_sync_fd(env->fdt, fence, out_fd);
}

static mb_errno_t icx_lookup_sync_fd(void *MB_NONNULL opaque, int fd,
                                     mb_fence_t *MB_NULLABLE *MB_NONNULL out_fence) {
    drm_icx_env_t *env = (drm_icx_env_t *)opaque;
    return lookup_sync_fd(env->fdt, fd, out_fence);
}

static mb_errno_t lookup_dmabuf_fd(mb_fdtable_t *MB_NONNULL fdt, int fd,
                                   mb_buffer_t *MB_NULLABLE *MB_NONNULL out_buf) {
    if (fd < 0) {
        return MB_EBADF;
    }
    mb_file_t *f = nullptr;
    mb_errno_t err = mb_fd_lookup(fdt, fd, 0ULL, &f);
    if (mb_is_err(err) || f == nullptr) {
        return mb_is_err(err) ? err : MB_EBADF;
    }
    if (f->kind != MB_FILE_DMABUF || f->dmabuf == nullptr) {
        mb_file_release(f);
        return MB_EINVAL;
    }
    mb_buffer_retain(f->dmabuf);
    *out_buf = f->dmabuf;
    mb_file_release(f);
    return MB_OK;
}

static mb_errno_t lookup_sync_fd(mb_fdtable_t *MB_NONNULL fdt, int fd,
                                 mb_fence_t *MB_NULLABLE *MB_NONNULL out_fence) {
    if (fd < 0) {
        *out_fence = nullptr;
        return MB_OK;
    }
    mb_file_t *f = nullptr;
    mb_errno_t err = mb_fd_lookup(fdt, fd, 0ULL, &f);
    if (mb_is_err(err) || f == nullptr) {
        return mb_is_err(err) ? err : MB_EBADF;
    }
    if (f->kind != MB_FILE_SYNC_FILE || f->sync_fence == nullptr) {
        mb_file_release(f);
        return MB_EINVAL;
    }
    mb_fence_retain(f->sync_fence);
    *out_fence = f->sync_fence;
    mb_file_release(f);
    return MB_OK;
}

static mb_errno_t install_sync_fd(mb_fdtable_t *MB_NONNULL fdt, mb_fence_t *MB_NONNULL fence,
                                  int *MB_NONNULL out_fd) {
    mb_file_t *sf = mb_file_alloc_sync_file(fence, MB_O_RDONLY);
    if (sf == nullptr) {
        return MB_ENOMEM;
    }
    mb_errno_t err = mb_fd_install(fdt, sf, MB_FD_CLOEXEC, MB_CAP_ALL, 0, out_fd);
    mb_file_release(sf);
    return err;
}

static mb_errno_t copyout_drm_str(uint64_t dst_ua, uint64_t *MB_NONNULL inout_len,
                                  const char *MB_NONNULL s) {
    size_t slen = strnlen(s, 63U);
    uint64_t cap = *inout_len;
    *inout_len = (uint64_t)slen;
    if (dst_ua != 0ULL && cap > 0ULL) {
        size_t n = (cap < slen) ? (size_t)cap : slen;
        return arch_copyout(s, dst_ua, n);
    }
    return MB_OK;
}

mb_errno_t mb_drm_ioctl(mb_drm_client_t *MB_NONNULL cl, mb_fdtable_t *MB_NONNULL fdt, uint8_t nr,
                        void *MB_NONNULL data, size_t data_len, size_t user_len, bool is_priv,
                        mb_sleepable_t *MB_NONNULL ctx) MB_REQUIRES(ctx) {
    mb_drm_dev_t *dev = resolve_drm_dev(cl);
    if (dev == nullptr || !dev->active) {
        return MB_ENXIO;
    }

    /* Dispatch driver-private ioctls (0x40..0x9f) to driver; reserve 0x5f for M8 composite only
     * on drivers that implement gpu_submit (so i915's 0x5f GEM_SET_DOMAIN routes cleanly). */
    bool is_m8_composite = (nr == MB_DRM_NR_MB_COMPOSITE && dev->ops->gpu_submit != nullptr);
    if (nr >= MB_DRM_COMMAND_BASE && nr < MB_DRM_COMMAND_END && !is_m8_composite &&
        dev->ops->driver_ioctl != nullptr) {
        drm_icx_env_t env = { .cl = cl, .fdt = fdt };
        mb_drm_ioctl_ctx_t icx = {
            .opaque = &env,
            .file_id = cl->file_id,
            .may_prioritize = is_priv,
            .copy_in = icx_copy_in,
            .copy_out = icx_copy_out,
            .new_gem = icx_new_gem,
            .get_gem = icx_get_gem,
            .wait_syncobj = icx_wait_syncobj,
            .signal_syncobj = icx_signal_syncobj,
            .alloc_syncobj = icx_alloc_syncobj,
            .install_sync_fd = icx_install_sync_fd,
            .lookup_sync_fd = icx_lookup_sync_fd,
        };
        return dev->ops->driver_ioctl(dev, &icx, nr, data, user_len, ctx);
    }

    switch (nr) {
    case MB_DRM_NR_VERSION: {
        if (data_len < sizeof(mb_drm_version_t)) {
            return MB_EINVAL;
        }
        mb_drm_version_t *v = (mb_drm_version_t *)data;
        bool use_dev_ver = dev->explicit_version || (dev->version_major > 0);
        v->version_major = use_dev_ver ? dev->version_major : 1;
        v->version_minor = use_dev_ver ? dev->version_minor : 4;
        v->version_patchlevel = dev->version_patchlevel;
        mb_errno_t e = copyout_drm_str(v->name_ua, &v->name_len, dev->name);
        if (mb_is_ok(e)) {
            e = copyout_drm_str(v->date_ua, &v->date_len, "20261230");
        }
        if (mb_is_ok(e)) {
            e = copyout_drm_str(v->desc_ua, &v->desc_len, dev->desc);
        }
        return e;
    }

    case MB_DRM_NR_GET_CAP: {
        if (data_len < sizeof(mb_drm_get_cap_t)) {
            return MB_EINVAL;
        }
        mb_drm_get_cap_t *c = (mb_drm_get_cap_t *)data;
        if (c->capability == MB_DRM_CAP_ID_DUMB_BUFFER) {
            c->value = ((dev->caps & MB_DRM_CAP_MODESET) != 0U) ? 1ULL : 0ULL;
        } else if (c->capability == MB_DRM_CAP_ID_PRIME) {
            c->value = ((dev->caps & MB_DRM_CAP_PRIME) != 0U) ? 3ULL : 0ULL; /* IMPORT | EXPORT */
        } else if (c->capability == MB_DRM_CAP_ID_SYNCOBJ ||
                   c->capability == MB_DRM_CAP_ID_SYNCOBJ_TIMELINE) {
            c->value = ((dev->caps & MB_DRM_CAP_SYNCOBJ) != 0U) ? 1ULL : 0ULL;
        } else if (c->capability == MB_DRM_CAP_ID_ATOMIC) {
            c->value = ((dev->caps & MB_DRM_CAP_ATOMIC) != 0U) ? 1ULL : 0ULL;
        } else {
            c->value = 0ULL;
        }
        return MB_OK;
    }

    case MB_DRM_NR_SET_MASTER:
        mb_spin_lock(&cl->lock);
        cl->is_master = true;
        mb_spin_unlock(&cl->lock);
        mb_accel_set_vt_master(false);
        return MB_OK;

    case MB_DRM_NR_DROP_MASTER:
        mb_spin_lock(&cl->lock);
        cl->is_master = false;
        mb_spin_unlock(&cl->lock);
        mb_accel_set_vt_master(true);
        return MB_OK;

    case MB_DRM_NR_MODE_GETRESOURCES: {
        if (data_len < sizeof(mb_drm_mode_res_t)) {
            return MB_EINVAL;
        }
        if ((dev->caps & MB_DRM_CAP_MODESET) == 0U) {
            return MB_EOPNOTSUPP;
        }
        mb_drm_mode_res_t *r = (mb_drm_mode_res_t *)data;
        memset(r, 0, sizeof(*r));
        r->count_crtcs = 1U;
        r->count_connectors = 1U;
        r->count_encoders = 1U;
        r->min_width = 16U;
        r->max_width = 7680U;
        r->min_height = 16U;
        r->max_height = 4320U;
        r->crtc_id = 31U;
        r->connector_id = 41U;
        r->encoder_id = 51U;
        r->mode_w = dev->mode_w;
        r->mode_h = dev->mode_h;
        r->refresh_mhz = dev->refresh_mhz;
        return MB_OK;
    }

    case MB_DRM_NR_MODE_CREATE_DUMB: {
        if (data_len < sizeof(mb_drm_mode_create_dumb_t)) {
            return MB_EINVAL;
        }
        mb_drm_mode_create_dumb_t *d = (mb_drm_mode_create_dumb_t *)data;
        if (d->width == 0U || d->height == 0U || d->bpp == 0U || d->bpp > 64U) {
            return MB_EINVAL;
        }
        uint64_t pitch = 0ULL;
        uint64_t size = 0ULL;
        uint64_t cpp = (uint64_t)((d->bpp + 7U) / 8U);
        if (ckd_mul(&pitch, (uint64_t)d->width, cpp) ||
            ckd_mul(&size, pitch, (uint64_t)d->height) || pitch > UINT32_MAX) {
            return MB_EOVERFLOW;
        }
        uint64_t aligned = (size + 4095ULL) & ~4095ULL;
        mb_buffer_t *buf = nullptr;
        mb_errno_t err = mb_buffer_create(MB_BUF_CONTIGUOUS, aligned, d->width, d->height,
                                          (uint32_t)pitch, MB_FMT_XRGB8888, &buf);
        if (mb_is_err(err) || buf == nullptr) {
            return mb_is_err(err) ? err : MB_ENOMEM;
        }
        uint32_t handle = 0U;
        err = client_insert_gem(cl, buf, &handle);
        mb_buffer_release(buf);
        if (mb_is_err(err)) {
            return err;
        }
        d->handle = handle;
        d->pitch = (uint32_t)pitch;
        d->size = aligned;
        return MB_OK;
    }

    case MB_DRM_NR_MODE_MAP_DUMB: {
        if (data_len < sizeof(mb_drm_mode_map_dumb_t)) {
            return MB_EINVAL;
        }
        mb_drm_mode_map_dumb_t *m = (mb_drm_mode_map_dumb_t *)data;
        uint64_t off = 0ULL;
        mb_buffer_t *buf = client_lookup_gem(cl, m->handle, &off);
        if (buf == nullptr) {
            return MB_ENOENT;
        }
        mb_buffer_release(buf);
        m->offset = off;
        return MB_OK;
    }

    case MB_DRM_NR_MODE_DESTROY_DUMB: {
        if (data_len < sizeof(mb_drm_mode_destroy_dumb_t)) {
            return MB_EINVAL;
        }
        mb_drm_mode_destroy_dumb_t *d = (mb_drm_mode_destroy_dumb_t *)data;
        mb_buffer_t *victim = nullptr;
        mb_spin_lock(&cl->lock);
        for (size_t i = 0U; i < DRM_MAX_HANDLES; i++) {
            if (cl->gems[i].used && cl->gems[i].handle == d->handle) {
                victim = cl->gems[i].buf;
                cl->gems[i].buf = nullptr;
                cl->gems[i].used = false;
                break;
            }
        }
        mb_spin_unlock(&cl->lock);
        if (victim == nullptr) {
            return MB_ENOENT;
        }
        mb_buffer_release(victim);
        return MB_OK;
    }

    case MB_DRM_NR_PRIME_HANDLE_TO_FD: {
        if (data_len < sizeof(mb_drm_prime_handle_t)) {
            return MB_EINVAL;
        }
        mb_drm_prime_handle_t *p = (mb_drm_prime_handle_t *)data;
        mb_buffer_t *buf = client_lookup_gem(cl, p->handle, nullptr);
        if (buf == nullptr) {
            return MB_ENOENT;
        }
        mb_file_t *df = mb_file_alloc_dmabuf(buf, MB_O_RDWR);
        mb_buffer_release(buf);
        if (df == nullptr) {
            return MB_ENOMEM;
        }
        int new_fd = -1;
        uint32_t fdf = ((p->flags & MB_O_CLOEXEC) != 0U) ? MB_FD_CLOEXEC : 0U;
        mb_errno_t err = mb_fd_install(fdt, df, fdf, MB_CAP_ALL, 0, &new_fd);
        mb_file_release(df);
        if (mb_is_err(err)) {
            return err;
        }
        p->fd = new_fd;
        return MB_OK;
    }

    case MB_DRM_NR_PRIME_FD_TO_HANDLE: {
        if (data_len < sizeof(mb_drm_prime_handle_t)) {
            return MB_EINVAL;
        }
        mb_drm_prime_handle_t *p = (mb_drm_prime_handle_t *)data;
        mb_buffer_t *buf = nullptr;
        mb_errno_t err = lookup_dmabuf_fd(fdt, p->fd, &buf);
        if (mb_is_err(err) || buf == nullptr) {
            return mb_is_err(err) ? err : MB_EINVAL;
        }
        uint32_t h = 0U;
        err = client_insert_gem(cl, buf, &h);
        mb_buffer_release(buf);
        if (mb_is_err(err)) {
            return err;
        }
        p->handle = h;
        return MB_OK;
    }

    case MB_DRM_NR_MODE_ADDFB2: {
        if (data_len < sizeof(mb_drm_mode_fb_cmd2_t)) {
            return MB_EINVAL;
        }
        mb_drm_mode_fb_cmd2_t *fb = (mb_drm_mode_fb_cmd2_t *)data;
        uint64_t need = 0ULL;
        mb_errno_t err = mb_format_validate_surface(fb->pixel_format, fb->width, fb->height,
                                                    fb->pitches[0], &need);
        if (mb_is_err(err)) {
            return err;
        }
        mb_buffer_t *buf = client_lookup_gem(cl, fb->handles[0], nullptr);
        if (buf == nullptr) {
            return MB_ENOENT;
        }
        if (buf->size < need) {
            mb_buffer_release(buf);
            return MB_EINVAL;
        }
        mb_spin_lock(&cl->lock);
        for (size_t i = 0U; i < DRM_MAX_FBS; i++) {
            if (!cl->fbs[i].used) {
                uint32_t id = cl->next_fb_id++;
                cl->fbs[i].used = true;
                cl->fbs[i].fb_id = id;
                cl->fbs[i].width = fb->width;
                cl->fbs[i].height = fb->height;
                cl->fbs[i].pitch = fb->pitches[0];
                cl->fbs[i].fourcc = fb->pixel_format;
                cl->fbs[i].buf = buf;
                fb->fb_id = id;
                mb_spin_unlock(&cl->lock);
                return MB_OK;
            }
        }
        mb_spin_unlock(&cl->lock);
        mb_buffer_release(buf);
        return MB_ENOSPC;
    }

    case MB_DRM_NR_MODE_RMFB: {
        if (data_len < sizeof(uint32_t)) {
            return MB_EINVAL;
        }
        uint32_t fb_id = *(const uint32_t *)data;
        mb_buffer_t *victim = nullptr;
        mb_spin_lock(&cl->lock);
        for (size_t i = 0U; i < DRM_MAX_FBS; i++) {
            if (cl->fbs[i].used && cl->fbs[i].fb_id == fb_id) {
                victim = cl->fbs[i].buf;
                cl->fbs[i].buf = nullptr;
                cl->fbs[i].used = false;
                break;
            }
        }
        mb_spin_unlock(&cl->lock);
        if (victim == nullptr) {
            return MB_ENOENT;
        }
        mb_buffer_release(victim);
        return MB_OK;
    }

    case MB_DRM_NR_MODE_ATOMIC: {
        if (data_len < sizeof(mb_drm_mode_atomic_t)) {
            return MB_EINVAL;
        }
        if (dev->ops->atomic_commit == nullptr) {
            return MB_EOPNOTSUPP;
        }
        mb_drm_mode_atomic_t *a = (mb_drm_mode_atomic_t *)data;
        mb_buffer_t *scanout = nullptr;
        uint32_t fb_w = 0U, fb_h = 0U, fb_pitch = 0U, fb_fourcc = 0U;
        mb_spin_lock(&cl->lock);
        for (size_t i = 0U; i < DRM_MAX_FBS; i++) {
            if (cl->fbs[i].used && cl->fbs[i].fb_id == a->fb_id && cl->fbs[i].buf != nullptr) {
                scanout = cl->fbs[i].buf;
                mb_buffer_retain(scanout);
                fb_w = cl->fbs[i].width;
                fb_h = cl->fbs[i].height;
                fb_pitch = cl->fbs[i].pitch;
                fb_fourcc = cl->fbs[i].fourcc;
                break;
            }
        }
        mb_spin_unlock(&cl->lock);
        if (scanout == nullptr) {
            return MB_ENOENT;
        }

        mb_fence_t *in_f = nullptr;
        mb_errno_t err = lookup_sync_fd(fdt, a->in_fence_fd, &in_f);
        if (mb_is_err(err)) {
            mb_buffer_release(scanout);
            return err;
        }

        mb_kms_atomic_req_t kreq = {};
        kreq.crtc_count = 1U;
        kreq.plane_count = 1U;
        kreq.test_only = (a->flags & 1U) != 0U;
        kreq.allow_modeset = (a->flags & 2U) != 0U;
        kreq.crtcs[0] = (mb_kms_crtc_req_t){
            .crtc_id = (a->crtc_id != 0U) ? a->crtc_id : 31U,
            .active = true,
            .mode_w = dev->mode_w,
            .mode_h = dev->mode_h,
            .refresh_mhz = dev->refresh_mhz,
        };
        kreq.planes[0] = (mb_kms_plane_req_t){
            .plane_id = 61U,
            .crtc_id = kreq.crtcs[0].crtc_id,
            .fb_id = a->fb_id,
            .type = MB_DRM_PLANE_PRIMARY,
            .fourcc = fb_fourcc,
            .fb_w = fb_w,
            .fb_h = fb_h,
            .fb_pitch = fb_pitch,
            .fb_buf_bytes = scanout->size,
            .src_x = 0U,
            .src_y = 0U,
            .src_w = (a->src_w != 0U) ? a->src_w : fb_w,
            .src_h = (a->src_h != 0U) ? a->src_h : fb_h,
            .crtc_x = 0,
            .crtc_y = 0,
            .crtc_w = (a->crtc_w != 0U) ? a->crtc_w : fb_w,
            .crtc_h = (a->crtc_h != 0U) ? a->crtc_h : fb_h,
        };

        mb_fence_t *out_f = nullptr;
        err = dev->ops->atomic_commit(dev, &kreq, scanout, in_f, &out_f, ctx);
        if (in_f != nullptr) {
            mb_fence_release(in_f);
        }
        mb_buffer_release(scanout);
        if (mb_is_err(err)) {
            if (out_f != nullptr) {
                mb_fence_release(out_f);
            }
            return err;
        }
        a->out_fence_fd = -1;
        if (out_f != nullptr) {
            int out_fd = -1;
            err = install_sync_fd(fdt, out_f, &out_fd);
            mb_fence_release(out_f);
            if (mb_is_err(err)) {
                return err;
            }
            a->out_fence_fd = out_fd;
        }
        return MB_OK;
    }

    case MB_DRM_NR_SYNCOBJ_CREATE: {
        if (data_len < sizeof(mb_drm_syncobj_create_t)) {
            return MB_EINVAL;
        }
        mb_drm_syncobj_create_t *sc = (mb_drm_syncobj_create_t *)data;
        mb_fence_t *f = nullptr;
        if ((sc->flags & 1U) != 0U) {
            mb_errno_t e = mb_fence_create_signalled(dev->name, &f);
            if (mb_is_err(e)) {
                return e;
            }
        }
        mb_spin_lock(&cl->lock);
        for (size_t i = 0U; i < DRM_MAX_SYNCOBJS; i++) {
            if (!cl->syncobjs[i].used) {
                uint32_t h = cl->next_syncobj++;
                cl->syncobjs[i].used = true;
                cl->syncobjs[i].handle = h;
                cl->syncobjs[i].fence = f;
                sc->handle = h;
                mb_spin_unlock(&cl->lock);
                return MB_OK;
            }
        }
        mb_spin_unlock(&cl->lock);
        if (f != nullptr) {
            mb_fence_release(f);
        }
        return MB_ENOSPC;
    }

    case MB_DRM_NR_SYNCOBJ_DESTROY: {
        if (data_len < sizeof(mb_drm_syncobj_create_t)) {
            return MB_EINVAL;
        }
        mb_drm_syncobj_create_t *sc = (mb_drm_syncobj_create_t *)data;
        mb_fence_t *victim = nullptr;
        bool found = false;
        mb_spin_lock(&cl->lock);
        for (size_t i = 0U; i < DRM_MAX_SYNCOBJS; i++) {
            if (cl->syncobjs[i].used && cl->syncobjs[i].handle == sc->handle) {
                if (cl->syncobjs[i].has_shared_comp) {
                    mb_fence_completer_t shc = cl->syncobjs[i].shared_comp;
                    cl->syncobjs[i].has_shared_comp = false;
                    mb_fence_signal_ctx_t sctx = {};
                    mb_fence_signal_enter(&sctx);
                    mb_fence_fail(&shc, MB_ECANCELED, &sctx);
                    mb_fence_signal_leave(&sctx);
                }
                victim = cl->syncobjs[i].fence;
                cl->syncobjs[i].fence = nullptr;
                cl->syncobjs[i].used = false;
                found = true;
                break;
            }
        }
        mb_spin_unlock(&cl->lock);
        if (!found) {
            return MB_ENOENT;
        }
        if (victim != nullptr) {
            mb_fence_release(victim);
        }
        return MB_OK;
    }

    case MB_DRM_NR_SYNCOBJ_HANDLE_TO_FD: {
        if (data_len < sizeof(mb_drm_syncobj_handle_t)) {
            return MB_EINVAL;
        }
        mb_drm_syncobj_handle_t *sh = (mb_drm_syncobj_handle_t *)data;
        if ((sh->flags & ~1U) != 0U) {
            return MB_EINVAL;
        }
        bool export_sf = (sh->flags & 1U) != 0U;
        mb_fence_t *f = nullptr;
        bool found = false;
        mb_spin_lock(&cl->lock);
        for (size_t i = 0U; i < DRM_MAX_SYNCOBJS; i++) {
            if (cl->syncobjs[i].used && cl->syncobjs[i].handle == sh->handle) {
                found = true;
                f = cl->syncobjs[i].fence;
                if (f == nullptr && !export_sf) {
                    /* Exporting an empty syncobj object FD: create a shared placeholder fence. */
                    mb_fence_t *nf = nullptr;
                    mb_fence_completer_t nc = {};
                    if (mb_is_ok(mb_fence_create(dev->name, "syncobj", sh->handle, &nf, &nc)) &&
                        nf != nullptr) {
                        cl->syncobjs[i].fence = nf;
                        cl->syncobjs[i].shared_comp = nc;
                        cl->syncobjs[i].has_shared_comp = true;
                        f = nf;
                    }
                }
                if (f != nullptr) {
                    mb_fence_retain(f);
                }
                break;
            }
        }
        mb_spin_unlock(&cl->lock);
        if (!found) {
            return MB_ENOENT;
        }
        if (f == nullptr) {
            return MB_EINVAL;
        }
        int fd = -1;
        mb_errno_t err = install_sync_fd(fdt, f, &fd);
        mb_fence_release(f);
        if (mb_is_err(err)) {
            return err;
        }
        sh->fd = fd;
        return MB_OK;
    }

    case MB_DRM_NR_SYNCOBJ_FD_TO_HANDLE: {
        if (data_len < sizeof(mb_drm_syncobj_handle_t)) {
            return MB_EINVAL;
        }
        mb_drm_syncobj_handle_t *sh = (mb_drm_syncobj_handle_t *)data;
        if ((sh->flags & ~1U) != 0U || sh->fd < 0) {
            return MB_EINVAL;
        }
        mb_fence_t *f = nullptr;
        mb_errno_t err = lookup_sync_fd(fdt, sh->fd, &f);
        if (mb_is_err(err) || f == nullptr) {
            return MB_EINVAL;
        }
        mb_fence_t *old = nullptr;
        bool ok = false;
        mb_spin_lock(&cl->lock);
        if (sh->handle == 0U) {
            for (size_t i = 0U; i < DRM_MAX_SYNCOBJS; i++) {
                if (!cl->syncobjs[i].used) {
                    uint32_t h = cl->next_syncobj++;
                    cl->syncobjs[i].used = true;
                    cl->syncobjs[i].handle = h;
                    cl->syncobjs[i].fence = f;
                    cl->syncobjs[i].has_shared_comp = false;
                    sh->handle = h;
                    ok = true;
                    break;
                }
            }
        } else {
            for (size_t i = 0U; i < DRM_MAX_SYNCOBJS; i++) {
                if (cl->syncobjs[i].used && cl->syncobjs[i].handle == sh->handle) {
                    old = cl->syncobjs[i].fence;
                    cl->syncobjs[i].fence = f;
                    ok = true;
                    break;
                }
            }
        }
        mb_spin_unlock(&cl->lock);
        if (old != nullptr) {
            mb_fence_release(old);
        }
        if (!ok) {
            mb_fence_release(f);
            return (sh->handle == 0U) ? MB_ENOSPC : MB_ENOENT;
        }
        return MB_OK;
    }

    case MB_DRM_NR_SYNCOBJ_WAIT: {
        if (data_len < sizeof(mb_drm_syncobj_wait_t)) {
            return MB_EINVAL;
        }
        mb_drm_syncobj_wait_t *sw = (mb_drm_syncobj_wait_t *)data;
        if (sw->count_handles == 0U || sw->count_handles > 64U) {
            return MB_EINVAL;
        }
        uint32_t handles[64] = {};
        mb_errno_t err =
            arch_copyin(sw->handles_ua, handles, (size_t)sw->count_handles * sizeof(uint32_t));
        if (mb_is_err(err)) {
            return err;
        }
        bool wait_all = (sw->flags & 1U) != 0U;
        uint64_t deadline_ns = (sw->timeout_nsec > 0) ? (uint64_t)sw->timeout_nsec : 0ULL;

        for (;;) {
            uint32_t done_cnt = 0U;
            for (uint32_t i = 0U; i < sw->count_handles; i++) {
                bool exists = false;
                mb_fence_t *f = syncobj_get_fence(cl, handles[i], false, 0ULL, &exists);
                if (!exists) {
                    return MB_ENOENT;
                }
                if (f == nullptr) {
                    return MB_EINVAL;
                }
                bool done = mb_fence_is_done(f);
                mb_fence_release(f);
                if (done) {
                    if (!wait_all) {
                        sw->first_signaled = i;
                        return MB_OK;
                    }
                    done_cnt++;
                }
            }
            if (wait_all && done_cnt == sw->count_handles) {
                sw->first_signaled = 0U;
                return MB_OK;
            }
            uint64_t now = mb_now_ns();
            if (deadline_ns <= now) {
                return MB_ETIMEDOUT;
            }
            uint64_t rem = deadline_ns - now;
            if (rem > 5000000ULL) {
                rem = 5000000ULL;
            }
            bool exists = false;
            mb_fence_t *f0 = syncobj_get_fence(cl, handles[0], false, 0ULL, &exists);
            if (f0 != nullptr) {
                (void)mb_fence_wait_ns(f0, rem, ctx);
                mb_fence_release(f0);
            } else {
                mb_sleep_ms(1ULL, ctx);
            }
        }
    }

    case MB_DRM_NR_SYNCOBJ_TIMELINE_WAIT: {
        if (data_len < sizeof(mb_drm_syncobj_timeline_wait_t)) {
            return MB_EINVAL;
        }
        mb_drm_syncobj_timeline_wait_t *sw = (mb_drm_syncobj_timeline_wait_t *)data;
        if (sw->count_handles == 0U || sw->count_handles > 32U) {
            return MB_EINVAL;
        }
        uint32_t handles[32] = {};
        uint64_t points[32] = {};
        mb_errno_t err =
            arch_copyin(sw->handles_ua, handles, (size_t)sw->count_handles * sizeof(uint32_t));
        if (mb_is_err(err)) {
            return err;
        }
        err = arch_copyin(sw->points_ua, points, (size_t)sw->count_handles * sizeof(uint64_t));
        if (mb_is_err(err)) {
            return err;
        }
        bool wait_all = (sw->flags & 1U) != 0U;
        uint64_t deadline_ns = (sw->timeout_nsec > 0) ? (uint64_t)sw->timeout_nsec : 0ULL;

        for (;;) {
            uint32_t done_cnt = 0U;
            for (uint32_t i = 0U; i < sw->count_handles; i++) {
                bool exists = false;
                mb_fence_t *f =
                    syncobj_get_fence(cl, handles[i], points[i] != 0ULL, points[i], &exists);
                if (!exists) {
                    return MB_ENOENT;
                }
                bool done = (f != nullptr) && mb_fence_is_done(f);
                if (f != nullptr) {
                    mb_fence_release(f);
                }
                if (done) {
                    if (!wait_all) {
                        sw->first_signaled = i;
                        return MB_OK;
                    }
                    done_cnt++;
                }
            }
            if (wait_all && done_cnt == sw->count_handles) {
                sw->first_signaled = 0U;
                return MB_OK;
            }
            uint64_t now = mb_now_ns();
            if (deadline_ns <= now) {
                return MB_ETIMEDOUT;
            }
            mb_sleep_ms(1ULL, ctx);
        }
    }

    case MB_DRM_NR_SYNCOBJ_RESET: {
        if (data_len < sizeof(mb_drm_syncobj_array_t)) {
            return MB_EINVAL;
        }
        const mb_drm_syncobj_array_t *arr = (const mb_drm_syncobj_array_t *)data;
        if (arr->count_handles == 0U || arr->count_handles > 64U) {
            return MB_EINVAL;
        }
        uint32_t handles[64] = {};
        mb_errno_t err =
            arch_copyin(arr->handles_ua, handles, (size_t)arr->count_handles * sizeof(uint32_t));
        if (mb_is_err(err)) {
            return err;
        }
        for (uint32_t i = 0U; i < arr->count_handles; i++) {
            err = syncobj_set_fence(cl, handles[i], false, 0ULL, nullptr);
            if (mb_is_err(err)) {
                return err;
            }
        }
        return MB_OK;
    }

    case MB_DRM_NR_SYNCOBJ_SIGNAL: {
        if (user_len <= sizeof(mb_drm_syncobj_create_t)) {
            const mb_drm_syncobj_create_t *sc = (const mb_drm_syncobj_create_t *)data;
            mb_fence_t *f = nullptr;
            mb_errno_t err = mb_fence_create_signalled(dev->name, &f);
            if (mb_is_err(err) || f == nullptr) {
                return mb_is_err(err) ? err : MB_ENOMEM;
            }
            err = syncobj_set_fence(cl, sc->handle, false, 0ULL, f);
            mb_fence_release(f);
            return err;
        }
        const mb_drm_syncobj_array_t *arr = (const mb_drm_syncobj_array_t *)data;
        if (arr->count_handles == 0U || arr->count_handles > 64U) {
            return MB_EINVAL;
        }
        uint32_t handles[64] = {};
        mb_errno_t err =
            arch_copyin(arr->handles_ua, handles, (size_t)arr->count_handles * sizeof(uint32_t));
        if (mb_is_err(err)) {
            return err;
        }
        for (uint32_t i = 0U; i < arr->count_handles; i++) {
            mb_fence_t *f = nullptr;
            err = mb_fence_create_signalled(dev->name, &f);
            if (mb_is_err(err) || f == nullptr) {
                return mb_is_err(err) ? err : MB_ENOMEM;
            }
            err = syncobj_set_fence(cl, handles[i], false, 0ULL, f);
            mb_fence_release(f);
            if (mb_is_err(err)) {
                return err;
            }
        }
        return MB_OK;
    }

    case MB_DRM_NR_SYNCOBJ_TIMELINE_SIGNAL: {
        if (data_len < sizeof(mb_drm_syncobj_timeline_array_t)) {
            return MB_EINVAL;
        }
        const mb_drm_syncobj_timeline_array_t *arr = (const mb_drm_syncobj_timeline_array_t *)data;
        if (arr->count_handles == 0U || arr->count_handles > 32U) {
            return MB_EINVAL;
        }
        uint32_t handles[32] = {};
        uint64_t points[32] = {};
        mb_errno_t err =
            arch_copyin(arr->handles_ua, handles, (size_t)arr->count_handles * sizeof(uint32_t));
        if (mb_is_err(err)) {
            return err;
        }
        err = arch_copyin(arr->points_ua, points, (size_t)arr->count_handles * sizeof(uint64_t));
        if (mb_is_err(err)) {
            return err;
        }
        for (uint32_t i = 0U; i < arr->count_handles; i++) {
            mb_fence_t *f = nullptr;
            err = mb_fence_create_signalled(dev->name, &f);
            if (mb_is_err(err) || f == nullptr) {
                return mb_is_err(err) ? err : MB_ENOMEM;
            }
            err = syncobj_set_fence(cl, handles[i], points[i] != 0ULL, points[i], f);
            mb_fence_release(f);
            if (mb_is_err(err)) {
                return err;
            }
        }
        return MB_OK;
    }

    case MB_DRM_NR_SYNCOBJ_QUERY: {
        if (data_len < sizeof(mb_drm_syncobj_timeline_array_t)) {
            return MB_EINVAL;
        }
        const mb_drm_syncobj_timeline_array_t *arr = (const mb_drm_syncobj_timeline_array_t *)data;
        if (arr->count_handles == 0U || arr->count_handles > 32U) {
            return MB_EINVAL;
        }
        uint32_t handles[32] = {};
        uint64_t points[32] = {};
        mb_errno_t err =
            arch_copyin(arr->handles_ua, handles, (size_t)arr->count_handles * sizeof(uint32_t));
        if (mb_is_err(err)) {
            return err;
        }
        mb_spin_lock(&cl->lock);
        for (uint32_t i = 0U; i < arr->count_handles; i++) {
            uint64_t max_pt = 0ULL;
            for (size_t s = 0U; s < DRM_MAX_SYNCOBJS; s++) {
                if (cl->syncobjs[s].used && cl->syncobjs[s].handle == handles[i]) {
                    for (size_t p = 0U; p < DRM_SYNCOBJ_MAX_POINTS; p++) {
                        if (cl->syncobjs[s].points[p].used &&
                            cl->syncobjs[s].points[p].fence != nullptr &&
                            mb_fence_is_done(cl->syncobjs[s].points[p].fence) &&
                            cl->syncobjs[s].points[p].point > max_pt) {
                            max_pt = cl->syncobjs[s].points[p].point;
                        }
                    }
                    break;
                }
            }
            points[i] = max_pt;
        }
        mb_spin_unlock(&cl->lock);
        return arch_copyout(points, arr->points_ua, (size_t)arr->count_handles * sizeof(uint64_t));
    }

    case MB_DRM_NR_SYNCOBJ_TRANSFER: {
        if (data_len < sizeof(mb_drm_syncobj_transfer_t)) {
            return MB_EINVAL;
        }
        const mb_drm_syncobj_transfer_t *tr = (const mb_drm_syncobj_transfer_t *)data;
        bool exists = false;
        mb_fence_t *f =
            syncobj_get_fence(cl, tr->src_handle, tr->src_point != 0ULL, tr->src_point, &exists);
        if (!exists) {
            return MB_ENOENT;
        }
        mb_errno_t err =
            syncobj_set_fence(cl, tr->dst_handle, tr->dst_point != 0ULL, tr->dst_point, f);
        if (f != nullptr) {
            mb_fence_release(f);
        }
        return err;
    }

    case MB_DRM_NR_MB_COMPOSITE: {
        if (data_len < sizeof(mb_panthor_submit_t)) {
            return MB_EINVAL;
        }
        if (dev->ops->gpu_submit == nullptr) {
            return MB_EOPNOTSUPP;
        }
        mb_panthor_submit_t *sub = (mb_panthor_submit_t *)data;
        mb_buffer_t *src = client_lookup_gem(cl, sub->src_handle, nullptr);
        mb_buffer_t *dst = client_lookup_gem(cl, sub->dst_handle, nullptr);
        if (src == nullptr || dst == nullptr) {
            if (src != nullptr) {
                mb_buffer_release(src);
            }
            if (dst != nullptr) {
                mb_buffer_release(dst);
            }
            return MB_ENOENT;
        }
        mb_fence_t *in_f = nullptr;
        mb_errno_t err = lookup_sync_fd(fdt, sub->in_sync_fd, &in_f);
        if (mb_is_err(err)) {
            mb_buffer_release(src);
            mb_buffer_release(dst);
            return err;
        }

        mb_fence_t *out_f = nullptr;
        err = dev->ops->gpu_submit(dev, src, dst, sub->frame_seq, sub->op_flags, in_f, &out_f,
                                   &sub->applied_qos_tier, &sub->applied_freq_khz, ctx);
        if (in_f != nullptr) {
            mb_fence_release(in_f);
        }
        mb_buffer_release(src);
        mb_buffer_release(dst);
        if (mb_is_err(err)) {
            if (out_f != nullptr) {
                mb_fence_release(out_f);
            }
            return err;
        }
        sub->out_sync_fd = -1;
        if (out_f != nullptr) {
            int out_fd = -1;
            err = install_sync_fd(fdt, out_f, &out_fd);
            mb_fence_release(out_f);
            if (mb_is_err(err)) {
                return err;
            }
            sub->out_sync_fd = out_fd;
        }
        return MB_OK;
    }

    case MB_DRM_NR_VIRTGPU_GETPARAM: {
        if (data_len < sizeof(mb_virtgpu_getparam_t)) {
            return MB_EINVAL;
        }
        mb_virtgpu_getparam_t *gp = (mb_virtgpu_getparam_t *)data;
        gp->value = ((dev->caps & MB_DRM_CAP_VIRGL_VENUS) != 0U) ? 1ULL : 0ULL;
        return MB_OK;
    }

    default:
        return MB_ENOTTY;
    }
}

mb_errno_t mb_dmabuf_ioctl(mb_buffer_t *MB_NONNULL buf, uint8_t nr, void *MB_NONNULL data,
                           size_t data_len) {
    if (nr != MB_DMABUF_NR_SYNC || data_len < sizeof(mb_dmabuf_sync_t)) {
        return MB_ENOTTY;
    }
    const mb_dmabuf_sync_t *s = (const mb_dmabuf_sync_t *)data;
    if ((s->flags & 4U /* DMA_BUF_SYNC_END */) != 0U) {
        mb_buffer_sync_for_device(buf);
    } else {
        mb_buffer_sync_for_cpu(buf);
    }
    return MB_OK;
}

static uint32_t sync_count_leaf_fences(const mb_fence_t *MB_NONNULL f, uint32_t depth) {
    if (depth >= 8U || (f->merge_a == nullptr && f->merge_b == nullptr)) {
        return 1U;
    }
    uint32_t n = 0U;
    if (f->merge_a != nullptr) {
        n += sync_count_leaf_fences(f->merge_a, depth + 1U);
    }
    if (f->merge_b != nullptr) {
        n += sync_count_leaf_fences(f->merge_b, depth + 1U);
    }
    return (n > 0U) ? n : 1U;
}

static void sync_collect_leaf_fences(mb_fence_t *MB_NONNULL f, uint32_t depth,
                                     mb_sync_fence_info_t *MB_NONNULL out, uint32_t cap,
                                     uint32_t *MB_NONNULL idx) {
    if (*idx >= cap) {
        return;
    }
    if (depth >= 8U || (f->merge_a == nullptr && f->merge_b == nullptr)) {
        mb_sync_fence_info_t *e = &out[(*idx)++];
        memset(e, 0, sizeof(*e));
        memcpy(e->obj_name, f->timeline_name, sizeof(f->timeline_name));
        memcpy(e->driver_name, f->driver_name, sizeof(f->driver_name));
        enum mb_fence_state st = mb_fence_get_state(f);
        if (st == MB_FENCE_PENDING) {
            e->status = 0;
        } else if (st == MB_FENCE_SIGNALLED) {
            e->status = 1;
        } else {
            mb_errno_t fe = mb_fence_get_error(f);
            e->status = -((int32_t)(fe.code != 0 ? fe.code : MB_EIO.code));
        }
        e->timestamp_ns = mb_fence_get_timestamp_ns(f);
        return;
    }
    if (f->merge_a != nullptr) {
        sync_collect_leaf_fences(f->merge_a, depth + 1U, out, cap, idx);
    }
    if (f->merge_b != nullptr) {
        sync_collect_leaf_fences(f->merge_b, depth + 1U, out, cap, idx);
    }
}

mb_errno_t mb_sync_file_ioctl(mb_fence_t *MB_NONNULL f, mb_fdtable_t *MB_NONNULL fdt, uint8_t nr,
                              void *MB_NONNULL data, size_t data_len) {
    if (nr == MB_SYNC_NR_MERGE) {
        if (data_len < sizeof(mb_sync_merge_data_t)) {
            return MB_EINVAL;
        }
        mb_sync_merge_data_t *m = (mb_sync_merge_data_t *)data;
        mb_fence_t *f2 = nullptr;
        mb_errno_t err = lookup_sync_fd(fdt, m->fd2, &f2);
        if (mb_is_err(err) || f2 == nullptr) {
            return mb_is_err(err) ? err : MB_EINVAL;
        }
        m->name[sizeof(m->name) - 1U] = '\0';
        mb_fence_t *merged = nullptr;
        err = mb_fence_merge(m->name[0] != '\0' ? m->name : "sync_merge", f, f2, &merged);
        mb_fence_release(f2);
        if (mb_is_err(err) || merged == nullptr) {
            return mb_is_err(err) ? err : MB_ENOMEM;
        }
        int out_fd = -1;
        err = install_sync_fd(fdt, merged, &out_fd);
        mb_fence_release(merged);
        if (mb_is_err(err)) {
            return err;
        }
        m->fence = out_fd;
        return MB_OK;
    }
    if (nr == MB_SYNC_NR_FILE_INFO) {
        if (data_len < sizeof(mb_sync_file_info_t)) {
            return MB_EINVAL;
        }
        mb_sync_file_info_t *info = (mb_sync_file_info_t *)data;
        uint32_t req_n = info->num_fences;
        uint64_t dst_ua = info->sync_fence_info;
        uint32_t total = sync_count_leaf_fences(f, 0U);
        memset(info, 0, sizeof(*info));
        memcpy(info->name, f->driver_name, sizeof(f->driver_name));
        enum mb_fence_state st = mb_fence_get_state(f);
        if (st == MB_FENCE_PENDING) {
            info->status = 0;
        } else if (st == MB_FENCE_SIGNALLED) {
            info->status = 1;
        } else {
            mb_errno_t fe = mb_fence_get_error(f);
            info->status = -((int32_t)(fe.code != 0 ? fe.code : MB_EIO.code));
        }
        info->num_fences = total;
        info->sync_fence_info = dst_ua;
        if (req_n > 0U && dst_ua != 0ULL) {
            if (req_n < total) {
                return MB_ENOMEM;
            }
            uint32_t cap = (total > 8U) ? 8U : total;
            mb_sync_fence_info_t arr[8] = {};
            uint32_t cnt = 0U;
            sync_collect_leaf_fences(f, 0U, arr, cap, &cnt);
            mb_errno_t cerr = arch_copyout(arr, dst_ua, cnt * sizeof(mb_sync_fence_info_t));
            if (mb_is_err(cerr)) {
                return cerr;
            }
        }
        return MB_OK;
    }
    return MB_ENOTTY;
}

mb_errno_t mb_media_ioctl(uint32_t unit, mb_fdtable_t *MB_NONNULL fdt, uint8_t nr,
                          void *MB_NONNULL data, size_t data_len, mb_sleepable_t *MB_NONNULL ctx)
    MB_REQUIRES(ctx) {
    mb_media_dev_t *dev = mb_accel_media_get(unit);
    if (dev == nullptr || !dev->active) {
        return MB_ENXIO;
    }
    if (nr == MB_MEDIA_NR_QUERY_CAPS) {
        if (data_len < sizeof(mb_media_caps_t)) {
            return MB_EINVAL;
        }
        mb_media_caps_t *c = (mb_media_caps_t *)data;
        memset(c, 0, sizeof(*c));
        c->version = 1U;
        c->codec_mask = dev->codec_mask;
        c->format_mask = dev->format_mask;
        c->max_width = dev->max_width;
        c->max_height = dev->max_height;
        mb_thermal_get_engine_state(MB_ENG_VPU, &c->current_opp_khz, nullptr, nullptr,
                                    &c->current_budget_mw);
        mb_power_telemetry_t pt = {};
        mb_power_get_telemetry(&pt);
        mb_hetero_qos_t qos = {};
        mb_hetero_eval_qos(pt.group_budget_mw, 15000U, pt.peak_temp_mc, pt.emergency_shutdown,
                           &qos);
        c->qos_tier = (uint8_t)qos.tier;
        memcpy(c->name, dev->name, sizeof(c->name));
        return MB_OK;
    }
    if (nr == MB_MEDIA_NR_SUBMIT_DECODE) {
        if (data_len < sizeof(mb_media_decode_req_t)) {
            return MB_EINVAL;
        }
        mb_media_decode_req_t *r = (mb_media_decode_req_t *)data;
        mb_buffer_t *src = nullptr;
        mb_buffer_t *dst = nullptr;
        mb_errno_t err = lookup_dmabuf_fd(fdt, r->src_dmabuf_fd, &src);
        if (mb_is_err(err)) {
            return err;
        }
        err = lookup_dmabuf_fd(fdt, r->dst_dmabuf_fd, &dst);
        if (mb_is_err(err)) {
            mb_buffer_release(src);
            return err;
        }
        mb_fence_t *in_f = nullptr;
        err = lookup_sync_fd(fdt, r->in_sync_fd, &in_f);
        if (mb_is_err(err)) {
            mb_buffer_release(src);
            mb_buffer_release(dst);
            return err;
        }

        mb_fence_t *out_f = nullptr;
        err = dev->ops->decode(dev, r->codec, r->width, r->height, r->fourcc, r->frame_seq,
                               r->bitstream_bytes, src, dst, in_f, &out_f, &r->applied_qos_tier,
                               &r->applied_freq_khz, ctx);
        if (in_f != nullptr) {
            mb_fence_release(in_f);
        }
        mb_buffer_release(src);
        mb_buffer_release(dst);
        if (mb_is_err(err)) {
            if (out_f != nullptr) {
                mb_fence_release(out_f);
            }
            return err;
        }
        r->out_sync_fd = -1;
        if (out_f != nullptr) {
            int out_fd = -1;
            err = install_sync_fd(fdt, out_f, &out_fd);
            mb_fence_release(out_f);
            if (mb_is_err(err)) {
                return err;
            }
            r->out_sync_fd = out_fd;
        }
        return MB_OK;
    }
    return MB_ENOTTY;
}

mb_errno_t mb_npu_ioctl(uint32_t unit, mb_fdtable_t *MB_NONNULL fdt, uint8_t nr,
                        void *MB_NONNULL data, size_t data_len, mb_sleepable_t *MB_NONNULL ctx)
    MB_REQUIRES(ctx) {
    mb_npu_dev_t *dev = mb_accel_npu_get(unit);
    if (dev == nullptr || !dev->active) {
        return MB_ENXIO;
    }
    if (nr == MB_NPU_NR_QUERY_CAPS) {
        if (data_len < sizeof(mb_npu_caps_t)) {
            return MB_EINVAL;
        }
        mb_npu_caps_t *c = (mb_npu_caps_t *)data;
        memset(c, 0, sizeof(*c));
        c->version = 1U;
        c->tops_x10 = dev->tops_x10;
        mb_thermal_get_engine_state(MB_ENG_NPU, &c->current_opp_khz, nullptr, nullptr,
                                    &c->current_budget_mw);
        mb_power_telemetry_t pt = {};
        mb_power_get_telemetry(&pt);
        mb_hetero_qos_t qos = {};
        mb_hetero_eval_qos(pt.group_budget_mw, 15000U, pt.peak_temp_mc, pt.emergency_shutdown,
                           &qos);
        c->qos_tier = (uint8_t)qos.tier;
        memcpy(c->name, dev->name, sizeof(c->name));
        return MB_OK;
    }
    if (nr == MB_NPU_NR_SUBMIT_JOB) {
        if (data_len < sizeof(mb_npu_job_req_t)) {
            return MB_EINVAL;
        }
        mb_npu_job_req_t *r = (mb_npu_job_req_t *)data;
        mb_buffer_t *in_b = nullptr;
        mb_buffer_t *out_b = nullptr;
        mb_errno_t err = lookup_dmabuf_fd(fdt, r->in_dmabuf_fd, &in_b);
        if (mb_is_err(err)) {
            return err;
        }
        err = lookup_dmabuf_fd(fdt, r->out_dmabuf_fd, &out_b);
        if (mb_is_err(err)) {
            mb_buffer_release(in_b);
            return err;
        }
        mb_fence_t *in_f = nullptr;
        err = lookup_sync_fd(fdt, r->in_sync_fd, &in_f);
        if (mb_is_err(err)) {
            mb_buffer_release(in_b);
            mb_buffer_release(out_b);
            return err;
        }
        mb_fence_t *out_f = nullptr;
        err = dev->ops->submit(dev, r->op_code, r->tensor_bytes, in_b, out_b, in_f, &out_f,
                               &r->applied_qos_tier, &r->applied_freq_khz, ctx);
        if (in_f != nullptr) {
            mb_fence_release(in_f);
        }
        mb_buffer_release(in_b);
        mb_buffer_release(out_b);
        if (mb_is_err(err)) {
            if (out_f != nullptr) {
                mb_fence_release(out_f);
            }
            return err;
        }
        r->out_sync_fd = -1;
        if (out_f != nullptr) {
            int out_fd = -1;
            err = install_sync_fd(fdt, out_f, &out_fd);
            mb_fence_release(out_f);
            if (mb_is_err(err)) {
                return err;
            }
            r->out_sync_fd = out_fd;
        }
        return MB_OK;
    }
    return MB_ENOTTY;
}
