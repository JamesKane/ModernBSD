/* SPDX-License-Identifier: BSD-2-Clause */
/* Copyright (c) 2026, James R Kane */
/*
 * Layer 4 Native C23 Qualcomm Adreno 690 (`msm` v1.13.0) & SC8280XP MDSS v8.1
 * Display Driver (docs/lld/adreno.md, Track G6).
 *
 * Zero LinuxKPI, zero GPL/LGPL, zero floating-point, zero raw-boundary lines.
 */

#include <core/accel.h>
#include <core/exec.h>
#include <core/lease.h>
#include <core/mem.h>
#include <core/sysctl.h>
#include <drivers/accel.h>
#include <lib/adreno.h>
#include <mb/log.h>
#include <mb/mem.h>
#include <mb/sync.h>
#include <stdatomic.h>

constexpr size_t MSM_MAX_FILES = 16U;
constexpr size_t MSM_MAX_BOS = 48U;
constexpr size_t MSM_MAX_QUEUES = 16U;
constexpr size_t MSM_MAX_CMDS = 16U;
constexpr size_t MSM_MAX_SYNCOBJS = 16U;
constexpr size_t MSM_MAX_BIND_OPS = 16U;

/* ---------------- Little-Endian Wire Helpers ---------------- */

static uint32_t msm_u32(const uint8_t *MB_NONNULL b, size_t off) {
    return (uint32_t)b[off] | ((uint32_t)b[off + 1U] << 8) | ((uint32_t)b[off + 2U] << 16) |
           ((uint32_t)b[off + 3U] << 24);
}

static uint64_t msm_u64(const uint8_t *MB_NONNULL b, size_t off) {
    return (uint64_t)msm_u32(b, off) | ((uint64_t)msm_u32(b, off + 4U) << 32);
}

static void msm_put32(uint8_t *MB_NONNULL b, size_t off, uint32_t v) {
    b[off] = (uint8_t)(v & 0xffU);
    b[off + 1U] = (uint8_t)((v >> 8) & 0xffU);
    b[off + 2U] = (uint8_t)((v >> 16) & 0xffU);
    b[off + 3U] = (uint8_t)((v >> 24) & 0xffU);
}

static void msm_put64(uint8_t *MB_NONNULL b, size_t off, uint64_t v) {
    msm_put32(b, off, (uint32_t)(v & 0xffffffffULL));
    msm_put32(b, off + 4U, (uint32_t)(v >> 32));
}

/* ---------------- Per-File & Device State ---------------- */

typedef struct {
    bool used;
    uint32_t handle;
    uint32_t flags;
    uint64_t size;
    uint64_t iova;
    bool has_iova;
    bool purged;
    uint32_t madv;
    char name[32];
} msm_bo_t;

typedef struct {
    bool used;
    uint32_t id;
    uint32_t prio;
    uint32_t flags;
    uint32_t ring_id;
    uint32_t last_fence;
    uint32_t faults;
} msm_queue_t;

typedef struct {
    uint64_t file_id;
    bool en_vm_bind;
    bool vm_created;
    uint32_t sysprof;
    uint32_t next_queue_id;
    uint64_t next_auto_iova;
    char comm[32];
    char cmdline[64];
    msm_bo_t bos[MSM_MAX_BOS];
    msm_queue_t queues[MSM_MAX_QUEUES];
} msm_file_t;

typedef struct {
    mb_lease_t *MB_NULLABLE lease;
    mb_drm_dev_t drm;

    /* Strict rank order: core_lock (24) -> reset_lock (35) -> ring_lock (38). */
    mb_sleeplock_t core_lock;
    mb_sleeplock_t reset_lock;
    mb_spinlock_t ring_lock;

    mb_adreno_sim_t *MB_NONNULL sim;
    mb_adreno_acpi_layout_t acpi;
    msm_file_t *MB_NULLABLE files[MSM_MAX_FILES];
    uint32_t selftest_runs;
    atomic_bool gone;
} adreno_dev_t;

static adreno_dev_t *MB_NULLABLE g_adreno = nullptr;

/* ---------------- Internal File / BO / Queue Helpers ---------------- */

static msm_file_t *MB_NULLABLE adreno_get_file_locked(adreno_dev_t *MB_NONNULL d,
                                                      uint64_t file_id) {
    size_t free_slot = MSM_MAX_FILES;
    for (size_t i = 0U; i < MSM_MAX_FILES; i++) {
        if (d->files[i] != nullptr && d->files[i]->file_id == file_id) {
            return d->files[i];
        }
        if (d->files[i] == nullptr && free_slot == MSM_MAX_FILES) {
            free_slot = i;
        }
    }
    if (free_slot == MSM_MAX_FILES) {
        return nullptr;
    }
    msm_file_t *f = (msm_file_t *)mb_kmalloc(sizeof(msm_file_t), alignof(msm_file_t));
    if (f == nullptr) {
        return nullptr;
    }
    memset(f, 0, sizeof(*f));
    f->file_id = file_id;
    f->next_queue_id = 1U;
    f->next_auto_iova = MB_ADRENO_A690_VA_START + 0x00100000ULL;
    d->files[free_slot] = f;
    return f;
}

static void adreno_release_file_locked(adreno_dev_t *MB_NONNULL d, size_t idx) {
    msm_file_t *f = d->files[idx];
    if (f == nullptr) {
        return;
    }
    for (size_t i = 0U; i < MSM_MAX_BOS; i++) {
        if (f->bos[i].used && f->bos[i].has_iova) {
            mb_spin_lock(&d->ring_lock);
            (void)mb_adreno_sim_smmu_unmap(d->sim, f->bos[i].iova, f->bos[i].size);
            mb_spin_unlock(&d->ring_lock);
        }
    }
    d->files[idx] = nullptr;
    mb_kfree(f, sizeof(msm_file_t), alignof(msm_file_t));
}

static msm_bo_t *MB_NULLABLE msm_find_bo(msm_file_t *MB_NONNULL f, uint32_t handle) {
    for (size_t i = 0U; i < MSM_MAX_BOS; i++) {
        if (f->bos[i].used && f->bos[i].handle == handle) {
            return &f->bos[i];
        }
    }
    return nullptr;
}

static msm_queue_t *MB_NULLABLE msm_find_queue(msm_file_t *MB_NONNULL f, uint32_t qid) {
    for (size_t i = 0U; i < MSM_MAX_QUEUES; i++) {
        if (f->queues[i].used && f->queues[i].id == qid) {
            return &f->queues[i];
        }
    }
    return nullptr;
}

/* ---------------- DRM / MSM v1.13.0 Ioctl Handlers ---------------- */

static mb_errno_t msm_ioctl_get_param(adreno_dev_t *MB_NONNULL d, msm_file_t *MB_NONNULL f,
                                      uint8_t *MB_NONNULL arg, size_t arg_len) {
    if (arg_len < 24U) {
        return MB_EINVAL;
    }
    uint32_t pipe = msm_u32(arg, 0U);
    uint32_t param = msm_u32(arg, 4U);
    uint32_t len = msm_u32(arg, 16U);
    uint32_t pad = msm_u32(arg, 20U);
    if (pipe != MB_MSM_PIPE_3D0 || len != 0U || pad != 0U) {
        return MB_EINVAL;
    }

    uint64_t val = 0ULL;
    mb_spin_lock(&d->ring_lock);
    switch (param) {
    case MB_MSM_PARAM_GPU_ID:
        val = 0ULL;
        break;
    case MB_MSM_PARAM_GMEM_SIZE:
        val = MB_ADRENO_A690_GMEM_SIZE;
        break;
    case MB_MSM_PARAM_CHIP_ID:
        val = MB_ADRENO_A690_PARAM_CHIP_ID;
        break;
    case MB_MSM_PARAM_MAX_FREQ:
        val = MB_ADRENO_A690_MAX_FREQ_HZ;
        break;
    case MB_MSM_PARAM_TIMESTAMP:
        d->sim->always_on_ticks += 192ULL;
        val = d->sim->always_on_ticks;
        break;
    case MB_MSM_PARAM_GMEM_BASE:
        val = MB_ADRENO_A690_GMEM_BASE;
        break;
    case MB_MSM_PARAM_PRIORITIES:
        val = MB_ADRENO_PRIORITIES;
        break;
    case MB_MSM_PARAM_PP_PGTABLE:
        val = 0ULL;
        break;
    case MB_MSM_PARAM_FAULTS:
        val = d->sim->total_faults;
        break;
    case MB_MSM_PARAM_SUSPENDS:
        val = d->sim->suspends;
        break;
    case MB_MSM_PARAM_VA_START:
        val = MB_ADRENO_A690_VA_START;
        break;
    case MB_MSM_PARAM_VA_SIZE:
        val = MB_ADRENO_A690_VA_SIZE;
        break;
    case MB_MSM_PARAM_HIGHEST_BANK_BIT:
        val = MB_ADRENO_A690_HBB;
        break;
    case MB_MSM_PARAM_RAYTRACING:
        val = 0ULL;
        break;
    case MB_MSM_PARAM_UBWC_SWIZZLE:
        val = MB_ADRENO_A690_UBWC_SWIZZLE;
        break;
    case MB_MSM_PARAM_MACROTILE_MODE:
        val = MB_ADRENO_A690_MACROTILE;
        break;
    case MB_MSM_PARAM_UCHE_TRAP_BASE:
        val = MB_ADRENO_A690_UCHE_TRAP_BASE;
        break;
    case MB_MSM_PARAM_HAS_PRR:
        val = 0ULL;
        break;
    case MB_MSM_PARAM_EN_VM_BIND:
        val = f->en_vm_bind ? 1ULL : 0ULL;
        break;
    case MB_MSM_PARAM_AQE:
        val = 0ULL;
        break;
    default:
        mb_spin_unlock(&d->ring_lock);
        return MB_EINVAL;
    }
    mb_spin_unlock(&d->ring_lock);
    msm_put64(arg, 8U, val);
    return MB_OK;
}

static mb_errno_t msm_ioctl_set_param(adreno_dev_t *MB_NONNULL d, msm_file_t *MB_NONNULL f,
                                      const mb_drm_ioctl_ctx_t *MB_NONNULL icx,
                                      const uint8_t *MB_NONNULL arg, size_t arg_len) {
    if (arg_len < 24U) {
        return MB_EINVAL;
    }
    uint32_t pipe = msm_u32(arg, 0U);
    uint32_t param = msm_u32(arg, 4U);
    uint64_t val = msm_u64(arg, 8U);
    uint32_t len = msm_u32(arg, 16U);
    uint32_t pad = msm_u32(arg, 20U);
    if (pipe != MB_MSM_PIPE_3D0 || pad != 0U) {
        return MB_EINVAL;
    }
    switch (param) {
    case MB_MSM_PARAM_SYSPROF:
        if (len != 0U || val > 2ULL) {
            return MB_EINVAL;
        }
        mb_spin_lock(&d->ring_lock);
        if (val == 2ULL && f->sysprof != 2U) {
            (void)mb_adreno_sim_oob_set(d->sim, MB_ADRENO_OOB_PERFCOUNTER);
        } else if (val != 2ULL && f->sysprof == 2U) {
            mb_adreno_sim_oob_clear(d->sim, MB_ADRENO_OOB_PERFCOUNTER);
        }
        mb_spin_unlock(&d->ring_lock);
        f->sysprof = (uint32_t)val;
        return MB_OK;
    case MB_MSM_PARAM_COMM: {
        if (len == 0U || len >= sizeof(f->comm)) {
            return MB_EINVAL;
        }
        memset(f->comm, 0, sizeof(f->comm));
        return icx->copy_in(icx->opaque, f->comm, val, len);
    }
    case MB_MSM_PARAM_CMDLINE: {
        if (len == 0U || len >= sizeof(f->cmdline)) {
            return MB_EINVAL;
        }
        memset(f->cmdline, 0, sizeof(f->cmdline));
        return icx->copy_in(icx->opaque, f->cmdline, val, len);
    }
    case MB_MSM_PARAM_EN_VM_BIND:
        if (len != 0U || val > 1ULL || f->vm_created) {
            return MB_EINVAL;
        }
        f->en_vm_bind = (val == 1ULL);
        return MB_OK;
    default:
        return MB_EINVAL;
    }
}

static mb_errno_t msm_ioctl_gem_new(msm_file_t *MB_NONNULL f,
                                    const mb_drm_ioctl_ctx_t *MB_NONNULL icx,
                                    uint8_t *MB_NONNULL arg, size_t arg_len) {
    if (arg_len < 16U) {
        return MB_EINVAL;
    }
    uint64_t size = msm_u64(arg, 0U);
    uint32_t flags = msm_u32(arg, 8U);
    if (size == 0ULL || size > (256ULL * 1024ULL * 1024ULL)) {
        return MB_EINVAL;
    }
    uint64_t aligned = (size + 4095ULL) & ~4095ULL;
    size_t slot = MSM_MAX_BOS;
    for (size_t i = 0U; i < MSM_MAX_BOS; i++) {
        if (!f->bos[i].used) {
            slot = i;
            break;
        }
    }
    if (slot == MSM_MAX_BOS) {
        return MB_ENOSPC;
    }
    uint32_t handle = 0U;
    mb_buffer_t *buf = nullptr;
    mb_errno_t err = icx->new_gem(icx->opaque, aligned, &handle, &buf);
    if (mb_is_err(err)) {
        return err;
    }
    if (buf != nullptr) {
        mb_buffer_release(buf);
    }
    memset(&f->bos[slot], 0, sizeof(f->bos[slot]));
    f->bos[slot].used = true;
    f->bos[slot].handle = handle;
    f->bos[slot].flags = flags;
    f->bos[slot].size = aligned;
    f->bos[slot].madv = MB_MSM_MADV_WILLNEED;
    msm_put32(arg, 12U, handle);
    return MB_OK;
}

static mb_errno_t msm_ioctl_gem_info(adreno_dev_t *MB_NONNULL d, msm_file_t *MB_NONNULL f,
                                     const mb_drm_ioctl_ctx_t *MB_NONNULL icx,
                                     uint8_t *MB_NONNULL arg, size_t arg_len) {
    if (arg_len < 24U) {
        return MB_EINVAL;
    }
    uint32_t handle = msm_u32(arg, 0U);
    uint32_t info = msm_u32(arg, 4U);
    uint64_t val = msm_u64(arg, 8U);
    uint32_t len = msm_u32(arg, 16U);
    uint32_t pad = msm_u32(arg, 20U);
    if (pad != 0U) {
        return MB_EINVAL;
    }
    msm_bo_t *bo = msm_find_bo(f, handle);
    if (bo == nullptr) {
        return MB_ENOENT;
    }
    switch (info) {
    case MB_MSM_INFO_GET_OFFSET: {
        if (len != 0U) {
            return MB_EINVAL;
        }
        uint64_t mmap_off = 0ULL;
        mb_buffer_t *b = icx->get_gem(icx->opaque, handle, &mmap_off);
        if (b == nullptr) {
            return MB_ENOENT;
        }
        mb_buffer_release(b);
        msm_put64(arg, 8U, mmap_off);
        return MB_OK;
    }
    case MB_MSM_INFO_GET_IOVA: {
        if (len != 0U || f->en_vm_bind) {
            return MB_EINVAL;
        }
        f->vm_created = true;
        if (!bo->has_iova) {
            uint64_t iova = f->next_auto_iova;
            f->next_auto_iova += bo->size + 0x10000ULL;
            mb_spin_lock(&d->ring_lock);
            mb_errno_t merr = mb_adreno_sim_smmu_map(
                d->sim, iova, 0x80000000ULL + ((uint64_t)bo->handle << 16), bo->size,
                (bo->flags & MB_MSM_BO_GPU_READONLY) != 0U,
                (bo->flags & MB_MSM_BO_CACHED_COHERENT) != 0U);
            mb_spin_unlock(&d->ring_lock);
            if (mb_is_err(merr)) {
                return merr;
            }
            bo->iova = iova;
            bo->has_iova = true;
        }
        msm_put64(arg, 8U, bo->iova);
        return MB_OK;
    }
    case MB_MSM_INFO_SET_IOVA: {
        if (len != 0U || f->en_vm_bind) {
            return MB_EINVAL;
        }
        f->vm_created = true;
        if (val == 0ULL) {
            if (bo->has_iova) {
                mb_spin_lock(&d->ring_lock);
                (void)mb_adreno_sim_smmu_unmap(d->sim, bo->iova, bo->size);
                mb_spin_unlock(&d->ring_lock);
                bo->has_iova = false;
                bo->iova = 0ULL;
            }
            return MB_OK;
        }
        if ((val & 0xfffULL) != 0ULL || val < MB_ADRENO_A690_VA_START ||
            val > MB_ADRENO_A690_VA_START + MB_ADRENO_A690_VA_SIZE - bo->size) {
            return MB_EINVAL;
        }
        mb_spin_lock(&d->ring_lock);
        if (bo->has_iova) {
            (void)mb_adreno_sim_smmu_unmap(d->sim, bo->iova, bo->size);
        }
        mb_errno_t merr = mb_adreno_sim_smmu_map(
            d->sim, val, 0x80000000ULL + ((uint64_t)bo->handle << 16), bo->size,
            (bo->flags & MB_MSM_BO_GPU_READONLY) != 0U,
            (bo->flags & MB_MSM_BO_CACHED_COHERENT) != 0U);
        mb_spin_unlock(&d->ring_lock);
        if (mb_is_err(merr)) {
            return merr;
        }
        bo->iova = val;
        bo->has_iova = true;
        return MB_OK;
    }
    case MB_MSM_INFO_SET_NAME: {
        if (len == 0U || len >= sizeof(bo->name)) {
            return MB_EINVAL;
        }
        memset(bo->name, 0, sizeof(bo->name));
        return icx->copy_in(icx->opaque, bo->name, val, len);
    }
    case MB_MSM_INFO_GET_NAME: {
        size_t slen = strlen(bo->name);
        if (len < slen) {
            return MB_ENOSPC;
        }
        if (slen > 0U) {
            mb_errno_t cerr = icx->copy_out(icx->opaque, bo->name, val, slen);
            if (mb_is_err(cerr)) {
                return cerr;
            }
        }
        msm_put32(arg, 16U, (uint32_t)slen);
        return MB_OK;
    }
    case MB_MSM_INFO_GET_FLAGS:
        if (len != 0U) {
            return MB_EINVAL;
        }
        msm_put64(arg, 8U, bo->flags);
        return MB_OK;
    default:
        return MB_EINVAL;
    }
}

static mb_errno_t msm_ioctl_submitqueue_new(msm_file_t *MB_NONNULL f, uint8_t *MB_NONNULL arg,
                                            size_t arg_len) {
    if (arg_len < 12U) {
        return MB_EINVAL;
    }
    uint32_t flags = msm_u32(arg, 0U);
    uint32_t prio = msm_u32(arg, 4U);
    if ((flags & ~1U) != 0U || prio >= MB_ADRENO_PRIORITIES) {
        return MB_EINVAL;
    }
    for (size_t i = 0U; i < MSM_MAX_QUEUES; i++) {
        if (!f->queues[i].used) {
            memset(&f->queues[i], 0, sizeof(f->queues[i]));
            f->queues[i].used = true;
            f->queues[i].id = f->next_queue_id++;
            f->queues[i].flags = flags;
            f->queues[i].prio = prio;
            f->queues[i].ring_id = prio / 3U;
            msm_put32(arg, 8U, f->queues[i].id);
            return MB_OK;
        }
    }
    return MB_ENOSPC;
}

static mb_errno_t msm_ioctl_gem_submit(adreno_dev_t *MB_NONNULL d, msm_file_t *MB_NONNULL f,
                                       const mb_drm_ioctl_ctx_t *MB_NONNULL icx,
                                       uint8_t *MB_NONNULL arg, size_t arg_len,
                                       mb_sleepable_t *MB_NONNULL ctx) MB_REQUIRES(ctx) {
    if (arg_len < 64U) {
        return MB_EINVAL;
    }
    uint32_t flags = msm_u32(arg, 0U);
    uint32_t nr_bos = msm_u32(arg, 8U);
    uint32_t nr_cmds = msm_u32(arg, 12U);
    uint64_t bos_ua = msm_u64(arg, 16U);
    uint64_t cmds_ua = msm_u64(arg, 24U);
    int32_t fence_fd = (int32_t)msm_u32(arg, 32U);
    uint32_t queueid = msm_u32(arg, 36U);
    uint64_t in_sync_ua = msm_u64(arg, 40U);
    uint64_t out_sync_ua = msm_u64(arg, 48U);
    uint32_t nr_in_sync = msm_u32(arg, 56U);
    uint32_t nr_out_sync = msm_u32(arg, 60U);
    uint32_t sync_stride = (arg_len >= 68U) ? msm_u32(arg, 64U) : 16U;
    if (arg_len >= 72U && msm_u32(arg, 68U) != 0U) {
        return MB_EINVAL;
    }
    if ((flags & 0xffffU) != MB_MSM_PIPE_3D0 || nr_cmds > MSM_MAX_CMDS ||
        nr_in_sync > MSM_MAX_SYNCOBJS || nr_out_sync > MSM_MAX_SYNCOBJS || nr_bos > MSM_MAX_BOS) {
        return MB_EINVAL;
    }
    if ((flags & MB_MSM_SUBMIT_SUDO) != 0U && !icx->may_prioritize) {
        return MB_EPERM;
    }
    msm_queue_t *q = msm_find_queue(f, queueid);
    if (q == nullptr) {
        return MB_ENOENT;
    }

    /* Validate BO list (if present). */
    for (uint32_t i = 0U; i < nr_bos; i++) {
        uint8_t bo_ent[16];
        mb_errno_t cerr = icx->copy_in(icx->opaque, bo_ent, bos_ua + (uint64_t)i * 16ULL, 16U);
        if (mb_is_err(cerr)) {
            return cerr;
        }
        uint32_t h = msm_u32(bo_ent, 4U);
        msm_bo_t *bo = msm_find_bo(f, h);
        if (bo == nullptr || bo->purged) {
            return (bo == nullptr) ? MB_ENOENT : MB_EINVAL;
        }
    }

    /* Validate command list: A690 forbids relocations (nr_relocs MUST be 0). */
    for (uint32_t i = 0U; i < nr_cmds; i++) {
        uint8_t cmd_ent[32];
        mb_errno_t cerr = icx->copy_in(icx->opaque, cmd_ent, cmds_ua + (uint64_t)i * 32ULL, 32U);
        if (mb_is_err(cerr)) {
            return cerr;
        }
        uint32_t ctype = msm_u32(cmd_ent, 0U);
        uint32_t submit_idx = msm_u32(cmd_ent, 4U);
        uint32_t csize = msm_u32(cmd_ent, 12U);
        uint32_t nr_relocs = msm_u32(cmd_ent, 20U);
        if (nr_relocs != 0U) {
            return MB_EINVAL;
        }
        if (ctype < MB_MSM_SUBMIT_CMD_BUF || ctype > MB_MSM_SUBMIT_CMD_PREEMPT_POSTAMBLE ||
            (csize & 3U) != 0U) {
            return MB_EINVAL;
        }
        if (!f->en_vm_bind && submit_idx >= nr_bos) {
            return MB_EINVAL;
        }
    }

    /* Wait on optional input sync_file. */
    if ((flags & MB_MSM_SUBMIT_FENCE_FD_IN) != 0U && fence_fd >= 0) {
        mb_fence_t *in_f = nullptr;
        mb_errno_t ferr = icx->lookup_sync_fd(icx->opaque, fence_fd, &in_f);
        if (mb_is_err(ferr)) {
            return ferr;
        }
        if (in_f != nullptr) {
            (void)mb_fence_wait(in_f, 1000000000ULL, ctx);
            mb_fence_release(in_f);
        }
    }

    /* Wait on optional input syncobjs. */
    if ((flags & MB_MSM_SUBMIT_SYNCOBJ_IN) != 0U && nr_in_sync > 0U) {
        if (sync_stride < 16U) {
            return MB_EINVAL;
        }
        for (uint32_t i = 0U; i < nr_in_sync; i++) {
            uint8_t sb[16];
            mb_errno_t cerr =
                icx->copy_in(icx->opaque, sb, in_sync_ua + (uint64_t)i * sync_stride, 16U);
            if (mb_is_err(cerr)) {
                return cerr;
            }
            uint32_t sh = msm_u32(sb, 0U);
            uint64_t pt = msm_u64(sb, 8U);
            mb_errno_t werr =
                icx->wait_syncobj(icx->opaque, sh, pt != 0ULL, pt, 1000000000ULL, ctx);
            if (mb_is_err(werr)) {
                return werr;
            }
        }
    }

    /* Execute submission on ring via register-faithful simulator. */
    uint32_t nop_ib[2] = { mb_adreno_pkt7(MB_PM4_CP_NOP, 1U), 0U };
    uint32_t fence_seq = 0U;
    mb_spin_lock(&d->ring_lock);
    mb_errno_t serr = mb_adreno_sim_submit(d->sim, q->ring_id, nop_ib, 2U, &fence_seq);
    mb_spin_unlock(&d->ring_lock);
    if (mb_is_err(serr)) {
        return serr;
    }
    q->last_fence = fence_seq;
    (void)atomic_fetch_add_explicit(&d->drm.gpu_jobs, 1ULL, memory_order_relaxed);
    msm_put32(arg, 4U, fence_seq);

    /* Signal completion fence for output sync_file / syncobjs. */
    mb_fence_t *done_f = nullptr;
    mb_errno_t ferr = mb_fence_create_signalled("msm", &done_f);
    if (mb_is_ok(ferr) && done_f != nullptr) {
        if ((flags & MB_MSM_SUBMIT_SYNCOBJ_OUT) != 0U && nr_out_sync > 0U && sync_stride >= 16U) {
            for (uint32_t i = 0U; i < nr_out_sync; i++) {
                uint8_t sb[16];
                if (mb_is_ok(icx->copy_in(icx->opaque, sb, out_sync_ua + (uint64_t)i * sync_stride,
                                          16U))) {
                    uint32_t sh = msm_u32(sb, 0U);
                    uint64_t pt = msm_u64(sb, 8U);
                    (void)icx->signal_syncobj(icx->opaque, sh, pt != 0ULL, pt, done_f);
                }
            }
        }
        if ((flags & MB_MSM_SUBMIT_FENCE_FD_OUT) != 0U) {
            int out_fd = -1;
            if (mb_is_ok(icx->install_sync_fd(icx->opaque, done_f, &out_fd))) {
                msm_put32(arg, 32U, (uint32_t)out_fd);
            }
        }
        mb_fence_release(done_f);
    }
    return MB_OK;
}

static mb_errno_t msm_ioctl_vm_bind(adreno_dev_t *MB_NONNULL d, msm_file_t *MB_NONNULL f,
                                    const mb_drm_ioctl_ctx_t *MB_NONNULL icx,
                                    uint8_t *MB_NONNULL arg, size_t arg_len) {
    if (arg_len < 88U || !f->en_vm_bind) {
        return MB_EINVAL;
    }
    uint32_t flags = msm_u32(arg, 0U);
    uint32_t nr_ops = msm_u32(arg, 4U);
    uint32_t op_stride = msm_u32(arg, 44U);
    if (nr_ops == 0U || nr_ops > MSM_MAX_BIND_OPS) {
        return MB_EINVAL;
    }
    if (nr_ops > 1U && op_stride < 40U) {
        return MB_EINVAL;
    }
    f->vm_created = true;
    uint64_t ops_ua = (nr_ops > 1U) ? msm_u64(arg, 48U) : 0ULL;

    for (uint32_t i = 0U; i < nr_ops; i++) {
        uint8_t opb[40];
        if (nr_ops == 1U) {
            memcpy(opb, arg + 48U, 40U);
        } else {
            mb_errno_t cerr =
                icx->copy_in(icx->opaque, opb, ops_ua + (uint64_t)i * op_stride, 40U);
            if (mb_is_err(cerr)) {
                return cerr;
            }
        }
        uint32_t op = msm_u32(opb, 0U);
        uint32_t handle = msm_u32(opb, 4U);
        uint64_t iova = msm_u64(opb, 16U);
        uint64_t range = msm_u64(opb, 24U);

        mb_errno_t merr = MB_OK;
        mb_spin_lock(&d->ring_lock);
        if (op == MB_MSM_VM_BIND_OP_MAP) {
            msm_bo_t *bo = msm_find_bo(f, handle);
            if (bo == nullptr) {
                mb_spin_unlock(&d->ring_lock);
                return MB_ENOENT;
            }
            merr = mb_adreno_sim_smmu_map(
                d->sim, iova, 0x80000000ULL + ((uint64_t)bo->handle << 16), range,
                (bo->flags & MB_MSM_BO_GPU_READONLY) != 0U,
                (bo->flags & MB_MSM_BO_CACHED_COHERENT) != 0U);
        } else if (op == MB_MSM_VM_BIND_OP_MAP_NULL) {
            merr = mb_adreno_sim_smmu_map(d->sim, iova, 0x80000000ULL, range, true, false);
        } else if (op == MB_MSM_VM_BIND_OP_UNMAP) {
            merr = mb_adreno_sim_smmu_unmap(d->sim, iova, range);
        } else {
            merr = MB_EINVAL;
        }
        mb_spin_unlock(&d->ring_lock);
        if (mb_is_err(merr)) {
            return merr;
        }
    }

    if ((flags & MB_MSM_VM_BIND_FENCE_FD_OUT) != 0U) {
        mb_fence_t *done_f = nullptr;
        if (mb_is_ok(mb_fence_create_signalled("msm", &done_f)) && done_f != nullptr) {
            int out_fd = -1;
            if (mb_is_ok(icx->install_sync_fd(icx->opaque, done_f, &out_fd))) {
                msm_put32(arg, 8U, (uint32_t)out_fd);
            }
            mb_fence_release(done_f);
        }
    }
    return MB_OK;
}

static mb_errno_t adreno_driver_ioctl(mb_drm_dev_t *MB_NONNULL dev,
                                      const mb_drm_ioctl_ctx_t *MB_NONNULL icx, uint8_t nr,
                                      void *MB_NONNULL arg, size_t arg_len,
                                      mb_sleepable_t *MB_NONNULL ctx) MB_REQUIRES(ctx) {
    adreno_dev_t *d = (adreno_dev_t *)dev->drv_priv;
    if (d == nullptr || atomic_load_explicit(&d->gone, memory_order_acquire)) {
        return MB_ENXIO;
    }

    mb_sleeplock_lock(&d->core_lock, ctx);
    msm_file_t *f = adreno_get_file_locked(d, icx->file_id);
    if (f == nullptr) {
        mb_sleeplock_unlock(&d->core_lock);
        return MB_ENOMEM;
    }

    uint8_t *b = (uint8_t *)arg;
    mb_errno_t err = MB_ENOTTY;
    switch (nr) {
    case MB_DRM_NR_MSM_GET_PARAM:
        err = msm_ioctl_get_param(d, f, b, arg_len);
        break;
    case MB_DRM_NR_MSM_SET_PARAM:
        err = msm_ioctl_set_param(d, f, icx, b, arg_len);
        break;
    case MB_DRM_NR_MSM_GEM_NEW:
        err = msm_ioctl_gem_new(f, icx, b, arg_len);
        break;
    case MB_DRM_NR_MSM_GEM_INFO:
        err = msm_ioctl_gem_info(d, f, icx, b, arg_len);
        break;
    case MB_DRM_NR_MSM_GEM_CPU_PREP:
        if (arg_len < 24U) {
            err = MB_EINVAL;
        } else {
            err = (msm_find_bo(f, msm_u32(b, 0U)) != nullptr) ? MB_OK : MB_ENOENT;
        }
        break;
    case MB_DRM_NR_MSM_GEM_CPU_FINI:
        if (arg_len < 4U) {
            err = MB_EINVAL;
        } else {
            err = (msm_find_bo(f, msm_u32(b, 0U)) != nullptr) ? MB_OK : MB_ENOENT;
        }
        break;
    case MB_DRM_NR_MSM_GEM_SUBMIT:
        err = msm_ioctl_gem_submit(d, f, icx, b, arg_len, ctx);
        break;
    case MB_DRM_NR_MSM_WAIT_FENCE:
        if (arg_len < 32U) {
            err = MB_EINVAL;
        } else {
            uint32_t target = msm_u32(b, 0U);
            uint32_t qid = msm_u32(b, 24U);
            msm_queue_t *q = msm_find_queue(f, qid);
            if (q == nullptr) {
                err = MB_ENOENT;
            } else {
                err = (target <= q->last_fence) ? MB_OK : MB_ETIMEDOUT;
            }
        }
        break;
    case MB_DRM_NR_MSM_GEM_MADVISE:
        if (arg_len < 12U) {
            err = MB_EINVAL;
        } else {
            msm_bo_t *bo = msm_find_bo(f, msm_u32(b, 0U));
            uint32_t madv = msm_u32(b, 4U);
            if (bo == nullptr) {
                err = MB_ENOENT;
            } else if (madv > MB_MSM_MADV_DONTNEED) {
                err = MB_EINVAL;
            } else {
                bo->madv = madv;
                msm_put32(b, 8U, bo->purged ? 0U : 1U);
                err = MB_OK;
            }
        }
        break;
    case MB_DRM_NR_MSM_SUBMITQUEUE_NEW:
        err = msm_ioctl_submitqueue_new(f, b, arg_len);
        break;
    case MB_DRM_NR_MSM_SUBMITQUEUE_CLOSE:
        if (arg_len < 4U) {
            err = MB_EINVAL;
        } else {
            msm_queue_t *q = msm_find_queue(f, msm_u32(b, 0U));
            if (q == nullptr) {
                err = MB_ENOENT;
            } else {
                q->used = false;
                err = MB_OK;
            }
        }
        break;
    case MB_DRM_NR_MSM_SUBMITQUEUE_QUERY:
        if (arg_len < 24U) {
            err = MB_EINVAL;
        } else {
            uint64_t data_ua = msm_u64(b, 0U);
            uint32_t qid = msm_u32(b, 8U);
            uint32_t qparam = msm_u32(b, 12U);
            uint32_t qlen = msm_u32(b, 16U);
            uint32_t qpad = msm_u32(b, 20U);
            msm_queue_t *q = msm_find_queue(f, qid);
            if (q == nullptr) {
                err = MB_ENOENT;
            } else if (qparam != MB_MSM_SUBMITQUEUE_PARAM_FAULTS || qlen < 4U || qpad != 0U) {
                err = MB_EINVAL;
            } else {
                err = icx->copy_out(icx->opaque, &q->faults, data_ua, sizeof(q->faults));
            }
        }
        break;
    case MB_DRM_NR_MSM_VM_BIND:
        err = msm_ioctl_vm_bind(d, f, icx, b, arg_len);
        break;
    case MB_DRM_NR_MSM_PERFCNTR_CONFIG:
        err = (arg_len >= 32U) ? MB_OK : MB_EINVAL;
        break;
    default:
        err = MB_ENOTTY;
        break;
    }

    mb_sleeplock_unlock(&d->core_lock);
    return err;
}

static void adreno_file_closed(mb_drm_dev_t *MB_NONNULL dev, uint64_t file_id) {
    adreno_dev_t *d = (adreno_dev_t *)dev->drv_priv;
    if (d == nullptr) {
        return;
    }
    mb_sleepable_t can_sleep = {};
    mb_sleepable_acquire(&can_sleep);
    mb_sleeplock_lock(&d->core_lock, &can_sleep);
    for (size_t i = 0U; i < MSM_MAX_FILES; i++) {
        if (d->files[i] != nullptr && d->files[i]->file_id == file_id) {
            adreno_release_file_locked(d, i);
            break;
        }
    }
    mb_sleeplock_unlock(&d->core_lock);
    mb_sleepable_release(&can_sleep);
}

/* ---------------- MDSS v8.1 Atomic KMS Commit ---------------- */

static mb_errno_t adreno_atomic_commit(mb_drm_dev_t *MB_NONNULL dev,
                                       const mb_kms_atomic_req_t *MB_NONNULL req,
                                       mb_buffer_t *MB_NULLABLE scanout_buf,
                                       mb_fence_t *MB_NULLABLE in_fence,
                                       mb_fence_t *MB_NULLABLE *MB_NULLABLE out_fence,
                                       mb_sleepable_t *MB_NONNULL ctx) MB_REQUIRES(ctx) {
    adreno_dev_t *d = (adreno_dev_t *)dev->drv_priv;
    if (d == nullptr || atomic_load_explicit(&d->gone, memory_order_acquire)) {
        return MB_ENXIO;
    }
    if (in_fence != nullptr) {
        (void)mb_fence_wait(in_fence, 1000000000ULL, ctx);
    }
    /* Compute a valid 32-bit DMA address (< 4 GiB) for SSPP_VIG2 scanout. */
    uint32_t fb_id = (req->plane_count > 0U) ? req->planes[0].fb_id : 0U;
    uint32_t stride = (req->plane_count > 0U && req->planes[0].fb_pitch > 0U)
                          ? req->planes[0].fb_pitch
                          : (1920U * 4U);
    uint64_t fb_pa = MB_MDSS0_UEFI_FB_PA;
    if (scanout_buf != nullptr) {
        fb_pa = 0xc6200000ULL + (((uint64_t)fb_id & 0x3ffU) << 12);
    }

    mb_spin_lock(&d->ring_lock);
    mb_errno_t err = mb_adreno_sim_mdss_flip(d->sim, fb_pa, stride);
    if (mb_is_ok(err)) {
        mb_adreno_sim_mdss_vsync(d->sim);
    }
    mb_spin_unlock(&d->ring_lock);
    if (mb_is_err(err)) {
        return err;
    }

    uint64_t seq = atomic_fetch_add_explicit(&dev->commits, 1ULL, memory_order_relaxed) + 1ULL;
    atomic_store_explicit(&dev->last_frame_seq, (uint32_t)seq, memory_order_relaxed);
    atomic_store_explicit(&dev->last_crc32, (uint32_t)(0x81000000U ^ (uint32_t)seq),
                          memory_order_relaxed);

    if (out_fence != nullptr) {
        mb_fence_t *f = nullptr;
        if (mb_is_ok(mb_fence_create_signalled("mdss", &f)) && f != nullptr) {
            *out_fence = f;
        }
    }
    return MB_OK;
}

static const mb_drm_ops_t g_adreno_drm_ops = {
    .atomic_commit = adreno_atomic_commit,
    .gpu_submit = nullptr,
    .driver_ioctl = adreno_driver_ioctl,
    .file_closed = adreno_file_closed,
    .mmap_special = nullptr,
};

/* ---------------- Dynamic Lease-Backed dev.msm.0.* Sysctls ---------------- */

enum {
    MSM_SYSCTL_CHIP_ID = 0,
    MSM_SYSCTL_GMU_FW = 1,
    MSM_SYSCTL_GMU_FREQ_HZ = 2,
    MSM_SYSCTL_GMU_HFI_ACKS = 3,
    MSM_SYSCTL_AHB_DROPS = 4,
    MSM_SYSCTL_FAULTS = 5,
    MSM_SYSCTL_DPU_VERSION = 6,
    MSM_SYSCTL_DPU_VSYNCS = 7,
    MSM_SYSCTL_DP_TU_REG = 8,
    MSM_SYSCTL_SELFTEST = 9,
    MSM_SYSCTL_HANG_INJECT = 10,
};

static mb_errno_t adreno_run_selftest(adreno_dev_t *MB_NONNULL d,
                                      mb_sleepable_t *MB_NONNULL ctx) MB_REQUIRES(ctx) {
    mb_sleeplock_lock(&d->core_lock, ctx);
    mb_sleeplock_lock(&d->reset_lock, ctx);
    mb_spin_lock(&d->ring_lock);

    /* 1. Exercise GMU IFPC AHB fence drop retry on Ring 0. */
    d->sim->inject_fence_drop_once = true;
    uint32_t fence = 0U;
    mb_errno_t err = mb_adreno_sim_submit(d->sim, 0U, nullptr, 0U, &fence);
    /* 2. Exercise priority preemption Ring 0 -> Ring 2. */
    if (mb_is_ok(err)) {
        err = mb_adreno_sim_submit(d->sim, 2U, nullptr, 0U, &fence);
    }
    /* 3. Exercise GMU OPP frequency change to 690 MHz (perf_idx = 8). */
    if (mb_is_ok(err)) {
        err = mb_adreno_sim_set_freq(d->sim, 8U);
    }
    /* 4. Exercise MDSS SSPP 32-bit guard (> 4 GiB rejected) + valid flip/vsync. */
    if (mb_is_ok(err)) {
        if (!mb_is_err(mb_adreno_sim_mdss_flip(d->sim, 0x100000000ULL, 7680U))) {
            err = MB_EIO;
        } else {
            err = mb_adreno_sim_mdss_flip(d->sim, MB_MDSS0_UEFI_FB_PA + 0x100000ULL, 7680U);
            if (mb_is_ok(err)) {
                mb_adreno_sim_mdss_vsync(d->sim);
            }
        }
    }
    mb_spin_unlock(&d->ring_lock);
    if (mb_is_ok(err)) {
        d->selftest_runs++;
    }
    mb_sleeplock_unlock(&d->reset_lock);
    mb_sleeplock_unlock(&d->core_lock);
    return err;
}

static mb_errno_t adreno_sysctl_handler(void *MB_NULLABLE opaque, uint32_t arg,
                                        mb_sysctl_req_t *MB_NONNULL req,
                                        mb_sleepable_t *MB_NONNULL ctx) MB_REQUIRES(ctx) {
    adreno_dev_t *d = (adreno_dev_t *)opaque;
    if (d == nullptr || atomic_load_explicit(&d->gone, memory_order_acquire)) {
        return MB_ENXIO;
    }
    switch (arg) {
    case MSM_SYSCTL_CHIP_ID:
        return mb_sysctl_out_u32(req, d->sim->chip_id);
    case MSM_SYSCTL_GMU_FW:
        return mb_sysctl_out_u32(req, d->sim->gmu_fw_version);
    case MSM_SYSCTL_GMU_FREQ_HZ: {
        int32_t idx = 0;
        if (mb_sysctl_in_i32(req, &idx)) {
            if (idx <= 0) {
                return MB_EINVAL;
            }
            mb_spin_lock(&d->ring_lock);
            mb_errno_t err = mb_adreno_sim_set_freq(d->sim, (uint32_t)idx);
            mb_spin_unlock(&d->ring_lock);
            if (mb_is_err(err)) {
                return err;
            }
        }
        return mb_sysctl_out_u32(req, mb_adreno_gx_opp_freq_hz(d->sim->gmu_gx_perf_idx));
    }
    case MSM_SYSCTL_GMU_HFI_ACKS:
        return mb_sysctl_out_u32(req, d->sim->gmu_hfi_acks);
    case MSM_SYSCTL_AHB_DROPS:
        return mb_sysctl_out_u32(req, d->sim->gmu_ahb_fence_drops);
    case MSM_SYSCTL_FAULTS:
        return mb_sysctl_out_u32(req, d->sim->total_faults);
    case MSM_SYSCTL_DPU_VERSION:
        return mb_sysctl_out_u32(req, d->sim->mdss_hw_version);
    case MSM_SYSCTL_DPU_VSYNCS:
        return mb_sysctl_out_u32(req, d->sim->mdss_vsync_count);
    case MSM_SYSCTL_DP_TU_REG:
        return mb_sysctl_out_u32(req, d->sim->active_tu.reg_valid_boundary);
    case MSM_SYSCTL_SELFTEST: {
        int32_t v = 0;
        if (mb_sysctl_in_i32(req, &v) && v != 0) {
            mb_errno_t err = adreno_run_selftest(d, ctx);
            if (mb_is_err(err)) {
                return err;
            }
        }
        return mb_sysctl_out_u32(req, d->selftest_runs);
    }
    case MSM_SYSCTL_HANG_INJECT: {
        int32_t qid = 0;
        if (mb_sysctl_in_i32(req, &qid)) {
            mb_sleeplock_lock(&d->core_lock, ctx);
            mb_sleeplock_lock(&d->reset_lock, ctx);
            mb_spin_lock(&d->ring_lock);
            d->sim->smmu_stalled = true;
            d->sim->smmu_fault_iova = MB_ADRENO_A690_VA_START + 0xdead000ULL;
            mb_errno_t err = mb_adreno_sim_recover_hang(d->sim);
            mb_spin_unlock(&d->ring_lock);
            for (size_t fi = 0U; fi < MSM_MAX_FILES; fi++) {
                if (d->files[fi] != nullptr) {
                    msm_queue_t *q = msm_find_queue(d->files[fi], (uint32_t)qid);
                    if (q != nullptr) {
                        q->faults++;
                    }
                }
            }
            mb_sleeplock_unlock(&d->reset_lock);
            mb_sleeplock_unlock(&d->core_lock);
            if (mb_is_err(err)) {
                return err;
            }
        }
        return mb_sysctl_out_u32(req, d->sim->total_faults);
    }
    default:
        return MB_ENOENT;
    }
}

static void adreno_register_sysctls(adreno_dev_t *MB_NONNULL d) {
    static const struct {
        const char *MB_NONNULL suffix;
        const char *MB_NONNULL descr;
        uint32_t arg;
        uint32_t flags;
    } k_nodes[] = {
        { "chip_id", "Adreno 690 chip identifier", MSM_SYSCTL_CHIP_ID, MB_SYSCTL_RD },
        { "gmu_fw_version", "GMU Cortex-M3 firmware version", MSM_SYSCTL_GMU_FW, MB_SYSCTL_RD },
        { "gmu_freq_hz", "Adreno 690 active GX frequency in Hz", MSM_SYSCTL_GMU_FREQ_HZ,
          MB_SYSCTL_RD | MB_SYSCTL_WR },
        { "gmu_hfi_acks", "GMU HFI v2 acknowledged commands", MSM_SYSCTL_GMU_HFI_ACKS,
          MB_SYSCTL_RD },
        { "ahb_fence_drops", "GMU IFPC AHB fenced write retries", MSM_SYSCTL_AHB_DROPS,
          MB_SYSCTL_RD },
        { "faults", "Total Adreno 690 GPU/SMMU faults", MSM_SYSCTL_FAULTS, MB_SYSCTL_RD },
        { "dpu_hw_version", "SC8280XP MDSS v8.1 hardware version", MSM_SYSCTL_DPU_VERSION,
          MB_SYSCTL_RD },
        { "dpu_vsyncs", "MDSS DPU1 completed vsync count", MSM_SYSCTL_DPU_VSYNCS, MB_SYSCTL_RD },
        { "dp_tu_reg", "MDSS DP2 Transfer Unit VALID_BOUNDARY register", MSM_SYSCTL_DP_TU_REG,
          MB_SYSCTL_RD },
        { "selftest", "Run Adreno 690 + MDSS v8.1 hardware self-test", MSM_SYSCTL_SELFTEST,
          MB_SYSCTL_RD | MB_SYSCTL_WR },
        { "hang_inject", "Inject and recover SMMU stall / GPU hang on queue",
          MSM_SYSCTL_HANG_INJECT, MB_SYSCTL_RD | MB_SYSCTL_WR },
    };

    for (size_t i = 0U; i < sizeof(k_nodes) / sizeof(k_nodes[0]); i++) {
        char name[MB_SYSCTL_NAME_MAX];
        (void)mb_snprintf(name, sizeof(name), "dev.msm.0.%s", k_nodes[i].suffix);
        mb_sysctl_desc_t desc = {
            .name = name,
            .descr = k_nodes[i].descr,
            .type = MB_SYSCTL_UINT,
            .flags = k_nodes[i].flags,
            .handler = adreno_sysctl_handler,
            .opaque = d,
            .arg = k_nodes[i].arg,
            .lease = d->lease,
        };
        (void)mb_sysctl_register(&desc, nullptr);
    }
}

/* ---------------- Loadable Module Entry Points (`msm.ko`) ---------------- */

mb_errno_t mb_adreno_module_load(mb_lease_t *MB_NONNULL mod_lease) {
    if (g_adreno != nullptr) {
        return MB_EEXIST;
    }
    adreno_dev_t *d = (adreno_dev_t *)mb_kmalloc(sizeof(adreno_dev_t), alignof(adreno_dev_t));
    if (d == nullptr) {
        return MB_ENOMEM;
    }
    memset(d, 0, sizeof(*d));

    d->sim = (mb_adreno_sim_t *)mb_kmalloc(sizeof(mb_adreno_sim_t), alignof(mb_adreno_sim_t));
    if (d->sim == nullptr) {
        mb_kfree(d, sizeof(adreno_dev_t), alignof(adreno_dev_t));
        return MB_ENOMEM;
    }

    static const mb_lease_ops_t k_adreno_lease_ops = {};
    mb_lease_t *lease = nullptr;
    mb_errno_t err = mb_lease_create("msm0", mod_lease, &k_adreno_lease_ops, &lease);
    if (mb_is_err(err) || lease == nullptr) {
        mb_kfree(d->sim, sizeof(mb_adreno_sim_t), alignof(mb_adreno_sim_t));
        mb_kfree(d, sizeof(adreno_dev_t), alignof(adreno_dev_t));
        return mb_is_err(err) ? err : MB_ENOMEM;
    }
    d->lease = lease;

    mb_sleeplock_init(&d->core_lock, "msm_core", MB_RANK_ACCEL);
    mb_sleeplock_init(&d->reset_lock, "msm_reset", MB_RANK_GPU);
    mb_spin_init_rank(&d->ring_lock, MB_RANK_POWER);

    mb_adreno_resolve_acpi_layout(&d->acpi);
    mb_adreno_sim_init(d->sim);
    err = mb_adreno_sim_boot(d->sim, nullptr, 0U);
    if (mb_is_err(err)) {
        mb_lease_end(lease, MB_END_ASKED);
        mb_kfree(d->sim, sizeof(mb_adreno_sim_t), alignof(mb_adreno_sim_t));
        mb_kfree(d, sizeof(adreno_dev_t), alignof(adreno_dev_t));
        return err;
    }

    d->drm.has_card = true;
    d->drm.has_render = true;
    d->drm.card_minor = UINT32_MAX;
    d->drm.render_minor = UINT32_MAX;
    d->drm.kind = MB_DRM_DEV_MSM;
    d->drm.caps = MB_DRM_CAP_MODESET | MB_DRM_CAP_RENDER | MB_DRM_CAP_PRIME | MB_DRM_CAP_SYNCOBJ |
                  MB_DRM_CAP_ATOMIC;
    d->drm.version_major = 1;
    d->drm.version_minor = 13;
    d->drm.version_patchlevel = 0;
    (void)mb_snprintf(d->drm.name, sizeof(d->drm.name), "msm");
    (void)mb_snprintf(d->drm.desc, sizeof(d->drm.desc), "MSM Snapdragon");
    (void)mb_snprintf(d->drm.busid, sizeof(d->drm.busid), "platform:qcom-adreno-a690");
    d->drm.mode_w = 1920U;
    d->drm.mode_h = 1080U;
    d->drm.refresh_mhz = 60000U;
    d->drm.lease = lease;
    d->drm.ops = &g_adreno_drm_ops;
    d->drm.drv_priv = d;

    err = mb_accel_drm_register(&d->drm);
    if (mb_is_err(err)) {
        mb_lease_end(lease, MB_END_ASKED);
        mb_kfree(d->sim, sizeof(mb_adreno_sim_t), alignof(mb_adreno_sim_t));
        mb_kfree(d, sizeof(adreno_dev_t), alignof(adreno_dev_t));
        return err;
    }

    mb_lease_mark_live(lease);
    adreno_register_sysctls(d);
    g_adreno = d;

    mb_logf("  msm: attached Adreno 690 (0x%08x, 4 MiB GMEM, GMU HFI v2) + MDSS v8.1 "
            "-> card%u/renderD%u\n",
            (unsigned int)d->sim->chip_id, (unsigned int)d->drm.card_minor,
            (unsigned int)d->drm.render_minor);
    return MB_OK;
}

mb_errno_t mb_adreno_module_unload(uint32_t *MB_NONNULL out_ledger_rem) {
    *out_ledger_rem = 0U;
    adreno_dev_t *d = g_adreno;
    if (d == nullptr) {
        return MB_OK;
    }
    mb_sleepable_t can_sleep = {};
    mb_sleepable_acquire(&can_sleep);

    mb_sysctl_unregister_owner(d);
    mb_accel_drm_unregister(&d->drm);
    atomic_store_explicit(&d->gone, true, memory_order_release);

    mb_sleeplock_lock(&d->core_lock, &can_sleep);
    mb_sleeplock_lock(&d->reset_lock, &can_sleep);
    for (size_t i = 0U; i < MSM_MAX_FILES; i++) {
        if (d->files[i] != nullptr) {
            adreno_release_file_locked(d, i);
        }
    }
    mb_spin_lock(&d->ring_lock);
    d->sim->gmu_oob_gpu_refs = 0U;
    d->sim->gmu_oob_perf_refs = 0U;
    (void)mb_adreno_sim_slumber(d->sim);
    mb_spin_unlock(&d->ring_lock);
    mb_sleeplock_unlock(&d->reset_lock);
    mb_sleeplock_unlock(&d->core_lock);

    mb_lease_t *l = d->lease;
    g_adreno = nullptr;
    d->lease = nullptr;
    d->drm.lease = nullptr;
    if (l != nullptr) {
        mb_lease_end(l, MB_END_ASKED);
        *out_ledger_rem = mb_lease_ledger_count(l);
    }
    mb_kfree(d->sim, sizeof(mb_adreno_sim_t), alignof(mb_adreno_sim_t));
    mb_kfree(d, sizeof(adreno_dev_t), alignof(adreno_dev_t));
    mb_sleepable_release(&can_sleep);
    return MB_OK;
}
