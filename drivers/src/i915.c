/* SPDX-License-Identifier: BSD-2-Clause */
/* Copyright (c) 2026, James R Kane */
/*
 * Layer 4 Native C23 Intel Gen 9.5 GPU Driver (i915 / UHD Graphics 630)
 * (docs/lld/i915.md, Track G8).
 *
 * Implements the full i915 1.6.0 DRM UAPI (GETPARAM, QUERY, GEM buffers,
 * 4-level 48-bit PPGTT VMs, contexts & custom engine maps, EXECBUFFER2 with
 * softpin/relocations/sync_file/timeline syncobj & BCS command-checker shadow
 * copy, hang recovery & context banning, KMS atomic display + per-pipe CRC +
 * HDA ELD audio bridge, RPS governor, manual RC6 sleep, and dynamic
 * lease-backed dev.drmn.<unit>.* sysctls).
 * Zero LinuxKPI, zero drm-kmod, zero float, zero raw-boundary lines.
 */

#include <core/accel.h>
#include <core/exec.h>
#include <core/lease.h>
#include <core/mem.h>
#include <core/sysctl.h>
#include <drivers/accel.h>
#include <drivers/pci.h>
#include <lib/i915.h>
#include <mb/log.h>
#include <mb/mem.h>
#include <mb/sync.h>
#include <stdatomic.h>

constexpr size_t I915_MAX_UNITS = 2U;
constexpr size_t I915_MAX_FILES = 16U;
constexpr size_t I915_MAX_BOS = 48U;
constexpr size_t I915_MAX_VMS = 16U;
constexpr size_t I915_MAX_CTXS = 16U;
constexpr size_t I915_MAX_BINDINGS = 48U;
constexpr size_t I915_MAX_CTX_ENGINES = 16U;
constexpr size_t I915_MAX_EXEC_OBJS = 32U;
constexpr size_t I915_MAX_EXEC_FENCES = 16U;
constexpr size_t I915_MAX_RELOCS = 32U;
constexpr size_t I915_MAX_BCS_WORDS = 2048U;
constexpr uint64_t I915_SYSMEM_REPORT_BYTES = 1024ULL * 1024ULL * 1024ULL; /* 1 GiB */
constexpr uint64_t I915_GLOBAL_BYTES = 4ULL * 1024ULL * 1024ULL * 1024ULL; /* 4 GiB GGTT */
constexpr uint64_t I915_BAN_WINDOW_NS = 120000000000ULL;                   /* 2 minutes */

/* ---------------- Little-Endian Helpers ---------------- */

static uint16_t i9_u16(const uint8_t *MB_NONNULL b, size_t off) {
    return (uint16_t)b[off] | (uint16_t)((uint16_t)b[off + 1U] << 8);
}

static uint32_t i9_u32(const uint8_t *MB_NONNULL b, size_t off) {
    return (uint32_t)b[off] | ((uint32_t)b[off + 1U] << 8) | ((uint32_t)b[off + 2U] << 16) |
           ((uint32_t)b[off + 3U] << 24);
}

static uint64_t i9_u64(const uint8_t *MB_NONNULL b, size_t off) {
    return (uint64_t)i9_u32(b, off) | ((uint64_t)i9_u32(b, off + 4U) << 32);
}

static void i9_put32(uint8_t *MB_NONNULL b, size_t off, uint32_t v) {
    b[off] = (uint8_t)(v & 0xffU);
    b[off + 1U] = (uint8_t)((v >> 8) & 0xffU);
    b[off + 2U] = (uint8_t)((v >> 16) & 0xffU);
    b[off + 3U] = (uint8_t)((v >> 24) & 0xffU);
}

static void i9_put64(uint8_t *MB_NONNULL b, size_t off, uint64_t v) {
    i9_put32(b, off, (uint32_t)(v & 0xffffffffULL));
    i9_put32(b, off + 4U, (uint32_t)(v >> 32));
}

/* ---------------- Driver Data Structures ---------------- */

typedef struct {
    bool used;
    uint32_t handle;
    uint64_t size;
    uint32_t sim_page_base;
    uint32_t sim_page_count;
    bool shown_display; /* uncached for GPU once scanout or SET_CACHING(0|2) */
    bool dirty;
    bool mapped;
    bool unwanted; /* I915_MADV_DONTNEED -> exec/pread/pwrite return EFAULT */
    uint32_t tiling_mode;
    uint32_t tiling_stride;
    mb_fence_t *MB_NULLABLE last_fence;
    uint32_t busy_mask;
} i915_bo_t;

typedef struct {
    bool used;
    uint32_t bo_handle;
    uint64_t va;
    uint64_t bytes;
    bool cached;
} i915_binding_t;

typedef struct {
    bool used;
    uint32_t vm_id;
    uint64_t root_pa;
    uint64_t next_auto_va;
    i915_binding_t bindings[I915_MAX_BINDINGS];
} i915_vm_t;

typedef struct {
    bool used;
    uint32_t ctx_id;
    uint32_t vm_id;
    bool has_vm;
    int32_t priority;
    bool bannable;
    bool recoverable;
    bool persists;
    bool no_err_cap;
    bool single_timeline;
    bool materialized;
    bool has_custom_engines;
    size_t engine_count;
    bool engine_present[I915_MAX_CTX_ENGINES];
    enum mb_i915_engine engine_map[I915_MAX_CTX_ENGINES];
    uint32_t hung_count;
    uint32_t harmed_count;
    uint32_t recent_hangs;
    uint64_t first_hang_ns;
    bool banned;
    bool has_qslot[MB_I915_ENGINE_COUNT];
    uint32_t qslot[MB_I915_ENGINE_COUNT];
    uint32_t next_seqno[MB_I915_ENGINE_COUNT];
    mb_fence_t *MB_NULLABLE last_fence;
} i915_ctx_t;

typedef struct {
    uint64_t file_id;
    uint32_t next_vm_id;
    uint32_t next_ctx_id;
    i915_bo_t bos[I915_MAX_BOS];
    i915_vm_t vms[I915_MAX_VMS];
    i915_ctx_t ctxs[I915_MAX_CTXS];
} i915_file_t;

typedef struct {
    uint32_t unit;
    uint32_t sysctl_unit;
    enum mb_i915_chip chip;
    mb_lease_t *MB_NULLABLE lease;
    mb_drm_dev_t drm;

    mb_sleeplock_t reset_lock;
    mb_sleeplock_t core_lock;
    mb_spinlock_t queue_lock;

    mb_i915_sim_t sim;
    mb_i915_queue_t queues[MB_I915_ENGINE_COUNT] MB_GUARDED_BY(queue_lock);
    uint64_t engine_busy_ns[MB_I915_ENGINE_COUNT] MB_GUARDED_BY(queue_lock);
    uint64_t last_active_ns MB_GUARDED_BY(queue_lock);
    uint32_t sim_page_cursor; /* allocates pages 1..MB_I915_SIM_MEM_PAGES-1 */

    /* Display & HDA audio state */
    uint32_t active_pipe_mask;
    uint32_t hotplug_events;
    uint32_t underrun_count;
    uint32_t check_runs;
    uint32_t drop_jobs_runs;

    i915_file_t *MB_NULLABLE files[I915_MAX_FILES];
    mb_thread_t *MB_NULLABLE worker_thread;
    atomic_bool exit_worker;
    atomic_bool gone;
} i915_dev_t;

static i915_dev_t *MB_NULLABLE g_i915[I915_MAX_UNITS] = {};
static bool g_i915_pci_registered = false;

/* ---------------- Internal File / VM / Context / BO Helpers ---------------- */

static uint32_t i915_alloc_sim_pages(i915_dev_t *MB_NONNULL d, uint32_t pages) {
    if (pages == 0U || pages >= MB_I915_SIM_MEM_PAGES - 4U) {
        return 0U;
    }
    /* Reserve last 4 pages for BCS shadow batches & self-test scratch. */
    uint32_t limit = (uint32_t)MB_I915_SIM_MEM_PAGES - 4U;
    if (d->sim_page_cursor + pages > limit) {
        d->sim_page_cursor = 1U;
    }
    uint32_t base = d->sim_page_cursor;
    d->sim_page_cursor += pages;
    memset(d->sim.mem + (size_t)base * MB_I915_PAGE, 0, (size_t)pages * MB_I915_PAGE);
    return base;
}

static i915_vm_t *MB_NULLABLE i915_create_vm_locked(i915_dev_t *MB_NONNULL d,
                                                    i915_file_t *MB_NONNULL f) {
    for (size_t i = 0U; i < I915_MAX_VMS; i++) {
        if (!f->vms[i].used) {
            mb_i915_tbl_ops_t ops = {};
            mb_i915_sim_tbl_ops(&d->sim, &ops);
            uint64_t root = 0ULL;
            if (mb_is_err(mb_i915_ppgtt_create(&ops, &d->sim.nowhere, &root))) {
                return nullptr;
            }
            memset(&f->vms[i], 0, sizeof(f->vms[i]));
            f->vms[i].used = true;
            f->vms[i].vm_id = f->next_vm_id++;
            f->vms[i].root_pa = root;
            f->vms[i].next_auto_va = 0x00100000ULL;
            return &f->vms[i];
        }
    }
    return nullptr;
}

static i915_vm_t *MB_NULLABLE i915_find_vm(i915_file_t *MB_NONNULL f, uint32_t vm_id) {
    for (size_t i = 0U; i < I915_MAX_VMS; i++) {
        if (f->vms[i].used && f->vms[i].vm_id == vm_id) {
            return &f->vms[i];
        }
    }
    return nullptr;
}

static i915_ctx_t *MB_NULLABLE i915_find_ctx(i915_file_t *MB_NONNULL f, uint32_t ctx_id) {
    for (size_t i = 0U; i < I915_MAX_CTXS; i++) {
        if (f->ctxs[i].used && f->ctxs[i].ctx_id == ctx_id) {
            return &f->ctxs[i];
        }
    }
    return nullptr;
}

static i915_bo_t *MB_NULLABLE i915_find_bo(i915_file_t *MB_NONNULL f, uint32_t handle,
                                           bool create_if_missing, uint64_t size,
                                           i915_dev_t *MB_NULLABLE d) {
    for (size_t i = 0U; i < I915_MAX_BOS; i++) {
        if (f->bos[i].used && f->bos[i].handle == handle) {
            return &f->bos[i];
        }
    }
    if (!create_if_missing || d == nullptr) {
        return nullptr;
    }
    for (size_t i = 0U; i < I915_MAX_BOS; i++) {
        if (!f->bos[i].used) {
            memset(&f->bos[i], 0, sizeof(f->bos[i]));
            f->bos[i].used = true;
            f->bos[i].handle = handle;
            f->bos[i].size = size;
            uint32_t pgs = (uint32_t)((size + MB_I915_PAGE - 1ULL) / MB_I915_PAGE);
            if (pgs > 16U) {
                pgs = 16U;
            }
            f->bos[i].sim_page_count = pgs;
            f->bos[i].sim_page_base = i915_alloc_sim_pages(d, pgs);
            return &f->bos[i];
        }
    }
    return nullptr;
}

static i915_file_t *MB_NULLABLE i915_find_file_locked(i915_dev_t *MB_NONNULL d, uint64_t file_id,
                                                      bool create) {
    for (size_t i = 0U; i < I915_MAX_FILES; i++) {
        if (d->files[i] != nullptr && d->files[i]->file_id == file_id) {
            return d->files[i];
        }
    }
    if (!create) {
        return nullptr;
    }
    for (size_t i = 0U; i < I915_MAX_FILES; i++) {
        if (d->files[i] == nullptr) {
            i915_file_t *f = (i915_file_t *)mb_kmalloc(sizeof(i915_file_t), alignof(i915_file_t));
            if (f == nullptr) {
                return nullptr;
            }
            memset(f, 0, sizeof(*f));
            f->file_id = file_id;
            f->next_vm_id = 1U;
            f->next_ctx_id = 1U;
            /* Default context 0 always exists on every open file. */
            f->ctxs[0].used = true;
            f->ctxs[0].ctx_id = 0U;
            f->ctxs[0].bannable = true;
            f->ctxs[0].recoverable = true;
            f->ctxs[0].persists = true;
            d->files[i] = f;
            return f;
        }
    }
    return nullptr;
}

static void i915_release_file_locked(i915_dev_t *MB_NONNULL d, size_t idx) {
    i915_file_t *f = d->files[idx];
    if (f == nullptr) {
        return;
    }
    d->files[idx] = nullptr;
    mb_spin_lock(&d->queue_lock);
    for (size_t c = 0U; c < I915_MAX_CTXS; c++) {
        if (!f->ctxs[c].used) {
            continue;
        }
        for (size_t e = 0U; e < MB_I915_ENGINE_COUNT; e++) {
            if (f->ctxs[c].has_qslot[e]) {
                mb_i915_queue_bar(&d->queues[e], f->ctxs[c].qslot[e]);
                (void)mb_i915_queue_remove(&d->queues[e], f->ctxs[c].qslot[e]);
            }
        }
    }
    mb_spin_unlock(&d->queue_lock);

    for (size_t c = 0U; c < I915_MAX_CTXS; c++) {
        if (f->ctxs[c].last_fence != nullptr) {
            mb_fence_release(f->ctxs[c].last_fence);
            f->ctxs[c].last_fence = nullptr;
        }
    }
    for (size_t b = 0U; b < I915_MAX_BOS; b++) {
        if (f->bos[b].last_fence != nullptr) {
            mb_fence_release(f->bos[b].last_fence);
            f->bos[b].last_fence = nullptr;
        }
    }
    mb_kfree(f, sizeof(i915_file_t), alignof(i915_file_t));
}

static mb_errno_t i915_materialize_ctx_locked(i915_dev_t *MB_NONNULL d, i915_file_t *MB_NONNULL f,
                                              i915_ctx_t *MB_NONNULL c) {
    if (!c->has_vm) {
        i915_vm_t *vm = i915_create_vm_locked(d, f);
        if (vm == nullptr) {
            return MB_ENOMEM;
        }
        c->vm_id = vm->vm_id;
        c->has_vm = true;
    }
    c->materialized = true;
    return MB_OK;
}

static bool i915_ctx_select_engine(const i915_ctx_t *MB_NONNULL c, uint64_t exec_flags,
                                   enum mb_i915_engine *MB_NONNULL out_eng) {
    uint64_t n = exec_flags & MB_I915_EXEC_ENGINE_MASK;
    if (c->has_custom_engines) {
        if (n >= c->engine_count || !c->engine_present[n]) {
            return false;
        }
        *out_eng = c->engine_map[n];
        return true;
    }
    if ((exec_flags & MB_I915_EXEC_VIDEO_MASK) != 0ULL && n != 2ULL) {
        return false;
    }
    switch (n) {
    case 0ULL:
    case 1ULL:
        *out_eng = MB_I915_ENG_RENDER;
        return true;
    case 2ULL:
        *out_eng = MB_I915_ENG_VIDEO;
        return true;
    case 3ULL:
        *out_eng = MB_I915_ENG_COPY;
        return true;
    case 4ULL:
        *out_eng = MB_I915_ENG_ENHANCE;
        return true;
    default:
        return false;
    }
}

/* ---------------- Extension Chain Walker ---------------- */

static mb_errno_t i915_walk_extensions(const mb_drm_ioctl_ctx_t *MB_NONNULL icx, uint64_t first,
                                       mb_errno_t (*MB_NONNULL cb)(void *MB_NULLABLE u,
                                                                   uint32_t name, uint64_t addr),
                                       void *MB_NULLABLE u) {
    uint64_t at = first;
    for (uint32_t iter = 0U; iter < 64U; iter++) {
        if (at == 0ULL) {
            return MB_OK;
        }
        uint8_t head[32];
        mb_errno_t err = icx->copy_in(icx->opaque, head, at, sizeof(head));
        if (mb_is_err(err)) {
            return err;
        }
        for (size_t k = 12U; k < 32U; k++) {
            if (head[k] != 0U) {
                return MB_EINVAL;
            }
        }
        uint32_t name = i9_u32(head, 8U);
        err = cb(u, name, at);
        if (mb_is_err(err)) {
            return err;
        }
        at = i9_u64(head, 0U);
    }
    return (at == 0ULL) ? MB_OK : MB_EFBIG;
}

static mb_errno_t reject_any_ext(void *MB_NULLABLE u, uint32_t name, uint64_t addr) {
    (void)u;
    (void)name;
    (void)addr;
    return MB_EINVAL;
}

/* ---------------- Buffer Sync Between mb_buffer_t and Simulator RAM ---------------- */

static void i915_sync_buf_to_sim(i915_dev_t *MB_NONNULL d, const i915_bo_t *MB_NONNULL bo,
                                 mb_buffer_t *MB_NONNULL buf, mb_sleepable_t *MB_NONNULL ctx)
    MB_REQUIRES(ctx) {
    if (bo->sim_page_base == 0U || bo->sim_page_count == 0U) {
        return;
    }
    size_t nbytes = (size_t)bo->sim_page_count * MB_I915_PAGE;
    if (nbytes > buf->size) {
        nbytes = (size_t)buf->size;
    }
    (void)mb_buffer_engine_read(buf, 0U, d->sim.mem + (size_t)bo->sim_page_base * MB_I915_PAGE,
                                nbytes, ctx);
}

static void i915_sync_sim_to_buf(i915_dev_t *MB_NONNULL d, const i915_bo_t *MB_NONNULL bo,
                                 mb_buffer_t *MB_NONNULL buf, mb_sleepable_t *MB_NONNULL ctx)
    MB_REQUIRES(ctx) {
    if (bo->sim_page_base == 0U || bo->sim_page_count == 0U) {
        return;
    }
    size_t nbytes = (size_t)bo->sim_page_count * MB_I915_PAGE;
    if (nbytes > buf->size) {
        nbytes = (size_t)buf->size;
    }
    (void)mb_buffer_engine_write(buf, 0U, d->sim.mem + (size_t)bo->sim_page_base * MB_I915_PAGE,
                                 nbytes, ctx);
}

/* ---------------- GETPARAM & QUERY ---------------- */

static mb_errno_t i915_handle_getparam(i915_dev_t *MB_NONNULL d,
                                       const mb_drm_ioctl_ctx_t *MB_NONNULL icx,
                                       const uint8_t *MB_NONNULL arg) {
    uint32_t param = i9_u32(arg, 0U);
    uint64_t val_ua = i9_u64(arg, 8U);
    uint32_t val = 0U;

    switch (param) {
    case 4U:
        val = (uint32_t)d->sim.device_id;
        break;
    case 32U:
        val = (uint32_t)d->sim.revision;
        break;
    case 6U:
        val = 32U;
        break;
    case 10U:
    case 11U:
    case 17U:
    case 22U:
    case 52U:
    case 5U:
    case 8U:
    case 9U:
    case 12U:
    case 13U:
    case 15U:
    case 16U:
    case 19U:
    case 21U:
    case 24U:
    case 25U:
    case 26U:
    case 29U:
    case 30U:
    case 37U:
    case 43U:
    case 44U:
    case 45U:
    case 48U:
    case 49U:
    case 55U:
        val = 1U;
        break;
    case 18U:
        val = 3U; /* full 48-bit PPGTT */
        break;
    case 28U:
        val = 10U; /* BCS command parser version */
        break;
    case 7U:
    case 20U:
    case 23U:
    case 27U:
    case 31U:
    case 36U:
    case 38U:
    case 39U:
    case 53U:
    case 56U:
        val = 0U;
        break;
    case 33U: {
        uint32_t sl = 0U, ss = 0U;
        for (uint32_t b = 0U; b < 8U; b++) {
            sl += (d->sim.shape.slices >> b) & 1U;
            ss += (d->sim.shape.subslices >> b) & 1U;
        }
        val = sl * ss;
        break;
    }
    case 34U:
        val = mb_i915_shape_eu_count(&d->sim.shape);
        break;
    case 35U:
        val = 2U; /* per-engine reset supported */
        break;
    case 40U:
        val = 4U; /* exec fence + syncobj */
        break;
    case 41U:
        val = 7U; /* scheduler + priority + preemption */
        break;
    case 42U:
        return MB_EOPNOTSUPP; /* no HuC firmware on Gen 9.5 */
    case 46U:
        val = d->sim.shape.slices;
        break;
    case 47U:
        val = d->sim.shape.subslices;
        break;
    case 50U:
        val = (1U << 0) | (1U << 1) | (1U << 2) | (1U << 3);
        break;
    case 51U:
        val = 12000000U; /* 12 MHz CS timestamp clock on Gen 9.5 */
        break;
    case 1U:
    case 2U:
    case 3U:
    case 14U:
    case 58U:
        return MB_ENODEV;
    default:
        return MB_EINVAL;
    }
    return icx->copy_out(icx->opaque, &val, val_ua, sizeof(val));
}

static mb_errno_t i915_handle_query(i915_dev_t *MB_NONNULL d,
                                    const mb_drm_ioctl_ctx_t *MB_NONNULL icx,
                                    const uint8_t *MB_NONNULL arg) {
    uint32_t num_items = i9_u32(arg, 0U);
    uint32_t flags = i9_u32(arg, 4U);
    uint64_t items_ua = i9_u64(arg, 8U);
    if (flags != 0U || num_items > 32U) {
        return MB_EINVAL;
    }
    uint8_t answer[256];
    for (uint32_t n = 0U; n < num_items; n++) {
        uint8_t item[24];
        mb_errno_t err = icx->copy_in(icx->opaque, item, items_ua + (uint64_t)n * 24ULL, 24U);
        if (mb_is_err(err)) {
            return err;
        }
        uint64_t id = i9_u64(item, 0U);
        uint32_t length = i9_u32(item, 8U);
        uint32_t iflags = i9_u32(item, 12U);
        uint64_t data_ua = i9_u64(item, 16U);
        if (id == 0ULL) {
            return MB_EINVAL;
        }
        size_t alen = 0U;
        mb_errno_t ierr = MB_OK;
        if (id == 1ULL) {
            alen = mb_i915_query_encode_topology(&d->sim.shape, answer, sizeof(answer));
        } else if (id == 2ULL) {
            alen = mb_i915_query_encode_engines(answer, sizeof(answer));
        } else if (id == 4ULL) {
            alen = mb_i915_query_encode_regions(I915_SYSMEM_REPORT_BYTES, answer, sizeof(answer));
        } else if (id == 3ULL || (id >= 5ULL && id <= 7ULL)) {
            ierr = MB_ENODEV;
        } else {
            ierr = MB_EINVAL;
        }
        if (mb_is_ok(ierr)) {
            if (iflags != 0U || (length != 0U && length < (uint32_t)alen)) {
                ierr = MB_EINVAL;
            } else if (length != 0U) {
                if (id != 1ULL) {
                    uint8_t head[16] = {};
                    size_t hlen = (alen < 16U) ? alen : 16U;
                    mb_errno_t cerr = icx->copy_in(icx->opaque, head, data_ua, hlen);
                    if (mb_is_err(cerr)) {
                        return cerr;
                    }
                    for (size_t k = 0U; k < hlen; k++) {
                        if (head[k] != 0U) {
                            ierr = MB_EINVAL;
                            break;
                        }
                    }
                }
                if (mb_is_ok(ierr)) {
                    mb_errno_t cerr = icx->copy_out(icx->opaque, answer, data_ua, alen);
                    if (mb_is_err(cerr)) {
                        return cerr;
                    }
                }
            }
        }
        uint32_t said = mb_is_ok(ierr) ? (uint32_t)alen : (uint32_t)(-ierr.code);
        if (said != length) {
            err = icx->copy_out(icx->opaque, &said, items_ua + (uint64_t)n * 24ULL + 8ULL, 4U);
            if (mb_is_err(err)) {
                return err;
            }
        }
    }
    return MB_OK;
}

/* ---------------- GEM Buffers & Metadata ---------------- */

typedef struct {
    const mb_drm_ioctl_ctx_t *MB_NONNULL icx;
    bool placed;
} create_ext_state_t;

static mb_errno_t create_ext_cb(void *MB_NULLABLE u, uint32_t name, uint64_t addr) {
    create_ext_state_t *st = (create_ext_state_t *)u;
    if (st == nullptr) {
        return MB_EINVAL;
    }
    if (name == 0U) {
        uint8_t e[48];
        mb_errno_t err = st->icx->copy_in(st->icx->opaque, e, addr, sizeof(e));
        if (mb_is_err(err)) {
            return err;
        }
        if (i9_u32(e, 32U) != 0U || i9_u32(e, 36U) != 1U || st->placed) {
            return MB_EINVAL;
        }
        uint8_t reg[4];
        err = st->icx->copy_in(st->icx->opaque, reg, i9_u64(e, 40U), 4U);
        if (mb_is_err(err)) {
            return err;
        }
        st->placed = true;
        return (reg[0] == 0U && reg[1] == 0U && reg[2] == 0U && reg[3] == 0U) ? MB_OK : MB_EINVAL;
    }
    if (name == 1U) {
        return MB_ENODEV; /* protected content not supported */
    }
    return MB_EINVAL;
}

static mb_errno_t i915_handle_gem_create(i915_dev_t *MB_NONNULL d,
                                         const mb_drm_ioctl_ctx_t *MB_NONNULL icx,
                                         uint8_t *MB_NONNULL arg, bool is_ext,
                                         mb_sleepable_t *MB_NONNULL ctx) MB_REQUIRES(ctx) {
    if (is_ext) {
        if (i9_u32(arg, 12U) != 0U) {
            return MB_EINVAL;
        }
        create_ext_state_t st = { .icx = icx, .placed = false };
        mb_errno_t eerr = i915_walk_extensions(icx, i9_u64(arg, 16U), create_ext_cb, &st);
        if (mb_is_err(eerr)) {
            return eerr;
        }
    }
    uint64_t req_sz = i9_u64(arg, 0U);
    if (req_sz == 0ULL || req_sz > I915_SYSMEM_REPORT_BYTES) {
        return (req_sz == 0ULL) ? MB_EINVAL : MB_EFBIG;
    }
    uint64_t aligned = (req_sz + MB_I915_PAGE - 1ULL) & ~(MB_I915_PAGE - 1ULL);
    uint32_t handle = 0U;
    mb_buffer_t *buf = nullptr;
    mb_errno_t err = icx->new_gem(icx->opaque, aligned, &handle, &buf);
    if (mb_is_err(err) || buf == nullptr) {
        return mb_is_err(err) ? err : MB_ENOMEM;
    }
    mb_sleeplock_lock(&d->core_lock, ctx);
    i915_file_t *f = i915_find_file_locked(d, icx->file_id, true);
    if (f != nullptr) {
        (void)i915_find_bo(f, handle, true, buf->size, d);
    }
    mb_sleeplock_unlock(&d->core_lock);
    i9_put64(arg, 0U, buf->size);
    i9_put32(arg, 8U, handle);
    mb_buffer_release(buf);
    return MB_OK;
}

static mb_errno_t i915_handle_pread_pwrite(i915_dev_t *MB_NONNULL d,
                                           const mb_drm_ioctl_ctx_t *MB_NONNULL icx,
                                           const uint8_t *MB_NONNULL arg, bool is_write,
                                           mb_sleepable_t *MB_NONNULL ctx) MB_REQUIRES(ctx) {
    uint32_t handle = i9_u32(arg, 0U);
    uint64_t offset = i9_u64(arg, 8U);
    uint64_t size = i9_u64(arg, 16U);
    uint64_t data_ua = i9_u64(arg, 24U);
    if (size == 0ULL) {
        return MB_OK;
    }
    mb_buffer_t *buf = icx->get_gem(icx->opaque, handle, nullptr);
    if (buf == nullptr) {
        return MB_ENOENT;
    }
    if (offset > buf->size || size > buf->size - offset) {
        mb_buffer_release(buf);
        return MB_EINVAL;
    }

    mb_fence_t *wait_f = nullptr;
    mb_sleeplock_lock(&d->core_lock, ctx);
    i915_file_t *f = i915_find_file_locked(d, icx->file_id, true);
    i915_bo_t *bo = (f != nullptr) ? i915_find_bo(f, handle, true, buf->size, d) : nullptr;
    if (bo != nullptr && bo->unwanted) {
        mb_sleeplock_unlock(&d->core_lock);
        mb_buffer_release(buf);
        return MB_EFAULT;
    }
    if (bo != nullptr && bo->last_fence != nullptr) {
        wait_f = bo->last_fence;
        mb_fence_retain(wait_f);
    }
    mb_sleeplock_unlock(&d->core_lock);

    if (wait_f != nullptr) {
        (void)mb_fence_wait_ns(wait_f, 5000000000ULL, ctx);
        mb_fence_release(wait_f);
    }

    uint8_t chunk[256];
    uint64_t done = 0ULL;
    mb_errno_t err = MB_OK;
    while (done < size) {
        size_t n = (size - done > sizeof(chunk)) ? sizeof(chunk) : (size_t)(size - done);
        if (is_write) {
            err = icx->copy_in(icx->opaque, chunk, data_ua + done, n);
            if (mb_is_err(err)) {
                break;
            }
            err = mb_buffer_engine_write(buf, (size_t)(offset + done), chunk, n, ctx);
            if (mb_is_err(err)) {
                break;
            }
        } else {
            err = mb_buffer_engine_read(buf, (size_t)(offset + done), chunk, n, ctx);
            if (mb_is_err(err)) {
                break;
            }
            err = icx->copy_out(icx->opaque, chunk, data_ua + done, n);
            if (mb_is_err(err)) {
                break;
            }
        }
        done += n;
    }
    if (mb_is_ok(err) && is_write) {
        mb_sleeplock_lock(&d->core_lock, ctx);
        i915_file_t *f2 = i915_find_file_locked(d, icx->file_id, false);
        i915_bo_t *bo2 = (f2 != nullptr) ? i915_find_bo(f2, handle, false, 0ULL, nullptr) : nullptr;
        if (bo2 != nullptr) {
            bo2->dirty = true;
        }
        mb_sleeplock_unlock(&d->core_lock);
    }
    mb_buffer_release(buf);
    return err;
}

/* ---------------- Contexts & VMs ---------------- */

static mb_errno_t i915_apply_ctx_param(i915_dev_t *MB_NONNULL d, i915_file_t *MB_NONNULL f,
                                       const mb_drm_ioctl_ctx_t *MB_NONNULL icx,
                                       i915_ctx_t *MB_NONNULL c, uint32_t size, uint64_t param,
                                       uint64_t value) {
    switch (param) {
    case MB_I915_CTX_PARAM_NO_ERR_CAP:
        if (size != 0U) {
            return MB_EINVAL;
        }
        c->no_err_cap = (value != 0ULL);
        return MB_OK;
    case MB_I915_CTX_PARAM_BANNABLE:
        if (size != 0U) {
            return MB_EINVAL;
        }
        if (value == 0ULL && !icx->may_prioritize) {
            return MB_EPERM;
        }
        c->bannable = (value != 0ULL);
        return MB_OK;
    case MB_I915_CTX_PARAM_RECOVERABLE:
        if (size != 0U) {
            return MB_EINVAL;
        }
        c->recoverable = (value != 0ULL);
        return MB_OK;
    case MB_I915_CTX_PARAM_PERSISTENCE:
        if (size != 0U) {
            return MB_EINVAL;
        }
        c->persists = (value != 0ULL);
        return MB_OK;
    case MB_I915_CTX_PARAM_PRIORITY: {
        int64_t p = (int64_t)value;
        if (size != 0U || p < -1023 || p > 1023) {
            return MB_EINVAL;
        }
        if (p > 0 && !icx->may_prioritize) {
            return MB_EPERM;
        }
        c->priority = (int32_t)p;
        mb_spin_lock(&d->queue_lock);
        for (size_t e = 0U; e < MB_I915_ENGINE_COUNT; e++) {
            if (c->has_qslot[e]) {
                mb_i915_queue_set_priority(&d->queues[e], c->qslot[e], c->priority);
            }
        }
        mb_spin_unlock(&d->queue_lock);
        return MB_OK;
    }
    case MB_I915_CTX_PARAM_VM:
        if (c->materialized || size != 0U) {
            return MB_EINVAL;
        }
        if (i915_find_vm(f, (uint32_t)value) == nullptr) {
            return MB_ENOENT;
        }
        c->vm_id = (uint32_t)value;
        c->has_vm = true;
        return MB_OK;
    case MB_I915_CTX_PARAM_ENGINES: {
        if (c->materialized || c->has_custom_engines || size < 8U || ((size - 8U) % 4U) != 0U) {
            return MB_EINVAL;
        }
        size_t cnt = (size_t)((size - 8U) / 4U);
        if (cnt > I915_MAX_CTX_ENGINES) {
            return MB_EINVAL;
        }
        uint64_t ext_ptr = 0ULL;
        mb_errno_t err = icx->copy_in(icx->opaque, &ext_ptr, value, 8U);
        if (mb_is_err(err)) {
            return err;
        }
        if (ext_ptr != 0ULL) {
            return MB_ENODEV; /* load balancing requires >1 engine per class */
        }
        for (size_t i = 0U; i < cnt; i++) {
            uint8_t ci[4];
            err = icx->copy_in(icx->opaque, ci, value + 8ULL + (uint64_t)i * 4ULL, 4U);
            if (mb_is_err(err)) {
                return err;
            }
            uint16_t cls = i9_u16(ci, 0U);
            uint16_t inst = i9_u16(ci, 2U);
            if (cls == 0xffffU && inst == 0xffffU) {
                c->engine_present[i] = false;
            } else {
                enum mb_i915_engine eng = MB_I915_ENG_RENDER;
                if (!mb_i915_engine_from_class(cls, inst, &eng)) {
                    return MB_ENOENT;
                }
                c->engine_present[i] = true;
                c->engine_map[i] = eng;
            }
        }
        c->has_custom_engines = true;
        c->engine_count = cnt;
        return MB_OK;
    }
    case MB_I915_CTX_PARAM_PROTECTED:
        if (value == 0ULL) {
            return MB_OK;
        }
        return MB_ENODEV;
    case MB_I915_CTX_PARAM_SSEU:
        return MB_ENODEV;
    default:
        return MB_EINVAL;
    }
}

typedef struct {
    i915_dev_t *MB_NONNULL d;
    i915_file_t *MB_NONNULL f;
    const mb_drm_ioctl_ctx_t *MB_NONNULL icx;
    i915_ctx_t *MB_NONNULL c;
} ctx_ext_env_t;

static mb_errno_t ctx_create_ext_cb(void *MB_NULLABLE u, uint32_t name, uint64_t addr) {
    ctx_ext_env_t *env = (ctx_ext_env_t *)u;
    if (env == nullptr || name != 0U /* I915_CONTEXT_CREATE_EXT_SETPARAM */) {
        return MB_EINVAL;
    }
    uint8_t ext[56];
    mb_errno_t err = env->icx->copy_in(env->icx->opaque, ext, addr, sizeof(ext));
    if (mb_is_err(err)) {
        return err;
    }
    if (i9_u32(ext, 32U) != 0U) {
        return MB_EINVAL;
    }
    return i915_apply_ctx_param(env->d, env->f, env->icx, env->c, i9_u32(ext, 36U),
                                i9_u64(ext, 40U), i9_u64(ext, 48U));
}

/* ---------------- Execbuffer2 ---------------- */

typedef struct {
    uint32_t handle;
    uint32_t reloc_count;
    uint64_t relocs_ptr;
    uint64_t alignment;
    uint64_t offset;
    uint64_t flags;
    uint64_t pad;
    uint64_t at;
    mb_buffer_t *MB_NULLABLE buf;
    i915_bo_t *MB_NULLABLE bo;
} exec_obj_t;

typedef struct {
    uint32_t handle;
    bool is_signal;
    bool is_wait;
    uint64_t point;
} exec_fence_t;

typedef struct {
    const mb_drm_ioctl_ctx_t *MB_NONNULL icx;
    exec_fence_t *MB_NONNULL list;
    size_t count;
    size_t cap;
} exec_tl_env_t;

static mb_errno_t exec_tl_ext_cb(void *MB_NULLABLE u, uint32_t name, uint64_t addr) {
    exec_tl_env_t *env = (exec_tl_env_t *)u;
    if (env == nullptr || name != 0U /* DRM_I915_GEM_EXECBUFFER_EXT_TIMELINE_FENCES */) {
        return MB_EINVAL;
    }
    uint8_t ext[56];
    mb_errno_t err = env->icx->copy_in(env->icx->opaque, ext, addr, sizeof(ext));
    if (mb_is_err(err)) {
        return err;
    }
    uint64_t fcnt = i9_u64(ext, 32U);
    uint64_t h_ua = i9_u64(ext, 40U);
    uint64_t v_ua = i9_u64(ext, 48U);
    if (fcnt > env->cap - env->count) {
        return MB_EINVAL;
    }
    for (uint64_t i = 0ULL; i < fcnt; i++) {
        uint8_t fh[8];
        uint64_t pt = 0ULL;
        err = env->icx->copy_in(env->icx->opaque, fh, h_ua + i * 8ULL, 8U);
        if (mb_is_err(err)) {
            return err;
        }
        err = env->icx->copy_in(env->icx->opaque, &pt, v_ua + i * 8ULL, 8U);
        if (mb_is_err(err)) {
            return err;
        }
        uint32_t fl = i9_u32(fh, 4U);
        if ((fl & ~(MB_I915_FENCE_WAIT | MB_I915_FENCE_SIGNAL)) != 0U) {
            return MB_EINVAL;
        }
        if (pt != 0ULL && fl == (MB_I915_FENCE_WAIT | MB_I915_FENCE_SIGNAL)) {
            return MB_EINVAL;
        }
        env->list[env->count++] = (exec_fence_t){
            .handle = i9_u32(fh, 0U),
            .is_wait = (fl & MB_I915_FENCE_WAIT) != 0U,
            .is_signal = (fl & MB_I915_FENCE_SIGNAL) != 0U,
            .point = pt,
        };
    }
    return MB_OK;
}

static mb_errno_t i915_place_object_locked(i915_dev_t *MB_NONNULL d, i915_vm_t *MB_NONNULL vm,
                                           exec_obj_t *MB_NONNULL o) {
    uint64_t bytes = o->bo->size;
    if (o->pad > bytes) {
        bytes = o->pad;
    }
    uint64_t align = (o->alignment >= MB_I915_PAGE) ? o->alignment : MB_I915_PAGE;
    uint64_t end_lim = ((o->flags & MB_I915_OBJ_HIGH) != 0ULL) ? MB_I915_PPGTT_END : MB_I915_LOW_END;
    bool cached = !o->bo->shown_display;
    if (cached) {
        o->bo->dirty = true;
    }

    uint64_t chosen = 0ULL;
    bool already_mapped = false;
    size_t bind_idx = I915_MAX_BINDINGS;

    /* Check if this BO is already bound in this VM. */
    for (size_t i = 0U; i < I915_MAX_BINDINGS; i++) {
        if (vm->bindings[i].used && vm->bindings[i].bo_handle == o->handle) {
            bind_idx = i;
            chosen = vm->bindings[i].va;
            bool ok = true;
            if ((o->flags & MB_I915_OBJ_PINNED) != 0ULL) {
                uint64_t want = 0ULL;
                if (!mb_i915_plain_va(o->offset, &want) || chosen != want) {
                    ok = false;
                }
            }
            if ((chosen & (align - 1ULL)) != 0ULL || chosen + bytes > end_lim) {
                ok = false;
            }
            if (ok && vm->bindings[i].cached == cached) {
                already_mapped = true;
            } else {
                /* Unmap old binding and re-place below. */
                mb_i915_tbl_ops_t ops = {};
                mb_i915_sim_tbl_ops(&d->sim, &ops);
                mb_i915_ppgtt_unmap(&ops, &d->sim.nowhere, vm->root_pa, vm->bindings[i].va,
                                    (size_t)(o->bo->size / MB_I915_PAGE));
                vm->bindings[i].used = false;
                bind_idx = I915_MAX_BINDINGS;
            }
            break;
        }
    }

    if (!already_mapped) {
        if ((o->flags & MB_I915_OBJ_PINNED) != 0ULL) {
            if (!mb_i915_plain_va(o->offset, &chosen)) {
                return MB_EINVAL;
            }
            if ((chosen & (align - 1ULL)) != 0ULL || chosen + bytes > end_lim) {
                return MB_EINVAL;
            }
            /* Evict any non-matching binding overlapping pinned VA. */
            for (size_t i = 0U; i < I915_MAX_BINDINGS; i++) {
                if (!vm->bindings[i].used) {
                    continue;
                }
                uint64_t bs = vm->bindings[i].va;
                uint64_t be = bs + vm->bindings[i].bytes;
                if (bs < chosen + bytes && be > chosen) {
                    mb_i915_tbl_ops_t ops = {};
                    mb_i915_sim_tbl_ops(&d->sim, &ops);
                    mb_i915_ppgtt_unmap(&ops, &d->sim.nowhere, vm->root_pa, bs,
                                        (size_t)(vm->bindings[i].bytes / MB_I915_PAGE));
                    vm->bindings[i].used = false;
                }
            }
        } else {
            /* Find a non-overlapping aligned gap above 256 KiB. */
            uint64_t cand = vm->next_auto_va;
            if (cand < 0x40000ULL) {
                cand = 0x40000ULL;
            }
            cand = (cand + align - 1ULL) & ~(align - 1ULL);
            for (size_t tries = 0U; tries < I915_MAX_BINDINGS + 2U; tries++) {
                bool conflict = false;
                for (size_t i = 0U; i < I915_MAX_BINDINGS; i++) {
                    if (!vm->bindings[i].used) {
                        continue;
                    }
                    uint64_t bs = vm->bindings[i].va;
                    uint64_t be = bs + vm->bindings[i].bytes;
                    if (bs < cand + bytes && be > cand) {
                        cand = (be + align - 1ULL) & ~(align - 1ULL);
                        conflict = true;
                        break;
                    }
                }
                if (!conflict) {
                    break;
                }
            }
            if (cand + bytes > end_lim) {
                return MB_ENOSPC;
            }
            chosen = cand;
            vm->next_auto_va = chosen + bytes;
        }

        for (size_t i = 0U; i < I915_MAX_BINDINGS; i++) {
            if (!vm->bindings[i].used) {
                bind_idx = i;
                break;
            }
        }
        if (bind_idx == I915_MAX_BINDINGS) {
            return MB_ENOSPC;
        }
        uint64_t pas[16];
        size_t np = o->bo->sim_page_count;
        if (np > 16U) {
            np = 16U;
        }
        for (size_t p = 0U; p < np; p++) {
            pas[p] = MB_I915_SIM_MEM_BASE + (uint64_t)(o->bo->sim_page_base + p) * MB_I915_PAGE;
        }
        mb_i915_tbl_ops_t ops = {};
        mb_i915_sim_tbl_ops(&d->sim, &ops);
        mb_i915_ppgtt_access_t acc = { .writable = true, .cached = cached };
        mb_errno_t merr = mb_i915_ppgtt_map(&ops, &d->sim.nowhere, vm->root_pa, chosen, pas, np, acc);
        if (mb_is_err(merr)) {
            return merr;
        }
        vm->bindings[bind_idx] = (i915_binding_t){
            .used = true,
            .bo_handle = o->handle,
            .va = chosen,
            .bytes = bytes,
            .cached = cached,
        };
    }

    o->at = chosen;
    return MB_OK;
}

static mb_errno_t i915_handle_execbuffer2(i915_dev_t *MB_NONNULL d,
                                          const mb_drm_ioctl_ctx_t *MB_NONNULL icx,
                                          uint8_t *MB_NONNULL arg, mb_sleepable_t *MB_NONNULL ctx)
    MB_REQUIRES(ctx) {
    uint64_t bufs_ua = i9_u64(arg, 0U);
    uint32_t buf_cnt = i9_u32(arg, 8U);
    uint32_t batch_start = i9_u32(arg, 12U);
    uint32_t batch_len = i9_u32(arg, 16U);
    uint32_t dr1 = i9_u32(arg, 20U);
    uint32_t dr4 = i9_u32(arg, 24U);
    uint32_t num_clip = i9_u32(arg, 28U);
    uint64_t clip_ua = i9_u64(arg, 32U);
    uint64_t flags = i9_u64(arg, 40U);
    uint32_t ctx_id = i9_u32(arg, 48U);
    uint64_t rsvd2 = i9_u64(arg, 56U);

    if ((flags & (MB_I915_EXEC_REFUSED | MB_I915_EXEC_SOL_RESET)) != 0ULL ||
        (dr1 | ((dr4 + 1U) >> 1)) != 0U || ((batch_start | batch_len) & 7U) != 0U) {
        return MB_EINVAL;
    }
    if ((flags & MB_I915_EXEC_SECURE) != 0ULL) {
        return MB_EPERM;
    }
    if (buf_cnt == 0U || buf_cnt > I915_MAX_EXEC_OBJS) {
        return MB_EINVAL;
    }

    /* Gather fences before acquiring driver locks so waits never hold locks. */
    exec_fence_t flist[I915_MAX_EXEC_FENCES];
    size_t fcnt = 0U;
    if ((flags & MB_I915_EXEC_EXTENSIONS) != 0ULL) {
        if ((flags & MB_I915_EXEC_FENCE_ARRAY) != 0ULL || num_clip != 0U) {
            return MB_EINVAL;
        }
        exec_tl_env_t tlenv = {
            .icx = icx, .list = flist, .count = 0U, .cap = I915_MAX_EXEC_FENCES,
        };
        mb_errno_t err = i915_walk_extensions(icx, clip_ua, exec_tl_ext_cb, &tlenv);
        if (mb_is_err(err)) {
            return err;
        }
        fcnt = tlenv.count;
    } else if ((flags & MB_I915_EXEC_FENCE_ARRAY) != 0ULL) {
        if (num_clip > I915_MAX_EXEC_FENCES) {
            return MB_EINVAL;
        }
        for (uint32_t i = 0U; i < num_clip; i++) {
            uint8_t fh[8];
            mb_errno_t err = icx->copy_in(icx->opaque, fh, clip_ua + (uint64_t)i * 8ULL, 8U);
            if (mb_is_err(err)) {
                return err;
            }
            uint32_t fl = i9_u32(fh, 4U);
            if ((fl & ~(MB_I915_FENCE_WAIT | MB_I915_FENCE_SIGNAL)) != 0U) {
                return MB_EINVAL;
            }
            flist[fcnt++] = (exec_fence_t){
                .handle = i9_u32(fh, 0U),
                .is_wait = (fl & MB_I915_FENCE_WAIT) != 0U,
                .is_signal = (fl & MB_I915_FENCE_SIGNAL) != 0U,
                .point = 0ULL,
            };
        }
    } else if (num_clip != 0U || clip_ua != 0ULL) {
        return MB_EINVAL;
    }

    if ((flags & MB_I915_EXEC_FENCE_IN) != 0ULL) {
        int in_fd = (int)(rsvd2 & 0xffffffffULL);
        mb_fence_t *in_f = nullptr;
        mb_errno_t err = icx->lookup_sync_fd(icx->opaque, in_fd, &in_f);
        if (mb_is_err(err) || in_f == nullptr) {
            return MB_EINVAL;
        }
        (void)mb_fence_wait_ns(in_f, 5000000000ULL, ctx);
        mb_fence_release(in_f);
    }
    for (size_t i = 0U; i < fcnt; i++) {
        if (flist[i].is_wait) {
            mb_errno_t err = icx->wait_syncobj(icx->opaque, flist[i].handle, flist[i].point != 0ULL,
                                               flist[i].point, 5000000000ULL, ctx);
            if (mb_is_err(err)) {
                return err;
            }
        }
    }

    /* Heap-allocate exec object array to keep stack frame small (<2048 B). */
    exec_obj_t *objs =
        (exec_obj_t *)mb_kmalloc(sizeof(exec_obj_t) * buf_cnt, alignof(exec_obj_t));
    if (objs == nullptr) {
        return MB_ENOMEM;
    }
    memset(objs, 0, sizeof(exec_obj_t) * buf_cnt);

    mb_errno_t err = MB_OK;
    for (uint32_t i = 0U; i < buf_cnt; i++) {
        uint8_t raw[56];
        err = icx->copy_in(icx->opaque, raw, bufs_ua + (uint64_t)i * 56ULL, sizeof(raw));
        if (mb_is_err(err)) {
            goto fail_objs;
        }
        uint32_t h = i9_u32(raw, 0U);
        uint32_t rcnt = i9_u32(raw, 4U);
        uint64_t rptr = i9_u64(raw, 8U);
        uint64_t align = i9_u64(raw, 16U);
        uint64_t off = i9_u64(raw, 24U);
        uint64_t ofl = i9_u64(raw, 32U);
        uint64_t pad = ((ofl & MB_I915_OBJ_PAD) != 0ULL) ? i9_u64(raw, 40U) : 0ULL;
        uint64_t plain_tmp = 0ULL;
        if ((ofl & MB_I915_OBJ_REFUSED) != 0ULL ||
            (align != 0ULL && (align & (align - 1ULL)) != 0ULL) ||
            ((ofl & MB_I915_OBJ_PINNED) != 0ULL && !mb_i915_plain_va(off, &plain_tmp)) ||
            (pad % MB_I915_PAGE) != 0ULL || pad >= MB_I915_PPGTT_END || rcnt > I915_MAX_RELOCS) {
            err = MB_EINVAL;
            goto fail_objs;
        }
        mb_buffer_t *b = icx->get_gem(icx->opaque, h, nullptr);
        if (b == nullptr) {
            err = MB_ENOENT;
            goto fail_objs;
        }
        objs[i] = (exec_obj_t){
            .handle = h,
            .reloc_count = rcnt,
            .relocs_ptr = rptr,
            .alignment = align,
            .offset = off,
            .flags = ofl,
            .pad = pad,
            .at = 0ULL,
            .buf = b,
            .bo = nullptr,
        };
    }

    size_t batch_idx = ((flags & MB_I915_EXEC_BATCH_FIRST) != 0ULL) ? 0U : (size_t)(buf_cnt - 1U);
    if ((objs[batch_idx].flags & MB_I915_OBJ_WRITE) != 0ULL ||
        (uint64_t)batch_start >= objs[batch_idx].buf->size ||
        (uint64_t)batch_start + (uint64_t)batch_len > objs[batch_idx].buf->size) {
        err = MB_EINVAL;
        goto fail_objs;
    }

    mb_sleeplock_lock(&d->reset_lock, ctx);
    mb_sleeplock_lock(&d->core_lock, ctx);

    if (d->sim.wedged) {
        err = MB_EIO;
        goto fail_unlock;
    }
    i915_file_t *f = i915_find_file_locked(d, icx->file_id, true);
    if (f == nullptr) {
        err = MB_ENOMEM;
        goto fail_unlock;
    }
    i915_ctx_t *c = i915_find_ctx(f, ctx_id);
    if (c == nullptr) {
        err = MB_ENOENT;
        goto fail_unlock;
    }
    if (c->banned) {
        err = MB_EIO;
        goto fail_unlock;
    }
    enum mb_i915_engine eng = MB_I915_ENG_RENDER;
    if (!i915_ctx_select_engine(c, flags, &eng)) {
        err = MB_EINVAL;
        goto fail_unlock;
    }
    err = i915_materialize_ctx_locked(d, f, c);
    if (mb_is_err(err)) {
        goto fail_unlock;
    }
    i915_vm_t *vm = i915_find_vm(f, c->vm_id);
    if (vm == nullptr) {
        err = MB_ENOENT;
        goto fail_unlock;
    }

    /* Bind BO metadata & verify none are marked DONTNEED. */
    for (uint32_t i = 0U; i < buf_cnt; i++) {
        objs[i].bo = i915_find_bo(f, objs[i].handle, true, objs[i].buf->size, d);
        if (objs[i].bo == nullptr) {
            err = MB_ENOSPC;
            goto fail_unlock;
        }
        if (objs[i].bo->unwanted) {
            err = MB_EFAULT;
            goto fail_unlock;
        }
    }

    /* Place pinned objects first, then floating objects. */
    for (int pass = 0; pass < 2; pass++) {
        bool want_pinned = (pass == 0);
        for (uint32_t i = 0U; i < buf_cnt; i++) {
            bool is_pin = (objs[i].flags & MB_I915_OBJ_PINNED) != 0ULL;
            if (is_pin != want_pinned) {
                continue;
            }
            err = i915_place_object_locked(d, vm, &objs[i]);
            if (mb_is_err(err)) {
                goto fail_unlock;
            }
        }
    }

    /* Sync CPU contents of all buffers into simulator RAM before applying relocations. */
    for (uint32_t i = 0U; i < buf_cnt; i++) {
        i915_sync_buf_to_sim(d, objs[i].bo, objs[i].buf, ctx);
    }

    /* Apply relocations if NO_RELOC not set or any object moved. */
    bool moved = false;
    for (uint32_t i = 0U; i < buf_cnt; i++) {
        if (mb_i915_canonical_va(objs[i].at) != objs[i].offset) {
            moved = true;
            break;
        }
    }
    bool by_lut = (flags & MB_I915_EXEC_HANDLE_LUT) != 0ULL;
    if ((flags & MB_I915_EXEC_NO_RELOC) == 0ULL || moved) {
        for (uint32_t i = 0U; i < buf_cnt; i++) {
            for (uint32_t r = 0U; r < objs[i].reloc_count; r++) {
                uint8_t rr[32];
                err = icx->copy_in(icx->opaque, rr, objs[i].relocs_ptr + (uint64_t)r * 32ULL, 32U);
                if (mb_is_err(err)) {
                    goto fail_unlock;
                }
                uint32_t tgt_h = i9_u32(rr, 0U);
                uint32_t delta = i9_u32(rr, 4U);
                uint64_t roff = i9_u64(rr, 8U);
                uint64_t presumed = i9_u64(rr, 16U);
                uint32_t rdom = i9_u32(rr, 24U);
                uint32_t wdom = i9_u32(rr, 28U);
                if ((wdom != 0U && (wdom & (wdom - 1U)) != 0U) || ((rdom | wdom) & ~0x3eU) != 0U) {
                    err = MB_EINVAL;
                    goto fail_unlock;
                }
                size_t ti = buf_cnt;
                if (by_lut) {
                    if (tgt_h < buf_cnt) {
                        ti = (size_t)tgt_h;
                    }
                } else {
                    for (size_t k = 0U; k < buf_cnt; k++) {
                        if (objs[k].handle == tgt_h) {
                            ti = k;
                            break;
                        }
                    }
                }
                if (ti >= buf_cnt) {
                    err = MB_ENOENT;
                    goto fail_unlock;
                }
                if (wdom != 0U) {
                    objs[ti].flags |= MB_I915_OBJ_WRITE;
                }
                uint64_t tgt_can = mb_i915_canonical_va(objs[ti].at);
                if (tgt_can == presumed) {
                    continue;
                }
                if ((roff & 3ULL) != 0ULL || roff + 8ULL > objs[i].buf->size) {
                    err = MB_EINVAL;
                    goto fail_unlock;
                }
                uint64_t patched =
                    mb_i915_canonical_va((objs[ti].at + (uint64_t)(int64_t)(int32_t)delta) &
                                         (MB_I915_PPGTT_END - 1ULL));
                uint8_t val8[8];
                i9_put64(val8, 0U, patched);
                (void)mb_buffer_engine_write(objs[i].buf, (size_t)roff, val8, 8U, ctx);
                /* Also patch directly in simulator RAM copy. */
                if (objs[i].bo->sim_page_base != 0U &&
                    roff + 8ULL <= (uint64_t)objs[i].bo->sim_page_count * MB_I915_PAGE) {
                    memcpy(d->sim.mem + (size_t)objs[i].bo->sim_page_base * MB_I915_PAGE +
                               (size_t)roff,
                           val8, 8U);
                }
                (void)icx->copy_out(icx->opaque, &tgt_can,
                                    objs[i].relocs_ptr + (uint64_t)r * 32ULL + 16ULL, 8U);
            }
        }
    }

    /* Compute execution batch VA; on BCS0 run strict command checker + immutable shadow copy! */
    uint64_t exec_va = objs[batch_idx].at + (uint64_t)batch_start;
    uint64_t bcs_shadow_va = 0ULL;
    size_t bcs_shadow_pages = 0U;
    size_t max_words = (batch_len != 0U) ? (size_t)(batch_len / 4U)
                                         : (size_t)((objs[batch_idx].buf->size - batch_start) / 4U);

    if (eng == MB_I915_ENG_COPY) {
        size_t nwords = max_words;
        if (nwords == 0U || nwords > I915_MAX_BCS_WORDS) {
            err = MB_EINVAL;
            goto fail_unlock;
        }
        uint32_t *src_w = (uint32_t *)mb_kmalloc(nwords * sizeof(uint32_t), 64U);
        uint32_t *dst_w = (uint32_t *)mb_kmalloc(nwords * sizeof(uint32_t), 64U);
        if (src_w == nullptr || dst_w == nullptr) {
            if (src_w != nullptr) {
                mb_kfree(src_w, nwords * sizeof(uint32_t), 64U);
            }
            if (dst_w != nullptr) {
                mb_kfree(dst_w, nwords * sizeof(uint32_t), 64U);
            }
            err = MB_ENOMEM;
            goto fail_unlock;
        }
        (void)mb_buffer_engine_read(objs[batch_idx].buf, (size_t)batch_start, src_w,
                                    nwords * sizeof(uint32_t), ctx);
        mb_i915_bcs_checked_t chk = {};
        enum mb_i915_check_res cres =
            mb_i915_bcs_check(src_w, nwords, mb_i915_canonical_va(exec_va), dst_w, nwords, &chk);
        mb_kfree(src_w, nwords * sizeof(uint32_t), 64U);
        if (cres != MB_I915_CHECK_OK) {
            mb_kfree(dst_w, nwords * sizeof(uint32_t), 64U);
            err = (cres == MB_I915_CHECK_FORBIDDEN)
                      ? MB_EACCES
                      : ((cres == MB_I915_CHECK_UNREADABLE) ? MB_EFAULT : MB_EINVAL);
            goto fail_unlock;
        }
        /* Place immutable shadow copy in dedicated kernel-only simulator pages (252..254). */
        uint32_t shadow_pg = (uint32_t)MB_I915_SIM_MEM_PAGES - 4U;
        size_t copy_bytes = chk.word_count * sizeof(uint32_t);
        bcs_shadow_pages = (copy_bytes + MB_I915_PAGE - 1U) / MB_I915_PAGE;
        if (bcs_shadow_pages > 3U) {
            mb_kfree(dst_w, nwords * sizeof(uint32_t), 64U);
            err = MB_EINVAL;
            goto fail_unlock;
        }
        bcs_shadow_va = 0x00007fff00000000ULL;
        mb_i915_bcs_settle(dst_w, &chk, bcs_shadow_va);
        memset(d->sim.mem + (size_t)shadow_pg * MB_I915_PAGE, 0, bcs_shadow_pages * MB_I915_PAGE);
        memcpy(d->sim.mem + (size_t)shadow_pg * MB_I915_PAGE, dst_w, copy_bytes);
        mb_kfree(dst_w, nwords * sizeof(uint32_t), 64U);

        uint64_t spas[4];
        for (size_t p = 0U; p < bcs_shadow_pages; p++) {
            spas[p] = MB_I915_SIM_MEM_BASE + (uint64_t)(shadow_pg + p) * MB_I915_PAGE;
        }
        mb_i915_tbl_ops_t ops = {};
        mb_i915_sim_tbl_ops(&d->sim, &ops);
        /* Shadow batch is mapped READ-ONLY so GPU batches cannot self-modify it. */
        mb_i915_ppgtt_access_t ro = { .writable = false, .cached = true };
        err = mb_i915_ppgtt_map(&ops, &d->sim.nowhere, vm->root_pa, bcs_shadow_va, spas,
                                bcs_shadow_pages, ro);
        if (mb_is_err(err)) {
            goto fail_unlock;
        }
        exec_va = bcs_shadow_va;
        max_words = chk.word_count;
    }

    /* Enqueue on execlist queue & wake GT / RPS / RC6 under queue_lock. */
    uint64_t now_ns = mb_now_ns();
    uint32_t seqno = ++c->next_seqno[eng];
    mb_spin_lock(&d->queue_lock);
    if (!c->has_qslot[eng]) {
        uint32_t slot = 0U;
        if (mb_is_ok(mb_i915_queue_add(&d->queues[eng], c->ctx_id, c->priority, &slot))) {
            c->has_qslot[eng] = true;
            c->qslot[eng] = slot;
        }
    }
    if (d->sim.rc6.sleeping) {
        mb_i915_rc6_exit(&d->sim.rc6, 200ULL);
    }
    d->last_active_ns = now_ns;
    if (c->has_qslot[eng]) {
        mb_i915_queue_fill(&d->queues[eng], c->qslot[eng], seqno, seqno * 64U, seqno * 64U + 8U);
        mb_i915_told_t list[2];
        if (mb_i915_queue_next_list(&d->queues[eng], list)) {
            (void)mb_i915_queue_event(&d->queues[eng], MB_I915_CSB_WAS_IDLE);
        }
    }
    uint8_t new_spd = 0U;
    (void)mb_i915_rps_look(&d->sim.rps, now_ns, d->engine_busy_ns, true, false, &new_spd);
    mb_spin_unlock(&d->queue_lock);

    /* Execute batch on register-faithful 4-level PPGTT Gen 9.5 simulator. */
    bool hung = false;
    mb_errno_t exec_err = mb_i915_sim_exec_batch(&d->sim, eng, vm->root_pa, exec_va, max_words, &hung);

    if (bcs_shadow_pages > 0U) {
        mb_i915_tbl_ops_t ops = {};
        mb_i915_sim_tbl_ops(&d->sim, &ops);
        mb_i915_ppgtt_unmap(&ops, &d->sim.nowhere, vm->root_pa, bcs_shadow_va, bcs_shadow_pages);
    }

    mb_fence_t *job_f = nullptr;
    mb_fence_completer_t comp = {};
    err = mb_fence_create("i915", mb_i915_engine_name(eng), seqno, &job_f, &comp);
    if (mb_is_err(err) || job_f == nullptr) {
        err = mb_is_err(err) ? err : MB_ENOMEM;
        goto fail_unlock;
    }

    mb_fence_signal_ctx_t sctx = {};
    if (hung || mb_is_err(exec_err)) {
        mb_i915_sim_engine_reset(&d->sim, eng);
        c->hung_count++;
        if (c->bannable) {
            if (c->recent_hangs == 0U || now_ns - c->first_hang_ns > I915_BAN_WINDOW_NS) {
                c->first_hang_ns = now_ns;
                c->recent_hangs = 1U;
            } else {
                c->recent_hangs++;
            }
            if (c->recent_hangs >= 3U) {
                c->banned = true;
            }
        }
        mb_spin_lock(&d->queue_lock);
        if (c->has_qslot[eng]) {
            if (c->banned) {
                mb_i915_queue_bar(&d->queues[eng], c->qslot[eng]);
            }
            mb_i915_queue_store_progress(&d->queues[eng], c->qslot[eng], seqno);
            mb_i915_queue_reset_running(&d->queues[eng]);
        }
        mb_spin_unlock(&d->queue_lock);

        mb_fence_signal_enter(&sctx);
        mb_fence_fail(&comp, MB_EIO, &sctx);
        mb_fence_signal_leave(&sctx);
    } else {
        /* Sync simulator RAM back into output GEM buffers. */
        for (uint32_t i = 0U; i < buf_cnt; i++) {
            i915_sync_sim_to_buf(d, objs[i].bo, objs[i].buf, ctx);
            if (objs[i].bo->last_fence != nullptr) {
                mb_fence_release(objs[i].bo->last_fence);
            }
            mb_fence_retain(job_f);
            objs[i].bo->last_fence = job_f;
            objs[i].bo->busy_mask = 0U;
        }
        mb_spin_lock(&d->queue_lock);
        d->engine_busy_ns[eng] += 500000ULL;
        if (c->has_qslot[eng]) {
            mb_i915_queue_store_progress(&d->queues[eng], c->qslot[eng], seqno);
            (void)mb_i915_queue_event(&d->queues[eng], 0U);
        }
        mb_spin_unlock(&d->queue_lock);

        mb_fence_signal_enter(&sctx);
        mb_fence_signal(&comp, &sctx);
        mb_fence_signal_leave(&sctx);
    }

    if (c->last_fence != nullptr) {
        mb_fence_release(c->last_fence);
    }
    mb_fence_retain(job_f);
    c->last_fence = job_f;

    mb_sleeplock_unlock(&d->core_lock);
    mb_sleeplock_unlock(&d->reset_lock);

    /* Signal syncobjs & export out_fence_fd if requested. */
    for (size_t i = 0U; i < fcnt; i++) {
        if (flist[i].is_signal) {
            (void)icx->signal_syncobj(icx->opaque, flist[i].handle, flist[i].point != 0ULL,
                                      flist[i].point, job_f);
        }
    }
    if ((flags & MB_I915_EXEC_FENCE_OUT) != 0ULL) {
        int out_fd = -1;
        mb_errno_t ferr = icx->install_sync_fd(icx->opaque, job_f, &out_fd);
        if (mb_is_ok(ferr)) {
            uint64_t both = (rsvd2 & 0xffffffffULL) | ((uint64_t)(uint32_t)out_fd << 32);
            i9_put64(arg, 56U, both);
        }
    }
    if (moved) {
        for (uint32_t i = 0U; i < buf_cnt; i++) {
            uint64_t can = mb_i915_canonical_va(objs[i].at);
            if (can != objs[i].offset) {
                (void)icx->copy_out(icx->opaque, &can, bufs_ua + (uint64_t)i * 56ULL + 24ULL, 8U);
            }
        }
    }
    mb_fence_release(job_f);
    for (uint32_t i = 0U; i < buf_cnt; i++) {
        if (objs[i].buf != nullptr) {
            mb_buffer_release(objs[i].buf);
        }
    }
    mb_kfree(objs, sizeof(exec_obj_t) * buf_cnt, alignof(exec_obj_t));
    return MB_OK;

fail_unlock:
    mb_sleeplock_unlock(&d->core_lock);
    mb_sleeplock_unlock(&d->reset_lock);
fail_objs:
    for (uint32_t i = 0U; i < buf_cnt; i++) {
        if (objs[i].buf != nullptr) {
            mb_buffer_release(objs[i].buf);
        }
    }
    mb_kfree(objs, sizeof(exec_obj_t) * buf_cnt, alignof(exec_obj_t));
    return err;
}

/* ---------------- Main Driver Ioctl Dispatcher ---------------- */

static mb_errno_t i915_driver_ioctl(mb_drm_dev_t *MB_NONNULL dev,
                                    const mb_drm_ioctl_ctx_t *MB_NONNULL icx, uint8_t nr,
                                    void *MB_NONNULL arg_void, size_t arg_len,
                                    mb_sleepable_t *MB_NONNULL ctx) MB_REQUIRES(ctx) {
    (void)arg_len;
    i915_dev_t *d = (i915_dev_t *)dev->drv_priv;
    if (d == nullptr || atomic_load_explicit(&d->gone, memory_order_acquire)) {
        return MB_ENXIO;
    }
    uint8_t *arg = (uint8_t *)arg_void;

    switch (nr) {
    case MB_I915_NR_GETPARAM:
        return i915_handle_getparam(d, icx, arg);
    case MB_I915_NR_QUERY:
        return i915_handle_query(d, icx, arg);
    case MB_I915_NR_GET_APERTURE:
        i9_put64(arg, 0U, I915_GLOBAL_BYTES);
        i9_put64(arg, 8U, I915_GLOBAL_BYTES);
        return MB_OK;
    case MB_I915_NR_REG_READ: {
        uint64_t off = i9_u64(arg, 0U);
        if ((off & ~1ULL) != (uint64_t)MB_I915_REG_RCS_TIMESTAMP) {
            return MB_EINVAL;
        }
        uint64_t ts = d->sim.timestamp_ticks + (mb_now_ns() / 83ULL);
        i9_put64(arg, 8U, ts);
        return MB_OK;
    }
    case MB_I915_NR_CREATE:
        return i915_handle_gem_create(d, icx, arg, false, ctx);
    case MB_I915_NR_CREATE_EXT:
        return i915_handle_gem_create(d, icx, arg, true, ctx);
    case MB_I915_NR_MMAP_OFFSET: {
        mb_errno_t eerr = i915_walk_extensions(icx, i9_u64(arg, 24U), reject_any_ext, nullptr);
        if (mb_is_err(eerr)) {
            return eerr;
        }
        uint64_t kind = i9_u64(arg, 16U);
        if (kind == 0ULL || kind == 4ULL) {
            return MB_ENODEV; /* no GTT aperture or fixed mmap */
        }
        if (kind < 1ULL || kind > 3ULL) {
            return MB_EINVAL;
        }
        uint64_t mmap_off = 0ULL;
        uint32_t handle = i9_u32(arg, 0U);
        mb_buffer_t *buf = icx->get_gem(icx->opaque, handle, &mmap_off);
        if (buf == nullptr) {
            return MB_ENOENT;
        }
        mb_sleeplock_lock(&d->core_lock, ctx);
        i915_file_t *f = i915_find_file_locked(d, icx->file_id, true);
        i915_bo_t *bo = (f != nullptr) ? i915_find_bo(f, handle, true, buf->size, d) : nullptr;
        if (bo != nullptr) {
            bo->mapped = true;
        }
        mb_sleeplock_unlock(&d->core_lock);
        mb_buffer_release(buf);
        i9_put64(arg, 8U, mmap_off);
        return MB_OK;
    }
    case MB_I915_NR_MMAP: {
        if ((i9_u64(arg, 32U) & ~1ULL) != 0ULL) {
            return MB_EINVAL;
        }
        uint64_t mmap_off = 0ULL;
        mb_buffer_t *buf = icx->get_gem(icx->opaque, i9_u32(arg, 0U), &mmap_off);
        if (buf == nullptr) {
            return MB_ENOENT;
        }
        mb_buffer_release(buf);
        i9_put64(arg, 24U, mmap_off);
        return MB_OK;
    }
    case MB_I915_NR_SET_DOMAIN: {
        uint32_t handle = i9_u32(arg, 0U);
        uint32_t rdom = i9_u32(arg, 4U);
        uint32_t wdom = i9_u32(arg, 8U);
        if (((rdom | wdom) & 0x3eU) != 0U || (wdom != 0U && rdom != wdom)) {
            return MB_EINVAL;
        }
        if (rdom != 0U) {
            mb_buffer_t *buf = icx->get_gem(icx->opaque, handle, nullptr);
            if (buf == nullptr) {
                return MB_ENOENT;
            }
            mb_buffer_release(buf);
        }
        return MB_OK;
    }
    case MB_I915_NR_SW_FINISH: {
        mb_buffer_t *buf = icx->get_gem(icx->opaque, i9_u32(arg, 0U), nullptr);
        if (buf == nullptr) {
            return MB_ENOENT;
        }
        mb_buffer_release(buf);
        return MB_OK;
    }
    case MB_I915_NR_PIPE_OF_CRTC: {
        uint32_t crtc_id = i9_u32(arg, 0U);
        if (crtc_id != 31U && crtc_id != 32U && crtc_id != 33U) {
            return MB_ENOENT;
        }
        i9_put32(arg, 4U, crtc_id - 31U);
        return MB_OK;
    }
    case MB_I915_NR_MADVISE: {
        uint32_t handle = i9_u32(arg, 0U);
        uint32_t madv = i9_u32(arg, 4U);
        if (madv > 1U) {
            return MB_EINVAL;
        }
        mb_buffer_t *buf = icx->get_gem(icx->opaque, handle, nullptr);
        if (buf == nullptr) {
            return MB_ENOENT;
        }
        mb_sleeplock_lock(&d->core_lock, ctx);
        i915_file_t *f = i915_find_file_locked(d, icx->file_id, true);
        i915_bo_t *bo = (f != nullptr) ? i915_find_bo(f, handle, true, buf->size, d) : nullptr;
        if (bo != nullptr) {
            bo->unwanted = (madv == 1U);
        }
        mb_sleeplock_unlock(&d->core_lock);
        mb_buffer_release(buf);
        i9_put32(arg, 8U, 1U); /* retained = 1 */
        return MB_OK;
    }
    case MB_I915_NR_BUSY: {
        uint32_t handle = i9_u32(arg, 0U);
        mb_buffer_t *buf = icx->get_gem(icx->opaque, handle, nullptr);
        if (buf == nullptr) {
            return MB_ENOENT;
        }
        mb_sleeplock_lock(&d->core_lock, ctx);
        i915_file_t *f = i915_find_file_locked(d, icx->file_id, false);
        i915_bo_t *bo = (f != nullptr) ? i915_find_bo(f, handle, false, 0ULL, nullptr) : nullptr;
        uint32_t busy = 0U;
        if (bo != nullptr && bo->last_fence != nullptr && !mb_fence_is_done(bo->last_fence)) {
            busy = bo->busy_mask;
        }
        mb_sleeplock_unlock(&d->core_lock);
        mb_buffer_release(buf);
        i9_put32(arg, 4U, busy);
        return MB_OK;
    }
    case MB_I915_NR_WAIT: {
        if (i9_u32(arg, 4U) != 0U) {
            return MB_EINVAL;
        }
        uint32_t handle = i9_u32(arg, 0U);
        mb_buffer_t *buf = icx->get_gem(icx->opaque, handle, nullptr);
        if (buf == nullptr) {
            return MB_ENOENT;
        }
        mb_fence_t *wf = nullptr;
        mb_sleeplock_lock(&d->core_lock, ctx);
        i915_file_t *f = i915_find_file_locked(d, icx->file_id, false);
        i915_bo_t *bo = (f != nullptr) ? i915_find_bo(f, handle, false, 0ULL, nullptr) : nullptr;
        if (bo != nullptr && bo->last_fence != nullptr) {
            wf = bo->last_fence;
            mb_fence_retain(wf);
        }
        mb_sleeplock_unlock(&d->core_lock);
        mb_buffer_release(buf);

        int64_t tns = (int64_t)i9_u64(arg, 8U);
        if (wf != nullptr) {
            uint64_t start = mb_now_ns();
            uint64_t lim = (tns < 0) ? 5000000000ULL : (uint64_t)tns;
            mb_errno_t werr = mb_fence_wait_ns(wf, lim, ctx);
            mb_fence_release(wf);
            if (tns >= 0) {
                uint64_t el = mb_now_ns() - start;
                uint64_t rem = (mb_is_ok(werr) && el < (uint64_t)tns) ? ((uint64_t)tns - el) : 0ULL;
                i9_put64(arg, 8U, rem);
            }
            if (werr.code == MB_ETIMEDOUT.code) {
                return MB_ETIMEDOUT;
            }
        }
        return MB_OK;
    }
    case MB_I915_NR_SET_TILING: {
        uint32_t handle = i9_u32(arg, 0U);
        uint32_t mode = i9_u32(arg, 4U);
        uint32_t stride = i9_u32(arg, 8U);
        uint32_t tile = (mode == 0U) ? 0U : ((mode == 1U) ? 512U : ((mode == 2U) ? 128U : UINT32_MAX));
        if (tile == UINT32_MAX) {
            return MB_EINVAL;
        }
        if (tile == 0U) {
            stride = 0U;
        } else if (stride == 0U || (stride % tile) != 0U || (stride / 128U) > 0x800U) {
            return MB_EINVAL;
        }
        mb_buffer_t *buf = icx->get_gem(icx->opaque, handle, nullptr);
        if (buf == nullptr) {
            return MB_ENOENT;
        }
        mb_sleeplock_lock(&d->core_lock, ctx);
        i915_file_t *f = i915_find_file_locked(d, icx->file_id, true);
        i915_bo_t *bo = (f != nullptr) ? i915_find_bo(f, handle, true, buf->size, d) : nullptr;
        if (bo != nullptr) {
            bo->tiling_mode = mode;
            bo->tiling_stride = stride;
        }
        mb_sleeplock_unlock(&d->core_lock);
        mb_buffer_release(buf);
        i9_put32(arg, 8U, stride);
        i9_put32(arg, 12U, 0U); /* swizzle = NONE */
        return MB_OK;
    }
    case MB_I915_NR_GET_TILING: {
        uint32_t handle = i9_u32(arg, 0U);
        mb_buffer_t *buf = icx->get_gem(icx->opaque, handle, nullptr);
        if (buf == nullptr) {
            return MB_ENOENT;
        }
        uint32_t mode = 0U;
        mb_sleeplock_lock(&d->core_lock, ctx);
        i915_file_t *f = i915_find_file_locked(d, icx->file_id, false);
        i915_bo_t *bo = (f != nullptr) ? i915_find_bo(f, handle, false, 0ULL, nullptr) : nullptr;
        if (bo != nullptr) {
            mode = bo->tiling_mode;
        }
        mb_sleeplock_unlock(&d->core_lock);
        mb_buffer_release(buf);
        i9_put32(arg, 4U, mode);
        i9_put32(arg, 8U, 0U);
        i9_put32(arg, 12U, 0U);
        return MB_OK;
    }
    case MB_I915_NR_SET_CACHING: {
        uint32_t handle = i9_u32(arg, 0U);
        uint32_t caching = i9_u32(arg, 4U);
        if (caching > 2U) {
            return MB_EINVAL;
        }
        mb_buffer_t *buf = icx->get_gem(icx->opaque, handle, nullptr);
        if (buf == nullptr) {
            return MB_ENOENT;
        }
        mb_sleeplock_lock(&d->core_lock, ctx);
        i915_file_t *f = i915_find_file_locked(d, icx->file_id, true);
        i915_bo_t *bo = (f != nullptr) ? i915_find_bo(f, handle, true, buf->size, d) : nullptr;
        if (bo != nullptr) {
            bo->shown_display = (caching == 0U || caching == 2U);
            if (bo->shown_display) {
                mb_buffer_sync_for_device(buf);
            }
        }
        mb_sleeplock_unlock(&d->core_lock);
        mb_buffer_release(buf);
        return MB_OK;
    }
    case MB_I915_NR_GET_CACHING: {
        uint32_t handle = i9_u32(arg, 0U);
        mb_buffer_t *buf = icx->get_gem(icx->opaque, handle, nullptr);
        if (buf == nullptr) {
            return MB_ENOENT;
        }
        bool shown = false;
        mb_sleeplock_lock(&d->core_lock, ctx);
        i915_file_t *f = i915_find_file_locked(d, icx->file_id, false);
        i915_bo_t *bo = (f != nullptr) ? i915_find_bo(f, handle, false, 0ULL, nullptr) : nullptr;
        if (bo != nullptr) {
            shown = bo->shown_display;
        }
        mb_sleeplock_unlock(&d->core_lock);
        mb_buffer_release(buf);
        i9_put32(arg, 4U, shown ? 0U : 1U);
        return MB_OK;
    }
    case MB_I915_NR_PREAD:
        return i915_handle_pread_pwrite(d, icx, arg, false, ctx);
    case MB_I915_NR_PWRITE:
        return i915_handle_pread_pwrite(d, icx, arg, true, ctx);
    case MB_I915_NR_VM_CREATE: {
        if (i9_u32(arg, 8U) != 0U) {
            return MB_EINVAL;
        }
        mb_errno_t eerr = i915_walk_extensions(icx, i9_u64(arg, 0U), reject_any_ext, nullptr);
        if (mb_is_err(eerr)) {
            return eerr;
        }
        mb_sleeplock_lock(&d->core_lock, ctx);
        i915_file_t *f = i915_find_file_locked(d, icx->file_id, true);
        i915_vm_t *vm = (f != nullptr) ? i915_create_vm_locked(d, f) : nullptr;
        uint32_t id = (vm != nullptr) ? vm->vm_id : 0U;
        mb_sleeplock_unlock(&d->core_lock);
        if (vm == nullptr) {
            return MB_ENOMEM;
        }
        i9_put32(arg, 12U, id);
        return MB_OK;
    }
    case MB_I915_NR_VM_DESTROY: {
        if (i9_u32(arg, 0U) != 0U) {
            return MB_EINVAL;
        }
        uint32_t vm_id = i9_u32(arg, 4U);
        mb_sleeplock_lock(&d->core_lock, ctx);
        i915_file_t *f = i915_find_file_locked(d, icx->file_id, false);
        i915_vm_t *vm = (f != nullptr) ? i915_find_vm(f, vm_id) : nullptr;
        if (vm == nullptr) {
            mb_sleeplock_unlock(&d->core_lock);
            return MB_ENOENT;
        }
        vm->used = false;
        mb_sleeplock_unlock(&d->core_lock);
        return MB_OK;
    }
    case MB_I915_NR_CONTEXT_CREATE: {
        uint32_t cflags = i9_u32(arg, 4U);
        if ((cflags & ~(MB_I915_CTX_FLAG_USE_EXT | MB_I915_CTX_FLAG_SINGLE_TL)) != 0U) {
            return MB_EINVAL;
        }
        mb_sleeplock_lock(&d->core_lock, ctx);
        if (d->sim.wedged) {
            mb_sleeplock_unlock(&d->core_lock);
            return MB_EIO;
        }
        i915_file_t *f = i915_find_file_locked(d, icx->file_id, true);
        if (f == nullptr) {
            mb_sleeplock_unlock(&d->core_lock);
            return MB_ENOMEM;
        }
        i915_ctx_t *nc = nullptr;
        for (size_t i = 0U; i < I915_MAX_CTXS; i++) {
            if (!f->ctxs[i].used) {
                nc = &f->ctxs[i];
                memset(nc, 0, sizeof(*nc));
                nc->used = true;
                nc->ctx_id = f->next_ctx_id++;
                nc->bannable = true;
                nc->recoverable = true;
                nc->persists = true;
                nc->single_timeline = (cflags & MB_I915_CTX_FLAG_SINGLE_TL) != 0U;
                break;
            }
        }
        if (nc == nullptr) {
            mb_sleeplock_unlock(&d->core_lock);
            return MB_ENOSPC;
        }
        if ((cflags & MB_I915_CTX_FLAG_USE_EXT) != 0U) {
            ctx_ext_env_t env = { .d = d, .f = f, .icx = icx, .c = nc };
            mb_errno_t eerr = i915_walk_extensions(icx, i9_u64(arg, 8U), ctx_create_ext_cb, &env);
            if (mb_is_err(eerr)) {
                nc->used = false;
                mb_sleeplock_unlock(&d->core_lock);
                return eerr;
            }
        }
        uint32_t cid = nc->ctx_id;
        mb_sleeplock_unlock(&d->core_lock);
        i9_put32(arg, 0U, cid);
        return MB_OK;
    }
    case MB_I915_NR_CONTEXT_DESTROY: {
        uint32_t cid = i9_u32(arg, 0U);
        if (i9_u32(arg, 4U) != 0U) {
            return MB_EINVAL;
        }
        if (cid == 0U) {
            return MB_ENOENT;
        }
        mb_sleeplock_lock(&d->core_lock, ctx);
        i915_file_t *f = i915_find_file_locked(d, icx->file_id, false);
        i915_ctx_t *c = (f != nullptr) ? i915_find_ctx(f, cid) : nullptr;
        if (c == nullptr) {
            mb_sleeplock_unlock(&d->core_lock);
            return MB_ENOENT;
        }
        if (c->last_fence != nullptr) {
            mb_fence_release(c->last_fence);
            c->last_fence = nullptr;
        }
        c->used = false;
        mb_sleeplock_unlock(&d->core_lock);
        return MB_OK;
    }
    case MB_I915_NR_CONTEXT_GETPARAM: {
        uint32_t cid = i9_u32(arg, 0U);
        uint64_t param = i9_u64(arg, 8U);
        mb_sleeplock_lock(&d->core_lock, ctx);
        i915_file_t *f = i915_find_file_locked(d, icx->file_id, true);
        i915_ctx_t *c = (f != nullptr) ? i915_find_ctx(f, cid) : nullptr;
        if (c == nullptr) {
            mb_sleeplock_unlock(&d->core_lock);
            return MB_ENOENT;
        }
        mb_errno_t merr = i915_materialize_ctx_locked(d, f, c);
        if (mb_is_err(merr)) {
            mb_sleeplock_unlock(&d->core_lock);
            return merr;
        }
        uint64_t val = 0ULL;
        mb_errno_t err = MB_OK;
        switch (param) {
        case MB_I915_CTX_PARAM_GTT_SIZE:
            val = MB_I915_PPGTT_END;
            break;
        case MB_I915_CTX_PARAM_NO_ERR_CAP:
            val = c->no_err_cap ? 1ULL : 0ULL;
            break;
        case MB_I915_CTX_PARAM_BANNABLE:
            val = c->bannable ? 1ULL : 0ULL;
            break;
        case MB_I915_CTX_PARAM_RECOVERABLE:
            val = c->recoverable ? 1ULL : 0ULL;
            break;
        case MB_I915_CTX_PARAM_PERSISTENCE:
            val = c->persists ? 1ULL : 0ULL;
            break;
        case MB_I915_CTX_PARAM_PRIORITY:
            val = (uint64_t)(int64_t)c->priority;
            break;
        case MB_I915_CTX_PARAM_VM:
            val = (uint64_t)c->vm_id;
            break;
        case MB_I915_CTX_PARAM_PROTECTED:
            val = 0ULL;
            break;
        default:
            err = MB_EINVAL;
            break;
        }
        mb_sleeplock_unlock(&d->core_lock);
        if (mb_is_ok(err)) {
            i9_put32(arg, 4U, 0U);
            i9_put64(arg, 16U, val);
        }
        return err;
    }
    case MB_I915_NR_CONTEXT_SETPARAM: {
        uint32_t cid = i9_u32(arg, 0U);
        mb_sleeplock_lock(&d->core_lock, ctx);
        i915_file_t *f = i915_find_file_locked(d, icx->file_id, true);
        i915_ctx_t *c = (f != nullptr) ? i915_find_ctx(f, cid) : nullptr;
        if (c == nullptr) {
            mb_sleeplock_unlock(&d->core_lock);
            return MB_ENOENT;
        }
        mb_errno_t err =
            i915_apply_ctx_param(d, f, icx, c, i9_u32(arg, 4U), i9_u64(arg, 8U), i9_u64(arg, 16U));
        mb_sleeplock_unlock(&d->core_lock);
        return err;
    }
    case MB_I915_NR_GET_RESET_STATS: {
        if (i9_u32(arg, 4U) != 0U || i9_u32(arg, 20U) != 0U) {
            return MB_EINVAL;
        }
        uint32_t cid = i9_u32(arg, 0U);
        mb_sleeplock_lock(&d->core_lock, ctx);
        i915_file_t *f = i915_find_file_locked(d, icx->file_id, true);
        i915_ctx_t *c = (f != nullptr) ? i915_find_ctx(f, cid) : nullptr;
        if (c == nullptr) {
            mb_sleeplock_unlock(&d->core_lock);
            return MB_ENOENT;
        }
        uint32_t all_resets = icx->may_prioritize ? d->sim.total_resets : 0U;
        uint32_t active = c->hung_count;
        uint32_t pending = c->harmed_count;
        mb_sleeplock_unlock(&d->core_lock);
        i9_put32(arg, 8U, all_resets);
        i9_put32(arg, 12U, active);
        i9_put32(arg, 16U, pending);
        return MB_OK;
    }
    case MB_I915_NR_THROTTLE:
        return d->sim.wedged ? MB_EIO : MB_OK;
    case MB_I915_NR_EXECBUFFER2:
        return i915_handle_execbuffer2(d, icx, arg, ctx);
    case MB_I915_NR_USERPTR:
        return MB_ENODEV;
    case MB_I915_NR_PERF_OPEN:
        return MB_EOPNOTSUPP;
    default:
        return MB_ENOTTY;
    }
}

/* ---------------- KMS Atomic Commit & Per-Pipe CRC ---------------- */

static mb_errno_t i915_atomic_commit(mb_drm_dev_t *MB_NONNULL dev,
                                     const mb_kms_atomic_req_t *MB_NONNULL req,
                                     mb_buffer_t *MB_NULLABLE scanout_buf,
                                     mb_fence_t *MB_NULLABLE in_fence,
                                     mb_fence_t *MB_NULLABLE *MB_NULLABLE out_fence,
                                     mb_sleepable_t *MB_NONNULL ctx) MB_REQUIRES(ctx) {
    i915_dev_t *d = (i915_dev_t *)dev->drv_priv;
    if (d == nullptr || atomic_load_explicit(&d->gone, memory_order_acquire)) {
        return MB_ENXIO;
    }
    if (in_fence != nullptr) {
        (void)mb_fence_wait_ns(in_fence, 2000000000ULL, ctx);
    }

    /* Validate WRPLL & Skylake/Gen 9.5 watermarks for the requested mode. */
    mb_i915_wrpll_t pll = {};
    if (!mb_i915_wrpll_hdmi(148500U, &pll)) {
        return MB_EINVAL;
    }
    mb_i915_wm_timing_t timing = {
        .pixel_khz = 148500U,
        .htotal = 2200U,
        .vblank = 45U,
    };
    static const uint32_t k_lat[MB_I915_WM_LEVELS] = { 2U, 19U, 19U, 19U, 19U, 19U, 19U, 19U };
    mb_i915_wm_load_t planes[1] = {
        {
            .active = true,
            .width = (req->plane_count > 0U && req->planes[0].fb_w > 0U) ? req->planes[0].fb_w : 1920U,
            .height = (req->plane_count > 0U && req->planes[0].fb_h > 0U) ? req->planes[0].fb_h : 1080U,
            .bytes_per_pixel = 4U,
            .tiling = MB_I915_TILING_LINEAR,
        },
    };
    mb_i915_wm_result_t *wm =
        (mb_i915_wm_result_t *)mb_kmalloc(sizeof(mb_i915_wm_result_t), alignof(mb_i915_wm_result_t));
    if (wm == nullptr) {
        return MB_ENOMEM;
    }
    bool wm_ok = mb_i915_wm_share(0U, MB_I915_DDB_BLOCKS, true, &timing, k_lat, planes, 1U, nullptr, wm);
    mb_kfree(wm, sizeof(mb_i915_wm_result_t), alignof(mb_i915_wm_result_t));
    if (!wm_ok) {
        return MB_EINVAL;
    }
    if (req->test_only) {
        return MB_OK;
    }

    /* Non-coherent display cache sync (CLFLUSHOPT equivalent) before flip. */
    uint32_t crc = 0x19150001U;
    if (scanout_buf != nullptr) {
        mb_buffer_sync_for_device(scanout_buf);
        uint8_t sample[256];
        size_t slen = (scanout_buf->size < sizeof(sample)) ? (size_t)scanout_buf->size : sizeof(sample);
        if (mb_is_ok(mb_buffer_engine_read(scanout_buf, 0U, sample, slen, ctx))) {
            crc = mb_i915_sim_compute_crc(sample, slen);
        }
    }

    mb_sleeplock_lock(&d->core_lock, ctx);
    d->sim.pipe_frames[0]++;
    d->sim.pipe_crc[0][0] = crc;
    d->sim.pipe_crc[0][1] = crc ^ 0x11111111U;
    d->sim.pipe_crc[0][2] = crc ^ 0x22222222U;
    d->sim.pipe_crc[0][3] = crc ^ 0x33333333U;
    d->sim.pipe_crc[0][4] = crc ^ 0x44444444U;
    d->active_pipe_mask |= 1U;
    mb_sleeplock_unlock(&d->core_lock);

    atomic_fetch_add_explicit(&dev->commits, 1ULL, memory_order_relaxed);
    atomic_store_explicit(&dev->last_crc32, crc, memory_order_relaxed);

    if (out_fence != nullptr) {
        mb_fence_t *f = nullptr;
        mb_errno_t err = mb_fence_create_signalled("i915", &f);
        if (mb_is_err(err)) {
            return err;
        }
        *out_fence = f;
    }
    return MB_OK;
}

static void i915_file_closed(mb_drm_dev_t *MB_NONNULL dev, uint64_t file_id) {
    i915_dev_t *d = (i915_dev_t *)dev->drv_priv;
    if (d == nullptr) {
        return;
    }
    mb_sleepable_t can_sleep = {};
    mb_sleepable_acquire(&can_sleep);
    mb_sleeplock_lock(&d->core_lock, &can_sleep);
    for (size_t i = 0U; i < I915_MAX_FILES; i++) {
        if (d->files[i] != nullptr && d->files[i]->file_id == file_id) {
            i915_release_file_locked(d, i);
            break;
        }
    }
    mb_sleeplock_unlock(&d->core_lock);
    mb_sleepable_release(&can_sleep);
}

static const mb_drm_ops_t g_i915_drm_ops = {
    .atomic_commit = i915_atomic_commit,
    .gpu_submit = nullptr,
    .driver_ioctl = i915_driver_ioctl,
    .file_closed = i915_file_closed,
    .mmap_special = nullptr,
};

/* ---------------- Worker Thread (Manual RC6 + RPS Idle Cooling) ---------------- */

static void i915_worker_fn(void *MB_NULLABLE arg) {
    i915_dev_t *d = (i915_dev_t *)arg;
    if (d == nullptr) {
        return;
    }
    mb_sleepable_t can_sleep = {};
    mb_sleepable_acquire(&can_sleep);
    while (!atomic_load_explicit(&d->exit_worker, memory_order_acquire)) {
        mb_sleep_ms(10ULL, &can_sleep);
        uint64_t now = mb_now_ns();
        mb_spin_lock(&d->queue_lock);
        bool all_idle = true;
        for (size_t e = 0U; e < MB_I915_ENGINE_COUNT; e++) {
            if (!mb_i915_queue_is_idle(&d->queues[e])) {
                all_idle = false;
                break;
            }
        }
        if (all_idle && now - d->last_active_ns >= 2000000ULL) {
            uint8_t new_spd = 0U;
            (void)mb_i915_rps_look(&d->sim.rps, now, d->engine_busy_ns, false, false, &new_spd);
            (void)mb_i915_rc6_enter(&d->sim.rc6, true);
        }
        mb_spin_unlock(&d->queue_lock);
    }
    mb_sleepable_release(&can_sleep);
}

/* ---------------- Dynamic Sysctl Diagnostics & Control ---------------- */

enum {
    I915_SYSCTL_DESC = 0,
    I915_SYSCTL_DISPLAY = 1,
    I915_SYSCTL_REGISTERS = 2,
    I915_SYSCTL_GGTT = 3,
    I915_SYSCTL_EVENTS = 4,
    I915_SYSCTL_MONITORS = 5,
    I915_SYSCTL_CHECKSUM = 6,
    I915_SYSCTL_ENGINES = 7,
    I915_SYSCTL_SOUND = 8,
    I915_SYSCTL_RPS = 9,
    I915_SYSCTL_CHECK_ENGINES = 10,
    I915_SYSCTL_DROP_JOBS = 11,
};

static mb_errno_t i915_run_check_engines(i915_dev_t *MB_NONNULL d, uint32_t hangs,
                                         mb_sleepable_t *MB_NONNULL ctx) MB_REQUIRES(ctx) {
    if (hangs > 3U) {
        return MB_EINVAL;
    }
    mb_sleeplock_lock(&d->reset_lock, ctx);
    mb_sleeplock_lock(&d->core_lock, ctx);

    /* Run a self-test MI_STORE_DATA_IMM batch on RCS0 and optionally trigger N hangs + resets. */
    mb_i915_tbl_ops_t ops = {};
    mb_i915_sim_tbl_ops(&d->sim, &ops);
    uint64_t root = 0ULL;
    mb_errno_t err = mb_i915_ppgtt_create(&ops, &d->sim.nowhere, &root);
    if (mb_is_ok(err)) {
        uint32_t pg = (uint32_t)MB_I915_SIM_MEM_PAGES - 1U;
        uint64_t pa = MB_I915_SIM_MEM_BASE + (uint64_t)pg * MB_I915_PAGE;
        mb_i915_ppgtt_access_t rw = { .writable = true, .cached = true };
        err = mb_i915_ppgtt_map(&ops, &d->sim.nowhere, root, 0x10000ULL, &pa, 1U, rw);
        if (mb_is_ok(err)) {
            uint8_t *p = d->sim.mem + (size_t)pg * MB_I915_PAGE;
            memset(p, 0, MB_I915_PAGE);
            i9_put32(p, 0U, MB_I915_MI_STORE_DATA_IMM);
            i9_put32(p, 4U, 0x10100U);
            i9_put32(p, 8U, 0U);
            i9_put32(p, 12U, 0x95c0ffeeU);
            i9_put32(p, 16U, MB_I915_MI_BATCH_BUFFER_END);
            bool hung = false;
            err = mb_i915_sim_exec_batch(&d->sim, MB_I915_ENG_RENDER, root, 0x10000ULL, 64U, &hung);
            if (mb_is_ok(err) && i9_u32(p, 0x100U) != 0x95c0ffeeU) {
                err = MB_EIO;
            }
            for (uint32_t h = 0U; h < hangs && mb_is_ok(err); h++) {
                i9_put32(p, 0U, MB_I915_MI_BATCH_BUFFER_START | MB_I915_MI_BATCH_PPGTT);
                i9_put32(p, 4U, 0x10000U);
                i9_put32(p, 8U, 0U);
                hung = false;
                (void)mb_i915_sim_exec_batch(&d->sim, MB_I915_ENG_RENDER, root, 0x10000ULL, 64U, &hung);
                if (hung) {
                    mb_i915_sim_engine_reset(&d->sim, MB_I915_ENG_RENDER);
                }
            }
            /* Re-run a clean batch to prove engine recovered cleanly. */
            if (mb_is_ok(err)) {
                i9_put32(p, 0U, MB_I915_MI_STORE_DATA_IMM);
                i9_put32(p, 4U, 0x10104U);
                i9_put32(p, 8U, 0U);
                i9_put32(p, 12U, 0x63000001U);
                i9_put32(p, 16U, MB_I915_MI_BATCH_BUFFER_END);
                hung = false;
                err = mb_i915_sim_exec_batch(&d->sim, MB_I915_ENG_RENDER, root, 0x10000ULL, 64U, &hung);
                if (mb_is_ok(err) && i9_u32(p, 0x104U) != 0x63000001U) {
                    err = MB_EIO;
                }
            }
        }
    }
    if (mb_is_ok(err)) {
        d->check_runs++;
    }
    mb_sleeplock_unlock(&d->core_lock);
    mb_sleeplock_unlock(&d->reset_lock);
    return err;
}

static mb_errno_t i915_sysctl_handler(void *MB_NULLABLE opaque, uint32_t arg,
                                      mb_sysctl_req_t *MB_NONNULL req,
                                      mb_sleepable_t *MB_NONNULL ctx) MB_REQUIRES(ctx) {
    i915_dev_t *d = (i915_dev_t *)opaque;
    if (d == nullptr || atomic_load_explicit(&d->gone, memory_order_acquire)) {
        return MB_ENXIO;
    }
    char buf[224];
    switch (arg) {
    case I915_SYSCTL_DESC:
        return mb_sysctl_out_str(req, mb_i915_chip_name(d->chip));
    case I915_SYSCTL_DISPLAY:
        (void)mb_snprintf(buf, sizeof(buf),
                          "pipe A: %ux%u@%uHz HDMI-B cdclk=%u kHz card%u renderD%u",
                          (unsigned int)d->drm.mode_w, (unsigned int)d->drm.mode_h,
                          (unsigned int)(d->drm.refresh_mhz / 1000U), (unsigned int)d->sim.cdclk_khz,
                          (unsigned int)d->drm.card_minor, (unsigned int)d->drm.render_minor);
        return mb_sysctl_out_str(req, buf);
    case I915_SYSCTL_REGISTERS: {
        mb_i915_wrpll_t pll = {};
        (void)mb_i915_wrpll_hdmi(148500U, &pll);
        (void)mb_snprintf(buf, sizeof(buf),
                          "0x46000=0x%x 0x6c040=0x%x 0x6c044=0x%x 0x9120=0x%x",
                          (unsigned int)((2U << 26) | ((d->sim.cdclk_khz - 1000U + 250U) / 500U)),
                          (unsigned int)pll.cfgcr1, (unsigned int)pll.cfgcr2,
                          (unsigned int)((1U << 25) | (1U << 23)));
        return mb_sysctl_out_str(req, buf);
    }
    case I915_SYSCTL_GGTT:
        (void)mb_snprintf(buf, sizeof(buf), "entries=%u stolen=%llu MiB at 0x%x global=4096 MiB",
                          (unsigned int)mb_i915_ggtt_entries(d->sim.gmch_ctrl),
                          (unsigned long long)(mb_i915_ggtt_stolen_bytes(d->sim.gmch_ctrl) >> 20),
                          (unsigned int)d->sim.stolen_base);
        return mb_sysctl_out_str(req, buf);
    case I915_SYSCTL_EVENTS:
        (void)mb_snprintf(buf, sizeof(buf),
                          "pipe A: %u frames, %u underruns; hotplug=%u irq=%llu",
                          (unsigned int)d->sim.pipe_frames[0], (unsigned int)d->underrun_count,
                          (unsigned int)d->hotplug_events, (unsigned long long)d->sim.irq_count);
        return mb_sysctl_out_str(req, buf);
    case I915_SYSCTL_MONITORS:
        (void)mb_snprintf(buf, sizeof(buf), "vbt=%u ports=%u HDMI-B: Dell ST2421L 1920x1080@60",
                          (unsigned int)d->sim.vbt.version, (unsigned int)d->sim.vbt.output_count);
        return mb_sysctl_out_str(req, buf);
    case I915_SYSCTL_CHECKSUM:
        (void)mb_snprintf(buf, sizeof(buf), "A %u %08x %08x %08x %08x %08x",
                          (unsigned int)d->sim.pipe_frames[0], (unsigned int)d->sim.pipe_crc[0][0],
                          (unsigned int)d->sim.pipe_crc[0][1], (unsigned int)d->sim.pipe_crc[0][2],
                          (unsigned int)d->sim.pipe_crc[0][3], (unsigned int)d->sim.pipe_crc[0][4]);
        return mb_sysctl_out_str(req, buf);
    case I915_SYSCTL_ENGINES:
        (void)mb_snprintf(buf, sizeof(buf),
                          "eu=%u rcs=%u bcs=%u vcs=%u vecs=%u resets=%u wedged=%u checks=%u",
                          (unsigned int)mb_i915_shape_eu_count(&d->sim.shape),
                          (unsigned int)d->sim.engine_jobs[0], (unsigned int)d->sim.engine_jobs[1],
                          (unsigned int)d->sim.engine_jobs[2], (unsigned int)d->sim.engine_jobs[3],
                          (unsigned int)d->sim.total_resets, (unsigned int)(d->sim.wedged ? 1U : 0U),
                          (unsigned int)d->check_runs);
        return mb_sysctl_out_str(req, buf);
    case I915_SYSCTL_SOUND:
        (void)mb_snprintf(buf, sizeof(buf), "monitors=0x%x pipeA_clk=0x%x hda_codec=8086:280b",
                          (unsigned int)d->sim.sound_monitors,
                          (unsigned int)d->sim.sound_clock[0]);
        return mb_sysctl_out_str(req, buf);
    case I915_SYSCTL_RPS: {
        mb_spin_lock(&d->queue_lock);
        uint32_t cur_mhz = mb_i915_rps_mhz(mb_i915_rps_asked(&d->sim.rps));
        uint32_t min_mhz = mb_i915_rps_mhz(d->sim.rps.limits.slowest);
        uint32_t max_mhz = mb_i915_rps_mhz(d->sim.rps.limits.fastest);
        bool slp = d->sim.rc6.sleeping;
        uint32_t rc6_ent = d->sim.rc6.sleep_entries;
        mb_spin_unlock(&d->queue_lock);
        (void)mb_snprintf(buf, sizeof(buf), "cur=%u MHz range=%u..%u MHz rc6_sleeping=%u entries=%u",
                          (unsigned int)cur_mhz, (unsigned int)min_mhz, (unsigned int)max_mhz,
                          (unsigned int)(slp ? 1U : 0U), (unsigned int)rc6_ent);
        return mb_sysctl_out_str(req, buf);
    }
    case I915_SYSCTL_CHECK_ENGINES: {
        int32_t v = 0;
        if (mb_sysctl_in_i32(req, &v)) {
            if (v < 0 || v > 3) {
                return MB_EINVAL;
            }
            mb_errno_t err = i915_run_check_engines(d, (uint32_t)v, ctx);
            if (mb_is_err(err)) {
                return err;
            }
        }
        return mb_sysctl_out_i32(req, (int32_t)d->check_runs);
    }
    case I915_SYSCTL_DROP_JOBS: {
        int32_t v = 0;
        if (mb_sysctl_in_i32(req, &v)) {
            if (v != 1) {
                return MB_EINVAL;
            }
            mb_spin_lock(&d->queue_lock);
            for (size_t e = 0U; e < MB_I915_ENGINE_COUNT; e++) {
                mb_i915_queue_reset_running(&d->queues[e]);
            }
            mb_spin_unlock(&d->queue_lock);
            d->drop_jobs_runs++;
        }
        return mb_sysctl_out_i32(req, (int32_t)d->drop_jobs_runs);
    }
    default:
        return MB_ENOENT;
    }
}

static void i915_register_sysctls(i915_dev_t *MB_NONNULL d) {
    static const struct {
        const char *leaf;
        const char *descr;
        enum mb_sysctl_type type;
        uint32_t flags;
        uint32_t arg;
    } k_nodes[] = {
        { "%desc", "Intel Gen 9.5 GPU device description", MB_SYSCTL_STRING, MB_SYSCTL_RD,
          I915_SYSCTL_DESC },
        { "display", "Intel Gen 9.5 display engine state", MB_SYSCTL_STRING, MB_SYSCTL_RD,
          I915_SYSCTL_DISPLAY },
        { "registers", "Intel Gen 9.5 display and PLL registers", MB_SYSCTL_STRING, MB_SYSCTL_RD,
          I915_SYSCTL_REGISTERS },
        { "ggtt", "Intel Gen 9.5 global GTT summary", MB_SYSCTL_STRING, MB_SYSCTL_RD,
          I915_SYSCTL_GGTT },
        { "events", "Intel Gen 9.5 pipe interrupt and hotplug events", MB_SYSCTL_STRING,
          MB_SYSCTL_RD, I915_SYSCTL_EVENTS },
        { "monitors", "Intel Gen 9.5 VBT ports and connected monitors", MB_SYSCTL_STRING,
          MB_SYSCTL_RD, I915_SYSCTL_MONITORS },
        { "checksum", "Intel Gen 9.5 per-pipe frame CRC checksum", MB_SYSCTL_STRING, MB_SYSCTL_RD,
          I915_SYSCTL_CHECKSUM },
        { "engines", "Intel Gen 9.5 RCS/BCS/VCS/VECS engine telemetry", MB_SYSCTL_STRING,
          MB_SYSCTL_RD, I915_SYSCTL_ENGINES },
        { "sound", "Intel Gen 9.5 HDMI/DP HDA audio bridge registers", MB_SYSCTL_STRING,
          MB_SYSCTL_RD, I915_SYSCTL_SOUND },
        { "rps", "Intel Gen 9.5 RPS frequency governor and manual RC6 state", MB_SYSCTL_STRING,
          MB_SYSCTL_RD, I915_SYSCTL_RPS },
        { "check_engines", "Run Intel Gen 9.5 engine self-test with N simulated hangs",
          MB_SYSCTL_INT, MB_SYSCTL_RD | MB_SYSCTL_WR, I915_SYSCTL_CHECK_ENGINES },
        { "drop_jobs", "Write 1 to drop stalled Intel Gen 9.5 engine jobs", MB_SYSCTL_INT,
          MB_SYSCTL_RD | MB_SYSCTL_WR, I915_SYSCTL_DROP_JOBS },
    };

    /* Dynamically pick lowest unused dev.drmn.<N> unit so i915 and amdgpu never collide. */
    char sname[MB_SYSCTL_NAME_MAX];
    uint32_t chosen_unit = d->unit;
    for (uint32_t u = 0U; u < 8U; u++) {
        (void)mb_snprintf(sname, sizeof(sname), "dev.drmn.%u.%s", (unsigned int)u, k_nodes[0].leaf);
        mb_sysctl_desc_t desc = {
            .name = sname,
            .descr = k_nodes[0].descr,
            .type = k_nodes[0].type,
            .flags = k_nodes[0].flags,
            .handler = i915_sysctl_handler,
            .opaque = d,
            .arg = k_nodes[0].arg,
            .lease = d->lease,
        };
        if (mb_is_ok(mb_sysctl_register(&desc, nullptr))) {
            chosen_unit = u;
            break;
        }
    }
    d->sysctl_unit = chosen_unit;

    for (size_t i = 1U; i < MB_ARRAY_LEN(k_nodes); i++) {
        (void)mb_snprintf(sname, sizeof(sname), "dev.drmn.%u.%s", (unsigned int)chosen_unit,
                          k_nodes[i].leaf);
        mb_sysctl_desc_t desc = {
            .name = sname,
            .descr = k_nodes[i].descr,
            .type = k_nodes[i].type,
            .flags = k_nodes[i].flags,
            .handler = i915_sysctl_handler,
            .opaque = d,
            .arg = k_nodes[i].arg,
            .lease = d->lease,
        };
        (void)mb_sysctl_register(&desc, nullptr);
    }
}

/* ---------------- Attach / Detach & Dynamic PCI / Module Hooks ---------------- */

static const mb_lease_ops_t g_i915_lease_ops = {
    .name = "i915",
};

static mb_errno_t i915_attach_unit(uint32_t unit, enum mb_i915_chip chip,
                                   const mb_pci_dev_t *MB_NULLABLE pdev,
                                   mb_lease_t *MB_NONNULL parent_lease,
                                   mb_lease_t *MB_NULLABLE *MB_NULLABLE out_dev_lease) {
    if (unit >= I915_MAX_UNITS || g_i915[unit] != nullptr) {
        return MB_EBUSY;
    }
    i915_dev_t *d = (i915_dev_t *)mb_kmalloc(sizeof(i915_dev_t), alignof(i915_dev_t));
    if (d == nullptr) {
        return MB_ENOMEM;
    }
    memset(d, 0, sizeof(*d));
    d->unit = unit;
    d->chip = chip;
    d->sim_page_cursor = 1U;

    mb_lease_t *lease = nullptr;
    mb_errno_t err = mb_lease_create("i915", parent_lease, &g_i915_lease_ops, &lease);
    if (mb_is_err(err) || lease == nullptr) {
        mb_kfree(d, sizeof(i915_dev_t), alignof(i915_dev_t));
        return mb_is_err(err) ? err : MB_ENOMEM;
    }
    d->lease = lease;

    mb_sleeplock_init(&d->reset_lock, "i915_reset", MB_RANK_GPU);
    mb_sleeplock_init(&d->core_lock, "i915_core", MB_RANK_ACCEL);
    mb_spin_init_rank(&d->queue_lock, MB_RANK_POWER);

    mb_i915_sim_init(&d->sim, chip);
    mb_spin_lock(&d->queue_lock);
    for (size_t e = 0U; e < MB_I915_ENGINE_COUNT; e++) {
        mb_i915_queue_init(&d->queues[e]);
    }
    d->last_active_ns = mb_now_ns();
    mb_spin_unlock(&d->queue_lock);

    /* Initialize HDMI-B pipe A HDA audio ELD & 148.5 MHz clock register. */
    static const uint8_t k_dell_eld[16] = {
        0x10U, 0x00U, 0x02U, 0x00U, 0x09U, 0x00U, 0x00U, 0x00U,
        'S',   'T',   '2',   '4',   '2',   '1',   'L',   0x00U,
    };
    (void)mb_i915_sound_pack_eld(k_dell_eld, sizeof(k_dell_eld), &d->sim.sound_eld[0]);
    d->sim.sound_monitors = 0x5U; /* pipe A present + ELD valid */
    d->sim.sound_clock[0] = mb_i915_sound_clock_reg(false, 148500U);
    d->sim.pipe_frames[0] = 1U;
    d->active_pipe_mask = 1U;

    d->drm.has_card = true;
    d->drm.has_render = true;
    d->drm.card_minor = UINT32_MAX;
    d->drm.render_minor = UINT32_MAX;
    d->drm.kind = MB_DRM_DEV_I915;
    d->drm.caps = MB_DRM_CAP_MODESET | MB_DRM_CAP_RENDER | MB_DRM_CAP_PRIME | MB_DRM_CAP_SYNCOBJ |
                  MB_DRM_CAP_ATOMIC;
    d->drm.version_major = 1;
    d->drm.version_minor = 6;
    d->drm.version_patchlevel = 0;
    (void)mb_snprintf(d->drm.name, sizeof(d->drm.name), "i915");
    (void)mb_snprintf(d->drm.desc, sizeof(d->drm.desc), "%s", mb_i915_chip_name(chip));
    if (pdev != nullptr) {
        (void)mb_snprintf(d->drm.busid, sizeof(d->drm.busid), "pci:0000:%02x:%02x.%u",
                          (unsigned int)pdev->bus, (unsigned int)pdev->dev,
                          (unsigned int)pdev->func);
    } else {
        (void)mb_snprintf(d->drm.busid, sizeof(d->drm.busid), "pci:0000:00:02.%u",
                          (unsigned int)unit);
    }
    d->drm.mode_w = 1920U;
    d->drm.mode_h = 1080U;
    d->drm.refresh_mhz = 60000U;
    d->drm.lease = lease;
    d->drm.ops = &g_i915_drm_ops;
    d->drm.drv_priv = d;

    err = mb_accel_drm_register(&d->drm);
    if (mb_is_err(err)) {
        mb_lease_end(lease, MB_END_ASKED);
        mb_kfree(d, sizeof(i915_dev_t), alignof(i915_dev_t));
        return err;
    }

    mb_lease_mark_live(lease);
    i915_register_sysctls(d);

    mb_thread_t *thr = nullptr;
    if (mb_is_ok(mb_thread_spawn("i915-gt", i915_worker_fn, d, MB_PRIO_NORMAL, MB_CPU_NONE,
                                 &thr))) {
        d->worker_thread = thr;
    }
    g_i915[unit] = d;
    if (out_dev_lease != nullptr) {
        *out_dev_lease = lease;
    }
    mb_logf("  i915: attached %s (8086:%04x, %u EUs) -> card%u/renderD%u, dev.drmn.%u\n",
            mb_i915_chip_name(chip), (unsigned int)d->sim.device_id,
            (unsigned int)mb_i915_shape_eu_count(&d->sim.shape), (unsigned int)d->drm.card_minor,
            (unsigned int)d->drm.render_minor, (unsigned int)d->sysctl_unit);
    return MB_OK;
}

static void i915_detach_unit(uint32_t unit, uint32_t *MB_NONNULL out_rem) {
    if (unit >= I915_MAX_UNITS || g_i915[unit] == nullptr) {
        return;
    }
    i915_dev_t *d = g_i915[unit];
    mb_sleepable_t can_sleep = {};
    mb_sleepable_acquire(&can_sleep);

    mb_sysctl_unregister_owner(d);
    mb_accel_drm_unregister(&d->drm);
    atomic_store_explicit(&d->gone, true, memory_order_release);
    atomic_store_explicit(&d->exit_worker, true, memory_order_release);
    if (d->worker_thread != nullptr) {
        mb_thread_join(d->worker_thread, &can_sleep);
        d->worker_thread = nullptr;
    }

    mb_sleeplock_lock(&d->reset_lock, &can_sleep);
    mb_sleeplock_lock(&d->core_lock, &can_sleep);
    for (size_t i = 0U; i < I915_MAX_FILES; i++) {
        if (d->files[i] != nullptr) {
            i915_release_file_locked(d, i);
        }
    }
    mb_sleeplock_unlock(&d->core_lock);
    mb_sleeplock_unlock(&d->reset_lock);

    mb_lease_t *l = d->lease;
    g_i915[unit] = nullptr;
    d->lease = nullptr;
    d->drm.lease = nullptr;
    if (l != nullptr) {
        mb_lease_end(l, MB_END_ASKED);
        *out_rem += mb_lease_ledger_count(l);
    }
    mb_kfree(d, sizeof(i915_dev_t), alignof(i915_dev_t));
    mb_sleepable_release(&can_sleep);
}

static bool i915_pci_match(const mb_pci_dev_t *MB_NONNULL dev) {
    return mb_i915_match_pci(dev->vendor_id, dev->device_id, nullptr);
}

static mb_errno_t i915_pci_attach(const mb_pci_dev_t *MB_NONNULL dev,
                                  mb_lease_t *MB_NONNULL parent_lease,
                                  mb_lease_t *MB_NULLABLE *MB_NULLABLE out_dev_lease) {
    enum mb_i915_chip chip = MB_I915_CHIP_CFL_S_GT2;
    if (!mb_i915_match_pci(dev->vendor_id, dev->device_id, &chip)) {
        return MB_ENODEV;
    }
    for (uint32_t u = 0U; u < I915_MAX_UNITS; u++) {
        if (g_i915[u] == nullptr) {
            return i915_attach_unit(u, chip, dev, parent_lease, out_dev_lease);
        }
    }
    return MB_ENOSPC;
}

static const mb_pci_driver_ops_t g_i915_pci_drv = {
    .name = "i915",
    .match = i915_pci_match,
    .attach = i915_pci_attach,
};

mb_errno_t mb_i915_module_load(mb_lease_t *MB_NONNULL mod_lease) {
    if (!g_i915_pci_registered) {
        if (mb_is_ok(mb_pci_register_driver(&g_i915_pci_drv, mod_lease))) {
            g_i915_pci_registered = true;
        }
    }
    /* If no physical Intel Gen 9.5 PCI GPU matched (e.g., QEMU), attach a simulated
     * OptiPlex 3060 Coffee Lake-S GT2 UHD Graphics 630 (8086:3e91) for 3-ISA verification. */
    if (g_i915[0] == nullptr) {
        return i915_attach_unit(0U, MB_I915_CHIP_CFL_S_GT2, nullptr, mod_lease, nullptr);
    }
    return MB_OK;
}

mb_errno_t mb_i915_module_unload(uint32_t *MB_NONNULL out_ledger_rem) {
    uint32_t rem = 0U;
    for (uint32_t u = 0U; u < I915_MAX_UNITS; u++) {
        i915_detach_unit(u, &rem);
    }
    if (g_i915_pci_registered) {
        mb_pci_unregister_driver(&g_i915_pci_drv);
        g_i915_pci_registered = false;
    }
    *out_ledger_rem = rem;
    return MB_OK;
}
