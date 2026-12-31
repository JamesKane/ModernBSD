/* SPDX-License-Identifier: BSD-2-Clause */
/* Copyright (c) 2026, James R Kane */
/*
 * Track G5: Native C23 AMD Radeon RDNA2 (Raphael, Navi 22) & Southern Islands
 * (Tahiti XT / Mac Pro 6,1 FirePro D700) GPU Driver ("amdgpu" 3.64.0).
 * Sourced from AbyssBSD-v2's BSD-2-Clause/MIT radeon/southern-islands design
 * and AMD's MIT amdgpu_drm.h UAPI (docs/lld/radeon.md). Zero raw-boundary lines.
 */

#include <core/accel.h>
#include <core/dma.h>
#include <core/exec.h>
#include <core/lease.h>
#include <core/mem.h>
#include <core/power.h>
#include <core/sysctl.h>
#include <drivers/accel.h>
#include <drivers/pci.h>
#include <lib/radeon.h>
#include <mb/log.h>
#include <mb/mem.h>
#include <stdatomic.h>

/* ---------------- Bounds & Constants ---------------- */

constexpr size_t RAD_MAX_UNITS = 2U;
constexpr size_t RAD_MAX_FILES = 8U;
constexpr size_t RAD_MAX_CTXS = 16U;
constexpr size_t RAD_MAX_BOS_PER_FILE = 64U;
constexpr size_t RAD_MAX_GLOBAL_BOS = 128U;
constexpr size_t RAD_MAX_BO_LISTS = 16U;
constexpr size_t RAD_MAX_BO_LIST_ITEMS = 32U;
constexpr size_t RAD_MAX_PT_TABLES = 64U;
constexpr size_t RAD_MAX_RING_JOBS = 16U;
constexpr uint64_t RAD_HANG_TIMEOUT_NS = 2000000000ULL; /* 2 s ring watchdog */
constexpr uint64_t RAD_GTT_TOTAL_BYTES = 16ULL << 30;
constexpr uint64_t RAD_MAX_BO_BYTES = 1ULL << 30;
constexpr uint64_t RAD_VA_MIN = 0x10000ULL;

/* Little-endian helpers */
static inline uint32_t rad_u32(const uint8_t *MB_NONNULL b, size_t off) {
    return (uint32_t)b[off] | ((uint32_t)b[off + 1U] << 8) | ((uint32_t)b[off + 2U] << 16) |
           ((uint32_t)b[off + 3U] << 24);
}
static inline uint64_t rad_u64(const uint8_t *MB_NONNULL b, size_t off) {
    return (uint64_t)rad_u32(b, off) | ((uint64_t)rad_u32(b, off + 4U) << 32);
}
static inline void rad_put32(uint8_t *MB_NONNULL b, size_t off, uint32_t v) {
    b[off] = (uint8_t)(v & 0xffU);
    b[off + 1U] = (uint8_t)((v >> 8) & 0xffU);
    b[off + 2U] = (uint8_t)((v >> 16) & 0xffU);
    b[off + 3U] = (uint8_t)((v >> 24) & 0xffU);
}
static inline void rad_put64(uint8_t *MB_NONNULL b, size_t off, uint64_t v) {
    rad_put32(b, off, (uint32_t)(v & 0xffffffffULL));
    rad_put32(b, off + 4U, (uint32_t)(v >> 32));
}

/* ---------------- Driver State Structures ---------------- */

typedef struct {
    bool used;
    uint32_t id;
    uint32_t priority;
    uint32_t stable_pstate;
    uint32_t hangs;
    bool guilty;
    bool banned;
    bool reset_seen;
    bool vram_lost;
    uint64_t created_reset_gen;
    uint64_t created_vram_lost;
    uint32_t compute_queue[4]; /* bound hardware compute queue (0..3) per slot */
    bool compute_bound[4];
} rad_ctx_t;

typedef struct {
    bool used;
    uint32_t handle;
    uint32_t global_id;
    uint64_t size;
    uint64_t domains;
    uint64_t flags;
    uint64_t vram_off;
    bool in_vram;
    bool is_far;
    mb_radeon_vram_alloc_t vram_alloc;
    mb_buffer_t *MB_NULLABLE buf;
    uint64_t tiling_info;
    uint32_t meta_size;
    uint8_t meta_data[64];
    mb_fence_t *MB_NULLABLE last_fence;
} rad_bo_t;

typedef struct {
    bool used;
    uint32_t handle;
    uint32_t count;
    uint32_t bo_handles[RAD_MAX_BO_LIST_ITEMS];
} rad_bo_list_t;

typedef struct {
    uint64_t *MB_NULLABLE words;
    size_t entries;
    uint64_t addr;
} rad_pt_tbl_t;

typedef struct {
    rad_pt_tbl_t tables[RAD_MAX_PT_TABLES];
    size_t count;
    uint64_t root_addr;
} rad_vm_t;

typedef struct {
    bool used;
    uint64_t file_id;
    uint32_t next_ctx_id;
    uint32_t next_bo_list_id;
    rad_ctx_t ctxs[RAD_MAX_CTXS];
    rad_bo_t bos[RAD_MAX_BOS_PER_FILE];
    rad_bo_list_t bo_lists[RAD_MAX_BO_LISTS];
    rad_vm_t vm;
} rad_file_t;

typedef struct {
    bool used;
    uint32_t global_id;
    uint64_t phys_base;
    bool is_system;
    uint64_t size;
    mb_buffer_t *MB_NULLABLE buf;
} rad_global_bo_t;

typedef struct {
    bool used;
    bool stalled;
    uint64_t file_id;
    uint32_t ctx_id;
    uint32_t seq;
    uint64_t handle;
    uint64_t submitted_ns;
    uint32_t ip_type;
    uint64_t ib_va;
    uint32_t ib_bytes;
    uint64_t vm_root;
    mb_fence_t *MB_NULLABLE fence;
    mb_fence_completer_t comp;
    bool has_comp;
} rad_job_t;

typedef struct {
    uint32_t next_seq;
    uint32_t done_seq;
    rad_job_t jobs[RAD_MAX_RING_JOBS];
} rad_ring_t;

typedef struct radeon_dev {
    bool active;
    uint32_t unit;
    enum mb_radeon_part part;
    bool is_real_hw;
    bool has_pci;
    mb_pci_dev_t pdev;
    mb_lease_t *MB_NULLABLE lease;
    uint32_t pub_grant_id;
    mb_drm_dev_t drm;

    /* Real hardware MMIO grants (populated on physical AMD PCI GPUs). */
    mb_live_regs_t mmio_regs;
    bool has_mmio;
    mb_live_regs_t db_regs;
    bool has_db;

    /* Locks (strict order: reset_lock -> core_lock -> vram_lock -> state_lock). */
    mb_sleeplock_t reset_lock;
    mb_sleeplock_t core_lock;
    mb_spinlock_t vram_lock;
    mb_spinlock_t state_lock;

    /* Worker thread for stalled/hung jobs and watchdogs. */
    mb_wait_list_t worker_wait;
    mb_thread_t *MB_NULLABLE worker_thread;
    atomic_bool exit_worker;
    atomic_bool gone;

    /* Device identity, discovery, VBIOS, VRAM pool, and simulator. */
    mb_radeon_device_info_t info;
    mb_radeon_discovery_t discovery;
    mb_radeon_vbios_t vbios;
    uint8_t vbios_rom[512];
    size_t vbios_len;
    mb_radeon_vram_t vram;
    uint64_t vram_total;
    uint64_t vram_visible;
    uint64_t gtt_used;
    mb_radeon_sim_t sim;
    uint64_t reset_gen;
    uint64_t vram_lost_count;

    /* Files, global BO resolution table, and engine rings. */
    rad_file_t *MB_NULLABLE files[RAD_MAX_FILES];
    rad_global_bo_t global_bos[RAD_MAX_GLOBAL_BOS];
    uint32_t next_global_bo_id;
    rad_ring_t rings[MB_RAD_SIM_MAX_RINGS];
    uint32_t compute_bound_cnt[4];
} radeon_dev_t;

static radeon_dev_t *MB_NULLABLE g_radeon[RAD_MAX_UNITS];
static bool g_pci_drv_registered = false;

/* ---------------- Ring Index Mapping ---------------- */

static int rad_engine_index(enum mb_radeon_part part, uint32_t ip_type, uint32_t ring) {
    if (ip_type == MB_AMDGPU_IP_GFX) {
        return (ring == 0U) ? 0 : -1;
    }
    if (ip_type == MB_AMDGPU_IP_DMA) {
        uint32_t max_dma = (part == MB_RAD_PART_TAHITI) ? 2U : 1U;
        if (ring >= max_dma) {
            return -1;
        }
        return (ring == 0U) ? 1 : 10;
    }
    if (ip_type == MB_AMDGPU_IP_COMPUTE) {
        uint32_t max_comp = (part == MB_RAD_PART_TAHITI) ? 2U : 4U;
        if (ring >= max_comp) {
            return -1;
        }
        return (int)(2U + ring);
    }
    return -1;
}

/* ---------------- Page-Table Pool Adapter ---------------- */

static bool rad_pt_alloc(void *MB_NULLABLE ctx, size_t bytes, uint64_t *MB_NONNULL out_addr) {
    rad_vm_t *vm = (rad_vm_t *)ctx;
    if (vm == nullptr || vm->count >= RAD_MAX_PT_TABLES || bytes == 0U || (bytes & 7U) != 0U) {
        return false;
    }
    uint64_t *mem = (uint64_t *)mb_kmalloc(bytes, 64U);
    if (mem == nullptr) {
        return false;
    }
    memset(mem, 0, bytes);
    size_t idx = vm->count++;
    uint64_t addr = ((uint64_t)(idx + 1U)) << 20;
    vm->tables[idx] = (rad_pt_tbl_t){
        .words = mem,
        .entries = bytes / 8U,
        .addr = addr,
    };
    *out_addr = addr;
    return true;
}

static uint64_t rad_pt_read(void *MB_NULLABLE ctx, uint64_t table_addr, size_t idx) {
    const rad_vm_t *vm = (const rad_vm_t *)ctx;
    if (vm == nullptr) {
        return 0ULL;
    }
    for (size_t i = 0U; i < vm->count; i++) {
        if (vm->tables[i].addr == table_addr && vm->tables[i].words != nullptr &&
            idx < vm->tables[i].entries) {
            return vm->tables[i].words[idx];
        }
    }
    return 0ULL;
}

static void rad_pt_write(void *MB_NULLABLE ctx, uint64_t table_addr, size_t idx, uint64_t desc) {
    rad_vm_t *vm = (rad_vm_t *)ctx;
    if (vm == nullptr) {
        return;
    }
    for (size_t i = 0U; i < vm->count; i++) {
        if (vm->tables[i].addr == table_addr && vm->tables[i].words != nullptr &&
            idx < vm->tables[i].entries) {
            vm->tables[i].words[idx] = desc;
            return;
        }
    }
}

static void rad_vm_free(rad_vm_t *MB_NONNULL vm) {
    for (size_t i = 0U; i < vm->count; i++) {
        if (vm->tables[i].words != nullptr) {
            mb_kfree(vm->tables[i].words, vm->tables[i].entries * 8U, 64U);
            vm->tables[i].words = nullptr;
        }
    }
    vm->count = 0U;
    vm->root_addr = 0ULL;
}

static mb_errno_t rad_vm_init(radeon_dev_t *MB_NONNULL d, rad_vm_t *MB_NONNULL vm) {
    memset(vm, 0, sizeof(*vm));
    size_t root_bytes = mb_radeon_is_rdna2(d->part) ? 4096U : (size_t)MB_RAD_SI_DIR_BYTES;
    /* Cap simulated SI directory to 16 KiB (covers 8 GiB VA space = 2048 blocks * 4 MiB)
     * so per-file allocation stays compact in QEMU while supporting full 256 GiB math. */
    if (!mb_radeon_is_rdna2(d->part) && root_bytes > 16384U) {
        root_bytes = 16384U;
    }
    if (!rad_pt_alloc(vm, root_bytes, &vm->root_addr)) {
        return MB_ENOMEM;
    }
    return MB_OK;
}

/* ---------------- Simulator Memory Bridge (Zero Raw Pointers) ---------------- */

static bool rad_sim_read_mem(void *MB_NULLABLE ctx, uint64_t addr, bool is_system,
                             void *MB_NONNULL dst, size_t len) {
    radeon_dev_t *d = (radeon_dev_t *)ctx;
    if (d == nullptr) {
        return false;
    }
    mb_sleepable_t cs = {};
    mb_sleepable_acquire(&cs);
    bool ok = false;
    for (size_t i = 0U; i < RAD_MAX_GLOBAL_BOS; i++) {
        const rad_global_bo_t *gb = &d->global_bos[i];
        if (!gb->used || gb->buf == nullptr || gb->is_system != is_system) {
            continue;
        }
        if (addr >= gb->phys_base && addr - gb->phys_base + len <= gb->size) {
            ok = mb_is_ok(mb_buffer_engine_read(gb->buf, addr - gb->phys_base, dst, len, &cs));
            break;
        }
    }
    mb_sleepable_release(&cs);
    return ok;
}

static bool rad_sim_write_mem(void *MB_NULLABLE ctx, uint64_t addr, bool is_system,
                              const void *MB_NONNULL src, size_t len) {
    radeon_dev_t *d = (radeon_dev_t *)ctx;
    if (d == nullptr) {
        return false;
    }
    mb_sleepable_t cs = {};
    mb_sleepable_acquire(&cs);
    bool ok = false;
    for (size_t i = 0U; i < RAD_MAX_GLOBAL_BOS; i++) {
        rad_global_bo_t *gb = &d->global_bos[i];
        if (!gb->used || gb->buf == nullptr || gb->is_system != is_system) {
            continue;
        }
        if (addr >= gb->phys_base && addr - gb->phys_base + len <= gb->size) {
            ok = mb_is_ok(mb_buffer_engine_write(gb->buf, addr - gb->phys_base, src, len, &cs));
            break;
        }
    }
    mb_sleepable_release(&cs);
    return ok;
}

static void rad_register_global_bo(radeon_dev_t *MB_NONNULL d, rad_bo_t *MB_NONNULL bo) {
    for (size_t i = 0U; i < RAD_MAX_GLOBAL_BOS; i++) {
        if (!d->global_bos[i].used) {
            uint32_t gid = ++d->next_global_bo_id;
            bo->global_id = gid;
            uint64_t base = bo->in_vram ? bo->vram_off : ((uint64_t)gid << 24);
            d->global_bos[i] = (rad_global_bo_t){
                .used = true,
                .global_id = gid,
                .phys_base = base,
                .is_system = !bo->in_vram,
                .size = bo->size,
                .buf = bo->buf,
            };
            return;
        }
    }
}

static void rad_unregister_global_bo(radeon_dev_t *MB_NONNULL d, uint32_t global_id) {
    if (global_id == 0U) {
        return;
    }
    for (size_t i = 0U; i < RAD_MAX_GLOBAL_BOS; i++) {
        if (d->global_bos[i].used && d->global_bos[i].global_id == global_id) {
            d->global_bos[i].used = false;
            d->global_bos[i].buf = nullptr;
            return;
        }
    }
}

static uint64_t rad_global_bo_base(const radeon_dev_t *MB_NONNULL d, uint32_t global_id) {
    for (size_t i = 0U; i < RAD_MAX_GLOBAL_BOS; i++) {
        if (d->global_bos[i].used && d->global_bos[i].global_id == global_id) {
            return d->global_bos[i].phys_base;
        }
    }
    return 0ULL;
}

/* ---------------- File / Context / BO Lookup Helpers ---------------- */

static rad_file_t *MB_NULLABLE rad_find_file(radeon_dev_t *MB_NONNULL d, uint64_t file_id,
                                             bool create) {
    size_t free_slot = RAD_MAX_FILES;
    for (size_t i = 0U; i < RAD_MAX_FILES; i++) {
        if (d->files[i] != nullptr && d->files[i]->used && d->files[i]->file_id == file_id) {
            return d->files[i];
        }
        if (d->files[i] == nullptr && free_slot == RAD_MAX_FILES) {
            free_slot = i;
        }
    }
    if (!create || free_slot == RAD_MAX_FILES) {
        return nullptr;
    }
    rad_file_t *f = (rad_file_t *)mb_kmalloc(sizeof(rad_file_t), alignof(rad_file_t));
    if (f == nullptr) {
        return nullptr;
    }
    memset(f, 0, sizeof(*f));
    if (mb_is_err(rad_vm_init(d, &f->vm))) {
        mb_kfree(f, sizeof(rad_file_t), alignof(rad_file_t));
        return nullptr;
    }
    f->used = true;
    f->file_id = file_id;
    f->next_ctx_id = 1U;
    f->next_bo_list_id = 1U;
    d->files[free_slot] = f;
    return f;
}

static rad_ctx_t *MB_NULLABLE rad_find_ctx(rad_file_t *MB_NONNULL f, uint32_t ctx_id) {
    for (size_t i = 0U; i < RAD_MAX_CTXS; i++) {
        if (f->ctxs[i].used && f->ctxs[i].id == ctx_id) {
            return &f->ctxs[i];
        }
    }
    return nullptr;
}

static rad_bo_t *MB_NULLABLE rad_find_bo(rad_file_t *MB_NONNULL f, uint32_t handle) {
    for (size_t i = 0U; i < RAD_MAX_BOS_PER_FILE; i++) {
        if (f->bos[i].used && f->bos[i].handle == handle) {
            return &f->bos[i];
        }
    }
    return nullptr;
}

static void rad_release_file_locked(radeon_dev_t *MB_NONNULL d, size_t idx) {
    rad_file_t *f = d->files[idx];
    if (f == nullptr) {
        return;
    }
    d->files[idx] = nullptr;
    for (size_t i = 0U; i < RAD_MAX_BOS_PER_FILE; i++) {
        if (!f->bos[i].used) {
            continue;
        }
        rad_unregister_global_bo(d, f->bos[i].global_id);
        if (f->bos[i].in_vram) {
            mb_spin_lock(&d->vram_lock);
            mb_radeon_vram_give(&d->vram, &f->bos[i].vram_alloc);
            mb_spin_unlock(&d->vram_lock);
        } else if (d->gtt_used >= f->bos[i].size) {
            d->gtt_used -= f->bos[i].size;
        }
        if (f->bos[i].last_fence != nullptr) {
            mb_fence_release(f->bos[i].last_fence);
            f->bos[i].last_fence = nullptr;
        }
        if (f->bos[i].buf != nullptr) {
            mb_buffer_release(f->bos[i].buf);
            f->bos[i].buf = nullptr;
        }
        f->bos[i].used = false;
    }
    rad_vm_free(&f->vm);
    mb_kfree(f, sizeof(rad_file_t), alignof(rad_file_t));
}

/* ---------------- Fence Completion & Ring / Chip Reset ---------------- */

static void rad_complete_job_fence(rad_job_t *MB_NONNULL job, mb_errno_t err) {
    if (!job->has_comp) {
        return;
    }
    mb_fence_completer_t comp = job->comp;
    job->has_comp = false;
    mb_fence_signal_ctx_t sctx = {};
    mb_fence_signal_enter(&sctx);
    if (mb_is_ok(err)) {
        mb_fence_signal(&comp, &sctx);
    } else {
        mb_fence_fail(&comp, err, &sctx);
    }
    mb_fence_signal_leave(&sctx);
}

static void rad_mark_all_ctxs_reset(radeon_dev_t *MB_NONNULL d, bool vram_lost) {
    for (size_t fi = 0U; fi < RAD_MAX_FILES; fi++) {
        rad_file_t *f = d->files[fi];
        if (f == nullptr || !f->used) {
            continue;
        }
        for (size_t ci = 0U; ci < RAD_MAX_CTXS; ci++) {
            if (!f->ctxs[ci].used) {
                continue;
            }
            f->ctxs[ci].reset_seen = true;
            if (vram_lost) {
                f->ctxs[ci].vram_lost = true;
                f->ctxs[ci].banned = true;
            }
        }
    }
}

static void rad_reset_ring_locked(radeon_dev_t *MB_NONNULL d, size_t ridx, uint64_t guilty_file,
                                  uint32_t guilty_ctx) {
    rad_ring_t *r = &d->rings[ridx];
    d->reset_gen++;
    d->sim.ring_resets++;
    rad_mark_all_ctxs_reset(d, false);

    /* Mark guilty context and every context with an unfinished job behind it on this ring. */
    for (size_t i = 0U; i < RAD_MAX_RING_JOBS; i++) {
        rad_job_t *j = &r->jobs[i];
        if (!j->used) {
            continue;
        }
        rad_file_t *f = rad_find_file(d, j->file_id, false);
        rad_ctx_t *c = (f != nullptr) ? rad_find_ctx(f, j->ctx_id) : nullptr;
        if (c != nullptr) {
            c->reset_seen = true;
            c->banned = true;
            if (j->file_id == guilty_file && j->ctx_id == guilty_ctx) {
                c->guilty = true;
                c->hangs++;
            }
        }
        if (j->seq > r->done_seq) {
            r->done_seq = j->seq;
        }
        rad_complete_job_fence(j, MB_ECANCELED);
        if (j->fence != nullptr) {
            mb_fence_release(j->fence);
            j->fence = nullptr;
        }
        j->used = false;
        j->stalled = false;
    }
    mb_logf("  drmn%u: ring %u hang reset complete (guilty ctx=%u, ring_resets=%u)\n",
            (unsigned int)d->unit, (unsigned int)ridx, (unsigned int)guilty_ctx,
            (unsigned int)d->sim.ring_resets);
}

static void rad_full_chip_reset_locked(radeon_dev_t *MB_NONNULL d, bool force_vram_lost) {
    d->reset_gen++;
    d->sim.chip_resets++;
    /* Navi 22 Mode-1 reset loses VRAM; Raphael Mode-2 & Tahiti PCI-config reset preserve VRAM
     * (verified via shadow page-table comparison on Tahiti). */
    bool vram_lost = force_vram_lost || (d->part == MB_RAD_PART_NAVI22);
    if (vram_lost) {
        d->vram_lost_count++;
        d->sim.vram_lost_count++;
    }
    rad_mark_all_ctxs_reset(d, vram_lost);

    for (size_t ridx = 0U; ridx < MB_RAD_SIM_MAX_RINGS; ridx++) {
        rad_ring_t *r = &d->rings[ridx];
        bool first_unfinished = true;
        for (size_t i = 0U; i < RAD_MAX_RING_JOBS; i++) {
            rad_job_t *j = &r->jobs[i];
            if (!j->used) {
                continue;
            }
            rad_file_t *f = rad_find_file(d, j->file_id, false);
            rad_ctx_t *c = (f != nullptr) ? rad_find_ctx(f, j->ctx_id) : nullptr;
            if (c != nullptr) {
                c->reset_seen = true;
                c->banned = true;
                if (first_unfinished) {
                    c->guilty = true;
                    c->hangs++;
                    first_unfinished = false;
                }
            }
            if (j->seq > r->done_seq) {
                r->done_seq = j->seq;
            }
            rad_complete_job_fence(j, MB_ECANCELED);
            if (j->fence != nullptr) {
                mb_fence_release(j->fence);
                j->fence = nullptr;
            }
            j->used = false;
            j->stalled = false;
        }
    }

    /* On Southern Islands, patch memory module ID from BIOS_SCRATCH_4 (module 2 on D700)
     * into the VBIOS copy before running ASIC_Init. */
    if (d->part == MB_RAD_PART_TAHITI && d->vbios_len > 0U) {
        (void)mb_radeon_vbios_patch_mem_module(d->vbios_rom, d->vbios_len, 2U);
    }
    mb_logf("  drmn%u: full chip reset complete (part=%s, vram_lost=%u, resets=%u)\n",
            (unsigned int)d->unit, mb_radeon_part_name(d->part), (unsigned int)vram_lost,
            (unsigned int)d->sim.chip_resets);
}

/* ---------------- Worker Thread (Watchdog & Stalled Job Recovery) ---------------- */

static void rad_worker_main(void *MB_NULLABLE arg) {
    radeon_dev_t *d = (radeon_dev_t *)arg;
    if (d == nullptr) {
        return;
    }
    mb_sleepable_t can_sleep = {};
    mb_sleepable_acquire(&can_sleep);

    while (!atomic_load_explicit(&d->exit_worker, memory_order_acquire)) {
        uint64_t now = mb_now_ns();
        bool any_stalled = false;

        mb_sleeplock_lock(&d->reset_lock, &can_sleep);
        mb_sleeplock_lock(&d->core_lock, &can_sleep);

        for (size_t ridx = 0U; ridx < MB_RAD_SIM_MAX_RINGS; ridx++) {
            rad_ring_t *r = &d->rings[ridx];
            /* Find earliest stalled job on this ring. */
            rad_job_t *head = nullptr;
            for (size_t i = 0U; i < RAD_MAX_RING_JOBS; i++) {
                if (r->jobs[i].used && r->jobs[i].stalled) {
                    if (head == nullptr || r->jobs[i].seq < head->seq) {
                        head = &r->jobs[i];
                    }
                }
            }
            if (head == nullptr) {
                continue;
            }
            any_stalled = true;
            /* Re-try executing the stalled job in case memory changed before timeout. */
            rad_file_t *hf = rad_find_file(d, head->file_id, false);
            if (hf != nullptr) {
                d->sim.vm_tbl.ctx = &hf->vm;
                enum mb_radeon_exec_status st = mb_radeon_sim_exec_ib(
                    &d->sim, head->vm_root, head->ip_type, head->ib_va, head->ib_bytes, 1024U,
                    nullptr);
                if (st == MB_RAD_EXEC_DONE) {
                    head->stalled = false;
                    if (head->seq > r->done_seq) {
                        r->done_seq = head->seq;
                    }
                    rad_complete_job_fence(head, MB_OK);
                    if (head->fence != nullptr) {
                        mb_fence_release(head->fence);
                        head->fence = nullptr;
                    }
                    head->used = false;
                    continue;
                }
            }
            if (now >= head->submitted_ns && (now - head->submitted_ns) >= RAD_HANG_TIMEOUT_NS) {
                uint64_t gf = head->file_id;
                uint32_t gc = head->ctx_id;
                if (d->part == MB_RAD_PART_TAHITI) {
                    /* Southern Islands has no per-ring soft reset: full PCI-config chip reset. */
                    rad_full_chip_reset_locked(d, false);
                    break;
                }
                rad_reset_ring_locked(d, ridx, gf, gc);
            }
        }

        mb_sleeplock_unlock(&d->core_lock);
        mb_sleeplock_unlock(&d->reset_lock);

        if (atomic_load_explicit(&d->exit_worker, memory_order_acquire)) {
            break;
        }
        mb_sleep_ms(any_stalled ? 25ULL : 100ULL, &can_sleep);
    }

    mb_sleepable_release(&can_sleep);
}

/* ---------------- amdgpu 3.64 UAPI Ioctl Handlers ---------------- */

static mb_errno_t rad_handle_info(radeon_dev_t *MB_NONNULL d,
                                  const mb_drm_ioctl_ctx_t *MB_NONNULL icx,
                                  const uint8_t *MB_NONNULL arg) {
    uint64_t ret_ptr = rad_u64(arg, 0U);
    uint32_t ret_sz = rad_u32(arg, 8U);
    uint32_t query = rad_u32(arg, 12U);
    uint32_t a0 = rad_u32(arg, 16U);
    uint32_t a1 = rad_u32(arg, 20U);

    if (ret_ptr == 0ULL || ret_sz == 0U) {
        return MB_EINVAL;
    }

    uint8_t out[MB_RAD_DEVICE_INFO_SIZE];
    memset(out, 0, sizeof(out));
    size_t out_len = 0U;

    switch (query) {
    case MB_AMDGPU_INFO_ACCEL_WORKING:
        rad_put32(out, 0U, 1U);
        out_len = 4U;
        break;
    case MB_AMDGPU_INFO_CRTC_FROM_ID:
        rad_put32(out, 0U, 0U);
        out_len = 4U;
        break;
    case MB_AMDGPU_INFO_HW_IP_INFO: {
        mb_radeon_hw_ip_t ip = {};
        if (mb_radeon_hw_ip_for_part(d->part, a0, &ip)) {
            mb_radeon_encode_hw_ip(&ip, out);
        }
        out_len = MB_RAD_HW_IP_INFO_SIZE;
        break;
    }
    case MB_AMDGPU_INFO_HW_IP_COUNT: {
        mb_radeon_hw_ip_t ip = {};
        rad_put32(out, 0U, mb_radeon_hw_ip_for_part(d->part, a0, &ip) ? 1U : 0U);
        out_len = 4U;
        break;
    }
    case MB_AMDGPU_INFO_TIMESTAMP:
        d->sim.timestamp_ticks += 1000ULL;
        rad_put64(out, 0U, d->sim.timestamp_ticks);
        out_len = 8U;
        break;
    case MB_AMDGPU_INFO_FW_VERSION:
        rad_put32(out, 0U, 0x1cU); /* version */
        rad_put32(out, 4U, 38U);   /* feature */
        out_len = 8U;
        break;
    case MB_AMDGPU_INFO_NUM_BYTES_MOVED:
    case MB_AMDGPU_INFO_NUM_EVICTIONS:
    case MB_AMDGPU_INFO_NUM_VRAM_CPU_PAGE_FAULTS:
        rad_put64(out, 0U, 0ULL);
        out_len = 8U;
        break;
    case MB_AMDGPU_INFO_VRAM_USAGE:
        mb_spin_lock(&d->vram_lock);
        rad_put64(out, 0U, d->vram.near_pool.used_bytes + d->vram.far_pool.used_bytes);
        mb_spin_unlock(&d->vram_lock);
        out_len = 8U;
        break;
    case MB_AMDGPU_INFO_VIS_VRAM_USAGE:
        mb_spin_lock(&d->vram_lock);
        rad_put64(out, 0U, d->vram.near_pool.used_bytes);
        mb_spin_unlock(&d->vram_lock);
        out_len = 8U;
        break;
    case MB_AMDGPU_INFO_GTT_USAGE:
        rad_put64(out, 0U, d->gtt_used);
        out_len = 8U;
        break;
    case MB_AMDGPU_INFO_GDS_CONFIG:
        rad_put32(out, 0U, 65536U);
        out_len = 16U;
        break;
    case MB_AMDGPU_INFO_VRAM_GTT:
        mb_radeon_encode_vram_gtt(d->vram_total, d->vram_visible, RAD_GTT_TOTAL_BYTES, out);
        out_len = MB_RAD_VRAM_GTT_SIZE;
        break;
    case MB_AMDGPU_INFO_READ_MMR_REG: {
        uint32_t cnt = (a1 == 0U || a1 > 16U) ? 1U : a1;
        for (uint32_t k = 0U; k < cnt; k++) {
            uint32_t val = 0U;
            if (!mb_radeon_mmr_allowed(d->part, a0 + k, &val)) {
                return MB_EINVAL;
            }
            rad_put32(out, (size_t)k * 4U, val);
        }
        out_len = (size_t)cnt * 4U;
        break;
    }
    case MB_AMDGPU_INFO_DEV_INFO:
        mb_radeon_encode_device_info(&d->info, out);
        out_len = MB_RAD_DEVICE_INFO_SIZE;
        break;
    case MB_AMDGPU_INFO_MEMORY: {
        uint64_t near_used = 0ULL;
        uint64_t far_used = 0ULL;
        mb_spin_lock(&d->vram_lock);
        near_used = d->vram.near_pool.used_bytes;
        far_used = d->vram.far_pool.used_bytes;
        mb_spin_unlock(&d->vram_lock);
        uint64_t reserve = 8ULL << 20;
        uint64_t usable = (d->vram_total > reserve) ? (d->vram_total - reserve) : d->vram_total;
        uint64_t vis_u = (d->vram_visible < usable) ? d->vram_visible : usable;
        mb_radeon_heap_t hv = {
            .total = d->vram_total,
            .usable = usable,
            .usage = near_used + far_used,
            .max_allocation = (usable / 4ULL) * 3ULL,
        };
        mb_radeon_heap_t hvis = {
            .total = d->vram_visible,
            .usable = vis_u,
            .usage = near_used,
            .max_allocation = (vis_u / 4ULL) * 3ULL,
        };
        mb_radeon_heap_t hgtt = {
            .total = RAD_GTT_TOTAL_BYTES,
            .usable = RAD_GTT_TOTAL_BYTES,
            .usage = d->gtt_used,
            .max_allocation = (RAD_GTT_TOTAL_BYTES / 4ULL) * 3ULL,
        };
        mb_radeon_encode_memory_info(&hv, &hvis, &hgtt, out);
        out_len = MB_RAD_MEMORY_INFO_SIZE;
        break;
    }
    case MB_AMDGPU_INFO_VBIOS:
        if (a0 == 1U) { /* VBIOS_SIZE */
            rad_put32(out, 0U, (uint32_t)d->vbios_len);
            out_len = 4U;
        } else {
            size_t n = (d->vbios_len < sizeof(out)) ? d->vbios_len : sizeof(out);
            memcpy(out, d->vbios_rom, n);
            out_len = n;
        }
        break;
    case MB_AMDGPU_INFO_SENSOR: {
        uint32_t val = 0U;
        mb_spin_lock(&d->state_lock);
        if (a0 == 0x1U) { /* GFX_SCLK (MHz) */
            val = (d->part == MB_RAD_PART_TAHITI && d->sim.si_plan.level_count > 0U)
                      ? (d->sim.si_plan
                             .levels[d->sim.si_plan.low_only ? 0U
                                                             : (d->sim.si_plan.level_count - 1U)]
                             .engine_10khz /
                         100U)
                      : (uint32_t)(d->info.max_engine_clock / 1000ULL);
        } else if (a0 == 0x2U) { /* GFX_MCLK (MHz) */
            val = (d->part == MB_RAD_PART_TAHITI && d->sim.si_plan.level_count > 0U)
                      ? (d->sim.si_plan
                             .levels[d->sim.si_plan.low_only ? 0U
                                                             : (d->sim.si_plan.level_count - 1U)]
                             .memory_10khz /
                         100U)
                      : (uint32_t)(d->info.max_memory_clock / 1000ULL);
        } else if (a0 == 0x3U) { /* GPU_TEMP (millidegrees C) */
            val = (uint32_t)d->sim.temp_mc;
        }
        mb_spin_unlock(&d->state_lock);
        rad_put32(out, 0U, val);
        out_len = 4U;
        break;
    }
    case MB_AMDGPU_INFO_VRAM_LOST_COUNTER:
        rad_put32(out, 0U, (uint32_t)d->vram_lost_count);
        out_len = 4U;
        break;
    case MB_AMDGPU_INFO_MAX_IBS:
        rad_put32(out, 0U, 16U);
        out_len = 4U;
        break;
    default:
        return MB_EINVAL;
    }

    size_t ncopy = ((size_t)ret_sz < out_len) ? (size_t)ret_sz : out_len;
    return icx->copy_out(icx->opaque, out, ret_ptr, ncopy);
}

static mb_errno_t rad_handle_gem_create(radeon_dev_t *MB_NONNULL d,
                                        const mb_drm_ioctl_ctx_t *MB_NONNULL icx,
                                        uint8_t *MB_NONNULL arg, mb_sleepable_t *MB_NONNULL ctx)
    MB_REQUIRES(ctx) {
    uint64_t size = rad_u64(arg, 0U);
    uint64_t align = rad_u64(arg, 8U);
    uint64_t domains = rad_u64(arg, 16U);
    uint64_t flags = rad_u64(arg, 24U);
    if (size == 0ULL || size > RAD_MAX_BO_BYTES) {
        return MB_EINVAL;
    }
    uint64_t aligned = (size + MB_RAD_PAGE - 1ULL) & ~(MB_RAD_PAGE - 1ULL);
    if (align < MB_RAD_PAGE) {
        align = MB_RAD_PAGE;
    }
    if (domains == 0ULL) {
        domains = MB_AMDGPU_DOMAIN_GTT;
    }

    uint32_t handle = 0U;
    mb_buffer_t *buf = nullptr;
    mb_errno_t err = icx->new_gem(icx->opaque, aligned, &handle, &buf);
    if (mb_is_err(err) || buf == nullptr) {
        return mb_is_err(err) ? err : MB_ENOMEM;
    }

    mb_sleeplock_lock(&d->core_lock, ctx);
    rad_file_t *f = rad_find_file(d, icx->file_id, true);
    if (f == nullptr) {
        mb_sleeplock_unlock(&d->core_lock);
        mb_buffer_release(buf);
        return MB_ENOMEM;
    }
    size_t slot = RAD_MAX_BOS_PER_FILE;
    for (size_t i = 0U; i < RAD_MAX_BOS_PER_FILE; i++) {
        if (!f->bos[i].used) {
            slot = i;
            break;
        }
    }
    if (slot == RAD_MAX_BOS_PER_FILE) {
        mb_sleeplock_unlock(&d->core_lock);
        mb_buffer_release(buf);
        return MB_ENOSPC;
    }

    bool in_vram = false;
    bool is_far = false;
    mb_radeon_vram_alloc_t va_alloc = {};
    if ((domains & MB_AMDGPU_DOMAIN_VRAM) != 0ULL) {
        enum mb_radeon_reach reach = MB_RAD_REACH_UNSAID_SHARED;
        if ((flags & MB_AMDGPU_GEM_NO_CPU_ACCESS) != 0ULL) {
            reach = MB_RAD_REACH_NEVER;
        } else if ((flags & MB_AMDGPU_GEM_CPU_ACCESS_REQUIRED) != 0ULL) {
            reach = MB_RAD_REACH_NEEDED;
        } else if ((flags & MB_AMDGPU_GEM_VM_ALWAYS_VALID) != 0ULL) {
            reach = MB_RAD_REACH_UNSAID_MOVABLE;
        }
        mb_spin_lock(&d->vram_lock);
        in_vram = mb_radeon_vram_take(&d->vram, aligned, align, reach, &va_alloc);
        mb_spin_unlock(&d->vram_lock);
        if (in_vram) {
            is_far = va_alloc.is_far;
        } else if ((domains & (MB_AMDGPU_DOMAIN_GTT | MB_AMDGPU_DOMAIN_CPU)) == 0ULL) {
            mb_sleeplock_unlock(&d->core_lock);
            mb_buffer_release(buf);
            return MB_ENOMEM;
        }
    }
    if (!in_vram) {
        d->gtt_used += aligned;
    }

    rad_bo_t *bo = &f->bos[slot];
    memset(bo, 0, sizeof(*bo));
    bo->used = true;
    bo->handle = handle;
    bo->size = aligned;
    bo->domains = domains;
    bo->flags = flags;
    bo->in_vram = in_vram;
    bo->is_far = is_far;
    bo->vram_alloc = va_alloc;
    bo->vram_off = va_alloc.offset;
    bo->buf = buf; /* takes ownership of ref from icx->new_gem */
    rad_register_global_bo(d, bo);
    mb_sleeplock_unlock(&d->core_lock);

    memset(arg, 0, 32U);
    rad_put32(arg, 0U, handle);
    return MB_OK;
}

static mb_errno_t rad_handle_gem_mmap(radeon_dev_t *MB_NONNULL d,
                                      const mb_drm_ioctl_ctx_t *MB_NONNULL icx,
                                      uint8_t *MB_NONNULL arg, mb_sleepable_t *MB_NONNULL ctx)
    MB_REQUIRES(ctx) {
    uint32_t handle = rad_u32(arg, 0U);
    mb_sleeplock_lock(&d->core_lock, ctx);
    rad_file_t *f = rad_find_file(d, icx->file_id, false);
    rad_bo_t *bo = (f != nullptr) ? rad_find_bo(f, handle) : nullptr;
    if (bo != nullptr && bo->in_vram && bo->is_far &&
        (bo->flags & MB_AMDGPU_GEM_NO_CPU_ACCESS) != 0ULL) {
        mb_sleeplock_unlock(&d->core_lock);
        return MB_EPERM; /* Far VRAM buffer created with NO_CPU_ACCESS cannot be CPU-mapped */
    }
    mb_sleeplock_unlock(&d->core_lock);

    uint64_t off = 0ULL;
    mb_buffer_t *b = icx->get_gem(icx->opaque, handle, &off);
    if (b == nullptr) {
        return MB_ENOENT;
    }
    mb_buffer_release(b);
    rad_put64(arg, 0U, off);
    return MB_OK;
}

static mb_errno_t rad_handle_ctx(radeon_dev_t *MB_NONNULL d,
                                 const mb_drm_ioctl_ctx_t *MB_NONNULL icx, uint8_t *MB_NONNULL arg,
                                 mb_sleepable_t *MB_NONNULL ctx) MB_REQUIRES(ctx) {
    uint32_t op = rad_u32(arg, 0U);
    uint32_t id = rad_u32(arg, 8U);
    uint32_t prio = rad_u32(arg, 12U);

    mb_sleeplock_lock(&d->core_lock, ctx);
    rad_file_t *f = rad_find_file(d, icx->file_id, op == MB_AMDGPU_CTX_OP_ALLOC);
    if (f == nullptr) {
        mb_sleeplock_unlock(&d->core_lock);
        return (op == MB_AMDGPU_CTX_OP_ALLOC) ? MB_ENOMEM : MB_EINVAL;
    }

    if (op == MB_AMDGPU_CTX_OP_ALLOC) {
        size_t slot = RAD_MAX_CTXS;
        for (size_t i = 0U; i < RAD_MAX_CTXS; i++) {
            if (!f->ctxs[i].used) {
                slot = i;
                break;
            }
        }
        if (slot == RAD_MAX_CTXS) {
            mb_sleeplock_unlock(&d->core_lock);
            return MB_ENOSPC;
        }
        uint32_t cid = f->next_ctx_id++;
        memset(&f->ctxs[slot], 0, sizeof(f->ctxs[slot]));
        f->ctxs[slot].used = true;
        f->ctxs[slot].id = cid;
        f->ctxs[slot].priority = prio;
        f->ctxs[slot].created_reset_gen = d->reset_gen;
        f->ctxs[slot].created_vram_lost = d->vram_lost_count;
        mb_sleeplock_unlock(&d->core_lock);
        memset(arg, 0, 16U);
        rad_put32(arg, 0U, cid);
        return MB_OK;
    }

    rad_ctx_t *c = rad_find_ctx(f, id);
    if (c == nullptr) {
        mb_sleeplock_unlock(&d->core_lock);
        return MB_EINVAL;
    }
    if (op == MB_AMDGPU_CTX_OP_FREE) {
        c->used = false;
        mb_sleeplock_unlock(&d->core_lock);
        memset(arg, 0, 16U);
        return MB_OK;
    }
    if (op == MB_AMDGPU_CTX_OP_QUERY || op == MB_AMDGPU_CTX_OP_QUERY2) {
        uint64_t flags = 0ULL;
        if (c->reset_seen || d->reset_gen > c->created_reset_gen) {
            flags |= MB_AMDGPU_CTX_STATE_RESET;
        }
        if (c->vram_lost || d->vram_lost_count > c->created_vram_lost) {
            flags |= MB_AMDGPU_CTX_STATE_VRAM_LOST;
        }
        if (c->guilty) {
            flags |= MB_AMDGPU_CTX_STATE_GUILTY;
        }
        uint32_t hangs = c->hangs;
        uint32_t rstat = c->guilty ? 1U : (c->reset_seen ? 2U : 0U);
        mb_sleeplock_unlock(&d->core_lock);
        memset(arg, 0, 16U);
        rad_put64(arg, 0U, flags);
        rad_put32(arg, 8U, hangs);
        rad_put32(arg, 12U, rstat);
        return MB_OK;
    }
    if (op == MB_AMDGPU_CTX_OP_GET_STABLE_PSTATE) {
        uint32_t ps = c->stable_pstate;
        mb_sleeplock_unlock(&d->core_lock);
        memset(arg, 0, 16U);
        rad_put32(arg, 4U, ps);
        return MB_OK;
    }
    if (op == MB_AMDGPU_CTX_OP_SET_STABLE_PSTATE) {
        c->stable_pstate = rad_u32(arg, 4U);
        mb_sleeplock_unlock(&d->core_lock);
        return MB_OK;
    }
    mb_sleeplock_unlock(&d->core_lock);
    return MB_EINVAL;
}

static mb_errno_t rad_handle_gem_va(radeon_dev_t *MB_NONNULL d,
                                    const mb_drm_ioctl_ctx_t *MB_NONNULL icx,
                                    const uint8_t *MB_NONNULL arg, mb_sleepable_t *MB_NONNULL ctx)
    MB_REQUIRES(ctx) {
    uint32_t handle = rad_u32(arg, 0U);
    uint32_t op = rad_u32(arg, 8U);
    uint32_t flags = rad_u32(arg, 12U);
    uint64_t va = rad_u64(arg, 16U);
    uint64_t bo_off = rad_u64(arg, 24U);
    uint64_t map_size = rad_u64(arg, 32U);

    if (map_size == 0ULL || (va & 0xfffULL) != 0ULL || (map_size & 0xfffULL) != 0ULL ||
        (bo_off & 0xfffULL) != 0ULL || va < RAD_VA_MIN) {
        return MB_EINVAL;
    }

    mb_sleeplock_lock(&d->core_lock, ctx);
    rad_file_t *f = rad_find_file(d, icx->file_id, true);
    if (f == nullptr) {
        mb_sleeplock_unlock(&d->core_lock);
        return MB_ENOMEM;
    }
    mb_radeon_tables_t tbl = {
        .ctx = &f->vm,
        .alloc_table = rad_pt_alloc,
        .read_desc = rad_pt_read,
        .write_desc = rad_pt_write,
    };

    if (op == MB_AMDGPU_VA_UNMAP || op == MB_AMDGPU_VA_CLEAR) {
        mb_errno_t err = mb_radeon_is_rdna2(d->part)
                             ? mb_radeon_vm4_unmap(&tbl, f->vm.root_addr, va, map_size)
                             : mb_radeon_vm2_unmap(&tbl, f->vm.root_addr, va, map_size);
        mb_sleeplock_unlock(&d->core_lock);
        return err;
    }
    if (op != MB_AMDGPU_VA_MAP && op != MB_AMDGPU_VA_REPLACE) {
        mb_sleeplock_unlock(&d->core_lock);
        return MB_EINVAL;
    }

    /* Resolve BO (supports both GEM_CREATE BOs and PRIME-imported BOs!). */
    rad_bo_t *bo = rad_find_bo(f, handle);
    if (bo == nullptr) {
        mb_buffer_t *imp = icx->get_gem(icx->opaque, handle, nullptr);
        if (imp == nullptr) {
            mb_sleeplock_unlock(&d->core_lock);
            return MB_ENOENT;
        }
        size_t slot = RAD_MAX_BOS_PER_FILE;
        for (size_t i = 0U; i < RAD_MAX_BOS_PER_FILE; i++) {
            if (!f->bos[i].used) {
                slot = i;
                break;
            }
        }
        if (slot == RAD_MAX_BOS_PER_FILE) {
            mb_buffer_release(imp);
            mb_sleeplock_unlock(&d->core_lock);
            return MB_ENOSPC;
        }
        bo = &f->bos[slot];
        memset(bo, 0, sizeof(*bo));
        bo->used = true;
        bo->handle = handle;
        bo->size = imp->size;
        bo->domains = MB_AMDGPU_DOMAIN_GTT;
        bo->in_vram = false;
        bo->buf = imp;
        rad_register_global_bo(d, bo);
    }

    if (bo_off + map_size > bo->size) {
        mb_sleeplock_unlock(&d->core_lock);
        return MB_EINVAL;
    }
    size_t pages = (size_t)(map_size / MB_RAD_PAGE);
    if (pages > 1024U) {
        mb_sleeplock_unlock(&d->core_lock);
        return MB_EINVAL;
    }

    uint64_t *addrs = (uint64_t *)mb_kmalloc(pages * sizeof(uint64_t), 64U);
    if (addrs == nullptr) {
        mb_sleeplock_unlock(&d->core_lock);
        return MB_ENOMEM;
    }
    uint64_t base = rad_global_bo_base(d, bo->global_id);
    for (size_t i = 0U; i < pages; i++) {
        addrs[i] = base + bo_off + (uint64_t)i * MB_RAD_PAGE;
    }

    mb_radeon_vm_flags_t vm_f = {
        .readable = (flags & 0x2U) != 0U || (flags & 0xeU) == 0U,
        .writeable = (flags & 0x4U) != 0U,
        .executable = (flags & 0x8U) != 0U,
        .system = !bo->in_vram,
        .snooped = !bo->in_vram && ((bo->flags & MB_AMDGPU_GEM_CPU_GTT_USWC) == 0ULL),
        .mtype = MB_RAD_MTYPE_NC,
    };

    mb_errno_t err = mb_radeon_is_rdna2(d->part)
                         ? mb_radeon_vm4_map_pages(&tbl, f->vm.root_addr, va, addrs, pages, vm_f,
                                                   d->part == MB_RAD_PART_NAVI22, true)
                         : mb_radeon_vm2_map_pages(&tbl, f->vm.root_addr, va, addrs, pages, vm_f);
    mb_kfree(addrs, pages * sizeof(uint64_t), 64U);
    mb_sleeplock_unlock(&d->core_lock);
    return err;
}

static mb_errno_t rad_handle_bo_list(radeon_dev_t *MB_NONNULL d,
                                     const mb_drm_ioctl_ctx_t *MB_NONNULL icx,
                                     uint8_t *MB_NONNULL arg, mb_sleepable_t *MB_NONNULL ctx)
    MB_REQUIRES(ctx) {
    uint32_t op = rad_u32(arg, 0U);
    uint32_t lid = rad_u32(arg, 4U);
    uint32_t cnt = rad_u32(arg, 8U);
    uint32_t esz = rad_u32(arg, 12U);
    uint64_t uptr = rad_u64(arg, 16U);

    if (op != MB_AMDGPU_BO_LIST_DESTROY && (cnt > RAD_MAX_BO_LIST_ITEMS || esz < 8U || esz > 64U)) {
        return MB_EINVAL;
    }

    uint32_t handles[RAD_MAX_BO_LIST_ITEMS] = {};
    if (op != MB_AMDGPU_BO_LIST_DESTROY && cnt > 0U) {
        uint8_t raw[64];
        for (uint32_t i = 0U; i < cnt; i++) {
            mb_errno_t cerr = icx->copy_in(icx->opaque, raw, uptr + (uint64_t)i * esz, 8U);
            if (mb_is_err(cerr)) {
                return cerr;
            }
            handles[i] = rad_u32(raw, 0U);
        }
    }

    mb_sleeplock_lock(&d->core_lock, ctx);
    rad_file_t *f = rad_find_file(d, icx->file_id, true);
    if (f == nullptr) {
        mb_sleeplock_unlock(&d->core_lock);
        return MB_ENOMEM;
    }
    if (op == MB_AMDGPU_BO_LIST_CREATE) {
        for (size_t i = 0U; i < RAD_MAX_BO_LISTS; i++) {
            if (!f->bo_lists[i].used) {
                uint32_t h = f->next_bo_list_id++;
                f->bo_lists[i].used = true;
                f->bo_lists[i].handle = h;
                f->bo_lists[i].count = cnt;
                memcpy(f->bo_lists[i].bo_handles, handles, sizeof(uint32_t) * cnt);
                mb_sleeplock_unlock(&d->core_lock);
                memset(arg, 0, 24U);
                rad_put32(arg, 0U, h);
                return MB_OK;
            }
        }
        mb_sleeplock_unlock(&d->core_lock);
        return MB_ENOSPC;
    }
    for (size_t i = 0U; i < RAD_MAX_BO_LISTS; i++) {
        if (f->bo_lists[i].used && f->bo_lists[i].handle == lid) {
            if (op == MB_AMDGPU_BO_LIST_DESTROY) {
                f->bo_lists[i].used = false;
            } else if (op == MB_AMDGPU_BO_LIST_UPDATE) {
                f->bo_lists[i].count = cnt;
                memcpy(f->bo_lists[i].bo_handles, handles, sizeof(uint32_t) * cnt);
            }
            mb_sleeplock_unlock(&d->core_lock);
            memset(arg, 0, 24U);
            rad_put32(arg, 0U, lid);
            return MB_OK;
        }
    }
    mb_sleeplock_unlock(&d->core_lock);
    return MB_ENOENT;
}

static mb_errno_t rad_handle_cs(radeon_dev_t *MB_NONNULL d,
                                const mb_drm_ioctl_ctx_t *MB_NONNULL icx, uint8_t *MB_NONNULL arg,
                                mb_sleepable_t *MB_NONNULL ctx) MB_REQUIRES(ctx) {
    uint32_t ctx_id = rad_u32(arg, 0U);
    uint32_t bo_list_id = rad_u32(arg, 4U);
    uint32_t num_chunks = rad_u32(arg, 8U);
    uint64_t chunks_ua = rad_u64(arg, 16U);

    if (num_chunks == 0U || num_chunks > 16U) {
        return MB_EINVAL;
    }
    uint64_t chunk_ptrs[16] = {};
    mb_errno_t err = icx->copy_in(icx->opaque, chunk_ptrs, chunks_ua, num_chunks * sizeof(uint64_t));
    if (mb_is_err(err)) {
        return err;
    }

    struct {
        uint64_t va;
        uint32_t bytes;
        uint32_t ip;
        uint32_t ring;
    } ibs[8] = {};
    size_t ib_cnt = 0U;

    struct {
        uint32_t handle;
        bool timeline;
        uint64_t point;
    } out_syncs[8] = {};
    size_t out_sync_cnt = 0U;

    uint32_t inline_bos[RAD_MAX_BO_LIST_ITEMS] = {};
    uint32_t inline_bo_cnt = 0U;

    /* Parse all chunks before acquiring reset_lock/core_lock (so SYNCOBJ_IN waits never hold lock). */
    for (uint32_t i = 0U; i < num_chunks; i++) {
        uint8_t ch[16];
        err = icx->copy_in(icx->opaque, ch, chunk_ptrs[i], 16U);
        if (mb_is_err(err)) {
            return err;
        }
        uint32_t cid = rad_u32(ch, 0U);
        uint32_t len_dw = rad_u32(ch, 4U);
        uint64_t cdata = rad_u64(ch, 8U);

        if (cid == MB_AMDGPU_CHUNK_IB) {
            if (len_dw < 8U || ib_cnt >= 8U) {
                return MB_EINVAL;
            }
            uint8_t raw[32];
            err = icx->copy_in(icx->opaque, raw, cdata, 32U);
            if (mb_is_err(err)) {
                return err;
            }
            ibs[ib_cnt].va = rad_u64(raw, 8U);
            ibs[ib_cnt].bytes = rad_u32(raw, 16U);
            ibs[ib_cnt].ip = rad_u32(raw, 20U);
            ibs[ib_cnt].ring = rad_u32(raw, 28U);
            ib_cnt++;
        } else if (cid == MB_AMDGPU_CHUNK_SYNCOBJ_IN) {
            uint32_t n = len_dw;
            if (n > 8U) {
                n = 8U;
            }
            for (uint32_t k = 0U; k < n; k++) {
                uint32_t h = 0U;
                err = icx->copy_in(icx->opaque, &h, cdata + (uint64_t)k * 4U, 4U);
                if (mb_is_err(err)) {
                    return err;
                }
                err = icx->wait_syncobj(icx->opaque, h, false, 0ULL, 5000000000ULL, ctx);
                if (mb_is_err(err)) {
                    return err;
                }
            }
        } else if (cid == MB_AMDGPU_CHUNK_SYNCOBJ_TIMELINE_WAIT) {
            uint32_t n = len_dw / 4U;
            if (n > 8U) {
                n = 8U;
            }
            for (uint32_t k = 0U; k < n; k++) {
                uint8_t te[16];
                err = icx->copy_in(icx->opaque, te, cdata + (uint64_t)k * 16U, 16U);
                if (mb_is_err(err)) {
                    return err;
                }
                uint32_t h = rad_u32(te, 0U);
                uint64_t pt = rad_u64(te, 8U);
                err = icx->wait_syncobj(icx->opaque, h, pt != 0ULL, pt, 5000000000ULL, ctx);
                if (mb_is_err(err)) {
                    return err;
                }
            }
        } else if (cid == MB_AMDGPU_CHUNK_SYNCOBJ_OUT) {
            uint32_t n = len_dw;
            for (uint32_t k = 0U; k < n && out_sync_cnt < 8U; k++) {
                uint32_t h = 0U;
                err = icx->copy_in(icx->opaque, &h, cdata + (uint64_t)k * 4U, 4U);
                if (mb_is_err(err)) {
                    return err;
                }
                out_syncs[out_sync_cnt].handle = h;
                out_syncs[out_sync_cnt].timeline = false;
                out_syncs[out_sync_cnt].point = 0ULL;
                out_sync_cnt++;
            }
        } else if (cid == MB_AMDGPU_CHUNK_SYNCOBJ_TIMELINE_SIGNAL) {
            uint32_t n = len_dw / 4U;
            for (uint32_t k = 0U; k < n && out_sync_cnt < 8U; k++) {
                uint8_t te[16];
                err = icx->copy_in(icx->opaque, te, cdata + (uint64_t)k * 16U, 16U);
                if (mb_is_err(err)) {
                    return err;
                }
                out_syncs[out_sync_cnt].handle = rad_u32(te, 0U);
                out_syncs[out_sync_cnt].point = rad_u64(te, 8U);
                out_syncs[out_sync_cnt].timeline = (out_syncs[out_sync_cnt].point != 0ULL);
                out_sync_cnt++;
            }
        } else if (cid == MB_AMDGPU_CHUNK_BO_HANDLES && len_dw >= 6U) {
            uint8_t bh[24];
            err = icx->copy_in(icx->opaque, bh, cdata, 24U);
            if (mb_is_err(err)) {
                return err;
            }
            uint32_t bcnt = rad_u32(bh, 8U);
            uint32_t bsz = rad_u32(bh, 12U);
            uint64_t bptr = rad_u64(bh, 16U);
            if (bcnt > RAD_MAX_BO_LIST_ITEMS) {
                bcnt = RAD_MAX_BO_LIST_ITEMS;
            }
            if (bsz >= 8U && bptr != 0ULL) {
                for (uint32_t k = 0U; k < bcnt; k++) {
                    uint8_t ent[8];
                    if (mb_is_ok(icx->copy_in(icx->opaque, ent, bptr + (uint64_t)k * bsz, 8U))) {
                        inline_bos[inline_bo_cnt++] = rad_u32(ent, 0U);
                    }
                }
            }
        }
    }

    if (ib_cnt == 0U) {
        return MB_EINVAL;
    }

    uint32_t ip_type = ibs[0].ip;
    uint32_t req_ring = ibs[0].ring;
    int ridx = rad_engine_index(d->part, ip_type, req_ring);
    if (ridx < 0) {
        return MB_EINVAL;
    }

    mb_sleeplock_lock(&d->reset_lock, ctx);
    mb_sleeplock_lock(&d->core_lock, ctx);

    rad_file_t *f = rad_find_file(d, icx->file_id, false);
    rad_ctx_t *c = (f != nullptr) ? rad_find_ctx(f, ctx_id) : nullptr;
    if (f == nullptr || c == nullptr) {
        mb_sleeplock_unlock(&d->core_lock);
        mb_sleeplock_unlock(&d->reset_lock);
        return MB_EINVAL;
    }
    if (c->banned) {
        mb_sleeplock_unlock(&d->core_lock);
        mb_sleeplock_unlock(&d->reset_lock);
        return MB_ECANCELED;
    }

    /* Bind compute queue slot (clients share queues 0..3 per radeon.md §6). */
    uint32_t eff_ring = req_ring;
    if (ip_type == MB_AMDGPU_IP_COMPUTE && req_ring < 4U) {
        if (!c->compute_bound[req_ring]) {
            c->compute_queue[req_ring] = req_ring;
            c->compute_bound[req_ring] = true;
            d->compute_bound_cnt[req_ring]++;
        }
        eff_ring = c->compute_queue[req_ring];
        ridx = (int)(2U + eff_ring);
    }

    rad_ring_t *ring = &d->rings[ridx];
    uint32_t seq = ++ring->next_seq;
    uint64_t job_handle = (ip_type == MB_AMDGPU_IP_COMPUTE)
                              ? (((uint64_t)eff_ring << 32) | (uint64_t)seq)
                              : (uint64_t)seq;

    mb_fence_t *fence = nullptr;
    mb_fence_completer_t comp = {};
    err = mb_fence_create("amdgpu", "cs-job", seq, &fence, &comp);
    if (mb_is_err(err) || fence == nullptr) {
        mb_sleeplock_unlock(&d->core_lock);
        mb_sleeplock_unlock(&d->reset_lock);
        return mb_is_err(err) ? err : MB_ENOMEM;
    }

    /* Check if an earlier job on this ring is currently stalled (hang queue). */
    bool ring_stalled = false;
    for (size_t i = 0U; i < RAD_MAX_RING_JOBS; i++) {
        if (ring->jobs[i].used && ring->jobs[i].stalled) {
            ring_stalled = true;
            break;
        }
    }

    enum mb_radeon_exec_status est = MB_RAD_EXEC_DONE;
    if (ring_stalled) {
        est = MB_RAD_EXEC_STALLED;
    } else {
        d->sim.vm_tbl.ctx = &f->vm;
        for (size_t i = 0U; i < ib_cnt; i++) {
            uint64_t fva = 0ULL;
            est = mb_radeon_sim_exec_ib(&d->sim, f->vm.root_addr, ibs[i].ip, ibs[i].va,
                                        ibs[i].bytes, 65536U, &fva);
            if (est != MB_RAD_EXEC_DONE) {
                if (est == MB_RAD_EXEC_FAULT) {
                    mb_logf("  drmn%u: GPU VM fault in ctx %u at VA 0x%llx\n",
                            (unsigned int)d->unit, (unsigned int)ctx_id, (unsigned long long)fva);
                }
                break;
            }
        }
    }

    if (est == MB_RAD_EXEC_STALLED) {
        /* Queue on ring for watchdog recovery. */
        size_t jslot = RAD_MAX_RING_JOBS;
        for (size_t i = 0U; i < RAD_MAX_RING_JOBS; i++) {
            if (!ring->jobs[i].used) {
                jslot = i;
                break;
            }
        }
        if (jslot == RAD_MAX_RING_JOBS) {
            mb_fence_signal_ctx_t sctx = {};
            mb_fence_signal_enter(&sctx);
            mb_fence_fail(&comp, MB_EBUSY, &sctx);
            mb_fence_signal_leave(&sctx);
            mb_fence_release(fence);
            mb_sleeplock_unlock(&d->core_lock);
            mb_sleeplock_unlock(&d->reset_lock);
            return MB_EBUSY;
        }
        mb_fence_retain(fence);
        ring->jobs[jslot] = (rad_job_t){
            .used = true,
            .stalled = true,
            .file_id = icx->file_id,
            .ctx_id = ctx_id,
            .seq = seq,
            .handle = job_handle,
            .submitted_ns = mb_now_ns(),
            .ip_type = ip_type,
            .ib_va = ibs[0].va,
            .ib_bytes = ibs[0].bytes,
            .vm_root = f->vm.root_addr,
            .fence = fence,
            .comp = comp,
            .has_comp = true,
        };
    } else {
        /* Completed immediately (or faulted cleanly): signal fence under non-sleeping ctx. */
        if (seq > ring->done_seq) {
            ring->done_seq = seq;
        }
        mb_fence_signal_ctx_t sctx = {};
        mb_fence_signal_enter(&sctx);
        if (est == MB_RAD_EXEC_DONE) {
            mb_fence_signal(&comp, &sctx);
        } else {
            mb_fence_fail(&comp, MB_EFAULT, &sctx);
        }
        mb_fence_signal_leave(&sctx);
    }

    /* Attach job fence to any listed BOs (BO_LIST or inline BO_HANDLES). */
    if (bo_list_id != 0U) {
        for (size_t i = 0U; i < RAD_MAX_BO_LISTS; i++) {
            if (f->bo_lists[i].used && f->bo_lists[i].handle == bo_list_id) {
                for (uint32_t k = 0U; k < f->bo_lists[i].count; k++) {
                    rad_bo_t *bo = rad_find_bo(f, f->bo_lists[i].bo_handles[k]);
                    if (bo != nullptr) {
                        if (bo->last_fence != nullptr) {
                            mb_fence_release(bo->last_fence);
                        }
                        mb_fence_retain(fence);
                        bo->last_fence = fence;
                    }
                }
                break;
            }
        }
    }
    for (uint32_t k = 0U; k < inline_bo_cnt; k++) {
        rad_bo_t *bo = rad_find_bo(f, inline_bos[k]);
        if (bo != nullptr) {
            if (bo->last_fence != nullptr) {
                mb_fence_release(bo->last_fence);
            }
            mb_fence_retain(fence);
            bo->last_fence = fence;
        }
    }

    atomic_fetch_add_explicit(&d->drm.gpu_jobs, 1ULL, memory_order_relaxed);
    mb_sleeplock_unlock(&d->core_lock);
    mb_sleeplock_unlock(&d->reset_lock);

    for (size_t i = 0U; i < out_sync_cnt; i++) {
        (void)icx->signal_syncobj(icx->opaque, out_syncs[i].handle, out_syncs[i].timeline,
                                  out_syncs[i].point, fence);
    }
    mb_fence_release(fence);

    memset(arg, 0, 24U);
    rad_put64(arg, 0U, job_handle);
    return MB_OK;
}

static mb_errno_t rad_handle_wait_cs(radeon_dev_t *MB_NONNULL d, uint8_t *MB_NONNULL arg,
                                     mb_sleepable_t *MB_NONNULL ctx) MB_REQUIRES(ctx) {
    uint64_t handle = rad_u64(arg, 0U);
    uint64_t timeout_ns = rad_u64(arg, 8U);
    uint32_t ip_type = rad_u32(arg, 16U);
    uint32_t req_ring = rad_u32(arg, 24U);

    if (handle == 0ULL) {
        memset(arg, 0, 32U);
        rad_put64(arg, 0U, 0ULL);
        return MB_OK;
    }
    uint32_t seq = (uint32_t)(handle & 0xffffffffULL);
    if (ip_type == MB_AMDGPU_IP_COMPUTE) {
        req_ring = (uint32_t)(handle >> 32);
    }
    int ridx = rad_engine_index(d->part, ip_type, req_ring);
    if (ridx < 0) {
        return MB_EINVAL;
    }

    /* Check if job is still pending on ring; if so, wait on its fence. */
    mb_fence_t *wf = nullptr;
    mb_sleeplock_lock(&d->core_lock, ctx);
    rad_ring_t *ring = &d->rings[ridx];
    if (seq > ring->done_seq) {
        for (size_t i = 0U; i < RAD_MAX_RING_JOBS; i++) {
            if (ring->jobs[i].used && ring->jobs[i].seq == seq && ring->jobs[i].fence != nullptr) {
                mb_fence_retain(ring->jobs[i].fence);
                wf = ring->jobs[i].fence;
                break;
            }
        }
    }
    mb_sleeplock_unlock(&d->core_lock);

    bool timed_out = false;
    if (wf != nullptr) {
        /* Handle both relative duration (amdrender/amdhang) and absolute INT64_MAX (amdrender_si). */
        uint64_t wait_dur = (timeout_ns > 15000000000ULL) ? 15000000000ULL : timeout_ns;
        mb_errno_t werr = mb_fence_wait_ns(wf, wait_dur, ctx);
        mb_fence_release(wf);
        timed_out = (werr.code == MB_ETIMEDOUT.code);
    }

    memset(arg, 0, 32U);
    rad_put64(arg, 0U, timed_out ? 1ULL : 0ULL);
    return MB_OK;
}

static mb_errno_t rad_driver_ioctl(mb_drm_dev_t *MB_NONNULL dev,
                                   const mb_drm_ioctl_ctx_t *MB_NONNULL icx, uint8_t nr,
                                   void *MB_NONNULL raw_arg, size_t arg_len,
                                   mb_sleepable_t *MB_NONNULL ctx) MB_REQUIRES(ctx) {
    radeon_dev_t *d = (radeon_dev_t *)dev->drv_priv;
    if (d == nullptr || atomic_load_explicit(&d->gone, memory_order_acquire)) {
        return MB_ENXIO;
    }
    uint8_t *arg = (uint8_t *)raw_arg;
    uint8_t cmd = nr - 0x40U;

    switch (cmd) {
    case MB_AMDGPU_CMD_GEM_CREATE:
        if (arg_len < 32U) {
            return MB_EINVAL;
        }
        return rad_handle_gem_create(d, icx, arg, ctx);
    case MB_AMDGPU_CMD_GEM_MMAP:
        if (arg_len < 8U) {
            return MB_EINVAL;
        }
        return rad_handle_gem_mmap(d, icx, arg, ctx);
    case MB_AMDGPU_CMD_CTX:
        if (arg_len < 16U) {
            return MB_EINVAL;
        }
        return rad_handle_ctx(d, icx, arg, ctx);
    case MB_AMDGPU_CMD_BO_LIST:
        if (arg_len < 24U) {
            return MB_EINVAL;
        }
        return rad_handle_bo_list(d, icx, arg, ctx);
    case MB_AMDGPU_CMD_CS:
        if (arg_len < 24U) {
            return MB_EINVAL;
        }
        return rad_handle_cs(d, icx, arg, ctx);
    case MB_AMDGPU_CMD_INFO:
        if (arg_len < 32U) {
            return MB_EINVAL;
        }
        return rad_handle_info(d, icx, arg);
    case MB_AMDGPU_CMD_GEM_METADATA: {
        if (arg_len < 16U) {
            return MB_EINVAL;
        }
        uint32_t handle = rad_u32(arg, 0U);
        uint32_t op = rad_u32(arg, 4U);
        mb_sleeplock_lock(&d->core_lock, ctx);
        rad_file_t *f = rad_find_file(d, icx->file_id, false);
        rad_bo_t *bo = (f != nullptr) ? rad_find_bo(f, handle) : nullptr;
        if (bo == nullptr) {
            mb_sleeplock_unlock(&d->core_lock);
            return MB_ENOENT;
        }
        if (op == 1U /* SET */) {
            if (arg_len >= 24U) {
                bo->tiling_info = rad_u64(arg, 16U);
            }
        } else { /* GET */
            if (arg_len >= 24U) {
                rad_put64(arg, 16U, bo->tiling_info);
            }
        }
        mb_sleeplock_unlock(&d->core_lock);
        return MB_OK;
    }
    case MB_AMDGPU_CMD_GEM_WAIT_IDLE: {
        if (arg_len < 16U) {
            return MB_EINVAL;
        }
        uint32_t handle = rad_u32(arg, 0U);
        uint64_t timeout_ns = rad_u64(arg, 8U);
        mb_fence_t *fwait = nullptr;
        mb_sleeplock_lock(&d->core_lock, ctx);
        rad_file_t *f = rad_find_file(d, icx->file_id, false);
        rad_bo_t *bo = (f != nullptr) ? rad_find_bo(f, handle) : nullptr;
        if (bo != nullptr && bo->last_fence != nullptr) {
            mb_fence_retain(bo->last_fence);
            fwait = bo->last_fence;
        }
        mb_sleeplock_unlock(&d->core_lock);
        bool busy = false;
        if (fwait != nullptr) {
            uint64_t dur = (timeout_ns > 5000000000ULL) ? 5000000000ULL : timeout_ns;
            mb_errno_t werr = mb_fence_wait_ns(fwait, dur, ctx);
            mb_fence_release(fwait);
            busy = (werr.code == MB_ETIMEDOUT.code);
        }
        memset(arg, 0, 16U);
        rad_put64(arg, 0U, busy ? 1ULL : 0ULL);
        return MB_OK;
    }
    case MB_AMDGPU_CMD_GEM_VA:
        if (arg_len < 40U) {
            return MB_EINVAL;
        }
        return rad_handle_gem_va(d, icx, arg, ctx);
    case MB_AMDGPU_CMD_WAIT_CS:
        if (arg_len < 32U) {
            return MB_EINVAL;
        }
        return rad_handle_wait_cs(d, arg, ctx);
    case MB_AMDGPU_CMD_GEM_OP: {
        if (arg_len < 16U) {
            return MB_EINVAL;
        }
        uint32_t handle = rad_u32(arg, 0U);
        uint32_t op = rad_u32(arg, 4U);
        uint64_t val_ua = rad_u64(arg, 8U);
        if (op == 0U /* GET_GEM_CREATE_INFO */ && val_ua != 0ULL) {
            mb_sleeplock_lock(&d->core_lock, ctx);
            rad_file_t *f = rad_find_file(d, icx->file_id, false);
            rad_bo_t *bo = (f != nullptr) ? rad_find_bo(f, handle) : nullptr;
            uint8_t info[32] = {};
            if (bo != nullptr) {
                rad_put64(info, 0U, bo->size);
                rad_put64(info, 8U, MB_RAD_PAGE);
                rad_put64(info, 16U, bo->domains);
                rad_put64(info, 24U, bo->flags);
            }
            mb_sleeplock_unlock(&d->core_lock);
            if (bo == nullptr) {
                return MB_ENOENT;
            }
            return icx->copy_out(icx->opaque, info, val_ua, sizeof(info));
        }
        return MB_OK;
    }
    case MB_AMDGPU_CMD_WAIT_FENCES:
        memset(arg, 0, arg_len < 32U ? arg_len : 32U);
        return MB_OK;
    case MB_AMDGPU_CMD_VM:
        return MB_OK;
    case MB_AMDGPU_CMD_FENCE_TO_HANDLE: {
        if (arg_len < 32U) {
            return MB_EINVAL;
        }
        uint32_t what = rad_u32(arg, 24U);
        mb_fence_t *f = nullptr;
        mb_errno_t ferr = mb_fence_create_signalled("amdgpu", &f);
        if (mb_is_err(ferr) || f == nullptr) {
            return mb_is_err(ferr) ? ferr : MB_ENOMEM;
        }
        if (what == 1U /* SYNC_FILE_FD */) {
            int fd = -1;
            ferr = icx->install_sync_fd(icx->opaque, f, &fd);
            mb_fence_release(f);
            if (mb_is_err(ferr)) {
                return ferr;
            }
            rad_put32(arg, 0U, (uint32_t)fd);
            return MB_OK;
        }
        uint32_t h = 0U;
        ferr = icx->alloc_syncobj(icx->opaque, f, &h);
        mb_fence_release(f);
        if (mb_is_err(ferr)) {
            return ferr;
        }
        rad_put32(arg, 0U, h);
        return MB_OK;
    }
    case MB_AMDGPU_CMD_USERQ:
    case MB_AMDGPU_CMD_USERQ_SIGNAL:
    case MB_AMDGPU_CMD_USERQ_WAIT:
        /* No firmware user-queue scheduler on RDNA2 or Southern Islands. */
        return MB_EOPNOTSUPP;
    default:
        return MB_ENOTTY;
    }
}

static void rad_file_closed(mb_drm_dev_t *MB_NONNULL dev, uint64_t file_id) {
    radeon_dev_t *d = (radeon_dev_t *)dev->drv_priv;
    if (d == nullptr) {
        return;
    }
    mb_sleepable_t can_sleep = {};
    mb_sleepable_acquire(&can_sleep);
    mb_sleeplock_lock(&d->core_lock, &can_sleep);
    for (size_t i = 0U; i < RAD_MAX_FILES; i++) {
        if (d->files[i] != nullptr && d->files[i]->used && d->files[i]->file_id == file_id) {
            rad_release_file_locked(d, i);
            break;
        }
    }
    mb_sleeplock_unlock(&d->core_lock);
    mb_sleepable_release(&can_sleep);
}

static mb_errno_t rad_atomic_commit(mb_drm_dev_t *MB_NONNULL dev,
                                    const mb_kms_atomic_req_t *MB_NONNULL req,
                                    mb_buffer_t *MB_NULLABLE scanout_buf,
                                    mb_fence_t *MB_NULLABLE in_fence,
                                    mb_fence_t *MB_NULLABLE *MB_NULLABLE out_fence,
                                    mb_sleepable_t *MB_NONNULL ctx) MB_REQUIRES(ctx) {
    radeon_dev_t *d = (radeon_dev_t *)dev->drv_priv;
    if (d == nullptr || atomic_load_explicit(&d->gone, memory_order_acquire)) {
        return MB_ENXIO;
    }
    if (in_fence != nullptr) {
        (void)mb_fence_wait_ns(in_fence, 2000000000ULL, ctx);
    }
    if (scanout_buf != nullptr) {
        mb_buffer_sync_for_device(scanout_buf);
    }
    if (!req->test_only && req->crtc_count > 0U) {
        dev->mode_w = req->crtcs[0].mode_w;
        dev->mode_h = req->crtcs[0].mode_h;
        dev->refresh_mhz = req->crtcs[0].refresh_mhz;
        d->sim.vblank_count++;
        d->sim.ih_count++;
        atomic_fetch_add_explicit(&dev->commits, 1ULL, memory_order_relaxed);
    }
    if (out_fence != nullptr) {
        return mb_fence_create_signalled("amdgpu", out_fence);
    }
    return MB_OK;
}

static const mb_drm_ops_t g_radeon_drm_ops = {
    .atomic_commit = rad_atomic_commit,
    .gpu_submit = nullptr,
    .driver_ioctl = rad_driver_ioctl,
    .file_closed = rad_file_closed,
    .mmap_special = nullptr,
};

/* ---------------- Lease & Device Attach / Detach ---------------- */

static void rad_lease_stop(mb_lease_t *MB_NONNULL lease, void *MB_NULLABLE st,
                           enum mb_end_cause cause) {
    (void)lease;
    (void)cause;
    radeon_dev_t *d = (radeon_dev_t *)st;
    if (d != nullptr) {
        atomic_store_explicit(&d->gone, true, memory_order_release);
    }
}

static const mb_lease_ops_t g_rad_lease_ops = {
    .name = "amdgpu",
    .stop = rad_lease_stop,
    .fail_inflight = nullptr,
    .destroy = nullptr,
};

static void rad_revoke_pub(void *MB_NULLABLE ctx) {
    radeon_dev_t *d = (radeon_dev_t *)ctx;
    if (d != nullptr) {
        atomic_store_explicit(&d->gone, true, memory_order_release);
    }
}

static void rad_register_sysctls(radeon_dev_t *MB_NONNULL d);

static mb_errno_t rad_attach_unit(uint32_t unit, enum mb_radeon_part part,
                                  const mb_pci_dev_t *MB_NULLABLE pdev,
                                  mb_lease_t *MB_NONNULL parent_lease,
                                  mb_lease_t *MB_NULLABLE *MB_NULLABLE out_lease) {
    if (unit >= RAD_MAX_UNITS || g_radeon[unit] != nullptr) {
        return MB_EEXIST;
    }
    radeon_dev_t *d = (radeon_dev_t *)mb_kmalloc(sizeof(radeon_dev_t), alignof(radeon_dev_t));
    if (d == nullptr) {
        return MB_ENOMEM;
    }
    memset(d, 0, sizeof(*d));
    d->unit = unit;
    d->part = part;
    d->is_real_hw = (pdev != nullptr);
    d->has_pci = (pdev != nullptr);
    if (pdev != nullptr) {
        d->pdev = *pdev;
    }

    mb_sleeplock_init(&d->reset_lock, "rad-reset", MB_RANK_GPU);
    mb_sleeplock_init(&d->core_lock, "rad-core", MB_RANK_GPU + 1U);
    d->vram_lock = (mb_spinlock_t)MB_SPINLOCK_INIT_RANK(MB_RANK_GPU + 2U);
    d->state_lock = (mb_spinlock_t)MB_SPINLOCK_INIT_RANK(MB_RANK_GPU + 3U);
    mb_wait_list_init(&d->worker_wait);

    char lname[24];
    (void)mb_snprintf(lname, sizeof(lname), "drmn%u", (unsigned int)unit);
    mb_errno_t err = mb_lease_create(lname, parent_lease, &g_rad_lease_ops, &d->lease);
    if (mb_is_err(err) || d->lease == nullptr) {
        mb_kfree(d, sizeof(radeon_dev_t), alignof(radeon_dev_t));
        return mb_is_err(err) ? err : MB_ENOMEM;
    }
    mb_lease_set_state(d->lease, d);

    /* On physical AMD PCI hardware, map MMIO & doorbell bars under lease and clear BME at attach. */
    if (pdev != nullptr) {
        uint16_t cmd = mb_pci_cfg_read16(pdev, 0x04U);
        mb_pci_cfg_write16(pdev, 0x04U, (uint16_t)(cmd & ~0x0004U));
        uint32_t reg_bar = mb_radeon_is_rdna2(part) ? 5U : 2U;
        if (pdev->bar_pa[reg_bar] != 0ULL && pdev->bar_size[reg_bar] >= 4096ULL) {
            size_t msz = (size_t)((pdev->bar_size[reg_bar] > (1ULL << 20)) ? (1ULL << 20)
                                                                            : pdev->bar_size[reg_bar]);
            if (mb_is_ok(mb_lease_grant_regs(d->lease, "amd-mmio",
                                             (mb_paddr_t){ .raw = pdev->bar_pa[reg_bar] }, msz,
                                             MB_MEM_DEVICE, &d->mmio_regs))) {
                d->has_mmio = true;
            }
        }
        if (mb_radeon_is_rdna2(part) && pdev->bar_pa[2] != 0ULL && pdev->bar_size[2] >= 4096ULL) {
            if (mb_is_ok(mb_lease_grant_regs(d->lease, "amd-db",
                                             (mb_paddr_t){ .raw = pdev->bar_pa[2] }, 0x10000U,
                                             MB_MEM_DEVICE, &d->db_regs))) {
                d->has_db = true;
            }
        }
        mb_lease_set_bus_isolate(d->lease, mb_pci_isolate_dev, &d->pdev);
    }

    mb_radeon_default_device_info(part, &d->info);

    /* Parse synthetic IP discovery (RDNA2) and AtomBIOS VBIOS for both RDNA2 and SI. */
    if (mb_radeon_is_rdna2(part)) {
        uint8_t disc_buf[512];
        size_t dlen = mb_radeon_discovery_build_synth(part, disc_buf, sizeof(disc_buf));
        (void)mb_radeon_discovery_parse(disc_buf, dlen, &d->discovery);
    }
    d->vbios_len = mb_radeon_vbios_build_synth(part, d->vbios_rom, sizeof(d->vbios_rom));
    (void)mb_radeon_vbios_parse(d->vbios_rom, d->vbios_len, &d->vbios);

    /* Configure Near/Far VRAM pools matching AbyssBSD-v2 layouts. */
    if (part == MB_RAD_PART_RAPHAEL) {
        d->vram_total = 512ULL << 20;
        d->vram_visible = 256ULL << 20;
        mb_radeon_vram_init(&d->vram, 224ULL << 20, 256ULL << 20, 0ULL, 0ULL);
    } else if (part == MB_RAD_PART_NAVI22) {
        d->vram_total = 12272ULL << 20;
        d->vram_visible = 256ULL << 20;
        mb_radeon_vram_init(&d->vram, 172ULL << 20, 256ULL << 20, 256ULL << 20, 12252ULL << 20);
    } else { /* Tahiti XT / FirePro D700 */
        d->vram_total = 6144ULL << 20;
        d->vram_visible = 256ULL << 20;
        mb_radeon_vram_init(&d->vram, 64ULL << 20, 200ULL << 20, 256ULL << 20, 6144ULL << 20);
    }

    mb_radeon_sim_mem_t smem = {
        .ctx = d,
        .read_mem = rad_sim_read_mem,
        .write_mem = rad_sim_write_mem,
    };
    mb_radeon_tables_t stbl = {
        .ctx = nullptr,
        .alloc_table = rad_pt_alloc,
        .read_desc = rad_pt_read,
        .write_desc = rad_pt_write,
    };
    mb_radeon_sim_init(&d->sim, part, smem, stbl);

    char pubname[32];
    (void)mb_snprintf(pubname, sizeof(pubname), "drm:amdgpu%u", (unsigned int)unit);
    (void)mb_lease_grant_pub(d->lease, pubname, rad_revoke_pub, d, &d->pub_grant_id);
    mb_lease_mark_live(d->lease);

    mb_drm_dev_t *drm = &d->drm;
    drm->has_card = true;
    drm->has_render = true;
    drm->card_minor = UINT32_MAX;
    drm->render_minor = UINT32_MAX;
    drm->kind = MB_DRM_DEV_RADEON;
    drm->caps = MB_DRM_CAP_MODESET | MB_DRM_CAP_RENDER | MB_DRM_CAP_PRIME | MB_DRM_CAP_SYNCOBJ |
                MB_DRM_CAP_ATOMIC;
    drm->island_id = mb_power_island_find("gpu-mali");
    drm->version_major = 3;
    drm->version_minor = 64;
    drm->version_patchlevel = 0;
    memcpy(drm->name, "amdgpu", 7U);
    memcpy(drm->desc, "AMD GPU", 8U);
    if (pdev != nullptr) {
        (void)mb_snprintf(drm->busid, sizeof(drm->busid), "pci:0000:%02x:%02x.%u", pdev->bus,
                          pdev->dev, pdev->func);
    } else {
        (void)mb_snprintf(drm->busid, sizeof(drm->busid), "pci:0000:%02x:00.0",
                          (part == MB_RAD_PART_TAHITI) ? 6U : 12U);
    }
    drm->mode_w = (part == MB_RAD_PART_TAHITI) ? 2560U : 1920U;
    drm->mode_h = (part == MB_RAD_PART_TAHITI) ? 1440U : 1080U;
    drm->refresh_mhz = 60000U;
    drm->lease = d->lease;
    drm->ops = &g_radeon_drm_ops;
    drm->drv_priv = d;

    d->active = true;
    g_radeon[unit] = d;

    char tname[24];
    (void)mb_snprintf(tname, sizeof(tname), "amdgpu-%u", (unsigned int)unit);
    (void)mb_thread_spawn(tname, rad_worker_main, d, MB_PRIO_NORMAL, MB_CPU_NONE, &d->worker_thread);

    err = mb_accel_drm_register(drm);
    if (mb_is_err(err)) {
        atomic_store_explicit(&d->exit_worker, true, memory_order_release);
        if (d->worker_thread != nullptr) {
            mb_sleepable_t cs = {};
            mb_sleepable_acquire(&cs);
            mb_thread_join(d->worker_thread, &cs);
            mb_sleepable_release(&cs);
            d->worker_thread = nullptr;
        }
        g_radeon[unit] = nullptr;
        mb_lease_end(d->lease, MB_END_FAILED);
        mb_kfree(d, sizeof(radeon_dev_t), alignof(radeon_dev_t));
        return err;
    }

    if (out_lease != nullptr) {
        *out_lease = d->lease;
    }
    rad_register_sysctls(d);
    mb_logf("  drm: drmn%u: %s (amdgpu 3.64.0, VRAM=%llu MiB, card%u/renderD%u)\n",
            (unsigned int)unit, mb_radeon_part_name(part),
            (unsigned long long)(d->vram_total >> 20), (unsigned int)drm->card_minor,
            (unsigned int)drm->render_minor);
    return MB_OK;
}

static void rad_detach_unit(uint32_t unit, uint32_t *MB_NONNULL out_rem) {
    radeon_dev_t *d = g_radeon[unit];
    if (d == nullptr) {
        return;
    }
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
    for (size_t ridx = 0U; ridx < MB_RAD_SIM_MAX_RINGS; ridx++) {
        rad_ring_t *r = &d->rings[ridx];
        for (size_t i = 0U; i < RAD_MAX_RING_JOBS; i++) {
            if (r->jobs[i].used) {
                rad_complete_job_fence(&r->jobs[i], MB_ENXIO);
                if (r->jobs[i].fence != nullptr) {
                    mb_fence_release(r->jobs[i].fence);
                    r->jobs[i].fence = nullptr;
                }
                r->jobs[i].used = false;
            }
        }
    }
    for (size_t i = 0U; i < RAD_MAX_FILES; i++) {
        if (d->files[i] != nullptr) {
            rad_release_file_locked(d, i);
        }
    }
    mb_sleeplock_unlock(&d->core_lock);
    mb_sleeplock_unlock(&d->reset_lock);

    mb_lease_t *l = d->lease;
    g_radeon[unit] = nullptr;
    d->lease = nullptr;
    d->drm.lease = nullptr;
    if (l != nullptr) {
        mb_lease_end(l, MB_END_ASKED);
        *out_rem += mb_lease_ledger_count(l);
    }
    mb_kfree(d, sizeof(radeon_dev_t), alignof(radeon_dev_t));
    mb_sleepable_release(&can_sleep);
}

/* ---------------- Dynamic PCI Driver Registration & Module Hooks ---------------- */

static bool rad_pci_match(const mb_pci_dev_t *MB_NONNULL dev) {
    return mb_radeon_match_pci(dev->vendor_id, dev->device_id, nullptr);
}

static mb_errno_t rad_pci_attach(const mb_pci_dev_t *MB_NONNULL dev,
                                 mb_lease_t *MB_NONNULL parent_lease,
                                 mb_lease_t *MB_NULLABLE *MB_NULLABLE out_dev_lease) {
    enum mb_radeon_part part = MB_RAD_PART_RAPHAEL;
    if (!mb_radeon_match_pci(dev->vendor_id, dev->device_id, &part)) {
        return MB_ENODEV;
    }
    for (uint32_t u = 0U; u < RAD_MAX_UNITS; u++) {
        if (g_radeon[u] == nullptr) {
            return rad_attach_unit(u, part, dev, parent_lease, out_dev_lease);
        }
    }
    return MB_ENOSPC;
}

static const mb_pci_driver_ops_t g_radeon_pci_drv = {
    .name = "amdgpu",
    .match = rad_pci_match,
    .attach = rad_pci_attach,
};

mb_errno_t mb_radeon_module_load(mb_lease_t *MB_NONNULL mod_lease) {
    if (!g_pci_drv_registered) {
        if (mb_is_ok(mb_pci_register_driver(&g_radeon_pci_drv, mod_lease))) {
            g_pci_drv_registered = true;
        }
    }
    /* If no physical AMD PCI GPU matched (e.g., QEMU), attach both RDNA2 Raphael and
     * Southern Islands FirePro D700 (Tahiti XT) simulated cards for full 3-ISA verification. */
    if (g_radeon[0] == nullptr && g_radeon[1] == nullptr) {
        mb_errno_t e0 = rad_attach_unit(0U, MB_RAD_PART_RAPHAEL, nullptr, mod_lease, nullptr);
        if (mb_is_err(e0)) {
            return e0;
        }
        mb_errno_t e1 = rad_attach_unit(1U, MB_RAD_PART_TAHITI, nullptr, mod_lease, nullptr);
        if (mb_is_err(e1)) {
            uint32_t rem = 0U;
            rad_detach_unit(0U, &rem);
            return e1;
        }
    }
    return MB_OK;
}

mb_errno_t mb_radeon_module_unload(uint32_t *MB_NONNULL out_ledger_rem) {
    uint32_t rem = 0U;
    for (uint32_t u = 0U; u < RAD_MAX_UNITS; u++) {
        rad_detach_unit(u, &rem);
    }
    if (g_pci_drv_registered) {
        mb_pci_unregister_driver(&g_radeon_pci_drv);
        g_pci_drv_registered = false;
    }
    *out_ledger_rem = rem;
    return MB_OK;
}

/* ---------------- Dynamic Sysctl Diagnostics & Control ---------------- */

enum {
    RAD_SYSCTL_DESC = 0,
    RAD_SYSCTL_CHIP = 1,
    RAD_SYSCTL_VRAM = 2,
    RAD_SYSCTL_IRQ = 3,
    RAD_SYSCTL_RESETS = 4,
    RAD_SYSCTL_CHIP_RESET = 5,
    RAD_SYSCTL_DPM = 6,
    RAD_SYSCTL_PLIMIT = 7,
    RAD_SYSCTL_SINK = 8,
};

static mb_errno_t rad_sysctl_handler(void *MB_NULLABLE opaque, uint32_t arg,
                                     mb_sysctl_req_t *MB_NONNULL req,
                                     mb_sleepable_t *MB_NONNULL ctx) MB_REQUIRES(ctx) {
    radeon_dev_t *d = (radeon_dev_t *)opaque;
    if (d == nullptr || atomic_load_explicit(&d->gone, memory_order_acquire)) {
        return MB_ENXIO;
    }
    switch (arg) {
    case RAD_SYSCTL_DESC:
        return mb_sysctl_out_str(req, mb_radeon_part_name(d->part));
    case RAD_SYSCTL_CHIP: {
        char buf[128];
        (void)mb_snprintf(buf, sizeof(buf), "id=0x%x family=%u cu=%u rb=%u card%u renderD%u",
                          (unsigned int)d->info.device_id, (unsigned int)d->info.family,
                          (unsigned int)d->info.cu_active_number,
                          (unsigned int)d->info.num_rb_pipes, (unsigned int)d->drm.card_minor,
                          (unsigned int)d->drm.render_minor);
        return mb_sysctl_out_str(req, buf);
    }
    case RAD_SYSCTL_VRAM: {
        mb_spin_lock(&d->vram_lock);
        uint64_t nu = d->vram.near_pool.used_bytes;
        uint64_t nt = d->vram.near_pool.total_bytes;
        uint64_t fu = d->vram.far_pool.used_bytes;
        uint64_t ft = d->vram.far_pool.total_bytes;
        mb_spin_unlock(&d->vram_lock);
        char buf[128];
        (void)mb_snprintf(buf, sizeof(buf), "total=%llu MiB near=%llu/%llu KiB far=%llu/%llu MiB",
                          (unsigned long long)(d->vram_total >> 20), (unsigned long long)(nu >> 10),
                          (unsigned long long)(nt >> 10), (unsigned long long)(fu >> 20),
                          (unsigned long long)(ft >> 20));
        return mb_sysctl_out_str(req, buf);
    }
    case RAD_SYSCTL_IRQ:
        return mb_sysctl_out_u64(req, d->sim.ih_count);
    case RAD_SYSCTL_RESETS:
        return mb_sysctl_out_u64(req, (uint64_t)d->sim.ring_resets + (uint64_t)d->sim.chip_resets);
    case RAD_SYSCTL_CHIP_RESET: {
        int32_t v = 0;
        if (mb_sysctl_in_i32(req, &v) && v != 0) {
            mb_sleeplock_lock(&d->reset_lock, ctx);
            mb_sleeplock_lock(&d->core_lock, ctx);
            rad_full_chip_reset_locked(d, false);
            mb_sleeplock_unlock(&d->core_lock);
            mb_sleeplock_unlock(&d->reset_lock);
        }
        return mb_sysctl_out_i32(req, 0);
    }
    case RAD_SYSCTL_DPM: {
        char buf[128];
        mb_spin_lock(&d->state_lock);
        if (d->part == MB_RAD_PART_TAHITI && d->sim.si_plan.level_count > 0U) {
            uint8_t lv_idx =
                d->sim.si_plan.low_only ? 0U : (uint8_t)(d->sim.si_plan.level_count - 1U);
            mb_radeon_si_level_t lv = d->sim.si_plan.levels[lv_idx];
            bool pl = d->sim.si_plimit;
            bool lo = d->sim.si_plan.low_only;
            mb_spin_unlock(&d->state_lock);
            (void)mb_snprintf(buf, sizeof(buf),
                              "sclk=%u MHz mclk=%u MHz vddc=%u mV plimit=%u low_only=%u",
                              (unsigned int)(lv.engine_10khz / 100U),
                              (unsigned int)(lv.memory_10khz / 100U), (unsigned int)lv.vddc_mv,
                              (unsigned int)pl, (unsigned int)lo);
            return mb_sysctl_out_str(req, buf);
        }
        mb_spin_unlock(&d->state_lock);
        (void)mb_snprintf(buf, sizeof(buf), "sclk=%llu MHz mclk=%llu MHz gfxoff=0 (clock_held)",
                          (unsigned long long)(d->info.max_engine_clock / 1000ULL),
                          (unsigned long long)(d->info.max_memory_clock / 1000ULL));
        return mb_sysctl_out_str(req, buf);
    }
    case RAD_SYSCTL_PLIMIT: {
        int32_t v = 0;
        if (mb_sysctl_in_i32(req, &v)) {
            mb_spin_lock(&d->state_lock);
            d->sim.si_plimit = (v != 0);
            if (d->part == MB_RAD_PART_TAHITI) {
                mb_radeon_si_env_t env = {
                    .displays_known = true,
                    .display_count = 1U,
                    .blank_us = 461U,
                    .dispclk_10khz = 0U,
                    .platform_limit = d->sim.si_plimit,
                    .temp_mc = d->sim.temp_mc,
                    .prev_gpu_too_hot = d->sim.si_plan.gpu_too_hot,
                };
                (void)mb_radeon_si_dpm_plan(&d->sim.si_pp, &env, &d->sim.si_plan);
            }
            mb_spin_unlock(&d->state_lock);
        }
        mb_spin_lock(&d->state_lock);
        int32_t cur = d->sim.si_plimit ? 1 : 0;
        mb_spin_unlock(&d->state_lock);
        return mb_sysctl_out_i32(req, cur);
    }
    case RAD_SYSCTL_SINK: {
        char buf[128];
        (void)mb_snprintf(buf, sizeof(buf), "%s %ux%u@%uHz vblanks=%u",
                          (d->part == MB_RAD_PART_TAHITI) ? "DP-6" : "HDMI-A-1",
                          (unsigned int)d->drm.mode_w, (unsigned int)d->drm.mode_h,
                          (unsigned int)(d->drm.refresh_mhz / 1000U),
                          (unsigned int)d->sim.vblank_count);
        return mb_sysctl_out_str(req, buf);
    }
    default:
        return MB_ENOENT;
    }
}

static void rad_register_sysctls(radeon_dev_t *MB_NONNULL d) {
    static const struct {
        const char *leaf;
        const char *descr;
        enum mb_sysctl_type type;
        uint32_t flags;
        uint32_t arg;
    } k_nodes[] = {
        { "%desc", "AMD Radeon device description", MB_SYSCTL_STRING, MB_SYSCTL_RD,
          RAD_SYSCTL_DESC },
        { "chip", "AMD Radeon chip and IP discovery summary", MB_SYSCTL_STRING, MB_SYSCTL_RD,
          RAD_SYSCTL_CHIP },
        { "vram", "AMD Radeon VRAM near/far usage", MB_SYSCTL_STRING, MB_SYSCTL_RD,
          RAD_SYSCTL_VRAM },
        { "irq", "AMD Radeon interrupt ring count", MB_SYSCTL_U64, MB_SYSCTL_RD, RAD_SYSCTL_IRQ },
        { "resets", "AMD Radeon ring and chip reset count", MB_SYSCTL_U64, MB_SYSCTL_RD,
          RAD_SYSCTL_RESETS },
        { "chip_reset", "Trigger full chip reset on AMD Radeon device", MB_SYSCTL_INT,
          MB_SYSCTL_RD | MB_SYSCTL_WR, RAD_SYSCTL_CHIP_RESET },
        { "dpm", "AMD Radeon power management clocks and state", MB_SYSCTL_STRING, MB_SYSCTL_RD,
          RAD_SYSCTL_DPM },
        { "plimit", "Platform power limit state for AMD Radeon device", MB_SYSCTL_INT,
          MB_SYSCTL_RD | MB_SYSCTL_WR, RAD_SYSCTL_PLIMIT },
        { "sink", "AMD Radeon connected display sink", MB_SYSCTL_STRING, MB_SYSCTL_RD,
          RAD_SYSCTL_SINK },
    };
    char sname[MB_SYSCTL_NAME_MAX];
    for (size_t i = 0U; i < MB_ARRAY_LEN(k_nodes); i++) {
        (void)mb_snprintf(sname, sizeof(sname), "dev.drmn.%u.%s", (unsigned int)d->unit,
                          k_nodes[i].leaf);
        mb_sysctl_desc_t desc = {
            .name = sname,
            .descr = k_nodes[i].descr,
            .type = k_nodes[i].type,
            .flags = k_nodes[i].flags,
            .handler = rad_sysctl_handler,
            .opaque = d,
            .arg = k_nodes[i].arg,
            .lease = d->lease,
        };
        (void)mb_sysctl_register(&desc, nullptr);
    }
}
