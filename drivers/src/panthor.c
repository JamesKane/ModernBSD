/* SPDX-License-Identifier: BSD-2-Clause */
/* Copyright (c) 2026, James R Kane */
/*
 * Track G4: Native C23 Arm Mali-G720-Immortalis ("panthor") CSF GPU Driver
 * (docs/lld/panthor.md). Sourced from clean-room panthor specification and
 * AbyssBSD-v2's BSD-2-Clause panthor driver. Zero raw-boundary lines.
 *
 * Implements:
 *   - Real CIX Sky1 5-step power-on sequence (SCMI domain 21 SMC 0xC2000001,
 *     SCMI clocks 31/32/272/30, GPUP CIXH5001 power gates, S5 reset line 9
 *     without touching gpu_rcsu_reset 119, RCSU PGCTRL bit 0) + QEMU register-
 *     faithful Mali-G720 CSF + 4-level LPAE MMU simulator fallback.
 *   - Full Panthor 1.6 DRM UAPI (0x40..0x4e) + LATEST_FLUSH_ID mmap page.
 *   - Lazy MCU boot (first request or dev.panthor.0.mcu_boot=1, never at attach).
 *   - 50 ms idle autosuspend (group suspend -> cache flush -> MCU halt/stop ->
 *     AS 0 unbind -> L2 down -> soft reset -> power off; full reload on wake).
 *   - 10 ms turn scheduler (mb_panthor_plan) with 100 ms starvation boost.
 *   - 5 s per-queue job watchdog (mb_panthor_watch_look + 4-at-once held_back).
 *   - MMU fault slot disable BEFORE core_lock (deadlock-free).
 *   - Firmware hang recovery (reset first, STATE_TIMEDOUT|STATE_INNOCENT, keep
 *     suspended groups, retain stuck memory if reset fails).
 *   - Tiler heaps with CS_TILER_OOM chunk growth.
 *   - Seamless M8 zero-copy dma-buf compositing (MB_DRM_NR_MB_COMPOSITE).
 */

#include <arch/platform.h>
#include <core/accel.h>
#include <core/dma.h>
#include <core/exec.h>
#include <core/lease.h>
#include <core/mem.h>
#include <core/power.h>
#include <core/sysctl.h>
#include <drivers/accel.h>
#include <drivers/platform.h>
#include <lib/panthor.h>
#include <mb/log.h>
#include <mb/mem.h>
#include <mb/mmio.h>
#include <stdatomic.h>

/* ---------------- Panthor 1.6 UAPI Constants ---------------- */

constexpr uint8_t PT_UAPI_DEV_QUERY = 0x40U;
constexpr uint8_t PT_UAPI_VM_CREATE = 0x41U;
constexpr uint8_t PT_UAPI_VM_DESTROY = 0x42U;
constexpr uint8_t PT_UAPI_VM_BIND = 0x43U;
constexpr uint8_t PT_UAPI_VM_GET_STATE = 0x44U;
constexpr uint8_t PT_UAPI_BO_CREATE = 0x45U;
constexpr uint8_t PT_UAPI_BO_MMAP_OFFSET = 0x46U;
constexpr uint8_t PT_UAPI_GROUP_CREATE = 0x47U;
constexpr uint8_t PT_UAPI_GROUP_DESTROY = 0x48U;
constexpr uint8_t PT_UAPI_GROUP_SUBMIT = 0x49U;
constexpr uint8_t PT_UAPI_GROUP_GET_STATE = 0x4aU;
constexpr uint8_t PT_UAPI_TILER_HEAP_CREATE = 0x4bU;
constexpr uint8_t PT_UAPI_TILER_HEAP_DESTROY = 0x4cU;
constexpr uint8_t PT_UAPI_BO_SET_LABEL = 0x4dU;
constexpr uint8_t PT_UAPI_SET_USER_MMIO_OFFSET = 0x4eU;

constexpr uint32_t PT_QUERY_GPU_INFO = 0U;
constexpr uint32_t PT_QUERY_CSIF_INFO = 1U;
constexpr uint32_t PT_QUERY_TIMESTAMP_INFO = 2U;
constexpr uint32_t PT_QUERY_GROUP_PRIORITIES_INFO = 3U;

constexpr uint64_t PT_USER_MMIO_64 = 1ULL << 56;
constexpr uint64_t PT_USER_MMIO_32 = 1ULL << 43;

constexpr uint32_t PT_SYNC_TYPE_MASK = 0xffU;
constexpr uint32_t PT_SYNC_BINARY = 0U;
constexpr uint32_t PT_SYNC_TIMELINE = 1U;
constexpr uint32_t PT_SYNC_SIGNAL = 1U << 31;

constexpr uint32_t PT_BIND_ASYNC = 1U;
constexpr uint32_t PT_MAP_READONLY = 1U << 0;
constexpr uint32_t PT_MAP_NOEXEC = 1U << 1;
constexpr uint32_t PT_MAP_UNCACHED = 1U << 2;
constexpr uint32_t PT_OP_TYPE_MASK = 0xfU << 28;
constexpr uint32_t PT_OP_MAP = 0U;
constexpr uint32_t PT_OP_UNMAP = 1U << 28;
constexpr uint32_t PT_OP_SYNC_ONLY = 2U << 28;

constexpr uint32_t PT_BO_NO_MMAP = 1U << 0;
constexpr uint32_t PT_BO_WB_MMAP = 1U << 1;

constexpr uint32_t PT_STATE_TIMEDOUT = 1U << 0;
constexpr uint32_t PT_STATE_FATAL_FAULT = 1U << 1;
constexpr uint32_t PT_STATE_INNOCENT = 1U << 2;

/* Driver bounds & timing */
constexpr uint64_t PT_IDLE_TIMEOUT_NS = 50000000ULL;    /* 50 ms idle autosuspend */
constexpr uint64_t PT_PING_INTERVAL_NS = 12000000000ULL; /* 12 s firmware ping */
constexpr uint64_t PT_MCU_HOST_VA = 0x05000000ULL;
constexpr uint64_t PT_MCU_HOST_END = 0x08000000ULL;

constexpr size_t PT_MAX_FILES = 8U;
constexpr size_t PT_MAX_VMS_PER_FILE = 8U;
constexpr size_t PT_MAX_GROUPS_PER_FILE = 32U;
constexpr size_t PT_MAX_QUEUES_PER_GROUP = 8U;
constexpr size_t PT_MAX_PENDING_JOBS = 16U;
constexpr size_t PT_MAX_MAPPINGS = 64U;
constexpr size_t PT_MAX_PT_PAGES = 128U;
constexpr size_t PT_MAX_RETIRED_KBOS = 96U;
constexpr size_t PT_MAX_HEAPS = 16U;
constexpr size_t PT_MAX_HEAP_CHUNKS = 16U;
constexpr size_t PT_MAX_BO_FLAGS = 64U;
constexpr size_t PT_MAX_CSG_SLOTS = 8U;
constexpr size_t PT_MAX_AS_SLOTS = 8U;
constexpr size_t PT_MAX_CLOSED_QUEUE = 16U;

/* Little-endian field accessors for UAPI structs */
static inline uint32_t uapi_u32(const uint8_t *MB_NONNULL b, size_t off) {
    return (uint32_t)b[off] | ((uint32_t)b[off + 1U] << 8) | ((uint32_t)b[off + 2U] << 16) |
           ((uint32_t)b[off + 3U] << 24);
}
static inline uint64_t uapi_u64(const uint8_t *MB_NONNULL b, size_t off) {
    return (uint64_t)uapi_u32(b, off) | ((uint64_t)uapi_u32(b, off + 4U) << 32);
}
static inline void uapi_put32(uint8_t *MB_NONNULL b, size_t off, uint32_t v) {
    b[off] = (uint8_t)(v & 0xffU);
    b[off + 1U] = (uint8_t)((v >> 8) & 0xffU);
    b[off + 2U] = (uint8_t)((v >> 16) & 0xffU);
    b[off + 3U] = (uint8_t)((v >> 24) & 0xffU);
}
static inline void uapi_put64(uint8_t *MB_NONNULL b, size_t off, uint64_t v) {
    uapi_put32(b, off, (uint32_t)(v & 0xffffffffULL));
    uapi_put32(b, off + 4U, (uint32_t)(v >> 32));
}

/* ---------------- Driver Data Structures ---------------- */

enum pt_power_phase : uint8_t {
    PT_PWR_OFF = 0,
    PT_PWR_ON = 1,
    PT_PWR_FAULTED = 2,
    PT_PWR_CLOSED = 3,
};

enum pt_gstate : uint8_t {
    PT_GSTATE_CREATED = 0,
    PT_GSTATE_ACTIVE = 1,
    PT_GSTATE_TERMINATED = 2,
};

typedef struct {
    mb_dma_map_t dma;
    uint64_t va;
    bool active;
} pt_kbo_t;

typedef struct {
    mb_dma_map_t pages[PT_MAX_PT_PAGES];
    size_t count;
    uint64_t root_pa;
} pt_pagetables_t;

typedef struct {
    uint64_t next;
    uint64_t end;
} pt_va_range_t;

typedef struct {
    bool used;
    uint64_t va;
    uint64_t len;
    mb_buffer_t *MB_NULLABLE gem;
} pt_mapping_t;

typedef struct {
    bool used;
    pt_kbo_t chunks[PT_MAX_HEAP_CHUNKS];
    size_t chunk_count;
    uint64_t chunk_size;
    uint32_t max_chunks;
    uint32_t target_in_flight;
} pt_heap_t;

typedef struct {
    bool used;
    uint32_t id;
    pt_pagetables_t pt;
    uint8_t va_bits;
    uint64_t user_end;
    pt_va_range_t krange;
    int32_t as_slot; /* -1 if unbound */
    bool unusable;
    bool faulted;
    bool destroyed;
    uint32_t users;
    pt_mapping_t mappings[PT_MAX_MAPPINGS];
    bool has_heap_pool;
    pt_kbo_t heap_pool;
    pt_heap_t heaps[PT_MAX_HEAPS];
    pt_kbo_t retired[PT_MAX_RETIRED_KBOS];
    size_t retired_count;
} pt_vm_t;

typedef struct {
    bool used;
    uint64_t seq;
    mb_fence_completer_t comp;
} pt_pending_job_t;

typedef struct {
    pt_kbo_t ring;
    pt_kbo_t io; /* offset 0: input page (insert/extract), offset 0x1000: output page (extract) */
    uint8_t priority;
    uint64_t insert;
    uint64_t seq;
    mb_fence_t *MB_NULLABLE last_fence;
    mb_panthor_watch_t watch;
    pt_pending_job_t pending[PT_MAX_PENDING_JOBS];
} pt_queue_t;

typedef struct {
    bool used;
    uint32_t handle;
    uint32_t vm_id;
    size_t queue_count;
    pt_queue_t queues[PT_MAX_QUEUES_PER_GROUP];
    int32_t slot; /* -1 if not resident */
    uint8_t priority;
    uint64_t used_clock;
    uint8_t csg_priority;
    uint64_t ran;
    bool active;
    bool leaving;
    uint64_t leaving_since;
    bool suspended;
    enum pt_gstate state;
    uint64_t compute;
    uint64_t fragment;
    uint64_t tiler;
    uint8_t max_cores[3];
    pt_kbo_t suspend;
    pt_kbo_t protm;
    pt_kbo_t syncs; /* 16 bytes per queue: [0..8)=seq, [8..12)=error */
    uint32_t fatal_queues;
    bool timedout;
    bool innocent;
} pt_group_t;

typedef struct {
    bool used;
    uint64_t file_id;
    uint64_t user_mmio;
    pt_vm_t *MB_NULLABLE vms[PT_MAX_VMS_PER_FILE];
    pt_group_t *MB_NULLABLE groups[PT_MAX_GROUPS_PER_FILE];
    uint32_t bo_handles[PT_MAX_BO_FLAGS];
    uint32_t bo_flags[PT_MAX_BO_FLAGS];
    size_t bo_flag_count;
} pt_file_t;

typedef struct {
    bool active;
    mb_panthor_csf_iface_t iface;
    pt_pagetables_t pt;
    pt_kbo_t sections[MB_PT_FW_MAX_SECTIONS];
    mb_panthor_fw_section_t layout[MB_PT_FW_MAX_SECTIONS];
    size_t section_count;
    size_t shared_idx;
    uint8_t *MB_NULLABLE file_buf;
    size_t file_len;
    bool file_from_kmalloc;
    pt_va_range_t host_va;
    char git_sha[48];
    pt_kbo_t stale[32];
    size_t stale_count;
} pt_booted_fw_t;

typedef struct {
    bool valid;
    uint64_t file_id;
    uint32_t id;
} pt_slot_owner_t;

typedef struct {
    mb_drm_dev_t drm;
    mb_lease_t *MB_NULLABLE lease;
    uint32_t pub_grant_id;
    bool is_real_hw;
    bool has_rcsu;
    bool has_s5_reset;
    mb_live_regs_t gpu_regs;
    mb_live_regs_t rcsu_regs;
    mb_live_regs_t s5_reset_regs;
    mb_panthor_sim_t sim;
    mb_panthor_regs_t regs;
    mb_memview_t dma_view;
    mb_panthor_info_t info;
    uint64_t core_hz;
    uint64_t timer_hz;

    /* Lock hierarchy: power_lock (rank 3) -> core_lock (rank 4) -> events_lock (rank 5) -> lock */
    mb_sleeplock_t power_lock;
    mb_sleeplock_t core_lock;
    mb_sleeplock_t events_lock;
    mb_spinlock_t state_lock;

    /* Runtime power state */
    enum pt_power_phase power_phase;
    uint32_t power_holds;
    uint64_t idle_since_ns;
    mb_power_hold_t island_hold;
    atomic_uint_least64_t slept_count;

    /* Firmware & core scheduler state (protected by core_lock) */
    pt_booted_fw_t fw;
    pt_file_t *MB_NULLABLE files[PT_MAX_FILES];
    pt_slot_owner_t csg_slots[PT_MAX_CSG_SLOTS];
    pt_slot_owner_t as_slots[PT_MAX_AS_SLOTS];
    uint64_t lru_clock;
    uint64_t turned_ns;
    uint64_t looked_ns;
    uint64_t went_ahead_ns;
    bool ahead;
    bool waiting;

    /* Fault / hang / lifecycle flags */
    atomic_bool gone;
    atomic_bool exit_worker;
    atomic_bool stuck;
    atomic_bool boot_failed;
    atomic_bool boot_requested;
    atomic_bool hung;
    atomic_uint_least64_t resets;
    atomic_uint_least32_t mmu_mask;
    atomic_uint_least32_t pending_irq_lines;
    atomic_uint_least64_t deadline_ns;
    atomic_uint_least64_t tick_ns;

    char boot_fail_why[64] MB_GUARDED_BY(state_lock);
    char mcu_status_str[128] MB_GUARDED_BY(state_lock);
    char hang_why[64] MB_GUARDED_BY(state_lock);
    uint64_t closed_files[PT_MAX_CLOSED_QUEUE] MB_GUARDED_BY(state_lock);
    size_t closed_count MB_GUARDED_BY(state_lock);
    mb_wait_list_t worker_wait MB_GUARDED_BY(state_lock);

    mb_thread_t *MB_NULLABLE worker_thread;
    mb_vm_object_t *MB_NULLABLE flush_page;
} panthor_dev_t;

static panthor_dev_t *MB_NULLABLE g_panthor = nullptr;
static bool g_saved_has_hw_gpu = false;
static mb_reg_range_t g_saved_rcsu_range = {};
static mb_reg_range_t g_saved_gpu_range = {};
static mb_reg_range_t g_saved_s5_range = {};
static uint32_t g_saved_irqs[3] = {};
static uint8_t g_saved_irq_cnt = 0U;

/* ---------------- Register, Delay, Shared-Memory, & Physical Accessors ---------------- */

static uint32_t hw_regs_read32(void *MB_NULLABLE ctx, uint32_t off) {
    panthor_dev_t *d = (panthor_dev_t *)ctx;
    mb_live_regs_acquire(&d->gpu_regs);
    uint32_t v = mb_reg_read32(&d->gpu_regs, ((mb_reg_ro32_t){ .offset = off }));
    mb_live_regs_release(&d->gpu_regs);
    return v;
}

static void hw_regs_write32(void *MB_NULLABLE ctx, uint32_t off, uint32_t v) {
    panthor_dev_t *d = (panthor_dev_t *)ctx;
    mb_live_regs_acquire(&d->gpu_regs);
    mb_reg_write32(&d->gpu_regs, ((mb_reg_rw32_t){ .offset = off }), v);
    mb_live_regs_release(&d->gpu_regs);
}

static void pt_delay_cb(void *MB_NULLABLE ctx, uint32_t us) {
    (void)ctx;
    mb_delay_us(us);
}

static const mb_panthor_delay_t g_pt_delay = {
    .ctx = nullptr,
    .delay_us = pt_delay_cb,
};

static bool sim_phys_in_ram(uint64_t pa, size_t len) {
    const mb_boot_mem_t *bm = mb_mem_boot_info();
    uint64_t end = 0ULL;
    if (len == 0U || ckd_add(&end, pa, (uint64_t)len)) {
        return false;
    }
    for (size_t i = 0U; i < bm->ram_count; i++) {
        uint64_t rbase = bm->ram_runs[i].base;
        uint64_t rend = rbase + bm->ram_runs[i].len;
        if (pa >= rbase && end <= rend) {
            return true;
        }
    }
    return false;
}

static bool sim_phys_read(void *MB_NULLABLE ctx, uint64_t pa, void *MB_NONNULL dst, size_t len) {
    (void)ctx;
    if (!sim_phys_in_ram(pa, len)) {
        return false;
    }
    const void *src = mb_mem_phys_to_va((mb_paddr_t){ pa });
    memcpy(dst, src, len);
    return true;
}

static bool sim_phys_write(void *MB_NULLABLE ctx, uint64_t pa, const void *MB_NONNULL src,
                           size_t len) {
    (void)ctx;
    if (!sim_phys_in_ram(pa, len)) {
        return false;
    }
    void *dst = mb_mem_phys_to_va((mb_paddr_t){ pa });
    memcpy(dst, src, len);
    return true;
}

static void pt_wake_worker(panthor_dev_t *MB_NONNULL d) {
    mb_spin_lock(&d->state_lock);
    mb_wait_wake_all(&d->worker_wait);
    mb_spin_unlock(&d->state_lock);
}

static void pt_sim_on_irq(void *MB_NULLABLE ctx, uint32_t line) {
    panthor_dev_t *d = (panthor_dev_t *)ctx;
    if (d == nullptr || line >= 3U) {
        return;
    }
    atomic_fetch_or_explicit(&d->pending_irq_lines, 1U << line, memory_order_release);
    pt_wake_worker(d);
}

/* Shared-section accessor for lib/panthor/csf */
static uint32_t pt_shared_read32(void *MB_NULLABLE ctx, size_t off) {
    const pt_kbo_t *sh = (const pt_kbo_t *)ctx;
    if (sh == nullptr || sh->dma.cpu_va == nullptr || off + 4U > sh->dma.len) {
        return 0U;
    }
    const uint8_t *p = (const uint8_t *)sh->dma.cpu_va;
    return uapi_u32(p, off);
}

static void pt_shared_write32(void *MB_NULLABLE ctx, size_t off, uint32_t v) {
    pt_kbo_t *sh = (pt_kbo_t *)ctx;
    if (sh == nullptr || sh->dma.cpu_va == nullptr || off + 4U > sh->dma.len) {
        return;
    }
    uint8_t *p = (uint8_t *)sh->dma.cpu_va;
    uapi_put32(p, off, v);
}

static mb_panthor_shared_t pt_fw_shared(pt_booted_fw_t *MB_NONNULL fw) {
    pt_kbo_t *sh = &fw->sections[fw->shared_idx];
    return (mb_panthor_shared_t){
        .ctx = sh,
        .len = sh->dma.len,
        .read32 = pt_shared_read32,
        .write32 = pt_shared_write32,
    };
}

static inline uint64_t pt_kbo_rd64(const pt_kbo_t *MB_NONNULL k, size_t off) {
    if (!k->active || k->dma.cpu_va == nullptr || off + 8U > k->dma.len) {
        return 0ULL;
    }
    return uapi_u64((const uint8_t *)k->dma.cpu_va, off);
}

static inline void pt_kbo_wr64(pt_kbo_t *MB_NONNULL k, size_t off, uint64_t v) {
    if (!k->active || k->dma.cpu_va == nullptr || off + 8U > k->dma.len) {
        return;
    }
    uapi_put64((uint8_t *)k->dma.cpu_va, off, v);
}

static inline void pt_kbo_wr32(pt_kbo_t *MB_NONNULL k, size_t off, uint32_t v) {
    if (!k->active || k->dma.cpu_va == nullptr || off + 4U > k->dma.len) {
        return;
    }
    uapi_put32((uint8_t *)k->dma.cpu_va, off, v);
}

static void pt_ring_global_db(panthor_dev_t *MB_NONNULL d) {
    atomic_thread_fence(memory_order_seq_cst);
    mb_pt_write32(&d->regs, MB_PT_DOORBELL_BASE, 1U);
}

static void pt_ring_csg_db(panthor_dev_t *MB_NONNULL d, uint32_t slot) {
    atomic_thread_fence(memory_order_seq_cst);
    mb_pt_write32(&d->regs, MB_PT_DOORBELL_BASE + (slot + 1U) * MB_PT_DOORBELL_STRIDE, 1U);
}

/* ---------------- LPAE Page-Table Memory Adapter ---------------- */

typedef struct {
    panthor_dev_t *MB_NONNULL dev;
    pt_pagetables_t *MB_NONNULL pt;
} pt_table_ctx_t;

static bool pt_tbl_alloc(void *MB_NULLABLE ctx, uint64_t *MB_NONNULL out_pa) {
    pt_table_ctx_t *tc = (pt_table_ctx_t *)ctx;
    if (tc == nullptr || tc->dev->lease == nullptr || tc->pt->count >= PT_MAX_PT_PAGES) {
        return false;
    }
    mb_dma_map_t *slot = &tc->pt->pages[tc->pt->count];
    memset(slot, 0, sizeof(*slot));
    if (mb_is_err(mb_dma_alloc_coherent(tc->dev->lease, &tc->dev->dma_view, 4096U, slot))) {
        return false;
    }
    if (slot->cpu_va != nullptr) {
        memset(slot->cpu_va, 0, 4096U);
    }
    tc->pt->count++;
    *out_pa = slot->bus_addr.raw;
    return true;
}

static uint64_t pt_tbl_read(void *MB_NULLABLE ctx, uint64_t table_pa, size_t idx) {
    const pt_table_ctx_t *tc = (const pt_table_ctx_t *)ctx;
    if (tc == nullptr || idx >= 512U) {
        return 0ULL;
    }
    for (size_t i = 0U; i < tc->pt->count; i++) {
        if (tc->pt->pages[i].bus_addr.raw == table_pa && tc->pt->pages[i].cpu_va != nullptr) {
            return uapi_u64((const uint8_t *)tc->pt->pages[i].cpu_va, idx * 8U);
        }
    }
    return 0ULL;
}

static void pt_tbl_write(void *MB_NULLABLE ctx, uint64_t table_pa, size_t idx, uint64_t desc) {
    pt_table_ctx_t *tc = (pt_table_ctx_t *)ctx;
    if (tc == nullptr || idx >= 512U) {
        return;
    }
    for (size_t i = 0U; i < tc->pt->count; i++) {
        if (tc->pt->pages[i].bus_addr.raw == table_pa && tc->pt->pages[i].cpu_va != nullptr) {
            uapi_put64((uint8_t *)tc->pt->pages[i].cpu_va, idx * 8U, desc);
            return;
        }
    }
}

static mb_errno_t pt_pagetables_init(panthor_dev_t *MB_NONNULL d, pt_pagetables_t *MB_NONNULL pt) {
    memset(pt, 0, sizeof(*pt));
    pt_table_ctx_t tc = { .dev = d, .pt = pt };
    if (!pt_tbl_alloc(&tc, &pt->root_pa)) {
        return MB_ENOMEM;
    }
    return MB_OK;
}

static void pt_pagetables_free(panthor_dev_t *MB_NONNULL d, pt_pagetables_t *MB_NONNULL pt) {
    if (d->lease == nullptr || atomic_load_explicit(&d->stuck, memory_order_acquire)) {
        return;
    }
    for (size_t i = 0U; i < pt->count; i++) {
        mb_dma_free_coherent(d->lease, &pt->pages[i], true);
    }
    pt->count = 0U;
    pt->root_pa = 0ULL;
}

static void pt_kbo_free(panthor_dev_t *MB_NONNULL d, pt_kbo_t *MB_NONNULL k) {
    if (!k->active) {
        return;
    }
    if (d->lease != nullptr && !atomic_load_explicit(&d->stuck, memory_order_acquire)) {
        mb_dma_free_coherent(d->lease, &k->dma, true);
    }
    k->active = false;
    k->va = 0ULL;
}

static void pt_mark_hung(panthor_dev_t *MB_NONNULL d, const char *MB_NONNULL why) {
    mb_spin_lock(&d->state_lock);
    if (!atomic_load_explicit(&d->hung, memory_order_acquire)) {
        size_t n = strnlen(why, sizeof(d->hang_why) - 1U);
        memcpy(d->hang_why, why, n);
        d->hang_why[n] = '\0';
        atomic_store_explicit(&d->hung, true, memory_order_release);
    }
    mb_wait_wake_all(&d->worker_wait);
    mb_spin_unlock(&d->state_lock);
}

static mb_errno_t pt_as_update_begin(panthor_dev_t *MB_NONNULL d, int32_t as_slot, uint64_t start,
                                     uint64_t end) {
    if (as_slot < 0) {
        return MB_OK;
    }
    mb_errno_t err = mb_panthor_mmu_lock(&d->regs, &g_pt_delay, (uint32_t)as_slot, start, end);
    if (mb_is_err(err)) {
        pt_mark_hung(d, "address space lock");
    }
    return err;
}

static mb_errno_t pt_as_update_end(panthor_dev_t *MB_NONNULL d, int32_t as_slot) {
    if (as_slot < 0) {
        return MB_OK;
    }
    mb_errno_t ferr = mb_panthor_flush(&d->regs, &g_pt_delay, MB_PT_FLUSH_PAGE_TABLES);
    mb_errno_t uerr =
        mb_panthor_mmu_command(&d->regs, &g_pt_delay, (uint32_t)as_slot, MB_PT_AS_CMD_UNLOCK);
    if (mb_is_err(uerr)) {
        pt_mark_hung(d, "address space unlock");
        return uerr;
    }
    if (mb_is_err(ferr)) {
        pt_mark_hung(d, "cache flush");
        return ferr;
    }
    return MB_OK;
}

static bool pt_va_take(pt_va_range_t *MB_NONNULL r, uint64_t size, uint64_t *MB_NONNULL out_va) {
    uint64_t aligned = (size + 4095ULL) & ~4095ULL;
    uint64_t align = (aligned >= 0x200000ULL) ? 0x200000ULL : 0x1000ULL;
    uint64_t va = (r->next + align - 1ULL) & ~(align - 1ULL);
    uint64_t end = 0ULL;
    if (ckd_add(&end, va, aligned) || end > r->end) {
        return false;
    }
    r->next = end;
    *out_va = va;
    return true;
}

static mb_errno_t pt_kbo_alloc_map(panthor_dev_t *MB_NONNULL d, pt_pagetables_t *MB_NONNULL pt,
                                   int32_t as_slot, uint8_t va_bits, pt_va_range_t *MB_NONNULL rng,
                                   uint64_t size, mb_panthor_map_t m, pt_kbo_t *MB_NONNULL out) {
    memset(out, 0, sizeof(*out));
    uint64_t aligned = (size + 4095ULL) & ~4095ULL;
    if (aligned == 0ULL || aligned > (16ULL * 1024ULL * 1024ULL) || d->lease == nullptr) {
        return MB_EINVAL;
    }
    uint64_t va = 0ULL;
    if (!pt_va_take(rng, aligned, &va)) {
        return MB_ENOMEM;
    }
    mb_errno_t err = mb_dma_alloc_coherent(d->lease, &d->dma_view, (size_t)aligned, &out->dma);
    if (mb_is_err(err)) {
        return err;
    }
    if (out->dma.cpu_va != nullptr) {
        memset(out->dma.cpu_va, 0, (size_t)aligned);
    }
    out->va = va;
    out->active = true;

    err = pt_as_update_begin(d, as_slot, va, va + aligned);
    if (mb_is_ok(err)) {
        pt_table_ctx_t tc = { .dev = d, .pt = pt };
        mb_panthor_tables_t tbl = {
            .ctx = &tc,
            .alloc_table = pt_tbl_alloc,
            .read_desc = pt_tbl_read,
            .write_desc = pt_tbl_write,
        };
        mb_errno_t merr =
            mb_panthor_mmu_map(&tbl, pt->root_pa, va_bits, va, out->dma.bus_addr.raw, aligned, m);
        mb_errno_t eerr = pt_as_update_end(d, as_slot);
        err = mb_is_err(merr) ? merr : eerr;
    }
    if (mb_is_err(err)) {
        /* Keep memory if hardware AS command hung; otherwise safe to free. */
        if (!atomic_load_explicit(&d->hung, memory_order_acquire)) {
            pt_kbo_free(d, out);
        }
        return err;
    }
    return MB_OK;
}

static void pt_mcu_kbo_free(panthor_dev_t *MB_NONNULL d, pt_kbo_t *MB_NONNULL k) {
    if (!k->active || !d->fw.active) {
        return;
    }
    uint64_t va = k->va;
    uint64_t len = (uint64_t)k->dma.len;
    mb_errno_t err = pt_as_update_begin(d, 0, va, va + len);
    if (mb_is_ok(err)) {
        pt_table_ctx_t tc = { .dev = d, .pt = &d->fw.pt };
        mb_panthor_tables_t tbl = {
            .ctx = &tc,
            .alloc_table = pt_tbl_alloc,
            .read_desc = pt_tbl_read,
            .write_desc = pt_tbl_write,
        };
        (void)mb_panthor_mmu_unmap(&tbl, d->fw.pt.root_pa, mb_pt_info_va_bits(&d->info), va, len);
        err = pt_as_update_end(d, 0);
    }
    if (mb_is_ok(err)) {
        pt_kbo_free(d, k);
    } else if (d->fw.stale_count < MB_ARRAY_LEN(d->fw.stale)) {
        d->fw.stale[d->fw.stale_count++] = *k;
        k->active = false;
    }
}

/* ---------------- Sky1 5-Step Hardware Power Sequence ---------------- */

static void pt_sky1_hw_power_on(panthor_dev_t *MB_NONNULL d) {
    if (!d->is_real_hw) {
        d->sim.rcsu_pgctrl |= 0x1ffdu;
        return;
    }
    /* Step 1: SCMI power domain 21 ON via TF-A SMC 0xC2000001 (or generic SCMI peer). */
    (void)arch_smc_call(MB_PT_SKY1_SCMI_SMC_FID, MB_PT_SKY1_SCMI_SMC_SHMEM_PA >> 12,
                        MB_PT_SKY1_SCMI_SMC_SHMEM_PA & 0xfffULL, 0ULL);
    (void)mb_scmi_power_set(MB_PT_SKY1_PD_GPU, 0U);

    /* Step 3: GPUP power gates + SRAM repair on RCSU PGCTRL (0x218). */
    if (d->has_rcsu) {
        mb_live_regs_acquire(&d->rcsu_regs);
        uint32_t pg =
            mb_reg_read32(&d->rcsu_regs, ((mb_reg_ro32_t){ .offset = MB_PT_SKY1_RCSU_PGCTRL }));
        mb_reg_write32(&d->rcsu_regs, ((mb_reg_rw32_t){ .offset = MB_PT_SKY1_RCSU_PGCTRL }),
                       pg | 0x1ffcU);
        mb_live_regs_release(&d->rcsu_regs);
    }

    /* Step 4: S5 reset line 9 (0x400 bit 6) pulsed low 20 us. NEVER touch gpu_rcsu_reset (119)! */
    if (d->has_s5_reset) {
        uint32_t off = 0U, bit = 0U;
        if (mb_panthor_sky1_s5_reset_bit(MB_PT_SKY1_RST_GPU, &off, &bit)) {
            mb_live_regs_acquire(&d->s5_reset_regs);
            uint32_t v = mb_reg_read32(&d->s5_reset_regs, ((mb_reg_ro32_t){ .offset = off }));
            mb_reg_write32(&d->s5_reset_regs, ((mb_reg_rw32_t){ .offset = off }),
                           v & ~(1U << bit));
            mb_delay_us(20U);
            mb_reg_write32(&d->s5_reset_regs, ((mb_reg_rw32_t){ .offset = off }), v | (1U << bit));
            mb_live_regs_release(&d->s5_reset_regs);
        }
    }

    /* Step 5: Q-channel clock gating (RCSU PGCTRL bit 0). */
    if (d->has_rcsu) {
        mb_live_regs_acquire(&d->rcsu_regs);
        uint32_t pg =
            mb_reg_read32(&d->rcsu_regs, ((mb_reg_ro32_t){ .offset = MB_PT_SKY1_RCSU_PGCTRL }));
        mb_reg_write32(&d->rcsu_regs, ((mb_reg_rw32_t){ .offset = MB_PT_SKY1_RCSU_PGCTRL }),
                       pg | 1U);
        mb_live_regs_release(&d->rcsu_regs);
    }
}

/* ---------------- Firmware Boot, Restart, & Stop ---------------- */

static void pt_set_mcu_status(panthor_dev_t *MB_NONNULL d, const char *MB_NONNULL s) {
    mb_spin_lock(&d->state_lock);
    size_t n = strnlen(s, sizeof(d->mcu_status_str) - 1U);
    memcpy(d->mcu_status_str, s, n);
    d->mcu_status_str[n] = '\0';
    mb_spin_unlock(&d->state_lock);
}

static void pt_fill_section(pt_kbo_t *MB_NONNULL k, const uint8_t *MB_NONNULL file,
                            const mb_panthor_fw_section_t *MB_NONNULL sec) {
    if (!k->active || k->dma.cpu_va == nullptr) {
        return;
    }
    size_t dlen = (size_t)(sec->data_end - sec->data_start);
    if (dlen > k->dma.len) {
        dlen = k->dma.len;
    }
    if (dlen > 0U) {
        memcpy(k->dma.cpu_va, file + sec->data_start, dlen);
    }
    if (dlen < k->dma.len) {
        memset((uint8_t *)k->dma.cpu_va + dlen, 0, k->dma.len - dlen);
    }
}

static mb_errno_t pt_fw_bring_up(panthor_dev_t *MB_NONNULL d, mb_sleepable_t *MB_NONNULL ctx)
    MB_REQUIRES(ctx) {
    mb_panthor_sky1_program_sysc(&d->regs);
    mb_errno_t err =
        mb_panthor_l2_power_up(&d->regs, &g_pt_delay, mb_panthor_sky1_coherency(&d->info));
    if (mb_is_err(err)) {
        return err;
    }
    err = mb_panthor_mmu_enable(&d->regs, &g_pt_delay, 0U, d->fw.pt.root_pa,
                                mb_panthor_mmu_memattr(false),
                                mb_panthor_mmu_transcfg(mb_pt_info_va_bits(&d->info), false));
    if (mb_is_err(err)) {
        return err;
    }
    atomic_fetch_or_explicit(&d->mmu_mask, 1U, memory_order_release);

    mb_pt_write32(&d->regs, MB_PT_REG_JOB_INT + MB_PT_INT_CLEAR, UINT32_MAX);
    mb_pt_write32(&d->regs, MB_PT_REG_MCU_CONTROL, MB_PT_MCU_CTRL_AUTO);

    bool booted = false;
    for (uint32_t i = 0U; i < 200U; i++) {
        if ((mb_pt_read32(&d->regs, MB_PT_REG_JOB_INT + MB_PT_INT_RAWSTAT) &
             MB_PT_JOB_INT_GLOBAL) != 0U) {
            booted = true;
            break;
        }
        mb_delay_us(10U);
    }
    if (!booted) {
        for (uint32_t i = 0U; i < 500U; i++) {
            if ((mb_pt_read32(&d->regs, MB_PT_REG_JOB_INT + MB_PT_INT_RAWSTAT) &
                 MB_PT_JOB_INT_GLOBAL) != 0U) {
                booted = true;
                break;
            }
            mb_sleep_ms(1ULL, ctx);
        }
    }
    if (!booted) {
        return MB_ETIMEDOUT;
    }
    mb_pt_write32(&d->regs, MB_PT_REG_JOB_INT + MB_PT_INT_CLEAR, UINT32_MAX);

    mb_panthor_shared_t sh = pt_fw_shared(&d->fw);
    mb_panthor_csf_iface_t iface = {};
    err = mb_panthor_csf_discover(&sh, &iface);
    if (mb_is_err(err)) {
        return err;
    }
    mb_panthor_csf_configure(&sh, &iface, d->info.shader_present, d->core_hz);
    pt_ring_global_db(d);
    bool ok = false;
    for (uint32_t i = 0U; i < 200U; i++) {
        if (mb_panthor_csf_acked(&sh, &iface, MB_PT_GLB_CONFIG_BITS)) {
            ok = true;
            break;
        }
        mb_delay_us(10U);
    }
    if (!ok) {
        return MB_ETIMEDOUT;
    }
    mb_panthor_csf_ping(&sh, &iface);
    pt_ring_global_db(d);
    ok = false;
    for (uint32_t i = 0U; i < 200U; i++) {
        if (mb_panthor_csf_acked(&sh, &iface, MB_PT_GLB_REQ_PING)) {
            ok = true;
            break;
        }
        mb_delay_us(10U);
    }
    if (!ok) {
        return MB_ETIMEDOUT;
    }
    d->fw.iface = iface;
    return MB_OK;
}

static bool pt_fw_stop(panthor_dev_t *MB_NONNULL d, mb_sleepable_t *MB_NONNULL ctx)
    MB_REQUIRES(ctx) {
    if (d->fw.active && d->fw.iface.groups != 0U) {
        mb_panthor_shared_t sh = pt_fw_shared(&d->fw);
        mb_panthor_csf_request_halt(&sh, &d->fw.iface);
        pt_ring_global_db(d);
        for (uint32_t i = 0U; i < 200U; i++) {
            if (mb_panthor_csf_halted(&sh, &d->fw.iface,
                                      mb_pt_read32(&d->regs, MB_PT_REG_MCU_STATUS))) {
                break;
            }
            mb_delay_us(10U);
        }
    }
    mb_pt_write32(&d->regs, MB_PT_REG_JOB_INT + MB_PT_INT_MASK, 0U);
    mb_pt_write32(&d->regs, MB_PT_REG_MCU_CONTROL, MB_PT_MCU_CTRL_DISABLE);
    bool clean = false;
    for (uint32_t i = 0U; i < 200U; i++) {
        if (mb_pt_read32(&d->regs, MB_PT_REG_MCU_STATUS) == MB_PT_MCU_STATUS_DISABLED) {
            clean = true;
            break;
        }
        mb_delay_us(10U);
    }
    (void)ctx;
    if (clean) {
        clean = mb_is_ok(mb_panthor_flush(&d->regs, &g_pt_delay, MB_PT_FLUSH_PAGE_TABLES)) &&
                mb_is_ok(mb_panthor_mmu_disable(&d->regs, &g_pt_delay, 0U));
    }
    if (clean) {
        (void)mb_panthor_l2_power_down(&d->regs, &g_pt_delay);
    }
    return mb_is_ok(mb_panthor_soft_reset(&d->regs, &g_pt_delay));
}

static mb_errno_t pt_fw_restart(panthor_dev_t *MB_NONNULL d, mb_sleepable_t *MB_NONNULL ctx)
    MB_REQUIRES(ctx) {
    if (!d->fw.active || d->fw.file_buf == nullptr) {
        return MB_ENODEV;
    }
    for (size_t i = 0U; i < d->fw.section_count; i++) {
        pt_fill_section(&d->fw.sections[i], d->fw.file_buf, &d->fw.layout[i]);
    }
    return pt_fw_bring_up(d, ctx);
}

/* Forward declarations for power/recovery helpers */
static mb_errno_t pt_power_wake(panthor_dev_t *MB_NONNULL d, mb_sleepable_t *MB_NONNULL ctx)
    MB_REQUIRES(ctx);
static void pt_power_release(panthor_dev_t *MB_NONNULL d, mb_sleepable_t *MB_NONNULL ctx)
    MB_REQUIRES(ctx);
static bool pt_recover_locked(panthor_dev_t *MB_NONNULL d, mb_sleepable_t *MB_NONNULL ctx)
    MB_REQUIRES(ctx);
static bool pt_group_idle(const pt_group_t *MB_NONNULL g);
static void pt_sync_queue_fences(pt_group_t *MB_NONNULL g);
static void pt_fail_queues(pt_group_t *MB_NONNULL g, uint32_t mask, mb_errno_t err);
static void pt_finish_queues(pt_group_t *MB_NONNULL g, uint32_t mask, mb_errno_t err);
static void pt_slot_events(panthor_dev_t *MB_NONNULL d, uint32_t bits, bool off);

static mb_errno_t pt_ensure_booted(panthor_dev_t *MB_NONNULL d, mb_sleepable_t *MB_NONNULL ctx)
    MB_REQUIRES(ctx) {
    if (atomic_load_explicit(&d->gone, memory_order_acquire) ||
        atomic_load_explicit(&d->boot_failed, memory_order_acquire)) {
        return MB_ENODEV;
    }
    mb_sleeplock_lock(&d->core_lock, ctx);
    bool already = d->fw.active;
    mb_sleeplock_unlock(&d->core_lock);
    if (already) {
        return MB_OK;
    }

    /* Read firmware image from VFS BEFORE holding any driver lock. */
    char rel[64];
    (void)mb_panthor_fw_path(mb_pt_arch_major(d->info.gpu_id), mb_pt_arch_minor(d->info.gpu_id),
                             rel, sizeof(rel));
    uint8_t *file_buf = nullptr;
    size_t file_len = 0U;
    bool from_kmalloc = false;
    mb_errno_t rerr = mb_accel_read_firmware(rel, &file_buf, &file_len, ctx);
    if (mb_is_ok(rerr) && file_buf != nullptr) {
        from_kmalloc = true;
    } else if (!d->is_real_hw) {
        /* Simulated Mali-G720 in QEMU: synthesize spec-valid mali_csffw.bin image. */
        file_buf = (uint8_t *)mb_kmalloc(512U, 64U);
        if (file_buf == nullptr) {
            return MB_ENOMEM;
        }
        file_len = mb_panthor_fw_build_synth(file_buf, 512U);
        from_kmalloc = true;
    } else {
        mb_logf("panthor0: firmware image '%s' missing\n", rel);
        return MB_ENOENT;
    }

    mb_panthor_fw_image_t img = {};
    mb_errno_t perr = mb_panthor_fw_parse(file_buf, file_len, &img);
    if (mb_is_err(perr)) {
        if (from_kmalloc) {
            mb_kfree(file_buf, d->is_real_hw ? file_len : 512U, 64U);
        }
        mb_logf("panthor0: firmware image '%s' refused (%s)\n", rel, mb_errno_name(perr));
        return MB_ENOEXEC;
    }

    mb_errno_t werr = pt_power_wake(d, ctx);
    if (mb_is_err(werr)) {
        if (from_kmalloc) {
            mb_kfree(file_buf, d->is_real_hw ? file_len : 512U, 64U);
        }
        return werr;
    }

    mb_sleeplock_lock(&d->core_lock, ctx);
    if (atomic_load_explicit(&d->gone, memory_order_acquire) ||
        atomic_load_explicit(&d->boot_failed, memory_order_acquire)) {
        mb_sleeplock_unlock(&d->core_lock);
        pt_power_release(d, ctx);
        if (from_kmalloc) {
            mb_kfree(file_buf, d->is_real_hw ? file_len : 512U, 64U);
        }
        return MB_ENODEV;
    }
    if (d->fw.active) {
        mb_sleeplock_unlock(&d->core_lock);
        pt_power_release(d, ctx);
        if (from_kmalloc) {
            mb_kfree(file_buf, d->is_real_hw ? file_len : 512U, 64U);
        }
        return MB_OK;
    }

    memset(&d->fw, 0, sizeof(d->fw));
    mb_errno_t err = pt_pagetables_init(d, &d->fw.pt);
    if (mb_is_ok(err)) {
        pt_table_ctx_t tc = { .dev = d, .pt = &d->fw.pt };
        mb_panthor_tables_t tbl = {
            .ctx = &tc,
            .alloc_table = pt_tbl_alloc,
            .read_desc = pt_tbl_read,
            .write_desc = pt_tbl_write,
        };
        uint8_t va_bits = mb_pt_info_va_bits(&d->info);
        for (size_t i = 0U; i < img.count; i++) {
            const mb_panthor_fw_section_t *sec = &img.sections[i];
            uint32_t sz = sec->va_end - sec->va_start;
            pt_kbo_t *k = &d->fw.sections[i];
            err = mb_dma_alloc_coherent(d->lease, &d->dma_view, sz, &k->dma);
            if (mb_is_err(err)) {
                break;
            }
            k->va = sec->va_start;
            k->active = true;
            pt_fill_section(k, file_buf, sec);
            mb_panthor_map_t m = {
                .read_only = (sec->flags & MB_PT_FW_FLAG_WR) == 0U,
                .no_exec = (sec->flags & MB_PT_FW_FLAG_EX) == 0U,
                .cacheable = mb_pt_fw_sec_cacheable(sec),
            };
            err = mb_panthor_mmu_map(&tbl, d->fw.pt.root_pa, va_bits, sec->va_start,
                                     k->dma.bus_addr.raw, sz, m);
            if (mb_is_err(err)) {
                break;
            }
            d->fw.layout[i] = *sec;
            d->fw.section_count++;
        }
    }

    if (mb_is_ok(err)) {
        d->fw.shared_idx = img.shared_idx;
        d->fw.file_buf = file_buf;
        d->fw.file_len = d->is_real_hw ? file_len : 512U;
        d->fw.file_from_kmalloc = from_kmalloc;
        d->fw.host_va = (pt_va_range_t){ .next = PT_MCU_HOST_VA, .end = PT_MCU_HOST_END };
        if (img.has_git_sha) {
            size_t sl = img.git_sha_end - img.git_sha_start;
            if (sl >= sizeof(d->fw.git_sha)) {
                sl = sizeof(d->fw.git_sha) - 1U;
            }
            memcpy(d->fw.git_sha, file_buf + img.git_sha_start, sl);
            d->fw.git_sha[sl] = '\0';
        }
        d->fw.active = true;
        err = pt_fw_bring_up(d, ctx);
    }

    if (mb_is_ok(err)) {
        mb_panthor_unmask_block(&d->regs, MB_PT_REG_JOB_INT, UINT32_MAX);
        mb_panthor_unmask_block(&d->regs, MB_PT_REG_GPU_INT, MB_PT_GPU_EVENTS);
        char sbuf[128];
        (void)mb_snprintf(sbuf, sizeof(sbuf), "MCU running, interface %u.%u.%u, %u groups, fw %s",
                          (unsigned int)d->fw.iface.version.major,
                          (unsigned int)d->fw.iface.version.minor,
                          (unsigned int)d->fw.iface.version.patch,
                          (unsigned int)d->fw.iface.groups,
                          d->fw.git_sha[0] != '\0' ? d->fw.git_sha : "unknown");
        pt_set_mcu_status(d, sbuf);
        mb_logf("  panthor0: CSF FW v%u.%u.%u (%u CSG x %u streams, %u work regs, sha=%s)\n",
                (unsigned int)d->fw.iface.version.major, (unsigned int)d->fw.iface.version.minor,
                (unsigned int)d->fw.iface.version.patch, (unsigned int)d->fw.iface.groups,
                (unsigned int)d->fw.iface.streams,
                (unsigned int)mb_pt_csf_work_regs(&d->fw.iface),
                d->fw.git_sha[0] != '\0' ? d->fw.git_sha : "none");
    } else {
        bool stopped = pt_fw_stop(d, ctx);
        if (!stopped) {
            atomic_store_explicit(&d->stuck, true, memory_order_release);
        } else {
            for (size_t i = 0U; i < d->fw.section_count; i++) {
                pt_kbo_free(d, &d->fw.sections[i]);
            }
            pt_pagetables_free(d, &d->fw.pt);
            if (d->fw.file_buf != nullptr && d->fw.file_from_kmalloc) {
                mb_kfree(d->fw.file_buf, d->fw.file_len, 64U);
            }
            memset(&d->fw, 0, sizeof(d->fw));
        }
        atomic_store_explicit(&d->boot_failed, true, memory_order_release);
        pt_set_mcu_status(d, "MCU boot failed");
        err = MB_ENODEV;
    }

    mb_sleeplock_unlock(&d->core_lock);
    pt_power_release(d, ctx);
    return err;
}

/* ---------------- File / VM / Group Lookup Helpers ---------------- */

static pt_file_t *MB_NULLABLE pt_find_file(panthor_dev_t *MB_NONNULL d, uint64_t file_id,
                                           bool create) {
    pt_file_t *empty_slot = nullptr;
    size_t empty_idx = PT_MAX_FILES;
    for (size_t i = 0U; i < PT_MAX_FILES; i++) {
        if (d->files[i] != nullptr && d->files[i]->used && d->files[i]->file_id == file_id) {
            return d->files[i];
        }
        if (d->files[i] == nullptr && empty_idx == PT_MAX_FILES) {
            empty_idx = i;
        }
    }
    if (!create || empty_idx == PT_MAX_FILES) {
        return empty_slot;
    }
    pt_file_t *f = (pt_file_t *)mb_kmalloc(sizeof(pt_file_t), alignof(pt_file_t));
    if (f == nullptr) {
        return nullptr;
    }
    memset(f, 0, sizeof(*f));
    f->used = true;
    f->file_id = file_id;
    f->user_mmio = PT_USER_MMIO_64;
    d->files[empty_idx] = f;
    return f;
}

static pt_vm_t *MB_NULLABLE pt_find_vm(pt_file_t *MB_NONNULL f, uint32_t vm_id,
                                       bool allow_destroyed) {
    for (size_t i = 0U; i < PT_MAX_VMS_PER_FILE; i++) {
        pt_vm_t *v = f->vms[i];
        if (v != nullptr && v->used && v->id == vm_id && (allow_destroyed || !v->destroyed)) {
            return v;
        }
    }
    return nullptr;
}

static pt_group_t *MB_NULLABLE pt_find_group(pt_file_t *MB_NONNULL f, uint32_t handle) {
    for (size_t i = 0U; i < PT_MAX_GROUPS_PER_FILE; i++) {
        pt_group_t *g = f->groups[i];
        if (g != nullptr && g->used && g->handle == handle) {
            return g;
        }
    }
    return nullptr;
}

/* ---------------- Queue Fence Completion & Failure ---------------- */

static void pt_sync_queue_fences(pt_group_t *MB_NONNULL g) {
    mb_fence_signal_ctx_t fctx = {};
    mb_fence_signal_enter(&fctx);
    for (size_t q = 0U; q < g->queue_count; q++) {
        uint64_t done = pt_kbo_rd64(&g->syncs, 16U * q);
        for (size_t p = 0U; p < PT_MAX_PENDING_JOBS; p++) {
            pt_pending_job_t *pj = &g->queues[q].pending[p];
            if (pj->used && done >= pj->seq) {
                pj->used = false;
                mb_fence_signal(&pj->comp, &fctx);
            }
        }
    }
    mb_fence_signal_leave(&fctx);
}

static void pt_finish_queues(pt_group_t *MB_NONNULL g, uint32_t mask, mb_errno_t err) {
    mb_fence_signal_ctx_t fctx = {};
    mb_fence_signal_enter(&fctx);
    for (size_t q = 0U; q < g->queue_count; q++) {
        if ((mask & (1U << q)) == 0U) {
            continue;
        }
        pt_kbo_wr32(&g->syncs, 16U * q + 8U, UINT32_MAX);
        pt_kbo_wr64(&g->syncs, 16U * q, g->queues[q].seq);
        for (size_t p = 0U; p < PT_MAX_PENDING_JOBS; p++) {
            pt_pending_job_t *pj = &g->queues[q].pending[p];
            if (pj->used) {
                pj->used = false;
                mb_fence_fail(&pj->comp, err, &fctx);
            }
        }
    }
    mb_fence_signal_leave(&fctx);
}

static void pt_fail_queues(pt_group_t *MB_NONNULL g, uint32_t mask, mb_errno_t err) {
    uint32_t valid_mask = (g->queue_count >= 32U) ? UINT32_MAX : ((1U << g->queue_count) - 1U);
    mask &= valid_mask;
    g->fatal_queues |= mask;
    pt_finish_queues(g, mask, err);
}

static void pt_fail_all_groups(panthor_dev_t *MB_NONNULL d, mb_errno_t err) {
    for (size_t fi = 0U; fi < PT_MAX_FILES; fi++) {
        pt_file_t *f = d->files[fi];
        if (f == nullptr || !f->used) {
            continue;
        }
        for (size_t gi = 0U; gi < PT_MAX_GROUPS_PER_FILE; gi++) {
            pt_group_t *g = f->groups[gi];
            if (g != nullptr && g->used) {
                pt_fail_queues(g, UINT32_MAX, err);
            }
        }
    }
}

static bool pt_group_sound(const pt_group_t *MB_NONNULL g) {
    return g->state != PT_GSTATE_TERMINATED && !g->timedout && g->fatal_queues == 0U;
}

static bool pt_group_idle(const pt_group_t *MB_NONNULL g) {
    for (size_t q = 0U; q < g->queue_count; q++) {
        if ((g->fatal_queues & (1U << q)) != 0U) {
            continue;
        }
        uint64_t ext = pt_kbo_rd64(&g->queues[q].io, 0x1000U);
        uint64_t done = pt_kbo_rd64(&g->syncs, 16U * q);
        if (ext != g->queues[q].insert || done < g->queues[q].seq) {
            return false;
        }
    }
    return true;
}

static bool pt_group_has_work(const pt_group_t *MB_NONNULL g) {
    return g->active && !g->timedout && !pt_group_idle(g);
}

static bool pt_group_in_flight(const pt_group_t *MB_NONNULL g) {
    for (size_t q = 0U; q < g->queue_count; q++) {
        if (pt_kbo_rd64(&g->syncs, 16U * q) < g->queues[q].seq) {
            return true;
        }
    }
    return false;
}

static bool pt_any_busy(const panthor_dev_t *MB_NONNULL d) {
    for (size_t fi = 0U; fi < PT_MAX_FILES; fi++) {
        const pt_file_t *f = d->files[fi];
        if (f == nullptr || !f->used) {
            continue;
        }
        for (size_t gi = 0U; gi < PT_MAX_GROUPS_PER_FILE; gi++) {
            const pt_group_t *g = f->groups[gi];
            if (g != nullptr && g->used && pt_group_has_work(g)) {
                return true;
            }
        }
    }
    return false;
}

static mb_panthor_csf_group_t pt_csf_group_cfg(const pt_group_t *MB_NONNULL g, uint8_t csg_prio,
                                               uint32_t as_slot) {
    return (mb_panthor_csf_group_t){
        .compute = g->compute,
        .fragment = g->fragment,
        .tiler = (uint32_t)(g->tiler & 0xffffffffULL),
        .max_compute = g->max_cores[0],
        .max_fragment = g->max_cores[1],
        .max_tiler = g->max_cores[2],
        .priority = csg_prio,
        .as_slot = as_slot,
        .suspend = g->suspend.va,
        .protm_suspend = g->protm.va,
    };
}

/* ---------------- CSG / AS Slot Management ---------------- */

static bool pt_ring_and_wait(panthor_dev_t *MB_NONNULL d, const mb_panthor_shared_t *MB_NONNULL sh,
                             uint32_t slot, const mb_panthor_csf_blocks_t *MB_NONNULL b,
                             uint32_t mask) {
    mb_panthor_csf_ring_group(sh, &d->fw.iface, slot);
    pt_ring_global_db(d);
    for (uint32_t n = 0U; n < 2000U; n++) {
        if (mb_panthor_csf_csg_acked(sh, b, mask)) {
            return true;
        }
        if ((n % 200U) == 199U) {
            mb_panthor_csf_ring_group(sh, &d->fw.iface, slot);
            pt_ring_global_db(d);
        }
        mb_delay_us(10U);
    }
    if (mb_panthor_csf_csg_acked(sh, b, mask)) {
        return true;
    }
    pt_mark_hung(d, "firmware did not answer CSG request");
    return false;
}

static bool pt_vacate_as(panthor_dev_t *MB_NONNULL d, uint32_t as_slot) {
    mb_errno_t ferr = mb_panthor_flush(&d->regs, &g_pt_delay, MB_PT_FLUSH_PAGE_TABLES);
    mb_errno_t derr = mb_panthor_mmu_disable(&d->regs, &g_pt_delay, as_slot);
    bool ok = mb_is_ok(ferr) && mb_is_ok(derr);
    if (!ok) {
        pt_mark_hung(d, "address space did not leave slot");
    }
    return ok;
}

static void pt_unbind_all_as(panthor_dev_t *MB_NONNULL d) {
    for (size_t s = 1U; s < PT_MAX_AS_SLOTS; s++) {
        if (!d->as_slots[s].valid) {
            continue;
        }
        pt_file_t *f = pt_find_file(d, d->as_slots[s].file_id, false);
        if (f != nullptr) {
            pt_vm_t *vm = pt_find_vm(f, d->as_slots[s].id, true);
            if (vm != nullptr) {
                vm->as_slot = -1;
                vm->faulted = false;
            }
        }
        d->as_slots[s].valid = false;
    }
    atomic_store_explicit(&d->mmu_mask, 1U, memory_order_release);
}

static void pt_turn_at(panthor_dev_t *MB_NONNULL d, uint64_t at) {
    if (at == 0ULL) {
        at = 1ULL;
    }
    uint64_t old = atomic_load_explicit(&d->tick_ns, memory_order_relaxed);
    if (old == 0ULL || at < old) {
        atomic_store_explicit(&d->tick_ns, at, memory_order_release);
        pt_wake_worker(d);
    }
}

static void pt_release_csg_slot(panthor_dev_t *MB_NONNULL d, uint32_t slot, uint64_t file_id,
                                uint32_t vm_id) {
    d->csg_slots[slot].valid = false;
    bool used_by_other = false;
    for (size_t s = 0U; s < PT_MAX_CSG_SLOTS; s++) {
        if (!d->csg_slots[s].valid || d->csg_slots[s].file_id != file_id) {
            continue;
        }
        pt_file_t *f = pt_find_file(d, file_id, false);
        pt_group_t *g = (f != nullptr) ? pt_find_group(f, d->csg_slots[s].id) : nullptr;
        if (g != nullptr && g->vm_id == vm_id) {
            used_by_other = true;
            break;
        }
    }
    if (!used_by_other) {
        pt_file_t *f = pt_find_file(d, file_id, false);
        pt_vm_t *vm = (f != nullptr) ? pt_find_vm(f, vm_id, true) : nullptr;
        if (vm != nullptr && vm->as_slot > 0) {
            uint32_t mslot = (uint32_t)vm->as_slot;
            if (pt_vacate_as(d, mslot)) {
                vm->as_slot = -1;
                vm->faulted = false;
                atomic_fetch_and_explicit(&d->mmu_mask, ~(1U << mslot), memory_order_acq_rel);
                d->as_slots[mslot].valid = false;
            }
        }
    }
    if (d->waiting) {
        pt_turn_at(d, mb_now_ns());
    }
}

static bool pt_terminate_slot(panthor_dev_t *MB_NONNULL d, uint32_t slot, size_t queues) {
    if (!d->fw.active) {
        return true;
    }
    mb_panthor_shared_t sh = pt_fw_shared(&d->fw);
    mb_panthor_csf_blocks_t b = {};
    if (mb_is_err(mb_panthor_csf_csg(&sh, &d->fw.iface, slot, &b))) {
        return true;
    }
    mb_panthor_csf_stop_group(&sh, &b, MB_PT_CSG_TERMINATE);
    bool ok = pt_ring_and_wait(d, &sh, slot, &b, 0U);
    for (uint32_t j = 0U; j < (uint32_t)queues; j++) {
        mb_panthor_csf_blocks_t c = {};
        if (mb_is_ok(mb_panthor_csf_cs(&sh, &d->fw.iface, slot, j, &c))) {
            mb_panthor_csf_stop_stream(&sh, &c);
        }
    }
    return ok;
}

static bool pt_suspend_slot(panthor_dev_t *MB_NONNULL d, uint32_t slot) {
    if (!d->fw.active) {
        return true;
    }
    mb_panthor_shared_t sh = pt_fw_shared(&d->fw);
    mb_panthor_csf_blocks_t b = {};
    if (mb_is_err(mb_panthor_csf_csg(&sh, &d->fw.iface, slot, &b))) {
        return true;
    }
    mb_panthor_csf_stop_group(&sh, &b, MB_PT_CSG_SUSPEND);
    return pt_ring_and_wait(d, &sh, slot, &b, 0U);
}

static bool pt_evict_idle(panthor_dev_t *MB_NONNULL d, uint64_t keep_file, uint32_t keep_handle,
                          bool want_mmu) {
    bool found = false;
    uint64_t best_used = UINT64_MAX;
    uint32_t best_slot = 0U;
    uint64_t best_file = 0ULL;
    uint32_t best_handle = 0U;

    for (size_t s = 0U; s < PT_MAX_CSG_SLOTS; s++) {
        if (!d->csg_slots[s].valid) {
            continue;
        }
        uint64_t fid = d->csg_slots[s].file_id;
        uint32_t gh = d->csg_slots[s].id;
        if (fid == keep_file && gh == keep_handle) {
            continue;
        }
        pt_file_t *f = pt_find_file(d, fid, false);
        pt_group_t *g = (f != nullptr) ? pt_find_group(f, gh) : nullptr;
        if (g == nullptr || !pt_group_sound(g) || g->leaving || !pt_group_idle(g)) {
            continue;
        }
        if (want_mmu) {
            bool busy_sharer = false;
            for (size_t s2 = 0U; s2 < PT_MAX_CSG_SLOTS; s2++) {
                if (s2 == s || !d->csg_slots[s2].valid || d->csg_slots[s2].file_id != fid) {
                    continue;
                }
                pt_group_t *g2 = pt_find_group(f, d->csg_slots[s2].id);
                if (g2 != nullptr && g2->vm_id == g->vm_id && !pt_group_idle(g2)) {
                    busy_sharer = true;
                    break;
                }
            }
            if (busy_sharer) {
                continue;
            }
        }
        if (!found || g->used_clock < best_used) {
            found = true;
            best_used = g->used_clock;
            best_slot = (uint32_t)s;
            best_file = fid;
            best_handle = gh;
        }
    }
    if (!found) {
        return false;
    }
    pt_file_t *f = pt_find_file(d, best_file, false);
    pt_group_t *g = (f != nullptr) ? pt_find_group(f, best_handle) : nullptr;
    if (g == nullptr) {
        return false;
    }
    if (!pt_suspend_slot(d, best_slot)) {
        return false;
    }
    g->slot = -1;
    g->suspended = true;
    g->state = PT_GSTATE_CREATED;
    pt_release_csg_slot(d, best_slot, best_file, g->vm_id);
    return true;
}

static mb_errno_t pt_make_resident(panthor_dev_t *MB_NONNULL d, uint64_t file_id, uint32_t handle,
                                   int32_t forced_prio, uint32_t *MB_NONNULL out_slot) {
    pt_file_t *f = pt_find_file(d, file_id, false);
    pt_group_t *g = (f != nullptr) ? pt_find_group(f, handle) : nullptr;
    if (g == nullptr) {
        return MB_EINVAL;
    }
    if (g->leaving) {
        return MB_EAGAIN;
    }
    if (g->slot >= 0) {
        *out_slot = (uint32_t)g->slot;
        return MB_OK;
    }
    if (!d->fw.active) {
        return MB_ENODEV;
    }
    pt_vm_t *vm = pt_find_vm(f, g->vm_id, false);
    if (vm == nullptr) {
        return MB_EINVAL;
    }

    size_t max_csg = d->fw.iface.groups;
    if (max_csg > PT_MAX_CSG_SLOTS) {
        max_csg = PT_MAX_CSG_SLOTS;
    }

    /* Ensure an MMU AS slot if the VM needs one. */
    if (vm->as_slot < 0) {
        for (;;) {
            bool free_as = false;
            for (size_t s = 1U; s < PT_MAX_AS_SLOTS; s++) {
                if ((d->info.as_present & (1U << s)) != 0U && !d->as_slots[s].valid) {
                    free_as = true;
                    break;
                }
            }
            if (free_as) {
                break;
            }
            if (!pt_evict_idle(d, file_id, handle, true)) {
                return MB_EAGAIN;
            }
        }
    }

    /* Find a free CSG slot. */
    int32_t csg_slot = -1;
    for (size_t s = 0U; s < max_csg; s++) {
        if (!d->csg_slots[s].valid) {
            csg_slot = (int32_t)s;
            break;
        }
    }
    if (csg_slot < 0) {
        if (!pt_evict_idle(d, file_id, handle, false)) {
            return MB_EAGAIN;
        }
        for (size_t s = 0U; s < max_csg; s++) {
            if (!d->csg_slots[s].valid) {
                csg_slot = (int32_t)s;
                break;
            }
        }
        if (csg_slot < 0) {
            return MB_EAGAIN;
        }
    }

    /* Bind or re-enable the VM's MMU AS slot. */
    if (vm->as_slot < 0 || vm->faulted) {
        uint32_t s = 0U;
        if (vm->as_slot > 0) {
            s = (uint32_t)vm->as_slot;
        } else {
            for (uint32_t k = 1U; k < PT_MAX_AS_SLOTS; k++) {
                if ((d->info.as_present & (1U << k)) != 0U && !d->as_slots[k].valid) {
                    s = k;
                    break;
                }
            }
            if (s == 0U) {
                return MB_EBUSY;
            }
            d->as_slots[s] = (pt_slot_owner_t){ .valid = true, .file_id = file_id, .id = vm->id };
            vm->as_slot = (int32_t)s;
        }
        mb_errno_t merr =
            mb_panthor_mmu_enable(&d->regs, &g_pt_delay, s, vm->pt.root_pa,
                                  mb_panthor_mmu_memattr(false),
                                  mb_panthor_mmu_transcfg(vm->va_bits, false));
        if (mb_is_err(merr)) {
            pt_mark_hung(d, "address space enable failed");
            return MB_EIO;
        }
        atomic_fetch_or_explicit(&d->mmu_mask, 1U << s, memory_order_acq_rel);
        vm->faulted = false;
    }

    /* Choose a unique CSG priority among all resident groups. */
    uint16_t taken = 0U;
    for (size_t s = 0U; s < max_csg; s++) {
        if (!d->csg_slots[s].valid) {
            continue;
        }
        pt_file_t *of = pt_find_file(d, d->csg_slots[s].file_id, false);
        pt_group_t *og = (of != nullptr) ? pt_find_group(of, d->csg_slots[s].id) : nullptr;
        if (og != nullptr) {
            taken |= (uint16_t)(1U << og->csg_priority);
        }
    }
    uint8_t csg_prio = (forced_prio >= 0)
                           ? (uint8_t)forced_prio
                           : mb_panthor_pick_csg_priority(taken, g->priority);

    mb_panthor_shared_t sh = pt_fw_shared(&d->fw);
    mb_panthor_csf_blocks_t b = {};
    if (mb_is_err(mb_panthor_csf_csg(&sh, &d->fw.iface, (uint32_t)csg_slot, &b))) {
        return MB_EIO;
    }
    uint32_t streams_mask = 0U;
    for (size_t j = 0U; j < g->queue_count; j++) {
        mb_panthor_csf_blocks_t c = {};
        if (mb_is_err(mb_panthor_csf_cs(&sh, &d->fw.iface, (uint32_t)csg_slot, (uint32_t)j, &c))) {
            return MB_EIO;
        }
        pt_queue_t *qu = &g->queues[j];
        uint64_t out_ext = pt_kbo_rd64(&qu->io, 0x1000U);
        pt_kbo_wr64(&qu->io, 8U, out_ext);
        mb_panthor_csf_stream_t st = {
            .ring = qu->ring.va,
            .ring_size = (uint32_t)qu->ring.dma.len,
            .user_input = qu->io.va,
            .user_output = qu->io.va + 0x1000ULL,
            .priority = qu->priority,
            .doorbell = (uint8_t)((uint32_t)csg_slot + 1U),
        };
        mb_panthor_csf_program_stream(&sh, &c, &st);
        streams_mask |= (1U << j);
    }

    mb_panthor_csf_group_t cfg = pt_csf_group_cfg(g, csg_prio, (uint32_t)vm->as_slot);
    uint32_t state = g->suspended ? MB_PT_CSG_RESUME : MB_PT_CSG_START;
    mb_panthor_csf_start_group(&sh, &d->fw.iface, &b, &cfg, streams_mask, state);
    bool started = pt_ring_and_wait(d, &sh, (uint32_t)csg_slot, &b, MB_PT_CSG_ENDPOINT_CONFIG);

    d->csg_slots[csg_slot] = (pt_slot_owner_t){
        .valid = true,
        .file_id = file_id,
        .id = handle,
    };
    g->slot = csg_slot;
    g->csg_priority = csg_prio;
    g->suspended = false;
    g->state = PT_GSTATE_ACTIVE;
    if (!started) {
        return MB_EIO;
    }
    *out_slot = (uint32_t)csg_slot;
    return MB_OK;
}

/* ---------------- Runtime Power Hold / Idle Autosuspend ---------------- */

static void pt_park_all(panthor_dev_t *MB_NONNULL d) {
    for (size_t s = 0U; s < PT_MAX_CSG_SLOTS; s++) {
        if (!d->csg_slots[s].valid) {
            continue;
        }
        uint64_t fid = d->csg_slots[s].file_id;
        uint32_t gh = d->csg_slots[s].id;
        d->csg_slots[s].valid = false;
        pt_file_t *f = pt_find_file(d, fid, false);
        pt_group_t *g = (f != nullptr) ? pt_find_group(f, gh) : nullptr;
        if (g == nullptr) {
            continue;
        }
        bool sound = !g->timedout && g->fatal_queues == 0U;
        bool kept = sound && pt_suspend_slot(d, (uint32_t)s);
        if (!kept) {
            (void)pt_terminate_slot(d, (uint32_t)s, g->queue_count);
        }
        g->slot = -1;
        g->leaving = false;
        g->suspended = kept;
        g->state = PT_GSTATE_CREATED;
        if (!kept) {
            pt_fail_queues(g, UINT32_MAX, MB_EIO);
        }
    }
    (void)mb_panthor_flush(&d->regs, &g_pt_delay, MB_PT_FLUSH_SUSPEND);
    for (size_t s = 1U; s < PT_MAX_AS_SLOTS; s++) {
        if (d->as_slots[s].valid) {
            (void)mb_panthor_mmu_disable(&d->regs, &g_pt_delay, (uint32_t)s);
        }
    }
    pt_unbind_all_as(d);
}

static mb_errno_t pt_power_wake(panthor_dev_t *MB_NONNULL d, mb_sleepable_t *MB_NONNULL ctx)
    MB_REQUIRES(ctx) {
    mb_sleeplock_lock(&d->power_lock, ctx);
    if (d->power_phase == PT_PWR_CLOSED || d->power_phase == PT_PWR_FAULTED ||
        atomic_load_explicit(&d->gone, memory_order_acquire)) {
        mb_sleeplock_unlock(&d->power_lock);
        return MB_ENODEV;
    }
    if (d->power_phase == PT_PWR_ON) {
        d->power_holds++;
        d->idle_since_ns = 0ULL;
        mb_sleeplock_unlock(&d->power_lock);
        return MB_OK;
    }

    /* Power up gpu-mali island + Sky1 5-step sequence + soft reset + FW reload. */
    if (d->drm.island_id != MB_ISLAND_NONE) {
        mb_errno_t err = mb_power_island_hold(d->drm.island_id, ctx, &d->island_hold);
        if (mb_is_err(err)) {
            mb_sleeplock_unlock(&d->power_lock);
            return err;
        }
    }
    pt_sky1_hw_power_on(d);
    mb_errno_t rerr = mb_panthor_soft_reset(&d->regs, &g_pt_delay);
    if (mb_is_err(rerr)) {
        if (d->island_hold.active) {
            mb_power_island_release(&d->island_hold);
        }
        d->power_phase = PT_PWR_FAULTED;
        mb_sleeplock_unlock(&d->power_lock);
        return MB_ENODEV;
    }

    mb_sleeplock_lock(&d->core_lock, ctx);
    if (d->fw.active && !atomic_load_explicit(&d->boot_failed, memory_order_acquire)) {
        mb_errno_t ferr = pt_fw_restart(d, ctx);
        if (mb_is_err(ferr)) {
            if (!pt_fw_stop(d, ctx)) {
                atomic_store_explicit(&d->stuck, true, memory_order_release);
            }
            atomic_store_explicit(&d->boot_failed, true, memory_order_release);
            pt_fail_all_groups(d, MB_ENODEV);
            mb_sleeplock_unlock(&d->core_lock);
            d->power_phase = PT_PWR_FAULTED;
            mb_sleeplock_unlock(&d->power_lock);
            return MB_ENODEV;
        }
        mb_panthor_unmask_block(&d->regs, MB_PT_REG_JOB_INT, UINT32_MAX);
    }
    mb_panthor_unmask_block(&d->regs, MB_PT_REG_GPU_INT, MB_PT_GPU_EVENTS);
    mb_sleeplock_unlock(&d->core_lock);

    d->power_phase = PT_PWR_ON;
    d->power_holds = 1U;
    d->idle_since_ns = 0ULL;
    mb_sleeplock_unlock(&d->power_lock);
    return MB_OK;
}

static void pt_power_release(panthor_dev_t *MB_NONNULL d, mb_sleepable_t *MB_NONNULL ctx)
    MB_REQUIRES(ctx) {
    mb_sleeplock_lock(&d->power_lock, ctx);
    if (d->power_holds > 0U) {
        d->power_holds--;
    }
    if (d->power_holds == 0U && d->power_phase == PT_PWR_ON) {
        d->idle_since_ns = mb_now_ns();
    }
    mb_sleeplock_unlock(&d->power_lock);
}

static void pt_try_idle_suspend(panthor_dev_t *MB_NONNULL d, mb_sleepable_t *MB_NONNULL ctx)
    MB_REQUIRES(ctx) {
    mb_sleeplock_lock(&d->power_lock, ctx);
    if (d->power_phase != PT_PWR_ON || d->power_holds > 0U || d->idle_since_ns == 0ULL) {
        mb_sleeplock_unlock(&d->power_lock);
        return;
    }
    uint64_t now = mb_now_ns();
    if (now < d->idle_since_ns || (now - d->idle_since_ns) < PT_IDLE_TIMEOUT_NS) {
        mb_sleeplock_unlock(&d->power_lock);
        return;
    }

    mb_sleeplock_lock(&d->core_lock, ctx);
    if (atomic_load_explicit(&d->stuck, memory_order_acquire) ||
        atomic_load_explicit(&d->hung, memory_order_acquire) || pt_any_busy(d)) {
        d->idle_since_ns = now;
        mb_sleeplock_unlock(&d->core_lock);
        mb_sleeplock_unlock(&d->power_lock);
        return;
    }
    mb_panthor_mask_block(&d->regs, MB_PT_REG_JOB_INT);
    mb_panthor_mask_block(&d->regs, MB_PT_REG_MMU_INT);
    mb_panthor_mask_block(&d->regs, MB_PT_REG_GPU_INT);

    bool running = d->fw.active && !atomic_load_explicit(&d->boot_failed, memory_order_acquire);
    if (running) {
        pt_park_all(d);
    }
    bool stopped = running ? pt_fw_stop(d, ctx) : mb_is_ok(mb_panthor_soft_reset(&d->regs, &g_pt_delay));
    if (!stopped) {
        atomic_store_explicit(&d->stuck, true, memory_order_release);
        atomic_store_explicit(&d->boot_failed, true, memory_order_release);
        pt_fail_all_groups(d, MB_ENODEV);
        mb_sleeplock_unlock(&d->core_lock);
        mb_sleeplock_unlock(&d->power_lock);
        return;
    }
    atomic_store_explicit(&d->hung, false, memory_order_release);
    mb_sleeplock_unlock(&d->core_lock);

    if (d->island_hold.active) {
        mb_power_island_release(&d->island_hold);
    }
    d->power_phase = PT_PWR_OFF;
    d->idle_since_ns = 0ULL;
    atomic_fetch_add_explicit(&d->slept_count, 1ULL, memory_order_relaxed);
    mb_thermal_set_engine_demand(MB_ENG_GPU, 0U);
    mb_sleeplock_unlock(&d->power_lock);
}

/* ---------------- Recovery, Watchdog, & 10 ms Turns ---------------- */

static size_t pt_unseat_groups(panthor_dev_t *MB_NONNULL d, bool kept_suspended) {
    for (size_t s = 0U; s < PT_MAX_CSG_SLOTS; s++) {
        d->csg_slots[s].valid = false;
    }
    d->ahead = false;
    size_t lost = 0U;
    for (size_t fi = 0U; fi < PT_MAX_FILES; fi++) {
        pt_file_t *f = d->files[fi];
        if (f == nullptr || !f->used) {
            continue;
        }
        for (size_t gi = 0U; gi < PT_MAX_GROUPS_PER_FILE; gi++) {
            pt_group_t *g = f->groups[gi];
            if (g == nullptr || !g->used) {
                continue;
            }
            g->leaving = false;
            bool was_on = (g->slot >= 0);
            g->slot = -1;
            if (!was_on && (kept_suspended || !g->suspended)) {
                continue;
            }
            g->suspended = false;
            g->state = PT_GSTATE_CREATED;
            g->innocent = !g->timedout && g->fatal_queues == 0U;
            g->timedout = true;
            pt_finish_queues(g, UINT32_MAX, MB_ETIMEDOUT);
            lost++;
        }
    }
    pt_unbind_all_as(d);
    d->waiting = pt_any_busy(d);
    if (d->waiting) {
        pt_turn_at(d, mb_now_ns());
    }
    return lost;
}

static bool pt_recover_locked(panthor_dev_t *MB_NONNULL d, mb_sleepable_t *MB_NONNULL ctx)
    MB_REQUIRES(ctx) {
    if (!atomic_exchange_explicit(&d->hung, false, memory_order_acq_rel)) {
        return !atomic_load_explicit(&d->stuck, memory_order_acquire);
    }
    if (!d->fw.active || atomic_load_explicit(&d->gone, memory_order_acquire) ||
        atomic_load_explicit(&d->boot_failed, memory_order_acquire)) {
        return !atomic_load_explicit(&d->stuck, memory_order_acquire);
    }

    char why[64];
    mb_spin_lock(&d->state_lock);
    memcpy(why, d->hang_why, sizeof(why));
    mb_spin_unlock(&d->state_lock);

    mb_panthor_shared_t sh = pt_fw_shared(&d->fw);
    mb_logf("panthor0: firmware hung (%s, MCU_STATUS=%u, halt=0x%x); resetting GPU\n", why,
            (unsigned int)mb_pt_read32(&d->regs, MB_PT_REG_MCU_STATUS),
            (unsigned int)mb_panthor_csf_halt_status(&sh, &d->fw.iface));

    mb_sleeplock_lock(&d->events_lock, ctx);
    atomic_fetch_add_explicit(&d->resets, 1ULL, memory_order_acq_rel);
    mb_panthor_mask_block(&d->regs, MB_PT_REG_JOB_INT);
    mb_panthor_mask_block(&d->regs, MB_PT_REG_MMU_INT);
    mb_panthor_mask_block(&d->regs, MB_PT_REG_GPU_INT);

    bool kept = mb_is_ok(mb_panthor_flush(&d->regs, &g_pt_delay, MB_PT_FLUSH_SUSPEND));
    mb_pt_write32(&d->regs, MB_PT_REG_MCU_CONTROL, MB_PT_MCU_CTRL_DISABLE);
    if (mb_is_err(mb_panthor_soft_reset(&d->regs, &g_pt_delay))) {
        atomic_store_explicit(&d->stuck, true, memory_order_release);
        atomic_store_explicit(&d->boot_failed, true, memory_order_release);
        pt_fail_all_groups(d, MB_ENODEV);
        mb_sleeplock_unlock(&d->events_lock);
        return false;
    }
    mb_pt_write32(&d->regs, MB_PT_REG_JOB_INT + MB_PT_INT_CLEAR, UINT32_MAX);
    mb_pt_write32(&d->regs, MB_PT_REG_MMU_INT + MB_PT_INT_CLEAR, UINT32_MAX);
    mb_pt_write32(&d->regs, MB_PT_REG_GPU_INT + MB_PT_INT_CLEAR, UINT32_MAX);

    size_t lost = pt_unseat_groups(d, kept);
    mb_errno_t rerr = pt_fw_restart(d, ctx);
    mb_sleeplock_unlock(&d->events_lock);

    if (mb_is_ok(rerr)) {
        mb_panthor_unmask_block(&d->regs, MB_PT_REG_JOB_INT, UINT32_MAX);
        mb_panthor_unmask_block(&d->regs, MB_PT_REG_GPU_INT, MB_PT_GPU_EVENTS);
        mb_logf("panthor0: firmware recovered (%u group(s) lost)\n", (unsigned int)lost);
        return true;
    }
    if (!pt_fw_stop(d, ctx)) {
        atomic_store_explicit(&d->stuck, true, memory_order_release);
    }
    atomic_store_explicit(&d->boot_failed, true, memory_order_release);
    pt_fail_all_groups(d, MB_ENODEV);
    return !atomic_load_explicit(&d->stuck, memory_order_acquire);
}

static bool pt_answers_ping(panthor_dev_t *MB_NONNULL d) {
    if (!d->fw.active) {
        return true;
    }
    mb_panthor_shared_t sh = pt_fw_shared(&d->fw);
    mb_panthor_csf_ping(&sh, &d->fw.iface);
    pt_ring_global_db(d);
    for (uint32_t n = 0U; n < 2000U; n++) {
        if (mb_panthor_csf_acked(&sh, &d->fw.iface, MB_PT_GLB_REQ_PING)) {
            return true;
        }
        if ((n % 500U) == 499U) {
            pt_ring_global_db(d);
        }
        mb_delay_us(10U);
    }
    pt_mark_hung(d, "firmware did not answer ping");
    return false;
}

static void pt_time_out_group(panthor_dev_t *MB_NONNULL d, uint64_t file_id, uint32_t handle,
                              const char *MB_NONNULL why) {
    pt_file_t *f = pt_find_file(d, file_id, false);
    pt_group_t *g = (f != nullptr) ? pt_find_group(f, handle) : nullptr;
    if (g == nullptr || g->timedout) {
        return;
    }
    g->timedout = true;
    g->leaving = false;
    int32_t slot = g->slot;
    if (slot >= 0) {
        mb_logf("panthor0: CSG slot %d: %s; group %u terminated\n", slot, why,
                (unsigned int)handle);
        if (!pt_terminate_slot(d, (uint32_t)slot, g->queue_count)) {
            return;
        }
        pt_slot_events(d, 1U << (uint32_t)slot, true);
        pt_release_csg_slot(d, (uint32_t)slot, file_id, g->vm_id);
    }
    g->slot = -1;
    g->state = PT_GSTATE_TERMINATED;
    pt_finish_queues(g, UINT32_MAX, MB_ETIMEDOUT);
}

static bool pt_find_overdue(panthor_dev_t *MB_NONNULL d, uint64_t now, uint64_t *MB_NONNULL out_f,
                            uint32_t *MB_NONNULL out_h) {
    mb_panthor_rank_t running[PT_MAX_CSG_SLOTS];
    size_t rcnt = 0U;
    for (size_t s = 0U; s < PT_MAX_CSG_SLOTS; s++) {
        if (!d->csg_slots[s].valid) {
            continue;
        }
        pt_file_t *f = pt_find_file(d, d->csg_slots[s].file_id, false);
        pt_group_t *g = (f != nullptr) ? pt_find_group(f, d->csg_slots[s].id) : nullptr;
        if (g != nullptr && !g->timedout && pt_group_in_flight(g)) {
            running[rcnt++] = (mb_panthor_rank_t){ .user = g->priority, .csg = g->csg_priority };
        }
    }

    uint64_t next = 0ULL;
    bool found = false;
    for (size_t fi = 0U; fi < PT_MAX_FILES; fi++) {
        pt_file_t *f = d->files[fi];
        if (f == nullptr || !f->used) {
            continue;
        }
        for (size_t gi = 0U; gi < PT_MAX_GROUPS_PER_FILE; gi++) {
            pt_group_t *g = f->groups[gi];
            if (g == nullptr || !g->used || !g->active || g->timedout) {
                continue;
            }
            mb_panthor_rank_t me = { .user = g->priority, .csg = g->csg_priority };
            bool could = (g->slot >= 0) && !mb_panthor_held_back(me, running, rcnt);
            if (could) {
                g->ran = now;
            }
            for (size_t q = 0U; q < g->queue_count; q++) {
                uint64_t done = pt_kbo_rd64(&g->syncs, 16U * q);
                enum mb_panthor_watch_look lk = mb_panthor_watch_look(
                    &g->queues[q].watch, done, g->queues[q].seq, could, now, nullptr);
                if (lk == MB_PANTHOR_LOOK_IDLE) {
                    continue;
                }
                if (lk == MB_PANTHOR_LOOK_OVERDUE && !found) {
                    found = true;
                    *out_f = f->file_id;
                    *out_h = g->handle;
                }
                next = now + MB_PT_LOOK_NS;
            }
        }
    }
    atomic_store_explicit(&d->deadline_ns, next, memory_order_release);
    return found;
}

static bool pt_take_stock(panthor_dev_t *MB_NONNULL d) {
    uint32_t busy = 0U;
    bool waiting = false;
    bool leaving = false;
    for (size_t fi = 0U; fi < PT_MAX_FILES; fi++) {
        pt_file_t *f = d->files[fi];
        if (f == nullptr || !f->used) {
            continue;
        }
        for (size_t gi = 0U; gi < PT_MAX_GROUPS_PER_FILE; gi++) {
            pt_group_t *g = f->groups[gi];
            if (g == nullptr || !g->used) {
                continue;
            }
            leaving |= g->leaving;
            g->active &= pt_group_has_work(g);
            if (g->active) {
                busy++;
                waiting |= (g->slot < 0);
            }
        }
    }
    d->waiting = waiting;
    bool any_on = false;
    for (size_t s = 0U; s < PT_MAX_CSG_SLOTS; s++) {
        if (d->csg_slots[s].valid) {
            any_on = true;
            break;
        }
    }
    d->ahead &= any_on;
    return busy > 1U || waiting || leaving || d->ahead;
}

static void pt_left_slot(panthor_dev_t *MB_NONNULL d, uint32_t slot) {
    pt_slot_events(d, 1U << slot, true);
    if (!d->csg_slots[slot].valid || !d->fw.active) {
        return;
    }
    uint64_t fid = d->csg_slots[slot].file_id;
    uint32_t gh = d->csg_slots[slot].id;
    pt_file_t *f = pt_find_file(d, fid, false);
    pt_group_t *g = (f != nullptr) ? pt_find_group(f, gh) : nullptr;
    if (g == nullptr) {
        return;
    }
    mb_panthor_shared_t sh = pt_fw_shared(&d->fw);
    for (uint32_t j = 0U; j < (uint32_t)g->queue_count; j++) {
        mb_panthor_csf_blocks_t c = {};
        if (mb_is_ok(mb_panthor_csf_cs(&sh, &d->fw.iface, slot, j, &c))) {
            mb_panthor_csf_stop_stream(&sh, &c);
        }
    }
    g->slot = -1;
    g->leaving = false;
    g->suspended = true;
    g->state = PT_GSTATE_CREATED;
    if (g->fatal_queues != 0U) {
        pt_fail_queues(g, UINT32_MAX, MB_EIO);
        g->state = PT_GSTATE_TERMINATED;
    }
    pt_release_csg_slot(d, slot, fid, g->vm_id);
}

static bool pt_leave_group(panthor_dev_t *MB_NONNULL d, uint64_t fid, uint32_t gh, uint64_t now) {
    if (!d->fw.active) {
        return false;
    }
    pt_file_t *f = pt_find_file(d, fid, false);
    pt_group_t *g = (f != nullptr) ? pt_find_group(f, gh) : nullptr;
    if (g == nullptr) {
        return false;
    }
    if (g->slot < 0) {
        return true;
    }
    uint32_t slot = (uint32_t)g->slot;
    mb_panthor_shared_t sh = pt_fw_shared(&d->fw);
    mb_panthor_csf_blocks_t b = {};
    if (mb_is_err(mb_panthor_csf_csg(&sh, &d->fw.iface, slot, &b))) {
        return false;
    }
    g->leaving = true;
    g->leaving_since = now;
    mb_panthor_csf_stop_group(&sh, &b, MB_PT_CSG_SUSPEND);
    mb_panthor_csf_ring_group(&sh, &d->fw.iface, slot);
    pt_ring_global_db(d);
    for (uint32_t i = 0U; i < 200U; i++) {
        if (mb_panthor_csf_csg_acked(&sh, &b, 0U)) {
            pt_left_slot(d, slot);
            return true;
        }
        mb_delay_us(10U);
    }
    return false;
}

static void pt_run_turns(panthor_dev_t *MB_NONNULL d, uint64_t now) {
    atomic_store_explicit(&d->tick_ns, now + MB_PT_TICK_NS, memory_order_release);
    uint64_t of = 0ULL;
    uint32_t oh = 0U;
    if (pt_find_overdue(d, now, &of, &oh)) {
        atomic_store_explicit(&d->deadline_ns, 1ULL, memory_order_release);
    }

    /* Tidy leaving / failed-idle slots first. */
    for (size_t s = 0U; s < PT_MAX_CSG_SLOTS; s++) {
        if (!d->csg_slots[s].valid) {
            continue;
        }
        uint64_t fid = d->csg_slots[s].file_id;
        uint32_t gh = d->csg_slots[s].id;
        pt_file_t *f = pt_find_file(d, fid, false);
        pt_group_t *g = (f != nullptr) ? pt_find_group(f, gh) : nullptr;
        if (g == nullptr) {
            continue;
        }
        if (g->leaving && d->fw.active) {
            mb_panthor_shared_t sh = pt_fw_shared(&d->fw);
            mb_panthor_csf_blocks_t b = {};
            if (mb_is_ok(mb_panthor_csf_csg(&sh, &d->fw.iface, (uint32_t)s, &b))) {
                if (mb_panthor_csf_csg_acked(&sh, &b, 0U)) {
                    pt_left_slot(d, (uint32_t)s);
                } else if (now > g->leaving_since && (now - g->leaving_since) > 2ULL * MB_PT_LIMIT_NS) {
                    pt_mark_hung(d, "group did not suspend");
                } else {
                    mb_panthor_csf_ring_group(&sh, &d->fw.iface, (uint32_t)s);
                    pt_ring_global_db(d);
                }
            }
        } else if (g->fatal_queues != 0U && !g->timedout && pt_group_idle(g)) {
            if (pt_terminate_slot(d, (uint32_t)s, g->queue_count)) {
                pt_slot_events(d, 1U << (uint32_t)s, true);
                g->slot = -1;
                g->state = PT_GSTATE_TERMINATED;
                pt_release_csg_slot(d, (uint32_t)s, fid, g->vm_id);
            }
        }
    }
    if (atomic_load_explicit(&d->hung, memory_order_acquire)) {
        return;
    }

    /* Gather candidates for mb_panthor_plan. */
    mb_panthor_plan_entry_t *entries = (mb_panthor_plan_entry_t *)mb_kmalloc(
        sizeof(mb_panthor_plan_entry_t) * MB_PT_PLAN_MAX_ENTRIES, alignof(mb_panthor_plan_entry_t));
    pt_slot_owner_t *who = (pt_slot_owner_t *)mb_kmalloc(
        sizeof(pt_slot_owner_t) * MB_PT_PLAN_MAX_ENTRIES, alignof(pt_slot_owner_t));
    if (entries == nullptr || who == nullptr) {
        if (entries != nullptr) {
            mb_kfree(entries, sizeof(mb_panthor_plan_entry_t) * MB_PT_PLAN_MAX_ENTRIES,
                     alignof(mb_panthor_plan_entry_t));
        }
        if (who != nullptr) {
            mb_kfree(who, sizeof(pt_slot_owner_t) * MB_PT_PLAN_MAX_ENTRIES,
                     alignof(pt_slot_owner_t));
        }
        return;
    }

    size_t n_ent = 0U;
    uint16_t kept = 0U;
    size_t kept_slots = 0U;
    for (size_t fi = 0U; fi < PT_MAX_FILES; fi++) {
        pt_file_t *f = d->files[fi];
        if (f == nullptr || !f->used) {
            continue;
        }
        for (size_t gi = 0U; gi < PT_MAX_GROUPS_PER_FILE; gi++) {
            pt_group_t *g = f->groups[gi];
            if (g == nullptr || !g->used) {
                continue;
            }
            bool busy = pt_group_has_work(g);
            if (g->slot >= 0 && (g->leaving || !pt_group_sound(g))) {
                kept |= (uint16_t)(1U << g->csg_priority);
                kept_slots++;
            } else if ((g->slot >= 0 || (busy && pt_group_sound(g))) &&
                       n_ent < MB_PT_PLAN_MAX_ENTRIES) {
                who[n_ent] = (pt_slot_owner_t){ .valid = true, .file_id = f->file_id, .id = g->handle };
                entries[n_ent] = (mb_panthor_plan_entry_t){
                    .user = g->priority,
                    .has_csg = (g->slot >= 0),
                    .csg = g->csg_priority,
                    .space_file = f->file_id,
                    .space_vm = g->vm_id,
                    .busy = busy,
                    .ran = g->ran,
                };
                n_ent++;
            }
        }
    }

    size_t max_csg = d->fw.active ? d->fw.iface.groups : PT_MAX_CSG_SLOTS;
    if (max_csg > PT_MAX_CSG_SLOTS) {
        max_csg = PT_MAX_CSG_SLOTS;
    }
    size_t max_spaces = (size_t)mb_pt_popcount64((uint64_t)(d->info.as_present & ~1U));
    mb_panthor_plan_room_t room = {
        .slots = (max_csg > kept_slots) ? (max_csg - kept_slots) : 0U,
        .spaces = (max_spaces > kept_slots) ? (max_spaces - kept_slots) : 0U,
    };
    bool full = (now >= d->turned_ns) && ((now - d->turned_ns) >= MB_PT_TICK_NS);
    bool due = full && (now >= d->went_ahead_ns) && ((now - d->went_ahead_ns) >= MB_PT_STARVED_NS);
    mb_panthor_plan_out_t pl = {};
    mb_panthor_plan(entries, n_ent, room, now, full, due, &pl);
    d->looked_ns = now;
    if (full) {
        d->turned_ns = now;
        d->ahead = pl.ahead;
    }
    if (pl.ahead) {
        d->went_ahead_ns = now;
    }

    /* Identify groups to evict (resident but not in plan). */
    size_t going[MB_PT_PLAN_MAX_SLOTS];
    size_t n_going = 0U;
    for (size_t i = 0U; i < n_ent; i++) {
        if (!entries[i].has_csg) {
            continue;
        }
        bool in_plan = false;
        for (size_t k = 0U; k < pl.count; k++) {
            if (pl.order[k] == i) {
                in_plan = true;
                break;
            }
        }
        if (!in_plan && n_going < MB_PT_PLAN_MAX_SLOTS) {
            going[n_going++] = i;
            kept |= (uint16_t)(1U << entries[i].csg);
        }
    }

    uint8_t prios[MB_PT_PLAN_MAX_SLOTS] = {};
    (void)mb_panthor_pick_priorities(kept, pl.count, prios);

    /* Update CSG priorities of resident groups in plan. */
    if (d->fw.active) {
        mb_panthor_shared_t sh = pt_fw_shared(&d->fw);
        for (size_t k = 0U; k < pl.count; k++) {
            size_t i = pl.order[k];
            if (!entries[i].has_csg || entries[i].csg == prios[k]) {
                continue;
            }
            pt_file_t *f = pt_find_file(d, who[i].file_id, false);
            pt_group_t *g = (f != nullptr) ? pt_find_group(f, who[i].id) : nullptr;
            pt_vm_t *vm = (f != nullptr && g != nullptr) ? pt_find_vm(f, g->vm_id, true) : nullptr;
            if (g == nullptr || vm == nullptr || g->slot < 0 || vm->as_slot < 0) {
                continue;
            }
            mb_panthor_csf_blocks_t b = {};
            if (mb_is_ok(mb_panthor_csf_csg(&sh, &d->fw.iface, (uint32_t)g->slot, &b))) {
                g->csg_priority = prios[k];
                mb_panthor_csf_group_t cfg = pt_csf_group_cfg(g, prios[k], (uint32_t)vm->as_slot);
                mb_panthor_csf_set_priority(&sh, &d->fw.iface, &b, &cfg);
                (void)pt_ring_and_wait(d, &sh, (uint32_t)g->slot, &b, MB_PT_CSG_ENDPOINT_CONFIG);
            }
        }
    }

    /* Bring newly chosen groups onto CSG slots, evicting `going` if needed. */
    for (size_t k = 0U; k < pl.count && !atomic_load_explicit(&d->hung, memory_order_acquire);
         k++) {
        size_t i = pl.order[k];
        if (entries[i].has_csg) {
            continue;
        }
        for (;;) {
            uint32_t out_slot = 0U;
            mb_errno_t err = pt_make_resident(d, who[i].file_id, who[i].id, prios[k], &out_slot);
            if (mb_is_ok(err)) {
                pt_ring_csg_db(d, out_slot);
                break;
            }
            if (err.code == MB_EAGAIN.code &&
                !atomic_load_explicit(&d->hung, memory_order_acquire)) {
                if (n_going == 0U) {
                    goto done_turns;
                }
                size_t v = going[--n_going];
                if (!pt_leave_group(d, who[v].file_id, who[v].id, now)) {
                    break;
                }
            } else {
                goto done_turns;
            }
        }
    }

done_turns:
    mb_kfree(entries, sizeof(mb_panthor_plan_entry_t) * MB_PT_PLAN_MAX_ENTRIES,
             alignof(mb_panthor_plan_entry_t));
    mb_kfree(who, sizeof(pt_slot_owner_t) * MB_PT_PLAN_MAX_ENTRIES, alignof(pt_slot_owner_t));
    bool next = pt_take_stock(d);
    atomic_store_explicit(&d->tick_ns, next ? (now + MB_PT_TICK_NS) : 0ULL, memory_order_release);
}

/* ---------------- Tiler Heap OOM Growth & Event Handling ---------------- */

static void pt_handle_tiler_oom(panthor_dev_t *MB_NONNULL d, uint32_t slot, uint32_t j) {
    if (!d->csg_slots[slot].valid || !d->fw.active) {
        return;
    }
    uint64_t fid = d->csg_slots[slot].file_id;
    uint32_t gh = d->csg_slots[slot].id;
    mb_panthor_shared_t sh = pt_fw_shared(&d->fw);
    mb_panthor_csf_blocks_t b = {};
    mb_panthor_csf_blocks_t c = {};
    if (mb_is_err(mb_panthor_csf_csg(&sh, &d->fw.iface, slot, &b)) ||
        mb_is_err(mb_panthor_csf_cs(&sh, &d->fw.iface, slot, j, &c))) {
        return;
    }
    uint64_t addr = mb_panthor_csf_read64(&sh, c.output + MB_PT_CS_HEAP_ADDRESS);
    uint32_t vt_start = sh.read32(sh.ctx, c.output + MB_PT_CS_HEAP_VT_START);
    uint32_t vt_end = sh.read32(sh.ctx, c.output + MB_PT_CS_HEAP_VT_END);
    uint32_t frag_end = sh.read32(sh.ctx, c.output + MB_PT_CS_HEAP_FRAG_END);
    bool valid = (frag_end <= vt_end) && (vt_end < vt_start);

    pt_file_t *f = pt_find_file(d, fid, false);
    pt_group_t *g = (f != nullptr) ? pt_find_group(f, gh) : nullptr;
    pt_vm_t *vm = (f != nullptr && g != nullptr) ? pt_find_vm(f, g->vm_id, true) : nullptr;
    uint64_t stride = (1ULL << mb_pt_info_l2_line_log2(&d->info));
    if (stride < 32ULL) {
        stride = 32ULL;
    }

    uint64_t reply = 0ULL;
    bool ok = valid && vm != nullptr && vm->has_heap_pool && addr >= vm->heap_pool.va;
    if (ok) {
        size_t idx = (size_t)((addr - vm->heap_pool.va) / stride);
        if (idx >= PT_MAX_HEAPS || !vm->heaps[idx].used) {
            ok = false;
        } else {
            pt_heap_t *hp = &vm->heaps[idx];
            uint32_t in_flight = vt_start - frag_end;
            if (in_flight <= hp->target_in_flight && hp->chunk_count < hp->max_chunks &&
                hp->chunk_count < PT_MAX_HEAP_CHUNKS) {
                mb_panthor_map_t m = { .read_only = false, .no_exec = true, .cacheable = true };
                pt_kbo_t *nk = &hp->chunks[hp->chunk_count];
                if (mb_is_ok(pt_kbo_alloc_map(d, &vm->pt, vm->as_slot, vm->va_bits, &vm->krange,
                                              hp->chunk_size, m, nk))) {
                    reply = nk->va | (hp->chunk_size >> 12);
                    hp->chunk_count++;
                }
            }
        }
    }

    if (!ok && g != nullptr) {
        pt_fail_queues(g, 1U << j, MB_EIO);
        return;
    }
    mb_panthor_csf_write64(&sh, c.input + MB_PT_CS_HEAP_START, reply);
    mb_panthor_csf_write64(&sh, c.input + MB_PT_CS_HEAP_END, reply);
    mb_panthor_csf_ack_events(&sh, c.input + MB_PT_CS_REQ, c.output + MB_PT_CS_ACK,
                              MB_PT_CS_TILER_OOM);
    mb_panthor_csf_toggle(&sh, b.input + MB_PT_CSG_DB_REQ, b.output + MB_PT_CSG_DB_ACK, 1U << j);
    mb_panthor_csf_ring_group(&sh, &d->fw.iface, slot);
    pt_ring_global_db(d);
}

static void pt_slot_events(panthor_dev_t *MB_NONNULL d, uint32_t bits, bool off) {
    if (!d->fw.active) {
        return;
    }
    mb_panthor_shared_t sh = pt_fw_shared(&d->fw);
    if ((bits & MB_PT_JOB_INT_GLOBAL) != 0U) {
        (void)mb_panthor_csf_ack_global_idle(&sh, &d->fw.iface);
    }
    uint32_t max_g = d->fw.iface.groups;
    if (max_g > PT_MAX_CSG_SLOTS) {
        max_g = PT_MAX_CSG_SLOTS;
    }
    uint32_t max_s = d->fw.iface.streams;
    if (max_s > PT_MAX_QUEUES_PER_GROUP) {
        max_s = PT_MAX_QUEUES_PER_GROUP;
    }

    for (uint32_t slot = 0U; slot < max_g; slot++) {
        if ((bits & (1U << slot)) == 0U) {
            continue;
        }
        mb_panthor_csf_blocks_t b = {};
        if (mb_is_err(mb_panthor_csf_csg(&sh, &d->fw.iface, slot, &b))) {
            continue;
        }
        uint32_t irq_req = sh.read32(sh.ctx, b.output + MB_PT_CSG_CS_IRQ_REQ);
        uint32_t irq_ack = sh.read32(sh.ctx, b.input + MB_PT_CSG_CS_IRQ_ACK);
        sh.write32(sh.ctx, b.input + MB_PT_CSG_CS_IRQ_ACK, irq_req);
        uint32_t ev = mb_panthor_csf_events(&sh, b.input + MB_PT_CSG_REQ, b.output + MB_PT_CSG_ACK,
                                            MB_PT_CSG_EVENTS);
        mb_panthor_csf_ack_events(&sh, b.input + MB_PT_CSG_REQ, b.output + MB_PT_CSG_ACK, ev);

        if ((ev & MB_PT_CSG_SYNC_UPDATE) != 0U && d->csg_slots[slot].valid) {
            pt_file_t *f = pt_find_file(d, d->csg_slots[slot].file_id, false);
            pt_group_t *g = (f != nullptr) ? pt_find_group(f, d->csg_slots[slot].id) : nullptr;
            if (g != nullptr) {
                pt_sync_queue_fences(g);
            }
        }
        if ((ev & MB_PT_CSG_PROGRESS_TIMER) != 0U && d->csg_slots[slot].valid) {
            pt_time_out_group(d, d->csg_slots[slot].file_id, d->csg_slots[slot].id,
                              "firmware progress timeout");
        }

        uint32_t db = 0U;
        uint32_t fault_mask = 0U;
        uint32_t oom_mask = 0U;
        for (uint32_t j = 0U; j < max_s; j++) {
            if (((irq_req ^ irq_ack) & (1U << j)) == 0U) {
                continue;
            }
            mb_panthor_csf_blocks_t c = {};
            if (mb_is_err(mb_panthor_csf_cs(&sh, &d->fw.iface, slot, j, &c))) {
                continue;
            }
            uint32_t e = mb_panthor_csf_events(
                &sh, c.input + MB_PT_CS_REQ, c.output + MB_PT_CS_ACK,
                MB_PT_CS_FATAL_EVENT | MB_PT_CS_FAULT_EVENT | MB_PT_CS_TILER_OOM);
            if ((e & MB_PT_CS_FATAL_EVENT) != 0U) {
                if ((sh.read32(sh.ctx, c.output + MB_PT_CS_FATAL) & 0xffU) ==
                    MB_PT_CS_UNRECOVERABLE) {
                    pt_mark_hung(d, "stream unrecoverable fatal error");
                }
                fault_mask |= (1U << j);
            }
            if ((e & MB_PT_CS_FAULT_EVENT) != 0U) {
                db |= (1U << j);
            }
            mb_panthor_csf_ack_events(&sh, c.input + MB_PT_CS_REQ, c.output + MB_PT_CS_ACK,
                                      e & (MB_PT_CS_FATAL_EVENT | MB_PT_CS_FAULT_EVENT));
            if ((e & MB_PT_CS_TILER_OOM) != 0U) {
                if (off) {
                    mb_panthor_csf_ack_events(&sh, c.input + MB_PT_CS_REQ, c.output + MB_PT_CS_ACK,
                                              MB_PT_CS_TILER_OOM);
                } else {
                    oom_mask |= (1U << j);
                }
            }
        }
        if (db != 0U) {
            mb_panthor_csf_toggle(&sh, b.input + MB_PT_CSG_DB_REQ, b.output + MB_PT_CSG_DB_ACK, db);
        }
        mb_panthor_csf_ring_group(&sh, &d->fw.iface, slot);

        if (fault_mask != 0U && d->csg_slots[slot].valid) {
            pt_file_t *f = pt_find_file(d, d->csg_slots[slot].file_id, false);
            pt_group_t *g = (f != nullptr) ? pt_find_group(f, d->csg_slots[slot].id) : nullptr;
            if (g != nullptr) {
                pt_fail_queues(g, fault_mask, MB_EIO);
            }
        }
        for (uint32_t j = 0U; j < max_s; j++) {
            if ((oom_mask & (1U << j)) != 0U) {
                pt_handle_tiler_oom(d, slot, j);
            }
        }
    }
    pt_ring_global_db(d);
}

/* ---------------- Interrupt Handling (MMU Fault Disable BEFORE core_lock) ---------------- */

static void pt_stop_faulted_as(panthor_dev_t *MB_NONNULL d, uint32_t bits) {
    for (uint32_t slot = 0U; slot < PT_MAX_AS_SLOTS; slot++) {
        if ((bits & (1U << slot)) == 0U) {
            continue;
        }
        uint32_t st = mb_pt_read32(&d->regs, mb_panthor_mmu_as_reg(slot, MB_PT_AS_FAULTSTATUS));
        uint64_t addr = mb_pt_read64(&d->regs, mb_panthor_mmu_as_reg(slot, MB_PT_AS_FAULTADDRESS));
        mb_logf("panthor0: MMU fault on AS %u: status=0x%x addr=0x%llx\n", (unsigned int)slot,
                (unsigned int)st, (unsigned long long)addr);
        if (slot != 0U) {
            (void)mb_panthor_mmu_disable(&d->regs, &g_pt_delay, slot);
        }
    }
}

static void pt_service_irqs(panthor_dev_t *MB_NONNULL d, mb_sleepable_t *MB_NONNULL ctx)
    MB_REQUIRES(ctx) {
    static const uint32_t k_blocks[3] = {
        MB_PT_REG_JOB_INT,
        MB_PT_REG_MMU_INT,
        MB_PT_REG_GPU_INT,
    };
    uint32_t lines = atomic_exchange_explicit(&d->pending_irq_lines, 0U, memory_order_acq_rel);
    if (lines == 0U) {
        return;
    }
    for (uint32_t line = 0U; line < 3U; line++) {
        if ((lines & (1U << line)) == 0U) {
            continue;
        }
        uint32_t blk = k_blocks[line];
        uint32_t enabled = (line == 0U)
                               ? UINT32_MAX
                               : (line == 1U
                                      ? atomic_load_explicit(&d->mmu_mask, memory_order_acquire)
                                      : MB_PT_GPU_EVENTS);
        /*
         * CRITICAL INVARIANT (docs/lld/panthor.md):
         * For MMU faults (line 1), read/clear and disable the faulting AS slot
         * BEFORE taking core_lock so a thread holding core_lock waiting on the
         * stalled firmware cannot deadlock!
         */
        mb_sleeplock_lock(&d->events_lock, ctx);
        uint64_t resets_before = atomic_load_explicit(&d->resets, memory_order_acquire);
        uint32_t bits = mb_pt_read32(&d->regs, blk + MB_PT_INT_RAWSTAT) & enabled;
        if (bits != 0U) {
            mb_pt_write32(&d->regs, blk + MB_PT_INT_CLEAR, bits);
            if (line == 1U) {
                atomic_fetch_and_explicit(&d->mmu_mask, ~(bits & 0xffffU), memory_order_acq_rel);
                pt_stop_faulted_as(d, bits);
            }
        }
        mb_sleeplock_unlock(&d->events_lock);

        if (bits == 0U) {
            continue;
        }
        mb_sleeplock_lock(&d->core_lock, ctx);
        if (atomic_load_explicit(&d->resets, memory_order_acquire) != resets_before) {
            mb_sleeplock_unlock(&d->core_lock);
            continue;
        }
        if (line == 0U) {
            pt_slot_events(d, bits, false);
            if (d->waiting && !d->ahead) {
                uint64_t now = mb_now_ns();
                uint64_t at = d->looked_ns + MB_PT_TICK_NS / 10ULL;
                pt_turn_at(d, now > at ? now : at);
            }
        } else if (line == 1U) {
            for (uint32_t slot = 1U; slot < PT_MAX_AS_SLOTS; slot++) {
                if ((bits & (1U << slot)) == 0U || !d->as_slots[slot].valid) {
                    continue;
                }
                pt_file_t *f = pt_find_file(d, d->as_slots[slot].file_id, false);
                if (f == nullptr) {
                    continue;
                }
                uint32_t vm_id = d->as_slots[slot].id;
                pt_vm_t *vm = pt_find_vm(f, vm_id, true);
                if (vm != nullptr) {
                    vm->faulted = true;
                }
                for (size_t gi = 0U; gi < PT_MAX_GROUPS_PER_FILE; gi++) {
                    pt_group_t *g = f->groups[gi];
                    if (g != nullptr && g->used && g->vm_id == vm_id) {
                        pt_fail_queues(g, UINT32_MAX, MB_EFAULT);
                    }
                }
            }
        } else if (line == 2U) {
            if ((bits & MB_PT_INT_MCU_STATUS_CHANGED) != 0U && d->fw.active &&
                !atomic_load_explicit(&d->boot_failed, memory_order_acquire) &&
                !atomic_load_explicit(&d->gone, memory_order_acquire) &&
                mb_pt_read32(&d->regs, MB_PT_REG_MCU_STATUS) != MB_PT_MCU_STATUS_ENABLED) {
                pt_mark_hung(d, "microcontroller stopped unexpectedly");
            }
        }
        mb_sleeplock_unlock(&d->core_lock);
    }
}

/* Real hardware IRQ filter callback (masks level line & wakes worker). */
static bool pt_hw_irq_job(void *MB_NULLABLE ctx) {
    panthor_dev_t *d = (panthor_dev_t *)ctx;
    if (d == nullptr) {
        return false;
    }
    atomic_fetch_or_explicit(&d->pending_irq_lines, 1U << 0, memory_order_release);
    pt_wake_worker(d);
    return true;
}

static bool pt_hw_irq_mmu(void *MB_NULLABLE ctx) {
    panthor_dev_t *d = (panthor_dev_t *)ctx;
    if (d == nullptr) {
        return false;
    }
    atomic_fetch_or_explicit(&d->pending_irq_lines, 1U << 1, memory_order_release);
    pt_wake_worker(d);
    return true;
}

static bool pt_hw_irq_gpu(void *MB_NULLABLE ctx) {
    panthor_dev_t *d = (panthor_dev_t *)ctx;
    if (d == nullptr) {
        return false;
    }
    atomic_fetch_or_explicit(&d->pending_irq_lines, 1U << 2, memory_order_release);
    pt_wake_worker(d);
    return true;
}

/* ---------------- VM & Group Lifecycle ---------------- */

static void pt_drop_vm_locked(panthor_dev_t *MB_NONNULL d, pt_file_t *MB_NONNULL f,
                              uint32_t vm_id) {
    for (size_t i = 0U; i < PT_MAX_VMS_PER_FILE; i++) {
        pt_vm_t *vm = f->vms[i];
        if (vm == nullptr || !vm->used || vm->id != vm_id) {
            continue;
        }
        f->vms[i] = nullptr;
        if (vm->as_slot > 0) {
            uint32_t slot = (uint32_t)vm->as_slot;
            if (!pt_vacate_as(d, slot)) {
                /* Cannot free while GPU may still walk these tables. */
                return;
            }
            d->as_slots[slot].valid = false;
            atomic_fetch_and_explicit(&d->mmu_mask, ~(1U << slot), memory_order_acq_rel);
        }
        for (size_t m = 0U; m < PT_MAX_MAPPINGS; m++) {
            if (vm->mappings[m].used && vm->mappings[m].gem != nullptr) {
                mb_buffer_release(vm->mappings[m].gem);
                vm->mappings[m].gem = nullptr;
                vm->mappings[m].used = false;
            }
        }
        for (size_t h = 0U; h < PT_MAX_HEAPS; h++) {
            if (!vm->heaps[h].used) {
                continue;
            }
            for (size_t c = 0U; c < vm->heaps[h].chunk_count; c++) {
                pt_kbo_free(d, &vm->heaps[h].chunks[c]);
            }
            vm->heaps[h].used = false;
        }
        if (vm->has_heap_pool) {
            pt_kbo_free(d, &vm->heap_pool);
        }
        for (size_t r = 0U; r < vm->retired_count; r++) {
            pt_kbo_free(d, &vm->retired[r]);
        }
        pt_pagetables_free(d, &vm->pt);
        mb_kfree(vm, sizeof(pt_vm_t), alignof(pt_vm_t));
        return;
    }
}

static mb_errno_t pt_vm_destroy_locked(panthor_dev_t *MB_NONNULL d, uint64_t file_id,
                                       uint32_t vm_id) {
    pt_file_t *f = pt_find_file(d, file_id, false);
    pt_vm_t *vm = (f != nullptr) ? pt_find_vm(f, vm_id, false) : nullptr;
    if (vm == nullptr) {
        return MB_EINVAL;
    }
    vm->destroyed = true;
    if (vm->users == 0U) {
        pt_drop_vm_locked(d, f, vm_id);
    }
    return MB_OK;
}

static void pt_vm_kbo_free(panthor_dev_t *MB_NONNULL d, pt_vm_t *MB_NULLABLE vm,
                           pt_kbo_t *MB_NONNULL k) {
    if (!k->active) {
        return;
    }
    if (vm == nullptr) {
        pt_kbo_free(d, k);
        return;
    }
    uint64_t va = k->va;
    uint64_t len = (uint64_t)k->dma.len;
    mb_errno_t err = pt_as_update_begin(d, vm->as_slot, va, va + len);
    if (mb_is_ok(err)) {
        pt_table_ctx_t tc = { .dev = d, .pt = &vm->pt };
        mb_panthor_tables_t tbl = {
            .ctx = &tc,
            .alloc_table = pt_tbl_alloc,
            .read_desc = pt_tbl_read,
            .write_desc = pt_tbl_write,
        };
        (void)mb_panthor_mmu_unmap(&tbl, vm->pt.root_pa, vm->va_bits, va, len);
        err = pt_as_update_end(d, vm->as_slot);
    }
    if (mb_is_ok(err)) {
        pt_kbo_free(d, k);
    } else if (vm->retired_count < PT_MAX_RETIRED_KBOS) {
        vm->retired[vm->retired_count++] = *k;
        k->active = false;
    }
}

static mb_errno_t pt_group_destroy_locked(panthor_dev_t *MB_NONNULL d, uint64_t file_id,
                                          uint32_t handle, mb_sleepable_t *MB_NONNULL ctx)
    MB_REQUIRES(ctx) {
    pt_file_t *f = pt_find_file(d, file_id, false);
    if (f == nullptr) {
        return MB_EINVAL;
    }
    pt_group_t *g = nullptr;
    for (size_t i = 0U; i < PT_MAX_GROUPS_PER_FILE; i++) {
        if (f->groups[i] != nullptr && f->groups[i]->used && f->groups[i]->handle == handle) {
            g = f->groups[i];
            f->groups[i] = nullptr;
            break;
        }
    }
    if (g == nullptr) {
        return MB_EINVAL;
    }

    bool off_fw = true;
    if (g->slot >= 0) {
        uint32_t slot = (uint32_t)g->slot;
        off_fw = g->leaving ? pt_suspend_slot(d, slot) : pt_terminate_slot(d, slot, g->queue_count);
        d->csg_slots[slot].valid = false;
        if (d->waiting) {
            pt_turn_at(d, mb_now_ns());
        }
        if (!off_fw) {
            pt_mark_hung(d, "group did not leave slot");
            off_fw = pt_recover_locked(d, ctx);
        }
    }
    pt_finish_queues(g, UINT32_MAX, MB_ECANCELED);

    for (size_t q = 0U; q < g->queue_count; q++) {
        if (g->queues[q].last_fence != nullptr) {
            mb_fence_release(g->queues[q].last_fence);
            g->queues[q].last_fence = nullptr;
        }
    }

    if (!off_fw || !d->fw.active) {
        /* GPU may still touch memory; keep allocation unfreed until unbind. */
        return MB_OK;
    }

    pt_mcu_kbo_free(d, &g->suspend);
    pt_mcu_kbo_free(d, &g->protm);
    pt_vm_t *vm = pt_find_vm(f, g->vm_id, true);
    for (size_t q = 0U; q < g->queue_count; q++) {
        pt_mcu_kbo_free(d, &g->queues[q].io);
        pt_vm_kbo_free(d, vm, &g->queues[q].ring);
    }
    pt_vm_kbo_free(d, vm, &g->syncs);

    uint32_t vm_id = g->vm_id;
    mb_kfree(g, sizeof(pt_group_t), alignof(pt_group_t));

    if (vm != nullptr && vm->users > 0U) {
        vm->users--;
        if (vm->users == 0U) {
            if (vm->destroyed) {
                pt_drop_vm_locked(d, f, vm_id);
            } else if (vm->as_slot > 0) {
                uint32_t s = (uint32_t)vm->as_slot;
                if (pt_vacate_as(d, s)) {
                    vm->as_slot = -1;
                    d->as_slots[s].valid = false;
                    atomic_fetch_and_explicit(&d->mmu_mask, ~(1U << s), memory_order_acq_rel);
                }
            }
        }
    }
    return MB_OK;
}

static void pt_cleanup_file_locked(panthor_dev_t *MB_NONNULL d, uint64_t file_id,
                                   mb_sleepable_t *MB_NONNULL ctx) MB_REQUIRES(ctx) {
    pt_file_t *f = pt_find_file(d, file_id, false);
    if (f == nullptr) {
        return;
    }
    for (size_t i = 0U; i < PT_MAX_GROUPS_PER_FILE; i++) {
        if (f->groups[i] != nullptr && f->groups[i]->used) {
            (void)pt_group_destroy_locked(d, file_id, f->groups[i]->handle, ctx);
        }
    }
    for (size_t i = 0U; i < PT_MAX_VMS_PER_FILE; i++) {
        if (f->vms[i] != nullptr && f->vms[i]->used) {
            (void)pt_vm_destroy_locked(d, file_id, f->vms[i]->id);
        }
    }
    bool empty = true;
    for (size_t i = 0U; i < PT_MAX_VMS_PER_FILE; i++) {
        if (f->vms[i] != nullptr) {
            empty = false;
            break;
        }
    }
    if (empty) {
        for (size_t i = 0U; i < PT_MAX_FILES; i++) {
            if (d->files[i] == f) {
                d->files[i] = nullptr;
                break;
            }
        }
        mb_kfree(f, sizeof(pt_file_t), alignof(pt_file_t));
    }
}

/* ---------------- Driver Worker Thread ---------------- */

static void pt_worker_main(void *MB_NULLABLE arg) {
    panthor_dev_t *d = (panthor_dev_t *)arg;
    if (d == nullptr) {
        mb_thread_exit();
    }
    mb_sleepable_t can_sleep = {};
    mb_sleepable_acquire(&can_sleep);

    uint64_t last_ping = mb_now_ns();
    while (!atomic_load_explicit(&d->exit_worker, memory_order_acquire) &&
           !atomic_load_explicit(&d->gone, memory_order_acquire)) {
        /* 1. Step simulated Mali-G720 CSF execution if active in QEMU. */
        if (!d->is_real_hw) {
            mb_sleeplock_lock(&d->core_lock, &can_sleep);
            if (d->fw.active && !atomic_load_explicit(&d->hung, memory_order_acquire) &&
                !atomic_load_explicit(&d->boot_failed, memory_order_acquire)) {
                mb_panthor_sim_step(&d->sim, 32U);
            }
            mb_sleeplock_unlock(&d->core_lock);
        }

        /* 2. Service pending JOB/MMU/GPU interrupts (MMU slot disable BEFORE core_lock!). */
        pt_service_irqs(d, &can_sleep);

        /* 3. Deferred mcu_boot request from sysctl. */
        if (atomic_exchange_explicit(&d->boot_requested, false, memory_order_acq_rel)) {
            (void)pt_ensure_booted(d, &can_sleep);
        }

        /* 4. 10 ms turns scheduler. */
        uint64_t now = mb_now_ns();
        uint64_t tick = atomic_load_explicit(&d->tick_ns, memory_order_acquire);
        if (tick != 0ULL && now >= tick && !atomic_load_explicit(&d->hung, memory_order_acquire)) {
            mb_sleeplock_lock(&d->core_lock, &can_sleep);
            bool need = !atomic_load_explicit(&d->gone, memory_order_acquire) &&
                        !atomic_load_explicit(&d->boot_failed, memory_order_acquire) &&
                        pt_take_stock(d);
            if (!need) {
                atomic_store_explicit(&d->tick_ns, 0ULL, memory_order_release);
            }
            mb_sleeplock_unlock(&d->core_lock);
            if (need && mb_is_ok(pt_power_wake(d, &can_sleep))) {
                mb_sleeplock_lock(&d->core_lock, &can_sleep);
                if (!atomic_load_explicit(&d->gone, memory_order_acquire) &&
                    !atomic_load_explicit(&d->boot_failed, memory_order_acquire) &&
                    !atomic_load_explicit(&d->hung, memory_order_acquire)) {
                    pt_run_turns(d, mb_now_ns());
                }
                mb_sleeplock_unlock(&d->core_lock);
                pt_power_release(d, &can_sleep);
            }
        }

        /* 5. 5 s per-queue job watchdog. */
        uint64_t deadline = atomic_load_explicit(&d->deadline_ns, memory_order_acquire);
        now = mb_now_ns();
        if (deadline != 0ULL && now >= deadline) {
            mb_sleeplock_lock(&d->core_lock, &can_sleep);
            uint64_t of = 0ULL;
            uint32_t oh = 0U;
            bool overdue = pt_find_overdue(d, now, &of, &oh);
            mb_sleeplock_unlock(&d->core_lock);
            if (overdue && !atomic_load_explicit(&d->hung, memory_order_acquire) &&
                mb_is_ok(pt_power_wake(d, &can_sleep))) {
                mb_sleeplock_lock(&d->core_lock, &can_sleep);
                if (!atomic_load_explicit(&d->gone, memory_order_acquire) &&
                    !atomic_load_explicit(&d->boot_failed, memory_order_acquire) &&
                    pt_answers_ping(d)) {
                    while (pt_find_overdue(d, mb_now_ns(), &of, &oh)) {
                        pt_time_out_group(d, of, oh, "job exceeded 5 s limit");
                        if (atomic_load_explicit(&d->hung, memory_order_acquire)) {
                            break;
                        }
                    }
                }
                mb_sleeplock_unlock(&d->core_lock);
                pt_power_release(d, &can_sleep);
            }
        }

        /* 6. Firmware hang recovery. */
        if (atomic_load_explicit(&d->hung, memory_order_acquire)) {
            if (mb_is_ok(pt_power_wake(d, &can_sleep))) {
                mb_sleeplock_lock(&d->core_lock, &can_sleep);
                (void)pt_recover_locked(d, &can_sleep);
                mb_sleeplock_unlock(&d->core_lock);
                pt_power_release(d, &can_sleep);
            } else {
                atomic_store_explicit(&d->hung, false, memory_order_release);
            }
        }

        /* 7. Closed DRM client file cleanup. */
        uint64_t closed_local[PT_MAX_CLOSED_QUEUE];
        size_t n_closed = 0U;
        mb_spin_lock(&d->state_lock);
        n_closed = d->closed_count;
        if (n_closed > 0U) {
            memcpy(closed_local, d->closed_files, n_closed * sizeof(uint64_t));
            d->closed_count = 0U;
        }
        mb_spin_unlock(&d->state_lock);
        if (n_closed > 0U && mb_is_ok(pt_power_wake(d, &can_sleep))) {
            mb_sleeplock_lock(&d->core_lock, &can_sleep);
            for (size_t i = 0U; i < n_closed; i++) {
                pt_cleanup_file_locked(d, closed_local[i], &can_sleep);
            }
            mb_sleeplock_unlock(&d->core_lock);
            pt_power_release(d, &can_sleep);
        }

        /* 8. Periodic 12 s firmware ping while powered on. */
        now = mb_now_ns();
        if (now >= last_ping && (now - last_ping) >= PT_PING_INTERVAL_NS) {
            mb_sleeplock_lock(&d->power_lock, &can_sleep);
            bool is_on = (d->power_phase == PT_PWR_ON);
            if (is_on) {
                d->power_holds++;
            }
            mb_sleeplock_unlock(&d->power_lock);
            if (is_on) {
                mb_sleeplock_lock(&d->core_lock, &can_sleep);
                if (!atomic_load_explicit(&d->gone, memory_order_acquire)) {
                    (void)pt_answers_ping(d);
                }
                mb_sleeplock_unlock(&d->core_lock);
                pt_power_release(d, &can_sleep);
            }
            last_ping = now;
        }

        /* 9. 50 ms idle autosuspend. */
        pt_try_idle_suspend(d, &can_sleep);

        /* Sleep briefly (2 ms when active for smooth turns/sim, 10 ms when idle). */
        uint64_t sleep_ms = (!d->is_real_hw && d->power_phase == PT_PWR_ON) ? 2ULL : 10ULL;
        mb_sleep_ms(sleep_ms, &can_sleep);
    }

    mb_sleepable_release(&can_sleep);
    mb_thread_exit();
}

/* ---------------- Panthor 1.6 UAPI Ioctl Handlers ---------------- */

static mb_errno_t pt_uapi_wait_syncs(const mb_drm_ioctl_ctx_t *MB_NONNULL icx, uint64_t arr_ua,
                                     uint32_t stride, uint32_t count, mb_sleepable_t *MB_NONNULL ctx)
    MB_REQUIRES(ctx) {
    if (count == 0U) {
        return MB_OK;
    }
    if (count > 64U || stride < 16U || stride > 64U) {
        return MB_EINVAL;
    }
    uint8_t raw[64];
    for (uint32_t i = 0U; i < count; i++) {
        uint64_t addr = 0ULL;
        if (ckd_add(&addr, arr_ua, (uint64_t)i * (uint64_t)stride)) {
            return MB_EFAULT;
        }
        mb_errno_t err = icx->copy_in(icx->opaque, raw, addr, stride);
        if (mb_is_err(err)) {
            return err;
        }
        uint32_t flags = uapi_u32(raw, 0U);
        if ((flags & ~(PT_SYNC_TYPE_MASK | PT_SYNC_SIGNAL)) != 0U) {
            return MB_EINVAL;
        }
        uint32_t ty = flags & PT_SYNC_TYPE_MASK;
        if (ty != PT_SYNC_BINARY && ty != PT_SYNC_TIMELINE) {
            return MB_EINVAL;
        }
        bool timeline = (ty == PT_SYNC_TIMELINE);
        uint64_t pt = uapi_u64(raw, 8U);
        if (!timeline && pt != 0ULL) {
            return MB_EINVAL;
        }
        if ((flags & PT_SYNC_SIGNAL) != 0U) {
            continue;
        }
        err = icx->wait_syncobj(icx->opaque, uapi_u32(raw, 4U), timeline, pt, 30000000000ULL, ctx);
        if (mb_is_err(err)) {
            return err;
        }
    }
    return MB_OK;
}

static mb_errno_t pt_uapi_signal_syncs(const mb_drm_ioctl_ctx_t *MB_NONNULL icx, uint64_t arr_ua,
                                       uint32_t stride, uint32_t count,
                                       mb_fence_t *MB_NONNULL fence) {
    if (count == 0U) {
        return MB_OK;
    }
    uint8_t raw[64];
    for (uint32_t i = 0U; i < count; i++) {
        uint64_t addr = 0ULL;
        if (ckd_add(&addr, arr_ua, (uint64_t)i * (uint64_t)stride)) {
            return MB_EFAULT;
        }
        mb_errno_t err = icx->copy_in(icx->opaque, raw, addr, stride);
        if (mb_is_err(err)) {
            return err;
        }
        uint32_t flags = uapi_u32(raw, 0U);
        if ((flags & PT_SYNC_SIGNAL) == 0U) {
            continue;
        }
        bool timeline = ((flags & PT_SYNC_TYPE_MASK) == PT_SYNC_TIMELINE);
        err = icx->signal_syncobj(icx->opaque, uapi_u32(raw, 4U), timeline, uapi_u64(raw, 8U),
                                  fence);
        if (mb_is_err(err)) {
            return err;
        }
    }
    return MB_OK;
}

static mb_errno_t pt_handle_dev_query(panthor_dev_t *MB_NONNULL d,
                                      const mb_drm_ioctl_ctx_t *MB_NONNULL icx,
                                      uint8_t *MB_NONNULL arg, mb_sleepable_t *MB_NONNULL ctx)
    MB_REQUIRES(ctx) {
    uint32_t ty = uapi_u32(arg, 0U);
    uint32_t size = uapi_u32(arg, 4U);
    uint64_t ptr = uapi_u64(arg, 8U);

    size_t len = 0U, min_sz = 0U;
    if (ty == PT_QUERY_GPU_INFO) {
        len = 112U;
        min_sz = 96U;
    } else if (ty == PT_QUERY_CSIF_INFO) {
        len = 24U;
        min_sz = 24U;
    } else if (ty == PT_QUERY_TIMESTAMP_INFO) {
        len = 56U;
        min_sz = 16U;
    } else if (ty == PT_QUERY_GROUP_PRIORITIES_INFO) {
        len = 4U;
        min_sz = 4U;
    } else {
        return MB_EINVAL;
    }
    if (ptr == 0ULL) {
        uapi_put32(arg, 4U, (uint32_t)len);
        return MB_OK;
    }
    if (size < min_sz || size > 256U) {
        return MB_EINVAL;
    }

    uint8_t out[256] = {};
    if (ty == PT_QUERY_GPU_INFO) {
        const mb_panthor_info_t *i = &d->info;
        uapi_put32(out, 0U, i->gpu_id);
        uapi_put32(out, 4U, i->revid);
        uapi_put32(out, 8U, i->csf_id);
        uapi_put32(out, 12U, i->l2_features);
        uapi_put32(out, 16U, i->tiler_features);
        uapi_put32(out, 20U, i->mem_features);
        uapi_put32(out, 24U, i->mmu_features);
        uapi_put32(out, 28U, i->thread_features);
        uapi_put32(out, 32U, i->thread_max_threads);
        uapi_put32(out, 36U, i->thread_max_workgroup_size);
        uapi_put32(out, 40U, i->thread_max_barrier_size);
        uapi_put32(out, 44U, i->coherency_features);
        for (size_t k = 0U; k < 4U; k++) {
            uapi_put32(out, 48U + 4U * k, i->texture_features[k]);
        }
        uapi_put32(out, 64U, i->as_present);
        uapi_put64(out, 72U, i->shader_present);
        uapi_put64(out, 80U, i->l2_present);
        uapi_put64(out, 88U, i->tiler_present);
        uapi_put32(out, 96U, i->core_features);
        uapi_put64(out, 104U, i->gpu_features);
    } else if (ty == PT_QUERY_GROUP_PRIORITIES_INFO) {
        out[0] = (uint8_t)(0x03U | (icx->may_prioritize ? 0x0cU : 0x00U));
    } else if (ty == PT_QUERY_CSIF_INFO) {
        mb_sleeplock_lock(&d->core_lock, ctx);
        if (!d->fw.active) {
            mb_sleeplock_unlock(&d->core_lock);
            return MB_ENODEV;
        }
        const mb_panthor_csf_iface_t *i = &d->fw.iface;
        uapi_put32(out, 0U, i->groups < 16U ? i->groups : 16U);
        uapi_put32(out, 4U, i->streams);
        uapi_put32(out, 8U, mb_pt_csf_work_regs(i));
        uapi_put32(out, 12U, (i->cs_features >> 8) & 0xffU);
        uapi_put32(out, 16U, 4U);
        mb_sleeplock_unlock(&d->core_lock);
    } else if (ty == PT_QUERY_TIMESTAMP_INFO) {
        uint8_t inb[56] = {};
        size_t clen = (size < sizeof(inb)) ? size : sizeof(inb);
        mb_errno_t err = icx->copy_in(icx->opaque, inb, ptr, clen);
        if (mb_is_err(err)) {
            return err;
        }
        uint32_t flags = uapi_u32(inb, 24U);
        if (flags == 0U) {
            flags = 1U | (1U << 4) | (1U << 6);
        }
        if ((flags & ~0xffU) != 0U || ((flags >> 1) & 7U) > 2U) {
            return MB_EINVAL;
        }
        err = pt_power_wake(d, ctx);
        if (mb_is_err(err)) {
            return err;
        }
        uint64_t t0 = mb_now_ns();
        if ((flags & 1U) != 0U) {
            uapi_put64(out, 8U, mb_pt_read_counter(&d->regs, MB_PT_REG_TIMESTAMP));
        }
        if (((flags >> 1) & 7U) != 0U) {
            uint64_t ns = mb_now_ns();
            uapi_put64(out, 40U, ns / 1000000000ULL);
            uapi_put64(out, 48U, ns % 1000000000ULL);
        }
        if ((flags & (1U << 5)) != 0U) {
            uapi_put64(out, 32U, mb_pt_read_counter(&d->regs, MB_PT_REG_CYCLE_COUNT));
        }
        if ((flags & (1U << 4)) != 0U) {
            uapi_put64(out, 16U, mb_pt_read64(&d->regs, MB_PT_REG_TIMESTAMP_OFFSET));
        }
        if ((flags & (1U << 6)) != 0U) {
            uapi_put64(out, 0U, d->timer_hz);
        }
        uapi_put32(out, 24U, flags);
        if ((flags & (1U << 7)) != 0U) {
            uapi_put32(out, 28U, (uint32_t)(mb_now_ns() - t0));
        }
        pt_power_release(d, ctx);
    }
    return icx->copy_out(icx->opaque, out, ptr, size);
}

static mb_errno_t pt_handle_vm_create(panthor_dev_t *MB_NONNULL d,
                                      const mb_drm_ioctl_ctx_t *MB_NONNULL icx,
                                      uint8_t *MB_NONNULL arg, mb_sleepable_t *MB_NONNULL ctx)
    MB_REQUIRES(ctx) {
    if (uapi_u32(arg, 0U) != 0U) {
        return MB_EINVAL;
    }
    uint64_t asked = uapi_u64(arg, 8U);
    uint8_t va_bits = mb_pt_info_va_bits(&d->info);
    uint64_t full = 1ULL << va_bits;
    if (full < 0x10000000ULL) {
        return MB_EINVAL;
    }
    uint64_t cap = full - 0x10000000ULL;
    uint64_t user = (asked != 0ULL) ? asked : ((va_bits > 32U) ? (full / 2ULL) : cap);
    if (user > cap) {
        return MB_EINVAL;
    }
    uint64_t room = full - user;
    uint64_t kernel = 1ULL << (63U - (uint32_t)__builtin_clzll(room));
    uint64_t user_end = full - kernel;

    mb_sleeplock_lock(&d->core_lock, ctx);
    pt_file_t *f = pt_find_file(d, icx->file_id, true);
    if (f == nullptr) {
        mb_sleeplock_unlock(&d->core_lock);
        return MB_ENOMEM;
    }
    size_t slot = PT_MAX_VMS_PER_FILE;
    for (size_t i = 0U; i < PT_MAX_VMS_PER_FILE; i++) {
        if (f->vms[i] == nullptr) {
            slot = i;
            break;
        }
    }
    if (slot == PT_MAX_VMS_PER_FILE) {
        mb_sleeplock_unlock(&d->core_lock);
        return MB_EBUSY;
    }
    pt_vm_t *vm = (pt_vm_t *)mb_kmalloc(sizeof(pt_vm_t), alignof(pt_vm_t));
    if (vm == nullptr) {
        mb_sleeplock_unlock(&d->core_lock);
        return MB_ENOMEM;
    }
    memset(vm, 0, sizeof(*vm));
    mb_errno_t err = pt_pagetables_init(d, &vm->pt);
    if (mb_is_err(err)) {
        mb_kfree(vm, sizeof(pt_vm_t), alignof(pt_vm_t));
        mb_sleeplock_unlock(&d->core_lock);
        return err;
    }
    uint32_t vm_id = (uint32_t)(slot + 1U);
    vm->used = true;
    vm->id = vm_id;
    vm->va_bits = va_bits;
    vm->user_end = user_end;
    vm->krange = (pt_va_range_t){ .next = user_end, .end = full };
    vm->as_slot = -1;
    f->vms[slot] = vm;
    mb_sleeplock_unlock(&d->core_lock);

    uapi_put32(arg, 4U, vm_id);
    uapi_put64(arg, 8U, user_end);
    return MB_OK;
}

static mb_errno_t pt_handle_vm_bind(panthor_dev_t *MB_NONNULL d,
                                    const mb_drm_ioctl_ctx_t *MB_NONNULL icx,
                                    uint8_t *MB_NONNULL arg, mb_sleepable_t *MB_NONNULL ctx)
    MB_REQUIRES(ctx) {
    uint32_t vm_id = uapi_u32(arg, 0U);
    uint32_t flags = uapi_u32(arg, 4U);
    uint32_t op_stride = uapi_u32(arg, 8U);
    uint32_t op_count = uapi_u32(arg, 12U);
    uint64_t op_arr = uapi_u64(arg, 16U);
    bool async = (flags & PT_BIND_ASYNC) != 0U;

    if (op_count == 0U) {
        return MB_OK;
    }
    if (op_count > 64U || op_stride < 48U || op_stride > 96U) {
        return MB_EINVAL;
    }

    uint8_t op_raw[96];
    /* Pass 1: validate & wait on in-syncs before taking power/core locks. */
    for (uint32_t k = 0U; k < op_count; k++) {
        uint64_t addr = 0ULL;
        if (ckd_add(&addr, op_arr, (uint64_t)k * (uint64_t)op_stride)) {
            return MB_EFAULT;
        }
        mb_errno_t err = icx->copy_in(icx->opaque, op_raw, addr, op_stride);
        if (mb_is_err(err)) {
            return err;
        }
        uint32_t s_stride = uapi_u32(op_raw, 32U);
        uint32_t s_count = uapi_u32(op_raw, 36U);
        uint64_t s_arr = uapi_u64(op_raw, 40U);
        if (!async && s_count > 0U) {
            return MB_EINVAL;
        }
        err = pt_uapi_wait_syncs(icx, s_arr, s_stride, s_count, ctx);
        if (mb_is_err(err)) {
            return err;
        }
    }

    mb_errno_t werr = pt_power_wake(d, ctx);
    if (mb_is_err(werr)) {
        return werr;
    }

    mb_errno_t final_err = MB_OK;
    for (uint32_t k = 0U; k < op_count; k++) {
        uint64_t addr = op_arr + (uint64_t)k * (uint64_t)op_stride;
        mb_errno_t err = icx->copy_in(icx->opaque, op_raw, addr, op_stride);
        if (mb_is_err(err)) {
            final_err = err;
            break;
        }
        uint32_t op = uapi_u32(op_raw, 0U);
        uint32_t bo_h = uapi_u32(op_raw, 4U);
        uint64_t bo_off = uapi_u64(op_raw, 8U);
        uint64_t va = uapi_u64(op_raw, 16U);
        uint64_t size = uapi_u64(op_raw, 24U);
        uint32_t op_ty = op & PT_OP_TYPE_MASK;

        if (op_ty == PT_OP_SYNC_ONLY) {
            if ((op & ~PT_OP_TYPE_MASK) != 0U || bo_h != 0U || bo_off != 0ULL || va != 0ULL ||
                size != 0ULL) {
                final_err = MB_EINVAL;
                break;
            }
            continue;
        }
        if (size == 0ULL && !async) {
            continue;
        }
        if (((va | size) & 0xfffULL) != 0ULL) {
            final_err = MB_EINVAL;
            break;
        }

        mb_buffer_t *gem = nullptr;
        uint64_t *pas = nullptr;
        size_t n_pages = (size_t)(size >> 12);
        if (op_ty == PT_OP_MAP) {
            if ((op & ~(PT_MAP_READONLY | PT_MAP_NOEXEC | PT_MAP_UNCACHED)) != 0U ||
                (bo_off & 0xfffULL) != 0ULL) {
                final_err = MB_EINVAL;
                break;
            }
            gem = icx->get_gem(icx->opaque, bo_h, nullptr);
            if (gem == nullptr || bo_off > gem->size || size > gem->size - bo_off) {
                if (gem != nullptr) {
                    mb_buffer_release(gem);
                }
                final_err = MB_EINVAL;
                break;
            }
            pas = (uint64_t *)mb_kmalloc(n_pages * sizeof(uint64_t), alignof(uint64_t));
            if (pas == nullptr) {
                mb_buffer_release(gem);
                final_err = MB_ENOMEM;
                break;
            }
            err = mb_buffer_get_phys_pages(gem, bo_off >> 12, n_pages, pas, ctx);
            if (mb_is_err(err)) {
                mb_kfree(pas, n_pages * sizeof(uint64_t), alignof(uint64_t));
                mb_buffer_release(gem);
                final_err = err;
                break;
            }
        } else if (op_ty != PT_OP_UNMAP) {
            final_err = MB_EINVAL;
            break;
        } else if ((op & ~PT_OP_TYPE_MASK) != 0U || bo_h != 0U || bo_off != 0ULL) {
            final_err = MB_EINVAL;
            break;
        }

        mb_sleeplock_lock(&d->core_lock, ctx);
        pt_file_t *f = pt_find_file(d, icx->file_id, false);
        pt_vm_t *vm = (f != nullptr) ? pt_find_vm(f, vm_id, false) : nullptr;
        uint64_t end_va = 0ULL;
        if (vm == nullptr || ckd_add(&end_va, va, size) || end_va > vm->user_end ||
            (op_ty == PT_OP_MAP && vm->unusable)) {
            err = MB_EINVAL;
        } else {
            pt_table_ctx_t tc = { .dev = d, .pt = &vm->pt };
            mb_panthor_tables_t tbl = {
                .ctx = &tc,
                .alloc_table = pt_tbl_alloc,
                .read_desc = pt_tbl_read,
                .write_desc = pt_tbl_write,
            };
            err = pt_as_update_begin(d, vm->as_slot, va, end_va);
            if (mb_is_ok(err)) {
                (void)mb_panthor_mmu_unmap(&tbl, vm->pt.root_pa, vm->va_bits, va, size);
                mb_errno_t merr = MB_OK;
                if (op_ty == PT_OP_MAP) {
                    mb_panthor_map_t m = {
                        .read_only = (op & PT_MAP_READONLY) != 0U,
                        .no_exec = (op & PT_MAP_NOEXEC) != 0U,
                        .cacheable = (op & PT_MAP_UNCACHED) == 0U,
                    };
                    for (size_t p = 0U; p < n_pages; p++) {
                        merr = mb_panthor_mmu_map(&tbl, vm->pt.root_pa, vm->va_bits,
                                                  va + (uint64_t)p * 4096ULL, pas[p], 4096ULL, m);
                        if (mb_is_err(merr)) {
                            break;
                        }
                    }
                }
                mb_errno_t eerr = pt_as_update_end(d, vm->as_slot);
                if (mb_is_err(eerr)) {
                    vm->unusable = true;
                    err = MB_EIO;
                } else if (mb_is_err(merr)) {
                    vm->unusable = true;
                    err = MB_ENOMEM;
                }
            }
            if (mb_is_ok(err)) {
                /* Release only wholly-covered old mappings; keep partially-covered ones! */
                for (size_t m = 0U; m < PT_MAX_MAPPINGS; m++) {
                    if (vm->mappings[m].used && vm->mappings[m].va >= va &&
                        vm->mappings[m].va + vm->mappings[m].len <= end_va) {
                        if (vm->mappings[m].gem != nullptr) {
                            mb_buffer_release(vm->mappings[m].gem);
                            vm->mappings[m].gem = nullptr;
                        }
                        vm->mappings[m].used = false;
                    }
                }
                if (op_ty == PT_OP_MAP && gem != nullptr) {
                    for (size_t m = 0U; m < PT_MAX_MAPPINGS; m++) {
                        if (!vm->mappings[m].used) {
                            vm->mappings[m].used = true;
                            vm->mappings[m].va = va;
                            vm->mappings[m].len = size;
                            vm->mappings[m].gem = gem;
                            gem = nullptr; /* ownership transferred */
                            break;
                        }
                    }
                }
            }
        }
        mb_sleeplock_unlock(&d->core_lock);
        if (pas != nullptr) {
            mb_kfree(pas, n_pages * sizeof(uint64_t), alignof(uint64_t));
        }
        if (gem != nullptr) {
            mb_buffer_release(gem);
        }
        if (mb_is_err(err)) {
            if (!async) {
                uapi_put32(arg, 12U, k);
            }
            final_err = err;
            break;
        }
    }

    pt_power_release(d, ctx);
    if (mb_is_err(final_err)) {
        return final_err;
    }

    /* Signal out-syncs with a completed fence. */
    mb_fence_t *done_f = nullptr;
    if (async) {
        mb_errno_t ferr = mb_fence_create_signalled("panthor", &done_f);
        if (mb_is_err(ferr) || done_f == nullptr) {
            return mb_is_err(ferr) ? ferr : MB_ENOMEM;
        }
        for (uint32_t k = 0U; k < op_count; k++) {
            uint64_t addr = op_arr + (uint64_t)k * (uint64_t)op_stride;
            if (mb_is_ok(icx->copy_in(icx->opaque, op_raw, addr, op_stride))) {
                (void)pt_uapi_signal_syncs(icx, uapi_u64(op_raw, 40U), uapi_u32(op_raw, 32U),
                                           uapi_u32(op_raw, 36U), done_f);
            }
        }
        mb_fence_release(done_f);
    }
    return MB_OK;
}

static mb_errno_t pt_handle_group_create(panthor_dev_t *MB_NONNULL d,
                                         const mb_drm_ioctl_ctx_t *MB_NONNULL icx,
                                         uint8_t *MB_NONNULL arg, mb_sleepable_t *MB_NONNULL ctx)
    MB_REQUIRES(ctx) {
    uint32_t q_stride = uapi_u32(arg, 0U);
    uint32_t q_count = uapi_u32(arg, 4U);
    uint64_t q_arr = uapi_u64(arg, 8U);
    uint8_t maxc = arg[16];
    uint8_t maxf = arg[17];
    uint8_t maxt = arg[18];
    uint8_t prio = arg[19];
    if (q_count == 0U || q_count > PT_MAX_QUEUES_PER_GROUP || q_stride < 8U || q_stride > 32U) {
        return MB_EINVAL;
    }
    if (prio > 3U || uapi_u32(arg, 20U) != 0U) {
        return MB_EINVAL;
    }
    if (prio >= 2U && !icx->may_prioritize) {
        return MB_EACCES;
    }
    uint64_t cm = uapi_u64(arg, 24U);
    uint64_t fm = uapi_u64(arg, 32U);
    uint64_t tm = uapi_u64(arg, 40U);
    uint32_t vm_id = uapi_u32(arg, 48U);
    if ((cm & ~d->info.shader_present) != 0ULL || (fm & ~d->info.shader_present) != 0ULL ||
        (tm & ~d->info.tiler_present) != 0ULL) {
        return MB_EINVAL;
    }
    if (mb_pt_popcount64(cm) < maxc || mb_pt_popcount64(fm) < maxf || mb_pt_popcount64(tm) < maxt) {
        return MB_EINVAL;
    }

    uint8_t q_prios[PT_MAX_QUEUES_PER_GROUP] = {};
    uint32_t q_sizes[PT_MAX_QUEUES_PER_GROUP] = {};
    uint8_t q_raw[32];
    for (uint32_t i = 0U; i < q_count; i++) {
        mb_errno_t err = icx->copy_in(icx->opaque, q_raw, q_arr + (uint64_t)i * q_stride, q_stride);
        if (mb_is_err(err)) {
            return err;
        }
        uint8_t qp = q_raw[0];
        uint32_t qsz = uapi_u32(q_raw, 4U);
        if (q_raw[1] != 0U || q_raw[2] != 0U || q_raw[3] != 0U || qp > 15U || qsz < 0x1000U ||
            qsz > 0x10000U || (qsz & (qsz - 1U)) != 0U) {
            return MB_EINVAL;
        }
        q_prios[i] = qp;
        q_sizes[i] = qsz;
    }

    mb_errno_t werr = pt_power_wake(d, ctx);
    if (mb_is_err(werr)) {
        return werr;
    }
    mb_sleeplock_lock(&d->core_lock, ctx);
    pt_file_t *f = pt_find_file(d, icx->file_id, false);
    pt_vm_t *vm = (f != nullptr) ? pt_find_vm(f, vm_id, false) : nullptr;
    if (f == nullptr || vm == nullptr || !d->fw.active) {
        mb_sleeplock_unlock(&d->core_lock);
        pt_power_release(d, ctx);
        return (vm == nullptr) ? MB_EINVAL : MB_ENODEV;
    }
    size_t gslot = PT_MAX_GROUPS_PER_FILE;
    for (size_t i = 0U; i < PT_MAX_GROUPS_PER_FILE; i++) {
        if (f->groups[i] == nullptr) {
            gslot = i;
            break;
        }
    }
    if (gslot == PT_MAX_GROUPS_PER_FILE) {
        mb_sleeplock_unlock(&d->core_lock);
        pt_power_release(d, ctx);
        return MB_EBUSY;
    }

    pt_group_t *g = (pt_group_t *)mb_kmalloc(sizeof(pt_group_t), alignof(pt_group_t));
    if (g == nullptr) {
        mb_sleeplock_unlock(&d->core_lock);
        pt_power_release(d, ctx);
        return MB_ENOMEM;
    }
    memset(g, 0, sizeof(*g));
    uint8_t va_bits = mb_pt_info_va_bits(&d->info);
    mb_panthor_map_t m_cached = { .read_only = false, .no_exec = true, .cacheable = true };
    mb_panthor_map_t m_nc = { .read_only = false, .no_exec = true, .cacheable = false };
    uint32_t susp_sz = d->fw.iface.suspend_size > 0U ? d->fw.iface.suspend_size : 4096U;
    uint32_t protm_sz = d->fw.iface.protm_suspend_size > 0U ? d->fw.iface.protm_suspend_size : 4096U;

    mb_errno_t err = pt_kbo_alloc_map(d, &d->fw.pt, 0, va_bits, &d->fw.host_va, susp_sz, m_cached,
                                      &g->suspend);
    if (mb_is_ok(err)) {
        err = pt_kbo_alloc_map(d, &d->fw.pt, 0, va_bits, &d->fw.host_va, protm_sz, m_cached,
                               &g->protm);
    }
    if (mb_is_ok(err)) {
        err = pt_kbo_alloc_map(d, &vm->pt, vm->as_slot, vm->va_bits, &vm->krange,
                               16ULL * (uint64_t)q_count, m_nc, &g->syncs);
    }
    for (uint32_t i = 0U; i < q_count && mb_is_ok(err); i++) {
        err = pt_kbo_alloc_map(d, &d->fw.pt, 0, va_bits, &d->fw.host_va, 0x2000ULL, m_nc,
                               &g->queues[i].io);
        if (mb_is_ok(err)) {
            err = pt_kbo_alloc_map(d, &vm->pt, vm->as_slot, vm->va_bits, &vm->krange, q_sizes[i],
                                   m_nc, &g->queues[i].ring);
        }
        g->queues[i].priority = q_prios[i];
    }

    if (mb_is_err(err)) {
        pt_mcu_kbo_free(d, &g->suspend);
        pt_mcu_kbo_free(d, &g->protm);
        for (uint32_t i = 0U; i < q_count; i++) {
            pt_mcu_kbo_free(d, &g->queues[i].io);
            pt_vm_kbo_free(d, vm, &g->queues[i].ring);
        }
        pt_vm_kbo_free(d, vm, &g->syncs);
        mb_kfree(g, sizeof(pt_group_t), alignof(pt_group_t));
        mb_sleeplock_unlock(&d->core_lock);
        pt_power_release(d, ctx);
        return MB_ENOMEM;
    }

    uint32_t handle = (uint32_t)(gslot + 1U);
    g->used = true;
    g->handle = handle;
    g->vm_id = vm_id;
    g->queue_count = q_count;
    g->slot = -1;
    g->priority = prio;
    g->state = PT_GSTATE_CREATED;
    g->compute = cm;
    g->fragment = fm;
    g->tiler = tm;
    g->max_cores[0] = maxc;
    g->max_cores[1] = maxf;
    g->max_cores[2] = maxt;
    vm->users++;
    f->groups[gslot] = g;
    mb_sleeplock_unlock(&d->core_lock);
    pt_power_release(d, ctx);

    uapi_put32(arg, 52U, handle);
    return MB_OK;
}

static mb_errno_t pt_submit_one_job(panthor_dev_t *MB_NONNULL d, uint64_t file_id, uint32_t handle,
                                    uint32_t q_idx, uint64_t stream_va, uint32_t stream_size,
                                    uint32_t flush_id,
                                    mb_fence_t *MB_NULLABLE *MB_NONNULL out_fence) {
    if (atomic_load_explicit(&d->gone, memory_order_acquire) ||
        atomic_load_explicit(&d->boot_failed, memory_order_acquire)) {
        return MB_ENODEV;
    }
    if (atomic_load_explicit(&d->hung, memory_order_acquire)) {
        return MB_EAGAIN;
    }
    pt_file_t *f = pt_find_file(d, file_id, false);
    pt_group_t *g = (f != nullptr) ? pt_find_group(f, handle) : nullptr;
    if (g == nullptr || g->state == PT_GSTATE_TERMINATED || g->timedout || g->fatal_queues != 0U ||
        q_idx >= g->queue_count) {
        return MB_EINVAL;
    }
    pt_vm_t *vm = pt_find_vm(f, g->vm_id, true);
    if (vm == nullptr || vm->unusable) {
        return MB_EINVAL;
    }
    if (stream_size == 0U) {
        if (g->queues[q_idx].last_fence != nullptr) {
            mb_fence_retain(g->queues[q_idx].last_fence);
            *out_fence = g->queues[q_idx].last_fence;
            return MB_OK;
        }
        return mb_fence_create_signalled("panthor", out_fence);
    }

    int32_t slot = -1;
    uint32_t res_slot = 0U;
    mb_errno_t merr = pt_make_resident(d, file_id, handle, -1, &res_slot);
    if (mb_is_ok(merr)) {
        slot = (int32_t)res_slot;
    } else if (merr.code != MB_EAGAIN.code ||
               atomic_load_explicit(&d->hung, memory_order_acquire)) {
        return merr;
    }

    d->lru_clock++;
    g->used_clock = d->lru_clock;
    pt_queue_t *qu = &g->queues[q_idx];
    uint64_t ring_size = (uint64_t)qu->ring.dma.len;
    uint64_t extract = pt_kbo_rd64(&qu->io, 0x1000U);
    if (qu->insert + MB_PT_RING_JOB_BYTES - extract > ring_size) {
        return MB_EAGAIN;
    }

    /* Find a pending job slot to track completion fence. */
    pt_sync_queue_fences(g);
    size_t pslot = PT_MAX_PENDING_JOBS;
    for (size_t i = 0U; i < PT_MAX_PENDING_JOBS; i++) {
        if (!qu->pending[i].used) {
            pslot = i;
            break;
        }
    }
    if (pslot == PT_MAX_PENDING_JOBS) {
        return MB_EAGAIN;
    }

    mb_fence_t *fence = nullptr;
    mb_fence_completer_t comp = {};
    mb_errno_t ferr = mb_fence_create("panthor", "csf-job", handle, &fence, &comp);
    if (mb_is_err(ferr) || fence == nullptr) {
        return mb_is_err(ferr) ? ferr : MB_ENOMEM;
    }

    uint64_t words[MB_PT_RING_JOB_WORDS];
    uint32_t regs_n = mb_pt_csf_work_regs(&d->fw.iface);
    uint32_t sb = (d->fw.iface.cs_features >> 8) & 0xffU;
    mb_panthor_ring_build_job(regs_n, sb, stream_va, stream_size, g->syncs.va + 16ULL * q_idx,
                              flush_id, words);
    size_t at = (size_t)(qu->insert % ring_size);
    for (size_t k = 0U; k < MB_PT_RING_JOB_WORDS; k++) {
        pt_kbo_wr64(&qu->ring, at + 8U * k, words[k]);
    }
    atomic_thread_fence(memory_order_seq_cst);
    pt_kbo_wr64(&qu->io, 8U, extract);
    qu->insert += MB_PT_RING_JOB_BYTES;
    pt_kbo_wr64(&qu->io, 0U, qu->insert);

    uint64_t now = mb_now_ns();
    uint64_t done = pt_kbo_rd64(&g->syncs, 16U * q_idx);
    if (done >= qu->seq) {
        (void)mb_panthor_watch_look(&qu->watch, done, qu->seq, false, now, nullptr);
    }
    qu->seq++;
    qu->pending[pslot].used = true;
    qu->pending[pslot].seq = qu->seq;
    qu->pending[pslot].comp = comp;
    if (qu->last_fence != nullptr) {
        mb_fence_release(qu->last_fence);
    }
    mb_fence_retain(fence);
    qu->last_fence = fence;

    if (!g->active) {
        g->active = true;
        g->ran = now;
    }
    mb_thermal_set_engine_demand(MB_ENG_GPU, 60U);
    atomic_fetch_add_explicit(&d->drm.gpu_jobs, 1ULL, memory_order_relaxed);

    if (slot >= 0) {
        pt_ring_csg_db(d, (uint32_t)slot);
        if (!d->is_real_hw) {
            /* Service immediate completion IRQ for fast synchronous jobs in QEMU. */
            pt_sync_queue_fences(g);
        }
    }

    /* Check contention with other active groups and arm turns / watchdog. */
    bool others = false, below = false;
    for (size_t s = 0U; s < PT_MAX_CSG_SLOTS; s++) {
        if (!d->csg_slots[s].valid ||
            (d->csg_slots[s].file_id == file_id && d->csg_slots[s].id == handle)) {
            continue;
        }
        pt_file_t *of = pt_find_file(d, d->csg_slots[s].file_id, false);
        pt_group_t *og = (of != nullptr) ? pt_find_group(of, d->csg_slots[s].id) : nullptr;
        if (og != nullptr && og->active) {
            others = true;
            if (og->priority < g->priority && (g->slot < 0 || og->csg_priority > g->csg_priority)) {
                below = true;
            }
        }
    }
    bool off = (g->slot < 0) || g->leaving;
    d->waiting |= off;
    if (below && !d->ahead) {
        pt_turn_at(d, now);
    } else if (off) {
        uint64_t next_t = d->turned_ns + MB_PT_TICK_NS;
        pt_turn_at(d, now > next_t ? now : next_t);
    } else if (others) {
        pt_turn_at(d, now + MB_PT_TICK_NS);
    }

    if (atomic_load_explicit(&d->deadline_ns, memory_order_relaxed) == 0ULL) {
        atomic_store_explicit(&d->deadline_ns, now + MB_PT_LOOK_NS, memory_order_release);
        pt_wake_worker(d);
    }

    *out_fence = fence;
    return MB_OK;
}

static mb_errno_t pt_handle_group_submit(panthor_dev_t *MB_NONNULL d,
                                         const mb_drm_ioctl_ctx_t *MB_NONNULL icx,
                                         uint8_t *MB_NONNULL arg, mb_sleepable_t *MB_NONNULL ctx)
    MB_REQUIRES(ctx) {
    if (uapi_u32(arg, 4U) != 0U) {
        return MB_EINVAL;
    }
    uint32_t handle = uapi_u32(arg, 0U) & 0xffffU;
    uint32_t sub_stride = uapi_u32(arg, 8U);
    uint32_t sub_count = uapi_u32(arg, 12U);
    uint64_t sub_arr = uapi_u64(arg, 16U);
    if (sub_count == 0U) {
        return MB_OK;
    }
    if (sub_count > 64U || sub_stride < 40U || sub_stride > 80U) {
        return MB_EINVAL;
    }

    uint8_t raw[80];
    for (uint32_t i = 0U; i < sub_count; i++) {
        mb_errno_t err =
            icx->copy_in(icx->opaque, raw, sub_arr + (uint64_t)i * sub_stride, sub_stride);
        if (mb_is_err(err)) {
            return err;
        }
        uint32_t q_idx = uapi_u32(raw, 0U);
        uint32_t size = uapi_u32(raw, 4U);
        uint64_t va = uapi_u64(raw, 8U);
        uint32_t flush_id = uapi_u32(raw, 16U);
        if (uapi_u32(raw, 20U) != 0U || ((size == 0U) != (va == 0ULL)) || (va % 64ULL) != 0ULL ||
            (size % 8U) != 0U || (flush_id & 0x7f000000U) != 0U) {
            return MB_EINVAL;
        }
        uint32_t s_stride = uapi_u32(raw, 24U);
        uint32_t s_count = uapi_u32(raw, 28U);
        uint64_t s_arr = uapi_u64(raw, 32U);
        err = pt_uapi_wait_syncs(icx, s_arr, s_stride, s_count, ctx);
        if (mb_is_err(err)) {
            return err;
        }

        mb_fence_t *fence = nullptr;
        for (uint32_t tries = 0U; tries < 5000U; tries++) {
            err = pt_power_wake(d, ctx);
            if (mb_is_err(err)) {
                return err;
            }
            mb_sleeplock_lock(&d->core_lock, ctx);
            err = pt_submit_one_job(d, icx->file_id, handle, q_idx, va, size, flush_id, &fence);
            mb_sleeplock_unlock(&d->core_lock);
            pt_power_release(d, ctx);
            if (err.code != MB_EAGAIN.code) {
                break;
            }
            mb_sleep_ms(1ULL, ctx);
        }
        if (mb_is_err(err) || fence == nullptr) {
            return (err.code == MB_EAGAIN.code) ? MB_ETIMEDOUT : err;
        }
        err = pt_uapi_signal_syncs(icx, s_arr, s_stride, s_count, fence);
        mb_fence_release(fence);
        if (mb_is_err(err)) {
            return err;
        }
    }
    return MB_OK;
}

static mb_errno_t pt_handle_tiler_heap_create(panthor_dev_t *MB_NONNULL d,
                                              const mb_drm_ioctl_ctx_t *MB_NONNULL icx,
                                              uint8_t *MB_NONNULL arg,
                                              mb_sleepable_t *MB_NONNULL ctx) MB_REQUIRES(ctx) {
    uint32_t vm_id = uapi_u32(arg, 0U);
    uint32_t initial = uapi_u32(arg, 4U);
    uint32_t chunk_sz = uapi_u32(arg, 8U);
    uint32_t max_chunks = uapi_u32(arg, 12U);
    uint32_t target = uapi_u32(arg, 16U);
    if (initial == 0U || initial > max_chunks || initial > PT_MAX_HEAP_CHUNKS ||
        (chunk_sz % 4096U) != 0U || chunk_sz < 0x20000U || chunk_sz > 0x800000U) {
        return MB_EINVAL;
    }

    mb_errno_t werr = pt_power_wake(d, ctx);
    if (mb_is_err(werr)) {
        return werr;
    }
    mb_sleeplock_lock(&d->core_lock, ctx);
    pt_file_t *f = pt_find_file(d, icx->file_id, false);
    pt_vm_t *vm = (f != nullptr) ? pt_find_vm(f, vm_id, false) : nullptr;
    if (vm == nullptr) {
        mb_sleeplock_unlock(&d->core_lock);
        pt_power_release(d, ctx);
        return MB_EINVAL;
    }
    uint64_t stride = 1ULL << mb_pt_info_l2_line_log2(&d->info);
    if (stride < 32ULL) {
        stride = 32ULL;
    }
    mb_panthor_map_t m_cached = { .read_only = false, .no_exec = true, .cacheable = true };
    if (!vm->has_heap_pool) {
        mb_errno_t err = pt_kbo_alloc_map(d, &vm->pt, vm->as_slot, vm->va_bits, &vm->krange,
                                          (uint64_t)PT_MAX_HEAPS * stride, m_cached, &vm->heap_pool);
        if (mb_is_err(err)) {
            mb_sleeplock_unlock(&d->core_lock);
            pt_power_release(d, ctx);
            return MB_ENOMEM;
        }
        vm->has_heap_pool = true;
    }
    size_t idx = PT_MAX_HEAPS;
    for (size_t i = 0U; i < PT_MAX_HEAPS; i++) {
        if (!vm->heaps[i].used) {
            idx = i;
            break;
        }
    }
    if (idx == PT_MAX_HEAPS) {
        mb_sleeplock_unlock(&d->core_lock);
        pt_power_release(d, ctx);
        return MB_EBUSY;
    }

    pt_heap_t *hp = &vm->heaps[idx];
    memset(hp, 0, sizeof(*hp));
    mb_errno_t err = MB_OK;
    for (uint32_t c = 0U; c < initial; c++) {
        err = pt_kbo_alloc_map(d, &vm->pt, vm->as_slot, vm->va_bits, &vm->krange, chunk_sz,
                               m_cached, &hp->chunks[c]);
        if (mb_is_err(err)) {
            for (uint32_t k = 0U; k < c; k++) {
                pt_vm_kbo_free(d, vm, &hp->chunks[k]);
            }
            mb_sleeplock_unlock(&d->core_lock);
            pt_power_release(d, ctx);
            return MB_ENOMEM;
        }
        if (c > 0U) {
            pt_kbo_wr64(&hp->chunks[c], 0U, hp->chunks[c - 1U].va | (uint64_t)(chunk_sz >> 12));
        }
        hp->chunk_count++;
    }
    hp->used = true;
    hp->chunk_size = chunk_sz;
    hp->max_chunks = max_chunks;
    hp->target_in_flight = target;
    uint64_t ctx_va = vm->heap_pool.va + (uint64_t)idx * stride;
    uint64_t first_va = hp->chunks[hp->chunk_count - 1U].va;
    mb_sleeplock_unlock(&d->core_lock);
    pt_power_release(d, ctx);

    uapi_put32(arg, 20U, (vm_id << 16) | (uint32_t)idx);
    uapi_put64(arg, 24U, ctx_va);
    uapi_put64(arg, 32U, first_va);
    return MB_OK;
}

static mb_errno_t panthor_driver_ioctl(mb_drm_dev_t *MB_NONNULL dev,
                                       const mb_drm_ioctl_ctx_t *MB_NONNULL icx, uint8_t nr,
                                       void *MB_NONNULL arg_v, size_t arg_len,
                                       mb_sleepable_t *MB_NONNULL ctx) MB_REQUIRES(ctx) {
    (void)arg_len;
    panthor_dev_t *d = (panthor_dev_t *)dev->drv_priv;
    if (d == nullptr || d->lease == nullptr) {
        return MB_ENXIO;
    }
    mb_errno_t err = mb_lease_enter(d->lease);
    if (mb_is_err(err)) {
        return err;
    }
    err = pt_ensure_booted(d, ctx);
    if (mb_is_err(err)) {
        mb_lease_leave(d->lease);
        return err;
    }
    uint8_t *arg = (uint8_t *)arg_v;

    switch (nr) {
    case PT_UAPI_DEV_QUERY:
        err = pt_handle_dev_query(d, icx, arg, ctx);
        break;
    case PT_UAPI_VM_CREATE:
        err = pt_handle_vm_create(d, icx, arg, ctx);
        break;
    case PT_UAPI_VM_DESTROY:
        if (uapi_u32(arg, 4U) != 0U) {
            err = MB_EINVAL;
        } else {
            err = pt_power_wake(d, ctx);
            if (mb_is_ok(err)) {
                mb_sleeplock_lock(&d->core_lock, ctx);
                err = pt_vm_destroy_locked(d, icx->file_id, uapi_u32(arg, 0U));
                mb_sleeplock_unlock(&d->core_lock);
                pt_power_release(d, ctx);
            }
        }
        break;
    case PT_UAPI_VM_BIND:
        err = pt_handle_vm_bind(d, icx, arg, ctx);
        break;
    case PT_UAPI_VM_GET_STATE:
        mb_sleeplock_lock(&d->core_lock, ctx);
        {
            pt_file_t *f = pt_find_file(d, icx->file_id, false);
            pt_vm_t *vm = (f != nullptr) ? pt_find_vm(f, uapi_u32(arg, 0U), false) : nullptr;
            if (vm == nullptr) {
                err = MB_EINVAL;
            } else {
                uapi_put32(arg, 4U, vm->unusable ? 1U : 0U);
                err = MB_OK;
            }
        }
        mb_sleeplock_unlock(&d->core_lock);
        break;
    case PT_UAPI_BO_CREATE: {
        uint64_t size = uapi_u64(arg, 0U);
        uint32_t flags = uapi_u32(arg, 8U);
        uint32_t excl = uapi_u32(arg, 12U);
        if (size == 0ULL || uapi_u32(arg, 20U) != 0U ||
            (flags & ~(PT_BO_NO_MMAP | PT_BO_WB_MMAP)) != 0U || (flags & PT_BO_WB_MMAP) != 0U) {
            err = MB_EINVAL;
            break;
        }
        mb_sleeplock_lock(&d->core_lock, ctx);
        pt_file_t *f = pt_find_file(d, icx->file_id, true);
        if (f == nullptr || (excl != 0U && pt_find_vm(f, excl, false) == nullptr)) {
            mb_sleeplock_unlock(&d->core_lock);
            err = MB_EINVAL;
            break;
        }
        uint32_t handle = 0U;
        mb_buffer_t *buf = nullptr;
        err = icx->new_gem(icx->opaque, size, &handle, &buf);
        if (mb_is_ok(err) && buf != nullptr) {
            if (f->bo_flag_count < PT_MAX_BO_FLAGS) {
                f->bo_handles[f->bo_flag_count] = handle;
                f->bo_flags[f->bo_flag_count] = flags;
                f->bo_flag_count++;
            }
            uapi_put64(arg, 0U, buf->size);
            uapi_put32(arg, 16U, handle);
            mb_buffer_release(buf);
        }
        mb_sleeplock_unlock(&d->core_lock);
        break;
    }
    case PT_UAPI_BO_MMAP_OFFSET: {
        if (uapi_u32(arg, 4U) != 0U) {
            err = MB_EINVAL;
            break;
        }
        uint32_t h = uapi_u32(arg, 0U);
        uint64_t off = 0ULL;
        mb_buffer_t *buf = icx->get_gem(icx->opaque, h, &off);
        if (buf == nullptr) {
            err = MB_ENOENT;
            break;
        }
        mb_buffer_release(buf);
        uint32_t bflags = 0U;
        mb_sleeplock_lock(&d->core_lock, ctx);
        pt_file_t *f = pt_find_file(d, icx->file_id, false);
        if (f != nullptr) {
            for (size_t i = 0U; i < f->bo_flag_count; i++) {
                if (f->bo_handles[i] == h) {
                    bflags = f->bo_flags[i];
                    break;
                }
            }
        }
        mb_sleeplock_unlock(&d->core_lock);
        if ((bflags & PT_BO_NO_MMAP) != 0U) {
            err = MB_EPERM;
        } else {
            uapi_put64(arg, 8U, off);
            err = MB_OK;
        }
        break;
    }
    case PT_UAPI_GROUP_CREATE:
        err = pt_handle_group_create(d, icx, arg, ctx);
        break;
    case PT_UAPI_GROUP_DESTROY:
        if (uapi_u32(arg, 4U) != 0U) {
            err = MB_EINVAL;
        } else {
            err = pt_power_wake(d, ctx);
            if (mb_is_ok(err)) {
                mb_sleeplock_lock(&d->core_lock, ctx);
                err = pt_group_destroy_locked(d, icx->file_id, uapi_u32(arg, 0U), ctx);
                mb_sleeplock_unlock(&d->core_lock);
                pt_power_release(d, ctx);
            }
        }
        break;
    case PT_UAPI_GROUP_SUBMIT:
        err = pt_handle_group_submit(d, icx, arg, ctx);
        break;
    case PT_UAPI_GROUP_GET_STATE:
        if (uapi_u32(arg, 12U) != 0U) {
            err = MB_EINVAL;
        } else {
            mb_sleeplock_lock(&d->core_lock, ctx);
            pt_file_t *f = pt_find_file(d, icx->file_id, false);
            pt_group_t *g = (f != nullptr) ? pt_find_group(f, uapi_u32(arg, 0U)) : nullptr;
            if (g == nullptr) {
                err = MB_EINVAL;
            } else {
                uint32_t st = 0U;
                if (g->timedout) {
                    st |= PT_STATE_TIMEDOUT;
                }
                if (g->innocent) {
                    st |= PT_STATE_INNOCENT;
                }
                if (g->fatal_queues != 0U) {
                    st |= PT_STATE_FATAL_FAULT;
                }
                uapi_put32(arg, 4U, st);
                uapi_put32(arg, 8U, g->fatal_queues);
                uapi_put32(arg, 12U, 0U);
                err = MB_OK;
            }
            mb_sleeplock_unlock(&d->core_lock);
        }
        break;
    case PT_UAPI_TILER_HEAP_CREATE:
        err = pt_handle_tiler_heap_create(d, icx, arg, ctx);
        break;
    case PT_UAPI_TILER_HEAP_DESTROY:
        if (uapi_u32(arg, 4U) != 0U) {
            err = MB_EINVAL;
        } else {
            uint32_t hh = uapi_u32(arg, 0U);
            uint32_t vm_id = hh >> 16;
            size_t idx = (size_t)(hh & 0xffffU);
            mb_sleeplock_lock(&d->core_lock, ctx);
            pt_file_t *f = pt_find_file(d, icx->file_id, false);
            pt_vm_t *vm = (f != nullptr) ? pt_find_vm(f, vm_id, true) : nullptr;
            if (vm == nullptr || idx >= PT_MAX_HEAPS || !vm->heaps[idx].used) {
                err = MB_EINVAL;
            } else {
                for (size_t c = 0U; c < vm->heaps[idx].chunk_count; c++) {
                    pt_vm_kbo_free(d, vm, &vm->heaps[idx].chunks[c]);
                }
                vm->heaps[idx].used = false;
                vm->heaps[idx].chunk_count = 0U;
                err = MB_OK;
            }
            mb_sleeplock_unlock(&d->core_lock);
        }
        break;
    case PT_UAPI_BO_SET_LABEL:
        if (uapi_u32(arg, 4U) != 0U) {
            err = MB_EINVAL;
        } else {
            mb_buffer_t *b = icx->get_gem(icx->opaque, uapi_u32(arg, 0U), nullptr);
            if (b == nullptr) {
                err = MB_ENOENT;
            } else {
                mb_buffer_release(b);
                err = MB_OK;
            }
        }
        break;
    case PT_UAPI_SET_USER_MMIO_OFFSET: {
        uint64_t off = uapi_u64(arg, 0U);
        if (off != PT_USER_MMIO_64 && off != PT_USER_MMIO_32) {
            err = MB_EINVAL;
        } else {
            mb_sleeplock_lock(&d->core_lock, ctx);
            pt_file_t *f = pt_find_file(d, icx->file_id, true);
            if (f != nullptr) {
                f->user_mmio = off;
            }
            mb_sleeplock_unlock(&d->core_lock);
            err = MB_OK;
        }
        break;
    }
    default:
        err = MB_ENOTTY;
        break;
    }

    mb_lease_leave(d->lease);
    return err;
}

static void panthor_file_closed(mb_drm_dev_t *MB_NONNULL dev, uint64_t file_id) {
    panthor_dev_t *d = (panthor_dev_t *)dev->drv_priv;
    if (d == nullptr || atomic_load_explicit(&d->gone, memory_order_acquire)) {
        return;
    }
    mb_spin_lock(&d->state_lock);
    if (d->closed_count < PT_MAX_CLOSED_QUEUE) {
        d->closed_files[d->closed_count++] = file_id;
    }
    mb_wait_wake_all(&d->worker_wait);
    mb_spin_unlock(&d->state_lock);
}

static mb_errno_t panthor_mmap_special(mb_drm_dev_t *MB_NONNULL dev, uint64_t file_id,
                                       uint64_t offset, uint64_t len,
                                       mb_vm_object_t *MB_NULLABLE *MB_NONNULL out_obj,
                                       mb_sleepable_t *MB_NONNULL ctx) MB_REQUIRES(ctx) {
    (void)file_id;
    panthor_dev_t *d = (panthor_dev_t *)dev->drv_priv;
    if (d == nullptr || len != 4096ULL || (offset != PT_USER_MMIO_64 && offset != PT_USER_MMIO_32)) {
        return MB_EINVAL;
    }
    mb_sleeplock_lock(&d->core_lock, ctx);
    if (d->flush_page == nullptr) {
        uint8_t page_init[4] = { 1U, 0U, 0U, 0U }; /* LATEST_FLUSH_ID = 1 */
        mb_errno_t err = mb_vm_obj_create_page_data(page_init, sizeof(page_init), &d->flush_page,
                                                    ctx);
        if (mb_is_err(err) || d->flush_page == nullptr) {
            mb_sleeplock_unlock(&d->core_lock);
            return mb_is_err(err) ? err : MB_ENOMEM;
        }
    }
    mb_vm_obj_retain(d->flush_page);
    *out_obj = d->flush_page;
    mb_sleeplock_unlock(&d->core_lock);
    return MB_OK;
}

/* ---------------- M8 Zero-Copy dma-buf Composite Path (Preserved) ---------------- */

static mb_errno_t ww_lock_pair(mb_buffer_t *MB_NONNULL a, mb_buffer_t *MB_NONNULL b,
                               mb_ww_ctx_t *MB_NONNULL ww, mb_sleepable_t *MB_NONNULL ctx)
    MB_REQUIRES(ctx) {
    mb_ww_acquire_init(ww);
    for (uint32_t tries = 0U; tries < 64U; tries++) {
        mb_errno_t err = mb_ww_mutex_lock(&a->resv_lock, ww, ctx);
        if (mb_is_err(err)) {
            return err;
        }
        if (b == a) {
            return MB_OK;
        }
        err = mb_ww_mutex_lock(&b->resv_lock, ww, ctx);
        if (mb_is_ok(err)) {
            return MB_OK;
        }
        mb_ww_mutex_unlock(&a->resv_lock, ww);
        if (err.code != MB_EDEADLK.code) {
            return err;
        }
        mb_buffer_t *tmp = a;
        a = b;
        b = tmp;
    }
    return MB_EDEADLK;
}

static uint32_t mix_crc32(uint32_t seed, const uint8_t *MB_NONNULL data, size_t len) {
    uint32_t h = seed ^ 0x811c9dc5U;
    for (size_t i = 0U; i < len; i++) {
        h ^= (uint32_t)data[i];
        h *= 16777619U;
    }
    return h;
}

static mb_errno_t panthor_gpu_submit(mb_drm_dev_t *MB_NONNULL dev, mb_buffer_t *MB_NONNULL src_buf,
                                     mb_buffer_t *MB_NONNULL dst_buf, uint32_t frame_seq,
                                     uint32_t op_flags, mb_fence_t *MB_NULLABLE in_fence,
                                     mb_fence_t *MB_NULLABLE *MB_NULLABLE out_fence,
                                     uint32_t *MB_NULLABLE out_qos_tier,
                                     uint32_t *MB_NULLABLE out_freq_khz,
                                     mb_sleepable_t *MB_NONNULL ctx) MB_REQUIRES(ctx) {
    (void)op_flags;
    if (dev->lease == nullptr) {
        return MB_ENXIO;
    }
    mb_errno_t err = mb_lease_enter(dev->lease);
    if (mb_is_err(err)) {
        return err;
    }
    mb_power_hold_t ph = {};
    if (dev->island_id != MB_ISLAND_NONE) {
        err = mb_power_island_hold(dev->island_id, ctx, &ph);
        if (mb_is_err(err)) {
            mb_lease_leave(dev->lease);
            return err;
        }
    }
    mb_power_telemetry_t pt = {};
    mb_power_get_telemetry(&pt);
    mb_hetero_qos_t qos = {};
    mb_hetero_eval_qos(pt.group_budget_mw, 15000U, pt.peak_temp_mc, pt.emergency_shutdown, &qos);
    mb_thermal_set_engine_demand(MB_ENG_GPU, qos.gpu_demand_pct);

    uint32_t freq_khz = 900000U;
    mb_thermal_get_engine_state(MB_ENG_GPU, &freq_khz, nullptr, nullptr, nullptr);

    mb_fence_t *ofence = nullptr;
    mb_fence_completer_t ocomp = {};
    err = mb_fence_create("panthor", "csf-composite", 2U, &ofence, &ocomp);
    if (mb_is_err(err)) {
        if (ph.active) {
            mb_power_island_release(&ph);
        }
        mb_lease_leave(dev->lease);
        return err;
    }
    if (in_fence != nullptr) {
        err = mb_fence_wait(in_fence, 2000ULL, ctx);
        if (mb_is_err(err)) {
            mb_fence_signal_ctx_t fctx = {};
            mb_fence_signal_enter(&fctx);
            mb_fence_fail(&ocomp, err, &fctx);
            mb_fence_signal_leave(&fctx);
            mb_fence_release(ofence);
            if (ph.active) {
                mb_power_island_release(&ph);
            }
            mb_lease_leave(dev->lease);
            return err;
        }
    }
    mb_ww_ctx_t ww = {};
    err = ww_lock_pair(src_buf, dst_buf, &ww, ctx);
    if (mb_is_err(err)) {
        mb_fence_signal_ctx_t fctx = {};
        mb_fence_signal_enter(&fctx);
        mb_fence_fail(&ocomp, err, &fctx);
        mb_fence_signal_leave(&fctx);
        mb_fence_release(ofence);
        if (ph.active) {
            mb_power_island_release(&ph);
        }
        mb_lease_leave(dev->lease);
        return err;
    }
    mb_buffer_sync_for_device(src_buf);
    uint32_t vpu_hdr[8] = {};
    size_t rlen = (src_buf->size < sizeof(vpu_hdr)) ? (size_t)src_buf->size : sizeof(vpu_hdr);
    if (rlen > 0U) {
        (void)mb_buffer_engine_read(src_buf, 0ULL, vpu_hdr, rlen, ctx);
    }
    uint32_t out_hdr[8] = {
        0x47505543U, frame_seq, vpu_hdr[0], vpu_hdr[1], vpu_hdr[2], (uint32_t)qos.tier, freq_khz,
        0U,
    };
    out_hdr[7] = mix_crc32(frame_seq, (const uint8_t *)out_hdr, 28U);
    size_t wlen = (dst_buf->size < sizeof(out_hdr)) ? (size_t)dst_buf->size : sizeof(out_hdr);
    if (wlen > 0U) {
        err = mb_buffer_engine_write(dst_buf, 0ULL, out_hdr, wlen, ctx);
    }
    mb_buffer_set_excl_fence(dst_buf, ofence);
    mb_buffer_record_handoff(dst_buf, frame_seq, out_hdr[7]);
    if (dst_buf != src_buf) {
        mb_ww_mutex_unlock(&dst_buf->resv_lock, &ww);
    }
    mb_ww_mutex_unlock(&src_buf->resv_lock, &ww);

    if (qos.pace_delay_us >= 2000U) {
        mb_sleep_ms(qos.pace_delay_us / 1000U, ctx);
    }
    atomic_fetch_add_explicit(&dev->gpu_jobs, 1ULL, memory_order_relaxed);
    atomic_store_explicit(&dev->last_frame_seq, frame_seq, memory_order_release);
    atomic_store_explicit(&dev->last_crc32, out_hdr[7], memory_order_release);

    mb_fence_signal_ctx_t fctx = {};
    mb_fence_signal_enter(&fctx);
    if (mb_is_ok(err)) {
        mb_fence_signal(&ocomp, &fctx);
    } else {
        mb_fence_fail(&ocomp, err, &fctx);
    }
    mb_fence_signal_leave(&fctx);

    if (out_qos_tier != nullptr) {
        *out_qos_tier = (uint32_t)qos.tier;
    }
    if (out_freq_khz != nullptr) {
        *out_freq_khz = freq_khz;
    }
    if (out_fence != nullptr) {
        *out_fence = ofence;
    } else {
        mb_fence_release(ofence);
    }
    if (ph.active) {
        mb_power_island_release(&ph);
    }
    mb_lease_leave(dev->lease);
    return err;
}

/* ---------------- Lease Lifecycle & Attach/Unbind ---------------- */

static void panthor_revoke_pub(void *MB_NULLABLE ctx) {
    panthor_dev_t *d = (panthor_dev_t *)ctx;
    if (d != nullptr) {
        mb_accel_drm_unregister(&d->drm);
    }
}

static void panthor_lease_stop(mb_lease_t *MB_NONNULL lease, void *MB_NULLABLE state,
                               enum mb_end_cause cause) {
    (void)lease;
    (void)cause;
    panthor_dev_t *d = (panthor_dev_t *)state;
    if (d == nullptr) {
        return;
    }
    atomic_store_explicit(&d->gone, true, memory_order_release);
    atomic_store_explicit(&d->exit_worker, true, memory_order_release);
    pt_wake_worker(d);
    mb_thermal_set_engine_demand(MB_ENG_GPU, 0U);
}

static const mb_lease_ops_t g_panthor_lease_ops = {
    .name = "panthor",
    .stop = panthor_lease_stop,
};

static const mb_drm_ops_t g_panthor_drm_ops = {
    .atomic_commit = nullptr,
    .gpu_submit = panthor_gpu_submit,
    .driver_ioctl = panthor_driver_ioctl,
    .file_closed = panthor_file_closed,
    .mmap_special = panthor_mmap_special,
};

static void pt_register_sysctls(panthor_dev_t *MB_NONNULL d);

static mb_errno_t pt_attach_internal(mb_lease_t *MB_NULLABLE parent_lease) {
    if (g_panthor != nullptr) {
        return MB_EEXIST;
    }
    panthor_dev_t *d = (panthor_dev_t *)mb_kmalloc(sizeof(panthor_dev_t), alignof(panthor_dev_t));
    if (d == nullptr) {
        return MB_ENOMEM;
    }
    memset(d, 0, sizeof(*d));
    mb_sleeplock_init(&d->power_lock, "panthor-power", 3U);
    mb_sleeplock_init(&d->core_lock, "panthor-core", 4U);
    mb_sleeplock_init(&d->events_lock, "panthor-events", 5U);
    mb_spin_init_rank(&d->state_lock, MB_RANK_GPU);
    mb_spin_lock(&d->state_lock);
    mb_wait_list_init(&d->worker_wait);
    memcpy(d->mcu_status_str, "MCU not started", 16U);
    mb_spin_unlock(&d->state_lock);

    mb_errno_t err = mb_lease_create("panthor0", parent_lease, &g_panthor_lease_ops, &d->lease);
    if (mb_is_err(err) || d->lease == nullptr) {
        mb_kfree(d, sizeof(panthor_dev_t), alignof(panthor_dev_t));
        return mb_is_err(err) ? err : MB_ENOMEM;
    }
    mb_lease_set_state(d->lease, d);

    /* Bind real Sky1 hardware MMIO/IRQs if discovered in machine graph; else Mali-G720 sim. */
    if (g_saved_has_hw_gpu && g_saved_gpu_range.size >= MB_PT_GPU_WINDOW_MIN) {
        if (g_saved_rcsu_range.size >= 0x308ULL &&
            mb_is_ok(mb_lease_grant_regs(d->lease, "sky1-rcsu",
                                         (mb_paddr_t){ g_saved_rcsu_range.base },
                                         (size_t)g_saved_rcsu_range.size, MB_MEM_DEVICE,
                                         &d->rcsu_regs))) {
            d->has_rcsu = true;
        }
        if (g_saved_s5_range.size >= 0x808ULL &&
            mb_is_ok(mb_lease_grant_regs(d->lease, "sky1-s5-reset",
                                         (mb_paddr_t){ g_saved_s5_range.base },
                                         (size_t)g_saved_s5_range.size, MB_MEM_DEVICE,
                                         &d->s5_reset_regs))) {
            d->has_s5_reset = true;
        }
        if (mb_is_ok(mb_lease_grant_regs(d->lease, "panthor-gpu",
                                         (mb_paddr_t){ g_saved_gpu_range.base },
                                         (size_t)g_saved_gpu_range.size, MB_MEM_DEVICE,
                                         &d->gpu_regs))) {
            d->is_real_hw = true;
            d->regs = (mb_panthor_regs_t){
                .ctx = d,
                .read32 = hw_regs_read32,
                .write32 = hw_regs_write32,
            };
        }
    }
    if (!d->is_real_hw) {
        mb_panthor_sim_init(&d->sim, (mb_panthor_phys_ops_t){
                                         .ctx = d,
                                         .read_phys = sim_phys_read,
                                         .write_phys = sim_phys_write,
                                     });
        d->sim.on_irq = pt_sim_on_irq;
        d->sim.irq_ctx = d;
        d->regs = mb_panthor_sim_regs(&d->sim);
    }

    /* Power on, soft reset, read RCSU fuses, probe GPU_ID & features. */
    pt_sky1_hw_power_on(d);
    if (mb_is_err(mb_panthor_soft_reset(&d->regs, &g_pt_delay)) ||
        mb_is_err(mb_panthor_probe(&d->regs, &d->info))) {
        mb_lease_end(d->lease, MB_END_FAILED);
        mb_kfree(d, sizeof(panthor_dev_t), alignof(panthor_dev_t));
        return MB_ENODEV;
    }
    uint32_t fuses = d->sim.rcsu_fuses;
    if (d->is_real_hw && d->has_rcsu) {
        mb_live_regs_acquire(&d->rcsu_regs);
        fuses = mb_reg_read32(&d->rcsu_regs, ((mb_reg_ro32_t){ .offset = MB_PT_SKY1_RCSU_FUSES }));
        mb_live_regs_release(&d->rcsu_regs);
    }
    d->info.shader_present = mb_panthor_sky1_harvested(d->info.shader_present, fuses);
    d->core_hz = 900000000ULL;
    d->timer_hz = 24000000ULL;

    /* 40-bit non-coherent DMA memory view (Sky1 GPU has no SMMU; non-coherent with DPU). */
    uint8_t pa_bits = mb_pt_info_pa_bits(&d->info);
    d->dma_view = (mb_memview_t){
        .bus_offset = 0ULL,
        .max_addr = (pa_bits >= 64U) ? UINT64_MAX : ((1ULL << pa_bits) - 1ULL),
        .cache_coherent = false,
        .has_iommu = false,
        .iommu_domain = 0U,
    };

    if (d->is_real_hw && g_saved_irq_cnt >= 3U) {
        (void)mb_lease_grant_irq(d->lease, "panthor-job", g_saved_irqs[0], pt_hw_irq_job, d);
        (void)mb_lease_grant_irq(d->lease, "panthor-mmu", g_saved_irqs[1], pt_hw_irq_mmu, d);
        (void)mb_lease_grant_irq(d->lease, "panthor-gpu", g_saved_irqs[2], pt_hw_irq_gpu, d);
    }

    (void)mb_lease_grant_pub(d->lease, "drm:renderD128", panthor_revoke_pub, d, &d->pub_grant_id);
    mb_lease_mark_live(d->lease);

    uint16_t gpu_isl = mb_power_island_find("gpu-mali");
    if (gpu_isl != MB_ISLAND_NONE) {
        mb_power_island_bind_lease(gpu_isl, d->lease);
    }

    d->power_phase = PT_PWR_OFF;
    atomic_store_explicit(&d->mmu_mask, 1U, memory_order_release);

    mb_drm_dev_t *drm = &d->drm;
    drm->has_card = false;
    drm->has_render = true;
    drm->card_minor = UINT32_MAX;
    drm->render_minor = 128U;
    drm->kind = MB_DRM_DEV_RENDER;
    drm->caps = MB_DRM_CAP_RENDER | MB_DRM_CAP_PRIME | MB_DRM_CAP_SYNCOBJ;
    drm->island_id = gpu_isl;
    drm->version_major = 1;
    drm->version_minor = 6;
    drm->version_patchlevel = 0;
    memcpy(drm->name, "panthor", 8U);
    memcpy(drm->desc, "Panthor DRM driver", 19U);
    memcpy(drm->busid, "platform:panthor", 17U);
    drm->lease = d->lease;
    drm->ops = &g_panthor_drm_ops;
    drm->drv_priv = d;

    g_panthor = d;
    (void)mb_thread_spawn("panthor", pt_worker_main, d, MB_PRIO_NORMAL, MB_CPU_NONE,
                          &d->worker_thread);
    if (mb_is_ok(mb_accel_drm_register(drm))) {
        pt_register_sysctls(d);
        mb_logf("  drm: panthor0: %s id 0x%x (%s) L2:0x%x MMU:0x%x AS:0x%x shaders=0x%llx at renderD128\n",
                mb_panthor_product_name(&d->info), (unsigned int)(d->info.gpu_id >> 16),
                d->is_real_hw ? "Sky1 HW" : "Mali-G720 CSF sim",
                (unsigned int)d->info.l2_features, (unsigned int)d->info.mmu_features,
                (unsigned int)d->info.as_present, (unsigned long long)d->info.shader_present);
    }
    return MB_OK;
}

void mb_panthor_init(const mb_graph_t *MB_NONNULL g) {
    const mb_block_t *gpu_blk = mb_graph_find_first(g, MB_BLK_GPU, 0U);
    if (gpu_blk != nullptr && gpu_blk->range_count >= 2U) {
        const mb_reg_range_t *r0 = mb_graph_block_range(g, gpu_blk, 0U);
        const mb_reg_range_t *r1 = mb_graph_block_range(g, gpu_blk, 1U);
        if (r0 != nullptr && r1 != nullptr) {
            g_saved_has_hw_gpu = true;
            g_saved_rcsu_range = *r0;
            g_saved_gpu_range = *r1;
            g_saved_irq_cnt = gpu_blk->irq_count;
            for (uint8_t i = 0U; i < g_saved_irq_cnt && i < 3U; i++) {
                g_saved_irqs[i] = gpu_blk->irq_nums[i];
            }
        }
        const mb_block_t *rst_blk = mb_graph_find_first(g, MB_BLK_RESET, 0U);
        if (rst_blk != nullptr && rst_blk->range_count >= 1U) {
            const mb_reg_range_t *rs = mb_graph_block_range(g, rst_blk, 0U);
            if (rs != nullptr) {
                g_saved_s5_range = *rs;
            }
        }
    }
    (void)pt_attach_internal(nullptr);
}

mb_errno_t mb_panthor_rebind(mb_lease_t *MB_NULLABLE parent_lease) {
    return pt_attach_internal(parent_lease);
}

mb_errno_t mb_panthor_unbind(uint32_t *MB_NONNULL out_ledger_rem) {
    panthor_dev_t *d = g_panthor;
    if (d == nullptr || d->lease == nullptr) {
        return MB_ENOENT;
    }
    mb_sleepable_t can_sleep = {};
    mb_sleepable_acquire(&can_sleep);

    /* 1. Unregister sysctl nodes, render node & stop worker thread cleanly. */
    mb_sysctl_unregister_owner(d);
    mb_accel_drm_unregister(&d->drm);
    atomic_store_explicit(&d->gone, true, memory_order_release);
    atomic_store_explicit(&d->exit_worker, true, memory_order_release);
    pt_wake_worker(d);
    if (d->worker_thread != nullptr) {
        /* mb_thread_join consumes the caller's thread reference. */
        mb_thread_join(d->worker_thread, &can_sleep);
        d->worker_thread = nullptr;
    }

    /* 2. Stop MCU, reset GPU, fail all pending jobs, release all files/VMs/FW memory. */
    mb_sleeplock_lock(&d->core_lock, &can_sleep);
    bool stopped = true;
    if (d->power_phase == PT_PWR_ON) {
        stopped = d->fw.active ? pt_fw_stop(d, &can_sleep)
                               : mb_is_ok(mb_panthor_soft_reset(&d->regs, &g_pt_delay));
        mb_panthor_mask_block(&d->regs, MB_PT_REG_JOB_INT);
        mb_panthor_mask_block(&d->regs, MB_PT_REG_MMU_INT);
        mb_panthor_mask_block(&d->regs, MB_PT_REG_GPU_INT);
    }
    pt_fail_all_groups(d, MB_ENXIO);
    if (!stopped) {
        atomic_store_explicit(&d->stuck, true, memory_order_release);
    } else {
        for (size_t i = 0U; i < PT_MAX_FILES; i++) {
            if (d->files[i] != nullptr && d->files[i]->used) {
                pt_cleanup_file_locked(d, d->files[i]->file_id, &can_sleep);
            }
        }
        if (d->fw.active) {
            for (size_t i = 0U; i < d->fw.section_count; i++) {
                pt_kbo_free(d, &d->fw.sections[i]);
            }
            for (size_t i = 0U; i < d->fw.stale_count; i++) {
                pt_kbo_free(d, &d->fw.stale[i]);
            }
            pt_pagetables_free(d, &d->fw.pt);
            if (d->fw.file_buf != nullptr && d->fw.file_from_kmalloc) {
                mb_kfree(d->fw.file_buf, d->fw.file_len, 64U);
            }
            memset(&d->fw, 0, sizeof(d->fw));
        }
        if (d->flush_page != nullptr) {
            mb_vm_obj_release(d->flush_page);
            d->flush_page = nullptr;
        }
    }
    mb_sleeplock_unlock(&d->core_lock);

    if (d->island_hold.active) {
        mb_power_island_release(&d->island_hold);
    }
    d->power_phase = PT_PWR_CLOSED;

    mb_lease_t *l = d->lease;
    mb_lease_end(l, MB_END_GONE);
    *out_ledger_rem = mb_lease_ledger_count(l);
    d->lease = nullptr;
    d->drm.lease = nullptr;
    g_panthor = nullptr;
    if (!atomic_load_explicit(&d->stuck, memory_order_acquire)) {
        mb_kfree(d, sizeof(panthor_dev_t), alignof(panthor_dev_t));
    }

    mb_sleepable_release(&can_sleep);
    mb_logf("  drm: panthor mid-stream unbind complete (ledger_rem=%u)\n",
            (unsigned int)*out_ledger_rem);
    return MB_OK;
}

/* ---------------- Dynamic Sysctl Diagnostics & Fault Injection Hooks ---------------- */

enum {
    PT_SYSCTL_DESC = 0,
    PT_SYSCTL_MCU = 1,
    PT_SYSCTL_POWER = 2,
    PT_SYSCTL_RESETS = 3,
    PT_SYSCTL_TEST_HANG = 4,
    PT_SYSCTL_MCU_BOOT = 5,
};

static mb_errno_t pt_sysctl_handler(void *MB_NULLABLE opaque, uint32_t arg,
                                    mb_sysctl_req_t *MB_NONNULL req,
                                    mb_sleepable_t *MB_NONNULL ctx) MB_REQUIRES(ctx) {
    panthor_dev_t *d = (panthor_dev_t *)opaque;
    if (d == nullptr || atomic_load_explicit(&d->gone, memory_order_acquire)) {
        return MB_ENXIO;
    }
    switch (arg) {
    case PT_SYSCTL_DESC:
        return mb_sysctl_out_str(req, "Arm Mali GPU (CIX Sky1)");
    case PT_SYSCTL_MCU: {
        char mbuf[128];
        mb_spin_lock(&d->state_lock);
        (void)mb_snprintf(mbuf, sizeof(mbuf), "%s", d->mcu_status_str);
        mb_spin_unlock(&d->state_lock);
        return mb_sysctl_out_str(req, mbuf);
    }
    case PT_SYSCTL_POWER: {
        const char *st = "off";
        if (d->power_phase == PT_PWR_ON) {
            st = "on";
        } else if (d->power_phase == PT_PWR_FAULTED) {
            st = "faulted";
        } else if (d->power_phase == PT_PWR_CLOSED) {
            st = "closed";
        }
        uint64_t slept = atomic_load_explicit(&d->slept_count, memory_order_relaxed);
        char pbuf[128];
        (void)mb_snprintf(pbuf, sizeof(pbuf), "%s, switched off %llu times", st,
                          (unsigned long long)slept);
        return mb_sysctl_out_str(req, pbuf);
    }
    case PT_SYSCTL_RESETS: {
        char rbuf[32];
        (void)mb_snprintf(rbuf, sizeof(rbuf), "%llu",
                          (unsigned long long)atomic_load_explicit(&d->resets,
                                                                   memory_order_acquire));
        return mb_sysctl_out_str(req, rbuf);
    }
    case PT_SYSCTL_TEST_HANG: {
        int32_t kind = 0;
        if (mb_sysctl_in_i32(req, &kind)) {
            if (kind != 1 && kind != 2) {
                return MB_EINVAL;
            }
            mb_sleeplock_lock(&d->power_lock, ctx);
            bool is_on = (d->power_phase == PT_PWR_ON);
            if (is_on) {
                d->power_holds++;
            }
            mb_sleeplock_unlock(&d->power_lock);
            if (!is_on) {
                return MB_ENXIO;
            }
            if (kind == 2) {
                mb_panthor_unmask_block(&d->regs, MB_PT_REG_GPU_INT, MB_PT_GPU_FAULTS);
            }
            mb_pt_write32(&d->regs, MB_PT_REG_MCU_CONTROL, MB_PT_MCU_CTRL_DISABLE);
            pt_power_release(d, ctx);
        }
        return mb_sysctl_out_i32(req, 0);
    }
    case PT_SYSCTL_MCU_BOOT: {
        int32_t val = 0;
        if (mb_sysctl_in_i32(req, &val) && val == 1) {
            mb_errno_t berr = pt_ensure_booted(d, ctx);
            if (mb_is_err(berr)) {
                return berr;
            }
        }
        return mb_sysctl_out_i32(req, 0);
    }
    default:
        return MB_ENOENT;
    }
}

static void pt_register_sysctls(panthor_dev_t *MB_NONNULL d) {
    static const struct {
        const char *name;
        const char *descr;
        enum mb_sysctl_type type;
        uint32_t flags;
        uint32_t arg;
    } k_nodes[] = {
        { "dev.panthor.0.%desc", "Arm Mali GPU (CIX Sky1) device description", MB_SYSCTL_STRING,
          MB_SYSCTL_RD, PT_SYSCTL_DESC },
        { "dev.panthor.0.mcu", "Where the GPU's microcontroller is", MB_SYSCTL_STRING, MB_SYSCTL_RD,
          PT_SYSCTL_MCU },
        { "dev.panthor.0.power",
          "Whether the GPU has power, and how often it was switched off when idle",
          MB_SYSCTL_STRING, MB_SYSCTL_RD, PT_SYSCTL_POWER },
        { "dev.panthor.0.resets", "How often the GPU was reset because its firmware hung",
          MB_SYSCTL_STRING, MB_SYSCTL_RD, PT_SYSCTL_RESETS },
        { "dev.panthor.0.test_hang", "Stop the GPU firmware behind the driver's back (write 1 or 2)",
          MB_SYSCTL_INT, MB_SYSCTL_RD | MB_SYSCTL_WR, PT_SYSCTL_TEST_HANG },
        { "dev.panthor.0.mcu_boot", "Boot the GPU microcontroller (write 1)", MB_SYSCTL_INT,
          MB_SYSCTL_RD | MB_SYSCTL_WR, PT_SYSCTL_MCU_BOOT },
    };
    for (size_t i = 0U; i < MB_ARRAY_LEN(k_nodes); i++) {
        mb_sysctl_desc_t desc = {
            .name = k_nodes[i].name,
            .descr = k_nodes[i].descr,
            .type = k_nodes[i].type,
            .flags = k_nodes[i].flags,
            .handler = pt_sysctl_handler,
            .opaque = d,
            .arg = k_nodes[i].arg,
            .lease = d->lease,
        };
        (void)mb_sysctl_register(&desc, nullptr);
    }
}
