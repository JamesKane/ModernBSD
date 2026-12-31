/* SPDX-License-Identifier: BSD-2-Clause */
/* Copyright (c) 2026, James R Kane */
/*
 * Layer 3 Device Memory & Non-IOMMU DMA Engine: coherent ring allocation,
 * cache-line-aligned low-RAM bounce buffering, non-coherent cache sync
 * (Zicbom / ARM64 DC), frame lending/quarantine, ceiling enforcement, and
 * dynamic hw.dma.* sysctls (docs/lld/devices-without-iommu.md).
 * Zero raw-boundary lines.
 */

#include <arch/mmu.h>
#include <arch/platform.h>
#include <core/dma.h>
#include <core/iommu.h>
#include <core/sysctl.h>
#include <mb/log.h>
#include <mb/mem.h>
#include <stdatomic.h>

typedef struct {
    mb_spinlock_t lock;
    mb_dma_quarantine_state_t qstate MB_GUARDED_BY(lock);
} dma_ctrl_t;

static dma_ctrl_t g_dma = {
    .lock = MB_SPINLOCK_INIT_RANK(MB_RANK_DMA_POLICY),
};
static bool g_dma_inited = false;
static bool g_dma_bus_noncoherent = false;
static uint32_t g_dma_cbo_line_bytes = 64U;
static atomic_uint_least32_t g_dma_non_iommu_devs = 0U;
static atomic_uint_least32_t g_dma_selftest_ok = 0U;

static mb_dma_policy_t view_to_policy(const mb_memview_t *MB_NONNULL view) {
    uint32_t line = (view->cache_line_bytes >= 64U) ? view->cache_line_bytes : g_dma_cbo_line_bytes;
    bool reset_ok = (view->iso_mode == MB_DMA_ISO_BOUNCE_RESET);
    return mb_dma_resolve_policy(view->has_iommu, view->cache_coherent, reset_ok, view->bus_offset,
                                 view->max_addr, line);
}

static mb_dma_policy_t map_to_policy(const mb_dma_map_t *MB_NONNULL map) {
    return (mb_dma_policy_t){
        .bus_offset = 0ULL,
        .max_addr = UINT64_MAX,
        .cache_line_bytes =
            (map->cache_line_bytes >= 64U) ? map->cache_line_bytes : g_dma_cbo_line_bytes,
        .iso_mode = map->iso_mode,
        .cache_coherent = map->cache_coherent,
        .has_iommu = (map->iommu_domain != 0U),
        .force_bounce = map->bounced,
    };
}

static uint32_t bytes_to_order(size_t bytes) {
    size_t pages = (bytes + 4095U) / 4096U;
    uint32_t order = 0U;
    while ((1ULL << order) < pages && order < MB_BUDDY_MAX_ORDER) {
        order++;
    }
    return order;
}

static void record_quarantine_if_unisolated(bool isolated, uint32_t order) {
    if (isolated) {
        return;
    }
    uint64_t pages = 1ULL << order;
    bool newly_tripped = false;
    uint64_t max_q = 0ULL;
    mb_spin_lock(&g_dma.lock);
    bool was_tripped = g_dma.qstate.ceiling_tripped;
    mb_dma_quarantine_record(&g_dma.qstate, pages);
    newly_tripped = (!was_tripped && g_dma.qstate.ceiling_tripped);
    max_q = g_dma.qstate.max_quarantined_frames;
    mb_spin_unlock(&g_dma.lock);
    if (newly_tripped) {
        mb_logf("dma: WARNING non-IOMMU quarantine ceiling reached (%llu frames)\n",
                (unsigned long long)max_q);
    }
}

static void dma_lease_settle_cb(void *MB_NULLABLE ctx, bool isolated) {
    mb_dma_map_t *map = (mb_dma_map_t *)ctx;
    if (map == nullptr || !map->active) {
        return;
    }
    /* Untrusted non-IOMMU devices are NEVER considered safely isolated on teardown. */
    bool eff_isolated = isolated && (map->iso_mode != MB_DMA_ISO_UNTRUSTED);
    mb_paddr_t pa = map->phys_addr;
    uint32_t order = map->order;
    uint16_t dom = map->iommu_domain;
    uint64_t iova = map->bus_addr.raw;
    map->active = false;
    map->lease_grant_id = MB_GRANT_ID_NONE;
    map->cpu_va = nullptr;
    if (dom != 0U) {
        mb_iommu_unmap_pages(dom, iova, 1ULL << order);
    }
    record_quarantine_if_unisolated(eff_isolated, order);
    mb_frame_return_lent(pa, order, eff_isolated);
}

void mb_dma_sync_stage(const mb_dma_map_t *MB_NONNULL map, enum mb_dma_dir dir, bool is_pre_dma) {
    if (map->cpu_va == nullptr || map->len == 0U) {
        atomic_thread_fence(memory_order_seq_cst);
        return;
    }
    mb_dma_policy_t pol = map_to_policy(map);
    enum mb_cache_op op = mb_dma_plan_sync(&pol, (uint8_t)dir, is_pre_dma);
    if (op != MB_CACHE_OP_NONE) {
        size_t sync_len = (map->aligned_len >= map->len) ? map->aligned_len : map->len;
        arch_dcache_sync_pa((mb_kvaddr_t){ (uint64_t)(uintptr_t)map->cpu_va }, map->phys_addr,
                            sync_len, (uint8_t)op, pol.cache_line_bytes, arch_riscv_has_zicbom());
        mb_spin_lock(&g_dma.lock);
        mb_dma_quarantine_record_cache_op(&g_dma.qstate);
        mb_spin_unlock(&g_dma.lock);
    } else {
        atomic_thread_fence(memory_order_seq_cst);
    }
}

void mb_dma_sync(const mb_dma_map_t *MB_NONNULL map, enum mb_dma_dir dir) {
    mb_dma_sync_stage(map, dir, true);
}

mb_memview_t mb_memview_for_pci(uint8_t bus, uint8_t dev, uint8_t func) {
    mb_memview_t v = mb_memview_coherent64();
    v.cache_coherent = !g_dma_bus_noncoherent;
    v.cache_line_bytes = g_dma_cbo_line_bytes;
    uint16_t dom = 0U;
    if (mb_iommu_active() && mb_is_ok(mb_iommu_attach_pci(bus, dev, func, &dom)) && dom != 0U) {
        v.has_iommu = true;
        v.iommu_domain = dom;
        v.iso_mode = MB_DMA_ISO_IOMMU;
    } else {
        v.has_iommu = false;
        v.iommu_domain = 0U;
        v.iso_mode = MB_DMA_ISO_BOUNCE_RESET;
        atomic_fetch_add_explicit(&g_dma_non_iommu_devs, 1U, memory_order_relaxed);
    }
    return v;
}

mb_memview_t mb_memview_for_block(const mb_graph_t *MB_NONNULL g, const mb_block_t *MB_NONNULL blk) {
    uint32_t line = (g->cbo_block_size >= 64U) ? g->cbo_block_size : g_dma_cbo_line_bytes;
    bool coherent = !(blk->dma_noncoherent || g->bus_dma_noncoherent);
    uint64_t max_addr = (blk->dma_max_addr != 0ULL) ? blk->dma_max_addr : UINT64_MAX;
    mb_dma_policy_t pol =
        mb_dma_resolve_policy(false, coherent, blk->has_reset_iso, blk->dma_offset, max_addr, line);
    atomic_fetch_add_explicit(&g_dma_non_iommu_devs, 1U, memory_order_relaxed);
    return (mb_memview_t){
        .bus_offset = pol.bus_offset,
        .max_addr = pol.max_addr,
        .cache_line_bytes = pol.cache_line_bytes,
        .iso_mode = pol.iso_mode,
        .cache_coherent = pol.cache_coherent,
        .has_iommu = false,
        .iommu_domain = 0U,
    };
}

static bool alloc_dma_frames(const mb_memview_t *MB_NONNULL view, const mb_dma_policy_t *MB_NONNULL pol,
                             uint32_t order, mb_paddr_t *MB_NONNULL out_pa) {
    if (!view->has_iommu && pol->max_addr < UINT64_MAX) {
        uint64_t max_pa = mb_dma_max_phys_addr(pol->bus_offset, pol->max_addr);
        return mb_frame_alloc_lent_below(order, max_pa, out_pa);
    }
    return mb_frame_alloc_lent(order, out_pa);
}

mb_errno_t mb_dma_alloc_coherent(mb_lease_t *MB_NONNULL lease, const mb_memview_t *MB_NONNULL view,
                                 size_t size, mb_dma_map_t *MB_NONNULL out_map) {
    memset(out_map, 0, sizeof(*out_map));
    out_map->lease_grant_id = MB_GRANT_ID_NONE;
    if (size == 0U || size > (4096U << MB_BUDDY_MAX_ORDER)) {
        return MB_EINVAL;
    }
    mb_dma_policy_t pol = view_to_policy(view);
    size_t aligned = mb_dma_align_bounce_size(size, pol.cache_line_bytes);
    if (aligned == 0U || aligned > (4096U << MB_BUDDY_MAX_ORDER)) {
        return MB_EINVAL;
    }
    uint32_t order = bytes_to_order(aligned);
    uint64_t req_pages = 1ULL << order;

    mb_spin_lock(&g_dma.lock);
    bool allowed = mb_dma_quarantine_can_alloc(&g_dma.qstate, &pol, req_pages);
    mb_spin_unlock(&g_dma.lock);
    if (!allowed) {
        return MB_ENOSPC;
    }

    mb_paddr_t pa = {};
    if (!alloc_dma_frames(view, &pol, order, &pa)) {
        return MB_ENOMEM;
    }
    uint64_t baddr = pa.raw + pol.bus_offset;
    uint16_t dom = 0U;
    if (view->has_iommu && view->iommu_domain != 0U) {
        mb_errno_t ierr =
            mb_iommu_map_pages(view->iommu_domain, pa, 1ULL << order, true, true, &baddr);
        if (mb_is_err(ierr)) {
            mb_frame_return_lent(pa, order, true);
            return ierr;
        }
        dom = view->iommu_domain;
    } else if (!mb_dma_range_reachable(pa.raw, pol.bus_offset, (size_t)4096U << order,
                                       pol.max_addr)) {
        mb_frame_return_lent(pa, order, true);
        return MB_ENOMEM;
    }

    void *va = mb_mem_phys_to_va(pa);
    memset(va, 0, (size_t)4096U << order);

    out_map->phys_addr = pa;
    out_map->bus_addr.raw = baddr;
    out_map->cpu_va = va;
    out_map->caller_va = va;
    out_map->len = size;
    out_map->aligned_len = aligned;
    out_map->order = order;
    out_map->cache_line_bytes = pol.cache_line_bytes;
    out_map->iommu_domain = dom;
    out_map->dir = MB_DMA_BIDIRECTIONAL;
    out_map->iso_mode = pol.iso_mode;
    out_map->cache_coherent = pol.cache_coherent;
    out_map->bounced = false;
    out_map->active = true;

    uint32_t lid = MB_GRANT_ID_NONE;
    mb_errno_t err = mb_lease_track_dma(lease, "dma-coherent", dma_lease_settle_cb, out_map, &lid);
    if (mb_is_err(err)) {
        out_map->active = false;
        if (dom != 0U) {
            mb_iommu_unmap_pages(dom, baddr, 1ULL << order);
        }
        mb_frame_return_lent(pa, order, true);
        return err;
    }
    out_map->lease_grant_id = lid;
    mb_dma_sync_stage(out_map, MB_DMA_BIDIRECTIONAL, true);
    return MB_OK;
}

void mb_dma_free_coherent(mb_lease_t *MB_NONNULL lease, mb_dma_map_t *MB_NONNULL map,
                          bool isolated) {
    if (!map->active) {
        return;
    }
    bool eff_isolated = isolated && (map->iso_mode != MB_DMA_ISO_UNTRUSTED);
    uint32_t lid = map->lease_grant_id;
    mb_paddr_t pa = map->phys_addr;
    uint32_t order = map->order;
    uint16_t dom = map->iommu_domain;
    uint64_t iova = map->bus_addr.raw;
    map->active = false;
    map->lease_grant_id = MB_GRANT_ID_NONE;
    map->cpu_va = nullptr;
    mb_lease_untrack_dma(lease, lid);
    if (dom != 0U) {
        mb_iommu_unmap_pages(dom, iova, 1ULL << order);
    }
    record_quarantine_if_unisolated(eff_isolated, order);
    mb_frame_return_lent(pa, order, eff_isolated);
}

mb_errno_t mb_dma_map_buffer(mb_lease_t *MB_NONNULL lease, const mb_memview_t *MB_NONNULL view,
                             void *MB_NONNULL cpu_va, size_t len, enum mb_dma_dir dir,
                             mb_dma_map_t *MB_NONNULL out_map) {
    memset(out_map, 0, sizeof(*out_map));
    out_map->lease_grant_id = MB_GRANT_ID_NONE;
    if (len == 0U || len > (4096U << MB_BUDDY_MAX_ORDER)) {
        return MB_EINVAL;
    }
    mb_dma_policy_t pol = view_to_policy(view);
    size_t aligned = mb_dma_align_bounce_size(len, pol.cache_line_bytes);
    if (aligned == 0U || aligned > (4096U << MB_BUDDY_MAX_ORDER)) {
        return MB_EINVAL;
    }
    uint32_t order = bytes_to_order(aligned);
    uint64_t req_pages = 1ULL << order;

    mb_spin_lock(&g_dma.lock);
    bool allowed = mb_dma_quarantine_can_alloc(&g_dma.qstate, &pol, req_pages);
    mb_spin_unlock(&g_dma.lock);
    if (!allowed) {
        return MB_ENOSPC;
    }

    /*
     * Without an IOMMU (or on non-coherent / address-limited buses), bounce
     * through cache-line-aligned, low-RAM-clamped MB_FRAME_LENT frames so
     * hardware never accesses caller memory directly and cache invalidation
     * never clobbers adjacent kernel data (docs/lld/devices-without-iommu.md).
     */
    mb_paddr_t pa = {};
    if (!alloc_dma_frames(view, &pol, order, &pa)) {
        return MB_ENOMEM;
    }
    uint64_t baddr = pa.raw + pol.bus_offset;
    uint16_t dom = 0U;
    if (view->has_iommu && view->iommu_domain != 0U) {
        bool allow_r = (dir == MB_DMA_TO_DEVICE || dir == MB_DMA_BIDIRECTIONAL);
        bool allow_w = (dir == MB_DMA_FROM_DEVICE || dir == MB_DMA_BIDIRECTIONAL);
        mb_errno_t ierr =
            mb_iommu_map_pages(view->iommu_domain, pa, 1ULL << order, allow_r, allow_w, &baddr);
        if (mb_is_err(ierr)) {
            mb_frame_return_lent(pa, order, true);
            return ierr;
        }
        dom = view->iommu_domain;
    } else if (!mb_dma_range_reachable(pa.raw, pol.bus_offset, aligned, pol.max_addr)) {
        mb_frame_return_lent(pa, order, true);
        return MB_ENOMEM;
    }

    void *bounce_va = mb_mem_phys_to_va(pa);
    if (dir == MB_DMA_TO_DEVICE || dir == MB_DMA_BIDIRECTIONAL) {
        memcpy(bounce_va, cpu_va, len);
        if (aligned > len) {
            memset((uint8_t *)bounce_va + len, 0, aligned - len);
        }
    } else {
        memset(bounce_va, 0, aligned);
    }

    out_map->phys_addr = pa;
    out_map->bus_addr.raw = baddr;
    out_map->cpu_va = bounce_va;
    out_map->caller_va = cpu_va;
    out_map->len = len;
    out_map->aligned_len = aligned;
    out_map->order = order;
    out_map->cache_line_bytes = pol.cache_line_bytes;
    out_map->iommu_domain = dom;
    out_map->dir = dir;
    out_map->iso_mode = pol.iso_mode;
    out_map->cache_coherent = pol.cache_coherent;
    out_map->bounced = true;
    out_map->active = true;

    uint32_t lid = MB_GRANT_ID_NONE;
    mb_errno_t err = mb_lease_track_dma(lease, "dma-bounce", dma_lease_settle_cb, out_map, &lid);
    if (mb_is_err(err)) {
        out_map->active = false;
        if (dom != 0U) {
            mb_iommu_unmap_pages(dom, baddr, 1ULL << order);
        }
        mb_frame_return_lent(pa, order, true);
        return err;
    }
    out_map->lease_grant_id = lid;

    mb_spin_lock(&g_dma.lock);
    mb_dma_quarantine_record_bounce(&g_dma.qstate, aligned);
    mb_spin_unlock(&g_dma.lock);

    mb_dma_sync_stage(out_map, dir, true);
    return MB_OK;
}

void mb_dma_unmap_buffer(mb_lease_t *MB_NONNULL lease, mb_dma_map_t *MB_NONNULL map,
                         bool isolated) {
    if (!map->active) {
        return;
    }
    bool eff_isolated = isolated && (map->iso_mode != MB_DMA_ISO_UNTRUSTED);
    mb_dma_sync_stage(map, map->dir, false);
    if (map->bounced && eff_isolated && map->caller_va != nullptr && map->cpu_va != nullptr &&
        (map->dir == MB_DMA_FROM_DEVICE || map->dir == MB_DMA_BIDIRECTIONAL)) {
        memcpy(map->caller_va, map->cpu_va, map->len);
    }
    uint32_t lid = map->lease_grant_id;
    mb_paddr_t pa = map->phys_addr;
    uint32_t order = map->order;
    uint16_t dom = map->iommu_domain;
    uint64_t iova = map->bus_addr.raw;
    map->active = false;
    map->lease_grant_id = MB_GRANT_ID_NONE;
    map->cpu_va = nullptr;
    map->caller_va = nullptr;
    mb_lease_untrack_dma(lease, lid);
    if (dom != 0U) {
        mb_iommu_unmap_pages(dom, iova, 1ULL << order);
    }
    record_quarantine_if_unisolated(eff_isolated, order);
    mb_frame_return_lent(pa, order, eff_isolated);
}

void mb_dma_get_stats(mb_dma_stats_t *MB_NONNULL out) {
    memset(out, 0, sizeof(*out));
    out->bus_noncoherent = g_dma_bus_noncoherent;
    out->zicbom_enabled = arch_riscv_has_zicbom();
    out->cache_line_bytes = g_dma_cbo_line_bytes;
    out->non_iommu_devices = atomic_load_explicit(&g_dma_non_iommu_devs, memory_order_relaxed);
    mb_spin_lock(&g_dma.lock);
    out->bounce_allocs = g_dma.qstate.bounce_allocs;
    out->bounce_bytes = g_dma.qstate.bounce_bytes;
    out->cache_ops = g_dma.qstate.cache_ops;
    out->quarantined_frames = g_dma.qstate.quarantined_frames;
    out->quarantine_events = g_dma.qstate.quarantine_events;
    out->max_quarantined_frames = g_dma.qstate.max_quarantined_frames;
    out->rejected_allocs = g_dma.qstate.rejected_allocs;
    out->ceiling_tripped = g_dma.qstate.ceiling_tripped;
    mb_spin_unlock(&g_dma.lock);
    out->low_4g_free_frames = mb_frame_free_below_count(0xffffffffULL);
}

/* ---------------- In-Kernel Non-IOMMU DMA Selftest & Dynamic Sysctls ---------------- */

static const mb_lease_ops_t g_dma_test_lease_ops = {
    .name = "dma-non-iommu-selftest",
};

static bool selftest_iso_ok(void *MB_NULLABLE ctx) {
    (void)ctx;
    return true;
}

static bool selftest_iso_fail(void *MB_NULLABLE ctx) {
    (void)ctx;
    return false;
}

static bool run_non_iommu_selftest(void) {
    /*
     * Exercises all 5 invariants of docs/lld/devices-without-iommu.md live:
     * 1) Non-coherent 32-bit clamped bounce buffer (bus_addr <= 0xffffffff)
     * 2) Pre-DMA + post-DMA cache maintenance ops increment hw.dma.cache_ops
     * 3) Proven Step 5 reset isolation returns MB_FRAME_LENT -> MB_FRAME_FREE
     * 4) Failed Step 5 isolation moves active MB_FRAME_LENT -> MB_FRAME_QUARANTINED
     * 5) Quarantine ceiling blocks new non-IOMMU maps with MB_ENOSPC (restored after test)
     */
    mb_memview_t view = {
        .bus_offset = 0ULL,
        .max_addr = 0xffffffffULL,
        .cache_line_bytes = 64U,
        .iso_mode = MB_DMA_ISO_BOUNCE_RESET,
        .cache_coherent = false,
        .has_iommu = false,
        .iommu_domain = 0U,
    };

    uint64_t q_before = mb_frame_quarantined_count();
    uint64_t cache_before = 0ULL;
    mb_spin_lock(&g_dma.lock);
    cache_before = g_dma.qstate.cache_ops;
    mb_spin_unlock(&g_dma.lock);

    /* Case A: Proven reset isolation returns frames cleanly with 0 quarantine. */
    mb_lease_t *l_ok = nullptr;
    if (mb_is_err(mb_lease_create("m9-iso-ok", nullptr, &g_dma_test_lease_ops, &l_ok)) ||
        l_ok == nullptr) {
        return false;
    }
    mb_lease_set_bus_isolate_checked(l_ok, selftest_iso_ok, nullptr);
    mb_lease_mark_live(l_ok);

    uint8_t caller_buf[192];
    for (size_t i = 0U; i < sizeof(caller_buf); i++) {
        caller_buf[i] = (uint8_t)(i ^ 0x5aU);
    }
    mb_dma_map_t m_ok = {};
    if (mb_is_err(mb_dma_map_buffer(l_ok, &view, caller_buf, sizeof(caller_buf),
                                    MB_DMA_BIDIRECTIONAL, &m_ok))) {
        mb_lease_end(l_ok, MB_END_FAILED);
        return false;
    }
    bool addr_ok = (m_ok.bus_addr.raw + m_ok.aligned_len - 1ULL <= 0xffffffffULL) &&
                   ((m_ok.aligned_len & 63U) == 0U) && m_ok.bounced;
    /* Simulate device writing back into bounce buffer before normal unmap. */
    if (m_ok.cpu_va != nullptr) {
        ((uint8_t *)m_ok.cpu_va)[0] = 0xa5U;
    }
    mb_dma_unmap_buffer(l_ok, &m_ok, true);
    mb_lease_end(l_ok, MB_END_ASKED);
    if (!addr_ok || caller_buf[0] != 0xa5U || mb_frame_quarantined_count() != q_before) {
        return false;
    }

    /* Case B: Unisolated Step 5 failure quarantines active lent frame permanently! */
    mb_lease_t *l_bad = nullptr;
    if (mb_is_err(mb_lease_create("m9-iso-fail", nullptr, &g_dma_test_lease_ops, &l_bad)) ||
        l_bad == nullptr) {
        return false;
    }
    mb_lease_set_bus_isolate_checked(l_bad, selftest_iso_fail, nullptr);
    mb_lease_mark_live(l_bad);

    mb_dma_map_t m_bad = {};
    if (mb_is_err(mb_dma_map_buffer(l_bad, &view, caller_buf, 128U, MB_DMA_FROM_DEVICE, &m_bad))) {
        mb_lease_end(l_bad, MB_END_FAILED);
        return false;
    }
    mb_paddr_t qpa = m_bad.phys_addr;
    /* End lease while DMA map is still active -> Step 5 returns false -> Step 6 quarantines! */
    mb_lease_end(l_bad, MB_END_FAILED);
    mb_frame_t *qf = mb_frame_of(qpa);
    bool frame_quarantined =
        (qf != nullptr) &&
        (mb_frame_kind_of(atomic_load_explicit(&qf->state, memory_order_acquire)) ==
         MB_FRAME_QUARANTINED) &&
        (mb_frame_quarantined_count() == q_before + 1ULL);
    if (!frame_quarantined) {
        return false;
    }

    /* Case C: Quarantine ceiling rejects excess non-IOMMU mapping with MB_ENOSPC. */
    mb_spin_lock(&g_dma.lock);
    uint64_t saved_max = g_dma.qstate.max_quarantined_frames;
    bool saved_trip = g_dma.qstate.ceiling_tripped;
    g_dma.qstate.max_quarantined_frames = g_dma.qstate.quarantined_frames;
    mb_spin_unlock(&g_dma.lock);

    mb_lease_t *l_cap = nullptr;
    bool cap_rejected = false;
    if (mb_is_ok(mb_lease_create("m9-cap", nullptr, &g_dma_test_lease_ops, &l_cap)) &&
        l_cap != nullptr) {
        mb_dma_map_t m_cap = {};
        mb_errno_t cerr =
            mb_dma_map_buffer(l_cap, &view, caller_buf, 64U, MB_DMA_TO_DEVICE, &m_cap);
        cap_rejected = (cerr.code == MB_ENOSPC.code);
        mb_lease_end(l_cap, MB_END_ASKED);
    }

    uint64_t cache_after = 0ULL;
    mb_spin_lock(&g_dma.lock);
    g_dma.qstate.max_quarantined_frames = saved_max;
    g_dma.qstate.ceiling_tripped = saved_trip;
    cache_after = g_dma.qstate.cache_ops;
    mb_spin_unlock(&g_dma.lock);

    bool ok = cap_rejected && (cache_after > cache_before);
    if (ok) {
        atomic_store_explicit(&g_dma_selftest_ok, 1U, memory_order_release);
    }
    return ok;
}

enum dma_sysctl_attr : uint32_t {
    DMA_SC_BUS_NONCOHERENT = 1,
    DMA_SC_ZICBOM = 2,
    DMA_SC_LINE_BYTES = 3,
    DMA_SC_NON_IOMMU_DEVS = 4,
    DMA_SC_BOUNCE_ALLOCS = 5,
    DMA_SC_BOUNCE_BYTES = 6,
    DMA_SC_CACHE_OPS = 7,
    DMA_SC_QUAR_FRAMES = 8,
    DMA_SC_QUAR_EVENTS = 9,
    DMA_SC_QUAR_MAX = 10,
    DMA_SC_REJECTED = 11,
    DMA_SC_LOW4G_FREE = 12,
    DMA_SC_SELFTEST = 13,
};

static mb_errno_t dma_sysctl_handler(void *MB_NULLABLE opaque, uint32_t arg,
                                     mb_sysctl_req_t *MB_NONNULL req,
                                     mb_sleepable_t *MB_NONNULL ctx) {
    (void)opaque;
    (void)ctx;
    mb_dma_stats_t st = {};
    mb_dma_get_stats(&st);

    switch ((enum dma_sysctl_attr)arg) {
    case DMA_SC_BUS_NONCOHERENT:
        return mb_sysctl_out_i32(req, st.bus_noncoherent ? 1 : 0);
    case DMA_SC_ZICBOM:
        return mb_sysctl_out_i32(req, st.zicbom_enabled ? 1 : 0);
    case DMA_SC_LINE_BYTES:
        return mb_sysctl_out_u32(req, st.cache_line_bytes);
    case DMA_SC_NON_IOMMU_DEVS:
        return mb_sysctl_out_u32(req, st.non_iommu_devices);
    case DMA_SC_BOUNCE_ALLOCS:
        return mb_sysctl_out_u64(req, st.bounce_allocs);
    case DMA_SC_BOUNCE_BYTES:
        return mb_sysctl_out_u64(req, st.bounce_bytes);
    case DMA_SC_CACHE_OPS:
        return mb_sysctl_out_u64(req, st.cache_ops);
    case DMA_SC_QUAR_FRAMES:
        return mb_sysctl_out_u64(req, st.quarantined_frames);
    case DMA_SC_QUAR_EVENTS:
        return mb_sysctl_out_u64(req, st.quarantine_events);
    case DMA_SC_QUAR_MAX:
        return mb_sysctl_out_u64(req, st.max_quarantined_frames);
    case DMA_SC_REJECTED:
        return mb_sysctl_out_u64(req, st.rejected_allocs);
    case DMA_SC_LOW4G_FREE:
        return mb_sysctl_out_u64(req, st.low_4g_free_frames);
    case DMA_SC_SELFTEST: {
        int32_t trigger = 0;
        if (mb_sysctl_in_i32(req, &trigger) && trigger != 0) {
            if (!run_non_iommu_selftest()) {
                return MB_EIO;
            }
        }
        return mb_sysctl_out_i32(
            req, (int32_t)atomic_load_explicit(&g_dma_selftest_ok, memory_order_acquire));
    }
    }
    return MB_ENOENT;
}

void mb_dma_init(const mb_graph_t *MB_NONNULL g) {
    if (g_dma_inited) {
        return;
    }
    g_dma_inited = true;
    g_dma_bus_noncoherent = g->bus_dma_noncoherent;
    g_dma_cbo_line_bytes = (g->cbo_block_size >= 64U) ? g->cbo_block_size : 64U;

    mb_spin_lock(&g_dma.lock);
    mb_dma_quarantine_init(&g_dma.qstate, MB_DMA_QUARANTINE_DEFAULT_MAX_FRAMES);
    mb_spin_unlock(&g_dma.lock);

    static const struct {
        const char *name;
        const char *descr;
        enum mb_sysctl_type type;
        uint32_t flags;
        enum dma_sysctl_attr attr;
    } k_nodes[] = {
        { "hw.dma.bus_noncoherent", "Bus requires explicit non-coherent DMA cache sync",
          MB_SYSCTL_INT, MB_SYSCTL_RD, DMA_SC_BUS_NONCOHERENT },
        { "hw.dma.zicbom_enabled", "RISC-V Zicbom hardware cache block ops active", MB_SYSCTL_INT,
          MB_SYSCTL_RD, DMA_SC_ZICBOM },
        { "hw.dma.cache_line_bytes", "DMA bounce cache-line alignment in bytes", MB_SYSCTL_UINT,
          MB_SYSCTL_RD, DMA_SC_LINE_BYTES },
        { "hw.dma.non_iommu_devices", "Devices attached without hardware IOMMU isolation",
          MB_SYSCTL_UINT, MB_SYSCTL_RD, DMA_SC_NON_IOMMU_DEVS },
        { "hw.dma.bounce_allocs", "Total DMA bounce buffer allocations", MB_SYSCTL_U64,
          MB_SYSCTL_RD, DMA_SC_BOUNCE_ALLOCS },
        { "hw.dma.bounce_bytes", "Total DMA bounce buffer bytes mapped", MB_SYSCTL_U64,
          MB_SYSCTL_RD, DMA_SC_BOUNCE_BYTES },
        { "hw.dma.cache_ops", "Total non-coherent DMA cache maintenance operations", MB_SYSCTL_U64,
          MB_SYSCTL_RD, DMA_SC_CACHE_OPS },
        { "hw.dma.quarantined_frames", "Physical frames permanently quarantined from unisolated DMA",
          MB_SYSCTL_U64, MB_SYSCTL_RD, DMA_SC_QUAR_FRAMES },
        { "hw.dma.quarantine_events", "Number of unisolated DMA quarantine events", MB_SYSCTL_U64,
          MB_SYSCTL_RD, DMA_SC_QUAR_EVENTS },
        { "hw.dma.quarantine_max_frames", "Non-IOMMU quarantine ceiling in 4 KiB frames",
          MB_SYSCTL_U64, MB_SYSCTL_RD, DMA_SC_QUAR_MAX },
        { "hw.dma.rejected_allocs", "Non-IOMMU DMA allocations rejected by quarantine ceiling",
          MB_SYSCTL_U64, MB_SYSCTL_RD, DMA_SC_REJECTED },
        { "hw.dma.low4g_free_frames", "Free physical 4 KiB frames reachable by 32-bit DMA",
          MB_SYSCTL_U64, MB_SYSCTL_RD, DMA_SC_LOW4G_FREE },
        { "hw.dma.selftest", "Write 1 to run live non-IOMMU bounce/cache/quarantine verification",
          MB_SYSCTL_INT, MB_SYSCTL_RD | MB_SYSCTL_WR, DMA_SC_SELFTEST },
    };

    for (size_t i = 0U; i < MB_ARRAY_LEN(k_nodes); i++) {
        mb_sysctl_desc_t d = {
            .name = k_nodes[i].name,
            .descr = k_nodes[i].descr,
            .type = k_nodes[i].type,
            .flags = k_nodes[i].flags,
            .handler = dma_sysctl_handler,
            .opaque = &g_dma,
            .arg = (uint32_t)k_nodes[i].attr,
        };
        (void)mb_sysctl_register(&d, nullptr);
    }

    mb_logf("  dma: bus=%s line=%uB zicbom=%u quarantine_cap=%llu frames\n",
            g_dma_bus_noncoherent ? "non-coherent" : "coherent", (unsigned int)g_dma_cbo_line_bytes,
            arch_riscv_has_zicbom() ? 1U : 0U,
            (unsigned long long)MB_DMA_QUARANTINE_DEFAULT_MAX_FRAMES);
}
