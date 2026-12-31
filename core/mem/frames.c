/* SPDX-License-Identifier: BSD-2-Clause */
/* Copyright (c) 2026, James R Kane */
/*
 * Physical frame records (48 bytes exact), atomic state transitions with
 * panic-on-mismatch, order 0..12 frame buddy, and per-CPU 64-frame caches.
 */

#include <arch/percpu.h>
#include <core/mem.h>
#include <mb/log.h>
#include <mb/mem.h>

constexpr uint32_t FRAME_NONE = 0xffffffffU;
constexpr size_t PCPU_FRAME_CACHE_CAP = 64U;
constexpr uint32_t FRAME_FREE_CACHED = 0xffU; /* distinct from buddy orders 0..12 */

typedef struct {
    uint32_t count;
    uint32_t frames[PCPU_FRAME_CACHE_CAP];
} pcpu_frame_cache_t;

static mb_frame_t *MB_NULLABLE g_frames = nullptr;
static uint64_t g_min_ram = 0ULL;
static uint64_t g_frame_count = 0ULL;
static mb_spinlock_t g_frame_lock = MB_SPINLOCK_INIT_RANK(MB_RANK_FRAMES);
static uint32_t g_buddy_heads[MB_BUDDY_MAX_ORDER + 1U] MB_GUARDED_BY(g_frame_lock);
static uint64_t g_free_frames MB_GUARDED_BY(g_frame_lock) = 0ULL;
static atomic_uint_least64_t g_quarantined_frames = 0ULL;
static pcpu_frame_cache_t g_pcpu_cache[MB_MAX_CPUS];

static void frame_state_cas(uint64_t idx, enum mb_frame_kind expected_kind, uint64_t new_state,
                            bool check_exact, uint64_t exact_expected) {
    mb_frame_t *f = &g_frames[idx];
    uint64_t cur = atomic_load_explicit(&f->state, memory_order_acquire);
    for (;;) {
        bool ok = check_exact ? (cur == exact_expected) : (mb_frame_kind_of(cur) == expected_kind);
        if (!ok) {
            mb_logf("FRAME STATE MISMATCH pa=0x%llx cur=0x%llx exp_kind=%u new=0x%llx\n",
                    (unsigned long long)(g_min_ram + idx * 4096ULL), (unsigned long long)cur,
                    (unsigned int)expected_kind, (unsigned long long)new_state);
            mb_platform_panic("physical frame state invariant violation");
        }
        if (atomic_compare_exchange_weak_explicit(&f->state, &cur, new_state, memory_order_acq_rel,
                                                  memory_order_acquire)) {
            return;
        }
    }
}

static void buddy_push(uint32_t order, uint32_t idx) MB_REQUIRES(g_frame_lock) {
    mb_frame_t *f = &g_frames[idx];
    uint32_t head = g_buddy_heads[order];
    f->prev = FRAME_NONE;
    f->next = head;
    if (head != FRAME_NONE) {
        g_frames[head].prev = idx;
    }
    g_buddy_heads[order] = idx;
    atomic_store_explicit(&f->state, mb_frame_pack_state(MB_FRAME_FREE, order),
                          memory_order_release);
}

static void buddy_remove(uint32_t order, uint32_t idx) MB_REQUIRES(g_frame_lock) {
    mb_frame_t *f = &g_frames[idx];
    if (f->prev != FRAME_NONE) {
        g_frames[f->prev].next = f->next;
    } else {
        g_buddy_heads[order] = f->next;
    }
    if (f->next != FRAME_NONE) {
        g_frames[f->next].prev = f->prev;
    }
    f->prev = FRAME_NONE;
    f->next = FRAME_NONE;
}

static void buddy_free_locked(uint32_t idx, uint32_t order) MB_REQUIRES(g_frame_lock) {
    uint32_t cur = idx;
    uint32_t ord = order;
    g_free_frames += (1ULL << order);

    while (ord < MB_BUDDY_MAX_ORDER) {
        uint32_t buddy = cur ^ (1U << ord);
        if ((uint64_t)buddy >= g_frame_count) {
            break;
        }
        uint64_t bs = atomic_load_explicit(&g_frames[buddy].state, memory_order_acquire);
        if (bs != mb_frame_pack_state(MB_FRAME_FREE, ord)) {
            break;
        }
        buddy_remove(ord, buddy);
        atomic_store_explicit(&g_frames[buddy].state, mb_frame_pack_state(MB_FRAME_RESERVED, 0U),
                              memory_order_relaxed);
        if (buddy < cur) {
            cur = buddy;
        }
        ord++;
    }
    buddy_push(ord, cur);
}

static bool buddy_alloc_locked(uint32_t order, uint32_t *MB_NONNULL out_idx)
    MB_REQUIRES(g_frame_lock) {
    if (order > MB_BUDDY_MAX_ORDER) {
        return false;
    }
    uint32_t found = order;
    while (found <= MB_BUDDY_MAX_ORDER && g_buddy_heads[found] == FRAME_NONE) {
        found++;
    }
    if (found > MB_BUDDY_MAX_ORDER) {
        return false;
    }
    uint32_t idx = g_buddy_heads[found];
    buddy_remove(found, idx);

    while (found > order) {
        found--;
        uint32_t right = idx + (1U << found);
        buddy_push(found, right);
    }

    g_free_frames -= (1ULL << order);
    *out_idx = idx;
    return true;
}

static bool buddy_alloc_below_locked(uint32_t order, uint64_t max_pa, uint32_t *MB_NONNULL out_idx)
    MB_REQUIRES(g_frame_lock) {
    if (order > MB_BUDDY_MAX_ORDER) {
        return false;
    }
    uint64_t req_bytes = (uint64_t)4096U << order;
    if (max_pa < g_min_ram || (max_pa - g_min_ram) + 1ULL < req_bytes) {
        return false;
    }
    for (uint32_t found = order; found <= MB_BUDDY_MAX_ORDER; found++) {
        uint32_t cur = g_buddy_heads[found];
        while (cur != FRAME_NONE) {
            uint64_t pa = g_min_ram + (uint64_t)cur * 4096ULL;
            if (pa <= max_pa && (max_pa - pa) >= (req_bytes - 1ULL)) {
                buddy_remove(found, cur);
                uint32_t ord = found;
                while (ord > order) {
                    ord--;
                    uint32_t right = cur + (1U << ord);
                    buddy_push(ord, right);
                }
                g_free_frames -= (1ULL << order);
                *out_idx = cur;
                return true;
            }
            cur = g_frames[cur].next;
        }
    }
    return false;
}

void mb_frames_bootstrap(mb_frame_t *MB_NONNULL table, uint64_t min_ram, uint64_t frame_count,
                         const mb_boot_mem_t *MB_NONNULL bm) MB_REQUIRES(!&g_frame_lock) {
    g_frames = table;
    g_min_ram = min_ram;
    g_frame_count = frame_count;

    mb_spin_lock(&g_frame_lock);
    for (uint32_t o = 0U; o <= MB_BUDDY_MAX_ORDER; o++) {
        g_buddy_heads[o] = FRAME_NONE;
    }
    g_free_frames = 0ULL;
    memset(g_pcpu_cache, 0, sizeof(g_pcpu_cache));

    /* Mark everything ABSENT first. */
    for (uint64_t i = 0ULL; i < frame_count; i++) {
        atomic_init(&table[i].state, mb_frame_pack_state(MB_FRAME_ABSENT, 0U));
        table[i].next = FRAME_NONE;
        table[i].prev = FRAME_NONE;
        table[i].owner = 0ULL;
        table[i].page_index = 0ULL;
        table[i].pv_first = 0ULL;
        table[i].pv_last = 0ULL;
    }

    /* Mark all RAM runs RESERVED. */
    for (size_t r = 0U; r < bm->ram_count; r++) {
        uint64_t start = (bm->ram_runs[r].base - min_ram) / 4096ULL;
        uint64_t pages = bm->ram_runs[r].len / 4096ULL;
        for (uint64_t p = 0ULL; p < pages && start + p < frame_count; p++) {
            atomic_store_explicit(&table[start + p].state,
                                  mb_frame_pack_state(MB_FRAME_RESERVED, 0U), memory_order_relaxed);
        }
    }

    /* Insert usable runs into the buddy allocator in largest aligned power-of-two chunks. */
    for (size_t r = 0U; r < bm->usable_count; r++) {
        uint64_t cur = (bm->usable_runs[r].base - min_ram) / 4096ULL;
        uint64_t rem = bm->usable_runs[r].len / 4096ULL;
        while (rem > 0ULL && cur < frame_count) {
            uint32_t ord = 0U;
            while (ord < MB_BUDDY_MAX_ORDER) {
                uint64_t next_sz = 1ULL << (ord + 1U);
                if (next_sz > rem || (cur & (next_sz - 1ULL)) != 0ULL) {
                    break;
                }
                ord++;
            }
            uint64_t sz = 1ULL << ord;
            buddy_free_locked((uint32_t)cur, ord);
            cur += sz;
            rem -= sz;
        }
    }
    mb_spin_unlock(&g_frame_lock);
}

void mb_frames_set_active_cpus(uint32_t count) {
    (void)count;
}

mb_frame_t *MB_NULLABLE mb_frame_of(mb_paddr_t pa) {
    if (g_frames == nullptr || pa.raw < g_min_ram) {
        return nullptr;
    }
    uint64_t idx = (pa.raw - g_min_ram) / 4096ULL;
    if (idx >= g_frame_count) {
        return nullptr;
    }
    return &g_frames[idx];
}

uint64_t mb_frame_free_count(void) MB_REQUIRES(!&g_frame_lock) {
    mb_spin_lock(&g_frame_lock);
    uint64_t n = g_free_frames;
    mb_spin_unlock(&g_frame_lock);
    return n;
}

bool mb_frame_alloc_order(uint32_t order, enum mb_frame_use use, mb_paddr_t *MB_NONNULL out_pa)
    MB_REQUIRES(!&g_frame_lock) {
    if (g_frames == nullptr || order > MB_BUDDY_MAX_ORDER) {
        return false;
    }
    if (mb_alloc_should_fail()) {
        return false;
    }

    /* Fast path for order-0 frames: IRQ-masked per-CPU cache. */
    if (order == 0U) {
        uint64_t irq = mb_platform_irq_save();
        uint32_t cid = arch_cpu_id();
        if (cid < MB_MAX_CPUS && g_pcpu_cache[cid].count > 0U) {
            uint32_t idx = g_pcpu_cache[cid].frames[--g_pcpu_cache[cid].count];
            mb_platform_irq_restore(irq);
            frame_state_cas(idx, MB_FRAME_FREE, mb_frame_pack_state(MB_FRAME_KERNEL, use), true,
                            mb_frame_pack_state(MB_FRAME_FREE, FRAME_FREE_CACHED));
            out_pa->raw = g_min_ram + (uint64_t)idx * 4096ULL;
            return true;
        }
        mb_platform_irq_restore(irq);
    }

    mb_spin_lock(&g_frame_lock);
    uint32_t idx = 0U;
    bool ok = buddy_alloc_locked(order, &idx);
    if (ok) {
        uint64_t count = 1ULL << order;
        /* Mark head FREE->KERNEL and tail frames RESERVED->KERNEL. */
        frame_state_cas(idx, MB_FRAME_FREE, mb_frame_pack_state(MB_FRAME_KERNEL, use), false, 0ULL);
        for (uint64_t i = 1ULL; i < count; i++) {
            atomic_store_explicit(&g_frames[idx + i].state,
                                  mb_frame_pack_state(MB_FRAME_KERNEL, use), memory_order_release);
        }
    }
    mb_spin_unlock(&g_frame_lock);

    if (!ok) {
        return false;
    }
    out_pa->raw = g_min_ram + (uint64_t)idx * 4096ULL;
    return true;
}

bool mb_frame_alloc(enum mb_frame_use use, mb_paddr_t *MB_NONNULL out_pa)
    MB_REQUIRES(!&g_frame_lock) {
    return mb_frame_alloc_order(0U, use, out_pa);
}

void mb_frame_free_order(mb_paddr_t pa, uint32_t order, enum mb_frame_use expected_use)
    MB_REQUIRES(!&g_frame_lock) {
    if (g_frames == nullptr || pa.raw < g_min_ram || (pa.raw & 4095ULL) != 0ULL) {
        mb_platform_panic("mb_frame_free_order: invalid physical address");
    }
    uint64_t idx = (pa.raw - g_min_ram) / 4096ULL;
    uint64_t count = 1ULL << order;
    if (idx + count > g_frame_count) {
        mb_platform_panic("mb_frame_free_order: frame index out of range");
    }

    uint64_t exp = mb_frame_pack_state(MB_FRAME_KERNEL, expected_use);
    if (order == 0U) {
        /* Mark FREE_CACHED (sub=0xff) so global buddy coalescing never touches cached frames. */
        frame_state_cas(idx, MB_FRAME_KERNEL, mb_frame_pack_state(MB_FRAME_FREE, FRAME_FREE_CACHED),
                        true, exp);
        uint64_t irq = mb_platform_irq_save();
        uint32_t cid = arch_cpu_id();
        if (cid < MB_MAX_CPUS && g_pcpu_cache[cid].count < PCPU_FRAME_CACHE_CAP) {
            g_pcpu_cache[cid].frames[g_pcpu_cache[cid].count++] = (uint32_t)idx;
            mb_platform_irq_restore(irq);
            return;
        }
        mb_platform_irq_restore(irq);

        mb_spin_lock(&g_frame_lock);
        buddy_free_locked((uint32_t)idx, 0U);
        mb_spin_unlock(&g_frame_lock);
        return;
    }

    mb_spin_lock(&g_frame_lock);
    for (uint64_t i = 0ULL; i < count; i++) {
        frame_state_cas(idx + i, MB_FRAME_KERNEL, mb_frame_pack_state(MB_FRAME_RESERVED, 0U), true,
                        exp);
    }
    buddy_free_locked((uint32_t)idx, order);
    mb_spin_unlock(&g_frame_lock);
}

void mb_frame_free(mb_paddr_t pa, enum mb_frame_use expected_use) MB_REQUIRES(!&g_frame_lock) {
    mb_frame_free_order(pa, 0U, expected_use);
}

bool mb_frame_alloc_lent(uint32_t order, mb_paddr_t *MB_NONNULL out_pa)
    MB_REQUIRES(!&g_frame_lock) {
    if (!mb_frame_alloc_order(order, MB_USE_DMA, out_pa)) {
        return false;
    }
    uint64_t idx = (out_pa->raw - g_min_ram) / 4096ULL;
    uint64_t count = 1ULL << order;
    uint64_t exp = mb_frame_pack_state(MB_FRAME_KERNEL, MB_USE_DMA);
    uint64_t lent = mb_frame_pack_state(MB_FRAME_LENT, order);
    for (uint64_t i = 0ULL; i < count; i++) {
        frame_state_cas(idx + i, MB_FRAME_KERNEL, lent, true, exp);
    }
    return true;
}

bool mb_frame_alloc_lent_below(uint32_t order, uint64_t max_pa, mb_paddr_t *MB_NONNULL out_pa)
    MB_REQUIRES(!&g_frame_lock) {
    if (g_frames == nullptr || order > MB_BUDDY_MAX_ORDER || mb_alloc_should_fail()) {
        return false;
    }
    if (max_pa == UINT64_MAX) {
        return mb_frame_alloc_lent(order, out_pa);
    }
    mb_spin_lock(&g_frame_lock);
    uint32_t idx = 0U;
    bool ok = buddy_alloc_below_locked(order, max_pa, &idx);
    if (ok) {
        uint64_t count = 1ULL << order;
        uint64_t lent = mb_frame_pack_state(MB_FRAME_LENT, order);
        frame_state_cas(idx, MB_FRAME_FREE, lent, false, 0ULL);
        for (uint64_t i = 1ULL; i < count; i++) {
            atomic_store_explicit(&g_frames[idx + i].state, lent, memory_order_release);
        }
    }
    mb_spin_unlock(&g_frame_lock);
    if (!ok) {
        return false;
    }
    out_pa->raw = g_min_ram + (uint64_t)idx * 4096ULL;
    return true;
}

uint64_t mb_frame_free_below_count(uint64_t max_pa) MB_REQUIRES(!&g_frame_lock) {
    if (g_frames == nullptr || max_pa < g_min_ram) {
        return 0ULL;
    }
    uint64_t total = 0ULL;
    mb_spin_lock(&g_frame_lock);
    for (uint32_t ord = 0U; ord <= MB_BUDDY_MAX_ORDER; ord++) {
        uint64_t blk_pages = 1ULL << ord;
        uint64_t blk_bytes = blk_pages * 4096ULL;
        uint32_t cur = g_buddy_heads[ord];
        while (cur != FRAME_NONE) {
            uint64_t pa = g_min_ram + (uint64_t)cur * 4096ULL;
            if (pa <= max_pa) {
                uint64_t avail_bytes = (max_pa - pa) + 1ULL;
                if (avail_bytes >= blk_bytes) {
                    total += blk_pages;
                } else {
                    total += avail_bytes / 4096ULL;
                }
            }
            cur = g_frames[cur].next;
        }
    }
    mb_spin_unlock(&g_frame_lock);
    return total;
}

void mb_frame_return_lent(mb_paddr_t pa, uint32_t order, bool isolated)
    MB_REQUIRES(!&g_frame_lock) {
    if (g_frames == nullptr || pa.raw < g_min_ram || (pa.raw & 4095ULL) != 0ULL) {
        mb_platform_panic("mb_frame_return_lent: invalid physical address");
    }
    uint64_t idx = (pa.raw - g_min_ram) / 4096ULL;
    uint64_t count = 1ULL << order;
    if (idx + count > g_frame_count) {
        mb_platform_panic("mb_frame_return_lent: frame index out of range");
    }
    uint64_t exp = mb_frame_pack_state(MB_FRAME_LENT, order);
    if (!isolated) {
        uint64_t q = mb_frame_pack_state(MB_FRAME_QUARANTINED, order);
        for (uint64_t i = 0ULL; i < count; i++) {
            frame_state_cas(idx + i, MB_FRAME_LENT, q, true, exp);
        }
        atomic_fetch_add_explicit(&g_quarantined_frames, count, memory_order_relaxed);
        return;
    }
    uint64_t kern = mb_frame_pack_state(MB_FRAME_KERNEL, MB_USE_DMA);
    for (uint64_t i = 0ULL; i < count; i++) {
        frame_state_cas(idx + i, MB_FRAME_LENT, kern, true, exp);
    }
    mb_frame_free_order(pa, order, MB_USE_DMA);
}

uint64_t mb_frame_quarantined_count(void) {
    return atomic_load_explicit(&g_quarantined_frames, memory_order_relaxed);
}
