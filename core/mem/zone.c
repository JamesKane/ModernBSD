/* SPDX-License-Identifier: BSD-2-Clause */
/* Copyright (c) 2026, James R Kane */
/*
 * Bonwick-Adams slab zone allocator with IRQ-masked per-CPU dual magazines,
 * 0xdeadc0de debug poisoning, and deterministic allocation-failure injection.
 * Parameterized over mb_zone_world_t for check/ verification.
 */

#include <arch/address_map.h>
#include <arch/percpu.h>
#include <core/mem.h>
#include <mb/log.h>
#include <mb/mem.h>

constexpr uint32_t MB_POISON_U32 = 0xdeadc0deU;

static atomic_uint_least64_t g_fail_mode = MB_FAIL_OFF;
static atomic_uint_least64_t g_fail_param = 0ULL;
static atomic_uint_least64_t g_fail_counter = 0ULL;

void mb_alloc_fail_set(enum mb_fail_mode mode, uint64_t count) {
    atomic_store_explicit(&g_fail_counter, 0ULL, memory_order_relaxed);
    atomic_store_explicit(&g_fail_param, count, memory_order_relaxed);
    atomic_store_explicit(&g_fail_mode, (uint64_t)mode, memory_order_release);
}

bool mb_alloc_should_fail(void) {
    uint64_t mode = atomic_load_explicit(&g_fail_mode, memory_order_acquire);
    if (mode == MB_FAIL_OFF) {
        return false;
    }
    uint64_t param = atomic_load_explicit(&g_fail_param, memory_order_relaxed);
    if (param == 0ULL) {
        return false;
    }
    uint64_t n = atomic_fetch_add_explicit(&g_fail_counter, 1ULL, memory_order_acq_rel) + 1ULL;
    if (mode == MB_FAIL_AFTER) {
        return n == param;
    }
    if (mode == MB_FAIL_EVERY) {
        return (n % param) == 0ULL;
    }
    return false;
}

static void poison_item(void *MB_NONNULL ptr, size_t size) {
#if defined(MB_DEBUG)
    constexpr uint64_t k_poison64 = ((uint64_t)MB_POISON_U32 << 32) | (uint64_t)MB_POISON_U32;
    uint64_t *p64 = (uint64_t *)ptr;
    size_t qwords = size / sizeof(uint64_t);
    size_t i = 0U;
    for (; i + 4U <= qwords; i += 4U) {
        p64[i] = k_poison64;
        p64[i + 1U] = k_poison64;
        p64[i + 2U] = k_poison64;
        p64[i + 3U] = k_poison64;
    }
    for (; i < qwords; i++) {
        p64[i] = k_poison64;
    }
    if ((size & 7U) >= sizeof(uint32_t)) {
        uint32_t *tail = (uint32_t *)(void *)(p64 + qwords);
        *tail = MB_POISON_U32;
    }
#else
    (void)ptr;
    (void)size;
#endif
}

static void check_poison(const void *MB_NONNULL ptr, size_t size) {
#if defined(MB_DEBUG)
    constexpr uint64_t k_poison64 = ((uint64_t)MB_POISON_U32 << 32) | (uint64_t)MB_POISON_U32;
    const uint64_t *p64 = (const uint64_t *)ptr;
    size_t qwords = size / sizeof(uint64_t);
    size_t i = 0U;
    for (; i + 4U <= qwords; i += 4U) {
        if (((p64[i] ^ k_poison64) | (p64[i + 1U] ^ k_poison64) |
             (p64[i + 2U] ^ k_poison64) | (p64[i + 3U] ^ k_poison64)) != 0ULL) {
            mb_platform_panic("slab use-after-free poison corrupted");
        }
    }
    for (; i < qwords; i++) {
        if (p64[i] != k_poison64) {
            mb_platform_panic("slab use-after-free poison corrupted");
        }
    }
    if ((size & 7U) >= sizeof(uint32_t)) {
        const uint32_t *tail = (const uint32_t *)(const void *)(p64 + qwords);
        if (*tail != MB_POISON_U32) {
            mb_platform_panic("slab use-after-free poison corrupted");
        }
    }
#else
    (void)ptr;
    (void)size;
#endif
}

static size_t round_up_align(size_t v, size_t align) {
    return (v + align - 1U) & ~(align - 1U);
}

void mb_zone_init_custom(mb_zone_t *MB_NONNULL z, const char *MB_NONNULL name, size_t size,
                         size_t align, const mb_zone_world_t *MB_NONNULL world,
                         void *MB_NULLABLE world_ctx) {
    memset(z, 0, sizeof(*z));
    size_t nlen = strnlen(name, sizeof(z->name) - 1U);
    memcpy(z->name, name, nlen);
    z->name[nlen] = '\0';

    if (align < sizeof(void *)) {
        align = sizeof(void *);
    }
    if (size < sizeof(void *)) {
        size = sizeof(void *);
    }
    z->item_align = align;
    z->item_size = round_up_align(size, align);
    z->use_magazines = (z->item_size <= 16384U);
    if (z->item_size <= 4096U) {
        z->slab_pages = 1U;
    } else {
        z->slab_pages = (z->item_size + 4095U) / 4096U;
    }
    size_t cap = 32768U / z->item_size;
    if (cap > MB_MAG_CAP) {
        cap = MB_MAG_CAP;
    }
    if (cap < 2U) {
        cap = 2U;
    }
    z->mag_cap = (uint16_t)cap;
    z->world = world;
    z->world_ctx = world_ctx;
    z->lock = (mb_spinlock_t)MB_SPINLOCK_INIT_RANK(MB_RANK_ZONE);
}

static mb_mag_t *MB_NULLABLE alloc_magazine(mb_zone_t *MB_NONNULL z) {
    void *page = z->world->alloc_pages(z->world_ctx, 1U);
    if (page == nullptr) {
        return nullptr;
    }
    mb_mag_t *m = (mb_mag_t *)page;
    m->next = nullptr;
    m->count = 0U;
    m->cap = z->mag_cap;
    return m;
}

static bool refill_slab_locked(mb_zone_t *MB_NONNULL z, void *MB_NONNULL page)
    MB_REQUIRES(z->lock) {
    size_t bytes = z->slab_pages * 4096U;
    uint8_t *base = (uint8_t *)page;
    size_t count = bytes / z->item_size;
    if (count == 0U) {
        return false;
    }
    for (size_t i = 0U; i < count; i++) {
        void *item = base + i * z->item_size;
        poison_item(item, z->item_size);
        /* Store intrusive next pointer in first 8 bytes (after poison in debug, verified cleanly). */
        void *next = z->slab_freelist;
        memcpy(item, &next, sizeof(next));
        z->slab_freelist = item;
    }
    return true;
}

static void *MB_NULLABLE pop_slab_item_locked(mb_zone_t *MB_NONNULL z) MB_REQUIRES(z->lock) {
    void *item = z->slab_freelist;
    if (item == nullptr) {
        return nullptr;
    }
    void *next = nullptr;
    memcpy(&next, item, sizeof(next));
    z->slab_freelist = next;
#if defined(MB_DEBUG)
    /* Restore poison in first 8 bytes so uniform poison check passes. */
    poison_item(item, sizeof(void *));
#endif
    return item;
}

static void push_slab_item_locked(mb_zone_t *MB_NONNULL z, void *MB_NONNULL item)
    MB_REQUIRES(z->lock) {
    poison_item(item, z->item_size);
    void *next = z->slab_freelist;
    memcpy(item, &next, sizeof(next));
    z->slab_freelist = item;
}

void *MB_NULLABLE mb_zone_alloc(mb_zone_t *MB_NONNULL z) {
    if (mb_alloc_should_fail()) {
        return nullptr;
    }

    if (!z->use_magazines) {
        void *p = z->world->alloc_pages(z->world_ctx, z->slab_pages);
        if (p != nullptr) {
            memset(p, 0, z->slab_pages * 4096U);
        }
        return p;
    }

    const mb_zone_world_t *w = z->world;
    void *ctx = z->world_ctx;

    for (int attempt = 0; attempt < 4; attempt++) {
        uint64_t irq = z->bug_unmasked_irq ? 0ULL : w->irq_save(ctx);
        uint32_t cid = w->cpu_id(ctx);
        if (cid >= MB_MAX_CPUS) {
            if (!z->bug_unmasked_irq) {
                w->irq_restore(ctx, irq);
            }
            return nullptr;
        }
        mb_zone_cpu_t *zc = &z->cpus[cid];

        /* 1. Fast path: pop from loaded magazine. */
        if (zc->loaded != nullptr && zc->loaded->count > 0U) {
            void *item = zc->loaded->items[--zc->loaded->count];
            if (!z->bug_unmasked_irq) {
                w->irq_restore(ctx, irq);
            }
            check_poison(item, z->item_size);
            memset(item, 0, z->item_size);
            return item;
        }

        /* 2. Swap loaded <-> previous if previous has items. */
        if (zc->previous != nullptr && zc->previous->count > 0U) {
            mb_mag_t *tmp = zc->loaded;
            zc->loaded = zc->previous;
            zc->previous = tmp;
            void *item = zc->loaded->items[--zc->loaded->count];
            if (!z->bug_unmasked_irq) {
                w->irq_restore(ctx, irq);
            }
            check_poison(item, z->item_size);
            memset(item, 0, z->item_size);
            return item;
        }

        /* 3. Slow path: grab a full magazine or slab item from depot under zone lock. */
        mb_spin_lock(&z->lock);
        if (z->full_mags != nullptr) {
            mb_mag_t *full = z->full_mags;
            z->full_mags = full->next;
            full->next = nullptr;
            if (zc->previous != nullptr) {
                zc->previous->next = z->empty_mags;
                z->empty_mags = zc->previous;
            }
            zc->previous = zc->loaded;
            zc->loaded = full;
            void *item = zc->loaded->items[--zc->loaded->count];
            mb_spin_unlock(&z->lock);
            if (!z->bug_unmasked_irq) {
                w->irq_restore(ctx, irq);
            }
            check_poison(item, z->item_size);
            memset(item, 0, z->item_size);
            return item;
        }

        void *slab_item = pop_slab_item_locked(z);
        mb_spin_unlock(&z->lock);
        if (slab_item != nullptr) {
            if (!z->bug_unmasked_irq) {
                w->irq_restore(ctx, irq);
            }
            check_poison(slab_item, z->item_size);
            memset(slab_item, 0, z->item_size);
            return slab_item;
        }

        /* 4. Drop IRQs and allocate fresh backing slab page from frame layer. */
        if (!z->bug_unmasked_irq) {
            w->irq_restore(ctx, irq);
        }

        void *new_page = w->alloc_pages(ctx, z->slab_pages);
        if (new_page == nullptr) {
            return nullptr;
        }

        /* Planted bug mode: reuse stale `zc` after IRQs were re-enabled! */
        if (z->bug_stale_cpu_after_slow) {
            mb_mag_t *m = zc->loaded;
            if (m != nullptr && m->count < m->cap) {
                m->items[m->count++] = new_page;
            }
        }

        mb_spin_lock(&z->lock);
        (void)refill_slab_locked(z, new_page);
        void *got = pop_slab_item_locked(z);
        mb_spin_unlock(&z->lock);
        if (got != nullptr) {
            check_poison(got, z->item_size);
            memset(got, 0, z->item_size);
            return got;
        }
    }
    return nullptr;
}

void *MB_NULLABLE mb_zone_alloc_wait(mb_zone_t *MB_NONNULL z, mb_sleepable_t *MB_NONNULL ctx)
    MB_REQUIRES(ctx) {
    (void)ctx;
    for (uint32_t tries = 0U; tries < 64U; tries++) {
        void *p = mb_zone_alloc(z);
        if (p != nullptr) {
            return p;
        }
        if (z->world->yield_wait != nullptr) {
            z->world->yield_wait(z->world_ctx);
        }
    }
    return nullptr;
}

void mb_zone_free(mb_zone_t *MB_NONNULL z, void *MB_NONNULL ptr) {
    if (!z->use_magazines) {
        z->world->free_pages(z->world_ctx, ptr, z->slab_pages);
        return;
    }

    poison_item(ptr, z->item_size);
    const mb_zone_world_t *w = z->world;
    void *ctx = z->world_ctx;

    uint64_t irq = z->bug_unmasked_irq ? 0ULL : w->irq_save(ctx);
    uint32_t cid = w->cpu_id(ctx);
    if (cid >= MB_MAX_CPUS) {
        if (!z->bug_unmasked_irq) {
            w->irq_restore(ctx, irq);
        }
        return;
    }
    mb_zone_cpu_t *zc = &z->cpus[cid];

    /* 1. Fast path: push into loaded magazine. */
    if (zc->loaded != nullptr && zc->loaded->count < zc->loaded->cap) {
        zc->loaded->items[zc->loaded->count++] = ptr;
        if (!z->bug_unmasked_irq) {
            w->irq_restore(ctx, irq);
        }
        return;
    }

    /* 2. Swap if previous has room. */
    if (zc->previous != nullptr && zc->previous->count < zc->previous->cap) {
        mb_mag_t *tmp = zc->loaded;
        zc->loaded = zc->previous;
        zc->previous = tmp;
        zc->loaded->items[zc->loaded->count++] = ptr;
        if (!z->bug_unmasked_irq) {
            w->irq_restore(ctx, irq);
        }
        return;
    }

    /* 3. Slow path: swap loaded to depot full_mags if we have an empty magazine, else return to slab. */
    mb_spin_lock(&z->lock);
    if (z->empty_mags != nullptr) {
        mb_mag_t *empty = z->empty_mags;
        z->empty_mags = empty->next;
        empty->next = nullptr;
        if (zc->previous != nullptr) {
            zc->previous->next = z->full_mags;
            z->full_mags = zc->previous;
        }
        zc->previous = zc->loaded;
        zc->loaded = empty;
        zc->loaded->items[zc->loaded->count++] = ptr;
        mb_spin_unlock(&z->lock);
        if (!z->bug_unmasked_irq) {
            w->irq_restore(ctx, irq);
        }
        return;
    }
    bool need_mag = (zc->loaded == nullptr);
    push_slab_item_locked(z, ptr);
    mb_spin_unlock(&z->lock);

    if (!z->bug_unmasked_irq) {
        w->irq_restore(ctx, irq);
    }

    /* Opportunistically allocate one magazine outside IRQ mask for future fast-path frees. */
    if (need_mag) {
        mb_mag_t *m = alloc_magazine(z);
        if (m != nullptr) {
            mb_spin_lock(&z->lock);
            m->next = z->empty_mags;
            z->empty_mags = m;
            mb_spin_unlock(&z->lock);
        }
    }
}

/* ---------------- Kernel standard zones & kmalloc/kfree ---------------- */

#if defined(MB_KERNEL)

static const size_t k_kmalloc_sizes[] = {
    16U,   32U,   48U,   64U,   96U,   128U,  192U,  256U,  384U,   512U,
    768U,  1024U, 1536U, 2048U, 3072U, 4096U, 8192U, 16384U, 32768U, 65536U,
};

static mb_zone_t g_zones[MB_MAX_ZONES];
static mb_spinlock_t g_zones_lock = MB_SPINLOCK_INIT_RANK(MB_RANK_ZONE);
static size_t g_zone_count MB_GUARDED_BY(g_zones_lock) = 0U;
static mb_zone_t *MB_NULLABLE g_kmalloc_zones[MB_ARRAY_LEN(k_kmalloc_sizes)];

static uint32_t kz_cpu_id(void *MB_NULLABLE ctx) {
    (void)ctx;
    return arch_cpu_id();
}

static uint64_t kz_irq_save(void *MB_NULLABLE ctx) {
    (void)ctx;
    return mb_platform_irq_save();
}

static void kz_irq_restore(void *MB_NULLABLE ctx, uint64_t saved) {
    (void)ctx;
    mb_platform_irq_restore(saved);
}

static void *MB_NULLABLE kz_alloc_pages(void *MB_NULLABLE ctx, size_t pages) {
    (void)ctx;
    uint32_t order = 0U;
    while ((1ULL << order) < pages) {
        order++;
    }
    mb_paddr_t pa = {};
    if (!mb_frame_alloc_order(order, MB_USE_SLAB, &pa)) {
        return nullptr;
    }
    mb_kvaddr_t va = arch_phys_to_direct(pa);
    /* Sound: direct map maps all physical RAM frames read-write in kspace.c. */
    return MB_RAW_PTR_FROM_ADDR(void *, va.raw);
}

static void kz_free_pages(void *MB_NULLABLE ctx, void *MB_NONNULL ptr, size_t pages) {
    (void)ctx;
    uint32_t order = 0U;
    while ((1ULL << order) < pages) {
        order++;
    }
    mb_paddr_t pa = arch_direct_to_phys((mb_kvaddr_t){ .raw = (uint64_t)(uintptr_t)ptr });
    mb_frame_free_order(pa, order, MB_USE_SLAB);
}

static const mb_zone_world_t g_kzone_world = {
    .cpu_id = kz_cpu_id,
    .irq_save = kz_irq_save,
    .irq_restore = kz_irq_restore,
    .alloc_pages = kz_alloc_pages,
    .free_pages = kz_free_pages,
    .yield_wait = nullptr,
};

static mb_zone_t *MB_NULLABLE alloc_zone_slot(void) MB_REQUIRES(!&g_zones_lock) {
    mb_spin_lock(&g_zones_lock);
    if (g_zone_count >= MB_MAX_ZONES) {
        mb_spin_unlock(&g_zones_lock);
        return nullptr;
    }
    mb_zone_t *z = &g_zones[g_zone_count++];
    mb_spin_unlock(&g_zones_lock);
    return z;
}

mb_zone_t *MB_NULLABLE mb_zone_create(const char *MB_NONNULL name, size_t size, size_t align)
    MB_REQUIRES(!&g_zones_lock) {
    mb_zone_t *z = alloc_zone_slot();
    if (z == nullptr) {
        return nullptr;
    }
    mb_zone_init_custom(z, name, size, align, &g_kzone_world, nullptr);
    return z;
}

void mb_zones_bootstrap(void);
void mb_zones_bootstrap(void) MB_REQUIRES(!&g_zones_lock) {
    for (size_t i = 0U; i < MB_ARRAY_LEN(k_kmalloc_sizes); i++) {
        char zname[32];
        mb_snprintf(zname, sizeof(zname), "kmalloc-%zu", k_kmalloc_sizes[i]);
        g_kmalloc_zones[i] = mb_zone_create(zname, k_kmalloc_sizes[i], 16U);
    }
}

static mb_zone_t *MB_NULLABLE pick_kmalloc_zone(size_t size, size_t align) {
    size_t need = size > align ? size : align;
    for (size_t i = 0U; i < MB_ARRAY_LEN(k_kmalloc_sizes); i++) {
        if (k_kmalloc_sizes[i] >= need) {
            return g_kmalloc_zones[i];
        }
    }
    return nullptr;
}

void *MB_NULLABLE mb_kmalloc(size_t size, size_t align) {
    mb_zone_t *z = pick_kmalloc_zone(size, align);
    if (z != nullptr) {
        return mb_zone_alloc(z);
    }
    size_t need = size > align ? size : align;
    if (need == 0U || need > (4096U << MB_BUDDY_MAX_ORDER)) {
        return nullptr;
    }
    size_t pages = (need + 4095U) >> 12;
    void *p = kz_alloc_pages(nullptr, pages);
    if (p != nullptr) {
        memset(p, 0, pages * 4096U);
    }
    return p;
}

void mb_kfree(void *MB_NULLABLE ptr, size_t size, size_t align) {
    if (ptr == nullptr) {
        return;
    }
    mb_zone_t *z = pick_kmalloc_zone(size, align);
    if (z != nullptr) {
        mb_zone_free(z, ptr);
        return;
    }
    size_t need = size > align ? size : align;
    if (need == 0U || need > (4096U << MB_BUDDY_MAX_ORDER)) {
        mb_platform_panic("mb_kfree: invalid size/align");
    }
    size_t pages = (need + 4095U) >> 12;
    kz_free_pages(nullptr, ptr, pages);
}

#endif /* MB_KERNEL */
