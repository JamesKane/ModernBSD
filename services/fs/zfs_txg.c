/* SPDX-License-Identifier: BSD-2-Clause */
/* Copyright (c) 2026, James R Kane */
/*
 * Layer 5 Native ZFS-Lite Read-Write TXG Sync Engine, ZBC Metadata Cache + L3
 * Shrinker, Metaslab Allocator, CoW Block/Dnode/ZAP Writer, Snapshots & Clones,
 * Mirror Self-Healing & Online Scrub, MB_BIO_DELETE TRIM, and Minimal In-Pool
 * ZIL (Track Z2, docs/lld/zfs-write.md). Zero raw-boundary lines, zero SPL/CDDL.
 */

#include "zfs_priv.h"

/* ---------------- Global Telemetry Counters ---------------- */

atomic_uint_least32_t g_zfs_active_mounts = 0U;
atomic_uint_least64_t g_zfs_cksum_errors = 0ULL;
atomic_uint_least64_t g_zfs_failovers = 0ULL;
atomic_uint_least32_t g_zfs_zil_mode = 1U; /* 0 = Z2a TXG-sync, 1 = Z2b in-pool ZIL */
atomic_uint_least64_t g_zfs_txg_commits = 0ULL;
atomic_uint_least64_t g_zfs_zil_commits = 0ULL;
atomic_uint_least64_t g_zfs_zil_replays = 0ULL;
atomic_uint_least64_t g_zfs_repaired_blocks = 0ULL;
atomic_uint_least64_t g_zfs_scrub_blocks = 0ULL;
atomic_uint_least64_t g_zfs_scrub_errors = 0ULL;
atomic_uint_least64_t g_zfs_trim_bytes = 0ULL;
atomic_uint_least64_t g_zfs_zbc_entries = 0ULL;
atomic_uint_least64_t g_zfs_zbc_evictions = 0ULL;

static uint16_t rd16le(const uint8_t *MB_NONNULL p) {
    return (uint16_t)((uint16_t)p[0] | ((uint16_t)p[1] << 8));
}

static uint64_t rd64le(const uint8_t *MB_NONNULL p) {
    uint64_t lo = (uint64_t)p[0] | ((uint64_t)p[1] << 8) | ((uint64_t)p[2] << 16) |
                  ((uint64_t)p[3] << 24);
    uint64_t hi = (uint64_t)p[4] | ((uint64_t)p[5] << 8) | ((uint64_t)p[6] << 16) |
                  ((uint64_t)p[7] << 24);
    return lo | (hi << 32);
}

static void wr64le(uint8_t *MB_NONNULL p, uint64_t v) {
    for (size_t i = 0U; i < 8U; i++) {
        p[i] = (uint8_t)((v >> (i * 8U)) & 0xffULL);
    }
}

/* ---------------- ZBC Metadata Block Cache + L3 Shrinker ---------------- */

typedef struct {
    enum mb_zbc_state state;
    uint64_t pool_guid;
    uint32_t vdev;
    uint64_t off;
    size_t len;
    uint32_t pin_count;
    uint64_t lru_gen;
    uint8_t *MB_NULLABLE data;
} zfs_zbc_slot_t;

static mb_spinlock_t g_zbc_lock = MB_SPINLOCK_INIT_RANK(MB_RANK_ZFS_ZBC);
static zfs_zbc_slot_t g_zbc[ZFS_ZBC_SLOTS] MB_GUARDED_BY(g_zbc_lock);
static uint64_t g_zbc_clock MB_GUARDED_BY(g_zbc_lock) = 1ULL;
static bool g_zbc_inited = false;

static size_t zbc_shrink_cb(void *MB_NULLABLE ctx, size_t target_pages) MB_REQUIRES(!&g_zbc_lock) {
    (void)ctx;
    typedef struct {
        uint8_t *MB_NULLABLE ptr;
        size_t len;
    } zbc_free_item_t;
    zbc_free_item_t to_free[32] = {};
    size_t n_free = 0U;
    size_t pages_freed = 0U;

    mb_spin_lock(&g_zbc_lock);
    while (pages_freed < target_pages && n_free < 32U) {
        size_t victim = ZFS_ZBC_SLOTS;
        uint64_t best_lru = UINT64_MAX;
        for (size_t i = 0U; i < ZFS_ZBC_SLOTS; i++) {
            if (g_zbc[i].state == MB_ZBC_CLEAN && g_zbc[i].pin_count == 0U &&
                g_zbc[i].data != nullptr && g_zbc[i].lru_gen < best_lru) {
                best_lru = g_zbc[i].lru_gen;
                victim = i;
            }
        }
        if (victim == ZFS_ZBC_SLOTS) {
            break;
        }
        g_zbc[victim].state = MB_ZBC_EVICTING;
        to_free[n_free].ptr = g_zbc[victim].data;
        to_free[n_free].len = g_zbc[victim].len;
        n_free++;
        pages_freed += (g_zbc[victim].len + 4095U) >> 12;
        g_zbc[victim].data = nullptr;
        g_zbc[victim].len = 0U;
        g_zbc[victim].state = MB_ZBC_EMPTY;
    }
    size_t live = 0U;
    for (size_t i = 0U; i < ZFS_ZBC_SLOTS; i++) {
        if (g_zbc[i].state != MB_ZBC_EMPTY) {
            live++;
        }
    }
    mb_spin_unlock(&g_zbc_lock);

    for (size_t i = 0U; i < n_free; i++) {
        if (to_free[i].ptr != nullptr) {
            mb_kfree(to_free[i].ptr, to_free[i].len, 64U);
        }
    }
    if (n_free > 0U) {
        atomic_fetch_add_explicit(&g_zfs_zbc_evictions, n_free, memory_order_relaxed);
    }
    atomic_store_explicit(&g_zfs_zbc_entries, live, memory_order_relaxed);
    return pages_freed;
}

void zfs_zbc_init(void) {
    if (g_zbc_inited) {
        return;
    }
    g_zbc_inited = true;
    static const mb_shrinker_t k_zbc_shrinker = {
        .name = "zfs_zbc",
        .shrink = zbc_shrink_cb,
        .ctx = nullptr,
    };
    mb_shrinker_register(&k_zbc_shrinker);
}

bool zfs_zbc_lookup(uint64_t pool_guid, uint32_t vdev, uint64_t off, size_t len,
                    void *MB_NONNULL dst) MB_REQUIRES(!&g_zbc_lock) {
    if (len == 0U || len > 16384U) {
        return false;
    }
    mb_spin_lock(&g_zbc_lock);
    for (size_t i = 0U; i < ZFS_ZBC_SLOTS; i++) {
        if (g_zbc[i].state == MB_ZBC_CLEAN && g_zbc[i].pool_guid == pool_guid &&
            g_zbc[i].vdev == vdev && g_zbc[i].off == off && g_zbc[i].len == len &&
            g_zbc[i].data != nullptr) {
            memcpy(dst, g_zbc[i].data, len);
            g_zbc[i].lru_gen = ++g_zbc_clock;
            mb_spin_unlock(&g_zbc_lock);
            return true;
        }
    }
    mb_spin_unlock(&g_zbc_lock);
    return false;
}

void zfs_zbc_insert(uint64_t pool_guid, uint32_t vdev, uint64_t off, const void *MB_NONNULL src,
                    size_t len) MB_REQUIRES(!&g_zbc_lock) {
    if (len == 0U || len > 16384U) {
        return;
    }
    uint8_t *copy = (uint8_t *)mb_kmalloc(len, 64U);
    if (copy == nullptr) {
        return;
    }
    memcpy(copy, src, len);

    uint8_t *old_ptr = nullptr;
    size_t old_len = 0U;
    size_t live = 0U;

    mb_spin_lock(&g_zbc_lock);
    size_t slot = ZFS_ZBC_SLOTS;
    size_t lru_slot = ZFS_ZBC_SLOTS;
    uint64_t best_lru = UINT64_MAX;
    for (size_t i = 0U; i < ZFS_ZBC_SLOTS; i++) {
        if (g_zbc[i].state == MB_ZBC_CLEAN && g_zbc[i].pool_guid == pool_guid &&
            g_zbc[i].vdev == vdev && g_zbc[i].off == off) {
            slot = i;
            break;
        }
        if (g_zbc[i].state == MB_ZBC_EMPTY && slot == ZFS_ZBC_SLOTS) {
            slot = i;
        } else if (g_zbc[i].state == MB_ZBC_CLEAN && g_zbc[i].pin_count == 0U &&
                   g_zbc[i].lru_gen < best_lru) {
            best_lru = g_zbc[i].lru_gen;
            lru_slot = i;
        }
    }
    if (slot == ZFS_ZBC_SLOTS) {
        slot = lru_slot;
    }
    if (slot < ZFS_ZBC_SLOTS) {
        old_ptr = g_zbc[slot].data;
        old_len = g_zbc[slot].len;
        g_zbc[slot].state = MB_ZBC_CLEAN;
        g_zbc[slot].pool_guid = pool_guid;
        g_zbc[slot].vdev = vdev;
        g_zbc[slot].off = off;
        g_zbc[slot].len = len;
        g_zbc[slot].pin_count = 0U;
        g_zbc[slot].lru_gen = ++g_zbc_clock;
        g_zbc[slot].data = copy;
        copy = nullptr;
    }
    for (size_t i = 0U; i < ZFS_ZBC_SLOTS; i++) {
        if (g_zbc[i].state != MB_ZBC_EMPTY) {
            live++;
        }
    }
    mb_spin_unlock(&g_zbc_lock);

    if (old_ptr != nullptr) {
        mb_kfree(old_ptr, old_len, 64U);
    }
    if (copy != nullptr) {
        mb_kfree(copy, len, 64U);
    }
    atomic_store_explicit(&g_zfs_zbc_entries, live, memory_order_relaxed);
}

void zfs_zbc_invalidate_pool(uint64_t pool_guid) MB_REQUIRES(!&g_zbc_lock) {
    typedef struct {
        uint8_t *MB_NULLABLE ptr;
        size_t len;
    } zbc_free_item_t;
    for (;;) {
        zbc_free_item_t to_free[32] = {};
        size_t n_free = 0U;
        size_t live = 0U;

        mb_spin_lock(&g_zbc_lock);
        for (size_t i = 0U; i < ZFS_ZBC_SLOTS; i++) {
            if (g_zbc[i].state != MB_ZBC_EMPTY && g_zbc[i].pool_guid == pool_guid && n_free < 32U) {
                to_free[n_free].ptr = g_zbc[i].data;
                to_free[n_free].len = g_zbc[i].len;
                n_free++;
                g_zbc[i].data = nullptr;
                g_zbc[i].len = 0U;
                g_zbc[i].state = MB_ZBC_EMPTY;
            }
            if (g_zbc[i].state != MB_ZBC_EMPTY) {
                live++;
            }
        }
        mb_spin_unlock(&g_zbc_lock);

        for (size_t i = 0U; i < n_free; i++) {
            if (to_free[i].ptr != nullptr) {
                mb_kfree(to_free[i].ptr, to_free[i].len, 64U);
            }
        }
        atomic_store_explicit(&g_zfs_zbc_entries, live, memory_order_relaxed);
        if (n_free < 32U) {
            break;
        }
    }
}

uint64_t zfs_zbc_bytes_used(void) MB_REQUIRES(!&g_zbc_lock) {
    uint64_t total = 0ULL;
    mb_spin_lock(&g_zbc_lock);
    for (size_t i = 0U; i < ZFS_ZBC_SLOTS; i++) {
        if (g_zbc[i].state != MB_ZBC_EMPTY && g_zbc[i].data != nullptr) {
            total += g_zbc[i].len;
        }
    }
    mb_spin_unlock(&g_zbc_lock);
    return total;
}

/* ---------------- TXG Open/Quiesce Accounting ---------------- */

void zfs_txg_enter(zfs_spa_t *MB_NONNULL spa) {
    mb_spin_lock(&spa->txg_spin);
    spa->txg_writers++;
    mb_spin_unlock(&spa->txg_spin);
}

void zfs_txg_leave(zfs_spa_t *MB_NONNULL spa) {
    mb_spin_lock(&spa->txg_spin);
    if (spa->txg_writers > 0U) {
        spa->txg_writers--;
    }
    if (spa->txg_writers == 0U && spa->txg_state == MB_ZFS_TXG_QUIESCING) {
        mb_wait_wake_all(&spa->txg_waiters);
    }
    mb_spin_unlock(&spa->txg_spin);
}

/* ---------------- Metaslab & RW SPA Initialization ---------------- */

void zfs_spa_free_rw(zfs_spa_t *MB_NONNULL spa) {
    for (uint32_t t = 0U; t < spa->n_tops; t++) {
        for (uint32_t m = 0U; m < spa->tops[t].n_ms; m++) {
            if (spa->tops[t].ms_segs[m] != nullptr) {
                mb_kfree(spa->tops[t].ms_segs[m], ZFS_MS_MAX_SEGS * sizeof(mb_zfs_extent_t),
                         alignof(mb_zfs_extent_t));
                spa->tops[t].ms_segs[m] = nullptr;
            }
        }
        spa->tops[t].ms_loaded = false;
    }
    if (spa->txg_allocs != nullptr) {
        mb_kfree(spa->txg_allocs, ZFS_TXG_MAX_EXTENTS * sizeof(zfs_txg_ext_t),
                 alignof(zfs_txg_ext_t));
        spa->txg_allocs = nullptr;
    }
    if (spa->txg_frees != nullptr) {
        mb_kfree(spa->txg_frees, ZFS_TXG_MAX_EXTENTS * sizeof(zfs_txg_ext_t),
                 alignof(zfs_txg_ext_t));
        spa->txg_frees = nullptr;
    }
    if (spa->deferred_frees != nullptr) {
        mb_kfree(spa->deferred_frees, ZFS_TXG_MAX_EXTENTS * sizeof(zfs_txg_ext_t),
                 alignof(zfs_txg_ext_t));
        spa->deferred_frees = nullptr;
    }
    if (spa->mos_dirty != nullptr) {
        mb_kfree(spa->mos_dirty, ZFS_MAX_MOS_DIRTY * sizeof(zfs_mos_dirty_dn_t),
                 alignof(zfs_mos_dirty_dn_t));
        spa->mos_dirty = nullptr;
    }
    if (spa->lz4_hash != nullptr) {
        mb_kfree(spa->lz4_hash, MB_ZFS_LZ4_HASH_ENTRIES * sizeof(uint16_t), alignof(uint16_t));
        spa->lz4_hash = nullptr;
    }
}

static mb_errno_t zfs_replay_sm_object(zfs_spa_t *MB_NONNULL spa, uint64_t sm_obj,
                                       uint32_t sm_shift, uint64_t ms_base, uint64_t ms_size,
                                       uint32_t want_vdev, bool v2_vdev_filter,
                                       mb_zfs_range_tree_t *MB_NONNULL rt,
                                       mb_sleepable_t *MB_NONNULL ctx) MB_REQUIRES(ctx) {
    mb_zfs_dnode_t *dn = zfs_alloc_dn();
    if (dn == nullptr) {
        return MB_ENOMEM;
    }
    mb_errno_t err = zfs_objset_get_dnode(spa, &spa->mos, sm_obj, dn, ctx);
    if (mb_is_err(err)) {
        zfs_free_dn(dn);
        return err;
    }
    mb_zfs_sm_phys_t smp = {};
    size_t blen = dn->bonuslen <= sizeof(dn->bonus) ? dn->bonuslen : sizeof(dn->bonus);
    err = mb_zfs_parse_sm_phys((mb_span_t){ .ptr = dn->bonus, .len = blen }, &smp);
    if (mb_is_err(err) || smp.objsize == 0ULL) {
        zfs_free_dn(dn);
        return err;
    }
    uint32_t bsz = (uint32_t)dn->datablkszsec << 9;
    if (bsz < 512U || bsz > MB_ZFS_MAX_BLOCK_SIZE) {
        zfs_free_dn(dn);
        return MB_EIO;
    }
    uint8_t *buf = (uint8_t *)mb_kmalloc(bsz, 64U);
    if (buf == nullptr) {
        zfs_free_dn(dn);
        return MB_ENOMEM;
    }
    uint64_t rem = smp.objsize;
    for (uint64_t blk = 0ULL; rem > 0ULL; blk++) {
        size_t take = (rem > (uint64_t)bsz) ? bsz : (size_t)rem;
        err = zfs_dnode_read_block(spa, dn, blk, buf, bsz, ctx);
        if (mb_is_err(err)) {
            break;
        }
        err = mb_zfs_sm_replay((mb_span_t){ .ptr = buf, .len = take }, sm_shift, ms_base, ms_size,
                               want_vdev, v2_vdev_filter, rt);
        if (mb_is_err(err)) {
            break;
        }
        rem -= take;
    }
    mb_kfree(buf, bsz, 64U);
    zfs_free_dn(dn);
    return err;
}

static uint64_t parse_u64_hex(const char *MB_NONNULL s) {
    uint64_t v = 0ULL;
    for (; *s != '\0'; s++) {
        uint64_t d = 0ULL;
        if (*s >= '0' && *s <= '9') {
            d = (uint64_t)(*s - '0');
        } else if (*s >= 'a' && *s <= 'f') {
            d = 10ULL + (uint64_t)(*s - 'a');
        } else if (*s >= 'A' && *s <= 'F') {
            d = 10ULL + (uint64_t)(*s - 'A');
        } else {
            break;
        }
        v = (v << 4) | d;
    }
    return v;
}

mb_errno_t zfs_spa_init_rw(zfs_spa_t *MB_NONNULL spa, mb_sleepable_t *MB_NONNULL ctx)
    MB_REQUIRES(ctx) {
    mb_zfs_dnode_t *mos_dir = zfs_alloc_dn();
    mb_zfs_dnode_t *dn = zfs_alloc_dn();
    if (mos_dir == nullptr || dn == nullptr) {
        zfs_free_dn(mos_dir);
        zfs_free_dn(dn);
        return MB_ENOMEM;
    }

    mb_errno_t err = zfs_objset_get_dnode(spa, &spa->mos, MB_ZFS_DMU_POOL_DIRECTORY_OBJ, mos_dir,
                                          ctx);
    if (mb_is_err(err)) {
        zfs_free_dn(mos_dir);
        zfs_free_dn(dn);
        return err;
    }

    /* 1. Verify all active features_for_write are supported by ZFS-Lite Z2. */
    uint64_t fw_obj = 0ULL;
    if (mb_is_ok(zfs_zap_lookup(spa, mos_dir, "features_for_write", 8U, 1U, &fw_obj, nullptr,
                                ctx)) &&
        fw_obj != 0ULL) {
        err = zfs_objset_get_dnode(spa, &spa->mos, fw_obj, dn, ctx);
        if (mb_is_err(err)) {
            zfs_free_dn(mos_dir);
            zfs_free_dn(dn);
            return err;
        }
        for (uint64_t idx = 0ULL;; idx++) {
            char fname[128];
            uint64_t val = 0ULL;
            bool eof = false;
            err = zfs_zap_iter_at(spa, dn, idx, fname, sizeof(fname), &val, &eof, ctx);
            if (mb_is_err(err) || eof) {
                break;
            }
            if (val == 0ULL) {
                continue;
            }
            if (!mb_zfs_feature_write_supported(fname, strlen(fname))) {
                mb_logf("zfs-lite: unsupported active write feature '%s' -> RW denied\n", fname);
                zfs_free_dn(mos_dir);
                zfs_free_dn(dn);
                return MB_ENOTSUP;
            }
            if (strcmp(fname, "com.delphix:spacemap_v2") == 0) {
                spa->has_spacemap_v2 = true;
            } else if (strcmp(fname, "com.delphix:spacemap_histogram") == 0) {
                spa->has_spacemap_hist = true;
            } else if (strcmp(fname, "com.delphix:hole_birth") == 0) {
                spa->has_hole_birth = true;
            } else if (strcmp(fname, "org.illumos:lz4_compress") == 0) {
                spa->has_lz4 = true;
            }
        }
    }

    /* Check read features too for hole_birth / lz4. */
    uint64_t fr_obj = 0ULL;
    if (mb_is_ok(zfs_zap_lookup(spa, mos_dir, "features_for_read", 8U, 1U, &fr_obj, nullptr,
                                ctx)) &&
        fr_obj != 0ULL && mb_is_ok(zfs_objset_get_dnode(spa, &spa->mos, fr_obj, dn, ctx))) {
        for (uint64_t idx = 0ULL;; idx++) {
            char fname[128];
            uint64_t val = 0ULL;
            bool eof = false;
            if (mb_is_err(zfs_zap_iter_at(spa, dn, idx, fname, sizeof(fname), &val, &eof, ctx)) ||
                eof) {
                break;
            }
            if (val != 0ULL) {
                if (strcmp(fname, "com.delphix:hole_birth") == 0) {
                    spa->has_hole_birth = true;
                } else if (strcmp(fname, "org.illumos:lz4_compress") == 0) {
                    spa->has_lz4 = true;
                }
            }
        }
    }

    /* 1b. Discover root_ds_dir_obj, $MOS dir obj, and empty_bpobj for DSL accounting/deadlists. */
    (void)zfs_zap_lookup(spa, mos_dir, "empty_bpobj", 8U, 1U, &spa->empty_bpobj, nullptr, ctx);
    uint64_t rdir_obj = 0ULL;
    if (mb_is_ok(zfs_zap_lookup(spa, mos_dir, "root_dataset", 8U, 1U, &rdir_obj, nullptr, ctx)) &&
        rdir_obj != 0ULL) {
        spa->root_ds_dir_obj = rdir_obj;
        if (mb_is_ok(zfs_objset_get_dnode(spa, &spa->mos, rdir_obj, dn, ctx))) {
            mb_zfs_dsl_dir_t rdir = {};
            size_t rblen = dn->bonuslen <= sizeof(dn->bonus) ? dn->bonuslen : sizeof(dn->bonus);
            if (mb_is_ok(mb_zfs_parse_dsl_dir((mb_span_t){ .ptr = dn->bonus, .len = rblen },
                                              &rdir)) &&
                rdir.child_dir_zapobj != 0ULL &&
                mb_is_ok(zfs_objset_get_dnode(spa, &spa->mos, rdir.child_dir_zapobj, dn, ctx))) {
                uint64_t mobj = 0ULL;
                if (mb_is_ok(zfs_zap_lookup(spa, dn, "$MOS", 8U, 1U, &mobj, nullptr, ctx))) {
                    spa->mos_dir_obj = mobj;
                }
            }
        }
    }

    /* 2. Read MOS config nvlist to discover each top-level vdev's metaslab_array & shift. */
    uint64_t cfg_obj = 0ULL;
    err = zfs_zap_lookup(spa, mos_dir, "config", 8U, 1U, &cfg_obj, nullptr, ctx);
    if (mb_is_err(err)) {
        zfs_free_dn(mos_dir);
        zfs_free_dn(dn);
        return err;
    }
    err = zfs_objset_get_dnode(spa, &spa->mos, cfg_obj, dn, ctx);
    if (mb_is_err(err)) {
        zfs_free_dn(mos_dir);
        zfs_free_dn(dn);
        return err;
    }
    uint64_t nv_size = rd64le(dn->bonus);
    uint32_t cfg_bsz = (uint32_t)dn->datablkszsec << 9;
    if (nv_size < 16ULL || nv_size > 262144ULL || cfg_bsz < 512U) {
        zfs_free_dn(mos_dir);
        zfs_free_dn(dn);
        return MB_EIO;
    }
    size_t cfg_alloc = (size_t)((nv_size + cfg_bsz - 1ULL) / cfg_bsz) * cfg_bsz;
    uint8_t *cfg_buf = (uint8_t *)mb_kmalloc(cfg_alloc, 64U);
    if (cfg_buf == nullptr) {
        zfs_free_dn(mos_dir);
        zfs_free_dn(dn);
        return MB_ENOMEM;
    }
    for (uint64_t b = 0ULL; b * cfg_bsz < nv_size; b++) {
        err = zfs_dnode_read_block(spa, dn, b, cfg_buf + b * cfg_bsz, cfg_bsz, ctx);
        if (mb_is_err(err)) {
            mb_kfree(cfg_buf, cfg_alloc, 64U);
            zfs_free_dn(mos_dir);
            zfs_free_dn(dn);
            return err;
        }
    }

    mb_nvl_view_t cfg_nvl = {};
    mb_nvl_view_t vtree = {};
    mb_nvpair_view_t kids = {};
    if (mb_is_err(mb_nvl_open((mb_span_t){ .ptr = cfg_buf, .len = (size_t)nv_size }, &cfg_nvl)) ||
        mb_is_err(mb_nvl_get_nvlist(&cfg_nvl, "vdev_tree", &vtree)) ||
        mb_is_err(mb_nvl_find(&vtree, "children", &kids)) || kids.type != MB_NVL_NVLIST_ARRAY) {
        mb_kfree(cfg_buf, cfg_alloc, 64U);
        zfs_free_dn(mos_dir);
        zfs_free_dn(dn);
        return MB_EIO;
    }

    for (uint32_t ci = 0U; ci < kids.nelem; ci++) {
        mb_nvl_view_t ch = {};
        if (mb_is_err(mb_nvl_array_elem(&kids, ci, &ch))) {
            continue;
        }
        uint64_t cid = 0ULL, msa = 0ULL, mss = 0ULL, asz = 0ULL, vztop = 0ULL;
        (void)mb_nvl_get_u64(&ch, "id", &cid);
        (void)mb_nvl_get_u64(&ch, "metaslab_array", &msa);
        (void)mb_nvl_get_u64(&ch, "metaslab_shift", &mss);
        (void)mb_nvl_get_u64(&ch, "asize", &asz);
        (void)mb_nvl_get_u64(&ch, "com.delphix:vdev_zap_top", &vztop);
        for (uint32_t t = 0U; t < spa->n_tops; t++) {
            if (spa->tops[t].top_id == cid) {
                spa->tops[t].metaslab_array_obj = msa;
                spa->tops[t].vdev_zap_top_obj = vztop;
                spa->tops[t].metaslab_shift = (mss >= 16ULL && mss <= 40ULL) ? mss : 24ULL;
                spa->tops[t].asize = asz;
                uint64_t nms = asz >> spa->tops[t].metaslab_shift;
                if (nms > ZFS_MAX_METASLABS) {
                    nms = ZFS_MAX_METASLABS;
                }
                spa->tops[t].n_ms = (uint32_t)nms;
                break;
            }
        }
    }
    mb_kfree(cfg_buf, cfg_alloc, 64U);

    /* 3. Load each top-level vdev's metaslab_array & replay per-metaslab space maps. */
    for (uint32_t t = 0U; t < spa->n_tops; t++) {
        zfs_top_vdev_t *top = &spa->tops[t];
        if (top->metaslab_array_obj == 0ULL || top->n_ms == 0U) {
            err = MB_EIO;
            goto fail;
        }
        err = zfs_objset_get_dnode(spa, &spa->mos, top->metaslab_array_obj, dn, ctx);
        if (mb_is_err(err)) {
            goto fail;
        }
        uint32_t mbsz = (uint32_t)dn->datablkszsec << 9;
        uint8_t *mbuf = (uint8_t *)mb_kmalloc(mbsz, 64U);
        if (mbuf == nullptr) {
            err = MB_ENOMEM;
            goto fail;
        }
        err = zfs_dnode_read_block(spa, dn, 0ULL, mbuf, mbsz, ctx);
        if (mb_is_ok(err)) {
            for (uint32_t m = 0U; m < top->n_ms && (size_t)(m * 8U + 8U) <= mbsz; m++) {
                top->ms_sm_objs[m] = rd64le(mbuf + (size_t)m * 8U);
            }
        }
        mb_kfree(mbuf, mbsz, 64U);
        if (mb_is_err(err)) {
            goto fail;
        }

        /* Load com.delphix:ms_unflushed_phys_txgs array from vdev_zap_top if present. */
        if (top->vdev_zap_top_obj != 0ULL &&
            mb_is_ok(zfs_objset_get_dnode(spa, &spa->mos, top->vdev_zap_top_obj, dn, ctx))) {
            uint64_t uobj = 0ULL;
            if (mb_is_ok(zfs_zap_lookup(spa, dn, "com.delphix:ms_unflushed_phys_txgs", 8U, 1U,
                                        &uobj, nullptr, ctx)) &&
                uobj != 0ULL && mb_is_ok(zfs_objset_get_dnode(spa, &spa->mos, uobj, dn, ctx))) {
                top->ms_unflushed_txgs_obj = uobj;
                uint32_t ubsz = (uint32_t)dn->datablkszsec << 9;
                if (ubsz >= 512U && ubsz <= 131072U) {
                    uint8_t *ubuf = (uint8_t *)mb_kmalloc(ubsz, 64U);
                    if (ubuf != nullptr) {
                        if (mb_is_ok(zfs_dnode_read_block(spa, dn, 0ULL, ubuf, ubsz, ctx))) {
                            for (uint32_t m = 0U; m < top->n_ms && (size_t)(m * 8U + 8U) <= ubsz;
                                 m++) {
                                top->ms_unflushed_txgs[m] = rd64le(ubuf + (size_t)m * 8U);
                            }
                        }
                        mb_kfree(ubuf, ubsz, 64U);
                    }
                }
            }
        }

        uint64_t ms_size = 1ULL << top->metaslab_shift;
        for (uint32_t m = 0U; m < top->n_ms; m++) {
            top->ms_segs[m] = (mb_zfs_extent_t *)mb_kmalloc(
                ZFS_MS_MAX_SEGS * sizeof(mb_zfs_extent_t), alignof(mb_zfs_extent_t));
            if (top->ms_segs[m] == nullptr) {
                err = MB_ENOMEM;
                goto fail;
            }
            mb_zfs_rt_init(&top->ms_rt[m], top->ms_segs[m], ZFS_MS_MAX_SEGS);
            uint64_t ms_base = (uint64_t)m * ms_size;
            err = mb_zfs_rt_add(&top->ms_rt[m], ms_base, ms_size);
            if (mb_is_err(err)) {
                goto fail;
            }
            if (top->ms_sm_objs[m] != 0ULL) {
                err = zfs_replay_sm_object(spa, top->ms_sm_objs[m], (uint32_t)top->ashift, ms_base,
                                           ms_size, (uint32_t)top->top_id, false, &top->ms_rt[m],
                                           ctx);
                if (mb_is_err(err)) {
                    goto fail;
                }
            }
        }
        top->ms_loaded = true;
    }

    /* 4. Replay com.delphix:log_spacemap_zap in ascending TXG order if present! */
    uint64_t lsm_zap_obj = 0ULL;
    if (mb_is_ok(zfs_zap_lookup(spa, mos_dir, "com.delphix:log_spacemap_zap", 8U, 1U, &lsm_zap_obj,
                                nullptr, ctx)) &&
        lsm_zap_obj != 0ULL && mb_is_ok(zfs_objset_get_dnode(spa, &spa->mos, lsm_zap_obj, dn, ctx))) {
        typedef struct {
            uint64_t txg;
            uint64_t sm_obj;
        } lsm_ent_t;
        lsm_ent_t lsms[32] = {};
        size_t n_lsms = 0U;
        for (uint64_t idx = 0ULL; n_lsms < 32U; idx++) {
            char kbuf[32];
            uint64_t sm_obj = 0ULL;
            bool eof = false;
            if (mb_is_err(zfs_zap_iter_at(spa, dn, idx, kbuf, sizeof(kbuf), &sm_obj, &eof, ctx)) ||
                eof) {
                break;
            }
            lsms[n_lsms].txg = parse_u64_hex(kbuf);
            lsms[n_lsms].sm_obj = sm_obj;
            n_lsms++;
        }
        /* Insertion-sort ascending by TXG. */
        for (size_t i = 1U; i < n_lsms; i++) {
            lsm_ent_t key = lsms[i];
            size_t j = i;
            while (j > 0U && lsms[j - 1U].txg > key.txg) {
                lsms[j] = lsms[j - 1U];
                j--;
            }
            lsms[j] = key;
        }
        for (size_t i = 0U; i < n_lsms; i++) {
            for (uint32_t t = 0U; t < spa->n_tops; t++) {
                zfs_top_vdev_t *top = &spa->tops[t];
                uint64_t ms_size = 1ULL << top->metaslab_shift;
                for (uint32_t m = 0U; m < top->n_ms; m++) {
                    uint64_t ms_base = (uint64_t)m * ms_size;
                    err = zfs_replay_sm_object(spa, lsms[i].sm_obj, 9U, ms_base, ms_size,
                                               (uint32_t)top->top_id, true, &top->ms_rt[m], ctx);
                    if (mb_is_err(err)) {
                        goto fail;
                    }
                }
            }
        }
        if (n_lsms > 0U) {
            spa->has_log_spacemap = true;
            spa->active_log_sm_obj = lsms[n_lsms - 1U].sm_obj;
            spa->active_log_sm_txg = lsms[n_lsms - 1U].txg;
        }
    }

    /* 5. Allocate TXG work buffers. */
    spa->txg_allocs = (zfs_txg_ext_t *)mb_kmalloc(ZFS_TXG_MAX_EXTENTS * sizeof(zfs_txg_ext_t),
                                                  alignof(zfs_txg_ext_t));
    spa->txg_frees = (zfs_txg_ext_t *)mb_kmalloc(ZFS_TXG_MAX_EXTENTS * sizeof(zfs_txg_ext_t),
                                                 alignof(zfs_txg_ext_t));
    spa->deferred_frees = (zfs_txg_ext_t *)mb_kmalloc(ZFS_TXG_MAX_EXTENTS * sizeof(zfs_txg_ext_t),
                                                      alignof(zfs_txg_ext_t));
    spa->mos_dirty = (zfs_mos_dirty_dn_t *)mb_kmalloc(ZFS_MAX_MOS_DIRTY * sizeof(zfs_mos_dirty_dn_t),
                                                      alignof(zfs_mos_dirty_dn_t));
    spa->lz4_hash = (uint16_t *)mb_kmalloc(MB_ZFS_LZ4_HASH_ENTRIES * sizeof(uint16_t),
                                           alignof(uint16_t));
    if (spa->txg_allocs == nullptr || spa->txg_frees == nullptr || spa->deferred_frees == nullptr ||
        spa->mos_dirty == nullptr || spa->lz4_hash == nullptr) {
        err = MB_ENOMEM;
        goto fail;
    }

    spa->rw_capable = true;
    spa->synced_txg = spa->ub.txg;
    spa->open_txg = spa->ub.txg + 1ULL;
    spa->txg_state = MB_ZFS_TXG_OPEN;

    zfs_free_dn(mos_dir);
    zfs_free_dn(dn);
    return MB_OK;

fail:
    zfs_spa_free_rw(spa);
    zfs_free_dn(mos_dir);
    zfs_free_dn(dn);
    return err;
}

/* ---------------- Extent Allocation, Deferred Free & Multi-Leg Write ---------------- */

mb_errno_t zfs_alloc_extent(zfs_spa_t *MB_NONNULL spa, uint64_t len,
                            uint32_t *MB_NONNULL out_vdev, uint64_t *MB_NONNULL out_off,
                            uint32_t *MB_NONNULL out_asize) {
    if (spa->n_tops == 0U || len == 0ULL) {
        return MB_ENOSPC;
    }
    for (uint32_t t = 0U; t < spa->n_tops; t++) {
        zfs_top_vdev_t *top = &spa->tops[t];
        uint64_t align = 1ULL << top->ashift;
        uint64_t asize = (len + align - 1ULL) & ~(align - 1ULL);
        /* Pass 0: prefer metaslabs already registered in active log_spacemap (with sm_obj != 0). */
        for (int pass = 0; pass < 2; pass++) {
            for (uint32_t m = 0U; m < top->n_ms; m++) {
                /* Only allocate from metaslabs with an initialized per-metaslab space_map object
                 * (OpenZFS metaslab_weight() requires ms->ms_sm != NULL for any unflushed ms). */
                if (top->ms_sm_objs[m] == 0ULL) {
                    continue;
                }
                if (spa->has_log_spacemap && top->ms_unflushed_txgs_obj != 0ULL && pass == 0 &&
                    top->ms_unflushed_txgs[m] == 0ULL) {
                    continue;
                }
                uint64_t off = 0ULL;
                if (mb_is_ok(mb_zfs_rt_alloc(&top->ms_rt[m], asize, align, &off))) {
                    top->ms_dirty[m] = true;
                    if (spa->has_log_spacemap && top->ms_unflushed_txgs_obj != 0ULL &&
                        top->ms_unflushed_txgs[m] == 0ULL && spa->active_log_sm_txg != 0ULL) {
                        top->ms_unflushed_txgs[m] = spa->active_log_sm_txg;
                        top->ms_unflushed_dirty = true;
                    }
                    if (spa->n_txg_allocs < ZFS_TXG_MAX_EXTENTS) {
                        spa->txg_allocs[spa->n_txg_allocs++] = (zfs_txg_ext_t){
                            .vdev_id = (uint32_t)top->top_id,
                            .offset = off,
                            .len = asize,
                            .free_txg = 0ULL,
                        };
                    }
                    *out_vdev = (uint32_t)top->top_id;
                    *out_off = off;
                    *out_asize = (uint32_t)asize;
                    return MB_OK;
                }
            }
        }
    }
    return MB_ENOSPC;
}

void zfs_record_free_bp(zfs_spa_t *MB_NONNULL spa, const mb_zfs_blkptr_t *MB_NONNULL bp,
                        uint64_t txg) {
    if (bp->is_hole || bp->embedded) {
        return;
    }
    for (size_t d = 0U; d < 3U; d++) {
        if (!bp->dva[d].valid || bp->dva[d].asize == 0U || bp->dva[d].gang) {
            continue;
        }
        if (spa->n_txg_frees < ZFS_TXG_MAX_EXTENTS) {
            spa->txg_frees[spa->n_txg_frees++] = (zfs_txg_ext_t){
                .vdev_id = bp->dva[d].vdev,
                .offset = bp->dva[d].offset,
                .len = bp->dva[d].asize,
                .free_txg = txg,
            };
        }
        if (spa->n_deferred_frees < ZFS_TXG_MAX_EXTENTS) {
            spa->deferred_frees[spa->n_deferred_frees++] = (zfs_txg_ext_t){
                .vdev_id = bp->dva[d].vdev,
                .offset = bp->dva[d].offset,
                .len = bp->dva[d].asize,
                .free_txg = txg,
            };
        }
        for (uint32_t t = 0U; t < spa->n_tops; t++) {
            if (spa->tops[t].top_id == bp->dva[d].vdev) {
                uint32_t m = (uint32_t)(bp->dva[d].offset >> spa->tops[t].metaslab_shift);
                if (m < spa->tops[t].n_ms) {
                    spa->tops[t].ms_dirty[m] = true;
                }
                break;
            }
        }
    }
}

static uint64_t zfs_bp_asize(const mb_zfs_blkptr_t *MB_NONNULL bp) {
    if (bp->is_hole || bp->embedded) {
        return 0ULL;
    }
    uint64_t total = 0ULL;
    for (size_t i = 0U; i < 3U; i++) {
        if (bp->dva[i].valid) {
            total += bp->dva[i].asize;
        }
    }
    return total;
}

mb_errno_t zfs_write_top_vdev(zfs_spa_t *MB_NONNULL spa, uint32_t vdev_id, uint64_t dva_off,
                              const void *MB_NONNULL src, size_t len,
                              mb_sleepable_t *MB_NONNULL ctx) MB_REQUIRES(ctx) {
    zfs_top_vdev_t *top = nullptr;
    for (uint32_t t = 0U; t < spa->n_tops; t++) {
        if (spa->tops[t].top_id == vdev_id) {
            top = &spa->tops[t];
            break;
        }
    }
    if (top == nullptr || top->n_leaves == 0U) {
        return MB_ENXIO;
    }
    uint64_t phys_off = MB_ZFS_VDEV_LABEL_START_SIZE + dva_off;
    uint32_t ok_cnt = 0U;
    mb_errno_t last_err = MB_ENXIO;

    for (uint32_t l = 0U; l < top->n_leaves; l++) {
        zfs_leaf_t *leaf = &top->leaves[l];
        if (leaf->pp == nullptr || leaf->state != MB_ZFS_VDEV_HEALTHY) {
            continue;
        }
        mb_errno_t err = zfs_write_phys_aligned(leaf->pp, phys_off, src, len, ctx);
        if (mb_is_ok(err)) {
            ok_cnt++;
        } else {
            leaf->write_errors++;
            if (err.code == MB_ENXIO.code || leaf->pp->orphaned) {
                leaf->state = MB_ZFS_VDEV_REMOVED;
                spa->state = MB_ZFS_POOL_DEGRADED;
            } else {
                leaf->state = MB_ZFS_VDEV_FAULTED;
                spa->state = MB_ZFS_POOL_DEGRADED;
            }
            last_err = err;
        }
    }
    if (ok_cnt == 0U) {
        spa->state = MB_ZFS_POOL_FAULTED;
        return last_err;
    }
    return MB_OK;
}

mb_errno_t zfs_flush_all_leaves(zfs_spa_t *MB_NONNULL spa, mb_sleepable_t *MB_NONNULL ctx)
    MB_REQUIRES(ctx) {
    for (uint32_t t = 0U; t < spa->n_tops; t++) {
        zfs_top_vdev_t *top = &spa->tops[t];
        uint32_t ok_cnt = 0U;
        for (uint32_t l = 0U; l < top->n_leaves; l++) {
            zfs_leaf_t *leaf = &top->leaves[l];
            if (leaf->pp == nullptr || leaf->state != MB_ZFS_VDEV_HEALTHY) {
                continue;
            }
            mb_errno_t err = mb_geom_io(leaf->pp, MB_BIO_FLUSH, 0ULL, nullptr, 0U, ctx);
            if (mb_is_ok(err)) {
                ok_cnt++;
            } else {
                leaf->write_errors++;
                if (err.code == MB_ENXIO.code || leaf->pp->orphaned) {
                    leaf->state = MB_ZFS_VDEV_REMOVED;
                    spa->state = MB_ZFS_POOL_DEGRADED;
                } else {
                    leaf->state = MB_ZFS_VDEV_FAULTED;
                    spa->state = MB_ZFS_POOL_DEGRADED;
                }
            }
        }
        if (ok_cnt == 0U) {
            spa->state = MB_ZFS_POOL_FAULTED;
            return MB_EIO;
        }
    }
    return MB_OK;
}

/* Write a logical block via CoW (optional LZ4 compress, checksum, alloc or prealloc). */
mb_errno_t zfs_zio_write_cow(zfs_spa_t *MB_NONNULL spa, const void *MB_NONNULL logical_buf,
                             uint32_t lsize, uint8_t obj_type, uint8_t level, uint8_t comp_alg,
                             uint8_t cksum_alg, uint64_t txg, uint64_t fill, bool use_prealloc,
                             uint32_t pre_vdev, uint64_t pre_off, uint32_t pre_asize,
                             mb_zfs_blkptr_t *MB_NONNULL out_bp, mb_sleepable_t *MB_NONNULL ctx)
    MB_REQUIRES(ctx) MB_REQUIRES(!&g_zbc_lock) {
    if (lsize < 512U || (lsize & 511U) != 0U || lsize > MB_ZFS_MAX_BLOCK_SIZE) {
        return MB_EINVAL;
    }
    uint64_t ashift = (spa->n_tops > 0U) ? spa->tops[0].ashift : 12ULL;
    uint32_t align = (uint32_t)(1ULL << ashift);

    uint8_t actual_comp = MB_ZFS_COMP_OFF;
    uint32_t psize = lsize;
    const uint8_t *write_src = (const uint8_t *)logical_buf;
    uint8_t *tmp_buf = nullptr;
    size_t tmp_cap = 0U;

    /* Try LZ4 compression only if allowed and not using fixed-size prealloc. */
    if (!use_prealloc && comp_alg == MB_ZFS_COMP_LZ4 && spa->has_lz4 && spa->lz4_hash != nullptr &&
        lsize > align) {
        tmp_cap = lsize;
        tmp_buf = (uint8_t *)mb_kmalloc(tmp_cap, 64U);
        if (tmp_buf != nullptr) {
            size_t clen = 0U;
            if (mb_is_ok(mb_zfs_compress_lz4(
                    (mb_span_t){ .ptr = (const uint8_t *)logical_buf, .len = lsize },
                    (mb_mut_span_t){ .ptr = tmp_buf, .len = tmp_cap }, spa->lz4_hash, &clen))) {
                uint32_t aligned_c = (uint32_t)((clen + align - 1U) & ~(align - 1U));
                if (aligned_c < lsize) {
                    if (aligned_c > clen) {
                        memset(tmp_buf + clen, 0, aligned_c - clen);
                    }
                    actual_comp = MB_ZFS_COMP_LZ4;
                    psize = aligned_c;
                    write_src = tmp_buf;
                }
            }
        }
    }

    uint32_t vdev_id = pre_vdev;
    uint64_t off = pre_off;
    uint32_t asize = pre_asize;
    if (!use_prealloc) {
        mb_errno_t aerr = zfs_alloc_extent(spa, psize, &vdev_id, &off, &asize);
        if (mb_is_err(aerr)) {
            if (tmp_buf != nullptr) {
                mb_kfree(tmp_buf, tmp_cap, 64U);
            }
            return aerr;
        }
    }

    /* If physical allocation exceeds psize (e.g. 512B block on ashift=12), zero-pad disk write. */
    uint8_t *pad_buf = nullptr;
    const uint8_t *disk_src = write_src;
    size_t disk_len = psize;
    if (asize > psize) {
        pad_buf = (uint8_t *)mb_kmalloc(asize, 64U);
        if (pad_buf == nullptr) {
            if (tmp_buf != nullptr) {
                mb_kfree(tmp_buf, tmp_cap, 64U);
            }
            return MB_ENOMEM;
        }
        memcpy(pad_buf, write_src, psize);
        memset(pad_buf + psize, 0, asize - psize);
        disk_src = pad_buf;
        disk_len = asize;
    }

    mb_zfs_cksum_t cksum = {};
    mb_zfs_compute_cksum(cksum_alg, (mb_span_t){ .ptr = write_src, .len = psize },
                         spa->has_salt ? spa->salt : nullptr, &cksum);

    mb_errno_t werr = zfs_write_top_vdev(spa, vdev_id, off, disk_src, disk_len, ctx);
    if (mb_is_ok(werr) && (level > 0U || psize <= 16384U)) {
        zfs_zbc_insert(spa->pool_guid, vdev_id, off, write_src, psize);
    }

    if (pad_buf != nullptr) {
        mb_kfree(pad_buf, asize, 64U);
    }
    if (tmp_buf != nullptr) {
        mb_kfree(tmp_buf, tmp_cap, 64U);
    }
    if (mb_is_err(werr)) {
        return werr;
    }

    memset(out_bp, 0, sizeof(*out_bp));
    out_bp->dva[0] = (mb_zfs_dva_t){
        .vdev = vdev_id,
        .asize = asize,
        .offset = off,
        .gang = false,
        .valid = true,
    };
    out_bp->lsize = lsize;
    out_bp->psize = psize;
    out_bp->comp = actual_comp;
    out_bp->cksum_alg = cksum_alg;
    out_bp->obj_type = obj_type;
    out_bp->level = level;
    out_bp->birth = txg;
    out_bp->phys_birth = 0ULL;
    out_bp->fill = fill;
    out_bp->cksum = cksum;
    out_bp->byteorder_le = true;
    out_bp->is_hole = false;
    return MB_OK;
}

/* ---------------- Dnode Indirect Tree CoW Updater ---------------- */

static int64_t zfs_bp_uncomp_bytes(const mb_zfs_blkptr_t *MB_NONNULL bp) {
    if (bp->is_hole) {
        return 0;
    }
    if (bp->embedded) {
        return (bp->level == 0U && bp->obj_type == MB_ZFS_DMU_OT_PLAIN_FILE_CONTENTS)
                   ? (int64_t)bp->lsize
                   : 0;
    }
    if (bp->level == 0U && bp->obj_type == MB_ZFS_DMU_OT_PLAIN_FILE_CONTENTS) {
        return (int64_t)bp->lsize;
    }
    return (int64_t)bp->psize;
}

static void zfs_acct_add_block(zfs_acct_delta_t *MB_NULLABLE acct,
                               const mb_zfs_blkptr_t *MB_NONNULL bp) {
    if (acct == nullptr || bp->is_hole) {
        return;
    }
    int64_t l = zfs_bp_uncomp_bytes(bp);
    if (bp->embedded) {
        acct->delta_uncomp += l;
        acct->delta_dir_uncomp += l;
        return;
    }
    int64_t a = (int64_t)zfs_bp_asize(bp);
    int64_t p = (int64_t)bp->psize;
    acct->delta_ref += a;
    acct->delta_comp += p;
    acct->delta_uncomp += l;
    acct->delta_unique += a;
    acct->delta_dir_used += a;
    acct->delta_dir_comp += p;
    acct->delta_dir_uncomp += l;
}

static void zfs_acct_remove_block(zfs_spa_t *MB_NONNULL spa, zfs_acct_delta_t *MB_NULLABLE acct,
                                  const mb_zfs_blkptr_t *MB_NONNULL old_bp, uint64_t txg,
                                  uint64_t prev_snap_txg) {
    if (old_bp->is_hole) {
        return;
    }
    int64_t l = zfs_bp_uncomp_bytes(old_bp);
    bool owned_by_head = (old_bp->birth > prev_snap_txg);
    if (old_bp->embedded) {
        if (acct != nullptr) {
            acct->delta_uncomp -= l;
            if (owned_by_head) {
                acct->delta_dir_uncomp -= l;
            }
        }
        return;
    }
    int64_t a = (int64_t)zfs_bp_asize(old_bp);
    int64_t p = (int64_t)old_bp->psize;

    if (acct != nullptr) {
        acct->delta_ref -= a;
        acct->delta_comp -= p;
        acct->delta_uncomp -= l;
        if (owned_by_head) {
            acct->delta_unique -= a;
            acct->delta_dir_used -= a;
            acct->delta_dir_comp -= p;
            acct->delta_dir_uncomp -= l;
        }
    }
    if (owned_by_head) {
        zfs_record_free_bp(spa, old_bp, txg);
    }
}

static uint64_t zfs_ind_sum_fill(const uint8_t *MB_NONNULL ind_buf, uint32_t epb) {
    uint64_t total = 0ULL;
    for (uint32_t i = 0U; i < epb; i++) {
        mb_zfs_blkptr_t child = {};
        if (mb_is_ok(mb_zfs_parse_blkptr(
                (mb_span_t){ .ptr = ind_buf + (size_t)i * MB_ZFS_BLKPTR_SIZE,
                             .len = MB_ZFS_BLKPTR_SIZE },
                &child)) &&
            !child.is_hole) {
            total += child.fill;
        }
    }
    return total;
}

mb_errno_t zfs_dnode_set_bp(zfs_spa_t *MB_NONNULL spa, mb_zfs_dnode_t *MB_NONNULL dn,
                            uint64_t blkid, const mb_zfs_blkptr_t *MB_NONNULL new_bp, uint64_t txg,
                            uint64_t prev_snap_txg, zfs_acct_delta_t *MB_NULLABLE acct,
                            mb_sleepable_t *MB_NONNULL ctx) MB_REQUIRES(ctx)
    MB_REQUIRES(!&g_zbc_lock) {
    if (dn->nblkptr == 0U) {
        dn->nblkptr = 1U;
    }
    if (dn->nlevels == 0U) {
        dn->nlevels = 1U;
    }
    if (dn->indblkshift < 10U || dn->indblkshift > 17U) {
        dn->indblkshift = 17U;
    }
    uint32_t ind_bsz = 1U << dn->indblkshift;
    uint32_t shift = dn->indblkshift - 7U;
    uint32_t epb = 1U << shift;

    /* Grow nlevels if blkid exceeds current tree capacity. */
    for (;;) {
        uint64_t cap = dn->nblkptr;
        bool overflow = false;
        for (uint8_t l = 1U; l < dn->nlevels; l++) {
            if (cap > (UINT64_MAX >> shift)) {
                overflow = true;
                break;
            }
            cap <<= shift;
        }
        if (overflow || blkid < cap) {
            break;
        }
        if (dn->nlevels >= 6U) {
            return MB_EFBIG;
        }
        uint8_t *ind = (uint8_t *)mb_kmalloc(ind_bsz, 64U);
        if (ind == nullptr) {
            return MB_ENOMEM;
        }
        memset(ind, 0, ind_bsz);
        uint64_t sum_fill = 0ULL;
        for (uint8_t k = 0U; k < dn->nblkptr; k++) {
            mb_zfs_encode_blkptr(&dn->blkptr[k], ind + (size_t)k * MB_ZFS_BLKPTR_SIZE);
            if (!dn->blkptr[k].is_hole) {
                sum_fill += dn->blkptr[k].fill;
            }
        }
        mb_zfs_blkptr_t ind_bp = {};
        mb_errno_t err = zfs_zio_write_cow(spa, ind, ind_bsz, dn->type, dn->nlevels,
                                           MB_ZFS_COMP_OFF, MB_ZFS_CKSUM_FLETCHER_4, txg, sum_fill,
                                           false, 0U, 0ULL, 0U, &ind_bp, ctx);
        mb_kfree(ind, ind_bsz, 64U);
        if (mb_is_err(err)) {
            return err;
        }
        dn->used += zfs_bp_asize(&ind_bp);
        zfs_acct_add_block(acct, &ind_bp);
        memset(&dn->blkptr[0], 0, sizeof(dn->blkptr));
        for (uint8_t k = 0U; k < 3U; k++) {
            dn->blkptr[k].is_hole = true;
        }
        dn->blkptr[0] = ind_bp;
        dn->nlevels++;
    }

    if (dn->nlevels == 1U) {
        mb_zfs_blkptr_t old_bp = dn->blkptr[blkid];
        uint64_t old_a = zfs_bp_asize(&old_bp);
        uint64_t new_a = zfs_bp_asize(new_bp);
        zfs_acct_remove_block(spa, acct, &old_bp, txg, prev_snap_txg);
        zfs_acct_add_block(acct, new_bp);
        if (dn->used >= old_a) {
            dn->used -= old_a;
        } else {
            dn->used = 0ULL;
        }
        dn->used += new_a;
        dn->blkptr[blkid] = *new_bp;
        if (!new_bp->is_hole && blkid > dn->maxblkid) {
            dn->maxblkid = blkid;
        }
        return MB_OK;
    }

    /* Multi-level indirect walk (max 6 levels). */
    uint64_t indices[8] = {};
    uint64_t cur_id = blkid;
    for (uint8_t l = 0U; l < dn->nlevels - 1U; l++) {
        indices[l] = cur_id & (epb - 1U);
        cur_id >>= shift;
    }
    if (cur_id >= dn->nblkptr) {
        return MB_EFBIG;
    }

    uint8_t *ind_bufs[6] = {};
    mb_zfs_blkptr_t *old_inds =
        (mb_zfs_blkptr_t *)mb_kmalloc(6U * sizeof(mb_zfs_blkptr_t), alignof(mb_zfs_blkptr_t));
    if (old_inds == nullptr) {
        return MB_ENOMEM;
    }
    memset(old_inds, 0, 6U * sizeof(mb_zfs_blkptr_t));
    uint8_t n_ind = (uint8_t)(dn->nlevels - 1U);

    mb_zfs_blkptr_t cur_bp = dn->blkptr[cur_id];
    for (int l = (int)n_ind - 1; l >= 0; l--) {
        ind_bufs[l] = (uint8_t *)mb_kmalloc(ind_bsz, 64U);
        if (ind_bufs[l] == nullptr) {
            for (int j = l + 1; j < (int)n_ind; j++) {
                mb_kfree(ind_bufs[j], ind_bsz, 64U);
            }
            mb_kfree(old_inds, 6U * sizeof(mb_zfs_blkptr_t), alignof(mb_zfs_blkptr_t));
            return MB_ENOMEM;
        }
        old_inds[l] = cur_bp;
        if (cur_bp.is_hole) {
            memset(ind_bufs[l], 0, ind_bsz);
            memset(&cur_bp, 0, sizeof(cur_bp));
            cur_bp.is_hole = true;
        } else {
            mb_errno_t rerr = zfs_zio_read(spa, &cur_bp, ind_bufs[l], ind_bsz, ctx);
            if (mb_is_err(rerr)) {
                for (int j = l; j < (int)n_ind; j++) {
                    mb_kfree(ind_bufs[j], ind_bsz, 64U);
                }
                mb_kfree(old_inds, 6U * sizeof(mb_zfs_blkptr_t), alignof(mb_zfs_blkptr_t));
                return rerr;
            }
            (void)mb_zfs_parse_blkptr(
                (mb_span_t){ .ptr = ind_bufs[l] + indices[l] * MB_ZFS_BLKPTR_SIZE,
                             .len = MB_ZFS_BLKPTR_SIZE },
                &cur_bp);
        }
    }

    /* Replace leaf BP at level 0. */
    mb_zfs_blkptr_t old_leaf = cur_bp;
    uint64_t old_la = zfs_bp_asize(&old_leaf);
    uint64_t new_la = zfs_bp_asize(new_bp);
    zfs_acct_remove_block(spa, acct, &old_leaf, txg, prev_snap_txg);
    zfs_acct_add_block(acct, new_bp);
    if (dn->used >= old_la) {
        dn->used -= old_la;
    } else {
        dn->used = 0ULL;
    }
    dn->used += new_la;

    mb_zfs_blkptr_t child_bp = *new_bp;
    mb_errno_t err = MB_OK;
    for (uint8_t l = 0U; l < n_ind; l++) {
        mb_zfs_encode_blkptr(&child_bp, ind_bufs[l] + indices[l] * MB_ZFS_BLKPTR_SIZE);
        uint64_t fill = zfs_ind_sum_fill(ind_bufs[l], epb);
        mb_zfs_blkptr_t new_ind = {};
        if (fill == 0ULL) {
            memset(&new_ind, 0, sizeof(new_ind));
            new_ind.is_hole = true;
            new_ind.birth = spa->has_hole_birth ? txg : 0ULL;
        } else {
            err = zfs_zio_write_cow(spa, ind_bufs[l], ind_bsz, dn->type, (uint8_t)(l + 1U),
                                    MB_ZFS_COMP_OFF, MB_ZFS_CKSUM_FLETCHER_4, txg, fill, false, 0U,
                                    0ULL, 0U, &new_ind, ctx);
            if (mb_is_err(err)) {
                break;
            }
        }
        uint64_t old_ia = zfs_bp_asize(&old_inds[l]);
        uint64_t new_ia = zfs_bp_asize(&new_ind);
        zfs_acct_remove_block(spa, acct, &old_inds[l], txg, prev_snap_txg);
        zfs_acct_add_block(acct, &new_ind);
        if (dn->used >= old_ia) {
            dn->used -= old_ia;
        } else {
            dn->used = 0ULL;
        }
        dn->used += new_ia;
        child_bp = new_ind;
    }

    for (uint8_t l = 0U; l < n_ind; l++) {
        mb_kfree(ind_bufs[l], ind_bsz, 64U);
    }
    mb_kfree(old_inds, 6U * sizeof(mb_zfs_blkptr_t), alignof(mb_zfs_blkptr_t));
    if (mb_is_err(err)) {
        return err;
    }
    dn->blkptr[cur_id] = child_bp;
    if (!new_bp->is_hole && blkid > dn->maxblkid) {
        dn->maxblkid = blkid;
    }
    return MB_OK;
}

static uint64_t zfs_meta_dnode_total_fill(const mb_zfs_dnode_t *MB_NONNULL mdn) {
    uint64_t total = 0ULL;
    for (uint8_t i = 0U; i < mdn->nblkptr && i < 3U; i++) {
        if (!mdn->blkptr[i].is_hole) {
            total += mdn->blkptr[i].fill;
        }
    }
    return total;
}

/* Free every L0 & indirect block owned by a dnode (respecting prev_snap_txg). */
static void zfs_dnode_free_all_blocks(zfs_spa_t *MB_NONNULL spa, mb_zfs_dnode_t *MB_NONNULL dn,
                                      uint64_t txg, uint64_t prev_snap_txg,
                                      zfs_acct_delta_t *MB_NULLABLE acct,
                                      mb_sleepable_t *MB_NONNULL ctx) MB_REQUIRES(ctx) {
    uint32_t ind_bsz = (dn->indblkshift >= 10U && dn->indblkshift <= 17U) ? (1U << dn->indblkshift)
                                                                          : 16384U;
    uint32_t epb = ind_bsz / MB_ZFS_BLKPTR_SIZE;

    /* Simple iterative stack walk for up to 3 levels of indirects (covers multi-GiB files). */
    for (uint8_t i = 0U; i < dn->nblkptr && i < 3U; i++) {
        mb_zfs_blkptr_t bp = dn->blkptr[i];
        if (bp.is_hole) {
            continue;
        }
        if (bp.level == 0U) {
            zfs_acct_remove_block(spa, acct, &bp, txg, prev_snap_txg);
        } else if (bp.level == 1U) {
            uint8_t *ib = (uint8_t *)mb_kmalloc(ind_bsz, 64U);
            if (ib != nullptr && mb_is_ok(zfs_zio_read(spa, &bp, ib, ind_bsz, ctx))) {
                for (uint32_t k = 0U; k < epb; k++) {
                    mb_zfs_blkptr_t cb = {};
                    if (mb_is_ok(mb_zfs_parse_blkptr(
                            (mb_span_t){ .ptr = ib + (size_t)k * MB_ZFS_BLKPTR_SIZE,
                                         .len = MB_ZFS_BLKPTR_SIZE },
                            &cb)) &&
                        !cb.is_hole) {
                        zfs_acct_remove_block(spa, acct, &cb, txg, prev_snap_txg);
                    }
                }
            }
            if (ib != nullptr) {
                mb_kfree(ib, ind_bsz, 64U);
            }
            zfs_acct_remove_block(spa, acct, &bp, txg, prev_snap_txg);
        } else {
            /* Level >= 2: free children recursively via heap buffer. */
            uint8_t *ib2 = (uint8_t *)mb_kmalloc(ind_bsz, 64U);
            if (ib2 != nullptr && mb_is_ok(zfs_zio_read(spa, &bp, ib2, ind_bsz, ctx))) {
                for (uint32_t k2 = 0U; k2 < epb; k2++) {
                    mb_zfs_blkptr_t cb1 = {};
                    if (mb_is_err(mb_zfs_parse_blkptr(
                            (mb_span_t){ .ptr = ib2 + (size_t)k2 * MB_ZFS_BLKPTR_SIZE,
                                         .len = MB_ZFS_BLKPTR_SIZE },
                            &cb1)) ||
                        cb1.is_hole) {
                        continue;
                    }
                    if (cb1.level >= 1U) {
                        uint8_t *ib1 = (uint8_t *)mb_kmalloc(ind_bsz, 64U);
                        if (ib1 != nullptr &&
                            mb_is_ok(zfs_zio_read(spa, &cb1, ib1, ind_bsz, ctx))) {
                            for (uint32_t k1 = 0U; k1 < epb; k1++) {
                                mb_zfs_blkptr_t cb0 = {};
                                if (mb_is_ok(mb_zfs_parse_blkptr(
                                        (mb_span_t){ .ptr = ib1 + (size_t)k1 * MB_ZFS_BLKPTR_SIZE,
                                                     .len = MB_ZFS_BLKPTR_SIZE },
                                        &cb0)) &&
                                    !cb0.is_hole) {
                                    zfs_acct_remove_block(spa, acct, &cb0, txg, prev_snap_txg);
                                }
                            }
                        }
                        if (ib1 != nullptr) {
                            mb_kfree(ib1, ind_bsz, 64U);
                        }
                    }
                    zfs_acct_remove_block(spa, acct, &cb1, txg, prev_snap_txg);
                }
            }
            if (ib2 != nullptr) {
                mb_kfree(ib2, ind_bsz, 64U);
            }
            zfs_acct_remove_block(spa, acct, &bp, txg, prev_snap_txg);
        }
        memset(&dn->blkptr[i], 0, sizeof(dn->blkptr[i]));
        dn->blkptr[i].is_hole = true;
    }
    if (dn->has_spill && !dn->spill_bp.is_hole) {
        zfs_acct_remove_block(spa, acct, &dn->spill_bp, txg, prev_snap_txg);
        memset(&dn->spill_bp, 0, sizeof(dn->spill_bp));
        dn->spill_bp.is_hole = true;
        dn->has_spill = false;
    }
    dn->used = 0ULL;
    dn->maxblkid = 0ULL;
}

mb_errno_t zfs_objset_write_dnode(zfs_spa_t *MB_NONNULL spa, mb_zfs_objset_t *MB_NONNULL os,
                                  uint64_t objnum, const mb_zfs_dnode_t *MB_NONNULL dn,
                                  uint64_t txg, uint64_t prev_snap_txg,
                                  zfs_acct_delta_t *MB_NULLABLE acct,
                                  mb_sleepable_t *MB_NONNULL ctx) MB_REQUIRES(ctx)
    MB_REQUIRES(!&g_zbc_lock) {
    uint32_t bsz = (uint32_t)os->meta_dnode.datablkszsec << 9;
    if (bsz < 512U || bsz > 65536U) {
        bsz = 16384U;
    }
    uint64_t epb = bsz / MB_ZFS_DNODE_SIZE;
    uint64_t blkid = objnum / epb;
    uint64_t slot = objnum % epb;

    uint8_t *blk = (uint8_t *)mb_kmalloc(bsz, 64U);
    if (blk == nullptr) {
        return MB_ENOMEM;
    }
    if (mb_is_err(zfs_dnode_read_block(spa, &os->meta_dnode, blkid, blk, bsz, ctx))) {
        memset(blk, 0, bsz);
    }

    if (dn->type == MB_ZFS_DMU_OT_NONE) {
        memset(blk + slot * MB_ZFS_DNODE_SIZE, 0, MB_ZFS_DNODE_SIZE);
    } else {
        mb_zfs_encode_dnode(dn, blk + slot * MB_ZFS_DNODE_SIZE);
    }

    uint64_t fill = 0ULL;
    for (uint64_t i = 0ULL; i < epb; i++) {
        if (blk[i * MB_ZFS_DNODE_SIZE] != MB_ZFS_DMU_OT_NONE) {
            fill++;
        }
    }

    mb_zfs_blkptr_t new_bp = {};
    mb_errno_t err = MB_OK;
    if (fill == 0ULL) {
        new_bp.is_hole = true;
        new_bp.birth = spa->has_hole_birth ? txg : 0ULL;
    } else {
        err = zfs_zio_write_cow(spa, blk, bsz, MB_ZFS_DMU_OT_DNODE, 0U, MB_ZFS_COMP_OFF,
                                MB_ZFS_CKSUM_FLETCHER_4, txg, fill, false, 0U, 0ULL, 0U, &new_bp,
                                ctx);
    }
    mb_kfree(blk, bsz, 64U);
    if (mb_is_err(err)) {
        return err;
    }
    return zfs_dnode_set_bp(spa, &os->meta_dnode, blkid, &new_bp, txg, prev_snap_txg, acct, ctx);
}

/* ---------------- Dirty Directory ZAP In-Memory Operations ---------------- */

mb_errno_t zfs_node_load_zap_dirty(zfs_node_t *MB_NONNULL zn, mb_sleepable_t *MB_NONNULL ctx)
    MB_REQUIRES(ctx) {
    if (zn->zap_blk0 != nullptr) {
        return MB_OK;
    }
    uint32_t bsz = (uint32_t)zn->dnode.datablkszsec << 9;
    if (bsz < 512U || bsz > 65536U) {
        bsz = 512U;
    }
    uint8_t *blk0 = (uint8_t *)mb_kmalloc(bsz, 64U);
    if (blk0 == nullptr) {
        return MB_ENOMEM;
    }
    mb_errno_t err = zfs_dnode_read_block(zn->ds->spa, &zn->dnode, 0ULL, blk0, bsz, ctx);
    if (mb_is_err(err)) {
        mb_zfs_mzap_init((mb_mut_span_t){ .ptr = blk0, .len = bsz }, 0x2f52ab2abULL);
    }

    uint64_t bt = rd64le(blk0);
    if (bt == MB_ZFS_ZBT_MICRO) {
        /* Grow MicroZAP block up to 4 KiB (63 entries) or keep existing size if larger. */
        size_t target_bsz = (bsz < 4096U) ? 4096U : bsz;
        if (target_bsz > bsz) {
            uint8_t *bigger = (uint8_t *)mb_kmalloc(target_bsz, 64U);
            if (bigger != nullptr) {
                memset(bigger, 0, target_bsz);
                memcpy(bigger, blk0, bsz);
                mb_kfree(blk0, bsz, 64U);
                blk0 = bigger;
                bsz = (uint32_t)target_bsz;
            }
        }
        zn->zap_is_fat = false;
        zn->zap_bsz = bsz;
        zn->zap_blk0 = blk0;
        zn->zap_nleaves = 0U;
        return MB_OK;
    }

    if (bt == MB_ZFS_ZBT_HEADER) {
        mb_zfs_fzap_hdr_t hdr = {};
        err = mb_zfs_fzap_parse_hdr((mb_span_t){ .ptr = blk0, .len = bsz }, &hdr);
        if (mb_is_err(err)) {
            mb_kfree(blk0, bsz, 64U);
            return err;
        }
        zn->zap_is_fat = true;
        zn->zap_bsz = bsz;
        zn->zap_blk0 = blk0;
        zn->zap_nleaves = 0U;
        uint32_t nleaf = (uint32_t)hdr.num_leafs;
        if (nleaf == 0U) {
            nleaf = 1U;
        }
        if (nleaf > ZFS_MAX_FZAP_LEAVES) {
            nleaf = ZFS_MAX_FZAP_LEAVES;
        }
        for (uint32_t l = 0U; l < nleaf; l++) {
            uint8_t *lb = (uint8_t *)mb_kmalloc(bsz, 64U);
            if (lb == nullptr) {
                return MB_ENOMEM;
            }
            if (mb_is_err(zfs_dnode_read_block(zn->ds->spa, &zn->dnode, 1ULL + l, lb, bsz, ctx))) {
                mb_zfs_fzap_init_leaf((mb_mut_span_t){ .ptr = lb, .len = bsz }, 0ULL, 0U);
            }
            zn->zap_leaves[l] = lb;
            zn->zap_nleaves++;
        }
        return MB_OK;
    }

    mb_zfs_mzap_init((mb_mut_span_t){ .ptr = blk0, .len = bsz }, 0x2f52ab2abULL);
    zn->zap_is_fat = false;
    zn->zap_bsz = bsz;
    zn->zap_blk0 = blk0;
    zn->zap_nleaves = 0U;
    return MB_OK;
}

static uint32_t fzap_mem_leaf_for_hash(const zfs_node_t *MB_NONNULL zn, uint64_t hash) {
    if (zn->zap_blk0 == nullptr || zn->zap_nleaves == 0U) {
        return 0U;
    }
    mb_zfs_fzap_hdr_t hdr = {};
    if (mb_is_err(mb_zfs_fzap_parse_hdr((mb_span_t){ .ptr = zn->zap_blk0, .len = zn->zap_bsz },
                                        &hdr))) {
        return 0U;
    }
    if (hdr.ptrtbl_shift == 0ULL) {
        return 0U;
    }
    uint64_t idx = hash >> (64ULL - hdr.ptrtbl_shift);
    size_t half = zn->zap_bsz / 2U;
    if (idx * 8ULL + 8ULL > half) {
        return 0U;
    }
    uint64_t leaf_blk = rd64le(zn->zap_blk0 + half + (size_t)idx * 8U);
    if (leaf_blk >= 1ULL && leaf_blk - 1ULL < zn->zap_nleaves) {
        return (uint32_t)(leaf_blk - 1ULL);
    }
    return 0U;
}

static mb_errno_t zfs_dir_upgrade_to_fzap(zfs_node_t *MB_NONNULL zn) {
    constexpr size_t FZAP_BSZ = 16384U;
    uint8_t *hdr = (uint8_t *)mb_kmalloc(FZAP_BSZ, 64U);
    uint8_t *leaf0 = (uint8_t *)mb_kmalloc(FZAP_BSZ, 64U);
    if (hdr == nullptr || leaf0 == nullptr) {
        if (hdr != nullptr) {
            mb_kfree(hdr, FZAP_BSZ, 64U);
        }
        if (leaf0 != nullptr) {
            mb_kfree(leaf0, FZAP_BSZ, 64U);
        }
        return MB_ENOMEM;
    }
    mb_errno_t err =
        mb_zfs_mzap_to_fzap((mb_span_t){ .ptr = zn->zap_blk0, .len = zn->zap_bsz },
                            (mb_mut_span_t){ .ptr = hdr, .len = FZAP_BSZ },
                            (mb_mut_span_t){ .ptr = leaf0, .len = FZAP_BSZ });
    if (mb_is_err(err)) {
        mb_kfree(hdr, FZAP_BSZ, 64U);
        mb_kfree(leaf0, FZAP_BSZ, 64U);
        return err;
    }
    mb_kfree(zn->zap_blk0, zn->zap_bsz, 64U);
    zn->zap_blk0 = hdr;
    zn->zap_bsz = FZAP_BSZ;
    zn->zap_is_fat = true;
    zn->zap_leaves[0] = leaf0;
    zn->zap_nleaves = 1U;
    return MB_OK;
}

static mb_errno_t zfs_dir_fzap_split_leaf(zfs_node_t *MB_NONNULL zn, uint32_t leaf_idx) {
    if (zn->zap_nleaves >= ZFS_MAX_FZAP_LEAVES || leaf_idx >= zn->zap_nleaves ||
        zn->zap_blk0 == nullptr) {
        return MB_ENOSPC;
    }
    uint8_t *dst = (uint8_t *)mb_kmalloc(zn->zap_bsz, 64U);
    if (dst == nullptr) {
        return MB_ENOMEM;
    }
    mb_errno_t err = mb_zfs_fzap_leaf_split(
        (mb_mut_span_t){ .ptr = zn->zap_leaves[leaf_idx], .len = zn->zap_bsz },
        (mb_mut_span_t){ .ptr = dst, .len = zn->zap_bsz });
    if (mb_is_err(err)) {
        mb_kfree(dst, zn->zap_bsz, 64U);
        return err;
    }
    uint32_t new_idx = zn->zap_nleaves++;
    zn->zap_leaves[new_idx] = dst;

    /* Update embedded pointer table in blk0. */
    mb_zfs_fzap_hdr_t hdr = {};
    (void)mb_zfs_fzap_parse_hdr((mb_span_t){ .ptr = zn->zap_blk0, .len = zn->zap_bsz }, &hdr);
    uint64_t new_plen = rd16le(dst + 32U);
    size_t half = zn->zap_bsz / 2U;
    uint64_t shift = hdr.ptrtbl_shift;
    if (new_plen > shift) {
        /* Double the embedded pointer table in place. */
        size_t old_cnt = (size_t)1U << shift;
        size_t new_cnt = old_cnt * 2U;
        if (new_cnt * 8U > half) {
            return MB_ENOSPC;
        }
        for (size_t i = old_cnt; i > 0U; i--) {
            uint64_t v = rd64le(zn->zap_blk0 + half + (i - 1U) * 8U);
            wr64le(zn->zap_blk0 + half + ((i - 1U) * 2U) * 8U, v);
            wr64le(zn->zap_blk0 + half + ((i - 1U) * 2U + 1U) * 8U, v);
        }
        shift++;
        wr64le(zn->zap_blk0 + 32U, shift);
    }
    /* Point the upper half of old leaf's prefix slots to new_idx + 1. */
    uint64_t dst_prefix = rd64le(dst + 16U);
    uint64_t total_slots = 1ULL << shift;
    uint64_t span = 1ULL << (shift - new_plen);
    uint64_t start_slot = dst_prefix * span;
    for (uint64_t s = 0ULL; s < span && start_slot + s < total_slots; s++) {
        wr64le(zn->zap_blk0 + half + (size_t)(start_slot + s) * 8U, (uint64_t)(new_idx + 1U));
    }
    wr64le(zn->zap_blk0 + 56U, (uint64_t)(1U + zn->zap_nleaves));
    wr64le(zn->zap_blk0 + 64U, (uint64_t)zn->zap_nleaves);
    return MB_OK;
}

mb_errno_t zfs_dir_zap_set(zfs_node_t *MB_NONNULL dir_zn, const char *MB_NONNULL name, uint64_t val,
                           mb_sleepable_t *MB_NONNULL ctx) MB_REQUIRES(ctx) {
    mb_errno_t err = zfs_node_load_zap_dirty(dir_zn, ctx);
    if (mb_is_err(err)) {
        return err;
    }
    if (!dir_zn->zap_is_fat) {
        err = mb_zfs_mzap_set((mb_mut_span_t){ .ptr = dir_zn->zap_blk0, .len = dir_zn->zap_bsz },
                              name, val);
        if (mb_is_ok(err)) {
            dir_zn->zap_dirty = true;
            dir_zn->dirty = true;
            return MB_OK;
        }
        if (err.code != MB_ENOSPC.code) {
            return err;
        }
        /* Seamlessly upgrade MicroZAP -> FatZAP! */
        err = zfs_dir_upgrade_to_fzap(dir_zn);
        if (mb_is_err(err)) {
            return err;
        }
    }

    uint64_t salt = rd64le(dir_zn->zap_blk0 + 80U);
    uint64_t h = mb_zfs_zap_hash(salt, name);
    for (int tries = 0; tries < 4; tries++) {
        uint32_t li = fzap_mem_leaf_for_hash(dir_zn, h);
        uint16_t before = rd16le(dir_zn->zap_leaves[li] + 30U);
        err = mb_zfs_fzap_leaf_insert(
            (mb_mut_span_t){ .ptr = dir_zn->zap_leaves[li], .len = dir_zn->zap_bsz }, h, name, val);
        if (mb_is_ok(err)) {
            uint16_t after = rd16le(dir_zn->zap_leaves[li] + 30U);
            if (after > before) {
                wr64le(dir_zn->zap_blk0 + 72U, rd64le(dir_zn->zap_blk0 + 72U) + 1ULL);
            }
            dir_zn->zap_dirty = true;
            dir_zn->dirty = true;
            return MB_OK;
        }
        if (err.code != MB_ENOSPC.code) {
            return err;
        }
        err = zfs_dir_fzap_split_leaf(dir_zn, li);
        if (mb_is_err(err)) {
            return err;
        }
    }
    return MB_ENOSPC;
}

mb_errno_t zfs_dir_zap_remove(zfs_node_t *MB_NONNULL dir_zn, const char *MB_NONNULL name,
                              mb_sleepable_t *MB_NONNULL ctx) MB_REQUIRES(ctx) {
    mb_errno_t err = zfs_node_load_zap_dirty(dir_zn, ctx);
    if (mb_is_err(err)) {
        return err;
    }
    if (!dir_zn->zap_is_fat) {
        err = mb_zfs_mzap_remove((mb_mut_span_t){ .ptr = dir_zn->zap_blk0, .len = dir_zn->zap_bsz },
                                 name);
        if (mb_is_ok(err)) {
            dir_zn->zap_dirty = true;
            dir_zn->dirty = true;
        }
        return err;
    }
    uint64_t salt = rd64le(dir_zn->zap_blk0 + 80U);
    uint64_t h = mb_zfs_zap_hash(salt, name);
    uint32_t li = fzap_mem_leaf_for_hash(dir_zn, h);
    err = mb_zfs_fzap_leaf_remove(
        (mb_mut_span_t){ .ptr = dir_zn->zap_leaves[li], .len = dir_zn->zap_bsz }, h, name);
    if (mb_is_ok(err)) {
        uint64_t cur = rd64le(dir_zn->zap_blk0 + 72U);
        if (cur > 0ULL) {
            wr64le(dir_zn->zap_blk0 + 72U, cur - 1ULL);
        }
        dir_zn->zap_dirty = true;
        dir_zn->dirty = true;
    }
    return err;
}

mb_errno_t zfs_dir_zap_lookup_mem(const zfs_node_t *MB_NONNULL dir_zn, const char *MB_NONNULL name,
                                  uint64_t *MB_NONNULL out_val) {
    if (dir_zn->zap_blk0 == nullptr) {
        return MB_ENOENT;
    }
    if (!dir_zn->zap_is_fat) {
        return mb_zfs_mzap_lookup((mb_span_t){ .ptr = dir_zn->zap_blk0, .len = dir_zn->zap_bsz },
                                  name, out_val);
    }
    uint64_t salt = rd64le(dir_zn->zap_blk0 + 80U);
    uint64_t h = mb_zfs_zap_hash(salt, name);
    uint32_t li = fzap_mem_leaf_for_hash(dir_zn, h);
    return mb_zfs_fzap_leaf_lookup(
        (mb_span_t){ .ptr = dir_zn->zap_leaves[li], .len = dir_zn->zap_bsz }, h, name, 8U, 1U,
        out_val, nullptr);
}

mb_errno_t zfs_dir_zap_iter_mem(const zfs_node_t *MB_NONNULL dir_zn, uint64_t index,
                                char *MB_NONNULL out_name, size_t name_cap,
                                uint64_t *MB_NONNULL out_val, bool *MB_NONNULL out_eof) {
    *out_eof = true;
    if (dir_zn->zap_blk0 == nullptr) {
        return MB_OK;
    }
    if (!dir_zn->zap_is_fat) {
        return mb_zfs_mzap_iter((mb_span_t){ .ptr = dir_zn->zap_blk0, .len = dir_zn->zap_bsz },
                                index, out_name, name_cap, out_val, out_eof);
    }
    uint64_t rem = index;
    for (uint32_t l = 0U; l < dir_zn->zap_nleaves; l++) {
        uint16_t cnt = rd16le(dir_zn->zap_leaves[l] + 30U);
        if (rem < (uint64_t)cnt) {
            return mb_zfs_fzap_leaf_entry_at(
                (mb_span_t){ .ptr = dir_zn->zap_leaves[l], .len = dir_zn->zap_bsz }, (uint32_t)rem,
                out_name, name_cap, out_val, out_eof);
        }
        rem -= (uint64_t)cnt;
    }
    return MB_OK;
}

/* ---------------- ZPL & MOS Object Allocation ---------------- */

mb_errno_t zfs_alloc_zpl_obj(zfs_mount_t *MB_NONNULL zm, uint64_t *MB_NONNULL out_obj,
                             mb_sleepable_t *MB_NONNULL ctx) MB_REQUIRES(ctx) {
    zfs_ds_ctx_t *ds = &zm->main_ds;
    uint64_t start = (ds->next_obj_hint >= 40ULL) ? ds->next_obj_hint : 40ULL;
    mb_zfs_dnode_t *dn = zfs_alloc_dn();
    if (dn == nullptr) {
        return MB_ENOMEM;
    }
    for (uint64_t cand = start; cand < 65536ULL; cand++) {
        bool in_vcache = false;
        mb_spin_lock(&zm->vcache_lock);
        for (size_t i = 0U; i < ZFS_MAX_VNODES; i++) {
            if (zm->vcache[i] != nullptr && zm->vcache[i]->ds == ds &&
                zm->vcache[i]->objnum == cand) {
                in_vcache = true;
                break;
            }
        }
        mb_spin_unlock(&zm->vcache_lock);
        if (in_vcache) {
            continue;
        }
        if (mb_is_err(zfs_objset_get_dnode(ds->spa, &ds->objset, cand, dn, ctx)) ||
            dn->type == MB_ZFS_DMU_OT_NONE) {
            ds->next_obj_hint = cand + 1ULL;
            *out_obj = cand;
            zfs_free_dn(dn);
            return MB_OK;
        }
    }
    zfs_free_dn(dn);
    return MB_ENOSPC;
}

mb_errno_t zfs_alloc_mos_obj(zfs_spa_t *MB_NONNULL spa, uint64_t *MB_NONNULL out_obj,
                             mb_sleepable_t *MB_NONNULL ctx) MB_REQUIRES(ctx) {
    mb_zfs_dnode_t *dn = zfs_alloc_dn();
    if (dn == nullptr) {
        return MB_ENOMEM;
    }
    for (uint64_t cand = 300ULL; cand < 65536ULL; cand++) {
        bool pending = false;
        for (size_t i = 0U; i < spa->n_mos_dirty; i++) {
            if (spa->mos_dirty[i].objnum == cand) {
                pending = true;
                break;
            }
        }
        if (pending) {
            continue;
        }
        if (mb_is_err(zfs_objset_get_dnode(spa, &spa->mos, cand, dn, ctx)) ||
            dn->type == MB_ZFS_DMU_OT_NONE) {
            *out_obj = cand;
            zfs_free_dn(dn);
            return MB_OK;
        }
    }
    zfs_free_dn(dn);
    return MB_ENOSPC;
}

void zfs_queue_mos_dirty(zfs_spa_t *MB_NONNULL spa, uint64_t objnum,
                         const mb_zfs_dnode_t *MB_NONNULL dn) {
    for (size_t i = 0U; i < spa->n_mos_dirty; i++) {
        if (spa->mos_dirty[i].objnum == objnum) {
            spa->mos_dirty[i].dn = *dn;
            return;
        }
    }
    if (spa->n_mos_dirty < ZFS_MAX_MOS_DIRTY) {
        spa->mos_dirty[spa->n_mos_dirty].objnum = objnum;
        spa->mos_dirty[spa->n_mos_dirty].dn = *dn;
        spa->n_mos_dirty++;
    }
}

/* ---------------- Zero-Circularity Space Map + MOS + Uberblock Commit ---------------- */

typedef struct {
    uint32_t vdev;
    uint64_t off;
    uint32_t asize;
} zfs_prealloc_t;

static mb_errno_t zfs_append_sm_words(uint8_t *MB_NONNULL buf, size_t bsz, size_t *MB_NONNULL pos,
                                      uint64_t w) {
    if (*pos + 8U > bsz) {
        return MB_ENOSPC;
    }
    wr64le(buf + *pos, w);
    *pos += 8U;
    return MB_OK;
}

static void zfs_add_u64_clamped(uint64_t *MB_NONNULL dst, int64_t delta) {
    if (delta < 0 && (uint64_t)(-delta) > *dst) {
        *dst = 0ULL;
    } else {
        *dst = (uint64_t)((int64_t)*dst + delta);
    }
}

mb_errno_t zfs_adjust_dsl_dir_acct(zfs_spa_t *MB_NONNULL spa, uint64_t dir_obj, int64_t d_used,
                                   int64_t d_comp, int64_t d_uncomp, uint32_t brk_idx, uint64_t txg,
                                   mb_sleepable_t *MB_NONNULL ctx) MB_REQUIRES(ctx)
    MB_REQUIRES(!&g_zbc_lock) {
    if (dir_obj == 0ULL || (d_used == 0 && d_comp == 0 && d_uncomp == 0)) {
        return MB_OK;
    }
    mb_zfs_dnode_t *dn = zfs_alloc_dn();
    if (dn == nullptr) {
        return MB_ENOMEM;
    }
    mb_errno_t err = zfs_objset_get_dnode(spa, &spa->mos, dir_obj, dn, ctx);
    if (mb_is_ok(err) && dn->bonustype == MB_ZFS_DMU_OT_DSL_DIR && dn->bonuslen >= 144U) {
        mb_zfs_dsl_dir_t dd = {};
        if (mb_is_ok(mb_zfs_parse_dsl_dir((mb_span_t){ .ptr = dn->bonus, .len = dn->bonuslen },
                                          &dd))) {
            zfs_add_u64_clamped(&dd.used_bytes, d_used);
            zfs_add_u64_clamped(&dd.compressed_bytes, d_comp);
            zfs_add_u64_clamped(&dd.uncompressed_bytes, d_uncomp);
            if (dd.uncompressed_bytes < dd.compressed_bytes) {
                dd.uncompressed_bytes = dd.compressed_bytes;
            }
            mb_zfs_encode_dsl_dir(&dd, (mb_mut_span_t){ .ptr = dn->bonus, .len = dn->bonuslen });
            if (brk_idx < 5U) {
                uint64_t brk = rd64le(dn->bonus + 104U + (size_t)brk_idx * 8U);
                zfs_add_u64_clamped(&brk, d_used);
                wr64le(dn->bonus + 104U + (size_t)brk_idx * 8U, brk);
            }
            err = zfs_objset_write_dnode(spa, &spa->mos, dir_obj, dn, txg, 0ULL, nullptr, ctx);
        }
    }
    zfs_free_dn(dn);
    return err;
}

/*
 * Pass B: Pre-allocate exact CoW extents for the space map data block(s),
 * MOS meta_dnode block(s)/indirects, and MOS objset_phys_t, then serialize
 * 100% of TXG T's allocs & frees into the space map and write every block
 * to its pre-allocated extent. Zero circularity, exact zdb -c -b parity!
 */
mb_errno_t zfs_spa_commit_mos_and_ub(zfs_spa_t *MB_NONNULL spa, uint64_t txg,
                                     mb_sleepable_t *MB_NONNULL ctx) MB_REQUIRES(ctx)
    MB_REQUIRES(!&g_zbc_lock) {
    zfs_acct_delta_t mos_acct = {};

    /* Pass A: Write all pending non-spacemap MOS dnodes into spa->mos.meta_dnode. */
    for (size_t i = 0U; i < spa->n_mos_dirty; i++) {
        mb_errno_t err = zfs_objset_write_dnode(spa, &spa->mos, spa->mos_dirty[i].objnum,
                                                &spa->mos_dirty[i].dn, txg, 0ULL, &mos_acct, ctx);
        if (mb_is_err(err)) {
            return err;
        }
    }
    spa->n_mos_dirty = 0U;

    /* Pass A2: Flush any newly dirtied ms_unflushed_phys_txgs arrays into MOS before Pass B! */
    for (uint32_t t = 0U; t < spa->n_tops; t++) {
        zfs_top_vdev_t *top = &spa->tops[t];
        if (!top->ms_unflushed_dirty || top->ms_unflushed_txgs_obj == 0ULL) {
            continue;
        }
        mb_zfs_dnode_t *udn = zfs_alloc_dn();
        if (udn == nullptr) {
            return MB_ENOMEM;
        }
        mb_errno_t uerr = zfs_objset_get_dnode(spa, &spa->mos, top->ms_unflushed_txgs_obj, udn, ctx);
        if (mb_is_ok(uerr)) {
            uint32_t ubsz = (uint32_t)udn->datablkszsec << 9;
            if (ubsz < 512U || ubsz > 131072U) {
                ubsz = 512U;
            }
            uint8_t *ubuf = (uint8_t *)mb_kmalloc(ubsz, 64U);
            if (ubuf == nullptr) {
                uerr = MB_ENOMEM;
            } else {
                if (mb_is_err(zfs_dnode_read_block(spa, udn, 0ULL, ubuf, ubsz, ctx))) {
                    memset(ubuf, 0, ubsz);
                }
                for (uint32_t m = 0U; m < top->n_ms && (size_t)(m * 8U + 8U) <= ubsz; m++) {
                    wr64le(ubuf + (size_t)m * 8U, top->ms_unflushed_txgs[m]);
                }
                mb_zfs_blkptr_t ubp = {};
                uerr = zfs_zio_write_cow(spa, ubuf, ubsz, udn->type, 0U, MB_ZFS_COMP_LZ4,
                                         MB_ZFS_CKSUM_FLETCHER_4, txg, 1ULL, false, 0U, 0ULL, 0U,
                                         &ubp, ctx);
                mb_kfree(ubuf, ubsz, 64U);
                if (mb_is_ok(uerr)) {
                    uerr = zfs_dnode_set_bp(spa, udn, 0ULL, &ubp, txg, 0ULL, nullptr, ctx);
                }
                if (mb_is_ok(uerr)) {
                    uerr = zfs_objset_write_dnode(spa, &spa->mos, top->ms_unflushed_txgs_obj, udn,
                                                  txg, 0ULL, nullptr, ctx);
                }
            }
        }
        zfs_free_dn(udn);
        if (mb_is_err(uerr)) {
            return uerr;
        }
        top->ms_unflushed_dirty = false;
    }

    /* Pick the target space map object (log_spacemap if active, else metaslab 0's sm_obj). */
    uint64_t sm_obj = 0ULL;
    bool use_v2_log = spa->has_log_spacemap && spa->active_log_sm_obj != 0ULL;
    uint32_t target_top = 0U;
    uint32_t target_ms = 0U;

    if (use_v2_log) {
        sm_obj = spa->active_log_sm_obj;
    } else {
        /* For non-log-spacemap pools, flush all other dirty metaslabs first, leaving one last. */
        bool found_last = false;
        for (uint32_t t = 0U; t < spa->n_tops; t++) {
            for (uint32_t m = 0U; m < spa->tops[t].n_ms; m++) {
                if (spa->tops[t].ms_dirty[m] && spa->tops[t].ms_sm_objs[m] != 0ULL) {
                    sm_obj = spa->tops[t].ms_sm_objs[m];
                    target_top = t;
                    target_ms = m;
                    found_last = true;
                }
            }
        }
        if (!found_last) {
            /* Pick first initialized metaslab to receive MOS commit blocks. */
            for (uint32_t t = 0U; t < spa->n_tops && !found_last; t++) {
                for (uint32_t m = 0U; m < spa->tops[t].n_ms && !found_last; m++) {
                    if (spa->tops[t].ms_sm_objs[m] != 0ULL) {
                        sm_obj = spa->tops[t].ms_sm_objs[m];
                        target_top = t;
                        target_ms = m;
                        found_last = true;
                    }
                }
            }
        }
        if (!found_last) {
            return MB_EIO;
        }
    }

    mb_zfs_dnode_t *sm_dn = zfs_alloc_dn();
    if (sm_dn == nullptr) {
        return MB_ENOMEM;
    }
    mb_errno_t err = zfs_objset_get_dnode(spa, &spa->mos, sm_obj, sm_dn, ctx);
    if (mb_is_err(err)) {
        zfs_free_dn(sm_dn);
        return err;
    }
    /* Account for Pass B's upcoming sm_new_bp vs sm_old_leaf in $MOS & root_ds_dir BEFORE Pass B! */
    {
        uint32_t sm_bsz_est = (uint32_t)sm_dn->datablkszsec << 9;
        if (sm_bsz_est < 4096U || sm_bsz_est > 131072U) {
            sm_bsz_est = 131072U;
        }
        uint64_t old_a = 0ULL, old_p = 0ULL, old_l = 0ULL;
        if (sm_dn->nlevels == 1U && !sm_dn->blkptr[0].is_hole) {
            old_a = zfs_bp_asize(&sm_dn->blkptr[0]);
            old_p = sm_dn->blkptr[0].psize;
            old_l = sm_dn->blkptr[0].lsize;
        }
        if (old_p < sm_bsz_est) {
            mos_acct.delta_dir_used += (int64_t)sm_bsz_est - (int64_t)old_a;
            mos_acct.delta_dir_comp += (int64_t)sm_bsz_est - (int64_t)old_p;
            (void)old_l;
        }
        /* OpenZFS $MOS accounts metadata uncompressed bytes equal to compressed (psize). */
        mos_acct.delta_dir_uncomp = mos_acct.delta_dir_comp;
        if (mos_acct.delta_dir_used != 0 || mos_acct.delta_dir_comp != 0 ||
            mos_acct.delta_dir_uncomp != 0) {
            if (spa->mos_dir_obj != 0ULL) {
                (void)zfs_adjust_dsl_dir_acct(spa, spa->mos_dir_obj, mos_acct.delta_dir_used,
                                              mos_acct.delta_dir_comp, mos_acct.delta_dir_uncomp,
                                              0U, txg, ctx);
            }
            if (spa->root_ds_dir_obj != 0ULL) {
                (void)zfs_adjust_dsl_dir_acct(spa, spa->root_ds_dir_obj, mos_acct.delta_dir_used,
                                              mos_acct.delta_dir_comp, mos_acct.delta_dir_uncomp,
                                              2U, txg, ctx);
            }
        }
    }

    typedef struct {
        mb_zfs_sm_phys_t smp;
        uint8_t *MB_NULLABLE sm_ind_bufs[6];
        mb_zfs_blkptr_t sm_old_inds[6];
        mb_zfs_blkptr_t sm_old_leaf;
        uint8_t *MB_NULLABLE mos_ind_bufs[6];
        mb_zfs_blkptr_t mos_old_inds[6];
        mb_zfs_blkptr_t mos_old_leaf;
        mb_zfs_blkptr_t sm_new_bp;
        mb_zfs_blkptr_t mos_new_leaf;
        mb_zfs_blkptr_t new_rootbp;
        mb_zfs_uberblock_t new_ub;
    } pass_b_ws_t;

    pass_b_ws_t *ws = (pass_b_ws_t *)mb_kmalloc(sizeof(pass_b_ws_t), alignof(pass_b_ws_t));
    if (ws == nullptr) {
        zfs_free_dn(sm_dn);
        return MB_ENOMEM;
    }
    memset(ws, 0, sizeof(*ws));
    ws->sm_old_leaf.is_hole = true;
    ws->mos_old_leaf.is_hole = true;

    size_t sm_blen = sm_dn->bonuslen <= sizeof(sm_dn->bonus) ? sm_dn->bonuslen : sizeof(sm_dn->bonus);
    err = mb_zfs_parse_sm_phys((mb_span_t){ .ptr = sm_dn->bonus, .len = sm_blen }, &ws->smp);
    if (mb_is_err(err)) {
        mb_kfree(ws, sizeof(*ws), alignof(pass_b_ws_t));
        zfs_free_dn(sm_dn);
        return err;
    }
    uint32_t sm_bsz = (uint32_t)sm_dn->datablkszsec << 9;
    if (sm_bsz < 4096U || sm_bsz > 131072U) {
        sm_bsz = 131072U;
    }

    /* Check if appending TXG entries spills into next block of sm_dn. */
    size_t est_bytes = (spa->n_txg_allocs + spa->n_txg_frees + 32U) * 16U + 32U;
    uint64_t sm_blkid = ws->smp.objsize / sm_bsz;
    size_t sm_in_blk = (size_t)(ws->smp.objsize % sm_bsz);
    if (sm_in_blk + est_bytes > sm_bsz) {
        sm_blkid++;
        ws->smp.objsize = sm_blkid * sm_bsz;
        sm_in_blk = 0U;
    }

    uint8_t *sm_blk = (uint8_t *)mb_kmalloc(sm_bsz, 64U);
    if (sm_blk == nullptr) {
        mb_kfree(ws, sizeof(*ws), alignof(pass_b_ws_t));
        zfs_free_dn(sm_dn);
        return MB_ENOMEM;
    }
    if (sm_in_blk > 0U &&
        mb_is_ok(zfs_dnode_read_block(spa, sm_dn, sm_blkid, sm_blk, sm_bsz, ctx))) {
        /* Loaded existing tail block. */
    } else {
        memset(sm_blk, 0, sm_bsz);
    }

    /* Locate old block pointer for sm_dn[sm_blkid] and its indirects so we can pre-free them. */
    uint32_t sm_ind_bsz = (sm_dn->indblkshift >= 10U && sm_dn->indblkshift <= 17U)
                              ? (1U << sm_dn->indblkshift)
                              : 131072U;
    uint32_t sm_ind_shift = (sm_dn->indblkshift >= 10U) ? (sm_dn->indblkshift - 7U) : 10U;
    uint32_t sm_n_ind = (sm_dn->nlevels > 1U) ? (uint32_t)(sm_dn->nlevels - 1U) : 0U;
    uint64_t sm_indices[6] = {};
    uint64_t sm_root_idx = sm_blkid;
    for (uint32_t l = 0U; l < sm_n_ind; l++) {
        sm_indices[l] = sm_root_idx & ((1ULL << sm_ind_shift) - 1ULL);
        sm_root_idx >>= sm_ind_shift;
    }

    uint8_t *mos_blk = nullptr;
    uint32_t mos_bsz = (uint32_t)spa->mos.meta_dnode.datablkszsec << 9;
    if (mos_bsz < 512U || mos_bsz > 65536U) {
        mos_bsz = 16384U;
    }
    uint32_t mos_ind_bsz = (spa->mos.meta_dnode.indblkshift >= 10U &&
                            spa->mos.meta_dnode.indblkshift <= 17U)
                               ? (1U << spa->mos.meta_dnode.indblkshift)
                               : 16384U;
    uint32_t mos_ind_shift =
        (spa->mos.meta_dnode.indblkshift >= 10U) ? (spa->mos.meta_dnode.indblkshift - 7U) : 7U;
    uint32_t mos_n_ind =
        (spa->mos.meta_dnode.nlevels > 1U) ? (uint32_t)(spa->mos.meta_dnode.nlevels - 1U) : 0U;

    if (sm_n_ind == 0U) {
        if (sm_blkid < sm_dn->nblkptr) {
            ws->sm_old_leaf = sm_dn->blkptr[sm_blkid];
        }
    } else {
        mb_zfs_blkptr_t cur = sm_dn->blkptr[sm_root_idx];
        for (int l = (int)sm_n_ind - 1; l >= 0; l--) {
            ws->sm_ind_bufs[l] = (uint8_t *)mb_kmalloc(sm_ind_bsz, 64U);
            if (ws->sm_ind_bufs[l] == nullptr) {
                err = MB_ENOMEM;
                goto cleanup_pass_b;
            }
            ws->sm_old_inds[l] = cur;
            if (cur.is_hole) {
                memset(ws->sm_ind_bufs[l], 0, sm_ind_bsz);
                memset(&cur, 0, sizeof(cur));
                cur.is_hole = true;
            } else {
                err = zfs_zio_read(spa, &cur, ws->sm_ind_bufs[l], sm_ind_bsz, ctx);
                if (mb_is_err(err)) {
                    goto cleanup_pass_b;
                }
                (void)mb_zfs_parse_blkptr(
                    (mb_span_t){ .ptr = ws->sm_ind_bufs[l] + sm_indices[l] * MB_ZFS_BLKPTR_SIZE,
                                 .len = MB_ZFS_BLKPTR_SIZE },
                    &cur);
            }
        }
        ws->sm_old_leaf = cur;
    }

    uint64_t mos_epb = mos_bsz / MB_ZFS_DNODE_SIZE;
    uint64_t mos_blkid = sm_obj / mos_epb;
    uint64_t mos_slot = sm_obj % mos_epb;
    uint64_t mos_indices[6] = {};
    uint64_t mos_root_idx = mos_blkid;
    for (uint32_t l = 0U; l < mos_n_ind; l++) {
        mos_indices[l] = mos_root_idx & ((1ULL << mos_ind_shift) - 1ULL);
        mos_root_idx >>= mos_ind_shift;
    }

    mos_blk = (uint8_t *)mb_kmalloc(mos_bsz, 64U);
    if (mos_blk == nullptr) {
        err = MB_ENOMEM;
        goto cleanup_pass_b;
    }

    if (mos_n_ind == 0U) {
        ws->mos_old_leaf = spa->mos.meta_dnode.blkptr[mos_blkid];
    } else {
        mb_zfs_blkptr_t cur = spa->mos.meta_dnode.blkptr[mos_root_idx];
        for (int l = (int)mos_n_ind - 1; l >= 0; l--) {
            ws->mos_ind_bufs[l] = (uint8_t *)mb_kmalloc(mos_ind_bsz, 64U);
            if (ws->mos_ind_bufs[l] == nullptr) {
                err = MB_ENOMEM;
                goto cleanup_pass_b;
            }
            ws->mos_old_inds[l] = cur;
            if (cur.is_hole) {
                memset(ws->mos_ind_bufs[l], 0, mos_ind_bsz);
                memset(&cur, 0, sizeof(cur));
                cur.is_hole = true;
            } else {
                err = zfs_zio_read(spa, &cur, ws->mos_ind_bufs[l], mos_ind_bsz, ctx);
                if (mb_is_err(err)) {
                    goto cleanup_pass_b;
                }
                (void)mb_zfs_parse_blkptr(
                    (mb_span_t){ .ptr = ws->mos_ind_bufs[l] + mos_indices[l] * MB_ZFS_BLKPTR_SIZE,
                                 .len = MB_ZFS_BLKPTR_SIZE },
                    &cur);
            }
        }
        ws->mos_old_leaf = cur;
    }
    if (ws->mos_old_leaf.is_hole ||
        mb_is_err(zfs_zio_read(spa, &ws->mos_old_leaf, mos_blk, mos_bsz, ctx))) {
        memset(mos_blk, 0, mos_bsz);
    }

    /* PRE-ALLOCATE EVERY FINAL BLOCK AND RECORD EVERY FINAL OLD-BLOCK FREE NOW! */
    zfs_prealloc_t pre_sm_leaf = {};
    zfs_prealloc_t pre_sm_ind[6] = {};
    zfs_prealloc_t pre_mos_leaf = {};
    zfs_prealloc_t pre_mos_ind[6] = {};
    zfs_prealloc_t pre_mos_os = {};

    err = zfs_alloc_extent(spa, sm_bsz, &pre_sm_leaf.vdev, &pre_sm_leaf.off, &pre_sm_leaf.asize);
    if (mb_is_err(err)) {
        goto cleanup_pass_b;
    }
    zfs_record_free_bp(spa, &ws->sm_old_leaf, txg);

    for (uint32_t l = 0U; l < sm_n_ind; l++) {
        err = zfs_alloc_extent(spa, sm_ind_bsz, &pre_sm_ind[l].vdev, &pre_sm_ind[l].off,
                               &pre_sm_ind[l].asize);
        if (mb_is_err(err)) {
            goto cleanup_pass_b;
        }
        zfs_record_free_bp(spa, &ws->sm_old_inds[l], txg);
    }

    err = zfs_alloc_extent(spa, mos_bsz, &pre_mos_leaf.vdev, &pre_mos_leaf.off, &pre_mos_leaf.asize);
    if (mb_is_err(err)) {
        goto cleanup_pass_b;
    }
    zfs_record_free_bp(spa, &ws->mos_old_leaf, txg);

    for (uint32_t l = 0U; l < mos_n_ind; l++) {
        err = zfs_alloc_extent(spa, mos_ind_bsz, &pre_mos_ind[l].vdev, &pre_mos_ind[l].off,
                               &pre_mos_ind[l].asize);
        if (mb_is_err(err)) {
            goto cleanup_pass_b;
        }
        zfs_record_free_bp(spa, &ws->mos_old_inds[l], txg);
    }

    err = zfs_alloc_extent(spa, MB_ZFS_OBJSET_SIZE, &pre_mos_os.vdev, &pre_mos_os.off,
                           &pre_mos_os.asize);
    if (mb_is_err(err)) {
        goto cleanup_pass_b;
    }
    zfs_record_free_bp(spa, &spa->ub.rootbp, txg);

    /* SERIALIZE 100% OF TXG ALLOCS & FREES INTO sm_blk! */
    size_t pos = sm_in_blk;
    int64_t net_alloc = 0;

    if (use_v2_log) {
        uint64_t log_txg = (spa->active_log_sm_txg != 0ULL) ? spa->active_log_sm_txg : txg;
        if (spa->n_txg_allocs > 0U) {
            err =
                zfs_append_sm_words(sm_blk, sm_bsz, &pos, mb_zfs_sm_encode_debug(0U, 1U, log_txg));
            for (size_t i = 0U; mb_is_ok(err) && i < spa->n_txg_allocs; i++) {
                uint64_t w0 = 0ULL, w1 = 0ULL;
                mb_zfs_sm_encode_v2(spa->txg_allocs[i].vdev_id, spa->txg_allocs[i].offset >> 9,
                                    spa->txg_allocs[i].len >> 9, false, &w0, &w1);
                err = zfs_append_sm_words(sm_blk, sm_bsz, &pos, w0);
                if (mb_is_ok(err)) {
                    err = zfs_append_sm_words(sm_blk, sm_bsz, &pos, w1);
                }
                net_alloc += (int64_t)spa->txg_allocs[i].len;
            }
        }
        if (mb_is_ok(err) && spa->n_txg_frees > 0U) {
            err =
                zfs_append_sm_words(sm_blk, sm_bsz, &pos, mb_zfs_sm_encode_debug(1U, 1U, log_txg));
            for (size_t i = 0U; mb_is_ok(err) && i < spa->n_txg_frees; i++) {
                uint64_t w0 = 0ULL, w1 = 0ULL;
                mb_zfs_sm_encode_v2(spa->txg_frees[i].vdev_id, spa->txg_frees[i].offset >> 9,
                                    spa->txg_frees[i].len >> 9, true, &w0, &w1);
                err = zfs_append_sm_words(sm_blk, sm_bsz, &pos, w0);
                if (mb_is_ok(err)) {
                    err = zfs_append_sm_words(sm_blk, sm_bsz, &pos, w1);
                }
                net_alloc -= (int64_t)spa->txg_frees[i].len;
            }
        }
    } else {
        zfs_top_vdev_t *top = &spa->tops[target_top];
        uint32_t ash = (uint32_t)top->ashift;
        uint64_t ms_size = 1ULL << top->metaslab_shift;
        uint64_t ms_base = (uint64_t)target_ms * ms_size;
        if (spa->n_txg_allocs > 0U) {
            err = zfs_append_sm_words(sm_blk, sm_bsz, &pos, mb_zfs_sm_encode_debug(0U, 1U, txg));
            for (size_t i = 0U; mb_is_ok(err) && i < spa->n_txg_allocs; i++) {
                if (spa->txg_allocs[i].vdev_id != top->top_id ||
                    spa->txg_allocs[i].offset < ms_base ||
                    spa->txg_allocs[i].offset >= ms_base + ms_size) {
                    continue;
                }
                uint64_t w = mb_zfs_sm_encode_v1((spa->txg_allocs[i].offset - ms_base) >> ash,
                                                 spa->txg_allocs[i].len >> ash, false);
                err = zfs_append_sm_words(sm_blk, sm_bsz, &pos, w);
                net_alloc += (int64_t)spa->txg_allocs[i].len;
            }
        }
        if (mb_is_ok(err) && spa->n_txg_frees > 0U) {
            err = zfs_append_sm_words(sm_blk, sm_bsz, &pos, mb_zfs_sm_encode_debug(1U, 1U, txg));
            for (size_t i = 0U; mb_is_ok(err) && i < spa->n_txg_frees; i++) {
                if (spa->txg_frees[i].vdev_id != top->top_id ||
                    spa->txg_frees[i].offset < ms_base ||
                    spa->txg_frees[i].offset >= ms_base + ms_size) {
                    continue;
                }
                uint64_t w = mb_zfs_sm_encode_v1((spa->txg_frees[i].offset - ms_base) >> ash,
                                                 spa->txg_frees[i].len >> ash, true);
                err = zfs_append_sm_words(sm_blk, sm_bsz, &pos, w);
                net_alloc -= (int64_t)spa->txg_frees[i].len;
            }
        }
        if (spa->has_spacemap_hist) {
            mb_zfs_rt_histogram(&top->ms_rt[target_ms], ash, ws->smp.histogram);
        }
    }
    if (mb_is_err(err)) {
        goto cleanup_pass_b;
    }

    ws->smp.objsize = sm_blkid * sm_bsz + (uint64_t)pos;
    ws->smp.alloc += net_alloc;
    mb_zfs_encode_sm_phys(&ws->smp, (mb_mut_span_t){ .ptr = sm_dn->bonus, .len = sm_blen });

    /* WRITE sm_blk & sm_dn indirects to exact pre-allocated addresses! */
    err = zfs_zio_write_cow(spa, sm_blk, sm_bsz, MB_ZFS_DMU_OT_SPACE_MAP, 0U, MB_ZFS_COMP_OFF,
                            MB_ZFS_CKSUM_FLETCHER_4, txg, 1ULL, true, pre_sm_leaf.vdev,
                            pre_sm_leaf.off, pre_sm_leaf.asize, &ws->sm_new_bp, ctx);
    if (mb_is_err(err)) {
        goto cleanup_pass_b;
    }
    uint64_t old_sa = zfs_bp_asize(&ws->sm_old_leaf);
    sm_dn->used = (sm_dn->used >= old_sa ? sm_dn->used - old_sa : 0ULL) +
                  zfs_bp_asize(&ws->sm_new_bp);
    if (sm_blkid > sm_dn->maxblkid) {
        sm_dn->maxblkid = sm_blkid;
    }

    if (sm_n_ind == 0U) {
        sm_dn->blkptr[sm_blkid] = ws->sm_new_bp;
    } else {
        mb_zfs_blkptr_t child = ws->sm_new_bp;
        uint32_t sm_epb = sm_ind_bsz / MB_ZFS_BLKPTR_SIZE;
        for (uint32_t l = 0U; l < sm_n_ind; l++) {
            mb_zfs_encode_blkptr(&child, ws->sm_ind_bufs[l] + sm_indices[l] * MB_ZFS_BLKPTR_SIZE);
            uint64_t fill = zfs_ind_sum_fill(ws->sm_ind_bufs[l], sm_epb);
            mb_zfs_blkptr_t new_ind = {};
            err = zfs_zio_write_cow(spa, ws->sm_ind_bufs[l], sm_ind_bsz, MB_ZFS_DMU_OT_SPACE_MAP,
                                    (uint8_t)(l + 1U), MB_ZFS_COMP_OFF, MB_ZFS_CKSUM_FLETCHER_4,
                                    txg, fill, true, pre_sm_ind[l].vdev, pre_sm_ind[l].off,
                                    pre_sm_ind[l].asize, &new_ind, ctx);
            if (mb_is_err(err)) {
                goto cleanup_pass_b;
            }
            uint64_t oi = zfs_bp_asize(&ws->sm_old_inds[l]);
            sm_dn->used = (sm_dn->used >= oi ? sm_dn->used - oi : 0ULL) + zfs_bp_asize(&new_ind);
            child = new_ind;
        }
        sm_dn->blkptr[sm_root_idx] = child;
    }

    /* Encode updated sm_dn into MOS meta_dnode block and write MOS tree to pre-allocs! */
    mb_zfs_encode_dnode(sm_dn, mos_blk + mos_slot * MB_ZFS_DNODE_SIZE);
    uint64_t mos_l0_fill = 0ULL;
    for (uint64_t i = 0ULL; i < mos_epb; i++) {
        if (mos_blk[i * MB_ZFS_DNODE_SIZE] != MB_ZFS_DMU_OT_NONE) {
            mos_l0_fill++;
        }
    }
    err = zfs_zio_write_cow(spa, mos_blk, mos_bsz, MB_ZFS_DMU_OT_DNODE, 0U, MB_ZFS_COMP_OFF,
                            MB_ZFS_CKSUM_FLETCHER_4, txg, mos_l0_fill, true, pre_mos_leaf.vdev,
                            pre_mos_leaf.off, pre_mos_leaf.asize, &ws->mos_new_leaf, ctx);
    if (mb_is_err(err)) {
        goto cleanup_pass_b;
    }
    uint64_t old_ma = zfs_bp_asize(&ws->mos_old_leaf);
    spa->mos.meta_dnode.used =
        (spa->mos.meta_dnode.used >= old_ma ? spa->mos.meta_dnode.used - old_ma : 0ULL) +
        zfs_bp_asize(&ws->mos_new_leaf);

    if (mos_n_ind == 0U) {
        spa->mos.meta_dnode.blkptr[mos_blkid] = ws->mos_new_leaf;
    } else {
        mb_zfs_blkptr_t child = ws->mos_new_leaf;
        uint32_t mos_ind_epb = mos_ind_bsz / MB_ZFS_BLKPTR_SIZE;
        for (uint32_t l = 0U; l < mos_n_ind; l++) {
            mb_zfs_encode_blkptr(&child, ws->mos_ind_bufs[l] + mos_indices[l] * MB_ZFS_BLKPTR_SIZE);
            uint64_t fill = zfs_ind_sum_fill(ws->mos_ind_bufs[l], mos_ind_epb);
            mb_zfs_blkptr_t new_ind = {};
            err = zfs_zio_write_cow(spa, ws->mos_ind_bufs[l], mos_ind_bsz, MB_ZFS_DMU_OT_DNODE,
                                    (uint8_t)(l + 1U), MB_ZFS_COMP_OFF, MB_ZFS_CKSUM_FLETCHER_4,
                                    txg, fill, true, pre_mos_ind[l].vdev, pre_mos_ind[l].off,
                                    pre_mos_ind[l].asize, &new_ind, ctx);
            if (mb_is_err(err)) {
                goto cleanup_pass_b;
            }
            uint64_t oi = zfs_bp_asize(&ws->mos_old_inds[l]);
            spa->mos.meta_dnode.used =
                (spa->mos.meta_dnode.used >= oi ? spa->mos.meta_dnode.used - oi : 0ULL) +
                zfs_bp_asize(&new_ind);
            child = new_ind;
        }
        spa->mos.meta_dnode.blkptr[mos_root_idx] = child;
    }

    /* Write new 4 KiB MOS objset_phys_t to pre_mos_os. */
    mb_zfs_encode_objset(&spa->mos, nullptr,
                         (mb_mut_span_t){ .ptr = spa->mos_raw, .len = sizeof(spa->mos_raw) });
    uint64_t root_fill = 1ULL + zfs_meta_dnode_total_fill(&spa->mos.meta_dnode);
    err = zfs_zio_write_cow(spa, spa->mos_raw, MB_ZFS_OBJSET_SIZE, MB_ZFS_DMU_OT_OBJSET, 0U,
                            MB_ZFS_COMP_OFF, MB_ZFS_CKSUM_FLETCHER_4, txg, root_fill, true,
                            pre_mos_os.vdev, pre_mos_os.off, pre_mos_os.asize, &ws->new_rootbp, ctx);
    if (mb_is_err(err)) {
        goto cleanup_pass_b;
    }

    /* STEP 4: Pre-commit MB_BIO_FLUSH barrier across all healthy leaf vdevs! */
    err = zfs_flush_all_leaves(spa, ctx);
    if (mb_is_err(err)) {
        goto cleanup_pass_b;
    }

    /* STEP 5: Commit checksummed uberblock to slot (txg % ub_count) in all 4 labels (L0..L3)! */
    ws->new_ub = spa->ub;
    ws->new_ub.magic = MB_ZFS_UBERBLOCK_MAGIC;
    ws->new_ub.version = MB_ZFS_SPA_VERSION_5000;
    ws->new_ub.txg = txg;
    ws->new_ub.timestamp = spa->ub.timestamp + 1ULL;
    ws->new_ub.rootbp = ws->new_rootbp;
    ws->new_ub.software_version = MB_ZFS_SPA_VERSION_5000;

    for (uint32_t t = 0U; t < spa->n_tops; t++) {
        zfs_top_vdev_t *top = &spa->tops[t];
        uint32_t ub_shift = mb_zfs_uberblock_shift(top->ashift);
        size_t ub_size = (size_t)1U << ub_shift;
        uint32_t ub_count = mb_zfs_uberblock_count(top->ashift);
        uint32_t slot_idx = (uint32_t)(txg % ub_count);
        uint8_t *ub_buf = (uint8_t *)mb_kmalloc(ub_size, 64U);
        if (ub_buf == nullptr) {
            err = MB_ENOMEM;
            goto cleanup_pass_b;
        }
        uint32_t ok_leaves = 0U;
        for (uint32_t l = 0U; l < top->n_leaves; l++) {
            zfs_leaf_t *leaf = &top->leaves[l];
            if (leaf->pp == nullptr || leaf->state != MB_ZFS_VDEV_HEALTHY) {
                continue;
            }
            bool leaf_ok = true;
            for (uint32_t lbl = 0U; lbl < MB_ZFS_VDEV_LABELS; lbl++) {
                uint64_t ring_off = mb_zfs_label_offset(leaf->psize, lbl, MB_ZFS_VDEV_UBERBLOCK_OFF);
                uint64_t slot_off = ring_off + (uint64_t)slot_idx * ub_size;
                if (slot_off + ub_size > leaf->pp->media_size) {
                    continue;
                }
                (void)mb_zfs_encode_uberblock(&ws->new_ub, slot_off,
                                              (mb_mut_span_t){ .ptr = ub_buf, .len = ub_size });
                mb_errno_t werr = zfs_write_phys_aligned(leaf->pp, slot_off, ub_buf, ub_size, ctx);
                if (mb_is_err(werr)) {
                    leaf_ok = false;
                    leaf->write_errors++;
                    leaf->state = (werr.code == MB_ENXIO.code || leaf->pp->orphaned)
                                      ? MB_ZFS_VDEV_REMOVED
                                      : MB_ZFS_VDEV_FAULTED;
                    spa->state = MB_ZFS_POOL_DEGRADED;
                    break;
                }
            }
            if (leaf_ok) {
                ok_leaves++;
            }
        }
        mb_kfree(ub_buf, ub_size, 64U);
        if (ok_leaves == 0U) {
            spa->state = MB_ZFS_POOL_FAULTED;
            err = MB_EIO;
            goto cleanup_pass_b;
        }
    }

    /* STEP 6: Post-commit MB_BIO_FLUSH barrier! */
    err = zfs_flush_all_leaves(spa, ctx);
    if (mb_is_err(err)) {
        goto cleanup_pass_b;
    }

    /* Commit succeeded durably! Advance synced_txg and reclaim deferred frees >= free_txg + 2. */
    spa->ub = ws->new_ub;
    spa->synced_txg = txg;
    spa->n_txg_allocs = 0U;
    spa->n_txg_frees = 0U;
    for (uint32_t t = 0U; t < spa->n_tops; t++) {
        memset(spa->tops[t].ms_dirty, 0, sizeof(spa->tops[t].ms_dirty));
    }

    size_t keep = 0U;
    for (size_t i = 0U; i < spa->n_deferred_frees; i++) {
        zfs_txg_ext_t ext = spa->deferred_frees[i];
        if (ext.free_txg + 1ULL <= spa->synced_txg) {
            for (uint32_t t = 0U; t < spa->n_tops; t++) {
                if (spa->tops[t].top_id == ext.vdev_id) {
                    uint32_t m = (uint32_t)(ext.offset >> spa->tops[t].metaslab_shift);
                    if (m < spa->tops[t].n_ms) {
                        (void)mb_zfs_rt_add(&spa->tops[t].ms_rt[m], ext.offset, ext.len);
                    }
                    /* Bounded background auto-TRIM for reclaimed extents. */
                    for (uint32_t l = 0U; l < spa->tops[t].n_leaves; l++) {
                        zfs_leaf_t *leaf = &spa->tops[t].leaves[l];
                        if (leaf->pp != nullptr && leaf->state == MB_ZFS_VDEV_HEALTHY) {
                            if (mb_is_ok(mb_geom_io(leaf->pp, MB_BIO_DELETE,
                                                    MB_ZFS_VDEV_LABEL_START_SIZE + ext.offset,
                                                    nullptr, (size_t)ext.len, ctx))) {
                                atomic_fetch_add_explicit(&g_zfs_trim_bytes, ext.len,
                                                          memory_order_relaxed);
                            }
                        }
                    }
                    break;
                }
            }
        } else {
            spa->deferred_frees[keep++] = ext;
        }
    }
    spa->n_deferred_frees = keep;
    atomic_fetch_add_explicit(&g_zfs_txg_commits, 1ULL, memory_order_relaxed);

cleanup_pass_b:
    for (uint32_t l = 0U; l < sm_n_ind; l++) {
        if (ws->sm_ind_bufs[l] != nullptr) {
            mb_kfree(ws->sm_ind_bufs[l], sm_ind_bsz, 64U);
        }
    }
    for (uint32_t l = 0U; l < mos_n_ind; l++) {
        if (ws->mos_ind_bufs[l] != nullptr) {
            mb_kfree(ws->mos_ind_bufs[l], mos_ind_bsz, 64U);
        }
    }
    if (mos_blk != nullptr) {
        mb_kfree(mos_blk, mos_bsz, 64U);
    }
    mb_kfree(sm_blk, sm_bsz, 64U);
    mb_kfree(ws, sizeof(*ws), alignof(pass_b_ws_t));
    zfs_free_dn(sm_dn);
    return err;
}

/* ---------------- Full Dataset CoW TXG Sync ---------------- */

static mb_errno_t zfs_ds_ensure_sym_sa_layout(zfs_spa_t *MB_NONNULL spa, zfs_ds_ctx_t *MB_NONNULL ds,
                                              uint64_t txg, uint64_t prev_snap,
                                              zfs_acct_delta_t *MB_NONNULL acct,
                                              mb_sleepable_t *MB_NONNULL ctx) MB_REQUIRES(ctx)
    MB_REQUIRES(!&g_zbc_lock) {
    (void)zfs_ds_load_sa(ds, ctx);
    if (ds->has_sym_sa_layout) {
        return MB_OK;
    }
    if (ds->sa_layouts_obj == 0ULL || ds->sa_attrs[MB_ZFS_SA_SYMLINK] == UINT64_MAX) {
        return MB_ENOENT;
    }
    const zfs_sa_layout_cache_t *flay = nullptr;
    mb_errno_t err = zfs_ds_get_sa_layout(ds, ds->file_sa_layout, &flay, ctx);
    if (mb_is_err(err) || flay == nullptr || flay->count + 1U >= ZFS_SA_MAX_ATTRS) {
        return MB_EIO;
    }

    /* Pick an unused SA layout number (OpenZFS starts dynamic layouts at 2..). */
    uint16_t new_lnum = 6U;
    for (uint16_t cand = 2U; cand < 64U; cand++) {
        const zfs_sa_layout_cache_t *probe = nullptr;
        if (mb_is_err(zfs_ds_get_sa_layout(ds, cand, &probe, ctx))) {
            new_lnum = cand;
            break;
        }
    }

    uint16_t new_attrs[ZFS_SA_MAX_ATTRS];
    for (size_t i = 0U; i < ZFS_SA_MAX_ATTRS; i++) {
        new_attrs[i] = UINT16_MAX;
    }
    for (size_t i = 0U; i < flay->count; i++) {
        new_attrs[i] = flay->attrs[i];
    }
    new_attrs[flay->count] = (uint16_t)(ds->sa_attrs[MB_ZFS_SA_SYMLINK] & 0xffffULL);
    size_t new_cnt = flay->count + 1U;

    uint32_t zbsz = (uint32_t)ds->sa_layouts_dn.datablkszsec << 9;
    if (zbsz < 4096U || zbsz > 16384U) {
        zbsz = 16384U;
    }
    uint8_t *hdr = (uint8_t *)mb_kmalloc(zbsz, 64U);
    uint8_t *leaf = (uint8_t *)mb_kmalloc(zbsz, 64U);
    if (hdr == nullptr || leaf == nullptr) {
        if (hdr != nullptr) {
            mb_kfree(hdr, zbsz, 64U);
        }
        if (leaf != nullptr) {
            mb_kfree(leaf, zbsz, 64U);
        }
        return MB_ENOMEM;
    }
    err = zfs_dnode_read_block(spa, &ds->sa_layouts_dn, 0ULL, hdr, zbsz, ctx);
    mb_zfs_fzap_hdr_t fzh = {};
    if (mb_is_ok(err)) {
        err = mb_zfs_fzap_parse_hdr((mb_span_t){ .ptr = hdr, .len = zbsz }, &fzh);
    }
    uint64_t leaf_blkid = 1ULL;
    char lkey[16];
    mb_snprintf(lkey, sizeof(lkey), "%u", (unsigned)new_lnum);
    uint64_t h = 0ULL;
    if (mb_is_ok(err)) {
        h = mb_zfs_zap_hash(fzh.salt, lkey);
        if (fzh.num_leafs > 1ULL && fzh.ptrtbl_blk == 0ULL && fzh.ptrtbl_shift > 0U &&
            fzh.ptrtbl_shift < 16U) {
            uint64_t pidx = h >> (64U - fzh.ptrtbl_shift);
            size_t poff = (zbsz / 2U) + (size_t)pidx * 8U;
            if (poff + 8U <= zbsz) {
                uint64_t cand_blk = rd64le(hdr + poff);
                if (cand_blk != 0ULL) {
                    leaf_blkid = cand_blk;
                }
            }
        }
        err = zfs_dnode_read_block(spa, &ds->sa_layouts_dn, leaf_blkid, leaf, zbsz, ctx);
    }
    if (mb_is_ok(err)) {
        err = mb_zfs_fzap_leaf_insert_u16_array((mb_mut_span_t){ .ptr = leaf, .len = zbsz }, h,
                                                lkey, new_attrs, new_cnt);
    }
    if (mb_is_ok(err)) {
        uint64_t nent = rd64le(hdr + 72U);
        wr64le(hdr + 72U, nent + 1ULL);
        mb_zfs_blkptr_t hbp = {}, lbp = {};
        err = zfs_zio_write_cow(spa, hdr, zbsz, ds->sa_layouts_dn.type, 0U, ds->default_comp,
                                ds->default_cksum, txg, 1ULL, false, 0U, 0ULL, 0U, &hbp, ctx);
        if (mb_is_ok(err)) {
            err = zfs_dnode_set_bp(spa, &ds->sa_layouts_dn, 0ULL, &hbp, txg, prev_snap, acct, ctx);
        }
        if (mb_is_ok(err)) {
            err = zfs_zio_write_cow(spa, leaf, zbsz, ds->sa_layouts_dn.type, 0U, ds->default_comp,
                                    ds->default_cksum, txg, 1ULL, false, 0U, 0ULL, 0U, &lbp, ctx);
        }
        if (mb_is_ok(err)) {
            err = zfs_dnode_set_bp(spa, &ds->sa_layouts_dn, leaf_blkid, &lbp, txg, prev_snap, acct,
                                   ctx);
        }
        if (mb_is_ok(err)) {
            err = zfs_objset_write_dnode(spa, &ds->objset, ds->sa_layouts_obj, &ds->sa_layouts_dn,
                                         txg, prev_snap, acct, ctx);
        }
    }
    mb_kfree(hdr, zbsz, 64U);
    mb_kfree(leaf, zbsz, 64U);
    if (mb_is_err(err)) {
        return err;
    }

    size_t slot = ZFS_MAX_SA_LAYOUTS - 1U;
    for (size_t i = 0U; i < ZFS_MAX_SA_LAYOUTS; i++) {
        if (!ds->layout_cache[i].valid) {
            slot = i;
            break;
        }
    }
    ds->layout_cache[slot].valid = true;
    ds->layout_cache[slot].layout_num = new_lnum;
    ds->layout_cache[slot].count = new_cnt;
    memcpy(ds->layout_cache[slot].attrs, new_attrs, sizeof(new_attrs));
    ds->sym_sa_layout = new_lnum;
    ds->has_sym_sa_layout = true;
    return MB_OK;
}

static mb_errno_t zfs_sync_node_data(zfs_mount_t *MB_NONNULL zm, zfs_node_t *MB_NONNULL zn,
                                     uint64_t txg, zfs_acct_delta_t *MB_NONNULL acct,
                                     mb_sleepable_t *MB_NONNULL ctx) MB_REQUIRES(ctx)
    MB_REQUIRES(!&g_zbc_lock) {
    zfs_spa_t *spa = zm->spa;
    zfs_ds_ctx_t *ds = &zm->main_ds;
    uint64_t prev_snap = ds->ds_phys.prev_snap_txg;

    if (zn->unlinked && zn->st.links == 0ULL) {
        zfs_dnode_free_all_blocks(spa, &zn->dnode, txg, prev_snap, acct, ctx);
        zn->dnode.type = MB_ZFS_DMU_OT_NONE;
        return MB_OK;
    }

    if (zn->vp != nullptr && zn->vp->vtype == MB_VDIR && zn->zap_dirty && zn->zap_blk0 != nullptr) {
        uint32_t old_bsz = (uint32_t)zn->dnode.datablkszsec << 9;
        if (old_bsz != zn->zap_bsz || (!zn->zap_is_fat && zn->dnode.maxblkid > 0ULL)) {
            zfs_dnode_free_all_blocks(spa, &zn->dnode, txg, prev_snap, acct, ctx);
            zn->dnode.datablkszsec = (uint16_t)(zn->zap_bsz >> 9);
            zn->dnode.nlevels = 1U;
            zn->dnode.maxblkid = 0ULL;
        }
        mb_zfs_blkptr_t bp0 = {};
        mb_errno_t err = zfs_zio_write_cow(spa, zn->zap_blk0, (uint32_t)zn->zap_bsz,
                                           MB_ZFS_DMU_OT_DIRECTORY_CONTENTS, 0U, ds->default_comp,
                                           ds->default_cksum, txg, 1ULL, false, 0U, 0ULL, 0U, &bp0,
                                           ctx);
        if (mb_is_err(err)) {
            return err;
        }
        err = zfs_dnode_set_bp(spa, &zn->dnode, 0ULL, &bp0, txg, prev_snap, acct, ctx);
        if (mb_is_err(err)) {
            return err;
        }
        if (zn->zap_is_fat) {
            for (uint32_t l = 0U; l < zn->zap_nleaves; l++) {
                mb_zfs_blkptr_t lbp = {};
                err = zfs_zio_write_cow(spa, zn->zap_leaves[l], (uint32_t)zn->zap_bsz,
                                        MB_ZFS_DMU_OT_DIRECTORY_CONTENTS, 0U, ds->default_comp,
                                        ds->default_cksum, txg, 1ULL, false, 0U, 0ULL, 0U, &lbp,
                                        ctx);
                if (mb_is_err(err)) {
                    return err;
                }
                err = zfs_dnode_set_bp(spa, &zn->dnode, 1ULL + l, &lbp, txg, prev_snap, acct, ctx);
                if (mb_is_err(err)) {
                    return err;
                }
            }
        }
        zn->zap_dirty = false;
    } else if (zn->vp != nullptr && zn->vp->vtype == MB_VLNK && zn->data_dirty) {
        if (zn->symlink_len > 0U && zn->symlink_len <= 128U && !ds->has_sym_sa_layout) {
            (void)zfs_ds_ensure_sym_sa_layout(spa, ds, txg, prev_snap, acct, ctx);
        }
        if (zn->symlink_len > 0U && !ds->has_sym_sa_layout) {
            uint32_t bsz = 512U;
            while (bsz < zn->symlink_len && bsz < 4096U) {
                bsz <<= 1;
            }
            uint8_t *sbuf = (uint8_t *)mb_kmalloc(bsz, 64U);
            if (sbuf == nullptr) {
                return MB_ENOMEM;
            }
            memset(sbuf, 0, bsz);
            memcpy(sbuf, zn->symlink_target, zn->symlink_len);
            zn->dnode.datablkszsec = (uint16_t)(bsz >> 9);
            mb_zfs_blkptr_t bp = {};
            mb_errno_t err = zfs_zio_write_cow(spa, sbuf, bsz, MB_ZFS_DMU_OT_PLAIN_FILE_CONTENTS,
                                               0U, MB_ZFS_COMP_OFF, ds->default_cksum, txg, 1ULL,
                                               false, 0U, 0ULL, 0U, &bp, ctx);
            mb_kfree(sbuf, bsz, 64U);
            if (mb_is_err(err)) {
                return err;
            }
            err = zfs_dnode_set_bp(spa, &zn->dnode, 0ULL, &bp, txg, prev_snap, acct, ctx);
            if (mb_is_err(err)) {
                return err;
            }
        }
        zn->data_dirty = false;
    } else if (zn->vp != nullptr && zn->vp->vtype == MB_VREG && zn->data_dirty) {
        uint64_t fsz = zn->st.size;
        if (fsz == 0ULL) {
            zfs_dnode_free_all_blocks(spa, &zn->dnode, txg, prev_snap, acct, ctx);
            zn->dnode.datablkszsec = 1U;
            zn->dnode.nlevels = 1U;
            zn->dnode.maxblkid = 0ULL;
            zn->synced_size = 0ULL;
            zn->data_dirty = false;
        } else {
            uint32_t cur_bsz = (uint32_t)zn->dnode.datablkszsec << 9;
            uint32_t target_bsz = cur_bsz;
            if (zn->is_new || (zn->dnode.maxblkid == 0ULL && fsz > cur_bsz)) {
                if (fsz <= 4096ULL) {
                    target_bsz = 4096U;
                } else if (fsz <= 16384ULL) {
                    target_bsz = 16384U;
                } else {
                    target_bsz = 131072U;
                }
            }
            if (target_bsz < 512U || target_bsz > 131072U) {
                target_bsz = 131072U;
            }
            if (target_bsz != cur_bsz && zn->dnode.maxblkid == 0ULL) {
                /* Re-block single-block file cleanly. */
                zfs_dnode_free_all_blocks(spa, &zn->dnode, txg, prev_snap, acct, ctx);
                zn->dnode.datablkszsec = (uint16_t)(target_bsz >> 9);
                zn->dnode.nlevels = 1U;
                zn->dnode.maxblkid = 0ULL;
                cur_bsz = target_bsz;
            }

            uint64_t nblks = (fsz + cur_bsz - 1ULL) / cur_bsz;
            /* Free any trailing blocks beyond new truncated size. */
            if (zn->dnode.maxblkid >= nblks) {
                mb_zfs_blkptr_t hole = { .is_hole = true,
                                         .birth = spa->has_hole_birth ? txg : 0ULL };
                for (uint64_t b = nblks; b <= zn->dnode.maxblkid; b++) {
                    (void)zfs_dnode_set_bp(spa, &zn->dnode, b, &hole, txg, prev_snap, acct, ctx);
                }
                zn->dnode.maxblkid = (nblks > 0ULL) ? (nblks - 1ULL) : 0ULL;
            }

            uint8_t *blk = (uint8_t *)mb_kmalloc(cur_bsz, 64U);
            if (blk == nullptr) {
                return MB_ENOMEM;
            }
            mb_errno_t err = MB_OK;
            for (uint64_t b = 0ULL; b < nblks; b++) {
                uint64_t boff = b * cur_bsz;
                size_t want = cur_bsz;
                if (fsz - boff < want) {
                    want = (size_t)(fsz - boff);
                }
                memset(blk, 0, cur_bsz);
                if (zn->vm_obj != nullptr) {
                    err = mb_vm_obj_read(zn->vm_obj, boff, blk, want, ctx);
                } else {
                    err = zfs_dnode_read_block(spa, &zn->dnode, b, blk, cur_bsz, ctx);
                }
                if (mb_is_err(err)) {
                    break;
                }
                mb_zfs_blkptr_t nbp = {};
                err = zfs_zio_write_cow(spa, blk, cur_bsz, MB_ZFS_DMU_OT_PLAIN_FILE_CONTENTS, 0U,
                                        ds->default_comp, ds->default_cksum, txg, 1ULL, false, 0U,
                                        0ULL, 0U, &nbp, ctx);
                if (mb_is_err(err)) {
                    break;
                }
                err = zfs_dnode_set_bp(spa, &zn->dnode, b, &nbp, txg, prev_snap, acct, ctx);
                if (mb_is_err(err)) {
                    break;
                }
            }
            mb_kfree(blk, cur_bsz, 64U);
            if (mb_is_err(err)) {
                return err;
            }
            zn->synced_size = fsz;
            zn->data_dirty = false;
        }
    }

    /* Pack updated SA attributes into zn->dnode.bonus. */
    if (zn->dnode.bonustype == MB_ZFS_DMU_OT_SA) {
        (void)zfs_ds_load_sa(ds, ctx);
        uint16_t lnum = 0U;
        size_t hsz = 0U;
        if (zn->dnode.bonuslen >= 8U &&
            mb_is_ok(mb_zfs_sa_hdr_info(
                (mb_span_t){ .ptr = zn->dnode.bonus, .len = zn->dnode.bonuslen }, &lnum, &hsz))) {
            /* Reuse existing SA layout on this dnode. */
        } else if (zn->vp != nullptr && zn->vp->vtype == MB_VDIR) {
            lnum = ds->dir_sa_layout;
        } else if (zn->vp != nullptr && zn->vp->vtype == MB_VLNK && ds->has_sym_sa_layout) {
            lnum = ds->sym_sa_layout;
        } else {
            lnum = ds->file_sa_layout;
        }
        const zfs_sa_layout_cache_t *lay = nullptr;
        if (lnum != 0U && mb_is_ok(zfs_ds_get_sa_layout(ds, lnum, &lay, ctx)) && lay != nullptr) {
            uint16_t new_blen = 0U;
            mb_errno_t perr = mb_zfs_sa_pack(
                lnum, lay->attrs, lay->count, ds->sa_attrs, &zn->st, zn->parent_obj, zn->gen,
                (zn->vp != nullptr && zn->vp->vtype == MB_VLNK) ? zn->symlink_target : nullptr,
                zn->symlink_len,
                (mb_mut_span_t){ .ptr = zn->dnode.bonus, .len = sizeof(zn->dnode.bonus) },
                &new_blen);
            if (mb_is_ok(perr)) {
                zn->dnode.bonuslen = new_blen;
            }
        }
    }
    zn->dnode.flags = MB_ZFS_DNODE_FLAG_USED_BYTES;
    zn->is_new = false;
    return MB_OK;
}

mb_errno_t zfs_txg_sync(zfs_mount_t *MB_NONNULL zm, mb_sleepable_t *MB_NONNULL ctx)
    MB_REQUIRES(ctx) MB_REQUIRES(!&g_zbc_lock) {
    zfs_spa_t *spa = zm->spa;
    if (zm->read_only || spa->read_only || !spa->rw_capable) {
        return MB_EROFS;
    }

    mb_sleeplock_lock(&spa->txg_lock, ctx);

    /* STEP 1: Quiesce open TXG T -> advance open_txg to T+1, wait for active writers == 0. */
    mb_spin_lock(&spa->txg_spin);
    uint64_t txg = spa->open_txg;
    spa->txg_state = MB_ZFS_TXG_QUIESCING;
    while (spa->txg_writers > 0U) {
        mb_wait_sleep(&spa->txg_spin, &spa->txg_waiters, 0ULL, ctx);
    }
    spa->open_txg = txg + 1ULL;
    spa->txg_state = MB_ZFS_TXG_SYNCING;
    mb_spin_unlock(&spa->txg_spin);

    /* Collect dirty nodes from zm->vcache safely outside vcache_lock (heap-allocated list). */
    zfs_node_t **dirty_list = (zfs_node_t **)mb_kmalloc(ZFS_MAX_VNODES * sizeof(zfs_node_t *),
                                                        alignof(zfs_node_t *));
    if (dirty_list == nullptr) {
        mb_spin_lock(&spa->txg_spin);
        spa->txg_state = MB_ZFS_TXG_OPEN;
        mb_spin_unlock(&spa->txg_spin);
        mb_sleeplock_unlock(&spa->txg_lock);
        return MB_ENOMEM;
    }
    size_t n_dirty = 0U;
    mb_spin_lock(&zm->vcache_lock);
    for (size_t i = 0U; i < ZFS_MAX_VNODES; i++) {
        zfs_node_t *zn = zm->vcache[i];
        if (zn != nullptr && zn->ds == &zm->main_ds && zn->kind == ZFS_NODE_REGULAR && zn->dirty &&
            zn->vp != nullptr && mb_vnode_retain_unless_dead(zn->vp)) {
            dirty_list[n_dirty++] = zn;
        }
    }
    mb_spin_unlock(&zm->vcache_lock);

    if (n_dirty == 0U && !zm->dirty && spa->n_mos_dirty == 0U && !zm->zil.dirty_recs) {
        mb_kfree(dirty_list, ZFS_MAX_VNODES * sizeof(zfs_node_t *), alignof(zfs_node_t *));
        mb_spin_lock(&spa->txg_spin);
        spa->txg_state = MB_ZFS_TXG_OPEN;
        mb_spin_unlock(&spa->txg_spin);
        mb_sleeplock_unlock(&spa->txg_lock);
        return MB_OK;
    }

    /* STEP 2: Sync dirty ZPL node data, then batch meta_dnode writes by 16 KiB dnode block! */
    zfs_acct_delta_t acct = {};
    mb_errno_t err = MB_OK;
    zfs_ds_ctx_t *ds = &zm->main_ds;
    uint64_t prev_snap = ds->ds_phys.prev_snap_txg;

    for (size_t i = 0U; i < n_dirty; i++) {
        err = zfs_sync_node_data(zm, dirty_list[i], txg, &acct, ctx);
        if (mb_is_err(err)) {
            break;
        }
    }
    if (mb_is_ok(err) && n_dirty > 0U) {
        /* Insertion-sort dirty_list ascending by objnum to coalesce dnodes per 16 KiB block. */
        for (size_t i = 1U; i < n_dirty; i++) {
            zfs_node_t *key = dirty_list[i];
            size_t j = i;
            while (j > 0U && dirty_list[j - 1U]->objnum > key->objnum) {
                dirty_list[j] = dirty_list[j - 1U];
                j--;
            }
            dirty_list[j] = key;
        }
        uint32_t mbsz = (uint32_t)ds->objset.meta_dnode.datablkszsec << 9;
        if (mbsz < 512U || mbsz > 65536U) {
            mbsz = 16384U;
        }
        uint64_t mepb = mbsz / MB_ZFS_DNODE_SIZE;
        uint8_t *mblk = (uint8_t *)mb_kmalloc(mbsz, 64U);
        if (mblk == nullptr) {
            err = MB_ENOMEM;
        } else {
            size_t idx = 0U;
            while (idx < n_dirty && mb_is_ok(err)) {
                uint64_t blkid = dirty_list[idx]->objnum / mepb;
                if (mb_is_err(zfs_dnode_read_block(spa, &ds->objset.meta_dnode, blkid, mblk, mbsz,
                                                   ctx))) {
                    memset(mblk, 0, mbsz);
                }
                size_t end = idx;
                while (end < n_dirty && (dirty_list[end]->objnum / mepb) == blkid) {
                    zfs_node_t *zn = dirty_list[end];
                    uint64_t slot = zn->objnum % mepb;
                    if (zn->dnode.type == MB_ZFS_DMU_OT_NONE) {
                        memset(mblk + slot * MB_ZFS_DNODE_SIZE, 0, MB_ZFS_DNODE_SIZE);
                    } else {
                        mb_zfs_encode_dnode(&zn->dnode, mblk + slot * MB_ZFS_DNODE_SIZE);
                    }
                    end++;
                }
                uint64_t fill = 0ULL;
                for (uint64_t s = 0ULL; s < mepb; s++) {
                    if (mblk[s * MB_ZFS_DNODE_SIZE] != MB_ZFS_DMU_OT_NONE) {
                        fill++;
                    }
                }
                mb_zfs_blkptr_t new_bp = {};
                if (fill == 0ULL) {
                    new_bp.is_hole = true;
                    new_bp.birth = spa->has_hole_birth ? txg : 0ULL;
                } else {
                    err = zfs_zio_write_cow(spa, mblk, mbsz, MB_ZFS_DMU_OT_DNODE, 0U,
                                            MB_ZFS_COMP_OFF, MB_ZFS_CKSUM_FLETCHER_4, txg, fill,
                                            false, 0U, 0ULL, 0U, &new_bp, ctx);
                }
                if (mb_is_ok(err)) {
                    err = zfs_dnode_set_bp(spa, &ds->objset.meta_dnode, blkid, &new_bp, txg,
                                           prev_snap, &acct, ctx);
                }
                if (mb_is_ok(err)) {
                    for (size_t k = idx; k < end; k++) {
                        zfs_node_t *zn = dirty_list[k];
                        zn->dirty = false;
                        if (zn->dirty_pin) {
                            zn->dirty_pin = false;
                            if (zn->vp != nullptr) {
                                mb_vnode_release(zn->vp);
                            }
                        }
                    }
                }
                idx = end;
            }
            mb_kfree(mblk, mbsz, 64U);
        }
    }
    for (size_t i = 0U; i < n_dirty; i++) {
        if (dirty_list[i]->vp != nullptr) {
            mb_vnode_release(dirty_list[i]->vp);
        }
    }
    mb_kfree(dirty_list, ZFS_MAX_VNODES * sizeof(zfs_node_t *), alignof(zfs_node_t *));
    if (mb_is_err(err)) {
        goto done;
    }

    /* Free any committed ZIL block once its records are subsumed by TXG T (or on unmount). */
    if (!ds->zil_hdr.log_bp.is_hole && ds->zil_hdr.log_bp.dva[0].valid &&
        (zm->zil.dirty_recs || !zm->zil.has_prealloc_blk)) {
        zfs_record_free_bp(spa, &ds->zil_hdr.log_bp, txg);
        memset(&ds->zil_hdr.log_bp, 0, sizeof(ds->zil_hdr.log_bp));
        ds->zil_hdr.log_bp.is_hole = true;
        zm->zil.has_prealloc_blk = false;
    }
    ds->zil_hdr.claim_txg = 0ULL;
    ds->zil_hdr.replay_seq = zm->zil.next_seq;
    zm->zil.dirty_recs = false;

    /* Clear userused/projectquota complete flags since ZFS-Lite does not maintain userused ZAPs. */
    ds->objset.os_flags = 0ULL;
    mb_zfs_encode_objset(&ds->objset, &ds->zil_hdr,
                         (mb_mut_span_t){ .ptr = ds->os_raw, .len = sizeof(ds->os_raw) });
    uint64_t ds_fill = 1ULL + zfs_meta_dnode_total_fill(&ds->objset.meta_dnode);
    mb_zfs_blkptr_t new_ds_bp = {};
    err = zfs_zio_write_cow(spa, ds->os_raw, MB_ZFS_OBJSET_SIZE, MB_ZFS_DMU_OT_OBJSET, 0U,
                            MB_ZFS_COMP_OFF, MB_ZFS_CKSUM_FLETCHER_4, txg, ds_fill, false, 0U, 0ULL,
                            0U, &new_ds_bp, ctx);
    if (mb_is_err(err)) {
        goto done;
    }

    /* Free old dataset objset block if not shared with snapshot. */
    zfs_acct_remove_block(spa, &acct, &ds->ds_phys.bp, txg, prev_snap);
    zfs_acct_add_block(&acct, &new_ds_bp);
    ds->ds_phys.bp = new_ds_bp;

    zfs_add_u64_clamped(&ds->ds_phys.referenced_bytes, acct.delta_ref);
    zfs_add_u64_clamped(&ds->ds_phys.compressed_bytes, acct.delta_comp);
    zfs_add_u64_clamped(&ds->ds_phys.uncompressed_bytes, acct.delta_uncomp);
    zfs_add_u64_clamped(&ds->ds_phys.unique_bytes, acct.delta_unique);

    /* Queue updated dsl_dataset_phys_t and dsl_dir_phys_t dnodes in MOS. */
    mb_zfs_dnode_t *ds_dn = zfs_alloc_dn();
    if (ds_dn == nullptr) {
        err = MB_ENOMEM;
        goto done;
    }
    err = zfs_objset_get_dnode(spa, &spa->mos, ds->ds_objnum, ds_dn, ctx);
    if (mb_is_ok(err)) {
        mb_zfs_encode_dsl_dataset(
            &ds->ds_phys, (mb_mut_span_t){ .ptr = ds->ds_bonus_raw, .len = sizeof(ds->ds_bonus_raw) });
        size_t copy_len =
            ds_dn->bonuslen <= sizeof(ds->ds_bonus_raw) ? ds_dn->bonuslen : sizeof(ds->ds_bonus_raw);
        memcpy(ds_dn->bonus, ds->ds_bonus_raw, copy_len);
        zfs_queue_mos_dirty(spa, ds->ds_objnum, ds_dn);
    }
    if (mb_is_ok(err) && ds->dir_objnum != 0ULL) {
        err = zfs_objset_get_dnode(spa, &spa->mos, ds->dir_objnum, ds_dn, ctx);
        if (mb_is_ok(err)) {
            /* Reload current dir_bonus_raw in case another mount updated child accounting! */
            size_t copy_len = ds_dn->bonuslen <= sizeof(ds->dir_bonus_raw)
                                  ? ds_dn->bonuslen
                                  : sizeof(ds->dir_bonus_raw);
            memcpy(ds->dir_bonus_raw, ds_dn->bonus, copy_len);
            mb_zfs_dsl_dir_t cur_dd = {};
            if (mb_is_ok(mb_zfs_parse_dsl_dir(
                    (mb_span_t){ .ptr = ds->dir_bonus_raw, .len = copy_len }, &cur_dd))) {
                ds->dir_phys = cur_dd;
            }
            zfs_add_u64_clamped(&ds->dir_phys.used_bytes, acct.delta_dir_used);
            zfs_add_u64_clamped(&ds->dir_phys.compressed_bytes, acct.delta_dir_comp);
            zfs_add_u64_clamped(&ds->dir_phys.uncompressed_bytes, acct.delta_dir_uncomp);
            mb_zfs_encode_dsl_dir(
                &ds->dir_phys,
                (mb_mut_span_t){ .ptr = ds->dir_bonus_raw, .len = sizeof(ds->dir_bonus_raw) });
            if (copy_len >= 112U) {
                uint64_t brk0 = rd64le(ds->dir_bonus_raw + 104U);
                zfs_add_u64_clamped(&brk0, acct.delta_dir_used);
                wr64le(ds->dir_bonus_raw + 104U, brk0);
            }
            memcpy(ds_dn->bonus, ds->dir_bonus_raw, copy_len);
            zfs_queue_mos_dirty(spa, ds->dir_objnum, ds_dn);

            /* Propagate child dataset space delta up parent chain (e.g. clone -> root_ds_dir)! */
            uint64_t p_obj = ds->dir_phys.parent_obj;
            uint32_t hops = 0U;
            while (p_obj != 0ULL && hops < 8U &&
                   (acct.delta_dir_used != 0 || acct.delta_dir_comp != 0 ||
                    acct.delta_dir_uncomp != 0)) {
                mb_zfs_dnode_t *pdn = zfs_alloc_dn();
                if (pdn == nullptr) {
                    break;
                }
                uint64_t next_p = 0ULL;
                if (mb_is_ok(zfs_objset_get_dnode(spa, &spa->mos, p_obj, pdn, ctx)) &&
                    pdn->bonustype == MB_ZFS_DMU_OT_DSL_DIR && pdn->bonuslen >= 144U) {
                    mb_zfs_dsl_dir_t pdd = {};
                    if (mb_is_ok(mb_zfs_parse_dsl_dir(
                            (mb_span_t){ .ptr = pdn->bonus, .len = pdn->bonuslen }, &pdd))) {
                        next_p = pdd.parent_obj;
                        zfs_add_u64_clamped(&pdd.used_bytes, acct.delta_dir_used);
                        zfs_add_u64_clamped(&pdd.compressed_bytes, acct.delta_dir_comp);
                        zfs_add_u64_clamped(&pdd.uncompressed_bytes, acct.delta_dir_uncomp);
                        mb_zfs_encode_dsl_dir(
                            &pdd, (mb_mut_span_t){ .ptr = pdn->bonus, .len = pdn->bonuslen });
                        uint64_t brk2 = rd64le(pdn->bonus + 120U);
                        zfs_add_u64_clamped(&brk2, acct.delta_dir_used);
                        wr64le(pdn->bonus + 120U, brk2);
                        zfs_queue_mos_dirty(spa, p_obj, pdn);
                    }
                }
                zfs_free_dn(pdn);
                p_obj = next_p;
                hops++;
            }
        }
    }
    zfs_free_dn(ds_dn);
    if (mb_is_err(err)) {
        goto done;
    }

    /* STEPS 3–6: Commit MOS, Space Maps, Flush Barrier, 4-Label Uberblock, Post-Flush & Reclaim! */
    err = zfs_spa_commit_mos_and_ub(spa, txg, ctx);
    if (mb_is_ok(err)) {
        zm->dirty = false;
    }

done:
    mb_spin_lock(&spa->txg_spin);
    spa->txg_state = mb_is_ok(err) ? MB_ZFS_TXG_COMMITTED : MB_ZFS_TXG_OPEN;
    spa->txg_state = MB_ZFS_TXG_OPEN;
    mb_spin_unlock(&spa->txg_spin);
    mb_sleeplock_unlock(&spa->txg_lock);
    return err;
}

/* ---------------- Snapshots & Clones (On-Disk DSL Mutations) ---------------- */

mb_errno_t zfs_ensure_empty_bpobj(zfs_spa_t *MB_NONNULL spa, uint64_t *MB_NONNULL out_obj,
                                  mb_sleepable_t *MB_NONNULL ctx) MB_REQUIRES(ctx)
    MB_REQUIRES(!&g_zbc_lock) {
    if (spa->empty_bpobj != 0ULL) {
        *out_obj = spa->empty_bpobj;
        return MB_OK;
    }
    uint64_t bobj = 0ULL;
    mb_errno_t err = zfs_alloc_mos_obj(spa, &bobj, ctx);
    if (mb_is_err(err)) {
        return err;
    }
    mb_zfs_dnode_t *dn = zfs_alloc_dn();
    if (dn == nullptr) {
        return MB_ENOMEM;
    }
    memset(dn, 0, sizeof(*dn));
    dn->type = 0x05U;      /* DMU_OT_BPOBJ */
    dn->bonustype = 0x06U; /* DMU_OT_BPOBJ_HDR */
    dn->bonuslen = 48U;
    dn->nlevels = 1U;
    dn->nblkptr = 3U;
    dn->checksum = MB_ZFS_CKSUM_FLETCHER_4;
    dn->compress = MB_ZFS_COMP_OFF;
    dn->flags = MB_ZFS_DNODE_FLAG_USED_BYTES;
    dn->datablkszsec = 256U; /* 128 KiB */
    for (uint8_t i = 0U; i < 3U; i++) {
        dn->blkptr[i].is_hole = true;
    }
    zfs_queue_mos_dirty(spa, bobj, dn);
    zfs_free_dn(dn);
    spa->empty_bpobj = bobj;
    *out_obj = bobj;
    return MB_OK;
}

mb_errno_t zfs_create_deadlist_obj(zfs_spa_t *MB_NONNULL spa, uint64_t objnum, uint64_t bpobj_val,
                                   bool add_txg1, uint64_t txg, mb_sleepable_t *MB_NONNULL ctx)
    MB_REQUIRES(ctx) MB_REQUIRES(!&g_zbc_lock) {
    uint8_t *ezap = (uint8_t *)mb_kmalloc(512U, 64U);
    mb_zfs_dnode_t *dn = zfs_alloc_dn();
    if (ezap == nullptr || dn == nullptr) {
        if (ezap != nullptr) {
            mb_kfree(ezap, 512U, 64U);
        }
        zfs_free_dn(dn);
        return MB_ENOMEM;
    }
    mb_zfs_mzap_init((mb_mut_span_t){ .ptr = ezap, .len = 512U }, 0x2f52ab2abULL);
    if (bpobj_val != 0ULL) {
        (void)mb_zfs_mzap_set((mb_mut_span_t){ .ptr = ezap, .len = 512U }, "0", bpobj_val);
        if (add_txg1) {
            (void)mb_zfs_mzap_set((mb_mut_span_t){ .ptr = ezap, .len = 512U }, "1", bpobj_val);
        }
    }
    mb_zfs_blkptr_t zbp = {};
    mb_errno_t err = zfs_zio_write_cow(spa, ezap, 512U, 0x32U, 0U, MB_ZFS_COMP_OFF,
                                       MB_ZFS_CKSUM_FLETCHER_4, txg, 1ULL, false, 0U, 0ULL, 0U,
                                       &zbp, ctx);
    mb_kfree(ezap, 512U, 64U);
    if (mb_is_ok(err)) {
        memset(dn, 0, sizeof(*dn));
        dn->type = 0x32U;
        dn->indblkshift = 17U;
        dn->nlevels = 1U;
        dn->nblkptr = 1U;
        dn->bonustype = 0x33U;
        dn->checksum = MB_ZFS_CKSUM_FLETCHER_4;
        dn->compress = MB_ZFS_COMP_OFF;
        dn->flags = MB_ZFS_DNODE_FLAG_USED_BYTES;
        dn->datablkszsec = 1U;
        dn->bonuslen = 320U;
        dn->used = zfs_bp_asize(&zbp);
        dn->blkptr[0] = zbp;
        zfs_queue_mos_dirty(spa, objnum, dn);
    }
    zfs_free_dn(dn);
    return err;
}

mb_errno_t zfs_create_empty_mzap_obj(zfs_spa_t *MB_NONNULL spa, uint64_t objnum, uint8_t dmu_ot,
                                     uint8_t bonustype, uint16_t bonuslen, uint64_t txg,
                                     mb_sleepable_t *MB_NONNULL ctx) MB_REQUIRES(ctx)
    MB_REQUIRES(!&g_zbc_lock) {
    uint8_t *ezap = (uint8_t *)mb_kmalloc(512U, 64U);
    mb_zfs_dnode_t *dn = zfs_alloc_dn();
    if (ezap == nullptr || dn == nullptr) {
        if (ezap != nullptr) {
            mb_kfree(ezap, 512U, 64U);
        }
        zfs_free_dn(dn);
        return MB_ENOMEM;
    }
    mb_zfs_mzap_init((mb_mut_span_t){ .ptr = ezap, .len = 512U }, 0x2f52ab2abULL);
    mb_zfs_blkptr_t zbp = {};
    mb_errno_t err = zfs_zio_write_cow(spa, ezap, 512U, dmu_ot, 0U, MB_ZFS_COMP_OFF,
                                       MB_ZFS_CKSUM_FLETCHER_4, txg, 1ULL, false, 0U, 0ULL, 0U,
                                       &zbp, ctx);
    mb_kfree(ezap, 512U, 64U);
    if (mb_is_ok(err)) {
        memset(dn, 0, sizeof(*dn));
        dn->type = dmu_ot;
        dn->indblkshift = 17U;
        dn->nlevels = 1U;
        dn->nblkptr = (bonuslen > 0U) ? 1U : 3U;
        dn->bonustype = bonustype;
        dn->checksum = MB_ZFS_CKSUM_FLETCHER_4;
        dn->compress = MB_ZFS_COMP_OFF;
        dn->flags = MB_ZFS_DNODE_FLAG_USED_BYTES;
        dn->datablkszsec = 1U;
        dn->bonuslen = bonuslen;
        dn->used = zfs_bp_asize(&zbp);
        dn->blkptr[0] = zbp;
        for (uint8_t i = 1U; i < dn->nblkptr; i++) {
            dn->blkptr[i].is_hole = true;
        }
        zfs_queue_mos_dirty(spa, objnum, dn);
    }
    zfs_free_dn(dn);
    return err;
}

mb_errno_t zfs_snapshot_create(zfs_mount_t *MB_NONNULL zm, const char *MB_NONNULL snap_name,
                               mb_sleepable_t *MB_NONNULL ctx) MB_REQUIRES(ctx)
    MB_REQUIRES(!&g_zbc_lock) {
    if (zm->read_only || zm->spa->read_only || snap_name[0] == '\0') {
        return MB_EROFS;
    }
    /* First flush all pending dataset mutations cleanly so ds_phys.bp is current & synced. */
    mb_errno_t err = zfs_txg_sync(zm, ctx);
    if (mb_is_err(err)) {
        return err;
    }

    zfs_spa_t *spa = zm->spa;
    zfs_ds_ctx_t *ds = &zm->main_ds;
    mb_sleeplock_lock(&spa->dsl_lock, ctx);
    mb_sleeplock_lock(&spa->txg_lock, ctx);

    mb_spin_lock(&spa->txg_spin);
    uint64_t txg = spa->open_txg;
    spa->txg_state = MB_ZFS_TXG_QUIESCING;
    while (spa->txg_writers > 0U) {
        mb_wait_sleep(&spa->txg_spin, &spa->txg_waiters, 0ULL, ctx);
    }
    spa->open_txg = txg + 1ULL;
    spa->txg_state = MB_ZFS_TXG_SYNCING;
    mb_spin_unlock(&spa->txg_spin);

    uint64_t synced_txg = spa->ub.txg;
    mb_zfs_dnode_t *snap_dn = zfs_alloc_dn();
    mb_zfs_dnode_t *zap_dn = zfs_alloc_dn();
    if (snap_dn == nullptr || zap_dn == nullptr) {
        zfs_free_dn(snap_dn);
        zfs_free_dn(zap_dn);
        err = MB_ENOMEM;
        goto snap_out;
    }

    uint64_t snap_obj = 0ULL, head_dl_obj = 0ULL, empty_bp = 0ULL;
    uint64_t snap_dl_obj = rd64le(ds->ds_bonus_raw + 64U);
    err = zfs_ensure_empty_bpobj(spa, &empty_bp, ctx);
    if (mb_is_ok(err)) {
        err = zfs_alloc_mos_obj(spa, &snap_obj, ctx);
    }
    if (mb_is_ok(err)) {
        zfs_queue_mos_dirty(spa, snap_obj, snap_dn);
        err = zfs_alloc_mos_obj(spa, &head_dl_obj, ctx);
    }
    if (mb_is_ok(err)) {
        /* Snapshot inherits head's existing deadlist; head receives new deadlist with "0" & "1". */
        err = zfs_create_deadlist_obj(spa, head_dl_obj, empty_bp, true, txg, ctx);
    }
    if (mb_is_err(err)) {
        spa->n_mos_dirty = 0U;
        goto snap_free;
    }

    /* Build snapshot dsl_dataset_phys_t sharing ds->ds_phys.bp at synced_txg! */
    mb_zfs_dsl_dataset_t sds = ds->ds_phys;
    sds.prev_snap_obj = ds->ds_phys.prev_snap_obj;
    sds.prev_snap_txg = ds->ds_phys.prev_snap_txg;
    sds.next_snap_obj = ds->ds_objnum;
    sds.snapnames_zapobj = 0ULL;
    sds.num_children = 1ULL;
    sds.creation_txg = synced_txg;
    sds.unique_bytes = 0ULL;
    sds.guid = (ds->ds_phys.guid ^ (snap_obj * 0x9e3779b97f4a7c15ULL)) | 1ULL;
    sds.fsid_guid = (ds->ds_phys.fsid_guid ^ (snap_obj * 0xbf58476d1ce4e5b9ULL)) | 1ULL;

    memset(snap_dn, 0, sizeof(*snap_dn));
    snap_dn->type = MB_ZFS_DMU_OT_DSL_DATASET;
    snap_dn->nlevels = 1U;
    snap_dn->nblkptr = 1U;
    snap_dn->bonustype = MB_ZFS_DMU_OT_DSL_DATASET;
    snap_dn->checksum = MB_ZFS_CKSUM_FLETCHER_4;
    snap_dn->compress = MB_ZFS_COMP_OFF;
    snap_dn->flags = MB_ZFS_DNODE_FLAG_USED_BYTES;
    snap_dn->datablkszsec = 1U;
    snap_dn->bonuslen = 320U;
    snap_dn->blkptr[0].is_hole = true;
    memcpy(snap_dn->bonus, ds->ds_bonus_raw, 320U);
    mb_zfs_encode_dsl_dataset(&sds, (mb_mut_span_t){ .ptr = snap_dn->bonus, .len = 320U });
    wr64le(snap_dn->bonus + 64U, snap_dl_obj);
    wr64le(snap_dn->bonus + 256U, 0ULL);
    zfs_queue_mos_dirty(spa, snap_obj, snap_dn);

    /* Update ds->ds_phys.snapnames_zapobj ZAP in MOS with snap_name -> snap_obj. */
    if (ds->ds_phys.snapnames_zapobj != 0ULL &&
        mb_is_ok(zfs_objset_get_dnode(spa, &spa->mos, ds->ds_phys.snapnames_zapobj, zap_dn, ctx))) {
        uint32_t zbsz = (uint32_t)zap_dn->datablkszsec << 9;
        if (zbsz < 512U || zbsz > 16384U) {
            zbsz = 512U;
        }
        uint8_t *zbuf = (uint8_t *)mb_kmalloc(zbsz, 64U);
        if (zbuf == nullptr) {
            err = MB_ENOMEM;
        } else {
            if (mb_is_err(zfs_dnode_read_block(spa, zap_dn, 0ULL, zbuf, zbsz, ctx))) {
                mb_zfs_mzap_init((mb_mut_span_t){ .ptr = zbuf, .len = zbsz }, 0x2f52ab2abULL);
            }
            err = mb_zfs_mzap_set((mb_mut_span_t){ .ptr = zbuf, .len = zbsz }, snap_name, snap_obj);
            if (mb_is_ok(err)) {
                mb_zfs_blkptr_t zbp = {};
                err = zfs_zio_write_cow(spa, zbuf, zbsz, MB_ZFS_DMU_OT_DSL_DS_SNAP_MAP, 0U,
                                        MB_ZFS_COMP_OFF, MB_ZFS_CKSUM_FLETCHER_4, txg, 1ULL, false,
                                        0U, 0ULL, 0U, &zbp, ctx);
                if (mb_is_ok(err)) {
                    err = zfs_dnode_set_bp(spa, zap_dn, 0ULL, &zbp, txg, 0ULL, nullptr, ctx);
                    if (mb_is_ok(err)) {
                        zfs_queue_mos_dirty(spa, ds->ds_phys.snapnames_zapobj, zap_dn);
                    }
                }
            }
            mb_kfree(zbuf, zbsz, 64U);
        }
    }

    /* Update head dsl_dataset_phys_t in MOS WITHOUT rewriting ds->ds_phys.bp! */
    if (mb_is_ok(err)) {
        ds->ds_phys.prev_snap_obj = snap_obj;
        ds->ds_phys.prev_snap_txg = synced_txg;
        ds->ds_phys.unique_bytes = 0ULL;
        err = zfs_objset_get_dnode(spa, &spa->mos, ds->ds_objnum, zap_dn, ctx);
        if (mb_is_ok(err)) {
            mb_zfs_encode_dsl_dataset(
                &ds->ds_phys,
                (mb_mut_span_t){ .ptr = ds->ds_bonus_raw, .len = sizeof(ds->ds_bonus_raw) });
            wr64le(ds->ds_bonus_raw + 64U, head_dl_obj);
            size_t clen = zap_dn->bonuslen <= sizeof(ds->ds_bonus_raw) ? zap_dn->bonuslen
                                                                       : sizeof(ds->ds_bonus_raw);
            memcpy(zap_dn->bonus, ds->ds_bonus_raw, clen);
            zfs_queue_mos_dirty(spa, ds->ds_objnum, zap_dn);
        }
    }

    if (mb_is_ok(err)) {
        err = zfs_spa_commit_mos_and_ub(spa, txg, ctx);
    }

snap_free:
    zfs_free_dn(snap_dn);
    zfs_free_dn(zap_dn);
snap_out:
    mb_spin_lock(&spa->txg_spin);
    spa->txg_state = MB_ZFS_TXG_OPEN;
    mb_spin_unlock(&spa->txg_spin);
    mb_sleeplock_unlock(&spa->txg_lock);
    mb_sleeplock_unlock(&spa->dsl_lock);
    return err;
}

mb_errno_t zfs_clone_create(zfs_mount_t *MB_NONNULL zm, const char *MB_NONNULL snap_name,
                            const char *MB_NONNULL clone_name, mb_sleepable_t *MB_NONNULL ctx)
    MB_REQUIRES(ctx) MB_REQUIRES(!&g_zbc_lock) {
    if (zm->read_only || zm->spa->read_only || snap_name[0] == '\0' || clone_name[0] == '\0') {
        return MB_EROFS;
    }
    mb_errno_t err = zfs_txg_sync(zm, ctx);
    if (mb_is_err(err)) {
        return err;
    }

    zfs_spa_t *spa = zm->spa;
    zfs_ds_ctx_t *ds = &zm->main_ds;
    if (ds->ds_phys.snapnames_zapobj == 0ULL || ds->dir_phys.child_dir_zapobj == 0ULL) {
        return MB_ENOENT;
    }

    mb_sleeplock_lock(&spa->dsl_lock, ctx);
    mb_sleeplock_lock(&spa->txg_lock, ctx);

    mb_spin_lock(&spa->txg_spin);
    uint64_t txg = spa->open_txg;
    spa->txg_state = MB_ZFS_TXG_QUIESCING;
    while (spa->txg_writers > 0U) {
        mb_wait_sleep(&spa->txg_spin, &spa->txg_waiters, 0ULL, ctx);
    }
    spa->open_txg = txg + 1ULL;
    spa->txg_state = MB_ZFS_TXG_SYNCING;
    mb_spin_unlock(&spa->txg_spin);

    mb_zfs_dnode_t *dn = zfs_alloc_dn();
    mb_zfs_dnode_t *snap_dn = zfs_alloc_dn();
    if (dn == nullptr || snap_dn == nullptr) {
        zfs_free_dn(dn);
        zfs_free_dn(snap_dn);
        err = MB_ENOMEM;
        goto clone_out;
    }

    uint64_t snap_obj = 0ULL;
    err = zfs_objset_get_dnode(spa, &spa->mos, ds->ds_phys.snapnames_zapobj, dn, ctx);
    if (mb_is_ok(err)) {
        err = zfs_zap_lookup(spa, dn, snap_name, 8U, 1U, &snap_obj, nullptr, ctx);
    }
    if (mb_is_ok(err)) {
        err = zfs_objset_get_dnode(spa, &spa->mos, snap_obj, snap_dn, ctx);
    }
    if (mb_is_err(err)) {
        goto clone_free;
    }

    mb_zfs_dsl_dataset_t sds = {};
    size_t sblen = snap_dn->bonuslen <= sizeof(snap_dn->bonus) ? snap_dn->bonuslen
                                                               : sizeof(snap_dn->bonus);
    (void)mb_zfs_parse_dsl_dataset((mb_span_t){ .ptr = snap_dn->bonus, .len = sblen }, &sds);

    /* Allocate 6 MOS objects: dir, head_ds, props_zap, child_dir_zap, snapnames_zap, deadlist. */
    uint64_t c_dir_obj = 0ULL, c_ds_obj = 0ULL, c_props_zap = 0ULL;
    uint64_t c_child_zap = 0ULL, c_snap_zap = 0ULL, c_dl_obj = 0ULL;
    err = zfs_alloc_mos_obj(spa, &c_dir_obj, ctx);
    if (mb_is_ok(err)) {
        zfs_queue_mos_dirty(spa, c_dir_obj, dn);
        err = zfs_alloc_mos_obj(spa, &c_ds_obj, ctx);
    }
    if (mb_is_ok(err)) {
        zfs_queue_mos_dirty(spa, c_ds_obj, dn);
        err = zfs_alloc_mos_obj(spa, &c_props_zap, ctx);
    }
    if (mb_is_ok(err)) {
        zfs_queue_mos_dirty(spa, c_props_zap, dn);
        err = zfs_alloc_mos_obj(spa, &c_child_zap, ctx);
    }
    if (mb_is_ok(err)) {
        zfs_queue_mos_dirty(spa, c_child_zap, dn);
        err = zfs_alloc_mos_obj(spa, &c_snap_zap, ctx);
    }
    if (mb_is_ok(err)) {
        zfs_queue_mos_dirty(spa, c_snap_zap, dn);
        err = zfs_alloc_mos_obj(spa, &c_dl_obj, ctx);
    }
    if (mb_is_err(err)) {
        spa->n_mos_dirty = 0U;
        goto clone_free;
    }

    /* Create empty props (0x0f), child_dir (0x0d), snapnames (0x0e), and deadlist (0x32/0x33). */
    uint64_t empty_bp = 0ULL;
    err = zfs_ensure_empty_bpobj(spa, &empty_bp, ctx);
    if (mb_is_ok(err)) {
        err = zfs_create_empty_mzap_obj(spa, c_props_zap, 0x0fU, 0U, 0U, txg, ctx);
    }
    if (mb_is_ok(err)) {
        err = zfs_create_empty_mzap_obj(spa, c_child_zap, MB_ZFS_DMU_OT_DSL_DIR_CHILD_MAP, 0U, 0U,
                                        txg, ctx);
    }
    if (mb_is_ok(err)) {
        err = zfs_create_empty_mzap_obj(spa, c_snap_zap, MB_ZFS_DMU_OT_DSL_DS_SNAP_MAP, 0U, 0U,
                                        txg, ctx);
    }
    if (mb_is_ok(err)) {
        err = zfs_create_deadlist_obj(spa, c_dl_obj, empty_bp, true, txg, ctx);
    }
    if (mb_is_ok(err)) {
        /* Clone dsl_dir_phys_t. */
        mb_zfs_dsl_dir_t cdir = {};
        cdir.creation_time = spa->ub.timestamp + 1ULL;
        cdir.head_dataset_obj = c_ds_obj;
        cdir.parent_obj = ds->dir_objnum;
        cdir.origin_obj = snap_obj;
        cdir.child_dir_zapobj = c_child_zap;
        cdir.props_zapobj = c_props_zap;

        memset(dn, 0, sizeof(*dn));
        dn->type = MB_ZFS_DMU_OT_DSL_DIR;
        dn->nlevels = 1U;
        dn->nblkptr = 1U;
        dn->bonustype = MB_ZFS_DMU_OT_DSL_DIR;
        dn->checksum = MB_ZFS_CKSUM_FLETCHER_4;
        dn->compress = MB_ZFS_COMP_OFF;
        dn->flags = MB_ZFS_DNODE_FLAG_USED_BYTES;
        dn->datablkszsec = 1U;
        dn->bonuslen = 256U;
        dn->blkptr[0].is_hole = true;
        mb_zfs_encode_dsl_dir(&cdir, (mb_mut_span_t){ .ptr = dn->bonus, .len = 256U });
        wr64le(dn->bonus + 96U, 1ULL); /* DD_FLAG_USED_BREAKDOWN */
        zfs_queue_mos_dirty(spa, c_dir_obj, dn);

        /* Clone dsl_dataset_phys_t sharing snapshot's bp. */
        mb_zfs_dsl_dataset_t cds = sds;
        cds.dir_obj = c_dir_obj;
        cds.prev_snap_obj = snap_obj;
        cds.prev_snap_txg = sds.creation_txg;
        cds.next_snap_obj = 0ULL;
        cds.snapnames_zapobj = c_snap_zap;
        cds.num_children = 0ULL;
        cds.creation_txg = txg;
        cds.unique_bytes = 0ULL;
        cds.guid = (sds.guid ^ (c_ds_obj * 0x9e3779b97f4a7c15ULL)) | 1ULL;
        cds.fsid_guid = (sds.fsid_guid ^ (c_ds_obj * 0xbf58476d1ce4e5b9ULL)) | 1ULL;

        memset(dn, 0, sizeof(*dn));
        dn->type = MB_ZFS_DMU_OT_DSL_DATASET;
        dn->nlevels = 1U;
        dn->nblkptr = 1U;
        dn->bonustype = MB_ZFS_DMU_OT_DSL_DATASET;
        dn->checksum = MB_ZFS_CKSUM_FLETCHER_4;
        dn->compress = MB_ZFS_COMP_OFF;
        dn->flags = MB_ZFS_DNODE_FLAG_USED_BYTES;
        dn->datablkszsec = 1U;
        dn->bonuslen = 320U;
        dn->blkptr[0].is_hole = true;
        mb_zfs_encode_dsl_dataset(&cds, (mb_mut_span_t){ .ptr = dn->bonus, .len = 320U });
        wr64le(dn->bonus + 64U, c_dl_obj);
        wr64le(dn->bonus + 256U, 0ULL);
        zfs_queue_mos_dirty(spa, c_ds_obj, dn);

        /* Increment snapshot's num_children and queue updated snap_dn in MOS. */
        sds.num_children++;
        mb_zfs_encode_dsl_dataset(&sds, (mb_mut_span_t){ .ptr = snap_dn->bonus, .len = 320U });
        zfs_queue_mos_dirty(spa, snap_obj, snap_dn);

        /* Register clone_name -> c_dir_obj in parent's child_dir_zapobj. */
        if (mb_is_ok(
                zfs_objset_get_dnode(spa, &spa->mos, ds->dir_phys.child_dir_zapobj, dn, ctx))) {
            uint32_t zbsz = (uint32_t)dn->datablkszsec << 9;
            if (zbsz < 512U || zbsz > 16384U) {
                zbsz = 512U;
            }
            uint8_t *zbuf = (uint8_t *)mb_kmalloc(zbsz, 64U);
            if (zbuf == nullptr) {
                err = MB_ENOMEM;
            } else {
                if (mb_is_err(zfs_dnode_read_block(spa, dn, 0ULL, zbuf, zbsz, ctx))) {
                    mb_zfs_mzap_init((mb_mut_span_t){ .ptr = zbuf, .len = zbsz }, 0x2f52ab2abULL);
                }
                err = mb_zfs_mzap_set((mb_mut_span_t){ .ptr = zbuf, .len = zbsz }, clone_name,
                                      c_dir_obj);
                if (mb_is_ok(err)) {
                    mb_zfs_blkptr_t zbp = {};
                    err = zfs_zio_write_cow(spa, zbuf, zbsz, MB_ZFS_DMU_OT_DSL_DIR_CHILD_MAP, 0U,
                                            MB_ZFS_COMP_OFF, MB_ZFS_CKSUM_FLETCHER_4, txg, 1ULL,
                                            false, 0U, 0ULL, 0U, &zbp, ctx);
                    if (mb_is_ok(err)) {
                        err = zfs_dnode_set_bp(spa, dn, 0ULL, &zbp, txg, 0ULL, nullptr, ctx);
                        if (mb_is_ok(err)) {
                            zfs_queue_mos_dirty(spa, ds->dir_phys.child_dir_zapobj, dn);
                        }
                    }
                }
                mb_kfree(zbuf, zbsz, 64U);
            }
        }
    }

    if (mb_is_ok(err)) {
        err = zfs_spa_commit_mos_and_ub(spa, txg, ctx);
    }

clone_free:
    zfs_free_dn(dn);
    zfs_free_dn(snap_dn);
clone_out:
    mb_spin_lock(&spa->txg_spin);
    spa->txg_state = MB_ZFS_TXG_OPEN;
    mb_spin_unlock(&spa->txg_spin);
    mb_sleeplock_unlock(&spa->txg_lock);
    mb_sleeplock_unlock(&spa->dsl_lock);
    return err;
}

/* ---------------- Online Scrub & Mirror Self-Healing Repair ---------------- */

static void zfs_scrub_bp(zfs_spa_t *MB_NONNULL spa, const mb_zfs_blkptr_t *MB_NONNULL bp,
                         uint32_t depth, mb_sleepable_t *MB_NONNULL ctx) MB_REQUIRES(ctx) {
    if (bp->is_hole || bp->embedded || depth > 6U || !bp->dva[0].valid || bp->psize == 0U ||
        bp->psize > MB_ZFS_MAX_BLOCK_SIZE) {
        return;
    }
    atomic_fetch_add_explicit(&g_zfs_scrub_blocks, 1ULL, memory_order_relaxed);

    uint8_t *raw = (uint8_t *)mb_kmalloc(bp->psize, 64U);
    uint8_t *good = (uint8_t *)mb_kmalloc(bp->psize, 64U);
    if (raw == nullptr || good == nullptr) {
        if (raw != nullptr) {
            mb_kfree(raw, bp->psize, 64U);
        }
        if (good != nullptr) {
            mb_kfree(good, bp->psize, 64U);
        }
        return;
    }

    bool have_good = false;
    bool bad_copy[3][ZFS_MAX_LEAVES] = {};
    zfs_top_vdev_t *dva_tops[3] = {};

    /* Verify every valid DVA (including ditto copies) across every healthy mirror leaf! */
    for (size_t d = 0U; d < 3U; d++) {
        if (!bp->dva[d].valid || bp->dva[d].gang || bp->dva[d].asize == 0U) {
            continue;
        }
        zfs_top_vdev_t *top = nullptr;
        for (uint32_t t = 0U; t < spa->n_tops; t++) {
            if (spa->tops[t].top_id == bp->dva[d].vdev) {
                top = &spa->tops[t];
                break;
            }
        }
        dva_tops[d] = top;
        if (top == nullptr) {
            continue;
        }
        uint64_t phys_off = MB_ZFS_VDEV_LABEL_START_SIZE + bp->dva[d].offset;
        for (uint32_t l = 0U; l < top->n_leaves; l++) {
            zfs_leaf_t *leaf = &top->leaves[l];
            if (leaf->pp == nullptr || leaf->state != MB_ZFS_VDEV_HEALTHY) {
                continue;
            }
            if (mb_is_ok(zfs_read_phys_aligned(leaf->pp, phys_off, raw, bp->psize, ctx)) &&
                mb_zfs_verify_bp_cksum(bp, (mb_span_t){ .ptr = raw, .len = bp->psize },
                                       spa->has_salt ? spa->salt : nullptr)) {
                if (!have_good) {
                    memcpy(good, raw, bp->psize);
                    have_good = true;
                }
            } else {
                bad_copy[d][l] = true;
                leaf->cksum_errors++;
                atomic_fetch_add_explicit(&g_zfs_cksum_errors, 1ULL, memory_order_relaxed);
            }
        }
    }

    if (!have_good) {
        atomic_fetch_add_explicit(&g_zfs_scrub_errors, 1ULL, memory_order_relaxed);
        mb_kfree(raw, bp->psize, 64U);
        mb_kfree(good, bp->psize, 64U);
        return;
    }

    /* Heal every corrupted DVA & mirror leg on RW pools! */
    if (!spa->read_only) {
        for (size_t d = 0U; d < 3U; d++) {
            zfs_top_vdev_t *top = dva_tops[d];
            if (top == nullptr) {
                continue;
            }
            uint64_t phys_off = MB_ZFS_VDEV_LABEL_START_SIZE + bp->dva[d].offset;
            for (uint32_t l = 0U; l < top->n_leaves; l++) {
                if (bad_copy[d][l] && top->leaves[l].pp != nullptr &&
                    top->leaves[l].state == MB_ZFS_VDEV_HEALTHY) {
                    if (mb_is_ok(zfs_write_phys_aligned(top->leaves[l].pp, phys_off, good,
                                                        bp->psize, ctx))) {
                        atomic_fetch_add_explicit(&g_zfs_repaired_blocks, 1ULL,
                                                  memory_order_relaxed);
                    }
                }
            }
        }
    }

    /* Recurse into indirect blocks. */
    if (bp->level > 0U && bp->lsize <= 131072U) {
        uint8_t *ind = (uint8_t *)mb_kmalloc(bp->lsize, 64U);
        if (ind != nullptr) {
            if (mb_is_ok(zfs_zio_read(spa, bp, ind, bp->lsize, ctx))) {
                uint32_t n = bp->lsize / MB_ZFS_BLKPTR_SIZE;
                for (uint32_t i = 0U; i < n; i++) {
                    mb_zfs_blkptr_t child = {};
                    if (mb_is_ok(mb_zfs_parse_blkptr(
                            (mb_span_t){ .ptr = ind + (size_t)i * MB_ZFS_BLKPTR_SIZE,
                                         .len = MB_ZFS_BLKPTR_SIZE },
                            &child)) &&
                        !child.is_hole) {
                        zfs_scrub_bp(spa, &child, depth + 1U, ctx);
                    }
                }
            }
            mb_kfree(ind, bp->lsize, 64U);
        }
    }

    mb_kfree(raw, bp->psize, 64U);
    mb_kfree(good, bp->psize, 64U);
}

static void zfs_scrub_dnode(zfs_spa_t *MB_NONNULL spa, const mb_zfs_dnode_t *MB_NONNULL dn,
                            mb_sleepable_t *MB_NONNULL ctx) MB_REQUIRES(ctx) {
    for (uint8_t i = 0U; i < dn->nblkptr && i < 3U; i++) {
        if (!dn->blkptr[i].is_hole) {
            zfs_scrub_bp(spa, &dn->blkptr[i], 0U, ctx);
        }
    }
    if (dn->has_spill && !dn->spill_bp.is_hole) {
        zfs_scrub_bp(spa, &dn->spill_bp, 0U, ctx);
    }
}

mb_errno_t zfs_scrub_spa(zfs_spa_t *MB_NONNULL spa, mb_sleepable_t *MB_NONNULL ctx)
    MB_REQUIRES(ctx) {
    uint64_t b0 = atomic_load_explicit(&g_zfs_scrub_blocks, memory_order_relaxed);
    uint64_t e0 = atomic_load_explicit(&g_zfs_scrub_errors, memory_order_relaxed);
    spa->scan_state = 1ULL;
    zfs_scrub_bp(spa, &spa->ub.rootbp, 0U, ctx);
    zfs_scrub_dnode(spa, &spa->mos.meta_dnode, ctx);

    mb_zfs_dnode_t *dn = zfs_alloc_dn();
    if (dn != nullptr) {
        uint64_t mos_max = (spa->mos.meta_dnode.maxblkid + 1ULL) * 32ULL;
        if (mos_max > 1024ULL) {
            mos_max = 1024ULL;
        }
        for (uint64_t obj = 1ULL; obj < mos_max; obj++) {
            if (mb_is_ok(zfs_objset_get_dnode(spa, &spa->mos, obj, dn, ctx)) &&
                dn->type != MB_ZFS_DMU_OT_NONE) {
                zfs_scrub_dnode(spa, dn, ctx);
                if (dn->bonustype == MB_ZFS_DMU_OT_DSL_DATASET && dn->bonuslen >= 128U) {
                    mb_zfs_dsl_dataset_t ds = {};
                    if (mb_is_ok(mb_zfs_parse_dsl_dataset(
                            (mb_span_t){ .ptr = dn->bonus, .len = dn->bonuslen }, &ds)) &&
                        !ds.bp.is_hole) {
                        zfs_scrub_bp(spa, &ds.bp, 0U, ctx);
                        uint8_t *osraw = (uint8_t *)mb_kmalloc(MB_ZFS_OBJSET_SIZE, 64U);
                        mb_zfs_objset_t *os = (mb_zfs_objset_t *)mb_kmalloc(
                            sizeof(mb_zfs_objset_t), alignof(mb_zfs_objset_t));
                        if (osraw != nullptr && os != nullptr) {
                            memset(os, 0, sizeof(*os));
                            if (mb_is_ok(zfs_zio_read(spa, &ds.bp, osraw, MB_ZFS_OBJSET_SIZE, ctx)) &&
                                mb_is_ok(mb_zfs_parse_objset(
                                    (mb_span_t){ .ptr = osraw, .len = MB_ZFS_OBJSET_SIZE }, os))) {
                                zfs_scrub_dnode(spa, &os->meta_dnode, ctx);
                                uint64_t max_o = (os->meta_dnode.maxblkid + 1ULL) * 32ULL;
                                if (max_o > 1024ULL) {
                                    max_o = 1024ULL;
                                }
                                mb_zfs_dnode_t *fdn = zfs_alloc_dn();
                                if (fdn != nullptr) {
                                    for (uint64_t o2 = 1ULL; o2 < max_o; o2++) {
                                        if (mb_is_ok(zfs_objset_get_dnode(spa, os, o2, fdn, ctx)) &&
                                            fdn->type != MB_ZFS_DMU_OT_NONE) {
                                            zfs_scrub_dnode(spa, fdn, ctx);
                                        }
                                    }
                                    zfs_free_dn(fdn);
                                }
                            }
                        }
                        if (os != nullptr) {
                            mb_kfree(os, sizeof(mb_zfs_objset_t), alignof(mb_zfs_objset_t));
                        }
                        if (osraw != nullptr) {
                            mb_kfree(osraw, MB_ZFS_OBJSET_SIZE, 64U);
                        }
                    }
                }
            }
        }
        zfs_free_dn(dn);
    }
    if (!spa->read_only) {
        (void)zfs_flush_all_leaves(spa, ctx);
    }
    spa->scan_state = 2ULL;
    spa->last_scrubbed_txg = spa->ub.txg;
    spa->scan_examined =
        (atomic_load_explicit(&g_zfs_scrub_blocks, memory_order_relaxed) - b0) * 4096ULL;
    spa->scan_errors = atomic_load_explicit(&g_zfs_scrub_errors, memory_order_relaxed) - e0;
    return MB_OK;
}

mb_errno_t zfs_scrub_pool(zfs_mount_t *MB_NONNULL zm, mb_sleepable_t *MB_NONNULL ctx)
    MB_REQUIRES(ctx) {
    return zfs_scrub_spa(zm->spa, ctx);
}

/* ---------------- Explicit TRIM Pass (MB_BIO_DELETE) ---------------- */

mb_errno_t zfs_trim_spa(zfs_spa_t *MB_NONNULL spa, mb_sleepable_t *MB_NONNULL ctx)
    MB_REQUIRES(ctx) {
    if (spa->read_only || !spa->rw_capable) {
        return MB_EROFS;
    }
    mb_sleeplock_lock(&spa->txg_lock, ctx);
    for (uint32_t t = 0U; t < spa->n_tops; t++) {
        zfs_top_vdev_t *top = &spa->tops[t];
        for (uint32_t m = 0U; m < top->n_ms; m++) {
            const mb_zfs_range_tree_t *rt = &top->ms_rt[m];
            for (size_t s = 0U; s < rt->count; s++) {
                uint64_t off = rt->segs[s].start;
                uint64_t rem = rt->segs[s].len;
                while (rem > 0ULL) {
                    size_t chunk = (rem > 1048576ULL) ? 1048576U : (size_t)rem;
                    for (uint32_t l = 0U; l < top->n_leaves; l++) {
                        zfs_leaf_t *leaf = &top->leaves[l];
                        if (leaf->pp != nullptr && leaf->state == MB_ZFS_VDEV_HEALTHY) {
                            if (mb_is_ok(mb_geom_io(leaf->pp, MB_BIO_DELETE,
                                                    MB_ZFS_VDEV_LABEL_START_SIZE + off, nullptr,
                                                    chunk, ctx))) {
                                atomic_fetch_add_explicit(&g_zfs_trim_bytes, chunk,
                                                          memory_order_relaxed);
                            }
                        }
                    }
                    off += chunk;
                    rem -= chunk;
                }
            }
        }
    }
    mb_sleeplock_unlock(&spa->txg_lock);
    return MB_OK;
}

mb_errno_t zfs_trim_pool(zfs_mount_t *MB_NONNULL zm, mb_sleepable_t *MB_NONNULL ctx)
    MB_REQUIRES(ctx) {
    return zfs_trim_spa(zm->spa, ctx);
}

/* ---------------- Minimal In-Pool ZIL (Z2b) ---------------- */

void zfs_zil_destroy(zfs_mount_t *MB_NONNULL zm) {
    if (zm->zil.blk_buf != nullptr) {
        mb_kfree(zm->zil.blk_buf, zm->zil.blk_size, 64U);
        zm->zil.blk_buf = nullptr;
        zm->zil.blk_size = 0U;
    }
    zm->zil.has_prealloc_blk = false;
    zm->zil.state = MB_ZFS_ZIL_IDLE;
}

mb_errno_t zfs_zil_log_and_commit(zfs_mount_t *MB_NONNULL zm, uint64_t txtype, mb_span_t payload,
                                  mb_sleepable_t *MB_NONNULL ctx) MB_REQUIRES(ctx)
    MB_REQUIRES(!&g_zbc_lock) {
    zfs_spa_t *spa = zm->spa;
    if (zm->read_only || spa->read_only || !spa->rw_capable) {
        return MB_EROFS;
    }

    /* Z2a mode: immediate TXG sync on fsync. */
    if (atomic_load_explicit(&g_zfs_zil_mode, memory_order_relaxed) == 0U) {
        return zfs_txg_sync(zm, ctx);
    }

    /* If payload is too large for a single ZIL chain block, fall back to clean TXG sync. */
    if (payload.len + 64U > ZFS_ZIL_BLK_SIZE - MB_ZFS_ZIL_CHAIN_HDR_SIZE) {
        return zfs_txg_sync(zm, ctx);
    }

    /* Ensure the dataset has a pre-allocated zh_log block recorded in its on-disk objset_phys_t. */
    if (!zm->zil.has_prealloc_blk) {
        if (zm->zil.blk_buf == nullptr) {
            zm->zil.blk_buf = (uint8_t *)mb_kmalloc(ZFS_ZIL_BLK_SIZE, 64U);
            if (zm->zil.blk_buf == nullptr) {
                return MB_ENOMEM;
            }
            zm->zil.blk_size = ZFS_ZIL_BLK_SIZE;
        }
        /* Pre-allocate the ZIL block and anchor its BP in objset_phys_t via one TXG sync! */
        uint32_t zv = 0U, zasize = 0U;
        uint64_t zoff = 0ULL;
        mb_sleeplock_lock(&spa->txg_lock, ctx);
        mb_errno_t aerr = zfs_alloc_extent(spa, ZFS_ZIL_BLK_SIZE, &zv, &zoff, &zasize);
        mb_sleeplock_unlock(&spa->txg_lock);
        if (mb_is_err(aerr)) {
            return zfs_txg_sync(zm, ctx);
        }
        zm->zil.next_blk_seq++;
        mb_zfs_zil_chain_init((mb_mut_span_t){ .ptr = zm->zil.blk_buf, .len = ZFS_ZIL_BLK_SIZE },
                              zm->zil.next_blk_seq);
        mb_zfs_blkptr_t zbp = {};
        zbp.dva[0] = (mb_zfs_dva_t){
            .vdev = zv,
            .asize = zasize,
            .offset = zoff,
            .gang = false,
            .valid = true,
        };
        zbp.lsize = ZFS_ZIL_BLK_SIZE;
        zbp.psize = ZFS_ZIL_BLK_SIZE;
        zbp.comp = MB_ZFS_COMP_OFF;
        zbp.cksum_alg = MB_ZFS_CKSUM_ZILOG2;
        zbp.obj_type = MB_ZFS_DMU_OT_INTENT_LOG;
        zbp.level = 0U;
        zbp.birth = spa->open_txg;
        zbp.fill = 0ULL;
        zbp.byteorder_le = true;
        zbp.cksum.word[0] = zm->main_ds.ds_phys.guid;
        zbp.cksum.word[1] = zm->main_ds.ds_objnum;
        zbp.cksum.word[2] = zm->zil.next_blk_seq;
        zbp.cksum.word[3] = 0ULL;

        mb_zfs_zil_chain_seal((mb_mut_span_t){ .ptr = zm->zil.blk_buf, .len = ZFS_ZIL_BLK_SIZE },
                              &zbp.cksum);
        mb_errno_t werr = zfs_write_top_vdev(spa, zv, zoff, zm->zil.blk_buf, ZFS_ZIL_BLK_SIZE, ctx);
        if (mb_is_err(werr)) {
            return werr;
        }
        /* Install zh_log in dataset objset_phys_t and commit TXG so crash recovery finds zh_log! */
        zm->main_ds.zil_hdr.claim_txg = 0ULL;
        zm->main_ds.zil_hdr.replay_seq = zm->zil.next_seq;
        zm->main_ds.zil_hdr.log_bp = zbp;
        zm->zil.active_bp = zbp;
        zm->zil.has_prealloc_blk = true;
        zm->zil.dirty_recs = false;
        /* Commit current dataset state while anchoring zh_log for fast subsequent fsyncs! */
        zm->dirty = true;
        mb_errno_t serr = zfs_txg_sync(zm, ctx);
        if (mb_is_err(serr)) {
            return serr;
        }
        atomic_fetch_add_explicit(&g_zfs_zil_commits, 1ULL, memory_order_relaxed);
        return MB_OK;
    }

    /* Fast path: append lr_t record to active ZIL block, seal ZILOG2, write + MB_BIO_FLUSH! */
    zm->zil.state = MB_ZFS_ZIL_COMMITTING;
    zm->zil.next_seq++;
    mb_errno_t err = mb_zfs_zil_chain_append(
        (mb_mut_span_t){ .ptr = zm->zil.blk_buf, .len = zm->zil.blk_size }, txtype, spa->open_txg,
        zm->zil.next_seq, payload);
    if (err.code == MB_ENOSPC.code) {
        zm->zil.state = MB_ZFS_ZIL_IDLE;
        return zfs_txg_sync(zm, ctx);
    }
    if (mb_is_err(err)) {
        zm->zil.state = MB_ZFS_ZIL_IDLE;
        return err;
    }
    mb_zfs_zil_chain_seal((mb_mut_span_t){ .ptr = zm->zil.blk_buf, .len = zm->zil.blk_size },
                          &zm->zil.active_bp.cksum);
    err = zfs_write_top_vdev(spa, zm->zil.active_bp.dva[0].vdev, zm->zil.active_bp.dva[0].offset,
                             zm->zil.blk_buf, zm->zil.blk_size, ctx);
    if (mb_is_ok(err)) {
        err = zfs_flush_all_leaves(spa, ctx);
    }
    zm->zil.dirty_recs = true;
    zm->zil.state = MB_ZFS_ZIL_IDLE;
    if (mb_is_ok(err)) {
        atomic_fetch_add_explicit(&g_zfs_zil_commits, 1ULL, memory_order_relaxed);
    }
    return err;
}

mb_errno_t zfs_zil_replay(zfs_mount_t *MB_NONNULL zm, mb_sleepable_t *MB_NONNULL ctx)
    MB_REQUIRES(ctx) MB_REQUIRES(!&g_zbc_lock) {
    zfs_ds_ctx_t *ds = &zm->main_ds;
    if (ds->zil_hdr.log_bp.is_hole || !ds->zil_hdr.log_bp.dva[0].valid) {
        return MB_OK;
    }
    uint32_t bsz = ds->zil_hdr.log_bp.psize;
    if (bsz < MB_ZFS_ZIL_CHAIN_HDR_SIZE || bsz > 131072U) {
        return MB_OK;
    }
    uint8_t *blk = (uint8_t *)mb_kmalloc(bsz, 64U);
    if (blk == nullptr) {
        return MB_ENOMEM;
    }
    zfs_spa_t *spa = zm->spa;
    zfs_top_vdev_t *top = nullptr;
    for (uint32_t t = 0U; t < spa->n_tops; t++) {
        if (spa->tops[t].top_id == ds->zil_hdr.log_bp.dva[0].vdev) {
            top = &spa->tops[t];
            break;
        }
    }
    bool valid = false;
    if (top != nullptr) {
        uint64_t phys_off = MB_ZFS_VDEV_LABEL_START_SIZE + ds->zil_hdr.log_bp.dva[0].offset;
        for (uint32_t l = 0U; l < top->n_leaves; l++) {
            zfs_leaf_t *leaf = &top->leaves[l];
            if (leaf->pp != nullptr && leaf->state == MB_ZFS_VDEV_HEALTHY &&
                mb_is_ok(zfs_read_phys_aligned(leaf->pp, phys_off, blk, bsz, ctx)) &&
                mb_zfs_zil_chain_verify((mb_span_t){ .ptr = blk, .len = bsz },
                                        &ds->zil_hdr.log_bp.cksum, nullptr, nullptr)) {
                valid = true;
                break;
            }
        }
    }
    if (!valid) {
        mb_kfree(blk, bsz, 64U);
        return MB_OK;
    }

    zm->zil.state = MB_ZFS_ZIL_REPLAYING;
    size_t off = MB_ZFS_ZIL_CHAIN_HDR_SIZE;
    uint64_t replayed = 0ULL;
    for (;;) {
        mb_zfs_zil_rec_t rec = {};
        bool eof = false;
        if (mb_is_err(mb_zfs_zil_chain_iter((mb_span_t){ .ptr = blk, .len = bsz }, &off, &rec,
                                            &eof)) ||
            eof) {
            break;
        }
        if (rec.seq <= ds->zil_hdr.replay_seq) {
            continue;
        }
        /* Replay TX_WRITE payload: [0..7]=objnum, [8..15]=offset, [16..23]=len, [24..]=data. */
        if (rec.txtype == (uint64_t)MB_ZFS_TX_WRITE && rec.payload != nullptr &&
            rec.payload_len >= 24U) {
            uint64_t obj = rd64le(rec.payload + 0U);
            uint64_t woff = rd64le(rec.payload + 8U);
            uint64_t wlen = rd64le(rec.payload + 16U);
            if (wlen <= rec.payload_len - 24U) {
                mb_vnode_t *vp = nullptr;
                if (mb_is_ok(zfs_vget(zm, ds, ZFS_NODE_REGULAR, obj, &vp, ctx)) && vp != nullptr) {
                    zfs_node_t *zn = (zfs_node_t *)vp->priv;
                    if (zn != nullptr && zn->vm_obj != nullptr && wlen > 0ULL) {
                        uint64_t end = woff + wlen;
                        if (end > zn->st.size) {
                            zn->st.size = end;
                            mb_vm_obj_resize(zn->vm_obj, (end + 4095ULL) / 4096ULL);
                        }
                        (void)mb_pcache_write(zn->vm_obj, woff, rec.payload + 24U, (size_t)wlen,
                                              ctx);
                        zn->data_dirty = true;
                        zn->dirty = true;
                        if (!zn->dirty_pin) {
                            zn->dirty_pin = true;
                            mb_vnode_retain(vp);
                        }
                        zm->dirty = true;
                    }
                    mb_vnode_release(vp);
                    replayed++;
                }
            }
        }
        if (rec.seq > zm->zil.next_seq) {
            zm->zil.next_seq = rec.seq;
        }
    }
    mb_kfree(blk, bsz, 64U);
    zm->zil.state = MB_ZFS_ZIL_IDLE;
    if (replayed > 0ULL) {
        atomic_fetch_add_explicit(&g_zfs_zil_replays, replayed, memory_order_relaxed);
        mb_logf("zfs-lite: replayed %llu ZIL record(s) on %s\n", (unsigned long long)replayed,
                zm->mnt->mountpoint);
        return zfs_txg_sync(zm, ctx);
    }
    return MB_OK;
}
