/* SPDX-License-Identifier: BSD-2-Clause */
/* Copyright (c) 2026, James R Kane */
/*
 * Layer 5 Typed Native ZFS-Lite Control Plane Engine (Track Z3,
 * docs/lld/zfs-control.md). Implements imported pool registry, SPA v5000
 * zpool create/import/export/destroy/scrub/trim/vdev ops, dataset/snapshot/
 * clone/rename/promote/rollback/property persistence, ARC-compatible telemetry,
 * and native zfs.ko lifecycle. Zero raw-boundary lines, zero wire ABI types.
 */

#include "zfs_priv.h"
#include <arch/platform.h>

/* ---------------- Helper Endianness & GUID Generator ---------------- */

static uint64_t ctl_rd64le(const uint8_t *MB_NONNULL p) {
    uint64_t lo = (uint64_t)p[0] | ((uint64_t)p[1] << 8) | ((uint64_t)p[2] << 16) |
                  ((uint64_t)p[3] << 24);
    uint64_t hi = (uint64_t)p[4] | ((uint64_t)p[5] << 8) | ((uint64_t)p[6] << 16) |
                  ((uint64_t)p[7] << 24);
    return lo | (hi << 32);
}

static void ctl_wr64le(uint8_t *MB_NONNULL p, uint64_t v) {
    for (size_t i = 0U; i < 8U; i++) {
        p[i] = (uint8_t)((v >> (i * 8U)) & 0xffULL);
    }
}

static atomic_uint_least64_t g_zfs_guid_rng = 0x9e3779b97f4a7c15ULL;

static uint64_t zfs_next_guid(void) {
    uint64_t x = atomic_fetch_add_explicit(&g_zfs_guid_rng, 0x9e3779b97f4a7c15ULL,
                                           memory_order_relaxed) ^
                 arch_ticks_now();
    x ^= x >> 30;
    x *= 0xbf58476d1ce4e5b9ULL;
    x ^= x >> 27;
    x *= 0x94d049bb133111ebULL;
    x ^= x >> 31;
    return (x == 0ULL) ? 0x5a46534c49544501ULL : x;
}

static uint64_t zfs_now_sec(void) {
    uint64_t ns = mb_now_ns();
    uint64_t base = 1798746000ULL; /* 2026-12-31 epoch baseline */
    return base + (ns / 1000000000ULL);
}

/* ---------------- Tunables, Module Hook & History Ring ---------------- */

static atomic_uint_least32_t g_zfs_txg_timeout = 5U;
static atomic_uint_least64_t g_zfs_dirty_data_max = 64ULL * 1024ULL * 1024ULL;
static atomic_uint_least32_t g_zfs_trim_enabled = 1U;

static const mb_cdev_ops_t *MB_NULLABLE g_zfs_cdev_ops = nullptr;
static mb_lease_t *MB_NULLABLE g_zfs_mod_lease = nullptr;
static mb_lease_t *MB_NULLABLE g_zfs_builtin_lease = nullptr;
static bool g_zfs_dev_registered = false;

constexpr size_t ZFS_HIST_MAX = 64U;
typedef struct {
    uint64_t time_sec;
    char msg[192];
} zfs_hist_entry_t;

static mb_spinlock_t g_zfs_hist_lock = MB_SPINLOCK_INIT_RANK(MB_RANK_VFS);
static zfs_hist_entry_t g_zfs_hist[ZFS_HIST_MAX] MB_GUARDED_BY(g_zfs_hist_lock);
static size_t g_zfs_hist_count MB_GUARDED_BY(g_zfs_hist_lock) = 0U;

void mb_zfs_pool_log_history(const char *MB_NONNULL msg) MB_REQUIRES(!&g_zfs_hist_lock) {
    if (msg[0] == '\0') {
        return;
    }
    mb_spin_lock(&g_zfs_hist_lock);
    size_t idx = g_zfs_hist_count % ZFS_HIST_MAX;
    g_zfs_hist[idx].time_sec = zfs_now_sec();
    size_t n = strnlen(msg, sizeof(g_zfs_hist[idx].msg) - 1U);
    memcpy(g_zfs_hist[idx].msg, msg, n);
    g_zfs_hist[idx].msg[n] = '\0';
    g_zfs_hist_count++;
    mb_spin_unlock(&g_zfs_hist_lock);
}

size_t mb_zfs_pool_get_history_entry(size_t index, char *MB_NONNULL out_msg, size_t cap,
                                     uint64_t *MB_NONNULL out_time)
    MB_REQUIRES(!&g_zfs_hist_lock) {
    mb_spin_lock(&g_zfs_hist_lock);
    size_t total = (g_zfs_hist_count < ZFS_HIST_MAX) ? g_zfs_hist_count : ZFS_HIST_MAX;
    if (index >= total || cap == 0U) {
        mb_spin_unlock(&g_zfs_hist_lock);
        return 0U;
    }
    size_t start = (g_zfs_hist_count > ZFS_HIST_MAX) ? (g_zfs_hist_count - ZFS_HIST_MAX) : 0U;
    size_t slot = (start + index) % ZFS_HIST_MAX;
    size_t n = strnlen(g_zfs_hist[slot].msg, cap - 1U);
    memcpy(out_msg, g_zfs_hist[slot].msg, n);
    out_msg[n] = '\0';
    *out_time = g_zfs_hist[slot].time_sec;
    mb_spin_unlock(&g_zfs_hist_lock);
    return n;
}

uint32_t mb_zfs_txg_timeout_get(void) {
    return atomic_load_explicit(&g_zfs_txg_timeout, memory_order_relaxed);
}

void mb_zfs_txg_timeout_set(uint32_t secs) {
    if (secs < 1U) {
        secs = 1U;
    }
    if (secs > 60U) {
        secs = 60U;
    }
    atomic_store_explicit(&g_zfs_txg_timeout, secs, memory_order_relaxed);
}

uint64_t mb_zfs_dirty_data_max_get(void) {
    return atomic_load_explicit(&g_zfs_dirty_data_max, memory_order_relaxed);
}

void mb_zfs_dirty_data_max_set(uint64_t bytes) {
    if (bytes < 4ULL * 1024ULL * 1024ULL) {
        bytes = 4ULL * 1024ULL * 1024ULL;
    }
    if (bytes > 512ULL * 1024ULL * 1024ULL) {
        bytes = 512ULL * 1024ULL * 1024ULL;
    }
    atomic_store_explicit(&g_zfs_dirty_data_max, bytes, memory_order_relaxed);
}

bool mb_zfs_trim_enabled_get(void) {
    return atomic_load_explicit(&g_zfs_trim_enabled, memory_order_relaxed) != 0U;
}

void mb_zfs_trim_enabled_set(bool en) {
    atomic_store_explicit(&g_zfs_trim_enabled, en ? 1U : 0U, memory_order_relaxed);
}

/* ---------------- Imported Pool Registry ---------------- */

static mb_spinlock_t g_zfs_pools_lock = MB_SPINLOCK_INIT_RANK(MB_RANK_VFS);
static zfs_spa_t *MB_NULLABLE g_zfs_pools[MB_ZFS_CTL_MAX_POOLS] MB_GUARDED_BY(g_zfs_pools_lock);
static uint64_t g_zfs_config_gen MB_GUARDED_BY(g_zfs_pools_lock) = 1ULL;

zfs_spa_t *MB_NULLABLE zfs_pool_registry_find_by_name(const char *MB_NONNULL name)
    MB_REQUIRES(!&g_zfs_pools_lock) {
    zfs_spa_t *found = nullptr;
    mb_spin_lock(&g_zfs_pools_lock);
    for (size_t i = 0U; i < MB_ZFS_CTL_MAX_POOLS; i++) {
        if (g_zfs_pools[i] != nullptr && strcmp(g_zfs_pools[i]->name, name) == 0) {
            mb_ref_acquire(&g_zfs_pools[i]->refs);
            found = g_zfs_pools[i];
            break;
        }
    }
    mb_spin_unlock(&g_zfs_pools_lock);
    return found;
}

zfs_spa_t *MB_NULLABLE zfs_pool_registry_find_by_guid(uint64_t pool_guid)
    MB_REQUIRES(!&g_zfs_pools_lock) {
    zfs_spa_t *found = nullptr;
    mb_spin_lock(&g_zfs_pools_lock);
    for (size_t i = 0U; i < MB_ZFS_CTL_MAX_POOLS; i++) {
        if (g_zfs_pools[i] != nullptr && g_zfs_pools[i]->pool_guid == pool_guid) {
            mb_ref_acquire(&g_zfs_pools[i]->refs);
            found = g_zfs_pools[i];
            break;
        }
    }
    mb_spin_unlock(&g_zfs_pools_lock);
    return found;
}

void zfs_pool_registry_register(zfs_spa_t *MB_NONNULL spa) MB_REQUIRES(!&g_zfs_pools_lock) {
    mb_spin_lock(&g_zfs_pools_lock);
    for (size_t i = 0U; i < MB_ZFS_CTL_MAX_POOLS; i++) {
        if (g_zfs_pools[i] == spa ||
            (g_zfs_pools[i] != nullptr && g_zfs_pools[i]->pool_guid == spa->pool_guid)) {
            mb_spin_unlock(&g_zfs_pools_lock);
            return;
        }
    }
    for (size_t i = 0U; i < MB_ZFS_CTL_MAX_POOLS; i++) {
        if (g_zfs_pools[i] == nullptr) {
            mb_ref_acquire(&spa->refs);
            g_zfs_pools[i] = spa;
            g_zfs_config_gen++;
            break;
        }
    }
    mb_spin_unlock(&g_zfs_pools_lock);
}

static zfs_spa_t *MB_NULLABLE zfs_pool_registry_remove(const char *MB_NONNULL name)
    MB_REQUIRES(!&g_zfs_pools_lock) {
    zfs_spa_t *removed = nullptr;
    mb_spin_lock(&g_zfs_pools_lock);
    for (size_t i = 0U; i < MB_ZFS_CTL_MAX_POOLS; i++) {
        if (g_zfs_pools[i] != nullptr && strcmp(g_zfs_pools[i]->name, name) == 0) {
            removed = g_zfs_pools[i];
            g_zfs_pools[i] = nullptr;
            g_zfs_config_gen++;
            break;
        }
    }
    mb_spin_unlock(&g_zfs_pools_lock);
    return removed;
}

bool zfs_pool_registry_has_any(void) MB_REQUIRES(!&g_zfs_pools_lock) {
    bool any = false;
    mb_spin_lock(&g_zfs_pools_lock);
    for (size_t i = 0U; i < MB_ZFS_CTL_MAX_POOLS; i++) {
        if (g_zfs_pools[i] != nullptr) {
            any = true;
            break;
        }
    }
    mb_spin_unlock(&g_zfs_pools_lock);
    return any;
}

/* ---------------- Module Lifecycle & /dev/zfs Registration ---------------- */

void mb_zfs_set_cdev_ops(const mb_cdev_ops_t *MB_NULLABLE ops) {
    g_zfs_cdev_ops = ops;
}

mb_errno_t mb_zfs_module_load(mb_lease_t *MB_NONNULL lease) {
    mb_zfs_init();
    if (g_zfs_cdev_ops == nullptr) {
        return MB_ENXIO;
    }
    if (g_zfs_dev_registered && g_zfs_mod_lease == nullptr) {
        /* Hand over from built-in lease to zfs.ko module lease cleanly. */
        mb_devfs_unregister_cdev("zfs");
        g_zfs_dev_registered = false;
    }
    if (!g_zfs_dev_registered) {
        mb_errno_t err = mb_devfs_register_cdev("zfs", 0666U, g_zfs_cdev_ops, nullptr, lease);
        if (mb_is_err(err)) {
            return err;
        }
        g_zfs_dev_registered = true;
    }
    g_zfs_mod_lease = lease;
    return MB_OK;
}

mb_errno_t mb_zfs_module_quiesce(bool force) MB_REQUIRES(!&g_zfs_pools_lock) {
    if (!force && (atomic_load_explicit(&g_zfs_active_mounts, memory_order_acquire) > 0U ||
                   zfs_pool_registry_has_any())) {
        return MB_EBUSY;
    }
    return MB_OK;
}

void mb_zfs_module_unload(void) {
    if (g_zfs_dev_registered) {
        mb_devfs_unregister_cdev("zfs");
        g_zfs_dev_registered = false;
    }
    g_zfs_mod_lease = nullptr;
}

static const mb_lease_ops_t k_zfs_builtin_lease_ops = {};

void mb_zfs_ensure_dev_registered(void) {
    mb_zfs_init();
    if (g_zfs_dev_registered || g_zfs_cdev_ops == nullptr) {
        return;
    }
    if (g_zfs_builtin_lease == nullptr) {
        if (mb_is_err(mb_lease_create("zfs-builtin", nullptr, &k_zfs_builtin_lease_ops,
                                      &g_zfs_builtin_lease)) ||
            g_zfs_builtin_lease == nullptr) {
            return;
        }
        mb_lease_mark_live(g_zfs_builtin_lease);
    }
    if (mb_is_ok(
            mb_devfs_register_cdev("zfs", 0666U, g_zfs_cdev_ops, nullptr, g_zfs_builtin_lease))) {
        g_zfs_dev_registered = true;
    }
}

/* ---------------- ARC-Compatible Telemetry Projection ---------------- */

void mb_zfs_arcstats_snapshot(mb_zfs_arcstats_t *MB_NONNULL out) {
    memset(out, 0, sizeof(*out));
    uint64_t zbc_bytes = zfs_zbc_bytes_used();
    uint64_t pc_bytes = zfs_active_pagecache_bytes();
    uint64_t vnodes = zfs_active_vnode_count();
    uint64_t zbc_ents = atomic_load_explicit(&g_zfs_zbc_entries, memory_order_relaxed);

    out->dbuf_size = zbc_bytes;
    out->dnode_size = vnodes * 512ULL;
    out->bonus_size = vnodes * 256ULL;
    out->hdr_size = zbc_ents * 128ULL;
    out->anon_size = 0ULL;
    out->l2_hdr_size = 0ULL;
    out->compressed_size = zbc_bytes;
    out->uncompressed_size = zbc_bytes + pc_bytes;
    out->mru_size = (zbc_bytes + pc_bytes) / 2ULL;
    out->mfu_size = (zbc_bytes + pc_bytes) - out->mru_size;
    out->size = zbc_bytes + pc_bytes + out->dnode_size + out->hdr_size;
}

/* ---------------- MOS ZAP Mutator Helpers (MicroZAP + FatZAP) ---------------- */

static mb_errno_t zfs_mos_get_dnode_live(zfs_spa_t *MB_NONNULL spa, uint64_t objnum,
                                         mb_zfs_dnode_t *MB_NONNULL out,
                                         mb_sleepable_t *MB_NONNULL ctx) MB_REQUIRES(ctx) {
    if (spa->mos_dirty != nullptr) {
        for (size_t i = 0U; i < spa->n_mos_dirty; i++) {
            if (spa->mos_dirty[i].objnum == objnum) {
                *out = spa->mos_dirty[i].dn;
                return MB_OK;
            }
        }
    }
    return zfs_objset_get_dnode(spa, &spa->mos, objnum, out, ctx);
}

static mb_errno_t zfs_mos_zap_set_u64(zfs_spa_t *MB_NONNULL spa, uint64_t zap_obj,
                                      const char *MB_NONNULL key, uint64_t val, uint64_t txg,
                                      mb_sleepable_t *MB_NONNULL ctx) MB_REQUIRES(ctx) {
    mb_zfs_dnode_t *dn = zfs_alloc_dn();
    if (dn == nullptr) {
        return MB_ENOMEM;
    }
    mb_errno_t err = zfs_mos_get_dnode_live(spa, zap_obj, dn, ctx);
    if (mb_is_err(err)) {
        zfs_free_dn(dn);
        return err;
    }
    size_t bsz = (size_t)dn->datablkszsec << 9;
    if (bsz < 512U || bsz > 16384U) {
        bsz = 512U;
    }
    uint8_t *blk0 = (uint8_t *)mb_kmalloc(bsz, 64U);
    if (blk0 == nullptr) {
        zfs_free_dn(dn);
        return MB_ENOMEM;
    }
    if (mb_is_err(zfs_dnode_read_block(spa, dn, 0ULL, blk0, bsz, ctx))) {
        mb_zfs_mzap_init((mb_mut_span_t){ .ptr = blk0, .len = bsz }, 0x2f52ab2abULL);
    }

    uint64_t ztype = ctl_rd64le(blk0);
    if (ztype == MB_ZFS_ZBT_MICRO) {
        err = mb_zfs_mzap_set((mb_mut_span_t){ .ptr = blk0, .len = bsz }, key, val);
        if (mb_is_ok(err)) {
            mb_zfs_blkptr_t bp = {};
            err = zfs_zio_write_cow(spa, blk0, (uint32_t)bsz, dn->type, 0U, MB_ZFS_COMP_OFF,
                                    MB_ZFS_CKSUM_FLETCHER_4, txg, 1ULL, false, 0U, 0ULL, 0U, &bp,
                                    ctx);
            if (mb_is_ok(err)) {
                err = zfs_dnode_set_bp(spa, dn, 0ULL, &bp, txg, 0ULL, nullptr, ctx);
            }
            if (mb_is_ok(err)) {
                zfs_queue_mos_dirty(spa, zap_obj, dn);
            }
            mb_kfree(blk0, bsz, 64U);
            zfs_free_dn(dn);
            return err;
        }
        /* Upgrade MicroZAP -> 4 KiB FatZAP (hdr blk 0 + leaf blk 1). */
        uint8_t *fhdr = (uint8_t *)mb_kmalloc(4096U, 64U);
        uint8_t *fleaf = (uint8_t *)mb_kmalloc(4096U, 64U);
        if (fhdr == nullptr || fleaf == nullptr) {
            if (fhdr != nullptr) {
                mb_kfree(fhdr, 4096U, 64U);
            }
            if (fleaf != nullptr) {
                mb_kfree(fleaf, 4096U, 64U);
            }
            mb_kfree(blk0, bsz, 64U);
            zfs_free_dn(dn);
            return MB_ENOMEM;
        }
        err = mb_zfs_mzap_to_fzap((mb_span_t){ .ptr = blk0, .len = bsz },
                                  (mb_mut_span_t){ .ptr = fhdr, .len = 4096U },
                                  (mb_mut_span_t){ .ptr = fleaf, .len = 4096U });
        mb_kfree(blk0, bsz, 64U);
        if (mb_is_ok(err)) {
            uint64_t salt = ctl_rd64le(fhdr + 80U);
            uint64_t h = mb_zfs_zap_hash(salt, key);
            err = mb_zfs_fzap_leaf_insert((mb_mut_span_t){ .ptr = fleaf, .len = 4096U }, h, key,
                                          val);
            if (mb_is_ok(err)) {
                ctl_wr64le(fhdr + 72U, ctl_rd64le(fhdr + 72U) + 1ULL);
            }
        }
        if (mb_is_ok(err)) {
            dn->datablkszsec = 8U; /* 4096 B */
            mb_zfs_blkptr_t bp0 = {}, bp1 = {};
            err = zfs_zio_write_cow(spa, fhdr, 4096U, dn->type, 0U, MB_ZFS_COMP_OFF,
                                    MB_ZFS_CKSUM_FLETCHER_4, txg, 1ULL, false, 0U, 0ULL, 0U, &bp0,
                                    ctx);
            if (mb_is_ok(err)) {
                err = zfs_zio_write_cow(spa, fleaf, 4096U, dn->type, 0U, MB_ZFS_COMP_OFF,
                                        MB_ZFS_CKSUM_FLETCHER_4, txg, 1ULL, false, 0U, 0ULL, 0U,
                                        &bp1, ctx);
            }
            if (mb_is_ok(err)) {
                err = zfs_dnode_set_bp(spa, dn, 0ULL, &bp0, txg, 0ULL, nullptr, ctx);
            }
            if (mb_is_ok(err)) {
                err = zfs_dnode_set_bp(spa, dn, 1ULL, &bp1, txg, 0ULL, nullptr, ctx);
            }
            if (mb_is_ok(err)) {
                zfs_queue_mos_dirty(spa, zap_obj, dn);
            }
        }
        mb_kfree(fhdr, 4096U, 64U);
        mb_kfree(fleaf, 4096U, 64U);
        zfs_free_dn(dn);
        return err;
    }

    if (ztype == MB_ZFS_ZBT_HEADER) {
        uint64_t salt = ctl_rd64le(blk0 + 80U);
        uint64_t h = mb_zfs_zap_hash(salt, key);
        uint64_t ptrtbl_shift = ctl_rd64le(blk0 + 32U);
        uint64_t lidx = (ptrtbl_shift > 0U && ptrtbl_shift < 64U) ? (h >> (64U - ptrtbl_shift))
                                                                  : 0ULL;
        uint64_t leaf_blkid = ctl_rd64le(blk0 + bsz / 2U + (size_t)lidx * 8U);
        if (leaf_blkid == 0ULL) {
            leaf_blkid = 1ULL;
        }
        uint8_t *fleaf = (uint8_t *)mb_kmalloc(bsz, 64U);
        if (fleaf == nullptr) {
            mb_kfree(blk0, bsz, 64U);
            zfs_free_dn(dn);
            return MB_ENOMEM;
        }
        err = zfs_dnode_read_block(spa, dn, leaf_blkid, fleaf, bsz, ctx);
        if (mb_is_ok(err)) {
            bool existed = mb_is_ok(
                mb_zfs_fzap_leaf_remove((mb_mut_span_t){ .ptr = fleaf, .len = bsz }, h, key));
            err = mb_zfs_fzap_leaf_insert((mb_mut_span_t){ .ptr = fleaf, .len = bsz }, h, key, val);
            if (mb_is_ok(err) && !existed) {
                ctl_wr64le(blk0 + 72U, ctl_rd64le(blk0 + 72U) + 1ULL);
            }
        }
        if (mb_is_ok(err)) {
            mb_zfs_blkptr_t bp0 = {}, bp1 = {};
            err = zfs_zio_write_cow(spa, blk0, (uint32_t)bsz, dn->type, 0U, MB_ZFS_COMP_OFF,
                                    MB_ZFS_CKSUM_FLETCHER_4, txg, 1ULL, false, 0U, 0ULL, 0U, &bp0,
                                    ctx);
            if (mb_is_ok(err)) {
                err = zfs_zio_write_cow(spa, fleaf, (uint32_t)bsz, dn->type, 0U, MB_ZFS_COMP_OFF,
                                        MB_ZFS_CKSUM_FLETCHER_4, txg, 1ULL, false, 0U, 0ULL, 0U,
                                        &bp1, ctx);
            }
            if (mb_is_ok(err)) {
                err = zfs_dnode_set_bp(spa, dn, 0ULL, &bp0, txg, 0ULL, nullptr, ctx);
            }
            if (mb_is_ok(err)) {
                err = zfs_dnode_set_bp(spa, dn, leaf_blkid, &bp1, txg, 0ULL, nullptr, ctx);
            }
            if (mb_is_ok(err)) {
                zfs_queue_mos_dirty(spa, zap_obj, dn);
            }
        }
        mb_kfree(fleaf, bsz, 64U);
        mb_kfree(blk0, bsz, 64U);
        zfs_free_dn(dn);
        return err;
    }

    mb_kfree(blk0, bsz, 64U);
    zfs_free_dn(dn);
    return MB_EIO;
}

static mb_errno_t zfs_mos_zap_set_str(zfs_spa_t *MB_NONNULL spa, uint64_t zap_obj,
                                      const char *MB_NONNULL key, const char *MB_NONNULL val,
                                      uint64_t txg, mb_sleepable_t *MB_NONNULL ctx)
    MB_REQUIRES(ctx) {
    mb_zfs_dnode_t *dn = zfs_alloc_dn();
    if (dn == nullptr) {
        return MB_ENOMEM;
    }
    mb_errno_t err = zfs_mos_get_dnode_live(spa, zap_obj, dn, ctx);
    if (mb_is_err(err)) {
        zfs_free_dn(dn);
        return err;
    }
    size_t bsz = (size_t)dn->datablkszsec << 9;
    if (bsz < 512U || bsz > 16384U) {
        bsz = 512U;
    }
    uint8_t *blk0 = (uint8_t *)mb_kmalloc(bsz, 64U);
    if (blk0 == nullptr) {
        zfs_free_dn(dn);
        return MB_ENOMEM;
    }
    if (mb_is_err(zfs_dnode_read_block(spa, dn, 0ULL, blk0, bsz, ctx))) {
        mb_zfs_mzap_init((mb_mut_span_t){ .ptr = blk0, .len = bsz }, 0x2f52ab2abULL);
    }

    size_t fbsz = (ctl_rd64le(blk0) == MB_ZFS_ZBT_HEADER) ? bsz : 4096U;
    uint8_t *fhdr = (uint8_t *)mb_kmalloc(fbsz, 64U);
    uint8_t *fleaf = (uint8_t *)mb_kmalloc(fbsz, 64U);
    if (fhdr == nullptr || fleaf == nullptr) {
        if (fhdr != nullptr) {
            mb_kfree(fhdr, fbsz, 64U);
        }
        if (fleaf != nullptr) {
            mb_kfree(fleaf, fbsz, 64U);
        }
        mb_kfree(blk0, bsz, 64U);
        zfs_free_dn(dn);
        return MB_ENOMEM;
    }

    uint64_t leaf_blkid = 1ULL;
    if (ctl_rd64le(blk0) == MB_ZFS_ZBT_MICRO) {
        err = mb_zfs_mzap_to_fzap((mb_span_t){ .ptr = blk0, .len = bsz },
                                  (mb_mut_span_t){ .ptr = fhdr, .len = fbsz },
                                  (mb_mut_span_t){ .ptr = fleaf, .len = fbsz });
        dn->datablkszsec = (uint16_t)(fbsz >> 9);
    } else if (ctl_rd64le(blk0) == MB_ZFS_ZBT_HEADER) {
        memcpy(fhdr, blk0, fbsz);
        uint64_t salt = ctl_rd64le(fhdr + 80U);
        uint64_t h = mb_zfs_zap_hash(salt, key);
        uint64_t ptrtbl_shift = ctl_rd64le(fhdr + 32U);
        uint64_t lidx = (ptrtbl_shift > 0U && ptrtbl_shift < 64U) ? (h >> (64U - ptrtbl_shift))
                                                                  : 0ULL;
        leaf_blkid = ctl_rd64le(fhdr + fbsz / 2U + (size_t)lidx * 8U);
        if (leaf_blkid == 0ULL) {
            leaf_blkid = 1ULL;
        }
        err = zfs_dnode_read_block(spa, dn, leaf_blkid, fleaf, fbsz, ctx);
    } else {
        uint64_t l0 = 1ULL;
        mb_zfs_fzap_init_hdr((mb_mut_span_t){ .ptr = fhdr, .len = fbsz }, 0x2f52ab2abULL, 1ULL,
                             0ULL, &l0, 1U);
        mb_zfs_fzap_init_leaf((mb_mut_span_t){ .ptr = fleaf, .len = fbsz }, 0ULL, 0U);
        dn->datablkszsec = (uint16_t)(fbsz >> 9);
        err = MB_OK;
    }
    mb_kfree(blk0, bsz, 64U);

    if (mb_is_ok(err)) {
        uint64_t salt = ctl_rd64le(fhdr + 80U);
        uint64_t h = mb_zfs_zap_hash(salt, key);
        bool existed = mb_is_ok(
            mb_zfs_fzap_leaf_remove((mb_mut_span_t){ .ptr = fleaf, .len = fbsz }, h, key));
        err = mb_zfs_fzap_leaf_insert_bytes((mb_mut_span_t){ .ptr = fleaf, .len = fbsz }, h, key,
                                            (const uint8_t *)val, strlen(val) + 1U);
        if (mb_is_ok(err) && !existed) {
            ctl_wr64le(fhdr + 72U, ctl_rd64le(fhdr + 72U) + 1ULL);
        }
    }
    if (mb_is_ok(err)) {
        mb_zfs_blkptr_t bp0 = {}, bp1 = {};
        err = zfs_zio_write_cow(spa, fhdr, (uint32_t)fbsz, dn->type, 0U, MB_ZFS_COMP_OFF,
                                MB_ZFS_CKSUM_FLETCHER_4, txg, 1ULL, false, 0U, 0ULL, 0U, &bp0,
                                ctx);
        if (mb_is_ok(err)) {
            err = zfs_zio_write_cow(spa, fleaf, (uint32_t)fbsz, dn->type, 0U, MB_ZFS_COMP_OFF,
                                    MB_ZFS_CKSUM_FLETCHER_4, txg, 1ULL, false, 0U, 0ULL, 0U, &bp1,
                                    ctx);
        }
        if (mb_is_ok(err)) {
            err = zfs_dnode_set_bp(spa, dn, 0ULL, &bp0, txg, 0ULL, nullptr, ctx);
        }
        if (mb_is_ok(err)) {
            err = zfs_dnode_set_bp(spa, dn, leaf_blkid, &bp1, txg, 0ULL, nullptr, ctx);
        }
        if (mb_is_ok(err)) {
            zfs_queue_mos_dirty(spa, zap_obj, dn);
        }
    }
    mb_kfree(fhdr, fbsz, 64U);
    mb_kfree(fleaf, fbsz, 64U);
    zfs_free_dn(dn);
    return err;
}

static mb_errno_t zfs_mos_zap_remove(zfs_spa_t *MB_NONNULL spa, uint64_t zap_obj,
                                     const char *MB_NONNULL key, uint64_t txg,
                                     mb_sleepable_t *MB_NONNULL ctx) MB_REQUIRES(ctx) {
    mb_zfs_dnode_t *dn = zfs_alloc_dn();
    if (dn == nullptr) {
        return MB_ENOMEM;
    }
    mb_errno_t err = zfs_mos_get_dnode_live(spa, zap_obj, dn, ctx);
    if (mb_is_err(err)) {
        zfs_free_dn(dn);
        return err;
    }
    size_t bsz = (size_t)dn->datablkszsec << 9;
    if (bsz < 512U || bsz > 16384U) {
        bsz = 512U;
    }
    uint8_t *blk0 = (uint8_t *)mb_kmalloc(bsz, 64U);
    if (blk0 == nullptr) {
        zfs_free_dn(dn);
        return MB_ENOMEM;
    }
    err = zfs_dnode_read_block(spa, dn, 0ULL, blk0, bsz, ctx);
    if (mb_is_err(err)) {
        mb_kfree(blk0, bsz, 64U);
        zfs_free_dn(dn);
        return err;
    }
    uint64_t ztype = ctl_rd64le(blk0);
    if (ztype == MB_ZFS_ZBT_MICRO) {
        err = mb_zfs_mzap_remove((mb_mut_span_t){ .ptr = blk0, .len = bsz }, key);
        if (mb_is_ok(err)) {
            mb_zfs_blkptr_t bp = {};
            err = zfs_zio_write_cow(spa, blk0, (uint32_t)bsz, dn->type, 0U, MB_ZFS_COMP_OFF,
                                    MB_ZFS_CKSUM_FLETCHER_4, txg, 1ULL, false, 0U, 0ULL, 0U, &bp,
                                    ctx);
            if (mb_is_ok(err)) {
                err = zfs_dnode_set_bp(spa, dn, 0ULL, &bp, txg, 0ULL, nullptr, ctx);
            }
            if (mb_is_ok(err)) {
                zfs_queue_mos_dirty(spa, zap_obj, dn);
            }
        }
    } else if (ztype == MB_ZFS_ZBT_HEADER) {
        uint64_t salt = ctl_rd64le(blk0 + 80U);
        uint64_t h = mb_zfs_zap_hash(salt, key);
        uint64_t ptrtbl_shift = ctl_rd64le(blk0 + 32U);
        uint64_t lidx = (ptrtbl_shift > 0U && ptrtbl_shift < 64U) ? (h >> (64U - ptrtbl_shift))
                                                                  : 0ULL;
        uint64_t leaf_blkid = ctl_rd64le(blk0 + bsz / 2U + (size_t)lidx * 8U);
        if (leaf_blkid == 0ULL) {
            leaf_blkid = 1ULL;
        }
        uint8_t *fleaf = (uint8_t *)mb_kmalloc(bsz, 64U);
        if (fleaf == nullptr) {
            mb_kfree(blk0, bsz, 64U);
            zfs_free_dn(dn);
            return MB_ENOMEM;
        }
        err = zfs_dnode_read_block(spa, dn, leaf_blkid, fleaf, bsz, ctx);
        if (mb_is_ok(err)) {
            err = mb_zfs_fzap_leaf_remove((mb_mut_span_t){ .ptr = fleaf, .len = bsz }, h, key);
        }
        if (mb_is_ok(err)) {
            uint64_t cnt = ctl_rd64le(blk0 + 72U);
            if (cnt > 0ULL) {
                ctl_wr64le(blk0 + 72U, cnt - 1ULL);
            }
            mb_zfs_blkptr_t bp0 = {}, bp1 = {};
            err = zfs_zio_write_cow(spa, blk0, (uint32_t)bsz, dn->type, 0U, MB_ZFS_COMP_OFF,
                                    MB_ZFS_CKSUM_FLETCHER_4, txg, 1ULL, false, 0U, 0ULL, 0U, &bp0,
                                    ctx);
            if (mb_is_ok(err)) {
                err = zfs_zio_write_cow(spa, fleaf, (uint32_t)bsz, dn->type, 0U, MB_ZFS_COMP_OFF,
                                        MB_ZFS_CKSUM_FLETCHER_4, txg, 1ULL, false, 0U, 0ULL, 0U,
                                        &bp1, ctx);
            }
            if (mb_is_ok(err)) {
                err = zfs_dnode_set_bp(spa, dn, 0ULL, &bp0, txg, 0ULL, nullptr, ctx);
            }
            if (mb_is_ok(err)) {
                err = zfs_dnode_set_bp(spa, dn, leaf_blkid, &bp1, txg, 0ULL, nullptr, ctx);
            }
            if (mb_is_ok(err)) {
                zfs_queue_mos_dirty(spa, zap_obj, dn);
            }
        }
        mb_kfree(fleaf, bsz, 64U);
    } else {
        err = MB_EIO;
    }
    mb_kfree(blk0, bsz, 64U);
    zfs_free_dn(dn);
    return err;
}

/* ---------------- Empty ZPL v5 Objset Builder (Root & New Datasets) ---------------- */

static mb_errno_t zfs_create_empty_zpl_objset(zfs_spa_t *MB_NONNULL spa, uint64_t txg,
                                              mb_zfs_blkptr_t *MB_NONNULL out_os_bp,
                                              uint64_t *MB_NONNULL out_ref_bytes,
                                              uint64_t *MB_NONNULL out_comp_bytes,
                                              uint64_t *MB_NONNULL out_uncomp_bytes,
                                              mb_sleepable_t *MB_NONNULL ctx) MB_REQUIRES(ctx) {
    /* Canonical ZPL v5 SA registry table (0..22: attr_id | (bswap<<16) | (len<<24)). */
    static const struct {
        enum mb_zfs_sa_attr attr;
        uint16_t id;
        uint8_t bswap;
        uint16_t len;
    } k_sa_reg[] = {
        { MB_ZFS_SA_ATIME, 0U, 0U, 16U },      { MB_ZFS_SA_MTIME, 1U, 0U, 16U },
        { MB_ZFS_SA_CTIME, 2U, 0U, 16U },      { MB_ZFS_SA_CRTIME, 3U, 0U, 16U },
        { MB_ZFS_SA_GEN, 4U, 0U, 8U },         { MB_ZFS_SA_MODE, 5U, 0U, 8U },
        { MB_ZFS_SA_SIZE, 6U, 0U, 8U },        { MB_ZFS_SA_PARENT, 7U, 0U, 8U },
        { MB_ZFS_SA_LINKS, 8U, 0U, 8U },       { MB_ZFS_SA_XATTR, 9U, 0U, 8U },
        { MB_ZFS_SA_RDEV, 10U, 0U, 8U },       { MB_ZFS_SA_FLAGS, 11U, 0U, 8U },
        { MB_ZFS_SA_UID, 12U, 0U, 8U },        { MB_ZFS_SA_GID, 13U, 0U, 8U },
        { MB_ZFS_SA_PAD, 14U, 0U, 32U },       { MB_ZFS_SA_ZNODE_ACL, 15U, 3U, 88U },
        { MB_ZFS_SA_DACL_COUNT, 16U, 0U, 8U }, { MB_ZFS_SA_SYMLINK, 17U, 3U, 0U },
        { MB_ZFS_SA_SCANSTAMP, 18U, 3U, 32U }, { MB_ZFS_SA_DACL_ACES, 19U, 4U, 0U },
        { MB_ZFS_SA_DXATTR, 20U, 3U, 0U },     { MB_ZFS_SA_PROJID, 21U, 0U, 8U },
        { MB_ZFS_SA_SEQ, 22U, 0U, 8U },
    };
    static const uint16_t k_layout2[] = {
        5U, 6U, 4U, 12U, 13U, 7U, 11U, 0U, 1U, 2U, 3U, 8U, 16U, 19U,
    };
    static const uint16_t k_layout3[] = {
        5U, 6U, 4U, 12U, 13U, 7U, 11U, 0U, 1U, 2U, 3U, 8U, 16U, 19U, 17U,
    };

    uint8_t *os_raw = (uint8_t *)mb_kmalloc(MB_ZFS_OBJSET_SIZE, 64U);
    uint8_t *dnode_blk = (uint8_t *)mb_kmalloc(16384U, 64U);
    uint8_t *zap_buf = (uint8_t *)mb_kmalloc(4096U, 64U);
    uint8_t *zap_leaf = (uint8_t *)mb_kmalloc(4096U, 64U);
    mb_zfs_dnode_t *dn = zfs_alloc_dn();
    if (os_raw == nullptr || dnode_blk == nullptr || zap_buf == nullptr || zap_leaf == nullptr ||
        dn == nullptr) {
        if (os_raw != nullptr) {
            mb_kfree(os_raw, MB_ZFS_OBJSET_SIZE, 64U);
        }
        if (dnode_blk != nullptr) {
            mb_kfree(dnode_blk, 16384U, 64U);
        }
        if (zap_buf != nullptr) {
            mb_kfree(zap_buf, 4096U, 64U);
        }
        if (zap_leaf != nullptr) {
            mb_kfree(zap_leaf, 4096U, 64U);
        }
        zfs_free_dn(dn);
        return MB_ENOMEM;
    }
    memset(os_raw, 0, MB_ZFS_OBJSET_SIZE);
    memset(dnode_blk, 0, 16384U);

    uint64_t ref = 0ULL, comp = 0ULL, uncomp = 0ULL;
    mb_errno_t err = MB_OK;

    /* Helper macro-like inline accounting for each written block inside this objset. */
#define ZPL_ACCT_BP(bp_)                                                                           \
    do {                                                                                           \
        ref += (bp_).dva[0].asize;                                                                 \
        comp += (bp_).psize;                                                                       \
        uncomp += (bp_).psize;                                                                     \
    } while (0)

    /* Obj 1: MASTER_NODE */
    mb_zfs_mzap_init((mb_mut_span_t){ .ptr = zap_buf, .len = 512U }, 0x11223344ULL);
    (void)mb_zfs_mzap_set((mb_mut_span_t){ .ptr = zap_buf, .len = 512U }, "VERSION", 5ULL);
    (void)mb_zfs_mzap_set((mb_mut_span_t){ .ptr = zap_buf, .len = 512U }, "ROOT", 5ULL);
    (void)mb_zfs_mzap_set((mb_mut_span_t){ .ptr = zap_buf, .len = 512U }, "DELETE_QUEUE", 6ULL);
    (void)mb_zfs_mzap_set((mb_mut_span_t){ .ptr = zap_buf, .len = 512U }, "SA_ATTRS", 2ULL);
    (void)mb_zfs_mzap_set((mb_mut_span_t){ .ptr = zap_buf, .len = 512U }, "casesensitivity", 0ULL);
    (void)mb_zfs_mzap_set((mb_mut_span_t){ .ptr = zap_buf, .len = 512U }, "normalization", 0ULL);
    (void)mb_zfs_mzap_set((mb_mut_span_t){ .ptr = zap_buf, .len = 512U }, "utf8only", 0ULL);
    mb_zfs_blkptr_t bp = {};
    err = zfs_zio_write_cow(spa, zap_buf, 512U, MB_ZFS_DMU_OT_MASTER_NODE, 0U, MB_ZFS_COMP_OFF,
                            MB_ZFS_CKSUM_FLETCHER_4, txg, 1ULL, false, 0U, 0ULL, 0U, &bp, ctx);
    if (mb_is_ok(err)) {
        ZPL_ACCT_BP(bp);
        memset(dn, 0, sizeof(*dn));
        dn->type = MB_ZFS_DMU_OT_MASTER_NODE;
        dn->indblkshift = 17U;
        dn->nlevels = 1U;
        dn->nblkptr = 1U;
        dn->checksum = MB_ZFS_CKSUM_FLETCHER_4;
        dn->compress = MB_ZFS_COMP_OFF;
        dn->flags = MB_ZFS_DNODE_FLAG_USED_BYTES;
        dn->datablkszsec = 1U;
        dn->used = bp.dva[0].asize;
        dn->blkptr[0] = bp;
        mb_zfs_encode_dnode(dn, dnode_blk + 1U * MB_ZFS_DNODE_SIZE);
    }

    /* Obj 2: SA_ATTRS (points to REGISTRY=3, LAYOUTS=4) */
    if (mb_is_ok(err)) {
        mb_zfs_mzap_init((mb_mut_span_t){ .ptr = zap_buf, .len = 512U }, 0x22334455ULL);
        (void)mb_zfs_mzap_set((mb_mut_span_t){ .ptr = zap_buf, .len = 512U }, "REGISTRY", 3ULL);
        (void)mb_zfs_mzap_set((mb_mut_span_t){ .ptr = zap_buf, .len = 512U }, "LAYOUTS", 4ULL);
        err = zfs_zio_write_cow(spa, zap_buf, 512U, MB_ZFS_DMU_OT_SA_MASTER_NODE, 0U,
                                MB_ZFS_COMP_OFF, MB_ZFS_CKSUM_FLETCHER_4, txg, 1ULL, false, 0U,
                                0ULL, 0U, &bp, ctx);
        if (mb_is_ok(err)) {
            ZPL_ACCT_BP(bp);
            memset(dn, 0, sizeof(*dn));
            dn->type = MB_ZFS_DMU_OT_SA_MASTER_NODE;
            dn->indblkshift = 17U;
            dn->nlevels = 1U;
            dn->nblkptr = 1U;
            dn->checksum = MB_ZFS_CKSUM_FLETCHER_4;
            dn->compress = MB_ZFS_COMP_OFF;
            dn->flags = MB_ZFS_DNODE_FLAG_USED_BYTES;
            dn->datablkszsec = 1U;
            dn->used = bp.dva[0].asize;
            dn->blkptr[0] = bp;
            mb_zfs_encode_dnode(dn, dnode_blk + 2U * MB_ZFS_DNODE_SIZE);
        }
    }

    /* Obj 3: SA_REGISTRY (2048 B MicroZAP holding all 16 attributes) */
    uint64_t sa_reg[MB_ZFS_SA_COUNT];
    for (size_t i = 0U; i < MB_ZFS_SA_COUNT; i++) {
        sa_reg[i] = UINT64_MAX;
    }
    if (mb_is_ok(err)) {
        mb_zfs_mzap_init((mb_mut_span_t){ .ptr = zap_buf, .len = 2048U }, 0x33445566ULL);
        for (size_t i = 0U; i < sizeof(k_sa_reg) / sizeof(k_sa_reg[0]); i++) {
            uint64_t enc = (uint64_t)k_sa_reg[i].id | ((uint64_t)k_sa_reg[i].bswap << 16) |
                           ((uint64_t)k_sa_reg[i].len << 24);
            sa_reg[k_sa_reg[i].attr] = enc;
            const char *aname = mb_zfs_sa_attr_name(k_sa_reg[i].attr);
            if (aname != nullptr) {
                (void)mb_zfs_mzap_set((mb_mut_span_t){ .ptr = zap_buf, .len = 2048U }, aname, enc);
            }
        }
        err = zfs_zio_write_cow(spa, zap_buf, 2048U, MB_ZFS_DMU_OT_SA_ATTR_REGISTRATION, 0U,
                                MB_ZFS_COMP_OFF, MB_ZFS_CKSUM_FLETCHER_4, txg, 1ULL, false, 0U,
                                0ULL, 0U, &bp, ctx);
        if (mb_is_ok(err)) {
            ZPL_ACCT_BP(bp);
            memset(dn, 0, sizeof(*dn));
            dn->type = MB_ZFS_DMU_OT_SA_ATTR_REGISTRATION;
            dn->indblkshift = 17U;
            dn->nlevels = 1U;
            dn->nblkptr = 1U;
            dn->checksum = MB_ZFS_CKSUM_FLETCHER_4;
            dn->compress = MB_ZFS_COMP_OFF;
            dn->flags = MB_ZFS_DNODE_FLAG_USED_BYTES;
            dn->datablkszsec = 4U;
            dn->used = bp.dva[0].asize;
            dn->blkptr[0] = bp;
            mb_zfs_encode_dnode(dn, dnode_blk + 3U * MB_ZFS_DNODE_SIZE);
        }
    }

    /* Obj 4: SA_LAYOUTS (4 KiB FatZAP with layout "2" and "3") */
    if (mb_is_ok(err)) {
        uint64_t l0 = 1ULL;
        uint64_t salt = 0x44556677ULL;
        mb_zfs_fzap_init_hdr((mb_mut_span_t){ .ptr = zap_buf, .len = 4096U }, salt, 1ULL, 0ULL,
                             &l0, 1U);
        mb_zfs_fzap_init_leaf((mb_mut_span_t){ .ptr = zap_leaf, .len = 4096U }, 0ULL, 0U);
        (void)mb_zfs_fzap_leaf_insert_u16_array((mb_mut_span_t){ .ptr = zap_leaf, .len = 4096U },
                                                mb_zfs_zap_hash(salt, "2"), "2", k_layout2,
                                                sizeof(k_layout2) / sizeof(k_layout2[0]));
        (void)mb_zfs_fzap_leaf_insert_u16_array((mb_mut_span_t){ .ptr = zap_leaf, .len = 4096U },
                                                mb_zfs_zap_hash(salt, "3"), "3", k_layout3,
                                                sizeof(k_layout3) / sizeof(k_layout3[0]));
        ctl_wr64le(zap_buf + 72U, 2ULL);
        mb_zfs_blkptr_t bp0 = {}, bp1 = {};
        err = zfs_zio_write_cow(spa, zap_buf, 4096U, MB_ZFS_DMU_OT_SA_ATTR_LAYOUTS, 0U,
                                MB_ZFS_COMP_OFF, MB_ZFS_CKSUM_FLETCHER_4, txg, 1ULL, false, 0U,
                                0ULL, 0U, &bp0, ctx);
        if (mb_is_ok(err)) {
            err = zfs_zio_write_cow(spa, zap_leaf, 4096U, MB_ZFS_DMU_OT_SA_ATTR_LAYOUTS, 0U,
                                    MB_ZFS_COMP_OFF, MB_ZFS_CKSUM_FLETCHER_4, txg, 1ULL, false, 0U,
                                    0ULL, 0U, &bp1, ctx);
        }
        if (mb_is_ok(err)) {
            ZPL_ACCT_BP(bp0);
            ZPL_ACCT_BP(bp1);
            memset(dn, 0, sizeof(*dn));
            dn->type = MB_ZFS_DMU_OT_SA_ATTR_LAYOUTS;
            dn->indblkshift = 17U;
            dn->nlevels = 1U;
            dn->nblkptr = 2U;
            dn->checksum = MB_ZFS_CKSUM_FLETCHER_4;
            dn->compress = MB_ZFS_COMP_OFF;
            dn->flags = MB_ZFS_DNODE_FLAG_USED_BYTES;
            dn->datablkszsec = 8U;
            dn->maxblkid = 1ULL;
            dn->used = bp0.dva[0].asize + bp1.dva[0].asize;
            dn->blkptr[0] = bp0;
            dn->blkptr[1] = bp1;
            mb_zfs_encode_dnode(dn, dnode_blk + 4U * MB_ZFS_DNODE_SIZE);
        }
    }

    /* Obj 5: ROOT directory (SA bonus packed with layout 2 + empty 512 B MicroZAP) */
    if (mb_is_ok(err)) {
        mb_zfs_mzap_init((mb_mut_span_t){ .ptr = zap_buf, .len = 512U }, 0x55667788ULL);
        err = zfs_zio_write_cow(spa, zap_buf, 512U, MB_ZFS_DMU_OT_DIRECTORY_CONTENTS, 0U,
                                MB_ZFS_COMP_OFF, MB_ZFS_CKSUM_FLETCHER_4, txg, 1ULL, false, 0U,
                                0ULL, 0U, &bp, ctx);
        if (mb_is_ok(err)) {
            ZPL_ACCT_BP(bp);
            memset(dn, 0, sizeof(*dn));
            dn->type = MB_ZFS_DMU_OT_DIRECTORY_CONTENTS;
            dn->indblkshift = 17U;
            dn->nlevels = 1U;
            dn->nblkptr = 1U;
            dn->bonustype = MB_ZFS_DMU_OT_SA;
            dn->checksum = MB_ZFS_CKSUM_FLETCHER_4;
            dn->compress = MB_ZFS_COMP_OFF;
            dn->flags = MB_ZFS_DNODE_FLAG_USED_BYTES;
            dn->datablkszsec = 1U;
            dn->used = bp.dva[0].asize;
            dn->blkptr[0] = bp;
            mb_zfs_stat_t st = {};
            uint64_t now = zfs_now_sec();
            st.mode = 0040755ULL;
            st.size = 2ULL;
            st.links = 2ULL;
            st.atime_sec = now;
            st.mtime_sec = now;
            st.ctime_sec = now;
            uint16_t blen = 0U;
            err = mb_zfs_sa_pack(2U, k_layout2, sizeof(k_layout2) / sizeof(k_layout2[0]), sa_reg,
                                 &st, 5ULL, txg, nullptr, 0U,
                                 (mb_mut_span_t){ .ptr = dn->bonus, .len = sizeof(dn->bonus) },
                                 &blen);
            dn->bonuslen = blen;
            if (mb_is_ok(err)) {
                mb_zfs_encode_dnode(dn, dnode_blk + 5U * MB_ZFS_DNODE_SIZE);
            }
        }
    }

    /* Obj 6: DELETE_QUEUE (DMU_OT_UNLINKED_SET = 22) */
    if (mb_is_ok(err)) {
        mb_zfs_mzap_init((mb_mut_span_t){ .ptr = zap_buf, .len = 512U }, 0x66778899ULL);
        err = zfs_zio_write_cow(spa, zap_buf, 512U, 22U, 0U, MB_ZFS_COMP_OFF,
                                MB_ZFS_CKSUM_FLETCHER_4, txg, 1ULL, false, 0U, 0ULL, 0U, &bp, ctx);
        if (mb_is_ok(err)) {
            ZPL_ACCT_BP(bp);
            memset(dn, 0, sizeof(*dn));
            dn->type = 22U;
            dn->indblkshift = 17U;
            dn->nlevels = 1U;
            dn->nblkptr = 1U;
            dn->checksum = MB_ZFS_CKSUM_FLETCHER_4;
            dn->compress = MB_ZFS_COMP_OFF;
            dn->flags = MB_ZFS_DNODE_FLAG_USED_BYTES;
            dn->datablkszsec = 1U;
            dn->used = bp.dva[0].asize;
            dn->blkptr[0] = bp;
            mb_zfs_encode_dnode(dn, dnode_blk + 6U * MB_ZFS_DNODE_SIZE);
        }
    }

    /* Write ZPL meta-dnode block 0 (16 KiB) and ZPL objset_phys_t (4 KiB). */
    if (mb_is_ok(err)) {
        mb_zfs_blkptr_t mdn_bp = {};
        err = zfs_zio_write_cow(spa, dnode_blk, 16384U, MB_ZFS_DMU_OT_DNODE, 0U, MB_ZFS_COMP_OFF,
                                MB_ZFS_CKSUM_FLETCHER_4, txg, 6ULL, false, 0U, 0ULL, 0U, &mdn_bp,
                                ctx);
        if (mb_is_ok(err)) {
            ZPL_ACCT_BP(mdn_bp);
            mb_zfs_objset_t *os = (mb_zfs_objset_t *)mb_kmalloc(sizeof(mb_zfs_objset_t),
                                                                alignof(mb_zfs_objset_t));
            if (os == nullptr) {
                err = MB_ENOMEM;
            } else {
                memset(os, 0, sizeof(*os));
                os->os_type = MB_ZFS_DMU_OST_ZFS;
                os->meta_dnode.type = MB_ZFS_DMU_OT_DNODE;
                os->meta_dnode.nlevels = 1U;
                os->meta_dnode.nblkptr = 3U;
                os->meta_dnode.indblkshift = 17U;
                os->meta_dnode.datablkszsec = 32U; /* 16 KiB */
                os->meta_dnode.checksum = MB_ZFS_CKSUM_FLETCHER_4;
                os->meta_dnode.compress = MB_ZFS_COMP_OFF;
                os->meta_dnode.flags = MB_ZFS_DNODE_FLAG_USED_BYTES;
                os->meta_dnode.used = mdn_bp.dva[0].asize;
                os->meta_dnode.blkptr[0] = mdn_bp;
                os->meta_dnode.blkptr[1].is_hole = true;
                os->meta_dnode.blkptr[2].is_hole = true;
                mb_zfs_encode_objset(os, nullptr,
                                     (mb_mut_span_t){ .ptr = os_raw, .len = MB_ZFS_OBJSET_SIZE });
                mb_kfree(os, sizeof(mb_zfs_objset_t), alignof(mb_zfs_objset_t));
                err = zfs_zio_write_cow(spa, os_raw, MB_ZFS_OBJSET_SIZE, MB_ZFS_DMU_OT_OBJSET, 0U,
                                        MB_ZFS_COMP_OFF, MB_ZFS_CKSUM_FLETCHER_4, txg, 7ULL, false,
                                        0U, 0ULL, 0U, out_os_bp, ctx);
                if (mb_is_ok(err)) {
                    ZPL_ACCT_BP(*out_os_bp);
                }
            }
        }
    }

#undef ZPL_ACCT_BP

    mb_kfree(os_raw, MB_ZFS_OBJSET_SIZE, 64U);
    mb_kfree(dnode_blk, 16384U, 64U);
    mb_kfree(zap_buf, 4096U, 64U);
    mb_kfree(zap_leaf, 4096U, 64U);
    zfs_free_dn(dn);
    if (mb_is_ok(err)) {
        *out_ref_bytes = ref;
        *out_comp_bytes = comp;
        *out_uncomp_bytes = uncomp;
    }
    return err;
}

/* ---------------- Write Vdev Labels L0..L3 Across All Leaves ---------------- */

static mb_errno_t zfs_write_all_vdev_labels(zfs_spa_t *MB_NONNULL spa, uint64_t pool_state,
                                            mb_sleepable_t *MB_NONNULL ctx) MB_REQUIRES(ctx) {
    uint8_t *phys_buf = (uint8_t *)mb_kmalloc(MB_ZFS_VDEV_PHYS_SIZE, 64U);
    if (phys_buf == nullptr) {
        return MB_ENOMEM;
    }

    mb_errno_t err = MB_OK;
    for (uint32_t t = 0U; t < spa->n_tops && mb_is_ok(err); t++) {
        zfs_top_vdev_t *top = &spa->tops[t];
        for (uint32_t l = 0U; l < top->n_leaves && mb_is_ok(err); l++) {
            zfs_leaf_t *leaf = &top->leaves[l];
            if (leaf->pp == nullptr || leaf->state != MB_ZFS_VDEV_HEALTHY) {
                continue;
            }
            mb_zfs_label_create_t cfg = {};
            memcpy(cfg.pool_name, spa->name, sizeof(cfg.pool_name));
            cfg.pool_guid = spa->pool_guid;
            cfg.pool_state = pool_state;
            cfg.txg = spa->ub.txg > 0ULL ? spa->ub.txg : 1ULL;
            cfg.vdev_children = spa->n_tops;
            cfg.top_id = top->top_id;
            cfg.top_guid = top->top_guid;
            cfg.leaf_guid = leaf->guid;
            cfg.ashift = top->ashift;
            cfg.asize = top->asize;
            cfg.metaslab_array = top->metaslab_array_obj;
            cfg.metaslab_shift = top->metaslab_shift;
            cfg.vdev_zap_top = top->vdev_zap_top_obj;
            cfg.vdev_zap_leaf = leaf->vdev_zap_leaf;
            cfg.dtl_obj = leaf->dtl_obj;
            cfg.top_kind = top->kind;
            cfg.n_mirror_leaves = top->n_leaves;
            memcpy(cfg.leaf_path, leaf->path, sizeof(cfg.leaf_path));
            for (uint32_t k = 0U; k < top->n_leaves && k < 4U; k++) {
                cfg.mirror_leaf_guids[k] = top->leaves[k].guid;
                cfg.mirror_leaf_zaps[k] = top->leaves[k].vdev_zap_leaf;
                memcpy(cfg.mirror_leaf_paths[k], top->leaves[k].path,
                       sizeof(cfg.mirror_leaf_paths[k]));
            }
            for (uint32_t li = 0U; li < MB_ZFS_VDEV_LABELS && mb_is_ok(err); li++) {
                uint64_t off = mb_zfs_label_offset(leaf->psize, li, MB_ZFS_VDEV_PHYS_OFF);
                if (off + MB_ZFS_VDEV_PHYS_SIZE > leaf->pp->media_size) {
                    continue;
                }
                cfg.phys_offset = off;
                err = mb_zfs_encode_vdev_label_phys(
                    &cfg, (mb_mut_span_t){ .ptr = phys_buf, .len = MB_ZFS_VDEV_PHYS_SIZE });
                if (mb_is_ok(err)) {
                    err = zfs_write_phys_aligned(leaf->pp, off, phys_buf, MB_ZFS_VDEV_PHYS_SIZE,
                                                 ctx);
                }
            }
        }
    }
    mb_kfree(phys_buf, MB_ZFS_VDEV_PHYS_SIZE, 64U);
    return err;
}

static mb_errno_t zfs_zero_leaf_labels(mb_geom_provider_t *MB_NONNULL pp,
                                       mb_sleepable_t *MB_NONNULL ctx) MB_REQUIRES(ctx) {
    uint64_t psize = pp->media_size & ~(MB_ZFS_VDEV_LABEL_SIZE - 1ULL);
    uint8_t *zbuf = (uint8_t *)mb_kmalloc(65536U, 64U);
    if (zbuf == nullptr) {
        return MB_ENOMEM;
    }
    memset(zbuf, 0, 65536U);
    mb_errno_t err = MB_OK;
    for (uint32_t li = 0U; li < MB_ZFS_VDEV_LABELS && mb_is_ok(err); li++) {
        uint64_t base = mb_zfs_label_offset(psize, li, 0ULL);
        for (uint64_t off = 0ULL; off < MB_ZFS_VDEV_LABEL_SIZE && mb_is_ok(err); off += 65536ULL) {
            if (base + off + 65536ULL <= pp->media_size) {
                err = zfs_write_phys_aligned(pp, base + off, zbuf, 65536U, ctx);
            }
        }
    }
    mb_kfree(zbuf, 65536U, 64U);
    return err;
}

static uint32_t zfs_roundup_p2_u32(size_t n) {
    uint32_t b = 512U;
    while ((size_t)b < n && b < 131072U) {
        b <<= 1;
    }
    return b;
}

/* ---------------- Pool Create (SPA v5000 TXG 1 Bootstrap) ---------------- */

static uint64_t zfs_compute_guid_sum(const zfs_spa_t *MB_NONNULL spa) {
    uint64_t sum = spa->pool_guid;
    for (uint32_t t = 0U; t < spa->n_tops; t++) {
        const zfs_top_vdev_t *top = &spa->tops[t];
        if (top->kind == 2U) {
            sum += top->top_guid;
        }
        for (uint32_t l = 0U; l < top->n_leaves; l++) {
            sum += top->leaves[l].guid;
        }
    }
    return sum;
}

mb_errno_t mb_zfs_pool_create(const mb_zfs_pool_create_req_t *MB_NONNULL req,
                              mb_sleepable_t *MB_NONNULL ctx) MB_REQUIRES(ctx)
    MB_REQUIRES(!&g_zfs_pools_lock) {
    if (req->pool_name[0] == '\0' || req->n_tops == 0U || req->n_tops > ZFS_MAX_TOPS) {
        return MB_EINVAL;
    }
    zfs_spa_t *ex = zfs_pool_registry_find_by_name(req->pool_name);
    if (ex != nullptr) {
        zfs_spa_release(ex);
        return MB_EEXIST;
    }

    zfs_spa_t *spa = (zfs_spa_t *)mb_kmalloc(sizeof(zfs_spa_t), alignof(zfs_spa_t));
    if (spa == nullptr) {
        return MB_ENOMEM;
    }
    memset(spa, 0, sizeof(*spa));
    mb_ref_init(&spa->refs, 1U);
    spa->state = MB_ZFS_POOL_IMPORTING;
    memcpy(spa->name, req->pool_name, sizeof(spa->name));
    spa->pool_guid = zfs_next_guid();
    spa->load_guid = zfs_next_guid();
    memcpy(spa->altroot, req->altroot, sizeof(spa->altroot));
    memcpy(spa->comment, req->comment, sizeof(spa->comment));
    spa->autotrim = req->autotrim;
    spa->read_only = false;
    spa->rw_capable = true;
    spa->has_log_spacemap = false;
    spa->has_spacemap_v2 = true;
    spa->has_spacemap_hist = true;
    spa->has_hole_birth = true;
    spa->has_lz4 = true;
    spa->pool_dir_obj = MB_ZFS_DMU_POOL_DIRECTORY_OBJ;
    spa->root_ds_dir_obj = 2ULL;
    spa->mos_dir_obj = 15ULL;
    spa->empty_bpobj = 14ULL;
    spa->pool_props_obj = 13ULL;
    spa->vdev_zap_root = 0ULL;

    mb_spin_init_rank(&spa->txg_spin, MB_RANK_ZFS_TXG);
    mb_spin_lock(&spa->txg_spin);
    mb_wait_list_init(&spa->txg_waiters);
    mb_spin_unlock(&spa->txg_spin);
    mb_sleeplock_init(&spa->config_lock, "zfs_cfg", 2U);
    mb_sleeplock_init(&spa->dsl_lock, "zfs_dsl", 3U);
    mb_sleeplock_init(&spa->txg_lock, "zfs_txg", 4U);
    mb_sleeplock_init(&spa->zstd_lock, "zfs_zstd", 5U);
    mb_sleeplock_init(&spa->alloc_lock, "zfs_alloc", 6U);

    spa->lz4_hash = (uint16_t *)mb_kmalloc(MB_ZFS_LZ4_HASH_ENTRIES * sizeof(uint16_t), 64U);
    spa->txg_allocs = (zfs_txg_ext_t *)mb_kmalloc(ZFS_TXG_MAX_EXTENTS * sizeof(zfs_txg_ext_t), 64U);
    spa->txg_frees = (zfs_txg_ext_t *)mb_kmalloc(ZFS_TXG_MAX_EXTENTS * sizeof(zfs_txg_ext_t), 64U);
    spa->deferred_frees =
        (zfs_txg_ext_t *)mb_kmalloc(ZFS_TXG_MAX_EXTENTS * sizeof(zfs_txg_ext_t), 64U);
    spa->mos_dirty =
        (zfs_mos_dirty_dn_t *)mb_kmalloc(ZFS_MAX_MOS_DIRTY * sizeof(zfs_mos_dirty_dn_t), 64U);
    if (spa->lz4_hash == nullptr || spa->txg_allocs == nullptr || spa->txg_frees == nullptr ||
        spa->deferred_frees == nullptr || spa->mos_dirty == nullptr) {
        zfs_spa_release(spa);
        return MB_ENOMEM;
    }

    /* Resolve leaf GEOM providers, validate sizes, and compute metaslab geometry. */
    uint64_t next_obj = 20ULL;
    uint64_t total_ms_count = 0ULL;
    uint64_t total_leaf_count = 0ULL;
    mb_errno_t err = MB_OK;

    for (uint32_t t = 0U; t < req->n_tops; t++) {
        const mb_zfs_create_top_t *ct = &req->tops[t];
        if (ct->n_leaves == 0U || ct->n_leaves > ZFS_MAX_LEAVES ||
            (ct->kind != 1U && ct->kind != 2U)) {
            err = MB_ENOTSUP;
            break;
        }
        zfs_top_vdev_t *top = &spa->tops[t];
        memset(top, 0, sizeof(*top));
        top->top_id = (uint64_t)t;
        top->kind = ct->kind;
        top->n_leaves = ct->n_leaves;
        uint64_t min_psize = UINT64_MAX;
        uint64_t ashift = req->ashift_override != 0ULL ? req->ashift_override
                                                       : (ct->ashift != 0ULL ? ct->ashift : 12ULL);
        if (ashift < 9ULL) {
            ashift = 9ULL;
        }
        if (ashift > 13ULL) {
            ashift = 13ULL;
        }
        top->ashift = ashift;

        for (uint32_t l = 0U; l < ct->n_leaves; l++) {
            mb_geom_provider_t *pp = mb_geom_find(ct->leaf_paths[l]);
            if (pp == nullptr) {
                err = MB_ENOENT;
                break;
            }
            if (pp->media_size < MB_ZFS_SPA_MINDEVSIZE) {
                err = MB_EINVAL;
                break;
            }
            uint64_t psize = pp->media_size & ~(MB_ZFS_VDEV_LABEL_SIZE - 1ULL);
            if (psize < min_psize) {
                min_psize = psize;
            }
            top->leaves[l].pp = pp;
            top->leaves[l].guid = zfs_next_guid();
            top->leaves[l].psize = psize;
            top->leaves[l].state = MB_ZFS_VDEV_HEALTHY;
            if (strncmp(ct->leaf_paths[l], "/dev/", 5U) == 0) {
                size_t pl = strnlen(ct->leaf_paths[l], sizeof(top->leaves[l].path) - 1U);
                memcpy(top->leaves[l].path, ct->leaf_paths[l], pl + 1U);
            } else {
                mb_snprintf(top->leaves[l].path, sizeof(top->leaves[l].path), "/dev/%s",
                            pp->name);
            }
            err = zfs_zero_leaf_labels(pp, ctx);
            if (mb_is_err(err)) {
                break;
            }
        }
        if (mb_is_err(err)) {
            break;
        }
        top->top_guid = (top->kind == 2U) ? zfs_next_guid() : top->leaves[0].guid;

        uint64_t raw_asize = min_psize - MB_ZFS_VDEV_LABEL_START_SIZE - MB_ZFS_VDEV_LABEL_END_SIZE;
        uint64_t ms_shift = 24ULL; /* 16 MiB metaslabs */
        while ((raw_asize >> ms_shift) > ZFS_MAX_METASLABS && ms_shift < 36ULL) {
            ms_shift++;
        }
        uint32_t n_ms = (uint32_t)(raw_asize >> ms_shift);
        if (n_ms < 2U) {
            ms_shift = 23ULL; /* 8 MiB fallback for 64 MiB minimum disk */
            n_ms = (uint32_t)(raw_asize >> ms_shift);
        }
        if (n_ms == 0U || n_ms > ZFS_MAX_METASLABS) {
            err = MB_EINVAL;
            break;
        }
        top->metaslab_shift = ms_shift;
        top->n_ms = n_ms;
        top->asize = (uint64_t)n_ms << ms_shift;
        top->metaslab_array_obj = next_obj++;
        top->vdev_zap_top_obj = 0ULL;
        uint64_t dtl_obj = next_obj++;
        for (uint32_t l = 0U; l < top->n_leaves; l++) {
            top->leaves[l].vdev_zap_leaf = 0ULL;
            top->leaves[l].dtl_obj = dtl_obj;
        }
        for (uint32_t m = 0U; m < n_ms; m++) {
            top->ms_sm_objs[m] = next_obj++;
            top->ms_segs[m] = (mb_zfs_extent_t *)mb_kmalloc(
                ZFS_MS_MAX_SEGS * sizeof(mb_zfs_extent_t), alignof(mb_zfs_extent_t));
            if (top->ms_segs[m] == nullptr) {
                err = MB_ENOMEM;
                break;
            }
            mb_zfs_rt_init(&top->ms_rt[m], top->ms_segs[m], ZFS_MS_MAX_SEGS);
            (void)mb_zfs_rt_add(&top->ms_rt[m], (uint64_t)m << ms_shift, 1ULL << ms_shift);
        }
        if (mb_is_err(err)) {
            break;
        }
        top->ms_loaded = true;
        spa->total_asize += top->asize;
        total_ms_count += n_ms;
        total_leaf_count += ct->n_leaves;
    }
    spa->n_tops = req->n_tops;

    if (mb_is_err(err)) {
        zfs_spa_release(spa);
        return err;
    }

    /* Initialize empty MOS objset_phys_t. */
    spa->mos.os_type = MB_ZFS_DMU_OST_META;
    spa->mos.meta_dnode.type = MB_ZFS_DMU_OT_DNODE;
    spa->mos.meta_dnode.nlevels = 1U;
    spa->mos.meta_dnode.nblkptr = 3U;
    spa->mos.meta_dnode.indblkshift = 17U;
    spa->mos.meta_dnode.datablkszsec = 32U; /* 16 KiB */
    spa->mos.meta_dnode.checksum = MB_ZFS_CKSUM_FLETCHER_4;
    spa->mos.meta_dnode.compress = MB_ZFS_COMP_OFF;
    spa->mos.meta_dnode.flags = MB_ZFS_DNODE_FLAG_USED_BYTES;
    for (uint8_t i = 0U; i < 3U; i++) {
        spa->mos.meta_dnode.blkptr[i].is_hole = true;
    }

    uint64_t txg = 1ULL;
    uint64_t now = zfs_now_sec();
    mb_zfs_dnode_t *dn = zfs_alloc_dn();
    uint8_t *zbuf = (uint8_t *)mb_kmalloc(16384U, 64U);
    if (dn == nullptr || zbuf == nullptr) {
        if (zbuf != nullptr) {
            mb_kfree(zbuf, 16384U, 64U);
        }
        zfs_free_dn(dn);
        zfs_spa_release(spa);
        return MB_ENOMEM;
    }

    /* 1. Obj 14 (empty_bpobj), plus free_bpobj & sync_bplist (empty BPOBJs). */
    uint64_t free_bpobj_obj = next_obj++;
    uint64_t sync_bplist_obj = next_obj++;
    {
        uint64_t bpobjs[3] = { 14ULL, free_bpobj_obj, sync_bplist_obj };
        for (size_t bi = 0U; bi < 3U && mb_is_ok(err); bi++) {
            memset(dn, 0, sizeof(*dn));
            dn->type = MB_ZFS_DMU_OT_BPOBJ;
            dn->bonustype = MB_ZFS_DMU_OT_BPOBJ_HDR;
            dn->bonuslen = 48U;
            dn->indblkshift = 17U;
            dn->nlevels = 1U;
            dn->nblkptr = 3U;
            dn->checksum = MB_ZFS_CKSUM_FLETCHER_4;
            dn->compress = MB_ZFS_COMP_OFF;
            dn->flags = MB_ZFS_DNODE_FLAG_USED_BYTES;
            dn->datablkszsec = 256U;
            for (uint8_t i = 0U; i < 3U; i++) {
                dn->blkptr[i].is_hole = true;
            }
            err = zfs_objset_write_dnode(spa, &spa->mos, bpobjs[bi], dn, txg, 0ULL, nullptr, ctx);
        }
    }

    /* 2. Obj 1: DMU_POOL_DIRECTORY_OBJ */
    if (mb_is_ok(err)) {
        mb_zfs_mzap_init((mb_mut_span_t){ .ptr = zbuf, .len = 2048U }, 0x10101010ULL);
        (void)mb_zfs_mzap_set((mb_mut_span_t){ .ptr = zbuf, .len = 2048U }, "root_dataset", 2ULL);
        (void)mb_zfs_mzap_set((mb_mut_span_t){ .ptr = zbuf, .len = 2048U }, "config", 8ULL);
        (void)mb_zfs_mzap_set((mb_mut_span_t){ .ptr = zbuf, .len = 2048U }, "features_for_read",
                              9ULL);
        (void)mb_zfs_mzap_set((mb_mut_span_t){ .ptr = zbuf, .len = 2048U }, "features_for_write",
                              10ULL);
        (void)mb_zfs_mzap_set((mb_mut_span_t){ .ptr = zbuf, .len = 2048U }, "feature_descriptions",
                              11ULL);
        (void)mb_zfs_mzap_set((mb_mut_span_t){ .ptr = zbuf, .len = 2048U }, "feature_enabled_txg",
                              12ULL);
        (void)mb_zfs_mzap_set((mb_mut_span_t){ .ptr = zbuf, .len = 2048U }, "pool_props", 13ULL);
        (void)mb_zfs_mzap_set((mb_mut_span_t){ .ptr = zbuf, .len = 2048U }, "empty_bpobj", 14ULL);
        (void)mb_zfs_mzap_set((mb_mut_span_t){ .ptr = zbuf, .len = 2048U }, "free_bpobj",
                              free_bpobj_obj);
        (void)mb_zfs_mzap_set((mb_mut_span_t){ .ptr = zbuf, .len = 2048U }, "sync_bplist",
                              sync_bplist_obj);
        (void)mb_zfs_mzap_set((mb_mut_span_t){ .ptr = zbuf, .len = 2048U }, "deflate", 0ULL);
        (void)mb_zfs_mzap_set((mb_mut_span_t){ .ptr = zbuf, .len = 2048U }, "creation_version",
                              MB_ZFS_SPA_VERSION_5000);
        mb_zfs_blkptr_t bp = {};
        err = zfs_zio_write_cow(spa, zbuf, 2048U, MB_ZFS_DMU_OT_OBJECT_DIRECTORY, 0U,
                                MB_ZFS_COMP_OFF, MB_ZFS_CKSUM_FLETCHER_4, txg, 1ULL, false, 0U,
                                0ULL, 0U, &bp, ctx);
        if (mb_is_ok(err)) {
            memset(dn, 0, sizeof(*dn));
            dn->type = MB_ZFS_DMU_OT_OBJECT_DIRECTORY;
            dn->indblkshift = 17U;
            dn->nlevels = 1U;
            dn->nblkptr = 1U;
            dn->checksum = MB_ZFS_CKSUM_FLETCHER_4;
            dn->compress = MB_ZFS_COMP_OFF;
            dn->flags = MB_ZFS_DNODE_FLAG_USED_BYTES;
            dn->datablkszsec = 4U;
            dn->used = bp.dva[0].asize;
            dn->blkptr[0] = bp;
            err = zfs_objset_write_dnode(spa, &spa->mos, 1ULL, dn, txg, 0ULL, nullptr, ctx);
        }
    }

    /* 3. Obj 9 (features_for_read), 10 (features_for_write), 11 (descriptions), 12 (enabled_txg) */
    if (mb_is_ok(err)) {
        static const char *const k_read_feats[] = {
            "com.delphix:hole_birth",
            "com.delphix:embedded_data",
            "com.delphix:extensible_dataset",
            "org.illumos:lz4_compress",
        };
        mb_zfs_mzap_init((mb_mut_span_t){ .ptr = zbuf, .len = 2048U }, 0x20202020ULL);
        for (size_t i = 0U; i < sizeof(k_read_feats) / sizeof(k_read_feats[0]); i++) {
            (void)mb_zfs_mzap_set((mb_mut_span_t){ .ptr = zbuf, .len = 2048U }, k_read_feats[i],
                                  1ULL);
        }
        mb_zfs_blkptr_t bp = {};
        err = zfs_zio_write_cow(spa, zbuf, 2048U, MB_ZFS_DMU_OT_ZAP_OTHER, 0U, MB_ZFS_COMP_OFF,
                                MB_ZFS_CKSUM_FLETCHER_4, txg, 1ULL, false, 0U, 0ULL, 0U, &bp, ctx);
        if (mb_is_ok(err)) {
            memset(dn, 0, sizeof(*dn));
            dn->type = MB_ZFS_DMU_OT_ZAP_OTHER;
            dn->indblkshift = 17U;
            dn->nlevels = 1U;
            dn->nblkptr = 1U;
            dn->checksum = MB_ZFS_CKSUM_FLETCHER_4;
            dn->compress = MB_ZFS_COMP_OFF;
            dn->flags = MB_ZFS_DNODE_FLAG_USED_BYTES;
            dn->datablkszsec = 4U;
            dn->used = bp.dva[0].asize;
            dn->blkptr[0] = bp;
            err = zfs_objset_write_dnode(spa, &spa->mos, 9ULL, dn, txg, 0ULL, nullptr, ctx);
        }
    }
    if (mb_is_ok(err)) {
        mb_zfs_mzap_init((mb_mut_span_t){ .ptr = zbuf, .len = 2048U }, 0x21212121ULL);
        (void)mb_zfs_mzap_set((mb_mut_span_t){ .ptr = zbuf, .len = 2048U },
                              "com.delphix:empty_bpobj", 1ULL);
        (void)mb_zfs_mzap_set((mb_mut_span_t){ .ptr = zbuf, .len = 2048U },
                              "com.delphix:enabled_txg", 1ULL);
        (void)mb_zfs_mzap_set((mb_mut_span_t){ .ptr = zbuf, .len = 2048U },
                              "com.delphix:spacemap_histogram",
                              total_ms_count + total_leaf_count);
        (void)mb_zfs_mzap_set((mb_mut_span_t){ .ptr = zbuf, .len = 2048U },
                              "com.delphix:spacemap_v2", 1ULL);
        mb_zfs_blkptr_t bp = {};
        err = zfs_zio_write_cow(spa, zbuf, 2048U, MB_ZFS_DMU_OT_ZAP_OTHER, 0U, MB_ZFS_COMP_OFF,
                                MB_ZFS_CKSUM_FLETCHER_4, txg, 1ULL, false, 0U, 0ULL, 0U, &bp, ctx);
        if (mb_is_ok(err)) {
            memset(dn, 0, sizeof(*dn));
            dn->type = MB_ZFS_DMU_OT_ZAP_OTHER;
            dn->indblkshift = 17U;
            dn->nlevels = 1U;
            dn->nblkptr = 1U;
            dn->checksum = MB_ZFS_CKSUM_FLETCHER_4;
            dn->compress = MB_ZFS_COMP_OFF;
            dn->flags = MB_ZFS_DNODE_FLAG_USED_BYTES;
            dn->datablkszsec = 4U;
            dn->used = bp.dva[0].asize;
            dn->blkptr[0] = bp;
            err = zfs_objset_write_dnode(spa, &spa->mos, 10ULL, dn, txg, 0ULL, nullptr, ctx);
        }
    }
    if (mb_is_ok(err)) {
        err = zfs_create_empty_mzap_obj(spa, 11ULL, MB_ZFS_DMU_OT_ZAP_OTHER, 0U, 0U, txg, ctx);
    }
    if (mb_is_ok(err)) {
        mb_zfs_mzap_init((mb_mut_span_t){ .ptr = zbuf, .len = 2048U }, 0x22222222ULL);
        (void)mb_zfs_mzap_set((mb_mut_span_t){ .ptr = zbuf, .len = 2048U },
                              "com.delphix:hole_birth", 1ULL);
        (void)mb_zfs_mzap_set((mb_mut_span_t){ .ptr = zbuf, .len = 2048U },
                              "com.delphix:embedded_data", 1ULL);
        (void)mb_zfs_mzap_set((mb_mut_span_t){ .ptr = zbuf, .len = 2048U },
                              "com.delphix:extensible_dataset", 1ULL);
        (void)mb_zfs_mzap_set((mb_mut_span_t){ .ptr = zbuf, .len = 2048U },
                              "org.illumos:lz4_compress", 1ULL);
        (void)mb_zfs_mzap_set((mb_mut_span_t){ .ptr = zbuf, .len = 2048U },
                              "com.delphix:empty_bpobj", 1ULL);
        (void)mb_zfs_mzap_set((mb_mut_span_t){ .ptr = zbuf, .len = 2048U },
                              "com.delphix:enabled_txg", 1ULL);
        (void)mb_zfs_mzap_set((mb_mut_span_t){ .ptr = zbuf, .len = 2048U },
                              "com.delphix:spacemap_histogram", 1ULL);
        (void)mb_zfs_mzap_set((mb_mut_span_t){ .ptr = zbuf, .len = 2048U },
                              "com.delphix:spacemap_v2", 1ULL);
        mb_zfs_blkptr_t bp = {};
        err = zfs_zio_write_cow(spa, zbuf, 2048U, MB_ZFS_DMU_OT_ZAP_OTHER, 0U, MB_ZFS_COMP_OFF,
                                MB_ZFS_CKSUM_FLETCHER_4, txg, 1ULL, false, 0U, 0ULL, 0U, &bp, ctx);
        if (mb_is_ok(err)) {
            memset(dn, 0, sizeof(*dn));
            dn->type = MB_ZFS_DMU_OT_ZAP_OTHER;
            dn->indblkshift = 17U;
            dn->nlevels = 1U;
            dn->nblkptr = 1U;
            dn->checksum = MB_ZFS_CKSUM_FLETCHER_4;
            dn->compress = MB_ZFS_COMP_OFF;
            dn->flags = MB_ZFS_DNODE_FLAG_USED_BYTES;
            dn->datablkszsec = 4U;
            dn->used = bp.dva[0].asize;
            dn->blkptr[0] = bp;
            err = zfs_objset_write_dnode(spa, &spa->mos, 12ULL, dn, txg, 0ULL, nullptr, ctx);
        }
    }

    /* 4. Obj 13: pool_props */
    if (mb_is_ok(err)) {
        err = zfs_create_empty_mzap_obj(spa, 13ULL, MB_ZFS_DMU_OT_ZAP_OTHER, 0U, 0U, txg, ctx);
    }

    /* 5. Obj 8: MOS packed XDR config nvlist */
    if (mb_is_ok(err)) {
        mb_zfs_label_create_t *top_cfgs = (mb_zfs_label_create_t *)mb_kmalloc(
            4U * sizeof(mb_zfs_label_create_t), alignof(mb_zfs_label_create_t));
        if (top_cfgs == nullptr) {
            err = MB_ENOMEM;
        } else {
            memset(top_cfgs, 0, 4U * sizeof(mb_zfs_label_create_t));
            uint32_t nt = spa->n_tops <= 4U ? spa->n_tops : 4U;
            for (uint32_t t = 0U; t < nt; t++) {
                zfs_top_vdev_t *top = &spa->tops[t];
                memcpy(top_cfgs[t].pool_name, spa->name, sizeof(top_cfgs[t].pool_name));
                top_cfgs[t].pool_guid = spa->pool_guid;
                top_cfgs[t].pool_state = MB_ZFS_POOL_STATE_ACTIVE;
                top_cfgs[t].txg = txg;
                top_cfgs[t].vdev_children = spa->n_tops;
                top_cfgs[t].top_id = top->top_id;
                top_cfgs[t].top_guid = top->top_guid;
                top_cfgs[t].leaf_guid = top->leaves[0].guid;
                top_cfgs[t].ashift = top->ashift;
                top_cfgs[t].asize = top->asize;
                top_cfgs[t].metaslab_array = top->metaslab_array_obj;
                top_cfgs[t].metaslab_shift = top->metaslab_shift;
                top_cfgs[t].vdev_zap_top = top->vdev_zap_top_obj;
                top_cfgs[t].vdev_zap_leaf = top->leaves[0].vdev_zap_leaf;
                top_cfgs[t].dtl_obj = top->leaves[0].dtl_obj;
                top_cfgs[t].top_kind = top->kind;
                top_cfgs[t].n_mirror_leaves = top->n_leaves;
                memcpy(top_cfgs[t].leaf_path, top->leaves[0].path, sizeof(top_cfgs[t].leaf_path));
                for (uint32_t l = 0U; l < top->n_leaves && l < 4U; l++) {
                    top_cfgs[t].mirror_leaf_guids[l] = top->leaves[l].guid;
                    top_cfgs[t].mirror_leaf_zaps[l] = top->leaves[l].vdev_zap_leaf;
                    memcpy(top_cfgs[t].mirror_leaf_paths[l], top->leaves[l].path,
                           sizeof(top_cfgs[t].mirror_leaf_paths[l]));
                }
            }
            size_t cfg_len = 0U;
            err = mb_zfs_encode_mos_config_xdr(
                top_cfgs, nt, spa->vdev_zap_root, (mb_mut_span_t){ .ptr = zbuf, .len = 16384U },
                &cfg_len);
            mb_kfree(top_cfgs, 4U * sizeof(mb_zfs_label_create_t), alignof(mb_zfs_label_create_t));
            if (mb_is_ok(err)) {
                uint32_t bsz = zfs_roundup_p2_u32(cfg_len);
                if (bsz > cfg_len) {
                    memset(zbuf + cfg_len, 0, bsz - cfg_len);
                }
                mb_zfs_blkptr_t bp = {};
                err = zfs_zio_write_cow(spa, zbuf, bsz, MB_ZFS_DMU_OT_PACKED_NVLIST, 0U,
                                        MB_ZFS_COMP_OFF, MB_ZFS_CKSUM_FLETCHER_4, txg, 1ULL, false,
                                        0U, 0ULL, 0U, &bp, ctx);
                if (mb_is_ok(err)) {
                    memset(dn, 0, sizeof(*dn));
                    dn->type = MB_ZFS_DMU_OT_PACKED_NVLIST;
                    dn->bonustype = MB_ZFS_DMU_OT_PACKED_NVLIST_SIZE;
                    dn->bonuslen = 8U;
                    ctl_wr64le(dn->bonus, (uint64_t)cfg_len);
                    dn->indblkshift = 17U;
                    dn->nlevels = 1U;
                    dn->nblkptr = 3U;
                    dn->checksum = MB_ZFS_CKSUM_FLETCHER_4;
                    dn->compress = MB_ZFS_COMP_OFF;
                    dn->flags = MB_ZFS_DNODE_FLAG_USED_BYTES;
                    dn->datablkszsec = (uint16_t)(bsz >> 9);
                    dn->used = bp.dva[0].asize;
                    dn->blkptr[0] = bp;
                    dn->blkptr[1].is_hole = true;
                    dn->blkptr[2].is_hole = true;
                    err =
                        zfs_objset_write_dnode(spa, &spa->mos, 8ULL, dn, txg, 0ULL, nullptr, ctx);
                }
            }
        }
    }

    /* 6. Per-top vdev MOS objects (metaslab_array, vdev_zap_top/leaf, DTL, space map dnodes). */
    for (uint32_t t = 0U; t < spa->n_tops && mb_is_ok(err); t++) {
        zfs_top_vdev_t *top = &spa->tops[t];
        /* metaslab_array */
        uint32_t arr_bsz = zfs_roundup_p2_u32((size_t)top->n_ms * 8U);
        memset(zbuf, 0, arr_bsz);
        for (uint32_t m = 0U; m < top->n_ms; m++) {
            ctl_wr64le(zbuf + (size_t)m * 8U, top->ms_sm_objs[m]);
        }
        mb_zfs_blkptr_t abp = {};
        err = zfs_zio_write_cow(spa, zbuf, arr_bsz, MB_ZFS_DMU_OT_OBJECT_ARRAY, 0U,
                                MB_ZFS_COMP_OFF, MB_ZFS_CKSUM_FLETCHER_4, txg, 1ULL, false, 0U,
                                0ULL, 0U, &abp, ctx);
        if (mb_is_ok(err)) {
            memset(dn, 0, sizeof(*dn));
            dn->type = MB_ZFS_DMU_OT_OBJECT_ARRAY;
            dn->indblkshift = 17U;
            dn->nlevels = 1U;
            dn->nblkptr = 3U;
            dn->checksum = MB_ZFS_CKSUM_FLETCHER_4;
            dn->compress = MB_ZFS_COMP_OFF;
            dn->flags = MB_ZFS_DNODE_FLAG_USED_BYTES;
            dn->datablkszsec = (uint16_t)(arr_bsz >> 9);
            dn->used = abp.dva[0].asize;
            dn->blkptr[0] = abp;
            dn->blkptr[1].is_hole = true;
            dn->blkptr[2].is_hole = true;
            err = zfs_objset_write_dnode(spa, &spa->mos, top->metaslab_array_obj, dn, txg, 0ULL,
                                         nullptr, ctx);
        }
        if (mb_is_ok(err) && top->vdev_zap_top_obj != 0ULL) {
            err = zfs_create_empty_mzap_obj(spa, top->vdev_zap_top_obj, MB_ZFS_DMU_OT_ZAP_OTHER,
                                            0U, 0U, txg, ctx);
        }
        for (uint32_t l = 0U; l < top->n_leaves && mb_is_ok(err); l++) {
            if (top->leaves[l].vdev_zap_leaf != 0ULL) {
                err = zfs_create_empty_mzap_obj(spa, top->leaves[l].vdev_zap_leaf,
                                                MB_ZFS_DMU_OT_ZAP_OTHER, 0U, 0U, txg, ctx);
            }
        }
        /* DTL space map */
        if (mb_is_ok(err)) {
            memset(dn, 0, sizeof(*dn));
            dn->type = MB_ZFS_DMU_OT_SPACE_MAP;
            dn->bonustype = MB_ZFS_DMU_OT_SPACE_MAP_HEADER;
            dn->bonuslen = 320U;
            dn->indblkshift = 14U;
            dn->nlevels = 1U;
            dn->nblkptr = 1U;
            dn->checksum = MB_ZFS_CKSUM_FLETCHER_4;
            dn->compress = MB_ZFS_COMP_OFF;
            dn->flags = MB_ZFS_DNODE_FLAG_USED_BYTES;
            dn->datablkszsec = 256U; /* 128 KiB space map blocks */
            dn->blkptr[0].is_hole = true;
            mb_zfs_sm_phys_t smp = { .object = top->leaves[0].dtl_obj };
            mb_zfs_encode_sm_phys(&smp, (mb_mut_span_t){ .ptr = dn->bonus, .len = 320U });
            err = zfs_objset_write_dnode(spa, &spa->mos, top->leaves[0].dtl_obj, dn, txg, 0ULL,
                                         nullptr, ctx);
        }
        /* Per-metaslab space map dnodes (empty initially; populated by zfs_spa_commit_mos_and_ub!) */
        for (uint32_t m = 0U; m < top->n_ms && mb_is_ok(err); m++) {
            memset(dn, 0, sizeof(*dn));
            dn->type = MB_ZFS_DMU_OT_SPACE_MAP;
            dn->bonustype = MB_ZFS_DMU_OT_SPACE_MAP_HEADER;
            dn->bonuslen = 320U;
            dn->indblkshift = 14U;
            dn->nlevels = 1U;
            dn->nblkptr = 1U;
            dn->checksum = MB_ZFS_CKSUM_FLETCHER_4;
            dn->compress = MB_ZFS_COMP_OFF;
            dn->flags = MB_ZFS_DNODE_FLAG_USED_BYTES;
            dn->datablkszsec = 256U; /* 128 KiB space map blocks */
            dn->blkptr[0].is_hole = true;
            mb_zfs_sm_phys_t smp = { .object = top->ms_sm_objs[m] };
            mb_zfs_rt_histogram(&top->ms_rt[m], (uint32_t)top->ashift, smp.histogram);
            mb_zfs_encode_sm_phys(&smp, (mb_mut_span_t){ .ptr = dn->bonus, .len = 320U });
            err = zfs_objset_write_dnode(spa, &spa->mos, top->ms_sm_objs[m], dn, txg, 0ULL, nullptr,
                                         ctx);
        }
    }

    /* 7. Root ZPL v5 objset + DSL hierarchy (Objs 2..7, 15..18). */
    mb_zfs_blkptr_t root_os_bp = {};
    uint64_t r_ref = 0ULL, r_comp = 0ULL, r_uncomp = 0ULL;
    if (mb_is_ok(err)) {
        err = zfs_create_empty_zpl_objset(spa, txg, &root_os_bp, &r_ref, &r_comp, &r_uncomp, ctx);
    }

    /* Obj 4: root child_dir_zapobj ($MOS=15, $ORIGIN=16, $FREE=17) */
    if (mb_is_ok(err)) {
        mb_zfs_mzap_init((mb_mut_span_t){ .ptr = zbuf, .len = 512U }, 0x40404040ULL);
        (void)mb_zfs_mzap_set((mb_mut_span_t){ .ptr = zbuf, .len = 512U }, "$MOS", 15ULL);
        (void)mb_zfs_mzap_set((mb_mut_span_t){ .ptr = zbuf, .len = 512U }, "$ORIGIN", 16ULL);
        (void)mb_zfs_mzap_set((mb_mut_span_t){ .ptr = zbuf, .len = 512U }, "$FREE", 17ULL);
        mb_zfs_blkptr_t bp = {};
        err = zfs_zio_write_cow(spa, zbuf, 512U, MB_ZFS_DMU_OT_DSL_DIR_CHILD_MAP, 0U,
                                MB_ZFS_COMP_OFF, MB_ZFS_CKSUM_FLETCHER_4, txg, 1ULL, false, 0U,
                                0ULL, 0U, &bp, ctx);
        if (mb_is_ok(err)) {
            memset(dn, 0, sizeof(*dn));
            dn->type = MB_ZFS_DMU_OT_DSL_DIR_CHILD_MAP;
            dn->indblkshift = 17U;
            dn->nlevels = 1U;
            dn->nblkptr = 3U;
            dn->checksum = MB_ZFS_CKSUM_FLETCHER_4;
            dn->compress = MB_ZFS_COMP_OFF;
            dn->flags = MB_ZFS_DNODE_FLAG_USED_BYTES;
            dn->datablkszsec = 1U;
            dn->used = bp.dva[0].asize;
            dn->blkptr[0] = bp;
            dn->blkptr[1].is_hole = true;
            dn->blkptr[2].is_hole = true;
            err = zfs_objset_write_dnode(spa, &spa->mos, 4ULL, dn, txg, 0ULL, nullptr, ctx);
        }
    }
    /* Obj 5: root props_zapobj, Obj 6: root snapnames_zapobj, Obj 7: root deadlist */
    if (mb_is_ok(err)) {
        err = zfs_create_empty_mzap_obj(spa, 5ULL, MB_ZFS_DMU_OT_DSL_PROPS, 0U, 0U, txg, ctx);
    }
    if (mb_is_ok(err)) {
        err = zfs_create_empty_mzap_obj(spa, 6ULL, MB_ZFS_DMU_OT_DSL_DS_SNAP_MAP, 0U, 0U, txg, ctx);
    }
    if (mb_is_ok(err)) {
        err = zfs_create_deadlist_obj(spa, 7ULL, 14ULL, true, txg, ctx);
    }

    /* Hidden DSL dirs: Obj 15 ($MOS), Obj 16 ($ORIGIN) + head Obj 18, Obj 17 ($FREE). */
    if (mb_is_ok(err)) {
        uint64_t h_objs[3] = { 15ULL, 16ULL, 17ULL };
        for (size_t hi = 0U; hi < 3U && mb_is_ok(err); hi++) {
            uint64_t h_ch = next_obj++;
            uint64_t h_pr = next_obj++;
            err = zfs_create_empty_mzap_obj(spa, h_ch, MB_ZFS_DMU_OT_DSL_DIR_CHILD_MAP, 0U, 0U,
                                            txg, ctx);
            if (mb_is_ok(err)) {
                err = zfs_create_empty_mzap_obj(spa, h_pr, MB_ZFS_DMU_OT_DSL_PROPS, 0U, 0U, txg,
                                                ctx);
            }
            if (mb_is_err(err)) {
                break;
            }
            memset(dn, 0, sizeof(*dn));
            dn->type = MB_ZFS_DMU_OT_DSL_DIR;
            dn->bonustype = MB_ZFS_DMU_OT_DSL_DIR;
            dn->bonuslen = 256U;
            dn->indblkshift = 17U;
            dn->nlevels = 1U;
            dn->nblkptr = 1U;
            dn->checksum = MB_ZFS_CKSUM_FLETCHER_4;
            dn->compress = MB_ZFS_COMP_OFF;
            dn->flags = MB_ZFS_DNODE_FLAG_USED_BYTES;
            dn->datablkszsec = 1U;
            dn->blkptr[0].is_hole = true;
            mb_zfs_dsl_dir_t hdd = {};
            hdd.creation_time = now;
            hdd.parent_obj = 2ULL;
            hdd.head_dataset_obj = (h_objs[hi] == 16ULL) ? 18ULL : 0ULL;
            hdd.child_dir_zapobj = h_ch;
            hdd.props_zapobj = h_pr;
            mb_zfs_encode_dsl_dir(&hdd, (mb_mut_span_t){ .ptr = dn->bonus, .len = 256U });
            ctl_wr64le(dn->bonus + 96U, 1ULL); /* DD_FLAG_USED_BREAKDOWN */
            err = zfs_objset_write_dnode(spa, &spa->mos, h_objs[hi], dn, txg, 0ULL, nullptr, ctx);
        }
        /* Obj 18 ($ORIGIN head dataset) + empty $ORIGIN snapshot (o_snap) */
        uint64_t o_snap = 0ULL;
        if (mb_is_ok(err)) {
            uint64_t o_sn = next_obj++;
            uint64_t o_dl = next_obj++;
            o_snap = next_obj++;
            uint64_t o_snap_dl = next_obj++;
            err = zfs_create_empty_mzap_obj(spa, o_sn, MB_ZFS_DMU_OT_DSL_DS_SNAP_MAP, 0U, 0U, txg,
                                            ctx);
            if (mb_is_ok(err)) {
                err = zfs_mos_zap_set_u64(spa, o_sn, "$ORIGIN", o_snap, txg, ctx);
            }
            if (mb_is_ok(err)) {
                err = zfs_create_deadlist_obj(spa, o_dl, 14ULL, true, txg, ctx);
            }
            if (mb_is_ok(err)) {
                err = zfs_create_deadlist_obj(spa, o_snap_dl, 14ULL, false, txg, ctx);
            }
            if (mb_is_ok(err)) {
                memset(dn, 0, sizeof(*dn));
                dn->type = MB_ZFS_DMU_OT_DSL_DATASET;
                dn->bonustype = MB_ZFS_DMU_OT_DSL_DATASET;
                dn->bonuslen = 320U;
                dn->indblkshift = 17U;
                dn->nlevels = 1U;
                dn->nblkptr = 1U;
                dn->checksum = MB_ZFS_CKSUM_FLETCHER_4;
                dn->compress = MB_ZFS_COMP_OFF;
                dn->flags = MB_ZFS_DNODE_FLAG_USED_BYTES;
                dn->datablkszsec = 1U;
                dn->blkptr[0].is_hole = true;
                mb_zfs_dsl_dataset_t osnap = {};
                osnap.dir_obj = 16ULL;
                osnap.next_snap_obj = 18ULL;
                osnap.num_children = 2ULL;
                osnap.creation_time = now;
                osnap.creation_txg = 0ULL;
                osnap.fsid_guid = zfs_next_guid();
                osnap.guid = zfs_next_guid();
                osnap.bp.is_hole = true;
                mb_zfs_encode_dsl_dataset(&osnap, (mb_mut_span_t){ .ptr = dn->bonus, .len = 320U });
                ctl_wr64le(dn->bonus + 64U, o_snap_dl); /* ds_deadlist_obj */
                err = zfs_objset_write_dnode(spa, &spa->mos, o_snap, dn, txg, 0ULL, nullptr, ctx);
            }
            if (mb_is_ok(err)) {
                memset(dn, 0, sizeof(*dn));
                dn->type = MB_ZFS_DMU_OT_DSL_DATASET;
                dn->bonustype = MB_ZFS_DMU_OT_DSL_DATASET;
                dn->bonuslen = 320U;
                dn->indblkshift = 17U;
                dn->nlevels = 1U;
                dn->nblkptr = 1U;
                dn->checksum = MB_ZFS_CKSUM_FLETCHER_4;
                dn->compress = MB_ZFS_COMP_OFF;
                dn->flags = MB_ZFS_DNODE_FLAG_USED_BYTES;
                dn->datablkszsec = 1U;
                dn->blkptr[0].is_hole = true;
                mb_zfs_dsl_dataset_t ods = {};
                ods.dir_obj = 16ULL;
                ods.prev_snap_obj = o_snap;
                ods.prev_snap_txg = 0ULL;
                ods.snapnames_zapobj = o_sn;
                ods.creation_time = now;
                ods.creation_txg = txg;
                ods.fsid_guid = zfs_next_guid();
                ods.guid = zfs_next_guid();
                ods.bp.is_hole = true;
                mb_zfs_encode_dsl_dataset(&ods, (mb_mut_span_t){ .ptr = dn->bonus, .len = 320U });
                ctl_wr64le(dn->bonus + 64U, o_dl); /* ds_deadlist_obj */
                err = zfs_objset_write_dnode(spa, &spa->mos, 18ULL, dn, txg, 0ULL, nullptr, ctx);
            }
        }

        /* Obj 2: root_dataset dsl_dir, Obj 3: root_dataset dsl_dataset */
        if (mb_is_ok(err)) {
            memset(dn, 0, sizeof(*dn));
            dn->type = MB_ZFS_DMU_OT_DSL_DIR;
            dn->bonustype = MB_ZFS_DMU_OT_DSL_DIR;
            dn->bonuslen = 256U;
            dn->indblkshift = 17U;
            dn->nlevels = 1U;
            dn->nblkptr = 1U;
            dn->checksum = MB_ZFS_CKSUM_FLETCHER_4;
            dn->compress = MB_ZFS_COMP_OFF;
            dn->flags = MB_ZFS_DNODE_FLAG_USED_BYTES;
            dn->datablkszsec = 1U;
            dn->blkptr[0].is_hole = true;
            mb_zfs_dsl_dir_t rdd = {};
            rdd.creation_time = now;
            rdd.head_dataset_obj = 3ULL;
            rdd.origin_obj = o_snap;
            rdd.child_dir_zapobj = 4ULL;
            rdd.props_zapobj = 5ULL;
            rdd.used_bytes = r_ref;
            rdd.compressed_bytes = r_comp;
            rdd.uncompressed_bytes = r_uncomp;
            mb_zfs_encode_dsl_dir(&rdd, (mb_mut_span_t){ .ptr = dn->bonus, .len = 256U });
            ctl_wr64le(dn->bonus + 96U, 1ULL);        /* DD_FLAG_USED_BREAKDOWN */
            ctl_wr64le(dn->bonus + 104U + 0U, r_ref); /* DD_USED_HEAD */
            err = zfs_objset_write_dnode(spa, &spa->mos, 2ULL, dn, txg, 0ULL, nullptr, ctx);
        }
        if (mb_is_ok(err)) {
            memset(dn, 0, sizeof(*dn));
            dn->type = MB_ZFS_DMU_OT_DSL_DATASET;
            dn->bonustype = MB_ZFS_DMU_OT_DSL_DATASET;
            dn->bonuslen = 320U;
            dn->indblkshift = 17U;
            dn->nlevels = 1U;
            dn->nblkptr = 1U;
            dn->checksum = MB_ZFS_CKSUM_FLETCHER_4;
            dn->compress = MB_ZFS_COMP_OFF;
            dn->flags = MB_ZFS_DNODE_FLAG_USED_BYTES;
            dn->datablkszsec = 1U;
            dn->blkptr[0].is_hole = true;
            mb_zfs_dsl_dataset_t rds = {};
            rds.dir_obj = 2ULL;
            rds.prev_snap_obj = o_snap;
            rds.prev_snap_txg = 0ULL;
            rds.snapnames_zapobj = 6ULL;
            rds.creation_time = now;
            rds.creation_txg = txg;
            rds.fsid_guid = zfs_next_guid();
            rds.guid = zfs_next_guid();
            rds.referenced_bytes = r_ref;
            rds.compressed_bytes = r_comp;
            rds.uncompressed_bytes = r_uncomp;
            rds.unique_bytes = r_ref;
            rds.bp = root_os_bp;
            mb_zfs_encode_dsl_dataset(&rds, (mb_mut_span_t){ .ptr = dn->bonus, .len = 320U });
            ctl_wr64le(dn->bonus + 64U, 7ULL); /* ds_deadlist_obj */
            err = zfs_objset_write_dnode(spa, &spa->mos, 3ULL, dn, txg, 0ULL, nullptr, ctx);
        }
    }

    mb_kfree(zbuf, 16384U, 64U);
    zfs_free_dn(dn);

    /* Optional root mountpoint / pool comment / autotrim persisted in TXG 1. */
    if (mb_is_ok(err) && req->root_mountpoint[0] != '\0') {
        err = zfs_mos_zap_set_str(spa, 5ULL, "mountpoint", req->root_mountpoint, txg, ctx);
    }
    if (mb_is_ok(err) && req->comment[0] != '\0') {
        err = zfs_mos_zap_set_str(spa, 13ULL, "comment", req->comment, txg, ctx);
    }
    if (mb_is_ok(err) && req->autotrim) {
        err = zfs_mos_zap_set_u64(spa, 13ULL, "autotrim", 1ULL, txg, ctx);
    }

    /* Write vdev labels L0..L3 across all leaves before committing uberblock TXG 1! */
    if (mb_is_ok(err)) {
        spa->ub.magic = MB_ZFS_UBERBLOCK_MAGIC;
        spa->ub.version = MB_ZFS_SPA_VERSION_5000;
        spa->ub.txg = 0ULL;
        spa->ub.guid_sum = zfs_compute_guid_sum(spa);
        spa->ub.timestamp = now;
        err = zfs_write_all_vdev_labels(spa, MB_ZFS_POOL_STATE_ACTIVE, ctx);
    }
    if (mb_is_ok(err)) {
        err = zfs_spa_commit_mos_and_ub(spa, txg, ctx);
    }
    if (mb_is_err(err)) {
        zfs_spa_release(spa);
        return err;
    }

    spa->state = MB_ZFS_POOL_ONLINE;
    spa->synced_txg = txg;
    spa->open_txg = txg + 1ULL;
    zfs_pool_registry_register(spa);
    zfs_spa_release(spa);
    mb_logf("zfs-lite: created pool '%s' (tops=%u, ashift=%llu, asize=%llu MiB)\n", req->pool_name,
            req->n_tops, (unsigned long long)spa->tops[0].ashift,
            (unsigned long long)(spa->total_asize >> 20));
    return MB_OK;
}

/* ---------------- Pool Info Snapshot Builder ---------------- */

static uint64_t zfs_vdev_state_to_freebsd(enum mb_zfs_vdev_state st) {
    switch (st) {
    case MB_ZFS_VDEV_HEALTHY:
        return 7ULL; /* VDEV_STATE_HEALTHY */
    case MB_ZFS_VDEV_DEGRADED:
        return 6ULL; /* VDEV_STATE_DEGRADED */
    case MB_ZFS_VDEV_FAULTED:
        return 5ULL; /* VDEV_STATE_FAULTED */
    case MB_ZFS_VDEV_REMOVED:
        return 3ULL; /* VDEV_STATE_REMOVED */
    case MB_ZFS_VDEV_CLOSED:
        return 2ULL; /* VDEV_STATE_OFFLINE */
    }
    return 7ULL;
}

static mb_errno_t zfs_resolve_ds_obj_to_name(zfs_spa_t *MB_NONNULL spa, uint64_t target_ds_obj,
                                             char *MB_NONNULL out_name, size_t cap,
                                             mb_sleepable_t *MB_NONNULL ctx) MB_REQUIRES(ctx) {
    if (target_ds_obj == 0ULL) {
        out_name[0] = '\0';
        return MB_ENOENT;
    }
    mb_zfs_dnode_t *dn = zfs_alloc_dn();
    if (dn == nullptr) {
        return MB_ENOMEM;
    }
    mb_errno_t err = zfs_objset_get_dnode(spa, &spa->mos, target_ds_obj, dn, ctx);
    if (mb_is_err(err) || dn->bonustype != MB_ZFS_DMU_OT_DSL_DATASET) {
        zfs_free_dn(dn);
        return MB_ENOENT;
    }
    mb_zfs_dsl_dataset_t ds = {};
    err = mb_zfs_parse_dsl_dataset((mb_span_t){ .ptr = dn->bonus, .len = dn->bonuslen }, &ds);
    if (mb_is_err(err)) {
        zfs_free_dn(dn);
        return err;
    }

    /* Walk dsl_dir parent chain up to root_dataset to reconstruct full path. */
    char comps[12][64];
    size_t ncomps = 0U;
    uint64_t cur_dir = ds.dir_obj;
    bool is_snap = false;
    char snap_tail[64] = {};

    /* Check if target_ds_obj is a snapshot (dir's head_dataset_obj != target_ds_obj). */
    mb_zfs_dnode_t *ddn = zfs_alloc_dn();
    mb_zfs_dnode_t *zdn = zfs_alloc_dn();
    if (ddn == nullptr || zdn == nullptr) {
        zfs_free_dn(ddn);
        zfs_free_dn(zdn);
        zfs_free_dn(dn);
        return MB_ENOMEM;
    }

    if (mb_is_ok(zfs_objset_get_dnode(spa, &spa->mos, cur_dir, ddn, ctx))) {
        mb_zfs_dsl_dir_t cdd = {};
        if (mb_is_ok(mb_zfs_parse_dsl_dir((mb_span_t){ .ptr = ddn->bonus, .len = ddn->bonuslen },
                                          &cdd)) &&
            cdd.head_dataset_obj != target_ds_obj && cdd.head_dataset_obj != 0ULL) {
            is_snap = true;
            if (mb_is_ok(zfs_objset_get_dnode(spa, &spa->mos, cdd.head_dataset_obj, dn, ctx))) {
                mb_zfs_dsl_dataset_t hds = {};
                if (mb_is_ok(mb_zfs_parse_dsl_dataset(
                        (mb_span_t){ .ptr = dn->bonus, .len = dn->bonuslen }, &hds)) &&
                    hds.snapnames_zapobj != 0ULL &&
                    mb_is_ok(zfs_objset_get_dnode(spa, &spa->mos, hds.snapnames_zapobj, zdn,
                                                  ctx))) {
                    for (uint64_t idx = 0ULL;; idx++) {
                        char sn[64];
                        uint64_t sv = 0ULL;
                        bool eof = false;
                        if (mb_is_err(zfs_zap_iter_at(spa, zdn, idx, sn, sizeof(sn), &sv, &eof,
                                                      ctx)) ||
                            eof) {
                            break;
                        }
                        if (sv == target_ds_obj) {
                            memcpy(snap_tail, sn, sizeof(snap_tail));
                            break;
                        }
                    }
                }
            }
        }
    }

    while (cur_dir != 0ULL && ncomps < 12U) {
        if (mb_is_err(zfs_objset_get_dnode(spa, &spa->mos, cur_dir, ddn, ctx))) {
            break;
        }
        mb_zfs_dsl_dir_t cdd = {};
        if (mb_is_err(mb_zfs_parse_dsl_dir((mb_span_t){ .ptr = ddn->bonus, .len = ddn->bonuslen },
                                           &cdd))) {
            break;
        }
        if (cdd.parent_obj == 0ULL) {
            break; /* Reached root_dataset */
        }
        /* Find cur_dir in parent's child_dir_zapobj. */
        if (mb_is_err(zfs_objset_get_dnode(spa, &spa->mos, cdd.parent_obj, dn, ctx))) {
            break;
        }
        mb_zfs_dsl_dir_t pdd = {};
        if (mb_is_err(mb_zfs_parse_dsl_dir((mb_span_t){ .ptr = dn->bonus, .len = dn->bonuslen },
                                           &pdd)) ||
            pdd.child_dir_zapobj == 0ULL) {
            break;
        }
        if (mb_is_err(zfs_objset_get_dnode(spa, &spa->mos, pdd.child_dir_zapobj, zdn, ctx))) {
            break;
        }
        bool found = false;
        for (uint64_t idx = 0ULL;; idx++) {
            char cn[64];
            uint64_t cv = 0ULL;
            bool eof = false;
            if (mb_is_err(zfs_zap_iter_at(spa, zdn, idx, cn, sizeof(cn), &cv, &eof, ctx)) || eof) {
                break;
            }
            if (cv == cur_dir) {
                memcpy(comps[ncomps++], cn, sizeof(comps[0]));
                found = true;
                break;
            }
        }
        if (!found) {
            break;
        }
        cur_dir = cdd.parent_obj;
    }

    zfs_free_dn(ddn);
    zfs_free_dn(zdn);
    zfs_free_dn(dn);

    size_t pos = (size_t)mb_snprintf(out_name, cap, "%s", spa->name);
    for (size_t i = ncomps; i > 0U && pos + 2U < cap; i--) {
        pos += (size_t)mb_snprintf(out_name + pos, cap - pos, "/%s", comps[i - 1U]);
    }
    if (is_snap && snap_tail[0] != '\0' && pos + 2U < cap) {
        (void)mb_snprintf(out_name + pos, cap - pos, "@%s", snap_tail);
    }
    return MB_OK;
}

static void zfs_fill_pool_info(zfs_spa_t *MB_NONNULL spa, mb_zfs_pool_info_t *MB_NONNULL out,
                               mb_sleepable_t *MB_NONNULL ctx) MB_REQUIRES(ctx) {
    memset(out, 0, sizeof(*out));
    memcpy(out->name, spa->name, sizeof(out->name));
    out->pool_guid = spa->pool_guid;
    out->load_guid = spa->load_guid != 0ULL ? spa->load_guid : (spa->pool_guid ^ 0x5a4653ULL);
    out->version = MB_ZFS_SPA_VERSION_5000;
    out->pool_state = MB_ZFS_POOL_STATE_ACTIVE;
    out->txg = spa->ub.txg;
    out->vdev_zap_root = spa->vdev_zap_root;
    out->read_only = spa->read_only;
    out->autotrim = spa->autotrim;
    out->has_log_spacemap = spa->has_log_spacemap;
    out->has_spacemap_v2 = spa->has_spacemap_v2;
    out->has_spacemap_hist = spa->has_spacemap_hist;
    out->has_hole_birth = spa->has_hole_birth;
    out->has_lz4 = spa->has_lz4;
    out->last_scrubbed_txg = spa->last_scrubbed_txg;
    out->scan_state = spa->scan_state;
    out->scan_examined = spa->scan_examined;
    out->scan_errors = spa->scan_errors;
    memcpy(out->comment, spa->comment, sizeof(out->comment));
    memcpy(out->altroot, spa->altroot, sizeof(out->altroot));
    if (spa->bootfs_obj != 0ULL) {
        (void)zfs_resolve_ds_obj_to_name(spa, spa->bootfs_obj, out->bootfs, sizeof(out->bootfs),
                                         ctx);
    }

    uint64_t total_size = 0ULL;
    uint64_t total_free = 0ULL;
    uint64_t total_errs = spa->cksum_errors;
    bool any_degraded = false;
    bool any_faulted = false;

    out->n_tops = spa->n_tops;
    for (uint32_t t = 0U; t < spa->n_tops; t++) {
        const zfs_top_vdev_t *top = &spa->tops[t];
        mb_zfs_top_info_t *ti = &out->tops[t];
        ti->top_id = top->top_id;
        ti->top_guid = top->top_guid;
        ti->ashift = top->ashift;
        ti->asize = top->asize > 0ULL ? top->asize : spa->total_asize;
        ti->metaslab_array = top->metaslab_array_obj;
        ti->metaslab_shift = top->metaslab_shift > 0ULL ? top->metaslab_shift : 24ULL;
        ti->vdev_zap_top = top->vdev_zap_top_obj;
        ti->kind = top->kind;
        ti->n_leaves = top->n_leaves;

        uint64_t top_free = 0ULL;
        if (top->ms_loaded) {
            for (uint32_t m = 0U; m < top->n_ms; m++) {
                top_free += top->ms_rt[m].total_space;
            }
        } else {
            top_free = ti->asize;
        }
        ti->allocated = (ti->asize > top_free) ? (ti->asize - top_free) : 0ULL;
        total_size += ti->asize;
        total_free += top_free;

        uint32_t healthy_leaves = 0U;
        for (uint32_t l = 0U; l < top->n_leaves; l++) {
            const zfs_leaf_t *leaf = &top->leaves[l];
            mb_zfs_leaf_info_t *li = &ti->leaves[l];
            li->guid = leaf->guid;
            li->vdev_zap_leaf = leaf->vdev_zap_leaf;
            li->dtl_obj = leaf->dtl_obj;
            li->psize = leaf->psize;
            li->state = zfs_vdev_state_to_freebsd(leaf->state);
            li->read_errors = leaf->read_errors;
            li->write_errors = leaf->write_errors;
            li->cksum_errors = leaf->cksum_errors;
            li->read_ops = leaf->read_ops;
            li->write_ops = leaf->write_ops;
            li->read_bytes = leaf->read_bytes;
            li->write_bytes = leaf->write_bytes;
            memcpy(li->path, leaf->path, sizeof(li->path));
            if (leaf->state == MB_ZFS_VDEV_HEALTHY) {
                healthy_leaves++;
            }
            total_errs += leaf->read_errors + leaf->write_errors + leaf->cksum_errors;
        }
        if (healthy_leaves == 0U) {
            ti->state = 5ULL; /* FAULTED */
            any_faulted = true;
        } else if (healthy_leaves < top->n_leaves) {
            ti->state = 6ULL; /* DEGRADED */
            any_degraded = true;
        } else {
            ti->state = 7ULL; /* HEALTHY */
        }
    }

    out->total_size = total_size > 0ULL ? total_size : spa->total_asize;
    out->free_space = total_free;
    out->allocated = (out->total_size > total_free) ? (out->total_size - total_free) : 0ULL;
    out->error_count = total_errs;
    out->health = any_faulted ? 5ULL : (any_degraded ? 6ULL : 7ULL);
}

/* ---------------- Pool Tryimport / Import / Export / Destroy / List / Stats ---------------- */

mb_errno_t mb_zfs_pool_tryimport(const char *MB_NULLABLE want_name, uint64_t want_guid,
                                 const char *MB_NONNULL const *MB_NULLABLE dev_paths,
                                 uint32_t n_devs, mb_zfs_pool_info_t *MB_NONNULL out_info,
                                 mb_sleepable_t *MB_NONNULL ctx) MB_REQUIRES(ctx) {
    zfs_spa_t *spa = (zfs_spa_t *)mb_kmalloc(sizeof(zfs_spa_t), alignof(zfs_spa_t));
    if (spa == nullptr) {
        return MB_ENOMEM;
    }
    memset(spa, 0, sizeof(*spa));
    mb_ref_init(&spa->refs, 1U);
    spa->read_only = true;
    mb_spin_init_rank(&spa->txg_spin, MB_RANK_ZFS_TXG);
    mb_sleeplock_init(&spa->config_lock, "zfs_cfg", 2U);
    mb_sleeplock_init(&spa->dsl_lock, "zfs_dsl", 3U);
    mb_sleeplock_init(&spa->txg_lock, "zfs_txg", 4U);
    mb_sleeplock_init(&spa->zstd_lock, "zfs_zstd", 5U);
    mb_sleeplock_init(&spa->alloc_lock, "zfs_alloc", 6U);

    mb_geom_provider_t *provs[64] = {};
    size_t nprovs = 0U;
    if (dev_paths != nullptr && n_devs > 0U) {
        for (uint32_t i = 0U; i < n_devs && nprovs < 64U; i++) {
            mb_geom_provider_t *pp = mb_geom_find(dev_paths[i]);
            if (pp != nullptr) {
                provs[nprovs++] = pp;
            }
        }
    }
    if (nprovs == 0U) {
        nprovs = mb_geom_list_providers(provs, 64U);
    }

    for (size_t i = 0U; i < nprovs; i++) {
        mb_geom_provider_t *pp = provs[i];
        if (pp == nullptr || pp->cls == MB_GEOM_LABEL) {
            continue;
        }
        mb_zfs_label_info_t info = {};
        mb_zfs_uberblock_t ub = {};
        if (mb_is_err(zfs_probe_provider(pp, &info, &ub, ctx))) {
            continue;
        }
        if (info.top_kind == 3U || info.state == MB_ZFS_POOL_STATE_DESTROYED) {
            continue;
        }
        if (want_guid != 0ULL && info.pool_guid != want_guid) {
            continue;
        }
        if (want_name != nullptr && want_name[0] != '\0' && strcmp(info.pool_name, want_name) != 0) {
            continue;
        }
        if (spa->pool_guid == 0ULL) {
            spa->pool_guid = info.pool_guid;
            memcpy(spa->name, info.pool_name, sizeof(spa->name));
        } else if (info.pool_guid != spa->pool_guid) {
            continue;
        }
        zfs_spa_add_leaf(spa, pp, &info, &ub);
    }

    if (spa->n_tops == 0U || spa->ub.magic != MB_ZFS_UBERBLOCK_MAGIC) {
        zfs_spa_release(spa);
        return MB_ENOENT;
    }

    mb_errno_t err = zfs_spa_init_mos(spa, ctx);
    if (mb_is_ok(err)) {
        zfs_fill_pool_info(spa, out_info, ctx);
        out_info->pool_state = MB_ZFS_POOL_STATE_EXPORTED;
    }
    zfs_spa_release(spa);
    return err;
}

mb_errno_t mb_zfs_pool_import(const char *MB_NONNULL pool_name, uint64_t pool_guid,
                              const char *MB_NONNULL const *MB_NULLABLE dev_paths, uint32_t n_devs,
                              const char *MB_NULLABLE altroot, bool read_only,
                              mb_zfs_pool_info_t *MB_NULLABLE out_info,
                              mb_sleepable_t *MB_NONNULL ctx) MB_REQUIRES(ctx)
    MB_REQUIRES(!&g_zfs_pools_lock) {
    zfs_spa_t *ex = (pool_guid != 0ULL) ? zfs_pool_registry_find_by_guid(pool_guid)
                                        : zfs_pool_registry_find_by_name(pool_name);
    if (ex != nullptr) {
        zfs_spa_release(ex);
        return MB_EEXIST;
    }

    zfs_spa_t *spa = (zfs_spa_t *)mb_kmalloc(sizeof(zfs_spa_t), alignof(zfs_spa_t));
    if (spa == nullptr) {
        return MB_ENOMEM;
    }
    memset(spa, 0, sizeof(*spa));
    mb_ref_init(&spa->refs, 1U);
    spa->state = MB_ZFS_POOL_IMPORTING;
    spa->read_only = read_only;
    if (altroot != nullptr && altroot[0] != '\0') {
        size_t al = strnlen(altroot, sizeof(spa->altroot) - 1U);
        memcpy(spa->altroot, altroot, al + 1U);
    }
    mb_spin_init_rank(&spa->txg_spin, MB_RANK_ZFS_TXG);
    mb_spin_lock(&spa->txg_spin);
    mb_wait_list_init(&spa->txg_waiters);
    mb_spin_unlock(&spa->txg_spin);
    mb_sleeplock_init(&spa->config_lock, "zfs_cfg", 2U);
    mb_sleeplock_init(&spa->dsl_lock, "zfs_dsl", 3U);
    mb_sleeplock_init(&spa->txg_lock, "zfs_txg", 4U);
    mb_sleeplock_init(&spa->zstd_lock, "zfs_zstd", 5U);
    mb_sleeplock_init(&spa->alloc_lock, "zfs_alloc", 6U);

    mb_geom_provider_t *provs[64] = {};
    size_t nprovs = 0U;
    if (dev_paths != nullptr && n_devs > 0U) {
        for (uint32_t i = 0U; i < n_devs && nprovs < 64U; i++) {
            mb_geom_provider_t *pp = mb_geom_find(dev_paths[i]);
            if (pp != nullptr) {
                provs[nprovs++] = pp;
            }
        }
    }
    /* Always scan all GEOM providers as well so multi-leg mirrors/stripes assemble cleanly. */
    mb_geom_provider_t *all_p[64] = {};
    size_t n_all = mb_geom_list_providers(all_p, 64U);
    for (size_t i = 0U; i < n_all && nprovs < 64U; i++) {
        bool dup = false;
        for (size_t j = 0U; j < nprovs; j++) {
            if (provs[j] == all_p[i]) {
                dup = true;
                break;
            }
        }
        if (!dup) {
            provs[nprovs++] = all_p[i];
        }
    }

    for (size_t i = 0U; i < nprovs; i++) {
        mb_geom_provider_t *pp = provs[i];
        if (pp == nullptr || pp->cls == MB_GEOM_LABEL) {
            continue;
        }
        mb_zfs_label_info_t info = {};
        mb_zfs_uberblock_t ub = {};
        if (mb_is_err(zfs_probe_provider(pp, &info, &ub, ctx))) {
            continue;
        }
        if (info.top_kind == 3U || info.state == MB_ZFS_POOL_STATE_DESTROYED) {
            continue;
        }
        if (pool_guid != 0ULL && info.pool_guid != pool_guid) {
            continue;
        }
        if (pool_guid == 0ULL && pool_name[0] != '\0' && strcmp(info.pool_name, pool_name) != 0) {
            continue;
        }
        if (spa->pool_guid == 0ULL) {
            spa->pool_guid = info.pool_guid;
            memcpy(spa->name, info.pool_name, sizeof(spa->name));
        } else if (info.pool_guid != spa->pool_guid) {
            continue;
        }
        zfs_spa_add_leaf(spa, pp, &info, &ub);
    }

    if (spa->n_tops == 0U || spa->ub.magic != MB_ZFS_UBERBLOCK_MAGIC) {
        zfs_spa_release(spa);
        return MB_ENOENT;
    }

    mb_errno_t err = zfs_spa_init_mos(spa, ctx);
    if (mb_is_ok(err) && !read_only) {
        err = zfs_spa_init_rw(spa, ctx);
        if (mb_is_err(err)) {
            /* Graceful read-only fallback if pool has unsupported active write features. */
            spa->read_only = true;
            err = MB_OK;
        }
    }
    if (mb_is_err(err)) {
        zfs_spa_release(spa);
        return err;
    }
    if (pool_name[0] != '\0') {
        size_t nl = strnlen(pool_name, sizeof(spa->name) - 1U);
        memcpy(spa->name, pool_name, nl + 1U);
    }
    if (!spa->read_only) {
        (void)zfs_write_all_vdev_labels(spa, MB_ZFS_POOL_STATE_ACTIVE, ctx);
        (void)zfs_flush_all_leaves(spa, ctx);
    }
    zfs_pool_registry_register(spa);
    if (out_info != nullptr) {
        zfs_fill_pool_info(spa, out_info, ctx);
    }
    zfs_spa_release(spa);
    return MB_OK;
}

mb_errno_t mb_zfs_pool_export(const char *MB_NONNULL pool_name, bool force,
                              mb_sleepable_t *MB_NONNULL ctx) MB_REQUIRES(ctx)
    MB_REQUIRES(!&g_zfs_pools_lock) {
    zfs_spa_t *spa = zfs_pool_registry_find_by_name(pool_name);
    if (spa == nullptr) {
        return MB_ENOENT;
    }
    if (!force && zfs_has_active_mount_for_spa(spa)) {
        zfs_spa_release(spa);
        return MB_EBUSY;
    }
    zfs_sync_active_mounts_for_spa(spa, ctx);
    if (!spa->read_only) {
        (void)zfs_write_all_vdev_labels(spa, MB_ZFS_POOL_STATE_EXPORTED, ctx);
        (void)zfs_flush_all_leaves(spa, ctx);
    }
    zfs_spa_t *removed = zfs_pool_registry_remove(pool_name);
    if (removed != nullptr) {
        zfs_spa_release(removed);
    }
    zfs_spa_release(spa);
    return MB_OK;
}

mb_errno_t mb_zfs_pool_destroy(const char *MB_NONNULL pool_name, mb_sleepable_t *MB_NONNULL ctx)
    MB_REQUIRES(ctx) MB_REQUIRES(!&g_zfs_pools_lock) {
    zfs_spa_t *spa = zfs_pool_registry_find_by_name(pool_name);
    if (spa == nullptr) {
        return MB_ENOENT;
    }
    if (zfs_has_active_mount_for_spa(spa)) {
        zfs_spa_release(spa);
        return MB_EBUSY;
    }
    for (uint32_t t = 0U; t < spa->n_tops; t++) {
        for (uint32_t l = 0U; l < spa->tops[t].n_leaves; l++) {
            mb_geom_provider_t *pp = spa->tops[t].leaves[l].pp;
            if (pp != nullptr) {
                (void)zfs_zero_leaf_labels(pp, ctx);
            }
        }
    }
    (void)zfs_flush_all_leaves(spa, ctx);
    zfs_spa_t *removed = zfs_pool_registry_remove(pool_name);
    if (removed != nullptr) {
        zfs_spa_release(removed);
    }
    zfs_spa_release(spa);
    return MB_OK;
}

mb_errno_t mb_zfs_pool_list(mb_zfs_pool_info_t *MB_NONNULL out_pools, size_t max_pools,
                            size_t *MB_NONNULL out_count, uint64_t *MB_NONNULL out_gen,
                            mb_sleepable_t *MB_NONNULL ctx) MB_REQUIRES(ctx)
    MB_REQUIRES(!&g_zfs_pools_lock) {
    zfs_spa_t *refs[MB_ZFS_CTL_MAX_POOLS] = {};
    size_t n = 0U;
    uint64_t gen = 0ULL;
    mb_spin_lock(&g_zfs_pools_lock);
    gen = g_zfs_config_gen;
    for (size_t i = 0U; i < MB_ZFS_CTL_MAX_POOLS && n < max_pools; i++) {
        if (g_zfs_pools[i] != nullptr) {
            mb_ref_acquire(&g_zfs_pools[i]->refs);
            refs[n++] = g_zfs_pools[i];
        }
    }
    mb_spin_unlock(&g_zfs_pools_lock);

    for (size_t i = 0U; i < n; i++) {
        zfs_fill_pool_info(refs[i], &out_pools[i], ctx);
        zfs_spa_release(refs[i]);
    }
    *out_count = n;
    *out_gen = gen;
    return MB_OK;
}

mb_errno_t mb_zfs_pool_get_info(const char *MB_NONNULL pool_name,
                                mb_zfs_pool_info_t *MB_NONNULL out_info,
                                mb_sleepable_t *MB_NONNULL ctx) MB_REQUIRES(ctx)
    MB_REQUIRES(!&g_zfs_pools_lock) {
    zfs_spa_t *spa = zfs_pool_registry_find_by_name(pool_name);
    if (spa == nullptr) {
        return MB_ENOENT;
    }
    zfs_fill_pool_info(spa, out_info, ctx);
    zfs_spa_release(spa);
    return MB_OK;
}

mb_errno_t mb_zfs_pool_set_props(const char *MB_NONNULL pool_name,
                                 const mb_zfs_prop_kv_t *MB_NONNULL props, size_t n_props,
                                 mb_sleepable_t *MB_NONNULL ctx) MB_REQUIRES(ctx)
    MB_REQUIRES(!&g_zfs_pools_lock) {
    zfs_spa_t *spa = zfs_pool_registry_find_by_name(pool_name);
    if (spa == nullptr) {
        return MB_ENOENT;
    }
    if (spa->read_only || !spa->rw_capable) {
        zfs_spa_release(spa);
        return MB_EROFS;
    }
    mb_sleeplock_lock(&spa->txg_lock, ctx);
    uint64_t txg = spa->ub.txg + 1ULL;
    mb_errno_t err = MB_OK;

    /* Ensure pool_props_obj exists in MOS object directory. */
    if (spa->pool_props_obj == 0ULL) {
        err = zfs_alloc_mos_obj(spa, &spa->pool_props_obj, ctx);
        if (mb_is_ok(err)) {
            err = zfs_create_empty_mzap_obj(spa, spa->pool_props_obj, MB_ZFS_DMU_OT_ZAP_OTHER, 0U,
                                            0U, txg, ctx);
        }
        if (mb_is_ok(err)) {
            err = zfs_mos_zap_set_u64(spa, MB_ZFS_DMU_POOL_DIRECTORY_OBJ, "pool_props",
                                      spa->pool_props_obj, txg, ctx);
        }
    }

    for (size_t i = 0U; i < n_props && mb_is_ok(err); i++) {
        if (strcmp(props[i].key, "bootfs") == 0) {
            if (props[i].str_val[0] == '\0' || strcmp(props[i].str_val, "-") == 0) {
                spa->bootfs_obj = 0ULL;
                (void)zfs_mos_zap_remove(spa, spa->pool_props_obj, "bootfs", txg, ctx);
            } else {
                const char *sub = props[i].str_val;
                size_t plen = strlen(spa->name);
                if (strncmp(sub, spa->name, plen) == 0 && (sub[plen] == '/' || sub[plen] == '\0')) {
                    sub += plen;
                }
                uint64_t bobj = 0ULL;
                err = zfs_resolve_dataset_obj(spa, sub, &bobj, ctx);
                if (mb_is_ok(err)) {
                    spa->bootfs_obj = bobj;
                    err = zfs_mos_zap_set_u64(spa, spa->pool_props_obj, "bootfs", bobj, txg, ctx);
                }
            }
        } else if (strcmp(props[i].key, "comment") == 0) {
            size_t cl = strnlen(props[i].str_val, sizeof(spa->comment) - 1U);
            memcpy(spa->comment, props[i].str_val, cl + 1U);
            err = zfs_mos_zap_set_str(spa, spa->pool_props_obj, "comment", spa->comment, txg, ctx);
        } else if (strcmp(props[i].key, "autotrim") == 0) {
            spa->autotrim = (props[i].u64_val != 0ULL);
            err = zfs_mos_zap_set_u64(spa, spa->pool_props_obj, "autotrim",
                                      spa->autotrim ? 1ULL : 0ULL, txg, ctx);
        } else if (strcmp(props[i].key, "altroot") == 0) {
            size_t al = strnlen(props[i].str_val, sizeof(spa->altroot) - 1U);
            memcpy(spa->altroot, props[i].str_val, al + 1U);
        }
    }
    if (mb_is_ok(err)) {
        err = zfs_spa_commit_mos_and_ub(spa, txg, ctx);
    }
    mb_sleeplock_unlock(&spa->txg_lock);
    zfs_spa_release(spa);
    return err;
}

mb_errno_t mb_zfs_pool_scrub(const char *MB_NONNULL pool_name, uint64_t scan_type,
                             mb_sleepable_t *MB_NONNULL ctx) MB_REQUIRES(ctx)
    MB_REQUIRES(!&g_zfs_pools_lock) {
    (void)scan_type;
    zfs_spa_t *spa = zfs_pool_registry_find_by_name(pool_name);
    if (spa == nullptr) {
        return MB_ENOENT;
    }
    mb_errno_t err = zfs_scrub_spa(spa, ctx);
    zfs_spa_release(spa);
    return err;
}

mb_errno_t mb_zfs_pool_trim(const char *MB_NONNULL pool_name, mb_sleepable_t *MB_NONNULL ctx)
    MB_REQUIRES(ctx) MB_REQUIRES(!&g_zfs_pools_lock) {
    zfs_spa_t *spa = zfs_pool_registry_find_by_name(pool_name);
    if (spa == nullptr) {
        return MB_ENOENT;
    }
    mb_errno_t err = zfs_trim_spa(spa, ctx);
    zfs_spa_release(spa);
    return err;
}

mb_errno_t mb_zfs_pool_vdev_attach(const char *MB_NONNULL pool_name, uint64_t target_guid,
                                   const char *MB_NONNULL new_dev_path,
                                   mb_sleepable_t *MB_NONNULL ctx) MB_REQUIRES(ctx)
    MB_REQUIRES(!&g_zfs_pools_lock) {
    zfs_spa_t *spa = zfs_pool_registry_find_by_name(pool_name);
    if (spa == nullptr) {
        return MB_ENOENT;
    }
    if (spa->read_only || !spa->rw_capable) {
        zfs_spa_release(spa);
        return MB_EROFS;
    }
    mb_geom_provider_t *new_pp = mb_geom_find(new_dev_path);
    if (new_pp == nullptr) {
        zfs_spa_release(spa);
        return MB_ENOENT;
    }

    mb_sleeplock_lock(&spa->config_lock, ctx);
    mb_errno_t err = MB_ENOENT;
    for (uint32_t t = 0U; t < spa->n_tops; t++) {
        zfs_top_vdev_t *top = &spa->tops[t];
        for (uint32_t l = 0U; l < top->n_leaves; l++) {
            if (top->leaves[l].guid == target_guid) {
                if (top->n_leaves >= ZFS_MAX_LEAVES) {
                    err = MB_ENOSPC;
                    break;
                }
                if (new_pp->media_size < top->leaves[l].psize) {
                    err = MB_EINVAL;
                    break;
                }
                /* Resilver allocated data region from existing healthy leg to new mirror leg. */
                zfs_leaf_t *src = &top->leaves[l];
                uint8_t *cbuf = (uint8_t *)mb_kmalloc(65536U, 64U);
                if (cbuf == nullptr) {
                    err = MB_ENOMEM;
                    break;
                }
                err = zfs_zero_leaf_labels(new_pp, ctx);
                if (mb_is_ok(err) && src->pp != nullptr) {
                    uint64_t copy_end = MB_ZFS_VDEV_LABEL_START_SIZE + top->asize;
                    if (copy_end > src->pp->media_size) {
                        copy_end = src->pp->media_size;
                    }
                    /* Copy only allocated extents (fast & exact!). */
                    for (uint32_t m = 0U; m < top->n_ms && mb_is_ok(err); m++) {
                        uint64_t ms_start = (uint64_t)m << top->metaslab_shift;
                        uint64_t ms_end = ms_start + (1ULL << top->metaslab_shift);
                        if (top->ms_rt[m].total_space == (1ULL << top->metaslab_shift)) {
                            continue; /* Completely free metaslab */
                        }
                        for (uint64_t off = ms_start; off < ms_end && mb_is_ok(err);
                             off += 65536ULL) {
                            uint64_t poff = MB_ZFS_VDEV_LABEL_START_SIZE + off;
                            if (poff + 65536ULL > copy_end) {
                                break;
                            }
                            err = zfs_read_phys_aligned(src->pp, poff, cbuf, 65536U, ctx);
                            if (mb_is_ok(err)) {
                                err = zfs_write_phys_aligned(new_pp, poff, cbuf, 65536U, ctx);
                            }
                        }
                    }
                }
                mb_kfree(cbuf, 65536U, 64U);
                if (mb_is_ok(err)) {
                    if (top->kind == 1U) {
                        top->kind = 2U;
                        top->top_guid = zfs_next_guid();
                    }
                    zfs_leaf_t *nl = &top->leaves[top->n_leaves++];
                    memset(nl, 0, sizeof(*nl));
                    nl->pp = new_pp;
                    nl->guid = zfs_next_guid();
                    nl->psize = new_pp->media_size & ~(MB_ZFS_VDEV_LABEL_SIZE - 1ULL);
                    nl->state = MB_ZFS_VDEV_HEALTHY;
                    mb_snprintf(nl->path, sizeof(nl->path), "/dev/%s", new_pp->name);
                    spa->ub.guid_sum = zfs_compute_guid_sum(spa);
                    err = zfs_write_all_vdev_labels(spa, MB_ZFS_POOL_STATE_ACTIVE, ctx);
                    if (mb_is_ok(err)) {
                        mb_sleeplock_lock(&spa->txg_lock, ctx);
                        err = zfs_spa_commit_mos_and_ub(spa, spa->ub.txg + 1ULL, ctx);
                        mb_sleeplock_unlock(&spa->txg_lock);
                    }
                }
                break;
            }
        }
        if (err.code != MB_ENOENT.code) {
            break;
        }
    }
    mb_sleeplock_unlock(&spa->config_lock);
    zfs_spa_release(spa);
    return err;
}

mb_errno_t mb_zfs_pool_vdev_detach(const char *MB_NONNULL pool_name, uint64_t target_guid,
                                   mb_sleepable_t *MB_NONNULL ctx) MB_REQUIRES(ctx)
    MB_REQUIRES(!&g_zfs_pools_lock) {
    zfs_spa_t *spa = zfs_pool_registry_find_by_name(pool_name);
    if (spa == nullptr) {
        return MB_ENOENT;
    }
    if (spa->read_only || !spa->rw_capable) {
        zfs_spa_release(spa);
        return MB_EROFS;
    }
    mb_sleeplock_lock(&spa->config_lock, ctx);
    mb_errno_t err = MB_ENOENT;
    for (uint32_t t = 0U; t < spa->n_tops; t++) {
        zfs_top_vdev_t *top = &spa->tops[t];
        for (uint32_t l = 0U; l < top->n_leaves; l++) {
            if (top->leaves[l].guid == target_guid) {
                if (top->n_leaves <= 1U) {
                    err = MB_ENOTSUP;
                    break;
                }
                mb_geom_provider_t *old_pp = top->leaves[l].pp;
                for (uint32_t k = l + 1U; k < top->n_leaves; k++) {
                    top->leaves[k - 1U] = top->leaves[k];
                }
                top->n_leaves--;
                if (top->n_leaves == 1U) {
                    top->kind = 1U;
                    top->top_guid = top->leaves[0].guid;
                }
                if (old_pp != nullptr) {
                    (void)zfs_zero_leaf_labels(old_pp, ctx);
                }
                spa->ub.guid_sum = zfs_compute_guid_sum(spa);
                err = zfs_write_all_vdev_labels(spa, MB_ZFS_POOL_STATE_ACTIVE, ctx);
                if (mb_is_ok(err)) {
                    mb_sleeplock_lock(&spa->txg_lock, ctx);
                    err = zfs_spa_commit_mos_and_ub(spa, spa->ub.txg + 1ULL, ctx);
                    mb_sleeplock_unlock(&spa->txg_lock);
                }
                break;
            }
        }
        if (err.code != MB_ENOENT.code) {
            break;
        }
    }
    mb_sleeplock_unlock(&spa->config_lock);
    zfs_spa_release(spa);
    return err;
}

mb_errno_t mb_zfs_pool_vdev_setstate(const char *MB_NONNULL pool_name, uint64_t target_guid,
                                     uint64_t new_state, uint64_t *MB_NONNULL out_state,
                                     mb_sleepable_t *MB_NONNULL ctx) MB_REQUIRES(ctx)
    MB_REQUIRES(!&g_zfs_pools_lock) {
    zfs_spa_t *spa = zfs_pool_registry_find_by_name(pool_name);
    if (spa == nullptr) {
        return MB_ENOENT;
    }
    mb_sleeplock_lock(&spa->config_lock, ctx);
    mb_errno_t err = MB_ENOENT;
    for (uint32_t t = 0U; t < spa->n_tops; t++) {
        zfs_top_vdev_t *top = &spa->tops[t];
        for (uint32_t l = 0U; l < top->n_leaves; l++) {
            if (top->leaves[l].guid == target_guid) {
                if (new_state == 2ULL) { /* OFFLINE */
                    if (top->n_leaves <= 1U) {
                        err = MB_EBUSY;
                        break;
                    }
                    top->leaves[l].state = MB_ZFS_VDEV_CLOSED;
                    *out_state = 2ULL;
                    err = MB_OK;
                } else { /* ONLINE (7) */
                    top->leaves[l].state = MB_ZFS_VDEV_HEALTHY;
                    *out_state = 7ULL;
                    err = MB_OK;
                }
                break;
            }
        }
        if (err.code != MB_ENOENT.code) {
            break;
        }
    }
    mb_sleeplock_unlock(&spa->config_lock);
    zfs_spa_release(spa);
    return err;
}

/* ---------------- Dataset Name Splitting & Property Resolution ---------------- */

static mb_errno_t zfs_split_pool_and_sub(const char *MB_NONNULL full_name, char *MB_NONNULL pool,
                                         size_t pool_cap, const char *MB_NULLABLE *MB_NONNULL sub) {
    if (full_name[0] == '\0') {
        return MB_EINVAL;
    }
    size_t i = 0U;
    while (full_name[i] != '\0' && full_name[i] != '/' && full_name[i] != '@') {
        if (i + 1U >= pool_cap) {
            return MB_ENAMETOOLONG;
        }
        pool[i] = full_name[i];
        i++;
    }
    pool[i] = '\0';
    *sub = full_name + i;
    return MB_OK;
}

/* Resolve the pool's hidden $ORIGIN empty snapshot object ID (0 if absent). */
static uint64_t zfs_get_origin_snap_obj(zfs_spa_t *MB_NONNULL spa, mb_sleepable_t *MB_NONNULL ctx)
    MB_REQUIRES(ctx) {
    mb_zfs_dnode_t *dn = zfs_alloc_dn();
    if (dn == nullptr) {
        return 0ULL;
    }
    uint64_t origin_snap = 0ULL;
    mb_zfs_dsl_dir_t rdd = {};
    if (mb_is_ok(zfs_objset_get_dnode(spa, &spa->mos, spa->root_ds_dir_obj, dn, ctx)) &&
        mb_is_ok(mb_zfs_parse_dsl_dir((mb_span_t){ .ptr = dn->bonus, .len = dn->bonuslen }, &rdd)) &&
        rdd.child_dir_zapobj != 0ULL) {
        uint64_t orig_dir = 0ULL;
        if (mb_is_ok(zfs_objset_get_dnode(spa, &spa->mos, rdd.child_dir_zapobj, dn, ctx)) &&
            mb_is_ok(zfs_zap_lookup(spa, dn, "$ORIGIN", 8U, 1U, &orig_dir, nullptr, ctx)) &&
            orig_dir != 0ULL) {
            mb_zfs_dsl_dir_t odd = {};
            if (mb_is_ok(zfs_objset_get_dnode(spa, &spa->mos, orig_dir, dn, ctx)) &&
                mb_is_ok(mb_zfs_parse_dsl_dir((mb_span_t){ .ptr = dn->bonus, .len = dn->bonuslen },
                                              &odd)) &&
                odd.head_dataset_obj != 0ULL) {
                mb_zfs_dsl_dataset_t ods = {};
                if (mb_is_ok(zfs_objset_get_dnode(spa, &spa->mos, odd.head_dataset_obj, dn, ctx)) &&
                    mb_is_ok(mb_zfs_parse_dsl_dataset(
                        (mb_span_t){ .ptr = dn->bonus, .len = dn->bonuslen }, &ods))) {
                    origin_snap = ods.prev_snap_obj;
                }
            }
        }
    }
    zfs_free_dn(dn);
    return origin_snap;
}

static mb_errno_t zfs_fill_ds_info(zfs_spa_t *MB_NONNULL spa, const char *MB_NONNULL full_name,
                                   uint64_t ds_obj, mb_zfs_ds_info_t *MB_NONNULL out,
                                   mb_sleepable_t *MB_NONNULL ctx) MB_REQUIRES(ctx) {
    memset(out, 0, sizeof(*out));
    size_t fnl = strnlen(full_name, sizeof(out->name) - 1U);
    memcpy(out->name, full_name, fnl + 1U);
    out->ds_objnum = ds_obj;
    out->objset_type = (uint32_t)MB_ZFS_DMU_OST_ZFS;
    out->compressratio = 100ULL;
    out->recordsize = 131072ULL;
    out->compression = 15ULL; /* lz4 default */
    out->canmount = 1ULL;     /* on */
    out->atime = 1ULL;        /* on */

    mb_zfs_dnode_t *dn = zfs_alloc_dn();
    mb_zfs_dnode_t *ddn = zfs_alloc_dn();
    mb_zfs_dnode_t *pdn = zfs_alloc_dn();
    if (dn == nullptr || ddn == nullptr || pdn == nullptr) {
        zfs_free_dn(dn);
        zfs_free_dn(ddn);
        zfs_free_dn(pdn);
        return MB_ENOMEM;
    }

    mb_errno_t err = zfs_objset_get_dnode(spa, &spa->mos, ds_obj, dn, ctx);
    if (mb_is_err(err) || dn->bonustype != MB_ZFS_DMU_OT_DSL_DATASET) {
        zfs_free_dn(dn);
        zfs_free_dn(ddn);
        zfs_free_dn(pdn);
        return MB_ENOENT;
    }
    mb_zfs_dsl_dataset_t ds = {};
    err = mb_zfs_parse_dsl_dataset((mb_span_t){ .ptr = dn->bonus, .len = dn->bonuslen }, &ds);
    if (mb_is_err(err)) {
        zfs_free_dn(dn);
        zfs_free_dn(ddn);
        zfs_free_dn(pdn);
        return err;
    }

    out->dir_objnum = ds.dir_obj;
    out->creation_time = ds.creation_time;
    out->creation_txg = ds.creation_txg;
    out->guid = ds.guid;
    out->referenced = ds.referenced_bytes;
    out->logicalreferenced = ds.uncompressed_bytes;
    out->written = ds.unique_bytes;
    if (ds.compressed_bytes > 0ULL) {
        out->compressratio = (ds.uncompressed_bytes * 100ULL) / ds.compressed_bytes;
        if (out->compressratio < 100ULL) {
            out->compressratio = 100ULL;
        }
    }

    /* Check if snapshot (name contains '@'). */
    for (size_t i = 0U; full_name[i] != '\0'; i++) {
        if (full_name[i] == '@') {
            out->is_snapshot = true;
            break;
        }
    }

    /* Compute available space from pool free space. */
    uint64_t pool_free = 0ULL;
    for (uint32_t t = 0U; t < spa->n_tops; t++) {
        if (spa->tops[t].ms_loaded) {
            for (uint32_t m = 0U; m < spa->tops[t].n_ms; m++) {
                pool_free += spa->tops[t].ms_rt[m].total_space;
            }
        } else {
            pool_free += spa->tops[t].asize;
        }
    }
    out->available = pool_free;

    /* Load dsl_dir and resolve inherited properties up to root_dataset. */
    mb_zfs_dsl_dir_t dd = {};
    if (ds.dir_obj != 0ULL && mb_is_ok(zfs_objset_get_dnode(spa, &spa->mos, ds.dir_obj, ddn, ctx)) &&
        mb_is_ok(mb_zfs_parse_dsl_dir((mb_span_t){ .ptr = ddn->bonus, .len = ddn->bonuslen },
                                      &dd))) {
        if (out->is_snapshot) {
            out->used = ds.unique_bytes;
        } else {
            out->used = dd.used_bytes;
            out->logicalused = dd.uncompressed_bytes;
            out->usedbydataset = ds.referenced_bytes;
            if (dd.used_bytes > ds.referenced_bytes) {
                out->usedbychildren = dd.used_bytes - ds.referenced_bytes;
            }
        }
        out->quota = dd.quota;
        out->reservation = dd.reserved;

        uint64_t pool_origin_snap = zfs_get_origin_snap_obj(spa, ctx);
        if (!out->is_snapshot && dd.origin_obj != 0ULL && dd.origin_obj != pool_origin_snap) {
            (void)zfs_resolve_ds_obj_to_name(spa, dd.origin_obj, out->origin, sizeof(out->origin),
                                             ctx);
        }
        if (!out->is_snapshot && ds.prev_snap_obj != 0ULL && ds.prev_snap_obj != pool_origin_snap) {
            (void)zfs_resolve_ds_obj_to_name(spa, ds.prev_snap_obj, out->prevsnap,
                                             sizeof(out->prevsnap), ctx);
        }

        /* Walk dsl_dir chain from self up to root for mountpoint/compression/canmount/readonly/atime. */
        bool got_mp = false, got_comp = false, got_cm = false, got_ro = false, got_at = false;
        uint64_t walk_dir = ds.dir_obj;
        char cur_path[MB_ZFS_CTL_NAME_MAX] = {};
        size_t base_len = fnl;
        for (size_t i = 0U; i < fnl; i++) {
            if (full_name[i] == '@') {
                base_len = i;
                break;
            }
        }
        memcpy(cur_path, full_name, base_len);
        cur_path[base_len] = '\0';

        for (uint32_t depth = 0U; depth < 16U && walk_dir != 0ULL; depth++) {
            if (mb_is_err(zfs_objset_get_dnode(spa, &spa->mos, walk_dir, ddn, ctx))) {
                break;
            }
            mb_zfs_dsl_dir_t wdd = {};
            if (mb_is_err(mb_zfs_parse_dsl_dir(
                    (mb_span_t){ .ptr = ddn->bonus, .len = ddn->bonuslen }, &wdd))) {
                break;
            }
            if (wdd.props_zapobj != 0ULL &&
                mb_is_ok(zfs_objset_get_dnode(spa, &spa->mos, wdd.props_zapobj, pdn, ctx))) {
                if (!got_mp) {
                    char mp[192] = {};
                    size_t mpl = 0U;
                    if (mb_is_ok(zfs_zap_lookup(spa, pdn, "mountpoint", 1U, sizeof(mp) - 1U, mp,
                                                &mpl, ctx))) {
                        mp[mpl < sizeof(mp) ? mpl : sizeof(mp) - 1U] = '\0';
                        got_mp = true;
                        if (depth == 0U) {
                            out->has_local_mountpoint = true;
                        }
                        /* Return raw property value + source dataset; libzfs appends relative suffix. */
                        mb_snprintf(out->mountpoint, sizeof(out->mountpoint), "%s", mp);
                        mb_snprintf(out->mountpoint_source, sizeof(out->mountpoint_source), "%s",
                                    cur_path);
                    }
                }
                if (!got_comp) {
                    uint64_t cv = 0ULL;
                    if (mb_is_ok(zfs_zap_lookup(spa, pdn, "compression", 8U, 1U, &cv, nullptr,
                                                ctx))) {
                        got_comp = true;
                        out->compression = cv;
                        mb_snprintf(out->compression_source, sizeof(out->compression_source), "%s",
                                    cur_path);
                    }
                }
                if (!got_cm && depth == 0U) {
                    /* canmount is NOT inherited in OpenZFS! */
                    uint64_t cm = 0ULL;
                    if (mb_is_ok(zfs_zap_lookup(spa, pdn, "canmount", 8U, 1U, &cm, nullptr, ctx))) {
                        got_cm = true;
                        out->canmount = cm;
                        mb_snprintf(out->canmount_source, sizeof(out->canmount_source), "%s",
                                    cur_path);
                    }
                }
                if (!got_ro) {
                    uint64_t rv = 0ULL;
                    if (mb_is_ok(zfs_zap_lookup(spa, pdn, "readonly", 8U, 1U, &rv, nullptr, ctx))) {
                        got_ro = true;
                        out->readonly_prop = rv;
                        mb_snprintf(out->readonly_source, sizeof(out->readonly_source), "%s",
                                    cur_path);
                    }
                }
                if (!got_at) {
                    uint64_t av = 0ULL;
                    if (mb_is_ok(zfs_zap_lookup(spa, pdn, "atime", 8U, 1U, &av, nullptr, ctx))) {
                        got_at = true;
                        out->atime = av;
                        mb_snprintf(out->atime_source, sizeof(out->atime_source), "%s", cur_path);
                    }
                }
            }
            if (wdd.parent_obj == 0ULL) {
                break;
            }
            walk_dir = wdd.parent_obj;
            /* Strip last '/component' from cur_path. */
            char *slash = nullptr;
            for (char *q = cur_path; *q != '\0'; q++) {
                if (*q == '/') {
                    slash = q;
                }
            }
            if (slash != nullptr) {
                *slash = '\0';
            }
        }
        if (!got_mp && !out->is_snapshot) {
            mb_snprintf(out->mountpoint, sizeof(out->mountpoint), "/%s", full_name);
        }
    }

    /* If this is a snapshot, scan MOS dsl_dir objects to list any clones whose dd_origin_obj == ds_obj! */
    if (out->is_snapshot) {
        uint64_t mos_max = (spa->mos.meta_dnode.maxblkid + 1ULL) * 32ULL;
        if (mos_max > 1024ULL) {
            mos_max = 1024ULL;
        }
        for (uint64_t obj = 1ULL; obj < mos_max && out->n_clones < MB_ZFS_CTL_MAX_CLONES; obj++) {
            if (mb_is_ok(zfs_objset_get_dnode(spa, &spa->mos, obj, ddn, ctx)) &&
                ddn->bonustype == MB_ZFS_DMU_OT_DSL_DIR && ddn->bonuslen >= 128U) {
                mb_zfs_dsl_dir_t cdd = {};
                if (mb_is_ok(mb_zfs_parse_dsl_dir(
                        (mb_span_t){ .ptr = ddn->bonus, .len = ddn->bonuslen }, &cdd)) &&
                    cdd.origin_obj == ds_obj && cdd.head_dataset_obj != 0ULL) {
                    if (mb_is_ok(zfs_resolve_ds_obj_to_name(spa, cdd.head_dataset_obj,
                                                            out->clones[out->n_clones],
                                                            sizeof(out->clones[0]), ctx))) {
                        out->n_clones++;
                    }
                }
            }
        }
    }

    zfs_free_dn(dn);
    zfs_free_dn(ddn);
    zfs_free_dn(pdn);
    return MB_OK;
}

/* ---------------- Dataset Stat & Iteration ---------------- */

mb_errno_t mb_zfs_ds_stat(const char *MB_NONNULL full_name, mb_zfs_ds_info_t *MB_NONNULL out_info,
                          mb_sleepable_t *MB_NONNULL ctx) MB_REQUIRES(ctx)
    MB_REQUIRES(!&g_zfs_pools_lock) {
    char pool[64];
    const char *sub = nullptr;
    mb_errno_t err = zfs_split_pool_and_sub(full_name, pool, sizeof(pool), &sub);
    if (mb_is_err(err) || sub == nullptr) {
        return MB_EINVAL;
    }
    zfs_spa_t *spa = zfs_pool_registry_find_by_name(pool);
    if (spa == nullptr) {
        return MB_ENOENT;
    }
    uint64_t ds_obj = 0ULL;
    err = zfs_resolve_dataset_obj(spa, sub, &ds_obj, ctx);
    if (mb_is_ok(err)) {
        err = zfs_fill_ds_info(spa, full_name, ds_obj, out_info, ctx);
    }
    zfs_spa_release(spa);
    return err;
}

mb_errno_t mb_zfs_ds_list_next(const char *MB_NONNULL parent_name,
                               uint64_t *MB_NONNULL inout_cookie,
                               mb_zfs_ds_info_t *MB_NONNULL out_info,
                               mb_sleepable_t *MB_NONNULL ctx) MB_REQUIRES(ctx)
    MB_REQUIRES(!&g_zfs_pools_lock) {
    char pool[64];
    const char *sub = nullptr;
    mb_errno_t err = zfs_split_pool_and_sub(parent_name, pool, sizeof(pool), &sub);
    if (mb_is_err(err) || sub == nullptr) {
        return MB_EINVAL;
    }
    zfs_spa_t *spa = zfs_pool_registry_find_by_name(pool);
    if (spa == nullptr) {
        return MB_ENOENT;
    }
    uint64_t p_ds_obj = 0ULL;
    err = zfs_resolve_dataset_obj(spa, sub, &p_ds_obj, ctx);
    if (mb_is_err(err)) {
        zfs_spa_release(spa);
        return err;
    }

    mb_zfs_dnode_t *dn = zfs_alloc_dn();
    if (dn == nullptr) {
        zfs_spa_release(spa);
        return MB_ENOMEM;
    }
    err = zfs_objset_get_dnode(spa, &spa->mos, p_ds_obj, dn, ctx);
    mb_zfs_dsl_dataset_t pds = {};
    if (mb_is_ok(err)) {
        err = mb_zfs_parse_dsl_dataset((mb_span_t){ .ptr = dn->bonus, .len = dn->bonuslen }, &pds);
    }
    mb_zfs_dsl_dir_t pdd = {};
    if (mb_is_ok(err)) {
        err = zfs_objset_get_dnode(spa, &spa->mos, pds.dir_obj, dn, ctx);
    }
    if (mb_is_ok(err)) {
        err = mb_zfs_parse_dsl_dir((mb_span_t){ .ptr = dn->bonus, .len = dn->bonuslen }, &pdd);
    }
    if (mb_is_err(err) || pdd.child_dir_zapobj == 0ULL) {
        zfs_free_dn(dn);
        zfs_spa_release(spa);
        return MB_ESRCH;
    }
    err = zfs_objset_get_dnode(spa, &spa->mos, pdd.child_dir_zapobj, dn, ctx);
    if (mb_is_err(err)) {
        zfs_free_dn(dn);
        zfs_spa_release(spa);
        return MB_ESRCH;
    }

    uint64_t idx = *inout_cookie;
    for (;;) {
        char cname[128] = {};
        uint64_t cdir_obj = 0ULL;
        bool eof = false;
        err = zfs_zap_iter_at(spa, dn, idx, cname, sizeof(cname), &cdir_obj, &eof, ctx);
        if (mb_is_err(err) || eof) {
            zfs_free_dn(dn);
            zfs_spa_release(spa);
            return MB_ESRCH;
        }
        idx++;
        /* Skip hidden internal DSL directories ($MOS, $ORIGIN, $FREE, etc.). */
        if (cname[0] == '$') {
            continue;
        }
        mb_zfs_dnode_t *cdn = zfs_alloc_dn();
        if (cdn == nullptr) {
            zfs_free_dn(dn);
            zfs_spa_release(spa);
            return MB_ENOMEM;
        }
        mb_zfs_dsl_dir_t cdd = {};
        mb_errno_t cerr = zfs_objset_get_dnode(spa, &spa->mos, cdir_obj, cdn, ctx);
        if (mb_is_ok(cerr)) {
            cerr = mb_zfs_parse_dsl_dir((mb_span_t){ .ptr = cdn->bonus, .len = cdn->bonuslen },
                                        &cdd);
        }
        zfs_free_dn(cdn);
        if (mb_is_err(cerr) || cdd.head_dataset_obj == 0ULL) {
            continue;
        }
        char full_child[MB_ZFS_CTL_NAME_MAX] = {};
        mb_snprintf(full_child, sizeof(full_child), "%s/%s", parent_name, cname);
        err = zfs_fill_ds_info(spa, full_child, cdd.head_dataset_obj, out_info, ctx);
        *inout_cookie = idx;
        zfs_free_dn(dn);
        zfs_spa_release(spa);
        return err;
    }
}

mb_errno_t mb_zfs_snap_list_next(const char *MB_NONNULL ds_name, uint64_t min_txg,
                                 uint64_t *MB_NONNULL inout_cookie,
                                 mb_zfs_ds_info_t *MB_NONNULL out_info,
                                 mb_sleepable_t *MB_NONNULL ctx) MB_REQUIRES(ctx)
    MB_REQUIRES(!&g_zfs_pools_lock) {
    char pool[64];
    const char *sub = nullptr;
    mb_errno_t err = zfs_split_pool_and_sub(ds_name, pool, sizeof(pool), &sub);
    if (mb_is_err(err) || sub == nullptr) {
        return MB_EINVAL;
    }
    zfs_spa_t *spa = zfs_pool_registry_find_by_name(pool);
    if (spa == nullptr) {
        return MB_ENOENT;
    }
    uint64_t ds_obj = 0ULL;
    err = zfs_resolve_dataset_obj(spa, sub, &ds_obj, ctx);
    if (mb_is_err(err)) {
        zfs_spa_release(spa);
        return err;
    }

    mb_zfs_dnode_t *dn = zfs_alloc_dn();
    if (dn == nullptr) {
        zfs_spa_release(spa);
        return MB_ENOMEM;
    }
    err = zfs_objset_get_dnode(spa, &spa->mos, ds_obj, dn, ctx);
    mb_zfs_dsl_dataset_t ds = {};
    if (mb_is_ok(err)) {
        err = mb_zfs_parse_dsl_dataset((mb_span_t){ .ptr = dn->bonus, .len = dn->bonuslen }, &ds);
    }
    if (mb_is_err(err) || ds.snapnames_zapobj == 0ULL) {
        zfs_free_dn(dn);
        zfs_spa_release(spa);
        return MB_ESRCH;
    }
    err = zfs_objset_get_dnode(spa, &spa->mos, ds.snapnames_zapobj, dn, ctx);
    if (mb_is_err(err)) {
        zfs_free_dn(dn);
        zfs_spa_release(spa);
        return MB_ESRCH;
    }

    uint64_t idx = *inout_cookie;
    for (;;) {
        char sname[128] = {};
        uint64_t snap_obj = 0ULL;
        bool eof = false;
        err = zfs_zap_iter_at(spa, dn, idx, sname, sizeof(sname), &snap_obj, &eof, ctx);
        if (mb_is_err(err) || eof) {
            zfs_free_dn(dn);
            zfs_spa_release(spa);
            return MB_ESRCH;
        }
        idx++;
        char full_snap[MB_ZFS_CTL_NAME_MAX] = {};
        mb_snprintf(full_snap, sizeof(full_snap), "%s@%s", ds_name, sname);
        err = zfs_fill_ds_info(spa, full_snap, snap_obj, out_info, ctx);
        if (mb_is_err(err)) {
            continue;
        }
        if (min_txg > 0ULL && out_info->creation_txg < min_txg) {
            continue;
        }
        *inout_cookie = idx;
        zfs_free_dn(dn);
        zfs_spa_release(spa);
        return MB_OK;
    }
}

/* ---------------- Dataset Create / Set Props / Destroy / Rename ---------------- */

static mb_errno_t zfs_apply_ds_props_locked(zfs_spa_t *MB_NONNULL spa, uint64_t props_obj,
                                            const mb_zfs_prop_kv_t *MB_NULLABLE props,
                                            size_t n_props, uint64_t txg,
                                            mb_sleepable_t *MB_NONNULL ctx) MB_REQUIRES(ctx) {
    if (props == nullptr || n_props == 0U || props_obj == 0ULL) {
        return MB_OK;
    }
    mb_errno_t err = MB_OK;
    for (size_t i = 0U; i < n_props && mb_is_ok(err); i++) {
        if (props[i].kind == MB_ZFS_PROP_STR) {
            err = zfs_mos_zap_set_str(spa, props_obj, props[i].key, props[i].str_val, txg, ctx);
        } else {
            err = zfs_mos_zap_set_u64(spa, props_obj, props[i].key, props[i].u64_val, txg, ctx);
        }
    }
    return err;
}

static mb_errno_t zfs_split_parent_leaf(const char *MB_NONNULL full_name, char *MB_NONNULL parent,
                                        size_t parent_cap, char *MB_NONNULL leaf, size_t leaf_cap) {
    const char *last_slash = nullptr;
    for (const char *p = full_name; *p != '\0'; p++) {
        if (*p == '/') {
            last_slash = p;
        }
    }
    if (last_slash == nullptr || last_slash == full_name || last_slash[1] == '\0') {
        return MB_EINVAL;
    }
    size_t plen = (size_t)(last_slash - full_name);
    size_t llen = strlen(last_slash + 1);
    if (plen + 1U > parent_cap || llen + 1U > leaf_cap) {
        return MB_ENAMETOOLONG;
    }
    memcpy(parent, full_name, plen);
    parent[plen] = '\0';
    memcpy(leaf, last_slash + 1, llen + 1U);
    return MB_OK;
}

mb_errno_t mb_zfs_ds_create(const char *MB_NONNULL full_name,
                            const mb_zfs_prop_kv_t *MB_NULLABLE props, size_t n_props,
                            mb_sleepable_t *MB_NONNULL ctx) MB_REQUIRES(ctx)
    MB_REQUIRES(!&g_zfs_pools_lock) {
    char parent_full[MB_ZFS_CTL_NAME_MAX], leaf[128], pool[64];
    const char *p_sub = nullptr;
    mb_errno_t err =
        zfs_split_parent_leaf(full_name, parent_full, sizeof(parent_full), leaf, sizeof(leaf));
    if (mb_is_ok(err)) {
        err = zfs_split_pool_and_sub(parent_full, pool, sizeof(pool), &p_sub);
    }
    if (mb_is_err(err) || p_sub == nullptr) {
        return MB_EINVAL;
    }

    zfs_spa_t *spa = zfs_pool_registry_find_by_name(pool);
    if (spa == nullptr) {
        return MB_ENOENT;
    }
    if (spa->read_only || !spa->rw_capable) {
        zfs_spa_release(spa);
        return MB_EROFS;
    }

    /* Flush any dirty mounted VFS data on this pool before snapshotting! */
    zfs_sync_active_mounts_for_ds(spa, 0ULL, ctx);

    mb_sleeplock_lock(&spa->txg_lock, ctx);
    uint64_t txg = spa->ub.txg + 1ULL;
    uint64_t now = zfs_now_sec();

    uint64_t p_ds_obj = 0ULL;
    err = zfs_resolve_dataset_obj(spa, p_sub, &p_ds_obj, ctx);
    mb_zfs_dnode_t *dn = zfs_alloc_dn();
    if (dn == nullptr) {
        err = MB_ENOMEM;
    }

    mb_zfs_dsl_dataset_t pds = {};
    mb_zfs_dsl_dir_t pdd = {};
    if (mb_is_ok(err)) {
        err = zfs_objset_get_dnode(spa, &spa->mos, p_ds_obj, dn, ctx);
        if (mb_is_ok(err)) {
            err = mb_zfs_parse_dsl_dataset((mb_span_t){ .ptr = dn->bonus, .len = dn->bonuslen },
                                           &pds);
        }
        if (mb_is_ok(err)) {
            err = zfs_objset_get_dnode(spa, &spa->mos, pds.dir_obj, dn, ctx);
        }
        if (mb_is_ok(err)) {
            err = mb_zfs_parse_dsl_dir((mb_span_t){ .ptr = dn->bonus, .len = dn->bonuslen }, &pdd);
        }
    }

    /* Reject if child already exists. */
    if (mb_is_ok(err)) {
        uint64_t existing = 0ULL;
        if (mb_is_ok(zfs_objset_get_dnode(spa, &spa->mos, pdd.child_dir_zapobj, dn, ctx)) &&
            mb_is_ok(zfs_zap_lookup(spa, dn, leaf, 8U, 1U, &existing, nullptr, ctx))) {
            err = MB_EEXIST;
        }
    }

    uint64_t empty_bp = 0ULL;
    uint64_t new_dir = 0ULL, new_ds = 0ULL, new_ch = 0ULL, new_pr = 0ULL, new_sn = 0ULL,
             new_dl = 0ULL;
    if (mb_is_ok(err)) {
        err = zfs_ensure_empty_bpobj(spa, &empty_bp, ctx);
    }
    if (mb_is_ok(err)) {
        err = zfs_alloc_mos_obj(spa, &new_dir, ctx);
        if (mb_is_ok(err)) {
            zfs_queue_mos_dirty(spa, new_dir, dn); /* reserve slot */
            err = zfs_alloc_mos_obj(spa, &new_ds, ctx);
        }
        if (mb_is_ok(err)) {
            zfs_queue_mos_dirty(spa, new_ds, dn);
            err = zfs_alloc_mos_obj(spa, &new_ch, ctx);
        }
        if (mb_is_ok(err)) {
            zfs_queue_mos_dirty(spa, new_ch, dn);
            err = zfs_alloc_mos_obj(spa, &new_pr, ctx);
        }
        if (mb_is_ok(err)) {
            zfs_queue_mos_dirty(spa, new_pr, dn);
            err = zfs_alloc_mos_obj(spa, &new_sn, ctx);
        }
        if (mb_is_ok(err)) {
            zfs_queue_mos_dirty(spa, new_sn, dn);
            err = zfs_alloc_mos_obj(spa, &new_dl, ctx);
        }
    }

    mb_zfs_blkptr_t os_bp = {};
    uint64_t ref = 0ULL, comp = 0ULL, uncomp = 0ULL;
    if (mb_is_ok(err)) {
        err = zfs_create_empty_zpl_objset(spa, txg, &os_bp, &ref, &comp, &uncomp, ctx);
    }
    if (mb_is_ok(err)) {
        err = zfs_create_empty_mzap_obj(spa, new_ch, MB_ZFS_DMU_OT_DSL_DIR_CHILD_MAP, 0U, 0U, txg,
                                        ctx);
    }
    if (mb_is_ok(err)) {
        err = zfs_create_empty_mzap_obj(spa, new_pr, MB_ZFS_DMU_OT_DSL_PROPS, 0U, 0U, txg, ctx);
    }
    if (mb_is_ok(err)) {
        err = zfs_create_empty_mzap_obj(spa, new_sn, MB_ZFS_DMU_OT_DSL_DS_SNAP_MAP, 0U, 0U, txg,
                                        ctx);
    }
    if (mb_is_ok(err)) {
        err = zfs_create_deadlist_obj(spa, new_dl, empty_bp, true, txg, ctx);
    }
    if (mb_is_ok(err)) {
        uint64_t pool_origin_snap = zfs_get_origin_snap_obj(spa, ctx);
        memset(dn, 0, sizeof(*dn));
        dn->type = MB_ZFS_DMU_OT_DSL_DIR;
        dn->bonustype = MB_ZFS_DMU_OT_DSL_DIR;
        dn->bonuslen = 256U;
        dn->indblkshift = 17U;
        dn->nlevels = 1U;
        dn->nblkptr = 1U;
        dn->checksum = MB_ZFS_CKSUM_FLETCHER_4;
        dn->compress = MB_ZFS_COMP_OFF;
        dn->flags = MB_ZFS_DNODE_FLAG_USED_BYTES;
        dn->datablkszsec = 1U;
        dn->blkptr[0].is_hole = true;
        mb_zfs_dsl_dir_t cdd = {};
        cdd.creation_time = now;
        cdd.head_dataset_obj = new_ds;
        cdd.parent_obj = pds.dir_obj;
        cdd.origin_obj = pool_origin_snap;
        cdd.child_dir_zapobj = new_ch;
        cdd.props_zapobj = new_pr;
        cdd.used_bytes = ref;
        cdd.compressed_bytes = comp;
        cdd.uncompressed_bytes = uncomp;
        mb_zfs_encode_dsl_dir(&cdd, (mb_mut_span_t){ .ptr = dn->bonus, .len = 256U });
        ctl_wr64le(dn->bonus + 96U, 1ULL);
        ctl_wr64le(dn->bonus + 104U + 0U, ref);
        zfs_queue_mos_dirty(spa, new_dir, dn);

        memset(dn, 0, sizeof(*dn));
        dn->type = MB_ZFS_DMU_OT_DSL_DATASET;
        dn->bonustype = MB_ZFS_DMU_OT_DSL_DATASET;
        dn->bonuslen = 320U;
        dn->indblkshift = 17U;
        dn->nlevels = 1U;
        dn->nblkptr = 1U;
        dn->checksum = MB_ZFS_CKSUM_FLETCHER_4;
        dn->compress = MB_ZFS_COMP_OFF;
        dn->flags = MB_ZFS_DNODE_FLAG_USED_BYTES;
        dn->datablkszsec = 1U;
        dn->blkptr[0].is_hole = true;
        mb_zfs_dsl_dataset_t cds = {};
        cds.dir_obj = new_dir;
        cds.prev_snap_obj = pool_origin_snap;
        cds.prev_snap_txg = 0ULL;
        cds.snapnames_zapobj = new_sn;
        cds.creation_time = now;
        cds.creation_txg = txg;
        cds.fsid_guid = zfs_next_guid();
        cds.guid = zfs_next_guid();
        cds.referenced_bytes = ref;
        cds.compressed_bytes = comp;
        cds.uncompressed_bytes = uncomp;
        cds.unique_bytes = ref;
        cds.bp = os_bp;
        mb_zfs_encode_dsl_dataset(&cds, (mb_mut_span_t){ .ptr = dn->bonus, .len = 320U });
        ctl_wr64le(dn->bonus + 64U, new_dl); /* ds_deadlist_obj */
        zfs_queue_mos_dirty(spa, new_ds, dn);
    }

    /* Flush new_pr into MOS before setting initial properties if props are provided. */
    if (mb_is_ok(err)) {
        err = zfs_mos_zap_set_u64(spa, pdd.child_dir_zapobj, leaf, new_dir, txg, ctx);
    }
    if (mb_is_ok(err)) {
        err = zfs_adjust_dsl_dir_acct(spa, pds.dir_obj, (int64_t)ref, (int64_t)comp,
                                      (int64_t)uncomp, 2U, txg, ctx);
    }
    if (mb_is_ok(err)) {
        err = zfs_spa_commit_mos_and_ub(spa, txg, ctx);
    }
    if (mb_is_ok(err) && props != nullptr && n_props > 0U) {
        uint64_t txg2 = spa->ub.txg + 1ULL;
        err = zfs_apply_ds_props_locked(spa, new_pr, props, n_props, txg2, ctx);
        if (mb_is_ok(err)) {
            err = zfs_spa_commit_mos_and_ub(spa, txg2, ctx);
        }
    }

    zfs_free_dn(dn);
    mb_sleeplock_unlock(&spa->txg_lock);
    zfs_spa_release(spa);
    return err;
}

mb_errno_t mb_zfs_ds_set_props(const char *MB_NONNULL full_name,
                               const mb_zfs_prop_kv_t *MB_NONNULL props, size_t n_props,
                               mb_sleepable_t *MB_NONNULL ctx) MB_REQUIRES(ctx)
    MB_REQUIRES(!&g_zfs_pools_lock) {
    char pool[64];
    const char *sub = nullptr;
    mb_errno_t err = zfs_split_pool_and_sub(full_name, pool, sizeof(pool), &sub);
    if (mb_is_err(err) || sub == nullptr) {
        return MB_EINVAL;
    }
    zfs_spa_t *spa = zfs_pool_registry_find_by_name(pool);
    if (spa == nullptr) {
        return MB_ENOENT;
    }
    if (spa->read_only || !spa->rw_capable) {
        zfs_spa_release(spa);
        return MB_EROFS;
    }

    /* Flush any dirty mounted VFS data on this pool before snapshotting! */
    zfs_sync_active_mounts_for_ds(spa, 0ULL, ctx);

    mb_sleeplock_lock(&spa->txg_lock, ctx);
    uint64_t txg = spa->ub.txg + 1ULL;
    uint64_t ds_obj = 0ULL;
    err = zfs_resolve_dataset_obj(spa, sub, &ds_obj, ctx);
    mb_zfs_dnode_t *dn = zfs_alloc_dn();
    if (dn == nullptr) {
        err = MB_ENOMEM;
    }
    mb_zfs_dsl_dataset_t ds = {};
    mb_zfs_dsl_dir_t dd = {};
    if (mb_is_ok(err)) {
        err = zfs_objset_get_dnode(spa, &spa->mos, ds_obj, dn, ctx);
        if (mb_is_ok(err)) {
            err = mb_zfs_parse_dsl_dataset((mb_span_t){ .ptr = dn->bonus, .len = dn->bonuslen },
                                           &ds);
        }
        if (mb_is_ok(err)) {
            err = zfs_objset_get_dnode(spa, &spa->mos, ds.dir_obj, dn, ctx);
        }
        if (mb_is_ok(err)) {
            err = mb_zfs_parse_dsl_dir((mb_span_t){ .ptr = dn->bonus, .len = dn->bonuslen }, &dd);
        }
    }
    if (mb_is_ok(err) && dd.props_zapobj == 0ULL) {
        err = zfs_alloc_mos_obj(spa, &dd.props_zapobj, ctx);
        if (mb_is_ok(err)) {
            err = zfs_create_empty_mzap_obj(spa, dd.props_zapobj, MB_ZFS_DMU_OT_DSL_PROPS, 0U, 0U,
                                            txg, ctx);
        }
        if (mb_is_ok(err)) {
            mb_zfs_encode_dsl_dir(&dd, (mb_mut_span_t){ .ptr = dn->bonus, .len = dn->bonuslen });
            zfs_queue_mos_dirty(spa, ds.dir_obj, dn);
            err = zfs_spa_commit_mos_and_ub(spa, txg, ctx);
            txg = spa->ub.txg + 1ULL;
        }
    }
    if (mb_is_ok(err)) {
        err = zfs_apply_ds_props_locked(spa, dd.props_zapobj, props, n_props, txg, ctx);
    }
    if (mb_is_ok(err)) {
        err = zfs_spa_commit_mos_and_ub(spa, txg, ctx);
    }
    zfs_free_dn(dn);
    mb_sleeplock_unlock(&spa->txg_lock);
    zfs_spa_release(spa);
    return err;
}

static void zfs_free_mos_obj(zfs_spa_t *MB_NONNULL spa, uint64_t objnum, uint64_t txg,
                             mb_sleepable_t *MB_NONNULL ctx) MB_REQUIRES(ctx) {
    if (objnum == 0ULL || objnum == spa->empty_bpobj) {
        return;
    }
    mb_zfs_dnode_t *dn = zfs_alloc_dn();
    if (dn == nullptr) {
        return;
    }
    if (mb_is_ok(zfs_objset_get_dnode(spa, &spa->mos, objnum, dn, ctx)) && dn->type != 0U) {
        if (dn->nlevels == 1U) {
            for (uint8_t i = 0U; i < dn->nblkptr && i < 3U; i++) {
                if (!dn->blkptr[i].is_hole) {
                    zfs_record_free_bp(spa, &dn->blkptr[i], txg);
                }
            }
        }
        memset(dn, 0, sizeof(*dn));
        zfs_queue_mos_dirty(spa, objnum, dn);
    }
    zfs_free_dn(dn);
}

mb_errno_t mb_zfs_ds_destroy(const char *MB_NONNULL full_name, mb_sleepable_t *MB_NONNULL ctx)
    MB_REQUIRES(ctx) MB_REQUIRES(!&g_zfs_pools_lock) {
    char parent_full[MB_ZFS_CTL_NAME_MAX], leaf[128], pool[64];
    const char *p_sub = nullptr;
    const char *sub = nullptr;
    mb_errno_t err =
        zfs_split_parent_leaf(full_name, parent_full, sizeof(parent_full), leaf, sizeof(leaf));
    if (mb_is_ok(err)) {
        err = zfs_split_pool_and_sub(parent_full, pool, sizeof(pool), &p_sub);
    }
    if (mb_is_ok(err)) {
        err = zfs_split_pool_and_sub(full_name, pool, sizeof(pool), &sub);
    }
    if (mb_is_err(err) || p_sub == nullptr || sub == nullptr) {
        return MB_EINVAL;
    }

    zfs_spa_t *spa = zfs_pool_registry_find_by_name(pool);
    if (spa == nullptr) {
        return MB_ENOENT;
    }
    if (spa->read_only || !spa->rw_capable) {
        zfs_spa_release(spa);
        return MB_EROFS;
    }

    /* Flush any dirty mounted VFS data on this pool before snapshotting! */
    zfs_sync_active_mounts_for_ds(spa, 0ULL, ctx);

    mb_sleeplock_lock(&spa->txg_lock, ctx);
    uint64_t txg = spa->ub.txg + 1ULL;
    uint64_t ds_obj = 0ULL, p_ds_obj = 0ULL;
    err = zfs_resolve_dataset_obj(spa, sub, &ds_obj, ctx);
    if (mb_is_ok(err) && zfs_has_active_mount_for_ds(spa, ds_obj)) {
        err = MB_EBUSY;
    }
    if (mb_is_ok(err)) {
        err = zfs_resolve_dataset_obj(spa, p_sub, &p_ds_obj, ctx);
    }

    mb_zfs_dnode_t *dn = zfs_alloc_dn();
    if (dn == nullptr) {
        err = MB_ENOMEM;
    }
    mb_zfs_dsl_dataset_t pds = {};
    mb_zfs_dsl_dir_t pdd = {};
    if (mb_is_ok(err)) {
        err = zfs_objset_get_dnode(spa, &spa->mos, p_ds_obj, dn, ctx);
        if (mb_is_ok(err)) {
            err = mb_zfs_parse_dsl_dataset((mb_span_t){ .ptr = dn->bonus, .len = dn->bonuslen },
                                           &pds);
        }
        if (mb_is_ok(err)) {
            err = zfs_objset_get_dnode(spa, &spa->mos, pds.dir_obj, dn, ctx);
        }
        if (mb_is_ok(err)) {
            err = mb_zfs_parse_dsl_dir((mb_span_t){ .ptr = dn->bonus, .len = dn->bonuslen }, &pdd);
        }
    }
    if (mb_is_ok(err)) {
        mb_zfs_dsl_dataset_t tds = {};
        mb_zfs_dsl_dir_t tdd = {};
        uint64_t tds_dl_obj = 0ULL;
        bool have_tds =
            mb_is_ok(zfs_objset_get_dnode(spa, &spa->mos, ds_obj, dn, ctx)) &&
            mb_is_ok(
                mb_zfs_parse_dsl_dataset((mb_span_t){ .ptr = dn->bonus, .len = dn->bonuslen }, &tds));
        if (have_tds && dn->bonuslen >= 72U) {
            tds_dl_obj = ctl_rd64le(dn->bonus + 64U);
        }
        bool have_tdd =
            have_tds && tds.dir_obj != 0ULL &&
            mb_is_ok(zfs_objset_get_dnode(spa, &spa->mos, tds.dir_obj, dn, ctx)) &&
            mb_is_ok(mb_zfs_parse_dsl_dir((mb_span_t){ .ptr = dn->bonus, .len = dn->bonuslen }, &tdd));
        err = zfs_mos_zap_remove(spa, pdd.child_dir_zapobj, leaf, txg, ctx);
        if (mb_is_ok(err) && have_tds) {
            if (have_tdd) {
                zfs_free_mos_obj(spa, tdd.child_dir_zapobj, txg, ctx);
                zfs_free_mos_obj(spa, tdd.props_zapobj, txg, ctx);
                zfs_free_mos_obj(spa, tds.dir_obj, txg, ctx);
            }
            zfs_free_mos_obj(spa, tds.snapnames_zapobj, txg, ctx);
            zfs_free_mos_obj(spa, tds_dl_obj, txg, ctx);
            zfs_free_mos_obj(spa, ds_obj, txg, ctx);
        }
    }
    if (mb_is_ok(err)) {
        if (spa->bootfs_obj == ds_obj) {
            spa->bootfs_obj = 0ULL;
        }
        err = zfs_spa_commit_mos_and_ub(spa, txg, ctx);
    }
    zfs_free_dn(dn);
    mb_sleeplock_unlock(&spa->txg_lock);
    zfs_spa_release(spa);
    return err;
}

mb_errno_t mb_zfs_ds_rename(const char *MB_NONNULL old_name, const char *MB_NONNULL new_name,
                            mb_sleepable_t *MB_NONNULL ctx) MB_REQUIRES(ctx)
    MB_REQUIRES(!&g_zfs_pools_lock) {
    char op[MB_ZFS_CTL_NAME_MAX], ol[128], np[MB_ZFS_CTL_NAME_MAX], nl[128];
    char pool1[64], pool2[64];
    const char *op_sub = nullptr, *np_sub = nullptr;
    mb_errno_t err = zfs_split_parent_leaf(old_name, op, sizeof(op), ol, sizeof(ol));
    if (mb_is_ok(err)) {
        err = zfs_split_parent_leaf(new_name, np, sizeof(np), nl, sizeof(nl));
    }
    if (mb_is_ok(err)) {
        err = zfs_split_pool_and_sub(op, pool1, sizeof(pool1), &op_sub);
    }
    if (mb_is_ok(err)) {
        err = zfs_split_pool_and_sub(np, pool2, sizeof(pool2), &np_sub);
    }
    if (mb_is_err(err) || op_sub == nullptr || np_sub == nullptr || strcmp(pool1, pool2) != 0) {
        return MB_EXDEV;
    }

    zfs_spa_t *spa = zfs_pool_registry_find_by_name(pool1);
    if (spa == nullptr) {
        return MB_ENOENT;
    }
    if (spa->read_only || !spa->rw_capable) {
        zfs_spa_release(spa);
        return MB_EROFS;
    }

    /* Flush any dirty mounted VFS data on this pool before snapshotting! */
    zfs_sync_active_mounts_for_ds(spa, 0ULL, ctx);

    mb_sleeplock_lock(&spa->txg_lock, ctx);
    uint64_t txg = spa->ub.txg + 1ULL;
    uint64_t op_ds = 0ULL, np_ds = 0ULL;
    err = zfs_resolve_dataset_obj(spa, op_sub, &op_ds, ctx);
    if (mb_is_ok(err)) {
        err = zfs_resolve_dataset_obj(spa, np_sub, &np_ds, ctx);
    }
    mb_zfs_dnode_t *dn = zfs_alloc_dn();
    if (dn == nullptr) {
        err = MB_ENOMEM;
    }

    mb_zfs_dsl_dataset_t *ds_tmp = (mb_zfs_dsl_dataset_t *)mb_kmalloc(
        sizeof(mb_zfs_dsl_dataset_t), alignof(mb_zfs_dsl_dataset_t));
    if (ds_tmp == nullptr) {
        err = MB_ENOMEM;
    }
    uint64_t op_dir_obj = 0ULL, np_dir_obj = 0ULL;
    uint64_t op_child_zap = 0ULL, np_child_zap = 0ULL;
    uint64_t target_dir_obj = 0ULL;
    if (mb_is_ok(err)) {
        err = zfs_objset_get_dnode(spa, &spa->mos, op_ds, dn, ctx);
        if (mb_is_ok(err)) {
            err = mb_zfs_parse_dsl_dataset((mb_span_t){ .ptr = dn->bonus, .len = dn->bonuslen },
                                           ds_tmp);
            op_dir_obj = ds_tmp->dir_obj;
        }
        if (mb_is_ok(err)) {
            err = zfs_objset_get_dnode(spa, &spa->mos, op_dir_obj, dn, ctx);
        }
        if (mb_is_ok(err)) {
            mb_zfs_dsl_dir_t opdd = {};
            err = mb_zfs_parse_dsl_dir((mb_span_t){ .ptr = dn->bonus, .len = dn->bonuslen }, &opdd);
            op_child_zap = opdd.child_dir_zapobj;
        }
        if (mb_is_ok(err)) {
            err = zfs_objset_get_dnode(spa, &spa->mos, op_child_zap, dn, ctx);
        }
        if (mb_is_ok(err)) {
            err = zfs_zap_lookup(spa, dn, ol, 8U, 1U, &target_dir_obj, nullptr, ctx);
        }
    }
    if (mb_is_ok(err)) {
        err = zfs_objset_get_dnode(spa, &spa->mos, np_ds, dn, ctx);
        if (mb_is_ok(err)) {
            err = mb_zfs_parse_dsl_dataset((mb_span_t){ .ptr = dn->bonus, .len = dn->bonuslen },
                                           ds_tmp);
            np_dir_obj = ds_tmp->dir_obj;
        }
        if (mb_is_ok(err)) {
            err = zfs_objset_get_dnode(spa, &spa->mos, np_dir_obj, dn, ctx);
        }
        if (mb_is_ok(err)) {
            mb_zfs_dsl_dir_t npdd = {};
            err = mb_zfs_parse_dsl_dir((mb_span_t){ .ptr = dn->bonus, .len = dn->bonuslen }, &npdd);
            np_child_zap = npdd.child_dir_zapobj;
        }
    }
    if (ds_tmp != nullptr) {
        mb_kfree(ds_tmp, sizeof(mb_zfs_dsl_dataset_t), alignof(mb_zfs_dsl_dataset_t));
    }

    /* Remove old name, add new name, update dd_parent_obj. */
    if (mb_is_ok(err)) {
        if (op_child_zap == np_child_zap) {
            err = zfs_mos_zap_remove(spa, op_child_zap, ol, txg, ctx);
            if (mb_is_ok(err)) {
                err = zfs_spa_commit_mos_and_ub(spa, txg, ctx);
                txg = spa->ub.txg + 1ULL;
            }
            if (mb_is_ok(err)) {
                err = zfs_mos_zap_set_u64(spa, np_child_zap, nl, target_dir_obj, txg, ctx);
            }
        } else {
            err = zfs_mos_zap_remove(spa, op_child_zap, ol, txg, ctx);
            if (mb_is_ok(err)) {
                err = zfs_mos_zap_set_u64(spa, np_child_zap, nl, target_dir_obj, txg, ctx);
            }
        }
        if (mb_is_ok(err)) {
            err = zfs_objset_get_dnode(spa, &spa->mos, target_dir_obj, dn, ctx);
            if (mb_is_ok(err)) {
                mb_zfs_dsl_dir_t tdd = {};
                if (mb_is_ok(mb_zfs_parse_dsl_dir(
                        (mb_span_t){ .ptr = dn->bonus, .len = dn->bonuslen }, &tdd))) {
                    tdd.parent_obj = np_dir_obj;
                    mb_zfs_encode_dsl_dir(&tdd,
                                          (mb_mut_span_t){ .ptr = dn->bonus, .len = dn->bonuslen });
                    zfs_queue_mos_dirty(spa, target_dir_obj, dn);
                }
            }
        }
        if (mb_is_ok(err)) {
            err = zfs_spa_commit_mos_and_ub(spa, txg, ctx);
        }
    }

    zfs_free_dn(dn);
    mb_sleeplock_unlock(&spa->txg_lock);
    zfs_spa_release(spa);
    return err;
}

/* ---------------- Snapshot / Destroy Snaps / Clone / Promote / Rollback ---------------- */

static mb_errno_t zfs_snapshot_one(const char *MB_NONNULL full_snap,
                                   mb_sleepable_t *MB_NONNULL ctx) MB_REQUIRES(ctx)
    MB_REQUIRES(!&g_zfs_pools_lock) {
    const char *at = nullptr;
    for (const char *p = full_snap; *p != '\0'; p++) {
        if (*p == '@') {
            at = p;
            break;
        }
    }
    if (at == nullptr || at == full_snap || at[1] == '\0') {
        return MB_EINVAL;
    }
    char ds_full[MB_ZFS_CTL_NAME_MAX] = {};
    size_t dlen = (size_t)(at - full_snap);
    if (dlen + 1U > sizeof(ds_full)) {
        return MB_ENAMETOOLONG;
    }
    memcpy(ds_full, full_snap, dlen);
    const char *sname = at + 1;

    char pool[64];
    const char *sub = nullptr;
    mb_errno_t err = zfs_split_pool_and_sub(ds_full, pool, sizeof(pool), &sub);
    if (mb_is_err(err) || sub == nullptr) {
        return MB_EINVAL;
    }
    zfs_spa_t *spa = zfs_pool_registry_find_by_name(pool);
    if (spa == nullptr) {
        return MB_ENOENT;
    }
    if (spa->read_only || !spa->rw_capable) {
        zfs_spa_release(spa);
        return MB_EROFS;
    }

    /* Flush any dirty mounted VFS state on this pool first! */
    zfs_sync_active_mounts_for_spa(spa, ctx);

    mb_sleeplock_lock(&spa->txg_lock, ctx);
    uint64_t txg = spa->ub.txg + 1ULL;
    uint64_t now = zfs_now_sec();
    uint64_t ds_obj = 0ULL;
    err = zfs_resolve_dataset_obj(spa, sub, &ds_obj, ctx);

    mb_zfs_dnode_t *dn = zfs_alloc_dn();
    if (dn == nullptr) {
        err = MB_ENOMEM;
    }
    mb_zfs_dsl_dataset_t hds = {};
    if (mb_is_ok(err)) {
        err = zfs_objset_get_dnode(spa, &spa->mos, ds_obj, dn, ctx);
        if (mb_is_ok(err)) {
            err = mb_zfs_parse_dsl_dataset((mb_span_t){ .ptr = dn->bonus, .len = dn->bonuslen },
                                           &hds);
        }
    }

    uint64_t snap_obj = 0ULL, snap_dl = 0ULL, empty_bp = 0ULL;
    if (mb_is_ok(err)) {
        err = zfs_ensure_empty_bpobj(spa, &empty_bp, ctx);
    }
    if (mb_is_ok(err)) {
        err = zfs_alloc_mos_obj(spa, &snap_obj, ctx);
        if (mb_is_ok(err)) {
            zfs_queue_mos_dirty(spa, snap_obj, dn);
            err = zfs_alloc_mos_obj(spa, &snap_dl, ctx);
        }
    }
    if (mb_is_ok(err)) {
        err = zfs_create_deadlist_obj(spa, snap_dl, empty_bp, false, txg, ctx);
    }
    if (mb_is_ok(err)) {
        mb_zfs_dsl_dataset_t sds = {};
        sds.dir_obj = hds.dir_obj;
        sds.prev_snap_obj = hds.prev_snap_obj;
        sds.prev_snap_txg = hds.prev_snap_txg;
        sds.next_snap_obj = ds_obj;
        sds.num_children = 1ULL;
        sds.creation_time = now;
        sds.creation_txg = txg;
        sds.referenced_bytes = hds.referenced_bytes;
        sds.compressed_bytes = hds.compressed_bytes;
        sds.uncompressed_bytes = hds.uncompressed_bytes;
        sds.unique_bytes = 0ULL;
        sds.guid = zfs_next_guid();
        sds.bp = hds.bp;

        mb_zfs_dnode_t *sdn = zfs_alloc_dn();
        if (sdn == nullptr) {
            err = MB_ENOMEM;
        } else {
            memset(sdn, 0, sizeof(*sdn));
            sdn->type = MB_ZFS_DMU_OT_DSL_DATASET;
            sdn->bonustype = MB_ZFS_DMU_OT_DSL_DATASET;
            sdn->bonuslen = 320U;
            sdn->indblkshift = 17U;
            sdn->nlevels = 1U;
            sdn->nblkptr = 1U;
            sdn->checksum = MB_ZFS_CKSUM_FLETCHER_4;
            sdn->compress = MB_ZFS_COMP_OFF;
            sdn->flags = MB_ZFS_DNODE_FLAG_USED_BYTES;
            sdn->datablkszsec = 1U;
            sdn->blkptr[0].is_hole = true;
            mb_zfs_encode_dsl_dataset(&sds, (mb_mut_span_t){ .ptr = sdn->bonus, .len = 320U });
            ctl_wr64le(sdn->bonus + 64U, snap_dl); /* ds_deadlist_obj */
            zfs_queue_mos_dirty(spa, snap_obj, sdn);
            zfs_free_dn(sdn);
        }
    }
    if (mb_is_ok(err)) {
        /* Update head dataset's prev_snap pointers. */
        hds.prev_snap_obj = snap_obj;
        hds.prev_snap_txg = txg;
        hds.unique_bytes = 0ULL;
        mb_zfs_encode_dsl_dataset(&hds, (mb_mut_span_t){ .ptr = dn->bonus, .len = dn->bonuslen });
        zfs_queue_mos_dirty(spa, ds_obj, dn);

        if (hds.snapnames_zapobj != 0ULL) {
            err = zfs_mos_zap_set_u64(spa, hds.snapnames_zapobj, sname, snap_obj, txg, ctx);
        }
    }
    if (mb_is_ok(err)) {
        err = zfs_spa_commit_mos_and_ub(spa, txg, ctx);
    }

    zfs_free_dn(dn);
    mb_sleeplock_unlock(&spa->txg_lock);
    if (mb_is_ok(err)) {
        /* Refresh live mount's prev_snap_txg so future COW writes never free snapshot blocks! */
        zfs_reload_active_mounts_for_ds(spa, ds_obj, false, ctx);
    }
    zfs_spa_release(spa);
    return err;
}

mb_errno_t mb_zfs_ds_snapshot(const char *MB_NONNULL const *MB_NONNULL snap_names, size_t n_snaps,
                              mb_sleepable_t *MB_NONNULL ctx) MB_REQUIRES(ctx)
    MB_REQUIRES(!&g_zfs_pools_lock) {
    if (n_snaps == 0U) {
        return MB_EINVAL;
    }
    for (size_t i = 0U; i < n_snaps; i++) {
        mb_errno_t err = zfs_snapshot_one(snap_names[i], ctx);
        if (mb_is_err(err)) {
            return err;
        }
    }
    return MB_OK;
}

mb_errno_t mb_zfs_ds_destroy_snaps(const char *MB_NONNULL const *MB_NONNULL snap_names,
                                   size_t n_snaps, mb_sleepable_t *MB_NONNULL ctx)
    MB_REQUIRES(ctx) MB_REQUIRES(!&g_zfs_pools_lock) {
    for (size_t i = 0U; i < n_snaps; i++) {
        const char *full = snap_names[i];
        const char *at = nullptr;
        for (const char *p = full; *p != '\0'; p++) {
            if (*p == '@') {
                at = p;
                break;
            }
        }
        if (at == nullptr || at == full || at[1] == '\0') {
            return MB_EINVAL;
        }
        char ds_full[MB_ZFS_CTL_NAME_MAX] = {};
        size_t dlen = (size_t)(at - full);
        if (dlen + 1U > sizeof(ds_full)) {
            return MB_ENAMETOOLONG;
        }
        memcpy(ds_full, full, dlen);
        const char *sname = at + 1;

        char pool[64];
        const char *sub = nullptr;
        mb_errno_t err = zfs_split_pool_and_sub(ds_full, pool, sizeof(pool), &sub);
        if (mb_is_err(err) || sub == nullptr) {
            return MB_EINVAL;
        }
        zfs_spa_t *spa = zfs_pool_registry_find_by_name(pool);
        if (spa == nullptr) {
            return MB_ENOENT;
        }
        if (spa->read_only || !spa->rw_capable) {
            zfs_spa_release(spa);
            return MB_EROFS;
        }
        mb_sleeplock_lock(&spa->txg_lock, ctx);
        uint64_t txg = spa->ub.txg + 1ULL;
        uint64_t ds_obj = 0ULL;
        err = zfs_resolve_dataset_obj(spa, sub, &ds_obj, ctx);
        mb_zfs_dnode_t *dn = zfs_alloc_dn();
        if (dn == nullptr) {
            err = MB_ENOMEM;
        }
        if (mb_is_ok(err)) {
            err = zfs_objset_get_dnode(spa, &spa->mos, ds_obj, dn, ctx);
            mb_zfs_dsl_dataset_t hds = {};
            if (mb_is_ok(err)) {
                err = mb_zfs_parse_dsl_dataset((mb_span_t){ .ptr = dn->bonus, .len = dn->bonuslen },
                                               &hds);
            }
            if (mb_is_ok(err) && hds.snapnames_zapobj != 0ULL) {
                uint64_t sobj = 0ULL;
                mb_zfs_dnode_t *zdn = zfs_alloc_dn();
                if (zdn != nullptr &&
                    mb_is_ok(zfs_objset_get_dnode(spa, &spa->mos, hds.snapnames_zapobj, zdn, ctx))) {
                    (void)zfs_zap_lookup(spa, zdn, sname, 8U, 1U, &sobj, nullptr, ctx);
                }
                zfs_free_dn(zdn);
                err = zfs_mos_zap_remove(spa, hds.snapnames_zapobj, sname, txg, ctx);
                if (mb_is_ok(err) && sobj != 0ULL && hds.prev_snap_obj == sobj) {
                    uint64_t new_prev = zfs_get_origin_snap_obj(spa, ctx);
                    uint64_t new_prev_txg = (new_prev != 0ULL) ? 1ULL : 0ULL;
                    mb_zfs_dnode_t *sdn = zfs_alloc_dn();
                    uint64_t snap_dl_obj = 0ULL;
                    if (sdn != nullptr &&
                        mb_is_ok(zfs_objset_get_dnode(spa, &spa->mos, sobj, sdn, ctx))) {
                        mb_zfs_dsl_dataset_t sds = {};
                        if (mb_is_ok(mb_zfs_parse_dsl_dataset(
                                (mb_span_t){ .ptr = sdn->bonus, .len = sdn->bonuslen }, &sds))) {
                            if (sdn->bonuslen >= 72U) {
                                snap_dl_obj = ctl_rd64le(sdn->bonus + 64U);
                            }
                            if (sds.prev_snap_obj != 0ULL) {
                                new_prev = sds.prev_snap_obj;
                                new_prev_txg = sds.prev_snap_txg;
                            }
                        }
                    }
                    zfs_free_dn(sdn);
                    zfs_free_mos_obj(spa, snap_dl_obj, txg, ctx);
                    zfs_free_mos_obj(spa, sobj, txg, ctx);
                    hds.prev_snap_obj = new_prev;
                    hds.prev_snap_txg = new_prev_txg;
                    mb_zfs_encode_dsl_dataset(
                        &hds, (mb_mut_span_t){ .ptr = dn->bonus, .len = dn->bonuslen });
                    zfs_queue_mos_dirty(spa, ds_obj, dn);
                    /* Update new_prev's next_snap_obj to point back to head ds_obj if it is a real snap. */
                    if (new_prev != 0ULL && new_prev != zfs_get_origin_snap_obj(spa, ctx)) {
                        mb_zfs_dnode_t *pdn = zfs_alloc_dn();
                        if (pdn != nullptr &&
                            mb_is_ok(zfs_objset_get_dnode(spa, &spa->mos, new_prev, pdn, ctx))) {
                            mb_zfs_dsl_dataset_t pds_s = {};
                            if (mb_is_ok(mb_zfs_parse_dsl_dataset(
                                    (mb_span_t){ .ptr = pdn->bonus, .len = pdn->bonuslen },
                                    &pds_s))) {
                                pds_s.next_snap_obj = ds_obj;
                                mb_zfs_encode_dsl_dataset(
                                    &pds_s,
                                    (mb_mut_span_t){ .ptr = pdn->bonus, .len = pdn->bonuslen });
                                zfs_queue_mos_dirty(spa, new_prev, pdn);
                            }
                        }
                        zfs_free_dn(pdn);
                    }
                }
            }
        }
        if (mb_is_ok(err)) {
            err = zfs_spa_commit_mos_and_ub(spa, txg, ctx);
        }
        zfs_free_dn(dn);
        mb_sleeplock_unlock(&spa->txg_lock);
        zfs_spa_release(spa);
        if (mb_is_err(err)) {
            return err;
        }
    }
    return MB_OK;
}

mb_errno_t mb_zfs_ds_clone(const char *MB_NONNULL clone_name, const char *MB_NONNULL origin_snap,
                           const mb_zfs_prop_kv_t *MB_NULLABLE props, size_t n_props,
                           mb_sleepable_t *MB_NONNULL ctx) MB_REQUIRES(ctx)
    MB_REQUIRES(!&g_zfs_pools_lock) {
    char parent_full[MB_ZFS_CTL_NAME_MAX], leaf[128], pool1[64], pool2[64];
    const char *p_sub = nullptr, *o_sub = nullptr;
    mb_errno_t err =
        zfs_split_parent_leaf(clone_name, parent_full, sizeof(parent_full), leaf, sizeof(leaf));
    if (mb_is_ok(err)) {
        err = zfs_split_pool_and_sub(parent_full, pool1, sizeof(pool1), &p_sub);
    }
    if (mb_is_ok(err)) {
        err = zfs_split_pool_and_sub(origin_snap, pool2, sizeof(pool2), &o_sub);
    }
    if (mb_is_err(err) || p_sub == nullptr || o_sub == nullptr || strcmp(pool1, pool2) != 0) {
        return MB_EXDEV;
    }

    zfs_spa_t *spa = zfs_pool_registry_find_by_name(pool1);
    if (spa == nullptr) {
        return MB_ENOENT;
    }
    if (spa->read_only || !spa->rw_capable) {
        zfs_spa_release(spa);
        return MB_EROFS;
    }

    /* Flush any dirty mounted VFS data on this pool before snapshotting! */
    zfs_sync_active_mounts_for_ds(spa, 0ULL, ctx);

    mb_sleeplock_lock(&spa->txg_lock, ctx);
    uint64_t txg = spa->ub.txg + 1ULL;
    uint64_t now = zfs_now_sec();
    uint64_t snap_obj = 0ULL, p_ds_obj = 0ULL;
    err = zfs_resolve_dataset_obj(spa, o_sub, &snap_obj, ctx);
    if (mb_is_ok(err)) {
        err = zfs_resolve_dataset_obj(spa, p_sub, &p_ds_obj, ctx);
    }

    mb_zfs_dnode_t *dn = zfs_alloc_dn();
    mb_zfs_dnode_t *sdn = zfs_alloc_dn();
    mb_zfs_dsl_dataset_t *sds = (mb_zfs_dsl_dataset_t *)mb_kmalloc(
        3U * sizeof(mb_zfs_dsl_dataset_t), alignof(mb_zfs_dsl_dataset_t));
    if (dn == nullptr || sdn == nullptr || sds == nullptr) {
        err = MB_ENOMEM;
    } else {
        memset(sds, 0, 3U * sizeof(mb_zfs_dsl_dataset_t));
    }
    mb_zfs_dsl_dataset_t *pds = (sds != nullptr) ? (sds + 1U) : nullptr;
    mb_zfs_dsl_dataset_t *cds = (sds != nullptr) ? (sds + 2U) : nullptr;
    mb_zfs_dsl_dir_t pdd = {};
    if (mb_is_ok(err)) {
        err = zfs_objset_get_dnode(spa, &spa->mos, snap_obj, sdn, ctx);
        if (mb_is_ok(err)) {
            err = mb_zfs_parse_dsl_dataset((mb_span_t){ .ptr = sdn->bonus, .len = sdn->bonuslen },
                                           sds);
        }
        if (mb_is_ok(err)) {
            err = zfs_objset_get_dnode(spa, &spa->mos, p_ds_obj, dn, ctx);
        }
        if (mb_is_ok(err)) {
            err = mb_zfs_parse_dsl_dataset((mb_span_t){ .ptr = dn->bonus, .len = dn->bonuslen },
                                           pds);
        }
        if (mb_is_ok(err)) {
            err = zfs_objset_get_dnode(spa, &spa->mos, pds->dir_obj, dn, ctx);
        }
        if (mb_is_ok(err)) {
            err = mb_zfs_parse_dsl_dir((mb_span_t){ .ptr = dn->bonus, .len = dn->bonuslen }, &pdd);
        }
    }

    uint64_t empty_bp = 0ULL;
    uint64_t c_dir = 0ULL, c_ds = 0ULL, c_ch = 0ULL, c_pr = 0ULL, c_sn = 0ULL, c_dl = 0ULL;
    if (mb_is_ok(err)) {
        err = zfs_ensure_empty_bpobj(spa, &empty_bp, ctx);
    }
    if (mb_is_ok(err)) {
        err = zfs_alloc_mos_obj(spa, &c_dir, ctx);
        if (mb_is_ok(err)) {
            zfs_queue_mos_dirty(spa, c_dir, dn);
            err = zfs_alloc_mos_obj(spa, &c_ds, ctx);
        }
        if (mb_is_ok(err)) {
            zfs_queue_mos_dirty(spa, c_ds, dn);
            err = zfs_alloc_mos_obj(spa, &c_ch, ctx);
        }
        if (mb_is_ok(err)) {
            zfs_queue_mos_dirty(spa, c_ch, dn);
            err = zfs_alloc_mos_obj(spa, &c_pr, ctx);
        }
        if (mb_is_ok(err)) {
            zfs_queue_mos_dirty(spa, c_pr, dn);
            err = zfs_alloc_mos_obj(spa, &c_sn, ctx);
        }
        if (mb_is_ok(err)) {
            zfs_queue_mos_dirty(spa, c_sn, dn);
            err = zfs_alloc_mos_obj(spa, &c_dl, ctx);
        }
    }
    if (mb_is_ok(err)) {
        err = zfs_create_empty_mzap_obj(spa, c_ch, MB_ZFS_DMU_OT_DSL_DIR_CHILD_MAP, 0U, 0U, txg,
                                        ctx);
    }
    if (mb_is_ok(err)) {
        err = zfs_create_empty_mzap_obj(spa, c_pr, MB_ZFS_DMU_OT_DSL_PROPS, 0U, 0U, txg, ctx);
    }
    if (mb_is_ok(err)) {
        err = zfs_create_empty_mzap_obj(spa, c_sn, MB_ZFS_DMU_OT_DSL_DS_SNAP_MAP, 0U, 0U, txg, ctx);
    }
    if (mb_is_ok(err)) {
        err = zfs_create_deadlist_obj(spa, c_dl, empty_bp, true, txg, ctx);
    }
    if (mb_is_ok(err)) {
        /* Increment snapshot num_children. */
        sds->num_children++;
        mb_zfs_encode_dsl_dataset(sds, (mb_mut_span_t){ .ptr = sdn->bonus, .len = sdn->bonuslen });
        zfs_queue_mos_dirty(spa, snap_obj, sdn);

        /* Clone dsl_dir */
        memset(dn, 0, sizeof(*dn));
        dn->type = MB_ZFS_DMU_OT_DSL_DIR;
        dn->bonustype = MB_ZFS_DMU_OT_DSL_DIR;
        dn->bonuslen = 256U;
        dn->indblkshift = 17U;
        dn->nlevels = 1U;
        dn->nblkptr = 1U;
        dn->checksum = MB_ZFS_CKSUM_FLETCHER_4;
        dn->compress = MB_ZFS_COMP_OFF;
        dn->flags = MB_ZFS_DNODE_FLAG_USED_BYTES;
        dn->datablkszsec = 1U;
        dn->blkptr[0].is_hole = true;
        mb_zfs_dsl_dir_t cdd = {};
        cdd.creation_time = now;
        cdd.head_dataset_obj = c_ds;
        cdd.parent_obj = pds->dir_obj;
        cdd.origin_obj = snap_obj;
        cdd.child_dir_zapobj = c_ch;
        cdd.props_zapobj = c_pr;
        mb_zfs_encode_dsl_dir(&cdd, (mb_mut_span_t){ .ptr = dn->bonus, .len = 256U });
        ctl_wr64le(dn->bonus + 96U, 1ULL); /* DD_FLAG_USED_BREAKDOWN */
        zfs_queue_mos_dirty(spa, c_dir, dn);

        /* Clone head dsl_dataset sharing origin snapshot's objset bp! */
        memset(dn, 0, sizeof(*dn));
        dn->type = MB_ZFS_DMU_OT_DSL_DATASET;
        dn->bonustype = MB_ZFS_DMU_OT_DSL_DATASET;
        dn->bonuslen = 320U;
        dn->indblkshift = 17U;
        dn->nlevels = 1U;
        dn->nblkptr = 1U;
        dn->checksum = MB_ZFS_CKSUM_FLETCHER_4;
        dn->compress = MB_ZFS_COMP_OFF;
        dn->flags = MB_ZFS_DNODE_FLAG_USED_BYTES;
        dn->datablkszsec = 1U;
        dn->blkptr[0].is_hole = true;
        cds->dir_obj = c_dir;
        cds->prev_snap_obj = snap_obj;
        cds->prev_snap_txg = sds->creation_txg;
        cds->snapnames_zapobj = c_sn;
        cds->creation_time = now;
        cds->creation_txg = txg;
        cds->fsid_guid = zfs_next_guid();
        cds->guid = zfs_next_guid();
        cds->referenced_bytes = sds->referenced_bytes;
        cds->compressed_bytes = sds->compressed_bytes;
        cds->uncompressed_bytes = sds->uncompressed_bytes;
        cds->unique_bytes = 0ULL;
        cds->bp = sds->bp;
        mb_zfs_encode_dsl_dataset(cds, (mb_mut_span_t){ .ptr = dn->bonus, .len = 320U });
        ctl_wr64le(dn->bonus + 64U, c_dl); /* ds_deadlist_obj */
        zfs_queue_mos_dirty(spa, c_ds, dn);

        err = zfs_mos_zap_set_u64(spa, pdd.child_dir_zapobj, leaf, c_dir, txg, ctx);
    }
    if (mb_is_ok(err)) {
        err = zfs_spa_commit_mos_and_ub(spa, txg, ctx);
    }
    if (mb_is_ok(err) && props != nullptr && n_props > 0U) {
        uint64_t txg2 = spa->ub.txg + 1ULL;
        err = zfs_apply_ds_props_locked(spa, c_pr, props, n_props, txg2, ctx);
        if (mb_is_ok(err)) {
            err = zfs_spa_commit_mos_and_ub(spa, txg2, ctx);
        }
    }

    if (sds != nullptr) {
        mb_kfree(sds, 3U * sizeof(mb_zfs_dsl_dataset_t), alignof(mb_zfs_dsl_dataset_t));
    }
    zfs_free_dn(dn);
    zfs_free_dn(sdn);
    mb_sleeplock_unlock(&spa->txg_lock);
    zfs_spa_release(spa);
    return err;
}

mb_errno_t mb_zfs_ds_promote(const char *MB_NONNULL clone_name, mb_sleepable_t *MB_NONNULL ctx)
    MB_REQUIRES(ctx) MB_REQUIRES(!&g_zfs_pools_lock) {
    char pool[64];
    const char *sub = nullptr;
    mb_errno_t err = zfs_split_pool_and_sub(clone_name, pool, sizeof(pool), &sub);
    if (mb_is_err(err) || sub == nullptr) {
        return MB_EINVAL;
    }
    zfs_spa_t *spa = zfs_pool_registry_find_by_name(pool);
    if (spa == nullptr) {
        return MB_ENOENT;
    }
    if (spa->read_only || !spa->rw_capable) {
        zfs_spa_release(spa);
        return MB_EROFS;
    }

    /* Flush any dirty mounted VFS data on this pool before snapshotting! */
    zfs_sync_active_mounts_for_ds(spa, 0ULL, ctx);

    mb_sleeplock_lock(&spa->txg_lock, ctx);
    uint64_t txg = spa->ub.txg + 1ULL;
    uint64_t c_ds_obj = 0ULL;
    err = zfs_resolve_dataset_obj(spa, sub, &c_ds_obj, ctx);

    mb_zfs_dnode_t *cdn = zfs_alloc_dn();
    mb_zfs_dnode_t *sdn = zfs_alloc_dn();
    mb_zfs_dnode_t *odn = zfs_alloc_dn();
    mb_zfs_dnode_t *zdn = zfs_alloc_dn();
    mb_zfs_dsl_dataset_t *ds_arr = (mb_zfs_dsl_dataset_t *)mb_kmalloc(
        4U * sizeof(mb_zfs_dsl_dataset_t), alignof(mb_zfs_dsl_dataset_t));
    char (*move_names)[64] = mb_kmalloc(16U * 64U, 64U);
    if (cdn == nullptr || sdn == nullptr || odn == nullptr || zdn == nullptr || ds_arr == nullptr ||
        move_names == nullptr) {
        err = MB_ENOMEM;
    } else {
        memset(ds_arr, 0, 4U * sizeof(mb_zfs_dsl_dataset_t));
    }

    mb_zfs_dsl_dataset_t *cds = (ds_arr != nullptr) ? (ds_arr + 0U) : nullptr;
    mb_zfs_dsl_dataset_t *sds = (ds_arr != nullptr) ? (ds_arr + 1U) : nullptr;
    mb_zfs_dsl_dataset_t *ods = (ds_arr != nullptr) ? (ds_arr + 2U) : nullptr;
    mb_zfs_dsl_dataset_t *ts = (ds_arr != nullptr) ? (ds_arr + 3U) : nullptr;
    mb_zfs_dsl_dir_t cdd = {}, odd = {};
    uint64_t orig_dir_obj = 0ULL, origin_snap_obj = 0ULL;

    if (mb_is_ok(err)) {
        err = zfs_objset_get_dnode(spa, &spa->mos, c_ds_obj, cdn, ctx);
        if (mb_is_ok(err)) {
            err = mb_zfs_parse_dsl_dataset((mb_span_t){ .ptr = cdn->bonus, .len = cdn->bonuslen },
                                           cds);
        }
        if (mb_is_ok(err)) {
            err = zfs_objset_get_dnode(spa, &spa->mos, cds->dir_obj, cdn, ctx);
        }
        if (mb_is_ok(err)) {
            err = mb_zfs_parse_dsl_dir((mb_span_t){ .ptr = cdn->bonus, .len = cdn->bonuslen },
                                       &cdd);
        }
        if (mb_is_ok(err) &&
            (cdd.origin_obj == 0ULL || cdd.origin_obj == zfs_get_origin_snap_obj(spa, ctx))) {
            err = MB_EINVAL; /* Not a clone */
        }
    }
    if (mb_is_ok(err)) {
        origin_snap_obj = cdd.origin_obj;
        err = zfs_objset_get_dnode(spa, &spa->mos, origin_snap_obj, sdn, ctx);
        if (mb_is_ok(err)) {
            err = mb_zfs_parse_dsl_dataset((mb_span_t){ .ptr = sdn->bonus, .len = sdn->bonuslen },
                                           sds);
        }
        if (mb_is_ok(err)) {
            orig_dir_obj = sds->dir_obj;
            err = zfs_objset_get_dnode(spa, &spa->mos, orig_dir_obj, odn, ctx);
        }
        if (mb_is_ok(err)) {
            err = mb_zfs_parse_dsl_dir((mb_span_t){ .ptr = odn->bonus, .len = odn->bonuslen },
                                       &odd);
        }
        if (mb_is_ok(err)) {
            err = zfs_objset_get_dnode(spa, &spa->mos, odd.head_dataset_obj, zdn, ctx);
        }
        if (mb_is_ok(err)) {
            err = mb_zfs_parse_dsl_dataset((mb_span_t){ .ptr = zdn->bonus, .len = zdn->bonuslen },
                                           ods);
        }
    }

    /* Move origin snapshot (and older snaps) from origin filesystem's snapnames to clone's snapnames! */
    if (mb_is_ok(err)) {
        uint64_t move_objs[16] = {};
        size_t n_move = 0U;
        if (ods->snapnames_zapobj != 0ULL &&
            mb_is_ok(zfs_objset_get_dnode(spa, &spa->mos, ods->snapnames_zapobj, zdn, ctx))) {
            for (uint64_t idx = 0ULL; n_move < 16U; idx++) {
                char sn[64] = {};
                uint64_t sv = 0ULL;
                bool eof = false;
                if (mb_is_err(zfs_zap_iter_at(spa, zdn, idx, sn, sizeof(sn), &sv, &eof, ctx)) ||
                    eof) {
                    break;
                }
                mb_zfs_dnode_t *tmp = zfs_alloc_dn();
                if (tmp != nullptr) {
                    if (mb_is_ok(zfs_objset_get_dnode(spa, &spa->mos, sv, tmp, ctx)) &&
                        mb_is_ok(mb_zfs_parse_dsl_dataset(
                            (mb_span_t){ .ptr = tmp->bonus, .len = tmp->bonuslen }, ts)) &&
                        ts->creation_txg <= sds->creation_txg) {
                        memcpy(move_names[n_move], sn, 64U);
                        move_objs[n_move] = sv;
                        n_move++;
                    }
                    zfs_free_dn(tmp);
                }
            }
        }
        for (size_t i = 0U; i < n_move && mb_is_ok(err); i++) {
            err = zfs_mos_zap_remove(spa, ods->snapnames_zapobj, move_names[i], txg, ctx);
            if (mb_is_ok(err)) {
                err = zfs_mos_zap_set_u64(spa, cds->snapnames_zapobj, move_names[i], move_objs[i],
                                          txg, ctx);
            }
            if (mb_is_ok(err) &&
                mb_is_ok(zfs_objset_get_dnode(spa, &spa->mos, move_objs[i], sdn, ctx))) {
                if (mb_is_ok(mb_zfs_parse_dsl_dataset(
                        (mb_span_t){ .ptr = sdn->bonus, .len = sdn->bonuslen }, ts))) {
                    ts->dir_obj = cds->dir_obj;
                    if (move_objs[i] == origin_snap_obj) {
                        ts->next_snap_obj = c_ds_obj;
                    }
                    mb_zfs_encode_dsl_dataset(
                        ts, (mb_mut_span_t){ .ptr = sdn->bonus, .len = sdn->bonuslen });
                    zfs_queue_mos_dirty(spa, move_objs[i], sdn);
                }
            }
        }
        /* Swap origin relationship and space accounting/breakdown between clone dir and origin dir! */
        uint64_t parent_origin = odd.origin_obj;
        cdd.origin_obj = parent_origin;
        odd.origin_obj = origin_snap_obj;
        uint64_t u_swap = odd.used_bytes;
        odd.used_bytes = cdd.used_bytes;
        cdd.used_bytes = u_swap;
        uint64_t c_swap = odd.compressed_bytes;
        odd.compressed_bytes = cdd.compressed_bytes;
        cdd.compressed_bytes = c_swap;
        uint64_t uc_swap = odd.uncompressed_bytes;
        odd.uncompressed_bytes = cdd.uncompressed_bytes;
        cdd.uncompressed_bytes = uc_swap;
        mb_zfs_encode_dsl_dir(&cdd, (mb_mut_span_t){ .ptr = cdn->bonus, .len = cdn->bonuslen });
        mb_zfs_encode_dsl_dir(&odd, (mb_mut_span_t){ .ptr = odn->bonus, .len = odn->bonuslen });
        if (cdn->bonuslen >= 144U && odn->bonuslen >= 144U) {
            uint8_t brk_swap[40];
            memcpy(brk_swap, odn->bonus + 104U, 40U);
            memcpy(odn->bonus + 104U, cdn->bonus + 104U, 40U);
            memcpy(cdn->bonus + 104U, brk_swap, 40U);
        }
        zfs_queue_mos_dirty(spa, cds->dir_obj, cdn);
        zfs_queue_mos_dirty(spa, orig_dir_obj, odn);
        if (mb_is_ok(err)) {
            err = zfs_spa_commit_mos_and_ub(spa, txg, ctx);
        }
    }

    if (ds_arr != nullptr) {
        mb_kfree(ds_arr, 4U * sizeof(mb_zfs_dsl_dataset_t), alignof(mb_zfs_dsl_dataset_t));
    }
    if (move_names != nullptr) {
        mb_kfree(move_names, 16U * 64U, 64U);
    }
    zfs_free_dn(cdn);
    zfs_free_dn(sdn);
    zfs_free_dn(odn);
    zfs_free_dn(zdn);
    mb_sleeplock_unlock(&spa->txg_lock);
    zfs_spa_release(spa);
    return err;
}

static void zfs_free_bp_subtree_after_txg(zfs_spa_t *MB_NONNULL spa,
                                          const mb_zfs_blkptr_t *MB_NONNULL bp, uint64_t min_txg,
                                          uint64_t cur_txg, uint32_t depth,
                                          mb_sleepable_t *MB_NONNULL ctx) MB_REQUIRES(ctx) {
    if (bp->is_hole || bp->embedded || bp->birth <= min_txg || depth > 7U) {
        return;
    }
    if (bp->level > 0U && bp->lsize >= MB_ZFS_BLKPTR_SIZE && bp->lsize <= 131072U) {
        uint8_t *buf = (uint8_t *)mb_kmalloc(bp->lsize, 64U);
        if (buf != nullptr) {
            if (mb_is_ok(zfs_zio_read(spa, bp, buf, bp->lsize, ctx))) {
                uint32_t n = bp->lsize / MB_ZFS_BLKPTR_SIZE;
                for (uint32_t i = 0U; i < n; i++) {
                    mb_zfs_blkptr_t cbp = {};
                    if (mb_is_ok(mb_zfs_parse_blkptr(
                            (mb_span_t){ .ptr = buf + (size_t)i * MB_ZFS_BLKPTR_SIZE,
                                         .len = MB_ZFS_BLKPTR_SIZE },
                            &cbp))) {
                        zfs_free_bp_subtree_after_txg(spa, &cbp, min_txg, cur_txg, depth + 1U, ctx);
                    }
                }
            }
            mb_kfree(buf, bp->lsize, 64U);
        }
    } else if (bp->level == 0U && bp->obj_type == MB_ZFS_DMU_OT_DNODE &&
               bp->lsize >= MB_ZFS_DNODE_SIZE &&
               bp->lsize <= 16384U) {
        uint8_t *buf = (uint8_t *)mb_kmalloc(bp->lsize, 64U);
        mb_zfs_dnode_t *dn = zfs_alloc_dn();
        if (buf != nullptr && dn != nullptr) {
            if (mb_is_ok(zfs_zio_read(spa, bp, buf, bp->lsize, ctx))) {
                uint32_t n = bp->lsize / MB_ZFS_DNODE_SIZE;
                for (uint32_t i = 0U; i < n; i++) {
                    if (mb_is_ok(mb_zfs_parse_dnode(
                            (mb_span_t){ .ptr = buf + (size_t)i * MB_ZFS_DNODE_SIZE,
                                         .len = MB_ZFS_DNODE_SIZE },
                            dn)) &&
                        dn->type != MB_ZFS_DMU_OT_NONE) {
                        for (uint8_t b = 0U; b < dn->nblkptr && b < 3U; b++) {
                            zfs_free_bp_subtree_after_txg(spa, &dn->blkptr[b], min_txg, cur_txg,
                                                          depth + 1U, ctx);
                        }
                    }
                }
            }
        }
        zfs_free_dn(dn);
        if (buf != nullptr) {
            mb_kfree(buf, bp->lsize, 64U);
        }
    }
    zfs_record_free_bp(spa, bp, cur_txg);
}

static void zfs_free_objset_after_txg(zfs_spa_t *MB_NONNULL spa,
                                      const mb_zfs_blkptr_t *MB_NONNULL os_bp, uint64_t min_txg,
                                      uint64_t cur_txg, mb_sleepable_t *MB_NONNULL ctx)
    MB_REQUIRES(ctx) {
    if (os_bp->is_hole || os_bp->embedded || os_bp->birth <= min_txg) {
        return;
    }
    uint8_t *osraw = (uint8_t *)mb_kmalloc(MB_ZFS_OBJSET_SIZE, 64U);
    mb_zfs_objset_t *os =
        (mb_zfs_objset_t *)mb_kmalloc(sizeof(mb_zfs_objset_t), alignof(mb_zfs_objset_t));
    if (osraw != nullptr && os != nullptr) {
        if (mb_is_ok(zfs_zio_read(spa, os_bp, osraw, MB_ZFS_OBJSET_SIZE, ctx)) &&
            mb_is_ok(mb_zfs_parse_objset((mb_span_t){ .ptr = osraw, .len = MB_ZFS_OBJSET_SIZE },
                                         os))) {
            for (uint8_t b = 0U; b < os->meta_dnode.nblkptr && b < 3U; b++) {
                zfs_free_bp_subtree_after_txg(spa, &os->meta_dnode.blkptr[b], min_txg, cur_txg, 0U,
                                              ctx);
            }
        }
    }
    if (os != nullptr) {
        mb_kfree(os, sizeof(mb_zfs_objset_t), alignof(mb_zfs_objset_t));
    }
    if (osraw != nullptr) {
        mb_kfree(osraw, MB_ZFS_OBJSET_SIZE, 64U);
    }
    zfs_record_free_bp(spa, os_bp, cur_txg);
}

mb_errno_t mb_zfs_ds_rollback(const char *MB_NONNULL ds_name, const char *MB_NULLABLE target_snap,
                              char *MB_NONNULL out_target, size_t out_cap,
                              mb_sleepable_t *MB_NONNULL ctx) MB_REQUIRES(ctx)
    MB_REQUIRES(!&g_zfs_pools_lock) {
    char pool[64];
    const char *sub = nullptr;
    mb_errno_t err = zfs_split_pool_and_sub(ds_name, pool, sizeof(pool), &sub);
    if (mb_is_err(err) || sub == nullptr) {
        return MB_EINVAL;
    }
    zfs_spa_t *spa = zfs_pool_registry_find_by_name(pool);
    if (spa == nullptr) {
        return MB_ENOENT;
    }
    if (spa->read_only || !spa->rw_capable) {
        zfs_spa_release(spa);
        return MB_EROFS;
    }

    /* Flush any dirty mounted VFS data on this pool before snapshotting! */
    zfs_sync_active_mounts_for_ds(spa, 0ULL, ctx);

    mb_sleeplock_lock(&spa->txg_lock, ctx);
    uint64_t txg = spa->ub.txg + 1ULL;
    uint64_t ds_obj = 0ULL;
    err = zfs_resolve_dataset_obj(spa, sub, &ds_obj, ctx);

    mb_zfs_dnode_t *dn = zfs_alloc_dn();
    mb_zfs_dnode_t *sdn = zfs_alloc_dn();
    if (dn == nullptr || sdn == nullptr) {
        err = MB_ENOMEM;
    }
    mb_zfs_dsl_dataset_t hds = {}, sds = {};
    uint64_t snap_obj = 0ULL;
    if (mb_is_ok(err)) {
        err = zfs_objset_get_dnode(spa, &spa->mos, ds_obj, dn, ctx);
        if (mb_is_ok(err)) {
            err = mb_zfs_parse_dsl_dataset((mb_span_t){ .ptr = dn->bonus, .len = dn->bonuslen },
                                           &hds);
        }
        if (mb_is_ok(err)) {
            if (target_snap != nullptr && target_snap[0] != '\0') {
                char tp[64];
                const char *tsub = nullptr;
                err = zfs_split_pool_and_sub(target_snap, tp, sizeof(tp), &tsub);
                if (mb_is_ok(err) && tsub != nullptr) {
                    err = zfs_resolve_dataset_obj(spa, tsub, &snap_obj, ctx);
                }
            } else {
                snap_obj = hds.prev_snap_obj;
                if (snap_obj == 0ULL || snap_obj == zfs_get_origin_snap_obj(spa, ctx)) {
                    err = MB_ENOENT;
                }
            }
        }
        if (mb_is_ok(err)) {
            err = zfs_objset_get_dnode(spa, &spa->mos, snap_obj, sdn, ctx);
        }
        if (mb_is_ok(err)) {
            err = mb_zfs_parse_dsl_dataset((mb_span_t){ .ptr = sdn->bonus, .len = sdn->bonuslen },
                                           &sds);
        }
    }
    if (mb_is_ok(err)) {
        uint64_t freed_u = hds.unique_bytes;
        zfs_free_objset_after_txg(spa, &hds.bp, sds.creation_txg, txg, ctx);
        hds.bp = sds.bp;
        hds.referenced_bytes = sds.referenced_bytes;
        hds.compressed_bytes = sds.compressed_bytes;
        hds.uncompressed_bytes = sds.uncompressed_bytes;
        hds.unique_bytes = 0ULL;
        mb_zfs_encode_dsl_dataset(&hds, (mb_mut_span_t){ .ptr = dn->bonus, .len = dn->bonuslen });
        zfs_queue_mos_dirty(spa, ds_obj, dn);
        if (freed_u > 0ULL && hds.dir_obj != 0ULL) {
            (void)zfs_adjust_dsl_dir_acct(spa, hds.dir_obj, -(int64_t)freed_u, -(int64_t)freed_u,
                                          -(int64_t)freed_u, 0U, txg, ctx);
        }
        err = zfs_spa_commit_mos_and_ub(spa, txg, ctx);
        if (mb_is_ok(err)) {
            (void)zfs_resolve_ds_obj_to_name(spa, snap_obj, out_target, out_cap, ctx);
        }
    }

    zfs_free_dn(dn);
    zfs_free_dn(sdn);
    mb_sleeplock_unlock(&spa->txg_lock);
    if (mb_is_ok(err)) {
        zfs_reload_active_mounts_for_ds(spa, ds_obj, true, ctx);
    }
    zfs_spa_release(spa);
    return err;
}
