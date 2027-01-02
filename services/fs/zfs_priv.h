/* SPDX-License-Identifier: BSD-2-Clause */
/* Copyright (c) 2026, James R Kane */
/*
 * Internal Layer 5 ZFS-Lite shared definitions between services/fs/zfs.c
 * and services/fs/zfs_txg.c (docs/lld/zfs-read.md, docs/lld/zfs-write.md).
 * Zero raw-boundary lines.
 */

#ifndef MB_SERVICES_FS_ZFS_PRIV_H
#define MB_SERVICES_FS_ZFS_PRIV_H

#include <core/exec.h>
#include <core/mem.h>
#include <core/page_cache.h>
#include <core/sysctl.h>
#include <core/vm.h>
#include <lib/nvlist.h>
#include <lib/zfs.h>
#include <mb/log.h>
#include <mb/mem.h>
#include <services/fs.h>
#include <services/zfs_ctl.h>
#include <stdatomic.h>

constexpr size_t ZFS_MAX_TOPS = 8U;
constexpr size_t ZFS_MAX_LEAVES = 4U;
constexpr size_t ZFS_MAX_SNAPS = 16U;
constexpr size_t ZFS_MAX_SA_LAYOUTS = 32U;
constexpr size_t ZFS_SA_MAX_ATTRS = 64U;
constexpr size_t ZFS_MAX_VNODES = 512U;
constexpr size_t ZFS_MAX_METASLABS = 128U;
constexpr size_t ZFS_MS_MAX_SEGS = 512U;
constexpr size_t ZFS_TXG_MAX_EXTENTS = 2048U;
constexpr size_t ZFS_MAX_FZAP_LEAVES = 16U;
constexpr size_t ZFS_ZBC_SLOTS = 128U;
constexpr size_t ZFS_MAX_ACTIVE_MOUNTS = 16U;
constexpr size_t ZFS_ZIL_BLK_SIZE = 16384U;

constexpr uint64_t ZFS_INO_DOTZFS = 0x7ffffffffffffff0ULL;
constexpr uint64_t ZFS_INO_SNAPDIR = 0x7ffffffffffffff1ULL;

enum mb_zfs_pool_state : uint8_t {
    MB_ZFS_POOL_UNIMPORTED = 0,
    MB_ZFS_POOL_IMPORTING = 1,
    MB_ZFS_POOL_ONLINE = 2,
    MB_ZFS_POOL_DEGRADED = 3,
    MB_ZFS_POOL_EXPORTING = 4,
    MB_ZFS_POOL_FAULTED = 5,
};

enum mb_zfs_vdev_state : uint8_t {
    MB_ZFS_VDEV_CLOSED = 0,
    MB_ZFS_VDEV_HEALTHY = 1,
    MB_ZFS_VDEV_DEGRADED = 2,
    MB_ZFS_VDEV_FAULTED = 3,
    MB_ZFS_VDEV_REMOVED = 4,
};

enum zfs_node_kind : uint8_t {
    ZFS_NODE_REGULAR = 0,
    ZFS_NODE_DOTZFS = 1,
    ZFS_NODE_SNAPDIR = 2,
};

typedef struct {
    mb_geom_provider_t *MB_NULLABLE pp;
    uint64_t guid;
    uint64_t vdev_zap_leaf;
    uint64_t dtl_obj;
    uint64_t psize;
    enum mb_zfs_vdev_state state;
    uint64_t read_errors;
    uint64_t write_errors;
    uint64_t cksum_errors;
    uint64_t read_ops;
    uint64_t write_ops;
    uint64_t read_bytes;
    uint64_t write_bytes;
    char path[64];
} zfs_leaf_t;

typedef struct {
    uint64_t top_id;
    uint64_t top_guid;
    uint64_t ashift;
    uint64_t asize;
    uint32_t kind; /* 1=disk, 2=mirror */
    uint32_t n_leaves;
    zfs_leaf_t leaves[ZFS_MAX_LEAVES];

    /* Z2 Metaslab allocator state (loaded on RW mount). */
    uint64_t metaslab_array_obj;
    uint64_t vdev_zap_top_obj;
    uint64_t ms_unflushed_txgs_obj;
    uint64_t metaslab_shift;
    uint32_t n_ms;
    uint64_t ms_sm_objs[ZFS_MAX_METASLABS];
    uint64_t ms_unflushed_txgs[ZFS_MAX_METASLABS];
    mb_zfs_range_tree_t ms_rt[ZFS_MAX_METASLABS];
    mb_zfs_extent_t *MB_NULLABLE ms_segs[ZFS_MAX_METASLABS];
    bool ms_dirty[ZFS_MAX_METASLABS];
    bool ms_unflushed_dirty;
    bool ms_loaded;
} zfs_top_vdev_t;

typedef struct {
    uint32_t vdev_id;
    uint64_t offset;
    uint64_t len;
    uint64_t free_txg;
} zfs_txg_ext_t;

typedef struct {
    uint64_t objnum;
    mb_zfs_dnode_t dn;
} zfs_mos_dirty_dn_t;

constexpr size_t ZFS_MAX_MOS_DIRTY = 192U;

typedef struct {
    enum mb_zfs_pool_state state;
    char name[64];
    uint64_t pool_guid;
    mb_zfs_uberblock_t ub;
    mb_zfs_objset_t mos;
    uint8_t mos_raw[MB_ZFS_OBJSET_SIZE];
    uint8_t salt[32];
    bool has_salt;
    uint32_t n_tops;
    zfs_top_vdev_t tops[ZFS_MAX_TOPS];
    uint64_t total_asize;
    uint64_t cksum_errors;

    /* Z2 RW state */
    bool read_only;
    bool rw_capable;
    bool has_log_spacemap;
    bool has_spacemap_v2;
    bool has_spacemap_hist;
    bool has_hole_birth;
    bool has_lz4;
    uint64_t active_log_sm_obj;
    uint64_t active_log_sm_txg;
    uint64_t pool_dir_obj;
    uint64_t root_ds_dir_obj;
    uint64_t mos_dir_obj;
    uint64_t empty_bpobj;
    uint64_t pool_props_obj;
    uint64_t vdev_zap_root;
    uint64_t load_guid;
    uint64_t bootfs_obj;
    uint64_t last_scrubbed_txg;
    uint64_t scan_state;
    uint64_t scan_examined;
    uint64_t scan_errors;
    bool autotrim;
    char altroot[128];
    char comment[128];

    enum mb_zfs_txg_state txg_state;
    uint64_t synced_txg;
    uint64_t open_txg;
    mb_spinlock_t txg_spin;
    uint32_t txg_writers MB_GUARDED_BY(txg_spin);
    mb_wait_list_t txg_waiters MB_GUARDED_BY(txg_spin);

    mb_sleeplock_t config_lock; /* rank 2 */
    mb_sleeplock_t dsl_lock;    /* rank 3 */
    mb_sleeplock_t txg_lock;    /* rank 4 */
    mb_sleeplock_t zstd_lock;   /* rank 5 */
    mb_sleeplock_t alloc_lock;  /* rank 6 */

    mb_zfs_zstd_ws_t *MB_NULLABLE zstd_ws;
    uint16_t *MB_NULLABLE lz4_hash;

    /* TXG current sync alloc/free logs & deferred-free queue (>= free_txg + 2). */
    zfs_txg_ext_t *MB_NULLABLE txg_allocs;
    size_t n_txg_allocs;
    zfs_txg_ext_t *MB_NULLABLE txg_frees;
    size_t n_txg_frees;
    zfs_txg_ext_t *MB_NULLABLE deferred_frees;
    size_t n_deferred_frees;

    /* Pending MOS dnode mutations queued during TXG sync. */
    zfs_mos_dirty_dn_t *MB_NULLABLE mos_dirty;
    size_t n_mos_dirty;

    mb_refcount_t refs;
} zfs_spa_t;

typedef struct {
    bool valid;
    uint16_t layout_num;
    size_t count;
    uint16_t attrs[ZFS_SA_MAX_ATTRS];
} zfs_sa_layout_cache_t;

typedef struct zfs_ds_ctx {
    zfs_spa_t *MB_NONNULL spa;
    uint64_t ds_objnum;
    uint64_t dir_objnum;
    mb_zfs_dsl_dataset_t ds_phys;
    uint8_t ds_bonus_raw[320];
    mb_zfs_dsl_dir_t dir_phys;
    uint8_t dir_bonus_raw[256];
    mb_zfs_objset_t objset;
    uint8_t os_raw[MB_ZFS_OBJSET_SIZE];
    mb_zfs_zil_hdr_t zil_hdr;
    uint64_t root_obj;
    uint64_t next_obj_hint;
    uint8_t default_comp;
    uint8_t default_cksum;
    bool sa_loaded;
    uint64_t sa_layouts_obj;
    mb_zfs_dnode_t sa_layouts_dn;
    uint64_t sa_attrs[MB_ZFS_SA_COUNT];
    zfs_sa_layout_cache_t layout_cache[ZFS_MAX_SA_LAYOUTS];
    uint16_t file_sa_layout;
    uint16_t dir_sa_layout;
    uint16_t sym_sa_layout;
    bool has_sym_sa_layout;
    char snap_name[64];
} zfs_ds_ctx_t;

typedef struct {
    enum mb_zfs_zil_state state;
    uint64_t next_seq;
    uint64_t next_blk_seq;
    bool has_prealloc_blk;
    mb_zfs_blkptr_t active_bp;
    uint8_t *MB_NULLABLE blk_buf;
    size_t blk_size;
    bool dirty_recs;
} zfs_zil_ctx_t;

typedef struct zfs_mount zfs_mount_t;

typedef struct zfs_node {
    mb_refcount_t refs;
    zfs_mount_t *MB_NONNULL zm;
    zfs_ds_ctx_t *MB_NONNULL ds;
    enum zfs_node_kind kind;
    uint64_t objnum;
    uint64_t ino;
    mb_zfs_dnode_t dnode;
    mb_zfs_stat_t st;
    uint64_t parent_obj;
    uint64_t gen;
    mb_vm_object_t *MB_NULLABLE vm_obj;
    mb_vnode_t *MB_NULLABLE vp;

    /* Z2 RW dirty tracking */
    bool dirty;
    bool dirty_pin;
    bool data_dirty;
    bool unlinked;
    bool is_new;
    uint64_t synced_size;
    char symlink_target[256];
    size_t symlink_len;

    /* Dirty in-memory ZAP buffer for mutated directories */
    bool zap_dirty;
    bool zap_is_fat;
    size_t zap_bsz;
    uint8_t *MB_NULLABLE zap_blk0;
    uint32_t zap_nleaves;
    uint8_t *MB_NULLABLE zap_leaves[ZFS_MAX_FZAP_LEAVES];
} zfs_node_t;

struct zfs_mount {
    mb_refcount_t refs;
    mb_mount_t *MB_NONNULL mnt;
    zfs_spa_t *MB_NONNULL spa;
    zfs_ds_ctx_t main_ds;
    bool read_only;
    bool dirty;
    mb_sleeplock_t snap_lock;
    zfs_ds_ctx_t *MB_NULLABLE snaps[ZFS_MAX_SNAPS];
    uint32_t n_snaps;
    mb_spinlock_t vcache_lock;
    zfs_node_t *MB_NULLABLE vcache[ZFS_MAX_VNODES] MB_GUARDED_BY(vcache_lock);
    zfs_zil_ctx_t zil;
};

/* Global ZFS-Lite telemetry counters shared between zfs.c and zfs_txg.c. */
extern atomic_uint_least32_t g_zfs_active_mounts;
extern atomic_uint_least64_t g_zfs_cksum_errors;
extern atomic_uint_least64_t g_zfs_failovers;
extern atomic_uint_least32_t g_zfs_zil_mode;
extern atomic_uint_least64_t g_zfs_txg_commits;
extern atomic_uint_least64_t g_zfs_zil_commits;
extern atomic_uint_least64_t g_zfs_zil_replays;
extern atomic_uint_least64_t g_zfs_repaired_blocks;
extern atomic_uint_least64_t g_zfs_scrub_blocks;
extern atomic_uint_least64_t g_zfs_scrub_errors;
extern atomic_uint_least64_t g_zfs_trim_bytes;
extern atomic_uint_least64_t g_zfs_zbc_entries;
extern atomic_uint_least64_t g_zfs_zbc_evictions;

typedef struct {
    int64_t delta_ref;
    int64_t delta_comp;
    int64_t delta_uncomp;
    int64_t delta_unique;
    int64_t delta_dir_used;
    int64_t delta_dir_comp;
    int64_t delta_dir_uncomp;
} zfs_acct_delta_t;

/* Shared helpers in zfs.c used by zfs_txg.c & zfs_ctl.c */
mb_zfs_dnode_t *MB_NULLABLE zfs_alloc_dn(void);
void zfs_free_dn(mb_zfs_dnode_t *MB_NULLABLE dn);
void zfs_spa_release(zfs_spa_t *MB_NONNULL spa);
[[nodiscard]] mb_errno_t zfs_probe_provider(mb_geom_provider_t *MB_NONNULL pp,
                                            mb_zfs_label_info_t *MB_NONNULL out_info,
                                            mb_zfs_uberblock_t *MB_NONNULL out_ub,
                                            mb_sleepable_t *MB_NONNULL ctx) MB_REQUIRES(ctx);
void zfs_spa_add_leaf(zfs_spa_t *MB_NONNULL spa, mb_geom_provider_t *MB_NONNULL pp,
                      const mb_zfs_label_info_t *MB_NONNULL info,
                      const mb_zfs_uberblock_t *MB_NONNULL ub);
[[nodiscard]] mb_errno_t zfs_spa_init_mos(zfs_spa_t *MB_NONNULL spa, mb_sleepable_t *MB_NONNULL ctx)
    MB_REQUIRES(ctx);
[[nodiscard]] mb_errno_t zfs_resolve_dataset_obj(zfs_spa_t *MB_NONNULL spa,
                                                 const char *MB_NONNULL ds_subpath,
                                                 uint64_t *MB_NONNULL out_obj,
                                                 mb_sleepable_t *MB_NONNULL ctx) MB_REQUIRES(ctx);
bool zfs_has_active_mount_for_spa(const zfs_spa_t *MB_NONNULL spa);
bool zfs_has_active_mount_for_ds(const zfs_spa_t *MB_NONNULL spa, uint64_t ds_objnum);
void zfs_sync_active_mounts_for_spa(zfs_spa_t *MB_NONNULL spa, mb_sleepable_t *MB_NONNULL ctx)
    MB_REQUIRES(ctx);
uint64_t zfs_active_vnode_count(void);
uint64_t zfs_active_pagecache_bytes(void);
[[nodiscard]] mb_errno_t zfs_read_phys_aligned(mb_geom_provider_t *MB_NONNULL pp, uint64_t byte_off,
                                               void *MB_NONNULL dst, size_t len,
                                               mb_sleepable_t *MB_NONNULL ctx) MB_REQUIRES(ctx);
[[nodiscard]] mb_errno_t zfs_write_phys_aligned(mb_geom_provider_t *MB_NONNULL pp,
                                                uint64_t byte_off, const void *MB_NONNULL src,
                                                size_t len, mb_sleepable_t *MB_NONNULL ctx)
    MB_REQUIRES(ctx);
[[nodiscard]] mb_errno_t zfs_zio_read(zfs_spa_t *MB_NONNULL spa,
                                      const mb_zfs_blkptr_t *MB_NONNULL bp, void *MB_NONNULL dst,
                                      size_t dst_cap, mb_sleepable_t *MB_NONNULL ctx)
    MB_REQUIRES(ctx);
[[nodiscard]] mb_errno_t zfs_dnode_read_block(zfs_spa_t *MB_NONNULL spa,
                                              const mb_zfs_dnode_t *MB_NONNULL dn, uint64_t blkid,
                                              void *MB_NONNULL dst, size_t bsz,
                                              mb_sleepable_t *MB_NONNULL ctx) MB_REQUIRES(ctx);
[[nodiscard]] mb_errno_t zfs_objset_get_dnode(zfs_spa_t *MB_NONNULL spa,
                                              const mb_zfs_objset_t *MB_NONNULL os, uint64_t objnum,
                                              mb_zfs_dnode_t *MB_NONNULL out,
                                              mb_sleepable_t *MB_NONNULL ctx) MB_REQUIRES(ctx);
[[nodiscard]] mb_errno_t zfs_zap_lookup(zfs_spa_t *MB_NONNULL spa,
                                        const mb_zfs_dnode_t *MB_NONNULL dn,
                                        const char *MB_NONNULL name, uint64_t int_size,
                                        uint64_t num_ints, void *MB_NONNULL out_val,
                                        size_t *MB_NULLABLE out_count,
                                        mb_sleepable_t *MB_NONNULL ctx) MB_REQUIRES(ctx);
[[nodiscard]] mb_errno_t zfs_zap_iter_at(zfs_spa_t *MB_NONNULL spa,
                                         const mb_zfs_dnode_t *MB_NONNULL dn, uint64_t index,
                                         char *MB_NONNULL out_name, size_t name_cap,
                                         uint64_t *MB_NONNULL out_val, bool *MB_NONNULL out_eof,
                                         mb_sleepable_t *MB_NONNULL ctx) MB_REQUIRES(ctx);
[[nodiscard]] mb_errno_t zfs_ds_load_sa(zfs_ds_ctx_t *MB_NONNULL ds, mb_sleepable_t *MB_NONNULL ctx)
    MB_REQUIRES(ctx);
[[nodiscard]] mb_errno_t zfs_ds_get_sa_layout(zfs_ds_ctx_t *MB_NONNULL ds, uint16_t layout_num,
                                              const zfs_sa_layout_cache_t *MB_NULLABLE *MB_NONNULL out,
                                              mb_sleepable_t *MB_NONNULL ctx) MB_REQUIRES(ctx);
[[nodiscard]] mb_errno_t zfs_ds_open_by_objnum(zfs_spa_t *MB_NONNULL spa, uint64_t ds_objnum,
                                               zfs_ds_ctx_t *MB_NONNULL out_ds,
                                               mb_sleepable_t *MB_NONNULL ctx) MB_REQUIRES(ctx);
[[nodiscard]] mb_errno_t zfs_vget(zfs_mount_t *MB_NONNULL zm, zfs_ds_ctx_t *MB_NONNULL ds,
                                  enum zfs_node_kind kind, uint64_t objnum,
                                  mb_vnode_t *MB_NULLABLE *MB_NONNULL out_vp,
                                  mb_sleepable_t *MB_NONNULL ctx) MB_REQUIRES(ctx);

/* ZBC metadata cache + L3 shrinker (zfs_txg.c) */
void zfs_zbc_init(void);
bool zfs_zbc_lookup(uint64_t pool_guid, uint32_t vdev, uint64_t off, size_t len,
                    void *MB_NONNULL dst);
void zfs_zbc_insert(uint64_t pool_guid, uint32_t vdev, uint64_t off, const void *MB_NONNULL src,
                    size_t len);
void zfs_zbc_invalidate_pool(uint64_t pool_guid);
uint64_t zfs_zbc_bytes_used(void);

/* Shared TXG/CoW/MOS primitives exported to zfs_ctl.c */
[[nodiscard]] mb_errno_t zfs_alloc_extent(zfs_spa_t *MB_NONNULL spa, uint64_t len,
                                          uint32_t *MB_NONNULL out_vdev,
                                          uint64_t *MB_NONNULL out_off,
                                          uint32_t *MB_NONNULL out_asize);
[[nodiscard]] mb_errno_t zfs_write_top_vdev(zfs_spa_t *MB_NONNULL spa, uint32_t vdev_id,
                                            uint64_t dva_off, const void *MB_NONNULL src,
                                            size_t len, mb_sleepable_t *MB_NONNULL ctx)
    MB_REQUIRES(ctx);
[[nodiscard]] mb_errno_t zfs_flush_all_leaves(zfs_spa_t *MB_NONNULL spa,
                                              mb_sleepable_t *MB_NONNULL ctx) MB_REQUIRES(ctx);
[[nodiscard]] mb_errno_t zfs_zio_write_cow(zfs_spa_t *MB_NONNULL spa,
                                           const void *MB_NONNULL logical_buf, uint32_t lsize,
                                           uint8_t obj_type, uint8_t level, uint8_t comp_alg,
                                           uint8_t cksum_alg, uint64_t txg, uint64_t fill,
                                           bool use_prealloc, uint32_t pre_vdev, uint64_t pre_off,
                                           uint32_t pre_asize, mb_zfs_blkptr_t *MB_NONNULL out_bp,
                                           mb_sleepable_t *MB_NONNULL ctx) MB_REQUIRES(ctx);
[[nodiscard]] mb_errno_t zfs_dnode_set_bp(zfs_spa_t *MB_NONNULL spa, mb_zfs_dnode_t *MB_NONNULL dn,
                                          uint64_t blkid, const mb_zfs_blkptr_t *MB_NONNULL new_bp,
                                          uint64_t txg, uint64_t prev_snap_txg,
                                          zfs_acct_delta_t *MB_NULLABLE acct,
                                          mb_sleepable_t *MB_NONNULL ctx) MB_REQUIRES(ctx);
[[nodiscard]] mb_errno_t zfs_objset_write_dnode(zfs_spa_t *MB_NONNULL spa,
                                                mb_zfs_objset_t *MB_NONNULL os, uint64_t objnum,
                                                const mb_zfs_dnode_t *MB_NONNULL dn, uint64_t txg,
                                                uint64_t prev_snap_txg,
                                                zfs_acct_delta_t *MB_NULLABLE acct,
                                                mb_sleepable_t *MB_NONNULL ctx) MB_REQUIRES(ctx);
[[nodiscard]] mb_errno_t zfs_alloc_mos_obj(zfs_spa_t *MB_NONNULL spa, uint64_t *MB_NONNULL out_obj,
                                           mb_sleepable_t *MB_NONNULL ctx) MB_REQUIRES(ctx);
void zfs_queue_mos_dirty(zfs_spa_t *MB_NONNULL spa, uint64_t objnum,
                         const mb_zfs_dnode_t *MB_NONNULL dn);
void zfs_record_free_bp(zfs_spa_t *MB_NONNULL spa, const mb_zfs_blkptr_t *MB_NONNULL bp,
                        uint64_t txg);
[[nodiscard]] mb_errno_t zfs_adjust_dsl_dir_acct(zfs_spa_t *MB_NONNULL spa, uint64_t dir_obj,
                                                 int64_t d_used, int64_t d_comp, int64_t d_uncomp,
                                                 uint32_t brk_idx, uint64_t txg,
                                                 mb_sleepable_t *MB_NONNULL ctx) MB_REQUIRES(ctx);
[[nodiscard]] mb_errno_t zfs_spa_commit_mos_and_ub(zfs_spa_t *MB_NONNULL spa, uint64_t txg,
                                                   mb_sleepable_t *MB_NONNULL ctx) MB_REQUIRES(ctx);
[[nodiscard]] mb_errno_t zfs_ensure_empty_bpobj(zfs_spa_t *MB_NONNULL spa,
                                                uint64_t *MB_NONNULL out_obj,
                                                mb_sleepable_t *MB_NONNULL ctx) MB_REQUIRES(ctx);
[[nodiscard]] mb_errno_t zfs_create_deadlist_obj(zfs_spa_t *MB_NONNULL spa, uint64_t objnum,
                                                 uint64_t bpobj_val, bool add_txg1, uint64_t txg,
                                                 mb_sleepable_t *MB_NONNULL ctx) MB_REQUIRES(ctx);
[[nodiscard]] mb_errno_t zfs_create_empty_mzap_obj(zfs_spa_t *MB_NONNULL spa, uint64_t objnum,
                                                   uint8_t dmu_ot, uint8_t bonustype,
                                                   uint16_t bonuslen, uint64_t txg,
                                                   mb_sleepable_t *MB_NONNULL ctx) MB_REQUIRES(ctx);
[[nodiscard]] mb_errno_t zfs_scrub_spa(zfs_spa_t *MB_NONNULL spa, mb_sleepable_t *MB_NONNULL ctx)
    MB_REQUIRES(ctx);
[[nodiscard]] mb_errno_t zfs_trim_spa(zfs_spa_t *MB_NONNULL spa, mb_sleepable_t *MB_NONNULL ctx)
    MB_REQUIRES(ctx);

/* Pool registry helpers (zfs_ctl.c) */
zfs_spa_t *MB_NULLABLE zfs_pool_registry_find_by_name(const char *MB_NONNULL name);
zfs_spa_t *MB_NULLABLE zfs_pool_registry_find_by_guid(uint64_t pool_guid);
void zfs_pool_registry_register(zfs_spa_t *MB_NONNULL spa);
bool zfs_pool_registry_has_any(void);

/* TXG, Metaslab, CoW Writer, Snapshot/Clone, Scrub, TRIM & ZIL (zfs_txg.c) */
void zfs_spa_free_rw(zfs_spa_t *MB_NONNULL spa);
[[nodiscard]] mb_errno_t zfs_spa_init_rw(zfs_spa_t *MB_NONNULL spa, mb_sleepable_t *MB_NONNULL ctx)
    MB_REQUIRES(ctx);
void zfs_txg_enter(zfs_spa_t *MB_NONNULL spa);
void zfs_txg_leave(zfs_spa_t *MB_NONNULL spa);
[[nodiscard]] mb_errno_t zfs_txg_sync(zfs_mount_t *MB_NONNULL zm, mb_sleepable_t *MB_NONNULL ctx)
    MB_REQUIRES(ctx);
[[nodiscard]] mb_errno_t zfs_node_load_zap_dirty(zfs_node_t *MB_NONNULL zn,
                                                 mb_sleepable_t *MB_NONNULL ctx) MB_REQUIRES(ctx);
[[nodiscard]] mb_errno_t zfs_dir_zap_set(zfs_node_t *MB_NONNULL dir_zn, const char *MB_NONNULL name,
                                         uint64_t val, mb_sleepable_t *MB_NONNULL ctx)
    MB_REQUIRES(ctx);
[[nodiscard]] mb_errno_t zfs_dir_zap_remove(zfs_node_t *MB_NONNULL dir_zn,
                                            const char *MB_NONNULL name,
                                            mb_sleepable_t *MB_NONNULL ctx) MB_REQUIRES(ctx);
[[nodiscard]] mb_errno_t zfs_dir_zap_lookup_mem(const zfs_node_t *MB_NONNULL dir_zn,
                                                const char *MB_NONNULL name,
                                                uint64_t *MB_NONNULL out_val);
[[nodiscard]] mb_errno_t zfs_dir_zap_iter_mem(const zfs_node_t *MB_NONNULL dir_zn, uint64_t index,
                                              char *MB_NONNULL out_name, size_t name_cap,
                                              uint64_t *MB_NONNULL out_val,
                                              bool *MB_NONNULL out_eof);
[[nodiscard]] mb_errno_t zfs_alloc_zpl_obj(zfs_mount_t *MB_NONNULL zm,
                                           uint64_t *MB_NONNULL out_obj,
                                           mb_sleepable_t *MB_NONNULL ctx) MB_REQUIRES(ctx);
[[nodiscard]] mb_errno_t zfs_snapshot_create(zfs_mount_t *MB_NONNULL zm,
                                             const char *MB_NONNULL snap_name,
                                             mb_sleepable_t *MB_NONNULL ctx) MB_REQUIRES(ctx);
[[nodiscard]] mb_errno_t zfs_clone_create(zfs_mount_t *MB_NONNULL zm,
                                          const char *MB_NONNULL snap_name,
                                          const char *MB_NONNULL clone_name,
                                          mb_sleepable_t *MB_NONNULL ctx) MB_REQUIRES(ctx);
[[nodiscard]] mb_errno_t zfs_scrub_pool(zfs_mount_t *MB_NONNULL zm, mb_sleepable_t *MB_NONNULL ctx)
    MB_REQUIRES(ctx);
[[nodiscard]] mb_errno_t zfs_trim_pool(zfs_mount_t *MB_NONNULL zm, mb_sleepable_t *MB_NONNULL ctx)
    MB_REQUIRES(ctx);
[[nodiscard]] mb_errno_t zfs_zil_log_and_commit(zfs_mount_t *MB_NONNULL zm, uint64_t txtype,
                                                mb_span_t payload, mb_sleepable_t *MB_NONNULL ctx)
    MB_REQUIRES(ctx);
[[nodiscard]] mb_errno_t zfs_zil_replay(zfs_mount_t *MB_NONNULL zm, mb_sleepable_t *MB_NONNULL ctx)
    MB_REQUIRES(ctx);
void zfs_zil_destroy(zfs_mount_t *MB_NONNULL zm);
void zfs_sync_active_mounts_for_ds(zfs_spa_t *MB_NONNULL spa, uint64_t ds_obj,
                                   mb_sleepable_t *MB_NONNULL ctx) MB_REQUIRES(ctx);
void zfs_reload_active_mounts_for_ds(zfs_spa_t *MB_NONNULL spa, uint64_t ds_obj,
                                     bool invalidate_vnodes, mb_sleepable_t *MB_NONNULL ctx)
    MB_REQUIRES(ctx);

#endif /* MB_SERVICES_FS_ZFS_PRIV_H */
