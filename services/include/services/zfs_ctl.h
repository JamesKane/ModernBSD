/* SPDX-License-Identifier: BSD-2-Clause */
/* Copyright (c) 2026, James R Kane */
/*
 * Layer 5 Typed Native ZFS-Lite Control Plane API (Track Z3,
 * docs/lld/zfs-control.md). Pure C23 typed structs — zero zfs_cmd_t, zero XDR,
 * zero Native nvlist wire structures, zero raw-boundary lines.
 */

#ifndef MB_SERVICES_ZFS_CTL_H
#define MB_SERVICES_ZFS_CTL_H

#include <core/exec.h>
#include <core/lease.h>
#include <mb/types.h>
#include <services/vfs.h>

constexpr size_t MB_ZFS_CTL_MAX_POOLS = 8U;
constexpr size_t MB_ZFS_CTL_MAX_TOPS = 8U;
constexpr size_t MB_ZFS_CTL_MAX_LEAVES = 4U;
constexpr size_t MB_ZFS_CTL_MAX_PROPS = 16U;
constexpr size_t MB_ZFS_CTL_MAX_SNAP_BATCH = 32U;
constexpr size_t MB_ZFS_CTL_MAX_CLONES = 16U;
constexpr size_t MB_ZFS_CTL_NAME_MAX = 256U;

/* Typed property value (used for both pool and dataset get/set). */
enum mb_zfs_prop_kind : uint8_t {
    MB_ZFS_PROP_U64 = 0,
    MB_ZFS_PROP_STR = 1,
};

typedef struct {
    char key[64];
    enum mb_zfs_prop_kind kind;
    uint64_t u64_val;
    char str_val[256];
    char source[128];
} mb_zfs_prop_kv_t;

/* Pool creation top-level vdev specification. */
typedef struct {
    uint32_t kind; /* 1=disk, 2=mirror */
    uint32_t n_leaves;
    char leaf_paths[MB_ZFS_CTL_MAX_LEAVES][64];
    uint64_t ashift; /* 0 = auto (12 for 4KiB) */
} mb_zfs_create_top_t;

typedef struct {
    char pool_name[64];
    uint32_t n_tops;
    mb_zfs_create_top_t tops[MB_ZFS_CTL_MAX_TOPS];
    char root_mountpoint[128];
    char altroot[128];
    char comment[128];
    uint64_t ashift_override;
    bool autotrim;
} mb_zfs_pool_create_req_t;

/* Leaf & top-level vdev status snapshot for zpool list / status / iostat. */
typedef struct {
    uint64_t guid;
    uint64_t vdev_zap_leaf;
    uint64_t dtl_obj;
    uint64_t psize;
    uint64_t state; /* FreeBSD VDEV_STATE: 2=OFFLINE, 3=REMOVED, 5=FAULTED, 6=DEGRADED, 7=HEALTHY */
    uint64_t read_errors;
    uint64_t write_errors;
    uint64_t cksum_errors;
    uint64_t read_ops;
    uint64_t write_ops;
    uint64_t read_bytes;
    uint64_t write_bytes;
    char path[64];
} mb_zfs_leaf_info_t;

typedef struct {
    uint64_t top_id;
    uint64_t top_guid;
    uint64_t ashift;
    uint64_t asize;
    uint64_t allocated;
    uint64_t metaslab_array;
    uint64_t metaslab_shift;
    uint64_t vdev_zap_top;
    uint64_t state;
    uint32_t kind; /* 1=disk, 2=mirror */
    uint32_t n_leaves;
    mb_zfs_leaf_info_t leaves[MB_ZFS_CTL_MAX_LEAVES];
} mb_zfs_top_info_t;

/* Full pool status + properties snapshot (backs POOL_CONFIGS, POOL_STATS, POOL_GET_PROPS). */
typedef struct {
    char name[64];
    uint64_t pool_guid;
    uint64_t load_guid;
    uint64_t version;
    uint64_t pool_state; /* 0=ACTIVE, 1=EXPORTED */
    uint64_t health;     /* 7=ONLINE, 6=DEGRADED, 5=FAULTED */
    uint64_t txg;
    uint64_t vdev_zap_root;
    uint64_t total_size;
    uint64_t allocated;
    uint64_t free_space;
    uint64_t error_count;
    uint64_t last_scrubbed_txg;
    uint64_t scan_state; /* 0=none, 1=scanning, 2=finished */
    uint64_t scan_examined;
    uint64_t scan_errors;
    bool read_only;
    bool autotrim;
    bool has_log_spacemap;
    bool has_spacemap_v2;
    bool has_spacemap_hist;
    bool has_hole_birth;
    bool has_lz4;
    char bootfs[128];
    char comment[128];
    char altroot[128];
    uint32_t n_tops;
    mb_zfs_top_info_t tops[MB_ZFS_CTL_MAX_TOPS];
} mb_zfs_pool_info_t;

/* Full dataset/snapshot stats + properties (backs OBJSET_STATS, DATASET_LIST_NEXT, SNAPSHOT_LIST_NEXT). */
typedef struct {
    char name[MB_ZFS_CTL_NAME_MAX];
    uint64_t ds_objnum;
    uint64_t dir_objnum;
    uint64_t creation_time;
    uint64_t creation_txg;
    uint64_t guid;
    uint32_t objset_type; /* 2 = DMU_OST_ZFS */
    bool is_snapshot;
    bool inconsistent;
    uint64_t used;
    uint64_t available;
    uint64_t referenced;
    uint64_t logicalused;
    uint64_t logicalreferenced;
    uint64_t usedbysnapshots;
    uint64_t usedbydataset;
    uint64_t usedbychildren;
    uint64_t written;
    uint64_t compressratio; /* 100 = 1.00x */
    uint64_t quota;
    uint64_t reservation;
    uint64_t recordsize;
    uint64_t compression; /* OpenZFS comp enum: 2=off, 15=lz4, 16=zstd */
    uint64_t canmount;    /* 0=off, 1=on, 2=noauto */
    uint64_t readonly_prop;
    uint64_t atime;
    bool has_local_mountpoint;
    char mountpoint[256];
    char mountpoint_source[128];
    char compression_source[128];
    char canmount_source[128];
    char readonly_source[128];
    char atime_source[128];
    char origin[MB_ZFS_CTL_NAME_MAX];
    char prevsnap[MB_ZFS_CTL_NAME_MAX];
    uint32_t n_clones;
    char clones[MB_ZFS_CTL_MAX_CLONES][128];
} mb_zfs_ds_info_t;

/* Projected ARC-compatible telemetry (backed by ZBC + L3 page cache). */
typedef struct {
    uint64_t size;
    uint64_t anon_size;
    uint64_t bonus_size;
    uint64_t compressed_size;
    uint64_t dbuf_size;
    uint64_t dnode_size;
    uint64_t hdr_size;
    uint64_t l2_hdr_size;
    uint64_t mfu_size;
    uint64_t mru_size;
    uint64_t uncompressed_size;
} mb_zfs_arcstats_t;

/* ---------------- L5 Control Plane Functions ---------------- */

/* Downward registration hook for L6 /dev/zfs cdev ops (called by contract/zfs). */
void mb_zfs_set_cdev_ops(const mb_cdev_ops_t *MB_NULLABLE ops);

/* Native zfs.ko module lifecycle (called by modules/zfs/zfs.c via ksymtab). */
[[nodiscard]] mb_errno_t mb_zfs_module_load(mb_lease_t *MB_NONNULL lease);
[[nodiscard]] mb_errno_t mb_zfs_module_quiesce(bool force);
void mb_zfs_module_unload(void);
/* Built-in fallback if booting root-on-ZFS without preloaded zfs.ko. */
void mb_zfs_ensure_dev_registered(void);

/* Pool lifecycle & topology operations. */
[[nodiscard]] mb_errno_t mb_zfs_pool_create(const mb_zfs_pool_create_req_t *MB_NONNULL req,
                                            mb_sleepable_t *MB_NONNULL ctx) MB_REQUIRES(ctx);
[[nodiscard]] mb_errno_t mb_zfs_pool_destroy(const char *MB_NONNULL pool_name,
                                             mb_sleepable_t *MB_NONNULL ctx) MB_REQUIRES(ctx);
[[nodiscard]] mb_errno_t mb_zfs_pool_tryimport(const char *MB_NULLABLE want_name,
                                               uint64_t want_guid,
                                               const char *MB_NONNULL const *MB_NULLABLE dev_paths,
                                               uint32_t n_devs,
                                               mb_zfs_pool_info_t *MB_NONNULL out_info,
                                               mb_sleepable_t *MB_NONNULL ctx) MB_REQUIRES(ctx);
[[nodiscard]] mb_errno_t mb_zfs_pool_import(const char *MB_NONNULL pool_name, uint64_t pool_guid,
                                            const char *MB_NONNULL const *MB_NULLABLE dev_paths,
                                            uint32_t n_devs, const char *MB_NULLABLE altroot,
                                            bool read_only,
                                            mb_zfs_pool_info_t *MB_NULLABLE out_info,
                                            mb_sleepable_t *MB_NONNULL ctx) MB_REQUIRES(ctx);
[[nodiscard]] mb_errno_t mb_zfs_pool_export(const char *MB_NONNULL pool_name, bool force,
                                            mb_sleepable_t *MB_NONNULL ctx) MB_REQUIRES(ctx);
[[nodiscard]] mb_errno_t mb_zfs_pool_list(mb_zfs_pool_info_t *MB_NONNULL out_pools,
                                          size_t max_pools, size_t *MB_NONNULL out_count,
                                          uint64_t *MB_NONNULL out_gen,
                                          mb_sleepable_t *MB_NONNULL ctx) MB_REQUIRES(ctx);
[[nodiscard]] mb_errno_t mb_zfs_pool_get_info(const char *MB_NONNULL pool_name,
                                              mb_zfs_pool_info_t *MB_NONNULL out_info,
                                              mb_sleepable_t *MB_NONNULL ctx) MB_REQUIRES(ctx);
[[nodiscard]] mb_errno_t mb_zfs_pool_set_props(const char *MB_NONNULL pool_name,
                                               const mb_zfs_prop_kv_t *MB_NONNULL props,
                                               size_t n_props, mb_sleepable_t *MB_NONNULL ctx)
    MB_REQUIRES(ctx);
[[nodiscard]] mb_errno_t mb_zfs_pool_scrub(const char *MB_NONNULL pool_name, uint64_t scan_type,
                                           mb_sleepable_t *MB_NONNULL ctx) MB_REQUIRES(ctx);
[[nodiscard]] mb_errno_t mb_zfs_pool_trim(const char *MB_NONNULL pool_name,
                                          mb_sleepable_t *MB_NONNULL ctx) MB_REQUIRES(ctx);
[[nodiscard]] mb_errno_t mb_zfs_pool_vdev_attach(const char *MB_NONNULL pool_name,
                                                 uint64_t target_guid,
                                                 const char *MB_NONNULL new_dev_path,
                                                 mb_sleepable_t *MB_NONNULL ctx) MB_REQUIRES(ctx);
[[nodiscard]] mb_errno_t mb_zfs_pool_vdev_detach(const char *MB_NONNULL pool_name,
                                                 uint64_t target_guid,
                                                 mb_sleepable_t *MB_NONNULL ctx) MB_REQUIRES(ctx);
[[nodiscard]] mb_errno_t mb_zfs_pool_vdev_setstate(const char *MB_NONNULL pool_name,
                                                   uint64_t target_guid, uint64_t new_state,
                                                   uint64_t *MB_NONNULL out_state,
                                                   mb_sleepable_t *MB_NONNULL ctx) MB_REQUIRES(ctx);
void mb_zfs_pool_log_history(const char *MB_NONNULL msg);
size_t mb_zfs_pool_get_history_entry(size_t index, char *MB_NONNULL out_msg, size_t cap,
                                     uint64_t *MB_NONNULL out_time);

/* Dataset, snapshot, clone & BE operations. */
[[nodiscard]] mb_errno_t mb_zfs_ds_stat(const char *MB_NONNULL full_name,
                                        mb_zfs_ds_info_t *MB_NONNULL out_info,
                                        mb_sleepable_t *MB_NONNULL ctx) MB_REQUIRES(ctx);
[[nodiscard]] mb_errno_t mb_zfs_ds_list_next(const char *MB_NONNULL parent_name,
                                             uint64_t *MB_NONNULL inout_cookie,
                                             mb_zfs_ds_info_t *MB_NONNULL out_info,
                                             mb_sleepable_t *MB_NONNULL ctx) MB_REQUIRES(ctx);
[[nodiscard]] mb_errno_t mb_zfs_snap_list_next(const char *MB_NONNULL ds_name,
                                               uint64_t min_txg,
                                               uint64_t *MB_NONNULL inout_cookie,
                                               mb_zfs_ds_info_t *MB_NONNULL out_info,
                                               mb_sleepable_t *MB_NONNULL ctx) MB_REQUIRES(ctx);
[[nodiscard]] mb_errno_t mb_zfs_ds_create(const char *MB_NONNULL full_name,
                                          const mb_zfs_prop_kv_t *MB_NULLABLE props,
                                          size_t n_props, mb_sleepable_t *MB_NONNULL ctx)
    MB_REQUIRES(ctx);
[[nodiscard]] mb_errno_t mb_zfs_ds_destroy(const char *MB_NONNULL full_name,
                                           mb_sleepable_t *MB_NONNULL ctx) MB_REQUIRES(ctx);
[[nodiscard]] mb_errno_t mb_zfs_ds_rename(const char *MB_NONNULL old_name,
                                          const char *MB_NONNULL new_name,
                                          mb_sleepable_t *MB_NONNULL ctx) MB_REQUIRES(ctx);
[[nodiscard]] mb_errno_t mb_zfs_ds_set_props(const char *MB_NONNULL full_name,
                                             const mb_zfs_prop_kv_t *MB_NONNULL props,
                                             size_t n_props, mb_sleepable_t *MB_NONNULL ctx)
    MB_REQUIRES(ctx);
[[nodiscard]] mb_errno_t mb_zfs_ds_snapshot(const char *MB_NONNULL const *MB_NONNULL snap_names,
                                            size_t n_snaps, mb_sleepable_t *MB_NONNULL ctx)
    MB_REQUIRES(ctx);
[[nodiscard]] mb_errno_t mb_zfs_ds_destroy_snaps(
    const char *MB_NONNULL const *MB_NONNULL snap_names, size_t n_snaps,
    mb_sleepable_t *MB_NONNULL ctx) MB_REQUIRES(ctx);
[[nodiscard]] mb_errno_t mb_zfs_ds_clone(const char *MB_NONNULL clone_name,
                                         const char *MB_NONNULL origin_snap,
                                         const mb_zfs_prop_kv_t *MB_NULLABLE props, size_t n_props,
                                         mb_sleepable_t *MB_NONNULL ctx) MB_REQUIRES(ctx);
[[nodiscard]] mb_errno_t mb_zfs_ds_promote(const char *MB_NONNULL clone_name,
                                           mb_sleepable_t *MB_NONNULL ctx) MB_REQUIRES(ctx);
[[nodiscard]] mb_errno_t mb_zfs_ds_rollback(const char *MB_NONNULL ds_name,
                                            const char *MB_NULLABLE target_snap,
                                            char *MB_NONNULL out_target, size_t out_cap,
                                            mb_sleepable_t *MB_NONNULL ctx) MB_REQUIRES(ctx);

/* Telemetry & sysctl tunables. */
void mb_zfs_arcstats_snapshot(mb_zfs_arcstats_t *MB_NONNULL out);
uint32_t mb_zfs_txg_timeout_get(void);
void mb_zfs_txg_timeout_set(uint32_t secs);
uint64_t mb_zfs_dirty_data_max_get(void);
void mb_zfs_dirty_data_max_set(uint64_t bytes);
bool mb_zfs_trim_enabled_get(void);
void mb_zfs_trim_enabled_set(bool en);

#endif /* MB_SERVICES_ZFS_CTL_H */
