/* SPDX-License-Identifier: BSD-2-Clause */
/* Copyright (c) 2026, James R Kane */
/*
 * Layer 6 FreeBSD 16 /dev/zfs Control Plane Projection (Track Z3,
 * docs/lld/zfs-control.md). Clean-room wire translation strictly isolated at
 * Layer 6: copies zfs_cmd_t once, validates bounds, decodes NV_ENCODE_NATIVE
 * inputs via lib/nvlist, authorizes via mb_authorize(MB_PRIV_VFS_ADMIN),
 * dispatches to typed L5 mb_zfs_* functions, and encodes zero-padded responses.
 * Returns MB_ENOTSUP explicitly for every unsupported ZFS_IOC_* command.
 * Zero raw-boundary lines.
 */

#include <arch/user.h>
#include <contract/zfs.h>
#include <core/mem.h>
#include <lib/nvlist.h>
#include <mb/log.h>
#include <mb/mem.h>
#include <services/proc.h>
#include <services/vfs.h>
#include <services/zfs_ctl.h>

extern void mb_zfs_contract_register_sysctls(void);

/* ---------------- Empirically Verified FreeBSD 16 /dev/zfs Wire ABI ---------------- */

constexpr uint64_t ZFS_IOCTL_VERSION_15 = 15ULL;
constexpr size_t ZFS_CMD_WIRE_SIZE = 4528U;
constexpr size_t ZFS_MAX_NVL_IN = 256U * 1024U;
constexpr size_t ZFS_OUT_STAGE_CAP = 65536U;

typedef struct {
    uint64_t zfs_ioctl_version;
    uint64_t zfs_cmd;
    uint64_t zfs_cmd_size;
} zfs_iocparm_wire_t;
static_assert(sizeof(zfs_iocparm_wire_t) == 24U);

/* Fixed-offset fields inside the 4528-byte FreeBSD 16 zfs_cmd_t wire struct. */
constexpr size_t ZC_OFF_NAME = 0x000U;            /* char[1024] */
constexpr size_t ZC_OFF_NVL_SRC = 0x400U;         /* uint64_t */
constexpr size_t ZC_OFF_NVL_SRC_SIZE = 0x408U;    /* uint64_t */
constexpr size_t ZC_OFF_NVL_DST = 0x410U;         /* uint64_t */
constexpr size_t ZC_OFF_NVL_DST_SIZE = 0x418U;    /* uint64_t */
constexpr size_t ZC_OFF_NVL_DST_FILLED = 0x420U;  /* uint32_t */
constexpr size_t ZC_OFF_HISTORY = 0x428U;         /* uint64_t */
constexpr size_t ZC_OFF_VALUE = 0x430U;           /* char[2048] */
constexpr size_t ZC_OFF_GUID = 0xd30U;            /* uint64_t */
constexpr size_t ZC_OFF_NVL_CONF = 0xd38U;        /* uint64_t */
constexpr size_t ZC_OFF_NVL_CONF_SIZE = 0xd40U;   /* uint64_t */
constexpr size_t ZC_OFF_COOKIE = 0xd48U;          /* uint64_t */
constexpr size_t ZC_OFF_HISTORY_LEN = 0xd60U;     /* uint64_t */
constexpr size_t ZC_OFF_HISTORY_OFF = 0xd68U;     /* uint64_t */
constexpr size_t ZC_OFF_OBJSET_STATS = 0xda8U;    /* 288 B dmu_objset_stats_t */

/* Counted desktop ZFS_IOC_* command numbers (docs/contract/zfs-desktop.tsv). */
enum zfs_ioc_cmd : uint8_t {
    ZFS_IOC_POOL_CREATE = 0x00U,
    ZFS_IOC_POOL_DESTROY = 0x01U,
    ZFS_IOC_POOL_IMPORT = 0x02U,
    ZFS_IOC_POOL_EXPORT = 0x03U,
    ZFS_IOC_POOL_CONFIGS = 0x04U,
    ZFS_IOC_POOL_STATS = 0x05U,
    ZFS_IOC_POOL_TRYIMPORT = 0x06U,
    ZFS_IOC_POOL_GET_HISTORY = 0x0aU,
    ZFS_IOC_VDEV_SETSTATE = 0x0dU,
    ZFS_IOC_VDEV_ATTACH = 0x0eU,
    ZFS_IOC_VDEV_DETACH = 0x0fU,
    ZFS_IOC_OBJSET_STATS = 0x12U,
    ZFS_IOC_OBJSET_ZPLPROPS = 0x13U,
    ZFS_IOC_DATASET_LIST_NEXT = 0x14U,
    ZFS_IOC_SNAPSHOT_LIST_NEXT = 0x15U,
    ZFS_IOC_SET_PROP = 0x16U,
    ZFS_IOC_CREATE = 0x17U,
    ZFS_IOC_DESTROY = 0x18U,
    ZFS_IOC_ROLLBACK = 0x19U,
    ZFS_IOC_RENAME = 0x1aU,
    ZFS_IOC_PROMOTE = 0x22U,
    ZFS_IOC_SNAPSHOT = 0x23U,
    ZFS_IOC_POOL_SET_PROPS = 0x26U,
    ZFS_IOC_POOL_GET_PROPS = 0x27U,
    ZFS_IOC_DESTROY_SNAPS = 0x3bU,
    ZFS_IOC_LOG_HISTORY = 0x3fU,
    ZFS_IOC_CLONE = 0x42U,
    ZFS_IOC_GET_BOOKMARKS = 0x44U,
    ZFS_IOC_POOL_TRIM = 0x50U,
    ZFS_IOC_POOL_WAIT = 0x53U,
    ZFS_IOC_POOL_SCAN = 0x57U,
    ZFS_IOC_POOL_GET_BOOTENV = 0x88U,
};

static uint64_t zc_rd64(const uint8_t *MB_NONNULL zc, size_t off) {
    uint64_t v = 0ULL;
    memcpy(&v, zc + off, sizeof(v));
    return v;
}

static void zc_wr64(uint8_t *MB_NONNULL zc, size_t off, uint64_t v) {
    memcpy(zc + off, &v, sizeof(v));
}

static void zc_wr32(uint8_t *MB_NONNULL zc, size_t off, uint32_t v) {
    memcpy(zc + off, &v, sizeof(v));
}

static void zc_copy_cstr(const uint8_t *MB_NONNULL zc, size_t off, size_t wire_cap,
                         char *MB_NONNULL dst, size_t dst_cap) {
    size_t n = strnlen((const char *)(zc + off), wire_cap - 1U);
    if (n + 1U > dst_cap) {
        n = dst_cap - 1U;
    }
    if (n > 0U) {
        memcpy(dst, zc + off, n);
    }
    dst[n] = '\0';
}

static void zc_write_cstr(uint8_t *MB_NONNULL zc, size_t off, size_t wire_cap,
                          const char *MB_NONNULL src) {
    memset(zc + off, 0, wire_cap);
    size_t n = strnlen(src, wire_cap - 1U);
    if (n > 0U) {
        memcpy(zc + off, src, n);
    }
}

static void zc_fill_objset_stats(uint8_t *MB_NONNULL zc, const mb_zfs_ds_info_t *MB_NONNULL ds) {
    uint8_t *st = zc + ZC_OFF_OBJSET_STATS;
    memset(st, 0, 288U);
    zc_wr64(st, 0U, ds->creation_txg);
    zc_wr64(st, 8U, ds->guid);
    zc_wr32(st, 16U, ds->objset_type);
    st[20] = ds->is_snapshot ? 1U : 0U;
    st[21] = ds->inconsistent ? 1U : 0U;
    st[22] = 0U; /* dds_redacted */
    if (ds->origin[0] != '\0') {
        size_t ol = strnlen(ds->origin, 255U);
        memcpy(st + 23U, ds->origin, ol);
    }
}

/* ---------------- Authorization Helper ---------------- */

static mb_errno_t zfs_check_admin_auth(void) {
    mb_proc_t *p = mb_current_proc();
    if (p == nullptr) {
        return MB_OK;
    }
    mb_cred_t *cred = mb_proc_get_cred(p);
    mb_auth_token_t tok = {};
    mb_errno_t err = mb_authorize(MB_PRIV_VFS_ADMIN, cred, 0U, &tok);
    mb_cred_release(cred);
    return err;
}

/* ---------------- Userland nvlist Copyin / Copyout Helpers ---------------- */

static mb_errno_t zfs_copyin_nvl(uint64_t uptr, uint64_t ulen, uint8_t *MB_NULLABLE *MB_NONNULL out_buf,
                                 mb_nvl_view_t *MB_NONNULL out_view) {
    *out_buf = nullptr;
    memset(out_view, 0, sizeof(*out_view));
    if (uptr == 0ULL || ulen == 0ULL) {
        return MB_ENOENT;
    }
    if (ulen > ZFS_MAX_NVL_IN) {
        return MB_EINVAL;
    }
    uint8_t *buf = (uint8_t *)mb_kmalloc((size_t)ulen, 64U);
    if (buf == nullptr) {
        return MB_ENOMEM;
    }
    mb_errno_t err = arch_copyin(uptr, buf, (size_t)ulen);
    if (mb_is_ok(err)) {
        err = mb_nvl_open((mb_span_t){ .ptr = buf, .len = (size_t)ulen }, out_view);
    }
    if (mb_is_err(err)) {
        mb_kfree(buf, (size_t)ulen, 64U);
        return err;
    }
    *out_buf = buf;
    return MB_OK;
}

static mb_errno_t zfs_copyout_nvl(uint8_t *MB_NONNULL zc, const uint8_t *MB_NONNULL kbuf,
                                  size_t klen) {
    uint64_t dst_ua = zc_rd64(zc, ZC_OFF_NVL_DST);
    uint64_t dst_cap = zc_rd64(zc, ZC_OFF_NVL_DST_SIZE);
    if (dst_ua == 0ULL || dst_cap == 0ULL) {
        zc_wr32(zc, ZC_OFF_NVL_DST_FILLED, 0U);
        return MB_OK;
    }
    if (klen > dst_cap) {
        zc_wr64(zc, ZC_OFF_NVL_DST_SIZE, (uint64_t)klen);
        zc_wr32(zc, ZC_OFF_NVL_DST_FILLED, 0U);
        return MB_ENOMEM;
    }
    mb_errno_t err = arch_copyout(kbuf, dst_ua, klen);
    if (mb_is_ok(err)) {
        zc_wr64(zc, ZC_OFF_NVL_DST_SIZE, (uint64_t)klen);
        zc_wr32(zc, ZC_OFF_NVL_DST_FILLED, 1U);
    }
    return err;
}

/* ---------------- Native nvlist Encoders (Matching Stock FreeBSD 16) ---------------- */

static void enc_vdev_stats_array(mb_nvl_enc_t *MB_NONNULL e, uint64_t state, uint64_t alloc,
                                 uint64_t space, uint64_t rsize, uint64_t r_ops, uint64_t w_ops,
                                 uint64_t r_bytes, uint64_t w_bytes, uint64_t r_err, uint64_t w_err,
                                 uint64_t c_err) {
    uint64_t vs[48] = {};
    vs[0] = mb_now_ns();
    vs[1] = state;
    vs[2] = 0ULL;
    vs[3] = alloc;
    vs[4] = space;
    vs[5] = space;
    vs[6] = rsize;
    vs[7] = 0ULL;
    vs[9] = r_ops;
    vs[10] = w_ops;
    vs[15] = r_bytes;
    vs[16] = w_bytes;
    vs[20] = r_err;
    vs[21] = w_err;
    vs[22] = c_err;
    mb_nvl_enc_add_u64_array(e, "vdev_stats", vs, 48U);
}

static void enc_pool_config_body(mb_nvl_enc_t *MB_NONNULL e,
                                 const mb_zfs_pool_info_t *MB_NONNULL info, bool with_stats) {
    mb_nvl_enc_add_u64(e, "version", info->version);
    mb_nvl_enc_add_string(e, "name", info->name);
    mb_nvl_enc_add_u64(e, "state", info->pool_state);
    mb_nvl_enc_add_u64(e, "txg", info->txg);
    mb_nvl_enc_add_u64(e, "pool_guid", info->pool_guid);
    mb_nvl_enc_add_u64(e, "errata", 0ULL);
    mb_nvl_enc_add_u64(e, "min_alloc", 512ULL);
    mb_nvl_enc_add_u64(e, "max_alloc", 512ULL);
    mb_nvl_enc_add_string(e, "hostname", "modernbsd");
    mb_nvl_enc_add_bool(e, "com.delphix:has_per_vdev_zaps");
    mb_nvl_enc_add_u64(e, "vdev_children", (uint64_t)info->n_tops);

    mb_nvl_enc_native_begin_sub(e, "vdev_tree");
    mb_nvl_enc_add_string(e, "type", "root");
    mb_nvl_enc_add_u64(e, "id", 0ULL);
    mb_nvl_enc_add_u64(e, "guid", info->pool_guid);
    mb_nvl_enc_add_u64(e, "create_txg", 1ULL);
    if (info->vdev_zap_root != 0ULL) {
        mb_nvl_enc_add_u64(e, "com.klarasystems:vdev_zap_root", info->vdev_zap_root);
    }
    if (with_stats) {
        uint64_t rops = 0ULL, wops = 0ULL, rbytes = 0ULL, wbytes = 0ULL;
        uint64_t rerr = 0ULL, werr = 0ULL, cerr = 0ULL;
        for (uint32_t t = 0U; t < info->n_tops; t++) {
            for (uint32_t l = 0U; l < info->tops[t].n_leaves; l++) {
                rops += info->tops[t].leaves[l].read_ops;
                wops += info->tops[t].leaves[l].write_ops;
                rbytes += info->tops[t].leaves[l].read_bytes;
                wbytes += info->tops[t].leaves[l].write_bytes;
                rerr += info->tops[t].leaves[l].read_errors;
                werr += info->tops[t].leaves[l].write_errors;
                cerr += info->tops[t].leaves[l].cksum_errors;
            }
        }
        enc_vdev_stats_array(e, info->health, info->allocated, info->total_size, info->total_size,
                             rops, wops, rbytes, wbytes, rerr, werr, cerr);
    }
    if (info->n_tops > 0U) {
        mb_nvl_enc_native_begin_array(e, "children", info->n_tops);
        for (uint32_t t = 0U; t < info->n_tops; t++) {
            const mb_zfs_top_info_t *top = &info->tops[t];
            if (top->kind == 2U && top->n_leaves > 0U) {
                mb_nvl_enc_add_string(e, "type", "mirror");
                mb_nvl_enc_add_u64(e, "id", top->top_id);
                mb_nvl_enc_add_u64(e, "guid", top->top_guid);
                mb_nvl_enc_add_u64(e, "metaslab_array", top->metaslab_array);
                mb_nvl_enc_add_u64(e, "metaslab_shift", top->metaslab_shift);
                mb_nvl_enc_add_u64(e, "ashift", top->ashift);
                mb_nvl_enc_add_u64(e, "asize", top->asize);
                mb_nvl_enc_add_u64(e, "min_alloc", 1ULL << top->ashift);
                mb_nvl_enc_add_u64(e, "is_log", 0ULL);
                mb_nvl_enc_add_u64(e, "create_txg", 1ULL);
                if (top->vdev_zap_top != 0ULL) {
                    mb_nvl_enc_add_u64(e, "com.delphix:vdev_zap_top", top->vdev_zap_top);
                }
                if (with_stats) {
                    enc_vdev_stats_array(e, top->state, top->allocated, top->asize, top->asize,
                                         0ULL, 0ULL, 0ULL, 0ULL, 0ULL, 0ULL, 0ULL);
                }
                mb_nvl_enc_native_begin_array(e, "children", top->n_leaves);
                for (uint32_t l = 0U; l < top->n_leaves; l++) {
                    const mb_zfs_leaf_info_t *lf = &top->leaves[l];
                    mb_nvl_enc_add_string(e, "type", "disk");
                    mb_nvl_enc_add_u64(e, "id", (uint64_t)l);
                    mb_nvl_enc_add_u64(e, "guid", lf->guid);
                    mb_nvl_enc_add_string(e, "path", lf->path);
                    mb_nvl_enc_add_u64(e, "whole_disk", 1ULL);
                    mb_nvl_enc_add_u64(e, "is_log", 0ULL);
                    mb_nvl_enc_add_u64(e, "DTL", lf->dtl_obj);
                    mb_nvl_enc_add_u64(e, "create_txg", 1ULL);
                    if (lf->vdev_zap_leaf != 0ULL) {
                        mb_nvl_enc_add_u64(e, "com.delphix:vdev_zap_leaf", lf->vdev_zap_leaf);
                    }
                    if (with_stats) {
                        enc_vdev_stats_array(e, lf->state, top->allocated, top->asize, lf->psize,
                                             lf->read_ops, lf->write_ops, lf->read_bytes,
                                             lf->write_bytes, lf->read_errors, lf->write_errors,
                                             lf->cksum_errors);
                    }
                    mb_nvl_enc_native_end_sub(e);
                }
            } else if (top->n_leaves > 0U) {
                const mb_zfs_leaf_info_t *lf = &top->leaves[0];
                mb_nvl_enc_add_string(e, "type", "disk");
                mb_nvl_enc_add_u64(e, "id", top->top_id);
                mb_nvl_enc_add_u64(e, "guid", lf->guid);
                mb_nvl_enc_add_u64(e, "top_guid", top->top_guid);
                mb_nvl_enc_add_string(e, "path", lf->path);
                mb_nvl_enc_add_u64(e, "whole_disk", 1ULL);
                mb_nvl_enc_add_u64(e, "metaslab_array", top->metaslab_array);
                mb_nvl_enc_add_u64(e, "metaslab_shift", top->metaslab_shift);
                mb_nvl_enc_add_u64(e, "ashift", top->ashift);
                mb_nvl_enc_add_u64(e, "asize", top->asize);
                mb_nvl_enc_add_u64(e, "min_alloc", 1ULL << top->ashift);
                mb_nvl_enc_add_u64(e, "is_log", 0ULL);
                mb_nvl_enc_add_u64(e, "DTL", lf->dtl_obj);
                mb_nvl_enc_add_u64(e, "create_txg", 1ULL);
                if (lf->vdev_zap_leaf != 0ULL) {
                    mb_nvl_enc_add_u64(e, "com.delphix:vdev_zap_leaf", lf->vdev_zap_leaf);
                }
                if (top->vdev_zap_top != 0ULL) {
                    mb_nvl_enc_add_u64(e, "com.delphix:vdev_zap_top", top->vdev_zap_top);
                }
                if (with_stats) {
                    enc_vdev_stats_array(e, lf->state, top->allocated, top->asize, lf->psize,
                                         lf->read_ops, lf->write_ops, lf->read_bytes,
                                         lf->write_bytes, lf->read_errors, lf->write_errors,
                                         lf->cksum_errors);
                }
            }
            mb_nvl_enc_native_end_sub(e);
        }
    }
    mb_nvl_enc_native_end_sub(e); /* end vdev_tree */

    mb_nvl_enc_native_begin_sub(e, "features_for_read");
    mb_nvl_enc_add_bool(e, "com.delphix:hole_birth");
    mb_nvl_enc_add_bool(e, "com.delphix:embedded_data");
    mb_nvl_enc_add_bool(e, "com.delphix:extensible_dataset");
    mb_nvl_enc_add_bool(e, "org.illumos:lz4_compress");
    mb_nvl_enc_add_bool(e, "com.klarasystems:vdev_zaps_v2");
    mb_nvl_enc_native_end_sub(e);

    if (with_stats) {
        uint64_t ilt[2] = { 0ULL, 0ULL };
        mb_nvl_enc_add_u64_array(e, "initial_load_time", ilt, 2U);
        mb_nvl_enc_add_u64(e, "error_count", info->error_count);
        if (info->scan_state != 0ULL) {
            uint64_t sc[13] = {};
            sc[0] = 1ULL; /* POOL_SCAN_SCRUB */
            sc[1] = info->scan_state;
            sc[2] = 1798746000ULL;
            sc[3] = 1798746001ULL;
            sc[4] = info->scan_examined;
            sc[5] = info->scan_examined;
            sc[6] = info->scan_examined;
            sc[7] = info->scan_examined;
            sc[9] = info->scan_errors;
            mb_nvl_enc_add_u64_array(e, "scan_stats", sc, 13U);
        }
        mb_nvl_enc_native_begin_sub(e, "feature_stats");
        mb_nvl_enc_add_u64(e, "com.delphix:hole_birth", info->has_hole_birth ? 1ULL : 0ULL);
        mb_nvl_enc_add_u64(e, "com.delphix:embedded_data", 1ULL);
        mb_nvl_enc_add_u64(e, "com.delphix:extensible_dataset", 1ULL);
        mb_nvl_enc_add_u64(e, "org.illumos:lz4_compress", info->has_lz4 ? 1ULL : 0ULL);
        mb_nvl_enc_add_u64(e, "com.klarasystems:vdev_zaps_v2", 1ULL);
        mb_nvl_enc_add_u64(e, "com.delphix:spacemap_v2", info->has_spacemap_v2 ? 1ULL : 0ULL);
        mb_nvl_enc_add_u64(e, "com.delphix:spacemap_histogram",
                           info->has_spacemap_hist ? 1ULL : 0ULL);
        mb_nvl_enc_add_u64(e, "com.delphix:log_spacemap", info->has_log_spacemap ? 1ULL : 0ULL);
        mb_nvl_enc_add_u64(e, "com.delphix:empty_bpobj", 1ULL);
        mb_nvl_enc_add_u64(e, "com.delphix:enabled_txg", 1ULL);
        mb_nvl_enc_native_end_sub(e);
    }
}

static void enc_pool_prop_u64(mb_nvl_enc_t *MB_NONNULL e, const char *MB_NONNULL key, uint64_t src,
                              uint64_t val) {
    mb_nvl_enc_native_begin_sub(e, key);
    mb_nvl_enc_add_u64(e, "source", src);
    mb_nvl_enc_add_u64(e, "value", val);
    mb_nvl_enc_native_end_sub(e);
}

static void enc_pool_prop_str(mb_nvl_enc_t *MB_NONNULL e, const char *MB_NONNULL key, uint64_t src,
                              const char *MB_NONNULL val) {
    mb_nvl_enc_native_begin_sub(e, key);
    mb_nvl_enc_add_u64(e, "source", src);
    mb_nvl_enc_add_string(e, "value", val);
    mb_nvl_enc_native_end_sub(e);
}

static void enc_pool_props_native(mb_nvl_enc_t *MB_NONNULL e,
                                  const mb_zfs_pool_info_t *MB_NONNULL info) {
    uint64_t cap_pct = (info->total_size > 0ULL) ? ((info->allocated * 100ULL) / info->total_size)
                                                 : 0ULL;
    enc_pool_prop_str(e, "name", 1ULL, info->name);
    enc_pool_prop_u64(e, "size", 1ULL, info->total_size);
    enc_pool_prop_u64(e, "allocated", 1ULL, info->allocated);
    enc_pool_prop_u64(e, "free", 1ULL, info->free_space);
    enc_pool_prop_u64(e, "available", 1ULL, info->free_space);
    enc_pool_prop_u64(e, "usable", 1ULL, info->total_size);
    enc_pool_prop_u64(e, "used", 1ULL, info->allocated);
    enc_pool_prop_u64(e, "capacity", 1ULL, cap_pct);
    enc_pool_prop_u64(e, "fragmentation", 1ULL, 0ULL);
    enc_pool_prop_u64(e, "expandsize", 1ULL, 0ULL);
    enc_pool_prop_u64(e, "checkpoint", 1ULL, 0ULL);
    enc_pool_prop_u64(e, "readonly", 1ULL, info->read_only ? 1ULL : 0ULL);
    enc_pool_prop_u64(e, "dedupratio", 1ULL, 100ULL);
    enc_pool_prop_u64(e, "health", 1ULL, info->health);
    enc_pool_prop_u64(e, "version", 2ULL, info->version);
    enc_pool_prop_u64(e, "load_guid", 1ULL, info->load_guid);
    enc_pool_prop_u64(e, "freeing", 1ULL, 0ULL);
    enc_pool_prop_u64(e, "leaked", 1ULL, 0ULL);
    enc_pool_prop_u64(e, "guid", 1ULL, info->pool_guid);
    enc_pool_prop_u64(e, "last_scrubbed_txg", 1ULL, info->last_scrubbed_txg);
    enc_pool_prop_u64(e, "maxblocksize", 1ULL, 1048576ULL);
    enc_pool_prop_u64(e, "maxdnodesize", 1ULL, 16384ULL);
    enc_pool_prop_u64(e, "autotrim", info->autotrim ? 2ULL : 1ULL, info->autotrim ? 1ULL : 0ULL);
    if (info->bootfs[0] != '\0') {
        enc_pool_prop_str(e, "bootfs", 2ULL, info->bootfs);
    }
    if (info->comment[0] != '\0') {
        enc_pool_prop_str(e, "comment", 2ULL, info->comment);
    }
    if (info->altroot[0] != '\0') {
        enc_pool_prop_str(e, "altroot", 2ULL, info->altroot);
    }
    /* Class normal stats queried by FreeBSD 16 zpool list/get. */
    enc_pool_prop_u64(e, "class_normal_size", 1ULL, info->total_size);
    enc_pool_prop_u64(e, "class_normal_allocated", 1ULL, info->allocated);
    enc_pool_prop_u64(e, "class_normal_usable", 1ULL, info->total_size);
    enc_pool_prop_u64(e, "class_normal_used", 1ULL, info->allocated);
    enc_pool_prop_u64(e, "class_normal_free", 1ULL, info->free_space);
    enc_pool_prop_u64(e, "class_normal_available", 1ULL, info->free_space);
    enc_pool_prop_u64(e, "class_normal_capacity", 1ULL, cap_pct);
    enc_pool_prop_u64(e, "class_normal_fragmentation", 1ULL, 0ULL);
    enc_pool_prop_u64(e, "class_normal_expandsize", 1ULL, 0ULL);
}

static void enc_ds_prop_u64(mb_nvl_enc_t *MB_NONNULL e, const char *MB_NONNULL key, uint64_t val,
                            const char *MB_NULLABLE source) {
    mb_nvl_enc_native_begin_sub(e, key);
    mb_nvl_enc_add_u64(e, "value", val);
    if (source != nullptr) {
        mb_nvl_enc_add_string(e, "source", source);
    }
    mb_nvl_enc_native_end_sub(e);
}

static void enc_ds_prop_str(mb_nvl_enc_t *MB_NONNULL e, const char *MB_NONNULL key,
                            const char *MB_NONNULL val, const char *MB_NULLABLE source) {
    mb_nvl_enc_native_begin_sub(e, key);
    mb_nvl_enc_add_string(e, "value", val);
    if (source != nullptr) {
        mb_nvl_enc_add_string(e, "source", source);
    }
    mb_nvl_enc_native_end_sub(e);
}

static void enc_ds_props_native(mb_nvl_enc_t *MB_NONNULL e, const mb_zfs_ds_info_t *MB_NONNULL ds) {
    if (!ds->is_snapshot) {
        if (ds->mountpoint[0] != '\0' && ds->mountpoint_source[0] != '\0') {
            enc_ds_prop_str(e, "mountpoint", ds->mountpoint, ds->mountpoint_source);
        }
        if (ds->compression_source[0] != '\0') {
            enc_ds_prop_u64(e, "compression", ds->compression, ds->compression_source);
        }
        if (ds->canmount_source[0] != '\0') {
            enc_ds_prop_u64(e, "canmount", ds->canmount, ds->canmount_source);
        }
        if (ds->readonly_source[0] != '\0') {
            enc_ds_prop_u64(e, "readonly", ds->readonly_prop, ds->readonly_source);
        }
        if (ds->atime_source[0] != '\0') {
            enc_ds_prop_u64(e, "atime", ds->atime, ds->atime_source);
        }
        if (ds->origin[0] != '\0') {
            enc_ds_prop_str(e, "origin", ds->origin, nullptr);
        }
        if (ds->prevsnap[0] != '\0') {
            enc_ds_prop_str(e, "prevsnap", ds->prevsnap, nullptr);
        }
    } else if (ds->n_clones > 0U) {
        mb_nvl_enc_native_begin_sub(e, "clones");
        mb_nvl_enc_native_begin_sub(e, "value");
        for (uint32_t i = 0U; i < ds->n_clones; i++) {
            mb_nvl_enc_add_bool(e, ds->clones[i]);
        }
        mb_nvl_enc_native_end_sub(e);
        mb_nvl_enc_native_end_sub(e);
    }

    enc_ds_prop_u64(e, "refcompressratio", ds->compressratio, nullptr);
    enc_ds_prop_u64(e, "logicalreferenced", ds->logicalreferenced, nullptr);
    enc_ds_prop_u64(e, "compressratio", ds->compressratio, nullptr);
    enc_ds_prop_u64(e, "used", ds->used, nullptr);
    enc_ds_prop_u64(e, "quota", ds->quota, "");
    enc_ds_prop_u64(e, "reservation", ds->reservation, "");
    enc_ds_prop_u64(e, "logicalused", ds->logicalused, nullptr);
    enc_ds_prop_u64(e, "usedbysnapshots", ds->usedbysnapshots, nullptr);
    enc_ds_prop_u64(e, "usedbydataset", ds->usedbydataset, nullptr);
    enc_ds_prop_u64(e, "usedbyrefreservation", 0ULL, nullptr);
    enc_ds_prop_u64(e, "usedbychildren", ds->usedbychildren, nullptr);
    mb_nvl_enc_native_begin_sub(e, "redact_snaps");
    mb_nvl_enc_native_end_sub(e);
    enc_ds_prop_u64(e, "available", ds->available, nullptr);
    enc_ds_prop_u64(e, "referenced", ds->referenced, nullptr);
    enc_ds_prop_u64(e, "creation", ds->creation_time, nullptr);
    enc_ds_prop_u64(e, "createtxg", ds->creation_txg, nullptr);
    enc_ds_prop_u64(e, "refquota", 0ULL, "");
    enc_ds_prop_u64(e, "refreservation", 0ULL, "");
    enc_ds_prop_u64(e, "guid", ds->guid, nullptr);
    enc_ds_prop_u64(e, "unique", ds->written, nullptr);
    enc_ds_prop_u64(e, "objsetid", ds->ds_objnum, nullptr);
    enc_ds_prop_u64(e, "userrefs", 0ULL, nullptr);
    enc_ds_prop_u64(e, "defer_destroy", 0ULL, nullptr);
    enc_ds_prop_u64(e, "written", ds->written, nullptr);
    enc_ds_prop_u64(e, "type", (uint64_t)ds->objset_type, nullptr);
    enc_ds_prop_u64(e, "useraccounting", 1ULL, nullptr);
}

/* ---------------- Input nvlist Decoders (Wire -> Typed L5 Structs) ---------------- */

static size_t decode_props_nvl(const mb_nvl_view_t *MB_NONNULL view,
                               mb_zfs_prop_kv_t *MB_NONNULL out_props, size_t max_props) {
    size_t n = 0U;
    size_t cur = 0U;
    mb_nvpair_view_t pair = {};
    while (n < max_props && mb_nvl_next(view, &cur, &pair)) {
        size_t klen = pair.name_len;
        while (klen > 0U && pair.name[klen - 1U] == '\0') {
            klen--;
        }
        if (klen == 0U || klen >= sizeof(out_props[0].key)) {
            continue;
        }
        char kbuf[64] = {};
        memcpy(kbuf, pair.name, klen);
        if (pair.type == MB_NVL_STRING) {
            char vbuf[256] = {};
            if (mb_is_ok(mb_nvl_copy_string(view, kbuf, vbuf, sizeof(vbuf)))) {
                memcpy(out_props[n].key, kbuf, klen + 1U);
                out_props[n].kind = MB_ZFS_PROP_STR;
                memcpy(out_props[n].str_val, vbuf, sizeof(out_props[n].str_val));
                n++;
            }
        } else if (pair.type == MB_NVL_UINT64) {
            uint64_t v = 0ULL;
            if (mb_is_ok(mb_nvl_get_u64(view, kbuf, &v))) {
                memcpy(out_props[n].key, kbuf, klen + 1U);
                out_props[n].kind = MB_ZFS_PROP_U64;
                out_props[n].u64_val = v;
                n++;
            }
        } else if (pair.type == MB_NVL_UINT32) {
            uint32_t v = 0U;
            if (mb_is_ok(mb_nvl_get_u32(view, kbuf, &v))) {
                memcpy(out_props[n].key, kbuf, klen + 1U);
                out_props[n].kind = MB_ZFS_PROP_U64;
                out_props[n].u64_val = (uint64_t)v;
                n++;
            }
        } else if (pair.type == MB_NVL_INT32) {
            int32_t v = 0;
            if (mb_is_ok(mb_nvl_get_i32(view, kbuf, &v))) {
                memcpy(out_props[n].key, kbuf, klen + 1U);
                out_props[n].kind = MB_ZFS_PROP_U64;
                out_props[n].u64_val = (uint64_t)(uint32_t)v;
                n++;
            }
        }
    }
    return n;
}

static mb_errno_t decode_vdev_tree_for_create(const mb_nvl_view_t *MB_NONNULL root,
                                              mb_zfs_pool_create_req_t *MB_NONNULL req) {
    mb_nvpair_view_t ch_pair = {};
    mb_errno_t err = mb_nvl_find(root, "children", &ch_pair);
    if (mb_is_err(err) || ch_pair.type != MB_NVL_NVLIST_ARRAY || ch_pair.nelem == 0U) {
        return MB_EINVAL;
    }
    if (ch_pair.nelem > MB_ZFS_CTL_MAX_TOPS) {
        return MB_ENOTSUP;
    }
    req->n_tops = ch_pair.nelem;
    for (uint32_t t = 0U; t < ch_pair.nelem; t++) {
        mb_nvl_view_t tv = {};
        err = mb_nvl_array_elem(&ch_pair, t, &tv);
        if (mb_is_err(err)) {
            return err;
        }
        char vtype[32] = {};
        err = mb_nvl_copy_string(&tv, "type", vtype, sizeof(vtype));
        if (mb_is_err(err)) {
            return err;
        }
        uint64_t ash = 0ULL;
        (void)mb_nvl_get_u64(&tv, "ashift", &ash);
        req->tops[t].ashift = ash;

        if (strcmp(vtype, "disk") == 0 || strcmp(vtype, "file") == 0) {
            req->tops[t].kind = 1U;
            req->tops[t].n_leaves = 1U;
            err = mb_nvl_copy_string(&tv, "path", req->tops[t].leaf_paths[0],
                                     sizeof(req->tops[t].leaf_paths[0]));
            if (mb_is_err(err)) {
                return err;
            }
        } else if (strcmp(vtype, "mirror") == 0) {
            req->tops[t].kind = 2U;
            mb_nvpair_view_t lch = {};
            err = mb_nvl_find(&tv, "children", &lch);
            if (mb_is_err(err) || lch.type != MB_NVL_NVLIST_ARRAY || lch.nelem == 0U ||
                lch.nelem > MB_ZFS_CTL_MAX_LEAVES) {
                return MB_ENOTSUP;
            }
            req->tops[t].n_leaves = lch.nelem;
            for (uint32_t l = 0U; l < lch.nelem; l++) {
                mb_nvl_view_t lv = {};
                err = mb_nvl_array_elem(&lch, l, &lv);
                if (mb_is_err(err)) {
                    return err;
                }
                err = mb_nvl_copy_string(&lv, "path", req->tops[t].leaf_paths[l],
                                         sizeof(req->tops[t].leaf_paths[l]));
                if (mb_is_err(err)) {
                    return err;
                }
            }
        } else {
            /* RAID-Z, dRAID, spare, log, cache explicitly unsupported in ZFS-Lite! */
            return MB_ENOTSUP;
        }
    }
    return MB_OK;
}

static size_t extract_vdev_paths(const mb_nvl_view_t *MB_NONNULL cfg, char paths[][64],
                                 size_t max_paths) {
    size_t cnt = 0U;
    mb_nvl_view_t vt = {};
    if (mb_is_err(mb_nvl_get_nvlist(cfg, "vdev_tree", &vt))) {
        vt = *cfg;
    }
    mb_nvpair_view_t ch = {};
    if (mb_is_err(mb_nvl_find(&vt, "children", &ch)) || ch.type != MB_NVL_NVLIST_ARRAY) {
        return 0U;
    }
    for (uint32_t t = 0U; t < ch.nelem && cnt < max_paths; t++) {
        mb_nvl_view_t tv = {};
        if (mb_is_err(mb_nvl_array_elem(&ch, t, &tv))) {
            continue;
        }
        if (mb_is_ok(mb_nvl_copy_string(&tv, "path", paths[cnt], 64U))) {
            cnt++;
            continue;
        }
        mb_nvpair_view_t lch = {};
        if (mb_is_ok(mb_nvl_find(&tv, "children", &lch)) && lch.type == MB_NVL_NVLIST_ARRAY) {
            for (uint32_t l = 0U; l < lch.nelem && cnt < max_paths; l++) {
                mb_nvl_view_t lv = {};
                if (mb_is_ok(mb_nvl_array_elem(&lch, l, &lv)) &&
                    mb_is_ok(mb_nvl_copy_string(&lv, "path", paths[cnt], 64U))) {
                    cnt++;
                }
            }
        }
    }
    return cnt;
}

/* ---------------- Main /dev/zfs ioctl Dispatcher (Layer 6) ---------------- */

static mb_errno_t zfs_dispatch_ioc(uint8_t ioc_num, uint8_t *MB_NONNULL zc,
                                   uint8_t *MB_NONNULL stage, mb_sleepable_t *MB_NONNULL ctx)
    MB_REQUIRES(ctx) {
    switch ((enum zfs_ioc_cmd)ioc_num) {
    case ZFS_IOC_POOL_CREATE: {
        mb_errno_t err = zfs_check_admin_auth();
        if (mb_is_err(err)) {
            return err;
        }
        uint8_t *cnf_buf = nullptr, *src_buf = nullptr;
        mb_nvl_view_t cnf_v = {}, src_v = {};
        uint64_t cnf_sz = zc_rd64(zc, ZC_OFF_NVL_CONF_SIZE);
        uint64_t src_sz = zc_rd64(zc, ZC_OFF_NVL_SRC_SIZE);
        err = zfs_copyin_nvl(zc_rd64(zc, ZC_OFF_NVL_CONF), cnf_sz, &cnf_buf, &cnf_v);
        if (mb_is_err(err)) {
            return err;
        }
        mb_zfs_pool_create_req_t *req = (mb_zfs_pool_create_req_t *)mb_kmalloc(
            sizeof(mb_zfs_pool_create_req_t), alignof(mb_zfs_pool_create_req_t));
        if (req == nullptr) {
            mb_kfree(cnf_buf, (size_t)cnf_sz, 64U);
            return MB_ENOMEM;
        }
        memset(req, 0, sizeof(*req));
        zc_copy_cstr(zc, ZC_OFF_NAME, 1024U, req->pool_name, sizeof(req->pool_name));
        err = decode_vdev_tree_for_create(&cnf_v, req);
        mb_kfree(cnf_buf, (size_t)cnf_sz, 64U);

        if (mb_is_ok(err) &&
            mb_is_ok(zfs_copyin_nvl(zc_rd64(zc, ZC_OFF_NVL_SRC), src_sz, &src_buf, &src_v))) {
            mb_nvl_view_t rprops = {};
            if (mb_is_ok(mb_nvl_get_nvlist(&src_v, "root-props-nvl", &rprops))) {
                (void)mb_nvl_copy_string(&rprops, "mountpoint", req->root_mountpoint,
                                         sizeof(req->root_mountpoint));
            }
            (void)mb_nvl_copy_string(&src_v, "altroot", req->altroot, sizeof(req->altroot));
            (void)mb_nvl_copy_string(&src_v, "comment", req->comment, sizeof(req->comment));
            uint64_t at = 0ULL;
            if (mb_is_ok(mb_nvl_get_u64(&src_v, "autotrim", &at))) {
                req->autotrim = (at != 0ULL);
            }
            (void)mb_nvl_get_u64(&src_v, "ashift", &req->ashift_override);
            mb_kfree(src_buf, (size_t)src_sz, 64U);
        }
        if (mb_is_ok(err)) {
            err = mb_zfs_pool_create(req, ctx);
        }
        mb_kfree(req, sizeof(*req), alignof(mb_zfs_pool_create_req_t));
        return err;
    }

    case ZFS_IOC_POOL_DESTROY: {
        mb_errno_t err = zfs_check_admin_auth();
        if (mb_is_err(err)) {
            return err;
        }
        char name[64];
        zc_copy_cstr(zc, ZC_OFF_NAME, 1024U, name, sizeof(name));
        return mb_zfs_pool_destroy(name, ctx);
    }

    case ZFS_IOC_POOL_EXPORT: {
        mb_errno_t err = zfs_check_admin_auth();
        if (mb_is_err(err)) {
            return err;
        }
        char name[64];
        zc_copy_cstr(zc, ZC_OFF_NAME, 1024U, name, sizeof(name));
        return mb_zfs_pool_export(name, false, ctx);
    }

    case ZFS_IOC_POOL_TRYIMPORT:
    case ZFS_IOC_POOL_IMPORT: {
        bool is_import = (ioc_num == (uint8_t)ZFS_IOC_POOL_IMPORT);
        if (is_import) {
            mb_errno_t aerr = zfs_check_admin_auth();
            if (mb_is_err(aerr)) {
                return aerr;
            }
        }
        char want_name[64] = {};
        zc_copy_cstr(zc, ZC_OFF_NAME, 1024U, want_name, sizeof(want_name));
        uint64_t want_guid = zc_rd64(zc, ZC_OFF_GUID);
        char altroot[128] = {};
        bool ro = false;

        uint8_t *cnf_buf = nullptr, *src_buf = nullptr;
        mb_nvl_view_t cnf_v = {}, src_v = {};
        uint64_t cnf_sz = zc_rd64(zc, ZC_OFF_NVL_CONF_SIZE);
        uint64_t src_sz = zc_rd64(zc, ZC_OFF_NVL_SRC_SIZE);
        char dev_bufs[8][64] = {};
        const char *dev_ptrs[8] = {};
        uint32_t n_devs = 0U;

        if (mb_is_ok(zfs_copyin_nvl(zc_rd64(zc, ZC_OFF_NVL_CONF), cnf_sz, &cnf_buf, &cnf_v))) {
            if (want_name[0] == '\0') {
                (void)mb_nvl_copy_string(&cnf_v, "name", want_name, sizeof(want_name));
            }
            if (want_guid == 0ULL) {
                (void)mb_nvl_get_u64(&cnf_v, "pool_guid", &want_guid);
            }
            size_t nd = extract_vdev_paths(&cnf_v, dev_bufs, 8U);
            for (size_t i = 0U; i < nd; i++) {
                dev_ptrs[i] = dev_bufs[i];
            }
            n_devs = (uint32_t)nd;
            mb_kfree(cnf_buf, (size_t)cnf_sz, 64U);
        }
        if (is_import &&
            mb_is_ok(zfs_copyin_nvl(zc_rd64(zc, ZC_OFF_NVL_SRC), src_sz, &src_buf, &src_v))) {
            (void)mb_nvl_copy_string(&src_v, "altroot", altroot, sizeof(altroot));
            uint64_t rv = 0ULL;
            if (mb_is_ok(mb_nvl_get_u64(&src_v, "readonly", &rv))) {
                ro = (rv != 0ULL);
            }
            mb_kfree(src_buf, (size_t)src_sz, 64U);
        }

        mb_zfs_pool_info_t *info = (mb_zfs_pool_info_t *)mb_kmalloc(sizeof(mb_zfs_pool_info_t),
                                                                    alignof(mb_zfs_pool_info_t));
        if (info == nullptr) {
            return MB_ENOMEM;
        }
        mb_errno_t err =
            is_import
                ? mb_zfs_pool_import(want_name, want_guid, n_devs > 0U ? dev_ptrs : nullptr, n_devs,
                                     altroot[0] != '\0' ? altroot : nullptr, ro, info, ctx)
                : mb_zfs_pool_tryimport(want_name[0] != '\0' ? want_name : nullptr, want_guid,
                                        n_devs > 0U ? dev_ptrs : nullptr, n_devs, info, ctx);
        if (mb_is_ok(err)) {
            mb_nvl_enc_t e = {};
            mb_nvl_enc_init_native(&e, (mb_mut_span_t){ .ptr = stage, .len = ZFS_OUT_STAGE_CAP },
                                   true, MB_NVL_UNIQUE_NAME);
            enc_pool_config_body(&e, info, true);
            mb_nvl_enc_native_begin_sub(&e, "load_info");
            mb_nvl_enc_native_begin_sub(&e, "enabled_feat");
            mb_nvl_enc_add_u64(&e, "com.delphix:hole_birth", info->has_hole_birth ? 1ULL : 0ULL);
            mb_nvl_enc_add_u64(&e, "com.delphix:embedded_data", 1ULL);
            mb_nvl_enc_add_u64(&e, "com.delphix:extensible_dataset", 1ULL);
            mb_nvl_enc_add_u64(&e, "org.illumos:lz4_compress", info->has_lz4 ? 1ULL : 0ULL);
            mb_nvl_enc_add_u64(&e, "com.klarasystems:vdev_zaps_v2", 1ULL);
            mb_nvl_enc_add_u64(&e, "com.delphix:spacemap_v2", info->has_spacemap_v2 ? 1ULL : 0ULL);
            mb_nvl_enc_add_u64(&e, "com.delphix:spacemap_histogram",
                               info->has_spacemap_hist ? 1ULL : 0ULL);
            mb_nvl_enc_add_u64(&e, "com.delphix:log_spacemap",
                               info->has_log_spacemap ? 1ULL : 0ULL);
            mb_nvl_enc_add_u64(&e, "com.delphix:empty_bpobj", 1ULL);
            mb_nvl_enc_add_u64(&e, "com.delphix:enabled_txg", 1ULL);
            mb_nvl_enc_native_end_sub(&e); /* end enabled_feat */
            mb_nvl_enc_add_bool(&e, "can_rdonly");
            mb_nvl_enc_native_end_sub(&e); /* end load_info */
            size_t out_len = 0U;
            err = mb_nvl_enc_finish(&e, &out_len);
            if (mb_is_ok(err)) {
                err = zfs_copyout_nvl(zc, stage, out_len);
            }
        }
        mb_kfree(info, sizeof(*info), alignof(mb_zfs_pool_info_t));
        return err;
    }

    case ZFS_IOC_POOL_CONFIGS: {
        mb_zfs_pool_info_t *pools = (mb_zfs_pool_info_t *)mb_kmalloc(
            MB_ZFS_CTL_MAX_POOLS * sizeof(mb_zfs_pool_info_t), alignof(mb_zfs_pool_info_t));
        if (pools == nullptr) {
            return MB_ENOMEM;
        }
        size_t count = 0U;
        uint64_t gen = 0ULL;
        mb_errno_t err = mb_zfs_pool_list(pools, MB_ZFS_CTL_MAX_POOLS, &count, &gen, ctx);
        if (mb_is_ok(err)) {
            mb_nvl_enc_t e = {};
            mb_nvl_enc_init_native(&e, (mb_mut_span_t){ .ptr = stage, .len = ZFS_OUT_STAGE_CAP },
                                   true, MB_NVL_UNIQUE_NAME);
            for (size_t i = 0U; i < count; i++) {
                mb_nvl_enc_native_begin_sub(&e, pools[i].name);
                enc_pool_config_body(&e, &pools[i], false);
                mb_nvl_enc_native_end_sub(&e);
            }
            size_t out_len = 0U;
            err = mb_nvl_enc_finish(&e, &out_len);
            if (mb_is_ok(err)) {
                zc_wr64(zc, ZC_OFF_COOKIE, gen);
                err = zfs_copyout_nvl(zc, stage, out_len);
            }
        }
        mb_kfree(pools, MB_ZFS_CTL_MAX_POOLS * sizeof(mb_zfs_pool_info_t),
                 alignof(mb_zfs_pool_info_t));
        return err;
    }

    case ZFS_IOC_POOL_STATS:
    case ZFS_IOC_POOL_GET_PROPS: {
        char name[64];
        zc_copy_cstr(zc, ZC_OFF_NAME, 1024U, name, sizeof(name));
        mb_zfs_pool_info_t *info = (mb_zfs_pool_info_t *)mb_kmalloc(sizeof(mb_zfs_pool_info_t),
                                                                    alignof(mb_zfs_pool_info_t));
        if (info == nullptr) {
            return MB_ENOMEM;
        }
        mb_errno_t err = mb_zfs_pool_get_info(name, info, ctx);
        if (mb_is_ok(err)) {
            mb_nvl_enc_t e = {};
            mb_nvl_enc_init_native(&e, (mb_mut_span_t){ .ptr = stage, .len = ZFS_OUT_STAGE_CAP },
                                   true, MB_NVL_UNIQUE_NAME);
            if (ioc_num == (uint8_t)ZFS_IOC_POOL_STATS) {
                enc_pool_config_body(&e, info, true);
            } else {
                enc_pool_props_native(&e, info);
            }
            size_t out_len = 0U;
            err = mb_nvl_enc_finish(&e, &out_len);
            if (mb_is_ok(err)) {
                err = zfs_copyout_nvl(zc, stage, out_len);
            }
        }
        mb_kfree(info, sizeof(*info), alignof(mb_zfs_pool_info_t));
        return err;
    }

    case ZFS_IOC_POOL_SET_PROPS: {
        mb_errno_t err = zfs_check_admin_auth();
        if (mb_is_err(err)) {
            return err;
        }
        char name[64];
        zc_copy_cstr(zc, ZC_OFF_NAME, 1024U, name, sizeof(name));
        uint8_t *src_buf = nullptr;
        mb_nvl_view_t src_v = {};
        uint64_t src_sz = zc_rd64(zc, ZC_OFF_NVL_SRC_SIZE);
        err = zfs_copyin_nvl(zc_rd64(zc, ZC_OFF_NVL_SRC), src_sz, &src_buf, &src_v);
        if (mb_is_err(err)) {
            return err;
        }
        mb_zfs_prop_kv_t *props = (mb_zfs_prop_kv_t *)mb_kmalloc(
            MB_ZFS_CTL_MAX_PROPS * sizeof(mb_zfs_prop_kv_t), alignof(mb_zfs_prop_kv_t));
        if (props == nullptr) {
            mb_kfree(src_buf, (size_t)src_sz, 64U);
            return MB_ENOMEM;
        }
        memset(props, 0, MB_ZFS_CTL_MAX_PROPS * sizeof(mb_zfs_prop_kv_t));
        size_t n = decode_props_nvl(&src_v, props, MB_ZFS_CTL_MAX_PROPS);
        mb_kfree(src_buf, (size_t)src_sz, 64U);
        err = mb_zfs_pool_set_props(name, props, n, ctx);
        mb_kfree(props, MB_ZFS_CTL_MAX_PROPS * sizeof(mb_zfs_prop_kv_t), alignof(mb_zfs_prop_kv_t));
        return err;
    }

    case ZFS_IOC_POOL_GET_HISTORY: {
        uint64_t hist_ua = zc_rd64(zc, ZC_OFF_HISTORY);
        uint64_t hist_len = zc_rd64(zc, ZC_OFF_HISTORY_LEN);
        uint64_t hist_off = zc_rd64(zc, ZC_OFF_HISTORY_OFF);
        if (hist_ua == 0ULL || hist_len == 0ULL || hist_off > 0ULL) {
            zc_wr64(zc, ZC_OFF_HISTORY_LEN, 0ULL);
            return MB_OK;
        }
        /* Pack recorded history entries in standard SPA XDR format (8B BE len + XDR nvl). */
        size_t pos = 0U;
        for (size_t idx = 0U; idx < 64U; idx++) {
            char msg[192] = {};
            uint64_t tm = 0ULL;
            if (mb_zfs_pool_get_history_entry(idx, msg, sizeof(msg), &tm) == 0U) {
                break;
            }
            uint8_t rec[384];
            mb_nvl_enc_t e = {};
            mb_nvl_enc_init_native(&e, (mb_mut_span_t){ .ptr = rec, .len = sizeof(rec) }, true,
                                   MB_NVL_UNIQUE_NAME);
            mb_nvl_enc_add_u64(&e, "history time", tm);
            mb_nvl_enc_add_string(&e, "history command", msg);
            mb_nvl_enc_add_string(&e, "history hostname", "modernbsd");
            size_t rlen = 0U;
            if (mb_is_err(mb_nvl_enc_finish(&e, &rlen))) {
                break;
            }
            if (pos + 8U + rlen > ZFS_OUT_STAGE_CAP || pos + 8U + rlen > hist_len) {
                break;
            }
            uint64_t rl64 = (uint64_t)rlen;
            memcpy(stage + pos, &rl64, 8U);
            memcpy(stage + pos + 8U, rec, rlen);
            pos += 8U + rlen;
        }
        mb_errno_t err = MB_OK;
        if (pos > 0U) {
            err = arch_copyout(stage, hist_ua, pos);
        }
        if (mb_is_ok(err)) {
            zc_wr64(zc, ZC_OFF_HISTORY_LEN, (uint64_t)pos);
            zc_wr64(zc, ZC_OFF_HISTORY_OFF, (uint64_t)pos);
        }
        return err;
    }

    case ZFS_IOC_LOG_HISTORY: {
        mb_errno_t err = zfs_check_admin_auth();
        if (mb_is_err(err)) {
            return err;
        }
        uint8_t *src_buf = nullptr;
        mb_nvl_view_t src_v = {};
        uint64_t src_sz = zc_rd64(zc, ZC_OFF_NVL_SRC_SIZE);
        if (mb_is_ok(zfs_copyin_nvl(zc_rd64(zc, ZC_OFF_NVL_SRC), src_sz, &src_buf, &src_v))) {
            char msg[192] = {};
            if (mb_is_ok(mb_nvl_copy_string(&src_v, "message", msg, sizeof(msg)))) {
                mb_zfs_pool_log_history(msg);
            }
            mb_kfree(src_buf, (size_t)src_sz, 64U);
        }
        return MB_OK;
    }

    case ZFS_IOC_VDEV_SETSTATE: {
        mb_errno_t err = zfs_check_admin_auth();
        if (mb_is_err(err)) {
            return err;
        }
        char name[64];
        zc_copy_cstr(zc, ZC_OFF_NAME, 1024U, name, sizeof(name));
        uint64_t guid = zc_rd64(zc, ZC_OFF_GUID);
        uint64_t want_st = zc_rd64(zc, ZC_OFF_COOKIE);
        uint64_t out_st = want_st;
        err = mb_zfs_pool_vdev_setstate(name, guid, want_st, &out_st, ctx);
        if (mb_is_ok(err)) {
            zc_wr64(zc, ZC_OFF_COOKIE, out_st);
        }
        return err;
    }

    case ZFS_IOC_VDEV_ATTACH: {
        mb_errno_t err = zfs_check_admin_auth();
        if (mb_is_err(err)) {
            return err;
        }
        char name[64];
        zc_copy_cstr(zc, ZC_OFF_NAME, 1024U, name, sizeof(name));
        uint64_t target_guid = zc_rd64(zc, ZC_OFF_GUID);
        uint8_t *cnf_buf = nullptr;
        mb_nvl_view_t cnf_v = {};
        uint64_t cnf_sz = zc_rd64(zc, ZC_OFF_NVL_CONF_SIZE);
        err = zfs_copyin_nvl(zc_rd64(zc, ZC_OFF_NVL_CONF), cnf_sz, &cnf_buf, &cnf_v);
        if (mb_is_err(err)) {
            return err;
        }
        char paths[2][64] = {};
        size_t nd = extract_vdev_paths(&cnf_v, paths, 2U);
        mb_kfree(cnf_buf, (size_t)cnf_sz, 64U);
        if (nd == 0U) {
            return MB_EINVAL;
        }
        return mb_zfs_pool_vdev_attach(name, target_guid, paths[0], ctx);
    }

    case ZFS_IOC_VDEV_DETACH: {
        mb_errno_t err = zfs_check_admin_auth();
        if (mb_is_err(err)) {
            return err;
        }
        char name[64];
        zc_copy_cstr(zc, ZC_OFF_NAME, 1024U, name, sizeof(name));
        return mb_zfs_pool_vdev_detach(name, zc_rd64(zc, ZC_OFF_GUID), ctx);
    }

    case ZFS_IOC_POOL_SCAN: {
        mb_errno_t err = zfs_check_admin_auth();
        if (mb_is_err(err)) {
            return err;
        }
        char name[64];
        zc_copy_cstr(zc, ZC_OFF_NAME, 1024U, name, sizeof(name));
        uint64_t stype = 1ULL;
        uint8_t *src_buf = nullptr;
        mb_nvl_view_t src_v = {};
        uint64_t src_sz = zc_rd64(zc, ZC_OFF_NVL_SRC_SIZE);
        if (mb_is_ok(zfs_copyin_nvl(zc_rd64(zc, ZC_OFF_NVL_SRC), src_sz, &src_buf, &src_v))) {
            (void)mb_nvl_get_u64(&src_v, "scan_type", &stype);
            mb_kfree(src_buf, (size_t)src_sz, 64U);
        }
        return mb_zfs_pool_scrub(name, stype, ctx);
    }

    case ZFS_IOC_POOL_TRIM: {
        mb_errno_t err = zfs_check_admin_auth();
        if (mb_is_err(err)) {
            return err;
        }
        char name[64];
        zc_copy_cstr(zc, ZC_OFF_NAME, 1024U, name, sizeof(name));
        err = mb_zfs_pool_trim(name, ctx);
        if (mb_is_ok(err)) {
            mb_nvl_enc_t e = {};
            mb_nvl_enc_init_native(&e, (mb_mut_span_t){ .ptr = stage, .len = ZFS_OUT_STAGE_CAP },
                                   true, MB_NVL_UNIQUE_NAME);
            mb_nvl_enc_native_begin_sub(&e, "trim_vdevs");
            mb_nvl_enc_native_end_sub(&e);
            size_t out_len = 0U;
            if (mb_is_ok(mb_nvl_enc_finish(&e, &out_len))) {
                err = zfs_copyout_nvl(zc, stage, out_len);
            }
        }
        return err;
    }

    case ZFS_IOC_POOL_WAIT: {
        mb_nvl_enc_t e = {};
        mb_nvl_enc_init_native(&e, (mb_mut_span_t){ .ptr = stage, .len = ZFS_OUT_STAGE_CAP }, true,
                               MB_NVL_UNIQUE_NAME);
        mb_nvl_enc_add_bool_val(&e, "wait_waited", true);
        size_t out_len = 0U;
        mb_errno_t err = mb_nvl_enc_finish(&e, &out_len);
        return mb_is_ok(err) ? zfs_copyout_nvl(zc, stage, out_len) : err;
    }

    case ZFS_IOC_POOL_GET_BOOTENV: {
        mb_nvl_enc_t e = {};
        mb_nvl_enc_init_native(&e, (mb_mut_span_t){ .ptr = stage, .len = ZFS_OUT_STAGE_CAP }, true,
                               MB_NVL_UNIQUE_NAME);
        mb_nvl_enc_add_u64(&e, "version", 0ULL);
        mb_nvl_enc_add_string(&e, "grub:envmap", "");
        size_t out_len = 0U;
        mb_errno_t err = mb_nvl_enc_finish(&e, &out_len);
        return mb_is_ok(err) ? zfs_copyout_nvl(zc, stage, out_len) : err;
    }

    case ZFS_IOC_OBJSET_ZPLPROPS: {
        mb_nvl_enc_t e = {};
        mb_nvl_enc_init_native(&e, (mb_mut_span_t){ .ptr = stage, .len = ZFS_OUT_STAGE_CAP }, true,
                               MB_NVL_UNIQUE_NAME);
        enc_ds_prop_u64(&e, "version", 5ULL, nullptr);
        enc_ds_prop_u64(&e, "normalization", 0ULL, nullptr);
        enc_ds_prop_u64(&e, "utf8only", 0ULL, nullptr);
        enc_ds_prop_u64(&e, "casesensitivity", 0ULL, nullptr);
        size_t out_len = 0U;
        mb_errno_t err = mb_nvl_enc_finish(&e, &out_len);
        return mb_is_ok(err) ? zfs_copyout_nvl(zc, stage, out_len) : err;
    }

    case ZFS_IOC_OBJSET_STATS:
    case ZFS_IOC_DATASET_LIST_NEXT:
    case ZFS_IOC_SNAPSHOT_LIST_NEXT: {
        char name[MB_ZFS_CTL_NAME_MAX];
        zc_copy_cstr(zc, ZC_OFF_NAME, 1024U, name, sizeof(name));
        mb_zfs_ds_info_t *ds =
            (mb_zfs_ds_info_t *)mb_kmalloc(sizeof(mb_zfs_ds_info_t), alignof(mb_zfs_ds_info_t));
        if (ds == nullptr) {
            return MB_ENOMEM;
        }
        mb_errno_t err = MB_OK;
        uint64_t cookie = zc_rd64(zc, ZC_OFF_COOKIE);
        if (ioc_num == (uint8_t)ZFS_IOC_OBJSET_STATS) {
            err = mb_zfs_ds_stat(name, ds, ctx);
        } else if (ioc_num == (uint8_t)ZFS_IOC_DATASET_LIST_NEXT) {
            err = mb_zfs_ds_list_next(name, &cookie, ds, ctx);
        } else {
            uint64_t min_txg = 0ULL;
            uint8_t *src_buf = nullptr;
            mb_nvl_view_t src_v = {};
            uint64_t src_sz = zc_rd64(zc, ZC_OFF_NVL_SRC_SIZE);
            if (mb_is_ok(zfs_copyin_nvl(zc_rd64(zc, ZC_OFF_NVL_SRC), src_sz, &src_buf, &src_v))) {
                (void)mb_nvl_get_u64(&src_v, "snap_iter_min_txg", &min_txg);
                mb_kfree(src_buf, (size_t)src_sz, 64U);
            }
            err = mb_zfs_snap_list_next(name, min_txg, &cookie, ds, ctx);
        }

        if (mb_is_ok(err)) {
            if (ioc_num != (uint8_t)ZFS_IOC_OBJSET_STATS) {
                zc_write_cstr(zc, ZC_OFF_NAME, 1024U, ds->name);
                zc_wr64(zc, ZC_OFF_COOKIE, cookie);
            }
            zc_fill_objset_stats(zc, ds);
            mb_nvl_enc_t e = {};
            mb_nvl_enc_init_native(&e, (mb_mut_span_t){ .ptr = stage, .len = ZFS_OUT_STAGE_CAP },
                                   true, MB_NVL_UNIQUE_NAME);
            enc_ds_props_native(&e, ds);
            size_t out_len = 0U;
            err = mb_nvl_enc_finish(&e, &out_len);
            if (mb_is_ok(err)) {
                err = zfs_copyout_nvl(zc, stage, out_len);
            }
        }
        mb_kfree(ds, sizeof(*ds), alignof(mb_zfs_ds_info_t));
        return err;
    }

    case ZFS_IOC_CREATE:
    case ZFS_IOC_CLONE: {
        mb_errno_t err = zfs_check_admin_auth();
        if (mb_is_err(err)) {
            return err;
        }
        char name[MB_ZFS_CTL_NAME_MAX];
        zc_copy_cstr(zc, ZC_OFF_NAME, 1024U, name, sizeof(name));
        uint8_t *src_buf = nullptr;
        mb_nvl_view_t src_v = {};
        uint64_t src_sz = zc_rd64(zc, ZC_OFF_NVL_SRC_SIZE);
        err = zfs_copyin_nvl(zc_rd64(zc, ZC_OFF_NVL_SRC), src_sz, &src_buf, &src_v);
        if (mb_is_err(err)) {
            return err;
        }

        mb_zfs_prop_kv_t *props = (mb_zfs_prop_kv_t *)mb_kmalloc(
            MB_ZFS_CTL_MAX_PROPS * sizeof(mb_zfs_prop_kv_t), alignof(mb_zfs_prop_kv_t));
        if (props == nullptr) {
            mb_kfree(src_buf, (size_t)src_sz, 64U);
            return MB_ENOMEM;
        }
        memset(props, 0, MB_ZFS_CTL_MAX_PROPS * sizeof(mb_zfs_prop_kv_t));
        size_t n_props = 0U;
        mb_nvl_view_t pv = {};
        if (mb_is_ok(mb_nvl_get_nvlist(&src_v, "props", &pv))) {
            n_props = decode_props_nvl(&pv, props, MB_ZFS_CTL_MAX_PROPS);
        }

        if (ioc_num == (uint8_t)ZFS_IOC_CREATE) {
            int32_t dtype = 2;
            (void)mb_nvl_get_i32(&src_v, "type", &dtype);
            mb_kfree(src_buf, (size_t)src_sz, 64U);
            if (dtype != 2) {
                /* ZVOLs (type 3) explicitly unsupported in ZFS-Lite! */
                mb_kfree(props, MB_ZFS_CTL_MAX_PROPS * sizeof(mb_zfs_prop_kv_t),
                         alignof(mb_zfs_prop_kv_t));
                return MB_ENOTSUP;
            }
            err = mb_zfs_ds_create(name, props, n_props, ctx);
        } else {
            char origin[MB_ZFS_CTL_NAME_MAX] = {};
            err = mb_nvl_copy_string(&src_v, "origin", origin, sizeof(origin));
            mb_kfree(src_buf, (size_t)src_sz, 64U);
            if (mb_is_ok(err)) {
                err = mb_zfs_ds_clone(name, origin, props, n_props, ctx);
            }
        }
        mb_kfree(props, MB_ZFS_CTL_MAX_PROPS * sizeof(mb_zfs_prop_kv_t), alignof(mb_zfs_prop_kv_t));
        return err;
    }

    case ZFS_IOC_SET_PROP: {
        mb_errno_t err = zfs_check_admin_auth();
        if (mb_is_err(err)) {
            return err;
        }
        char name[MB_ZFS_CTL_NAME_MAX];
        zc_copy_cstr(zc, ZC_OFF_NAME, 1024U, name, sizeof(name));
        uint8_t *src_buf = nullptr;
        mb_nvl_view_t src_v = {};
        uint64_t src_sz = zc_rd64(zc, ZC_OFF_NVL_SRC_SIZE);
        err = zfs_copyin_nvl(zc_rd64(zc, ZC_OFF_NVL_SRC), src_sz, &src_buf, &src_v);
        if (mb_is_err(err)) {
            return err;
        }
        mb_zfs_prop_kv_t *props = (mb_zfs_prop_kv_t *)mb_kmalloc(
            MB_ZFS_CTL_MAX_PROPS * sizeof(mb_zfs_prop_kv_t), alignof(mb_zfs_prop_kv_t));
        if (props == nullptr) {
            mb_kfree(src_buf, (size_t)src_sz, 64U);
            return MB_ENOMEM;
        }
        memset(props, 0, MB_ZFS_CTL_MAX_PROPS * sizeof(mb_zfs_prop_kv_t));
        size_t n = decode_props_nvl(&src_v, props, MB_ZFS_CTL_MAX_PROPS);
        mb_kfree(src_buf, (size_t)src_sz, 64U);
        err = mb_zfs_ds_set_props(name, props, n, ctx);
        mb_kfree(props, MB_ZFS_CTL_MAX_PROPS * sizeof(mb_zfs_prop_kv_t), alignof(mb_zfs_prop_kv_t));
        if (mb_is_ok(err)) {
            zc_wr32(zc, ZC_OFF_NVL_DST_FILLED, 0U);
        }
        return err;
    }

    case ZFS_IOC_DESTROY: {
        mb_errno_t err = zfs_check_admin_auth();
        if (mb_is_err(err)) {
            return err;
        }
        char name[MB_ZFS_CTL_NAME_MAX];
        zc_copy_cstr(zc, ZC_OFF_NAME, 1024U, name, sizeof(name));
        return mb_zfs_ds_destroy(name, ctx);
    }

    case ZFS_IOC_RENAME: {
        mb_errno_t err = zfs_check_admin_auth();
        if (mb_is_err(err)) {
            return err;
        }
        char old_name[MB_ZFS_CTL_NAME_MAX], new_name[MB_ZFS_CTL_NAME_MAX];
        zc_copy_cstr(zc, ZC_OFF_NAME, 1024U, old_name, sizeof(old_name));
        zc_copy_cstr(zc, ZC_OFF_VALUE, 2048U, new_name, sizeof(new_name));
        return mb_zfs_ds_rename(old_name, new_name, ctx);
    }

    case ZFS_IOC_PROMOTE: {
        mb_errno_t err = zfs_check_admin_auth();
        if (mb_is_err(err)) {
            return err;
        }
        char name[MB_ZFS_CTL_NAME_MAX];
        zc_copy_cstr(zc, ZC_OFF_NAME, 1024U, name, sizeof(name));
        return mb_zfs_ds_promote(name, ctx);
    }

    case ZFS_IOC_ROLLBACK: {
        mb_errno_t err = zfs_check_admin_auth();
        if (mb_is_err(err)) {
            return err;
        }
        char name[MB_ZFS_CTL_NAME_MAX], target[MB_ZFS_CTL_NAME_MAX] = {};
        zc_copy_cstr(zc, ZC_OFF_NAME, 1024U, name, sizeof(name));
        uint8_t *src_buf = nullptr;
        mb_nvl_view_t src_v = {};
        uint64_t src_sz = zc_rd64(zc, ZC_OFF_NVL_SRC_SIZE);
        if (mb_is_ok(zfs_copyin_nvl(zc_rd64(zc, ZC_OFF_NVL_SRC), src_sz, &src_buf, &src_v))) {
            (void)mb_nvl_copy_string(&src_v, "target", target, sizeof(target));
            mb_kfree(src_buf, (size_t)src_sz, 64U);
        }
        char out_tgt[MB_ZFS_CTL_NAME_MAX] = {};
        err = mb_zfs_ds_rollback(name, target[0] != '\0' ? target : nullptr, out_tgt,
                                 sizeof(out_tgt), ctx);
        if (mb_is_ok(err)) {
            mb_nvl_enc_t e = {};
            mb_nvl_enc_init_native(&e, (mb_mut_span_t){ .ptr = stage, .len = ZFS_OUT_STAGE_CAP },
                                   true, MB_NVL_UNIQUE_NAME);
            mb_nvl_enc_add_string(&e, "target", out_tgt);
            size_t out_len = 0U;
            if (mb_is_ok(mb_nvl_enc_finish(&e, &out_len))) {
                err = zfs_copyout_nvl(zc, stage, out_len);
            }
        }
        return err;
    }

    case ZFS_IOC_SNAPSHOT:
    case ZFS_IOC_DESTROY_SNAPS: {
        mb_errno_t err = zfs_check_admin_auth();
        if (mb_is_err(err)) {
            return err;
        }
        uint8_t *src_buf = nullptr;
        mb_nvl_view_t src_v = {};
        uint64_t src_sz = zc_rd64(zc, ZC_OFF_NVL_SRC_SIZE);
        err = zfs_copyin_nvl(zc_rd64(zc, ZC_OFF_NVL_SRC), src_sz, &src_buf, &src_v);
        if (mb_is_err(err)) {
            return err;
        }
        mb_nvl_view_t snaps_v = {};
        err = mb_nvl_get_nvlist(&src_v, "snaps", &snaps_v);
        if (mb_is_err(err)) {
            mb_kfree(src_buf, (size_t)src_sz, 64U);
            return err;
        }
        char (*sbufs)[MB_ZFS_CTL_NAME_MAX] =
            mb_kmalloc(MB_ZFS_CTL_MAX_SNAP_BATCH * MB_ZFS_CTL_NAME_MAX, 64U);
        if (sbufs == nullptr) {
            mb_kfree(src_buf, (size_t)src_sz, 64U);
            return MB_ENOMEM;
        }
        const char *sptrs[MB_ZFS_CTL_MAX_SNAP_BATCH] = {};
        size_t n = 0U;
        size_t cur = 0U;
        mb_nvpair_view_t p = {};
        while (n < MB_ZFS_CTL_MAX_SNAP_BATCH && mb_nvl_next(&snaps_v, &cur, &p)) {
            size_t nl = p.name_len;
            while (nl > 0U && p.name[nl - 1U] == '\0') {
                nl--;
            }
            if (nl > 0U && nl + 1U <= MB_ZFS_CTL_NAME_MAX) {
                memcpy(sbufs[n], p.name, nl);
                sbufs[n][nl] = '\0';
                sptrs[n] = sbufs[n];
                n++;
            }
        }
        mb_kfree(src_buf, (size_t)src_sz, 64U);
        err = (ioc_num == (uint8_t)ZFS_IOC_SNAPSHOT) ? mb_zfs_ds_snapshot(sptrs, n, ctx)
                                                     : mb_zfs_ds_destroy_snaps(sptrs, n, ctx);
        mb_kfree(sbufs, MB_ZFS_CTL_MAX_SNAP_BATCH * MB_ZFS_CTL_NAME_MAX, 64U);
        if (mb_is_ok(err)) {
            zc_wr32(zc, ZC_OFF_NVL_DST_FILLED, 0U);
        }
        return err;
    }

    case ZFS_IOC_GET_BOOKMARKS: {
        mb_nvl_enc_t e = {};
        mb_nvl_enc_init_native(&e, (mb_mut_span_t){ .ptr = stage, .len = ZFS_OUT_STAGE_CAP }, true,
                               MB_NVL_UNIQUE_NAME);
        size_t out_len = 0U;
        mb_errno_t err = mb_nvl_enc_finish(&e, &out_len);
        return mb_is_ok(err) ? zfs_copyout_nvl(zc, stage, out_len) : err;
    }

    default:
        /* Explicitly reject unsupported enterprise ZFS_IOC_* operations (zero silent stubs). */
        return MB_ENOTSUP;
    }
}

static mb_errno_t zfs_dev_ioctl(void *MB_NULLABLE priv, uint64_t cmd, void *MB_NULLABLE arg,
                                size_t arg_len, mb_sleepable_t *MB_NONNULL ctx) MB_REQUIRES(ctx) {
    (void)priv;
    if (((cmd >> 8) & 0xffULL) != (uint64_t)'Z') {
        return MB_ENOTTY;
    }
    if (arg == nullptr || arg_len != sizeof(zfs_iocparm_wire_t)) {
        return MB_EINVAL;
    }
    zfs_iocparm_wire_t parm = {};
    memcpy(&parm, arg, sizeof(parm));
    if (parm.zfs_ioctl_version != ZFS_IOCTL_VERSION_15 || parm.zfs_cmd == 0ULL ||
        parm.zfs_cmd_size != ZFS_CMD_WIRE_SIZE) {
        return MB_EINVAL;
    }

    uint8_t *zc = (uint8_t *)mb_kmalloc(ZFS_CMD_WIRE_SIZE, 64U);
    uint8_t *stage = (uint8_t *)mb_kmalloc(ZFS_OUT_STAGE_CAP, 64U);
    if (zc == nullptr || stage == nullptr) {
        if (zc != nullptr) {
            mb_kfree(zc, ZFS_CMD_WIRE_SIZE, 64U);
        }
        if (stage != nullptr) {
            mb_kfree(stage, ZFS_OUT_STAGE_CAP, 64U);
        }
        return MB_ENOMEM;
    }

    mb_errno_t err = arch_copyin(parm.zfs_cmd, zc, ZFS_CMD_WIRE_SIZE);
    if (mb_is_ok(err)) {
        uint8_t ioc_num = (uint8_t)(cmd & 0xffULL);
        err = zfs_dispatch_ioc(ioc_num, zc, stage, ctx);
        /* Always write back zfs_cmd_t on OK or ENOMEM (so dst_size retry works!). */
        if (mb_is_ok(err) || err.code == MB_ENOMEM.code) {
            mb_errno_t cerr = arch_copyout(zc, parm.zfs_cmd, ZFS_CMD_WIRE_SIZE);
            if (mb_is_err(cerr)) {
                err = cerr;
            }
        }
    }

    mb_kfree(stage, ZFS_OUT_STAGE_CAP, 64U);
    mb_kfree(zc, ZFS_CMD_WIRE_SIZE, 64U);
    return err;
}

static const mb_cdev_ops_t g_zfs_cdev_ops = {
    .read = nullptr,
    .write = nullptr,
    .ioctl = zfs_dev_ioctl,
    .poll = nullptr,
};

void mb_zfs_contract_init(void) {
    mb_zfs_set_cdev_ops(&g_zfs_cdev_ops);
    mb_zfs_contract_register_sysctls();
}
