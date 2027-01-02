/* SPDX-License-Identifier: BSD-2-Clause */
/* Copyright (c) 2026, James R Kane */
/*
 * Layer 6 ZFS-Lite Sysctl Projections: all 11 measured kstat.zfs.misc.arcstats.*
 * OIDs (queried by unmodified stock FreeBSD top(1)) plus vfs.zfs.* tunables
 * (docs/contract/zfs-desktop.tsv, docs/lld/zfs-control.md).
 * Zero raw-boundary lines.
 */

#include <contract/zfs.h>
#include <core/sysctl.h>
#include <services/zfs_ctl.h>

static mb_errno_t zfs_kstat_sysctl_handler(void *MB_NULLABLE opaque, uint32_t arg,
                                           mb_sysctl_req_t *MB_NONNULL req,
                                           mb_sleepable_t *MB_NONNULL ctx) MB_REQUIRES(ctx) {
    (void)opaque;
    (void)ctx;

    if (arg < 11U) {
        mb_zfs_arcstats_t st = {};
        mb_zfs_arcstats_snapshot(&st);
        switch (arg) {
        case 0U:
            return mb_sysctl_out_u64(req, st.size);
        case 1U:
            return mb_sysctl_out_u64(req, st.anon_size);
        case 2U:
            return mb_sysctl_out_u64(req, st.bonus_size);
        case 3U:
            return mb_sysctl_out_u64(req, st.compressed_size);
        case 4U:
            return mb_sysctl_out_u64(req, st.dbuf_size);
        case 5U:
            return mb_sysctl_out_u64(req, st.dnode_size);
        case 6U:
            return mb_sysctl_out_u64(req, st.hdr_size);
        case 7U:
            return mb_sysctl_out_u64(req, st.l2_hdr_size);
        case 8U:
            return mb_sysctl_out_u64(req, st.mfu_size);
        case 9U:
            return mb_sysctl_out_u64(req, st.mru_size);
        case 10U:
            return mb_sysctl_out_u64(req, st.uncompressed_size);
        default:
            return MB_ENOENT;
        }
    }

    switch (arg) {
    case 11U: /* vfs.zfs.compressed_arc_enabled */
        return mb_sysctl_out_i32(req, 0);
    case 12U: /* vfs.zfs.txg.timeout */ {
        int32_t cur = (int32_t)mb_zfs_txg_timeout_get();
        mb_errno_t err = mb_sysctl_out_i32(req, cur);
        if (mb_is_ok(err) && req->has_write) {
            int32_t nv = 0;
            if (!mb_sysctl_in_i32(req, &nv) || nv < 1) {
                return MB_EINVAL;
            }
            mb_zfs_txg_timeout_set((uint32_t)nv);
        }
        return err;
    }
    case 13U: /* vfs.zfs.dirty_data_max */ {
        uint64_t cur = mb_zfs_dirty_data_max_get();
        mb_errno_t err = mb_sysctl_out_u64(req, cur);
        if (mb_is_ok(err) && req->has_write && req->in_buf != nullptr &&
            req->in_len >= sizeof(uint64_t)) {
            uint64_t nv = 0ULL;
            memcpy(&nv, req->in_buf, sizeof(nv));
            mb_zfs_dirty_data_max_set(nv);
        }
        return err;
    }
    case 14U: /* vfs.zfs.trim.enabled */ {
        int32_t cur = mb_zfs_trim_enabled_get() ? 1 : 0;
        mb_errno_t err = mb_sysctl_out_i32(req, cur);
        if (mb_is_ok(err) && req->has_write) {
            int32_t nv = 0;
            if (!mb_sysctl_in_i32(req, &nv)) {
                return MB_EINVAL;
            }
            mb_zfs_trim_enabled_set(nv != 0);
        }
        return err;
    }
    default:
        return MB_ENOENT;
    }
}

void mb_zfs_contract_register_sysctls(void);

void mb_zfs_contract_register_sysctls(void) {
    static const mb_sysctl_desc_t k_descs[] = {
        { .name = "kstat.zfs.misc.arcstats.size",
          .descr = "ZFS-Lite total cached bytes (ZBC + L3 page cache)",
          .type = MB_SYSCTL_U64,
          .flags = MB_SYSCTL_RD,
          .handler = zfs_kstat_sysctl_handler,
          .arg = 0U },
        { .name = "kstat.zfs.misc.arcstats.anon_size",
          .descr = "ZFS-Lite anonymous dirty cache bytes",
          .type = MB_SYSCTL_U64,
          .flags = MB_SYSCTL_RD,
          .handler = zfs_kstat_sysctl_handler,
          .arg = 1U },
        { .name = "kstat.zfs.misc.arcstats.bonus_size",
          .descr = "ZFS-Lite cached dnode bonus bytes",
          .type = MB_SYSCTL_U64,
          .flags = MB_SYSCTL_RD,
          .handler = zfs_kstat_sysctl_handler,
          .arg = 2U },
        { .name = "kstat.zfs.misc.arcstats.compressed_size",
          .descr = "ZFS-Lite ZBC compressed metadata bytes",
          .type = MB_SYSCTL_U64,
          .flags = MB_SYSCTL_RD,
          .handler = zfs_kstat_sysctl_handler,
          .arg = 3U },
        { .name = "kstat.zfs.misc.arcstats.dbuf_size",
          .descr = "ZFS-Lite ZBC metadata buffer bytes",
          .type = MB_SYSCTL_U64,
          .flags = MB_SYSCTL_RD,
          .handler = zfs_kstat_sysctl_handler,
          .arg = 4U },
        { .name = "kstat.zfs.misc.arcstats.dnode_size",
          .descr = "ZFS-Lite cached dnode bytes",
          .type = MB_SYSCTL_U64,
          .flags = MB_SYSCTL_RD,
          .handler = zfs_kstat_sysctl_handler,
          .arg = 5U },
        { .name = "kstat.zfs.misc.arcstats.hdr_size",
          .descr = "ZFS-Lite ZBC header bytes",
          .type = MB_SYSCTL_U64,
          .flags = MB_SYSCTL_RD,
          .handler = zfs_kstat_sysctl_handler,
          .arg = 6U },
        { .name = "kstat.zfs.misc.arcstats.l2_hdr_size",
          .descr = "ZFS-Lite L2ARC header bytes (always 0)",
          .type = MB_SYSCTL_U64,
          .flags = MB_SYSCTL_RD,
          .handler = zfs_kstat_sysctl_handler,
          .arg = 7U },
        { .name = "kstat.zfs.misc.arcstats.mfu_size",
          .descr = "ZFS-Lite frequently-used cache bytes",
          .type = MB_SYSCTL_U64,
          .flags = MB_SYSCTL_RD,
          .handler = zfs_kstat_sysctl_handler,
          .arg = 8U },
        { .name = "kstat.zfs.misc.arcstats.mru_size",
          .descr = "ZFS-Lite recently-used cache bytes",
          .type = MB_SYSCTL_U64,
          .flags = MB_SYSCTL_RD,
          .handler = zfs_kstat_sysctl_handler,
          .arg = 9U },
        { .name = "kstat.zfs.misc.arcstats.uncompressed_size",
          .descr = "ZFS-Lite uncompressed cached bytes",
          .type = MB_SYSCTL_U64,
          .flags = MB_SYSCTL_RD,
          .handler = zfs_kstat_sysctl_handler,
          .arg = 10U },
        { .name = "vfs.zfs.compressed_arc_enabled",
          .descr = "ZFS-Lite compressed ARC disabled (unified L3 page cache)",
          .type = MB_SYSCTL_INT,
          .flags = MB_SYSCTL_RD,
          .handler = zfs_kstat_sysctl_handler,
          .arg = 11U },
        { .name = "vfs.zfs.txg.timeout",
          .descr = "ZFS-Lite maximum seconds between TXG syncs",
          .type = MB_SYSCTL_INT,
          .flags = MB_SYSCTL_RD | MB_SYSCTL_WR,
          .handler = zfs_kstat_sysctl_handler,
          .arg = 12U },
        { .name = "vfs.zfs.dirty_data_max",
          .descr = "ZFS-Lite desktop dirty data cap in bytes",
          .type = MB_SYSCTL_U64,
          .flags = MB_SYSCTL_RD | MB_SYSCTL_WR,
          .handler = zfs_kstat_sysctl_handler,
          .arg = 13U },
        { .name = "vfs.zfs.trim.enabled",
          .descr = "ZFS-Lite SSD MB_BIO_DELETE TRIM enabled",
          .type = MB_SYSCTL_INT,
          .flags = MB_SYSCTL_RD | MB_SYSCTL_WR,
          .handler = zfs_kstat_sysctl_handler,
          .arg = 14U },
    };
    for (size_t i = 0U; i < sizeof(k_descs) / sizeof(k_descs[0]); i++) {
        (void)mb_sysctl_register(&k_descs[i], nullptr);
    }
}
