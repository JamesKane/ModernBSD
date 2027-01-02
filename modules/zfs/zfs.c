/* SPDX-License-Identifier: BSD-2-Clause */
/* Copyright (c) 2026, James R Kane */
/*
 * zfs.ko: Native C23 Loadable Kernel Module for ZFS-Lite (Track Z3 + Track K1,
 * docs/lld/zfs-control.md). Supports loader.efi preload, kldload zfs, kldstat,
 * EBUSY rejection while pools/mounts are active, and lease-clean kldunload zfs
 * (ledger_rem == 0). Zero raw-boundary lines, zero SPL, zero CDDL.
 */

#include <core/kld.h>
#include <core/lease.h>
#include <mb/log.h>
#include <mb_module_abi.h>
#include <services/fs.h>
#include <services/vfs.h>
#include <services/zfs_ctl.h>

static bool g_zfs_ko_attached = false;

static mb_errno_t zfs_ko_mount(const char *MB_NONNULL from, mb_vnode_t *MB_NONNULL covered,
                               const char *MB_NONNULL mountpoint, bool read_only,
                               mb_lease_t *MB_NONNULL mod_lease,
                               mb_mount_t *MB_NULLABLE *MB_NONNULL out_mnt) {
    (void)mod_lease;
    return mb_zfs_mount(from, covered, mountpoint, read_only, out_mnt);
}

static const mb_fs_ops_t g_zfs_fs_ops = {
    .fstype = "zfs",
    .mount = zfs_ko_mount,
};

static mb_errno_t zfs_mod_attach(mb_lease_t *MB_NONNULL lease,
                                 void *MB_NULLABLE *MB_NONNULL out_priv) {
    *out_priv = nullptr;
    mb_errno_t err = mb_zfs_module_load(lease);
    if (mb_is_ok(err)) {
        g_zfs_ko_attached = true;
        mb_logf("  zfs.ko: attached ZFS-Lite SPA v5000 (/dev/zfs + zfs filesystem)\n");
    }
    return err;
}

static mb_errno_t zfs_mod_quiesce(mb_lease_t *MB_NONNULL lease, void *MB_NULLABLE priv,
                                  bool force) {
    (void)lease;
    (void)priv;
    return mb_zfs_module_quiesce(force);
}

static void zfs_mod_detach(mb_lease_t *MB_NONNULL lease, void *MB_NULLABLE priv) {
    (void)lease;
    (void)priv;
    if (g_zfs_ko_attached) {
        mb_zfs_module_unload();
        g_zfs_ko_attached = false;
        mb_logf("  zfs.ko: detached ZFS-Lite (/dev/zfs revoked)\n");
    }
}

static const mb_module_ops_t g_zfs_mod_ops = {
    .attach = zfs_mod_attach,
    .quiesce = zfs_mod_quiesce,
    .detach = zfs_mod_detach,
};

MB_MODULE_DEFINE("zfs", 1U, MB_MOD_FS, &g_zfs_mod_ops, &g_zfs_fs_ops, .dep_count = 0U);
