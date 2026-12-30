/* SPDX-License-Identifier: BSD-2-Clause */
/* Copyright (c) 2026, James R Kane */
/*
 * Layer 5 Kernel Module Service Bridge (docs/lld/module-linking.md).
 * Connects core/kld to VFS file loading, dynamic filesystem registration,
 * dynamic PCI driver registration, and devctl events. Zero raw-boundary lines.
 */

#include <core/kld.h>
#include <core/mem.h>
#include <drivers/pci.h>
#include <mb/mem.h>
#include <services/event.h>
#include <services/kld.h>
#include <services/vfs.h>

constexpr size_t KLD_MAX_FILE_BYTES = 16U * 1024U * 1024U;

static mb_errno_t vfs_kld_read_file(const char *MB_NONNULL path,
                                    uint8_t *MB_NULLABLE *MB_NONNULL out_buf,
                                    size_t *MB_NONNULL out_len, mb_sleepable_t *MB_NONNULL ctx)
    MB_REQUIRES(ctx) {
    *out_buf = nullptr;
    *out_len = 0U;

    mb_vnode_t *vp = nullptr;
    mb_errno_t err = mb_vfs_lookup_at(nullptr, path, true, &vp);
    if (mb_is_err(err) || vp == nullptr) {
        return mb_is_err(err) ? err : MB_ENOENT;
    }
    if (vp->vtype != MB_VREG || vp->ops->getattr == nullptr || vp->ops->read == nullptr) {
        mb_vnode_release(vp);
        return MB_ENOEXEC;
    }
    mb_vattr_t va = {};
    err = vp->ops->getattr(vp, &va);
    if (mb_is_err(err) || va.size < 64ULL || va.size > KLD_MAX_FILE_BYTES) {
        mb_vnode_release(vp);
        return mb_is_err(err) ? err : MB_ENOEXEC;
    }

    size_t total = (size_t)va.size;
    uint8_t *buf = (uint8_t *)mb_kmalloc(total, 64U);
    if (buf == nullptr) {
        mb_vnode_release(vp);
        return MB_ENOMEM;
    }

    size_t got_total = 0U;
    while (got_total < total) {
        size_t chunk = 0U;
        err = vp->ops->read(vp, got_total, buf + got_total, total - got_total, &chunk, ctx);
        if (mb_is_err(err)) {
            mb_kfree(buf, total, 64U);
            mb_vnode_release(vp);
            return err;
        }
        if (chunk == 0U) {
            break;
        }
        got_total += chunk;
    }
    mb_vnode_release(vp);

    if (got_total < 64U) {
        mb_kfree(buf, total, 64U);
        return MB_ENOEXEC;
    }
    *out_buf = buf;
    *out_len = total;
    return MB_OK;
}

static mb_errno_t fs_subsys_attach(const char *MB_NONNULL mod_name, mb_lease_t *MB_NONNULL lease,
                                   const void *MB_NONNULL subsys_ops,
                                   void *MB_NULLABLE *MB_NONNULL out_handle) {
    (void)mod_name;
    const mb_fs_ops_t *fops = (const mb_fs_ops_t *)subsys_ops;
    mb_errno_t err = mb_vfs_register_fs(fops, lease);
    if (mb_is_ok(err)) {
        *out_handle = (void *)(uintptr_t)fops;
    }
    return err;
}

static mb_errno_t fs_subsys_quiesce(const char *MB_NONNULL mod_name, mb_lease_t *MB_NONNULL lease,
                                    void *MB_NULLABLE handle, bool force,
                                    mb_sleepable_t *MB_NONNULL ctx) MB_REQUIRES(ctx) {
    (void)mod_name;
    (void)lease;
    (void)ctx;
    const mb_fs_ops_t *fops = (const mb_fs_ops_t *)handle;
    if (fops == nullptr) {
        return MB_OK;
    }
    if (!force && mb_vfs_fs_active_mounts(fops->fstype) > 0U) {
        return MB_EBUSY;
    }
    return MB_OK;
}

static void fs_subsys_detach(const char *MB_NONNULL mod_name, mb_lease_t *MB_NONNULL lease,
                             void *MB_NULLABLE handle, bool force, mb_sleepable_t *MB_NONNULL ctx)
    MB_REQUIRES(ctx) {
    (void)mod_name;
    (void)lease;
    const mb_fs_ops_t *fops = (const mb_fs_ops_t *)handle;
    if (fops != nullptr) {
        (void)mb_vfs_unregister_fs(fops->fstype, force, ctx);
    }
}

static const mb_kld_subsys_ops_t g_fs_subsys_ops = {
    .attach = fs_subsys_attach,
    .quiesce = fs_subsys_quiesce,
    .detach = fs_subsys_detach,
};

static mb_errno_t drv_subsys_attach(const char *MB_NONNULL mod_name, mb_lease_t *MB_NONNULL lease,
                                    const void *MB_NONNULL subsys_ops,
                                    void *MB_NULLABLE *MB_NONNULL out_handle) {
    (void)mod_name;
    const mb_pci_driver_ops_t *pops = (const mb_pci_driver_ops_t *)subsys_ops;
    mb_errno_t err = mb_pci_register_driver(pops, lease);
    if (mb_is_ok(err)) {
        *out_handle = (void *)(uintptr_t)pops;
    }
    return err;
}

static void drv_subsys_detach(const char *MB_NONNULL mod_name, mb_lease_t *MB_NONNULL lease,
                              void *MB_NULLABLE handle, bool force, mb_sleepable_t *MB_NONNULL ctx)
    MB_REQUIRES(ctx) {
    (void)mod_name;
    (void)lease;
    (void)force;
    (void)ctx;
    const mb_pci_driver_ops_t *pops = (const mb_pci_driver_ops_t *)handle;
    if (pops != nullptr) {
        mb_pci_unregister_driver(pops);
    }
}

static const mb_kld_subsys_ops_t g_drv_subsys_ops = {
    .attach = drv_subsys_attach,
    .quiesce = nullptr,
    .detach = drv_subsys_detach,
};

void mb_kld_service_init(void) {
    mb_kld_init();
    mb_kld_set_file_reader(vfs_kld_read_file);
    mb_kld_set_notify_cb(mb_devctl_notify);
    mb_kld_register_subsys(MB_MOD_FS, &g_fs_subsys_ops);
    mb_kld_register_subsys(MB_MOD_DRIVER, &g_drv_subsys_ops);
}
