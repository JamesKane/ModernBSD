/* SPDX-License-Identifier: BSD-2-Clause */
/* Copyright (c) 2026, James R Kane */
/*
 * Native C23 preloaded driver module (mb_preload_drv.ko).
 * Preloaded by stock FreeBSD loader.efi via /boot/loader.conf
 * (`mb_preload_drv_load="YES"`), publishes /dev/mb_preload0 under its module
 * lease, and supports clean runtime kldunload. Zero raw-boundary lines.
 */

#include <core/kld.h>
#include <core/lease.h>
#include <mb/log.h>
#include <mb/mem.h>
#include <mb_module_abi.h>
#include <services/vfs.h>

static const char k_banner[] = "ModernBSD preloaded native C23 module OK\n";

static mb_errno_t preload_read(void *MB_NULLABLE priv, uint64_t offset, void *MB_NONNULL buf,
                               size_t len, size_t *MB_NONNULL out_read,
                               mb_sleepable_t *MB_NONNULL ctx) {
    (void)priv;
    (void)ctx;
    size_t blen = sizeof(k_banner) - 1U;
    if (offset >= blen) {
        *out_read = 0U;
        return MB_OK;
    }
    size_t avail = blen - (size_t)offset;
    size_t n = (avail < len) ? avail : len;
    memcpy(buf, k_banner + offset, n);
    *out_read = n;
    return MB_OK;
}

static const mb_cdev_ops_t g_preload_cdev_ops = {
    .read = preload_read,
    .write = nullptr,
    .ioctl = nullptr,
    .poll = nullptr,
};

static mb_errno_t preload_attach(mb_lease_t *MB_NONNULL lease,
                                 void *MB_NULLABLE *MB_NONNULL out_priv) {
    *out_priv = nullptr;
    mb_errno_t err = mb_devfs_register_cdev("mb_preload0", 0444U, &g_preload_cdev_ops, nullptr,
                                            lease);
    if (mb_is_ok(err)) {
        mb_logf("  mb_preload_drv: attached /dev/mb_preload0\n");
    }
    return err;
}

static void preload_detach(mb_lease_t *MB_NONNULL lease, void *MB_NULLABLE priv) {
    (void)lease;
    (void)priv;
    mb_logf("  mb_preload_drv: detached /dev/mb_preload0\n");
}

static const mb_module_ops_t g_preload_ops = {
    .attach = preload_attach,
    .quiesce = nullptr,
    .detach = preload_detach,
};

MB_MODULE_DEFINE("mb_preload_drv", 1U, MB_MOD_MISC, &g_preload_ops, nullptr, .dep_count = 0U);
