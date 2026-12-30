/* SPDX-License-Identifier: BSD-2-Clause */
/* Copyright (c) 2026, James R Kane */
/*
 * Native C23 dependent driver module (mb_dep_drv.ko).
 * Declares dependency on `mb_sample_drv`, resolves and calls its exported
 * `mb_sample_drv_ping()` symbol across modules, and publishes /dev/mb_dep0.
 * Zero raw-boundary lines.
 */

#include <core/kld.h>
#include <core/lease.h>
#include <mb/log.h>
#include <mb/mem.h>
#include <mb_module_abi.h>
#include <services/vfs.h>

extern uint32_t mb_sample_drv_ping(uint32_t input);

static mb_errno_t dep_read(void *MB_NULLABLE priv, uint64_t offset, void *MB_NONNULL buf,
                           size_t len, size_t *MB_NONNULL out_read,
                           mb_sleepable_t *MB_NONNULL ctx) {
    (void)priv;
    (void)ctx;
    uint32_t r = mb_sample_drv_ping(0x1234U);
    char tmp[64] = {};
    mb_snprintf(tmp, sizeof(tmp), "dep_ping=0x%08x\n", (unsigned int)r);
    size_t slen = strlen(tmp);
    if (offset >= slen) {
        *out_read = 0U;
        return MB_OK;
    }
    size_t avail = slen - (size_t)offset;
    size_t n = (avail < len) ? avail : len;
    memcpy(buf, tmp + offset, n);
    *out_read = n;
    return MB_OK;
}

static const mb_cdev_ops_t g_dep_cdev_ops = {
    .read = dep_read,
    .write = nullptr,
    .ioctl = nullptr,
    .poll = nullptr,
};

static mb_errno_t dep_attach(mb_lease_t *MB_NONNULL lease, void *MB_NULLABLE *MB_NONNULL out_priv) {
    *out_priv = nullptr;
    uint32_t probe = mb_sample_drv_ping(0x100U);
    mb_errno_t err = mb_devfs_register_cdev("mb_dep0", 0444U, &g_dep_cdev_ops, nullptr, lease);
    if (mb_is_ok(err)) {
        mb_logf("  mb_dep_drv: attached /dev/mb_dep0 (cross-mod ping=0x%08x)\n",
                (unsigned int)probe);
    }
    return err;
}

static void dep_detach(mb_lease_t *MB_NONNULL lease, void *MB_NULLABLE priv) {
    (void)lease;
    (void)priv;
    mb_logf("  mb_dep_drv: detached /dev/mb_dep0\n");
}

static const mb_module_ops_t g_dep_ops = {
    .attach = dep_attach,
    .quiesce = nullptr,
    .detach = dep_detach,
};

MB_MODULE_DEFINE("mb_dep_drv", 1U, MB_MOD_MISC, &g_dep_ops, nullptr, .dep_count = 1U,
                 .deps = { "mb_sample_drv" });
