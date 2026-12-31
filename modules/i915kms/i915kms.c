/* SPDX-License-Identifier: BSD-2-Clause */
/* Copyright (c) 2026, James R Kane */
/*
 * i915kms.ko: Loadable Native C23 Kernel Module for Intel Gen 9.5 Graphics
 * (UHD Graphics 630 / Coffee Lake & Kaby Lake) (Track G8 + Track K1).
 * Named `i915kms` so FreeBSD's `kld_list="i915kms"` works unmodified.
 * Zero raw-boundary lines, strict W^X & ABI hash.
 */

#include <core/kld.h>
#include <core/lease.h>
#include <drivers/accel.h>
#include <mb/log.h>
#include <mb_module_abi.h>

static bool g_loaded = false;

static mb_errno_t i915kms_mod_attach(mb_lease_t *MB_NONNULL lease,
                                     void *MB_NULLABLE *MB_NONNULL out_priv) {
    *out_priv = nullptr;
    mb_errno_t err = mb_i915_module_load(lease);
    if (mb_is_ok(err)) {
        g_loaded = true;
        mb_logf("  i915kms.ko: attached Intel Gen 9.5 UHD 630 driver\n");
    }
    return err;
}

static mb_errno_t i915kms_mod_quiesce(mb_lease_t *MB_NONNULL lease, void *MB_NULLABLE priv,
                                      bool force) {
    (void)lease;
    (void)priv;
    (void)force;
    if (g_loaded) {
        uint32_t rem = 0U;
        (void)mb_i915_module_unload(&rem);
        g_loaded = false;
        mb_logf("  i915kms.ko: detached Intel Gen 9.5 driver (ledger_rem=%u)\n", (unsigned int)rem);
    }
    return MB_OK;
}

static void i915kms_mod_detach(mb_lease_t *MB_NONNULL lease, void *MB_NULLABLE priv) {
    (void)i915kms_mod_quiesce(lease, priv, true);
}

static const mb_module_ops_t g_i915kms_mod_ops = {
    .attach = i915kms_mod_attach,
    .quiesce = i915kms_mod_quiesce,
    .detach = i915kms_mod_detach,
};

MB_MODULE_DEFINE("i915kms", 1U, MB_MOD_MISC, &g_i915kms_mod_ops, nullptr, .dep_count = 0U);
