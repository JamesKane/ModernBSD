/* SPDX-License-Identifier: BSD-2-Clause */
/* Copyright (c) 2026, James R Kane */
/*
 * panthor.ko: Loadable Native C23 Kernel Module wrapper for the Arm Mali-G720
 * CSF GPU driver (Track G4 + Track K1). Zero raw-boundary lines, strict build
 * ABI fingerprint, and lease-governed dynamic attach/detach.
 */

#include <core/kld.h>
#include <core/lease.h>
#include <drivers/accel.h>
#include <mb/log.h>
#include <mb_module_abi.h>

static bool g_attached_by_module = false;

static mb_errno_t panthor_mod_attach(mb_lease_t *MB_NONNULL lease,
                                     void *MB_NULLABLE *MB_NONNULL out_priv) {
    *out_priv = nullptr;
    mb_errno_t err = mb_panthor_rebind(lease);
    if (mb_is_ok(err)) {
        g_attached_by_module = true;
        mb_logf("  panthor.ko: attached Mali-G720 CSF driver dynamically\n");
        return MB_OK;
    }
    if (err.code == MB_EEXIST.code) {
        g_attached_by_module = false;
        mb_logf("  panthor.ko: Mali-G720 CSF driver already active (renderD128)\n");
        return MB_OK;
    }
    return err;
}

static mb_errno_t panthor_mod_quiesce(mb_lease_t *MB_NONNULL lease, void *MB_NULLABLE priv,
                                      bool force) {
    (void)lease;
    (void)priv;
    (void)force;
    if (g_attached_by_module) {
        uint32_t rem = 0U;
        (void)mb_panthor_unbind(&rem);
        g_attached_by_module = false;
        mb_logf("  panthor.ko: detached Mali-G720 CSF driver (ledger_rem=%u)\n", (unsigned int)rem);
    }
    return MB_OK;
}

static void panthor_mod_detach(mb_lease_t *MB_NONNULL lease, void *MB_NULLABLE priv) {
    (void)lease;
    (void)priv;
    if (g_attached_by_module) {
        uint32_t rem = 0U;
        (void)mb_panthor_unbind(&rem);
        g_attached_by_module = false;
        mb_logf("  panthor.ko: detached Mali-G720 CSF driver (ledger_rem=%u)\n", (unsigned int)rem);
    }
}

static const mb_module_ops_t g_panthor_mod_ops = {
    .attach = panthor_mod_attach,
    .quiesce = panthor_mod_quiesce,
    .detach = panthor_mod_detach,
};

MB_MODULE_DEFINE("panthor", 1U, MB_MOD_MISC, &g_panthor_mod_ops, nullptr, .dep_count = 0U);
