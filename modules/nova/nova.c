/* SPDX-License-Identifier: BSD-2-Clause */
/* Copyright (c) 2026, James R Kane */
/*
 * nova.ko: Loadable Native C23 Kernel Module for NVIDIA Ada Lovelace (AD104,
 * RTX 4070) & Blackwell (GB203, RTX 5070 Ti) (Track G7 + Charter D15 + K1).
 * Zero raw-boundary lines, strict W^X & ABI hash.
 */

#include <core/kld.h>
#include <core/lease.h>
#include <drivers/accel.h>
#include <mb/log.h>
#include <mb_module_abi.h>

static bool g_loaded = false;

static mb_errno_t nova_mod_attach(mb_lease_t *MB_NONNULL lease,
                                  void *MB_NULLABLE *MB_NONNULL out_priv) {
    *out_priv = nullptr;
    mb_errno_t err = mb_nova_module_load(lease);
    if (mb_is_ok(err)) {
        g_loaded = true;
        mb_logf("  nova.ko: attached NVIDIA Ada/Blackwell Nova driver\n");
    }
    return err;
}

static mb_errno_t nova_mod_quiesce(mb_lease_t *MB_NONNULL lease, void *MB_NULLABLE priv,
                                   bool force) {
    (void)lease;
    (void)priv;
    (void)force;
    if (g_loaded) {
        uint32_t rem = 0U;
        (void)mb_nova_module_unload(&rem);
        g_loaded = false;
        mb_logf("  nova.ko: detached NVIDIA Nova driver (ledger_rem=%u)\n", (unsigned int)rem);
    }
    return MB_OK;
}

static void nova_mod_detach(mb_lease_t *MB_NONNULL lease, void *MB_NULLABLE priv) {
    (void)nova_mod_quiesce(lease, priv, true);
}

static const mb_module_ops_t g_nova_mod_ops = {
    .attach = nova_mod_attach,
    .quiesce = nova_mod_quiesce,
    .detach = nova_mod_detach,
};

MB_MODULE_DEFINE("nova", 1U, MB_MOD_MISC, &g_nova_mod_ops, nullptr, .dep_count = 0U);
