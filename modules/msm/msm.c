/* SPDX-License-Identifier: BSD-2-Clause */
/* Copyright (c) 2026, James R Kane */
/*
 * msm.ko: Loadable Native C23 Kernel Module for Qualcomm Adreno 690 GPU &
 * SC8280XP MDSS v8.1 Display (Radxa Dragon Q8B, Track G6 + Track K1).
 * Zero raw-boundary lines, strict W^X & ABI hash.
 */

#include <core/kld.h>
#include <core/lease.h>
#include <drivers/accel.h>
#include <mb/log.h>
#include <mb_module_abi.h>

static bool g_loaded = false;

static mb_errno_t msm_mod_attach(mb_lease_t *MB_NONNULL lease,
                                 void *MB_NULLABLE *MB_NONNULL out_priv) {
    *out_priv = nullptr;
    mb_errno_t err = mb_adreno_module_load(lease);
    if (mb_is_ok(err)) {
        g_loaded = true;
        mb_logf("  msm.ko: attached Qualcomm Adreno 690 + MDSS v8.1 driver\n");
    }
    return err;
}

static mb_errno_t msm_mod_quiesce(mb_lease_t *MB_NONNULL lease, void *MB_NULLABLE priv,
                                  bool force) {
    (void)lease;
    (void)priv;
    (void)force;
    if (g_loaded) {
        uint32_t rem = 0U;
        (void)mb_adreno_module_unload(&rem);
        g_loaded = false;
        mb_logf("  msm.ko: detached Adreno 690 + MDSS driver (ledger_rem=%u)\n", (unsigned int)rem);
    }
    return MB_OK;
}

static void msm_mod_detach(mb_lease_t *MB_NONNULL lease, void *MB_NULLABLE priv) {
    (void)msm_mod_quiesce(lease, priv, true);
}

static const mb_module_ops_t g_msm_mod_ops = {
    .attach = msm_mod_attach,
    .quiesce = msm_mod_quiesce,
    .detach = msm_mod_detach,
};

MB_MODULE_DEFINE("msm", 1U, MB_MOD_MISC, &g_msm_mod_ops, nullptr, .dep_count = 0U);
