/* SPDX-License-Identifier: BSD-2-Clause */
/* Copyright (c) 2026, James R Kane */
/*
 * amdgpu.ko: Loadable Native C23 Kernel Module for AMD Radeon RDNA2
 * (Raphael, Navi 22) and Southern Islands (Tahiti XT / FirePro D700) GPUs
 * (Track G5 + Track K1). Zero raw-boundary lines, strict W^X & ABI hash.
 */

#include <core/kld.h>
#include <core/lease.h>
#include <drivers/accel.h>
#include <mb/log.h>
#include <mb_module_abi.h>

static bool g_loaded = false;

static mb_errno_t amdgpu_mod_attach(mb_lease_t *MB_NONNULL lease,
                                    void *MB_NULLABLE *MB_NONNULL out_priv) {
    *out_priv = nullptr;
    mb_errno_t err = mb_radeon_module_load(lease);
    if (mb_is_ok(err)) {
        g_loaded = true;
        mb_logf("  amdgpu.ko: attached Radeon RDNA2 + Southern Islands driver\n");
    }
    return err;
}

static mb_errno_t amdgpu_mod_quiesce(mb_lease_t *MB_NONNULL lease, void *MB_NULLABLE priv,
                                     bool force) {
    (void)lease;
    (void)priv;
    (void)force;
    if (g_loaded) {
        uint32_t rem = 0U;
        (void)mb_radeon_module_unload(&rem);
        g_loaded = false;
        mb_logf("  amdgpu.ko: detached Radeon driver (ledger_rem=%u)\n", (unsigned int)rem);
    }
    return MB_OK;
}

static void amdgpu_mod_detach(mb_lease_t *MB_NONNULL lease, void *MB_NULLABLE priv) {
    (void)amdgpu_mod_quiesce(lease, priv, true);
}

static const mb_module_ops_t g_amdgpu_mod_ops = {
    .attach = amdgpu_mod_attach,
    .quiesce = amdgpu_mod_quiesce,
    .detach = amdgpu_mod_detach,
};

MB_MODULE_DEFINE("amdgpu", 1U, MB_MOD_MISC, &g_amdgpu_mod_ops, nullptr, .dep_count = 0U);
