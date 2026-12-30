/* SPDX-License-Identifier: BSD-2-Clause */
/* Copyright (c) 2026, James R Kane */
/*
 * Native C23 negative-test module (mb_bad_abi.ko).
 * Deliberately carries a mismatched build-time ABI fingerprint so live kldload
 * verifies strict ENOEXEC rejection before relocating or running module code.
 * Zero raw-boundary lines.
 */

#include <core/kld.h>
#include <mb_module_abi.h>

static mb_errno_t bad_attach(mb_lease_t *MB_NONNULL lease, void *MB_NULLABLE *MB_NONNULL out_priv) {
    (void)lease;
    *out_priv = nullptr;
    return MB_OK;
}

static void bad_detach(mb_lease_t *MB_NONNULL lease, void *MB_NULLABLE priv) {
    (void)lease;
    (void)priv;
}

static const mb_module_ops_t g_bad_ops = {
    .attach = bad_attach,
    .quiesce = nullptr,
    .detach = bad_detach,
};

extern const mb_module_desc_t mb_module_desc;
const mb_module_desc_t mb_module_desc
    __attribute__((used, section(".mb_module"), visibility("default"))) = {
        .magic = MB_MODULE_MAGIC,
        .desc_version = MB_MODULE_DESC_VERSION,
        .abi_hash = MB_MODULE_ABI_HASH ^ 0xdeadbeef12345678ULL,
        .mod_version = 1U,
        .kind = MB_MOD_MISC,
        .flags = 0U,
        .dep_count = 0U,
        .name = "mb_bad_abi",
        .ops = &g_bad_ops,
        .subsys_ops = nullptr,
    };
