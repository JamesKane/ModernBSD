#!/bin/sh
# SPDX-License-Identifier: BSD-2-Clause
# Track K1 in-guest inspection: verifies stock kldstat(8), kldload(8),
# kldunload(8), sysctl kern.mb.modules.*, and runs k_mod_test.
set -eu

echo "=== kldstat (initial with preloaded mb_preload_drv.ko) ==="
kldstat -v

echo "=== sysctl kern.module_path / kern.mb.modules ==="
sysctl kern.module_path kern.mb.foreign_modules kern.mb.modules.loaded kern.mb.modules.preloaded kern.mb.modules.abi_hash

echo "=== running /mb/k_mod_test ==="
/mb/k_mod_test

echo "=== verifying stock kldload(8) / kldstat(8) / kldunload(8) CLI ==="
kldload mb_sample_drv
kldstat -n mb_sample_drv
kldunload mb_sample_drv

echo "=== final sysctl kern.mb.modules ==="
sysctl kern.mb.modules.loaded kern.mb.modules.total_loads kern.mb.modules.total_unloads kern.mb.modules.abi_rejections kern.mb.modules.last_unload_ledger_rem

echo "=== TRACK_K_INSPECT_OK ==="
