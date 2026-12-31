#!/bin/sh
# SPDX-License-Identifier: BSD-2-Clause
# Copyright (c) 2026, James R Kane
# Phase B Stock Audit: Real stock FreeBSD 16 verifies zrw after 2 SIGKILL
# power-cuts + ModernBSD ZIL recovery (zpool import -f, scrub -w, zdb -c -b).
set -e
export PATH=/sbin:/bin:/usr/sbin:/usr/bin

mount -t tmpfs tmpfs /tmp
kldload zfs

echo "===Z2_STOCK_PC_BEGIN==="
mkdir -p /tmp/verify
zpool import -f -d /dev -R /tmp/verify zrw
zfs mount -a || true
ZRW_MP=$(zfs get -H -o value mountpoint zrw)

[ "$(cat "$ZRW_MP/stock_base.txt")" = "STOCK_FREEBSD16_BASELINE_FILE" ]
[ "$(cat "$ZRW_MP/pc_txg_r1.txt")" = "TXG_COMMIT_ROUND_1" ]
[ "$(cat "$ZRW_MP/pc_zil_r1.txt")" = "ZIL_DURABLE_ROUND_1_OK" ]
[ "$(cat "$ZRW_MP/pc_txg_r2.txt")" = "TXG_COMMIT_ROUND_2" ]
[ "$(cat "$ZRW_MP/pc_zil_r2.txt")" = "ZIL_DURABLE_ROUND_2_OK" ]

zpool scrub -w zrw
zpool status zrw
zpool status zrw | grep -q "errors: No known data errors"
zpool status -x zrw | grep -q "healthy"

zpool export zrw
zdb -e -p /dev -c -b zrw

echo "Z2_STOCK_PC_OK"
echo "===Z2_STOCK_PC_END==="
