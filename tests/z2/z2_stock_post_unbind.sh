#!/bin/sh
# SPDX-License-Identifier: BSD-2-Clause
# Copyright (c) 2026, James R Kane
# Phase C Stock Audit: Real stock FreeBSD 16 imports surviving mirror leg 1 alone
# (DEGRADED mirror) after forced leg 0 unbind, verifies data & scrubs 0 errors!
set -e
export PATH=/sbin:/bin:/usr/sbin:/usr/bin

mount -t tmpfs tmpfs /tmp
kldload zfs

echo "===Z2_STOCK_UNBIND_BEGIN==="
mkdir -p /tmp/verify
zpool import -f -d /dev -R /tmp/verify zmirrw
zfs mount -a || true
ZMIR_MP=$(zfs get -H -o value mountpoint zmirrw)

[ "$(cat "$ZMIR_MP/after_unbind.txt")" = "SURVIVED_LEG0_UNBIND_OK" ]
[ "$(cat "$ZMIR_MP/active_24.txt")" = "ACTIVE_MIRROR_WRITE_024" ]

zpool scrub -w zmirrw
zpool status zmirrw
zpool status zmirrw | grep -q "errors: No known data errors"

zpool export zmirrw
echo "Z2_STOCK_UNBIND_OK"
echo "===Z2_STOCK_UNBIND_END==="
