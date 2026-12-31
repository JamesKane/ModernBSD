#!/bin/sh
# SPDX-License-Identifier: BSD-2-Clause
# Copyright (c) 2026, James R Kane
# Phase B: ModernBSD post-SIGKILL power-cut recovery & ZIL replay verification.
set -e
trap 'echo "===Z2_PC_RECOVER_END==="' EXIT
export PATH=/sbin:/bin:/usr/sbin:/usr/bin

echo "===Z2_PC_RECOVER_BEGIN==="

mkdir -p /mnt/zrw
mount -t zfs zrw /mnt/zrw

replays=$(sysctl -n vfs.zfs.rw.zil_replays)
echo "zil_replays=$replays"
[ "$replays" -ge 1 ]

t1=$(cat /mnt/zrw/pc_txg_r1.txt)
z1=$(cat /mnt/zrw/pc_zil_r1.txt)
t2=$(cat /mnt/zrw/pc_txg_r2.txt)
z2=$(cat /mnt/zrw/pc_zil_r2.txt)
echo "r1: txg=$t1 zil=$z1"
echo "r2: txg=$t2 zil=$z2"

[ "$t1" = "TXG_COMMIT_ROUND_1" ]
[ "$z1" = "ZIL_DURABLE_ROUND_1_OK" ]
[ "$t2" = "TXG_COMMIT_ROUND_2" ]
[ "$z2" = "ZIL_DURABLE_ROUND_2_OK" ]

# Also verify the baseline stock file survived every SIGKILL!
base=$(cat /mnt/zrw/stock_base.txt)
[ "$base" = "STOCK_FREEBSD16_BASELINE_FILE" ]

sysctl vfs.zfs.txg.sync=1
umount /mnt/zrw

echo "Z2_PC_RECOVER_OK"
echo "===Z2_PC_RECOVER_END==="
