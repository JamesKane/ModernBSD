#!/bin/sh
# SPDX-License-Identifier: BSD-2-Clause
# Copyright (c) 2026, James R Kane
# Phase C: Forced mirror leg 0 unbind (vtbd2) under active RW load.
set -e
trap 'echo "===Z2_UNBIND_RW_END==="' EXIT
export PATH=/sbin:/bin:/usr/sbin:/usr/bin

echo "===Z2_UNBIND_RW_BEGIN==="

mkdir -p /mnt/zmirrw
mount -t zfs zmirrw /mnt/zmirrw

# Start active RW writer loop on mirror pool in background
(
    i=0
    while [ $i -lt 25 ]; do
        printf 'ACTIVE_MIRROR_WRITE_%03d\n' "$i" > "/mnt/zmirrw/active_${i}.txt"
        i=$((i + 1))
    done
) &
WPID=$!

# Force 10-step lease unbind + GEOM orphan on mirror leg 0 (vtbd2 = unit 2) mid-write!
out=$(sysctl -n debug.mb.force_unbind_blk=2)
rem=$(sysctl -n debug.mb.force_unbind_blk)
echo "force_unbind_blk_unit2: out='$out' ledger_rem=$rem"
[ "$rem" = "0" ]

wait "$WPID"

# Continue writing & committing TXGs cleanly on surviving leg 1 (vtbd3)!
txg_before=$(sysctl -n vfs.zfs.rw.txg_commits)
printf 'SURVIVED_LEG0_UNBIND_OK\n' > /mnt/zmirrw/after_unbind.txt
sysctl vfs.zfs.txg.sync=1
txg_after=$(sysctl -n vfs.zfs.rw.txg_commits)
echo "txg_commits: before=$txg_before after=$txg_after"
[ "$txg_after" -gt "$txg_before" ]

got=$(cat /mnt/zmirrw/after_unbind.txt)
[ "$got" = "SURVIVED_LEG0_UNBIND_OK" ]

umount /mnt/zmirrw

echo "Z2_UNBIND_RW_OK"
echo "===Z2_UNBIND_RW_END==="
