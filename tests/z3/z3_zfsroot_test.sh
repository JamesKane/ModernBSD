#!/bin/sh
# SPDX-License-Identifier: BSD-2-Clause
# Copyright (c) 2026, James R Kane
# Track Z3 Phase C Guest Verification: Runs inside ModernBSD booted directly
# from Root-on-ZFS (zroot/ROOT/default) via unmodified stock FreeBSD loader.efi.
set -e
export PATH=/sbin:/bin:/usr/sbin:/usr/bin
trap 'echo "===Z3_ZFSROOT_END==="' EXIT

echo "=== Z3 Phase C: ModernBSD Root-on-ZFS Live Verification ==="

# 1. Verify root filesystem is ZFS (zroot/ROOT/default) and zfs.ko was preloaded
mount
mount | grep -q "zroot/ROOT/default on / (zfs"
kldstat
kldstat | grep -q zfs.ko
echo "Z3_ROOT_MOUNT_OK"

# 2. Verify zpool/zfs see zroot immediately
zpool status zroot
zfs list -t all -r zroot
echo "Z3_ROOT_ZPOOL_OK"

# 3. Unmodified stock FreeBSD bectl(8) Boot Environment workflow
bectl list
bectl create upgrade-test
bectl list | grep -q upgrade-test
bectl activate upgrade-test
bectl list
bectl activate default
bectl destroy -o upgrade-test
bectl list
echo "Z3_BECTL_OK"

# 4. Write a file on live ZFS root, verify persistence, check top + ARC stats
printf 'LIVE_ZFS_ROOT_WRITE_OK\n' > /root/z3_live.txt
sync
[ "$(cat /root/z3_live.txt)" = "LIVE_ZFS_ROOT_WRITE_OK" ]
sysctl kstat.zfs.misc.arcstats.size vfs.zfs.version.spa vfs.zfs.version.zpl vfs.zfs.lite.mode
top -b -n 1 | head -n 12
echo "Z3_ZFSROOT_ALL_OK"
echo "===Z3_ZFSROOT_END==="
