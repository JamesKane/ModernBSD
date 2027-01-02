#!/bin/sh
# SPDX-License-Identifier: BSD-2-Clause
# Copyright (c) 2026, James R Kane
# Track Z3 Phase A: Native zfs.ko + Unmodified Stock FreeBSD 16 zpool/zfs/top/sysctl CLI
set -e
export PATH=/sbin:/bin:/usr/sbin:/usr/bin
trap 'echo "===Z3_PHASE_A_END==="' EXIT

echo "=== Z3 Phase A: Native zfs.ko & Stock FreeBSD 16 CLI ==="

# 1. Load native zfs.ko via stock kldload and verify /dev/zfs appears
kldload zfs
kldstat | grep -q zfs.ko
ls -l /dev/zfs
echo "Z3_KLDLOAD_OK"

# 2. zpool create (single-disk vtbd1) + pool admin commands
mkdir -p /mnt/tp /mnt/tmir
zpool create -f -m /mnt/tp tp /dev/vtbd1
zpool list
zpool status tp
zpool get all tp | head -n 20
zpool set comment="modernbsd-z3" tp
cval="$(zpool get -H -o value comment tp)"
echo "comment=$cval"
[ "$cval" = "modernbsd-z3" ]
zpool scrub -w tp
zpool trim -w tp
zpool history tp | head -n 10
echo "Z3_ZPOOL_SINGLE_OK"

# 3. 2-way mirror create + write + scrub + destroy
zpool create -f -m /mnt/tmir tmir mirror /dev/vtbd2 /dev/vtbd3
zpool status tmir
printf 'MIRROR_Z3_OK\n' > /mnt/tmir/mirror.txt
sync
zpool scrub -w tmir
[ "$(cat /mnt/tmir/mirror.txt)" = "MIRROR_Z3_OK" ]
zpool destroy -f tmir
echo "Z3_ZPOOL_MIRROR_OK"

# 4. Dataset lifecycle: create, set/get, mount/umount, snapshot, rollback, clone, rename, promote, destroy
zfs create tp/fs1
zfs set compression=lz4 tp/fs1
comp_v="$(zfs get -H -o value compression tp/fs1)"
echo "tp/fs1 compression=$comp_v"
[ "$comp_v" = "lz4" ]

zfs mount
zfs umount tp/fs1
zfs mount tp/fs1

printf 'MODERNBSD_Z3_ROOT_FILE\n' > /mnt/tp/root.txt
printf 'MODERNBSD_Z3_HELLO_V1\n' > /mnt/tp/fs1/hello.txt
awk 'BEGIN { for (i = 0; i < 2048; i++) printf "Z3-BLOCK-%06d-CONTROL-PLANE-VERIFY-0123456789ABCDEF\n", i }' > /mnt/tp/fs1/data.bin
sync

orig_hello_sha="$(sha256 -q /mnt/tp/fs1/hello.txt)"
zfs snapshot tp/fs1@s1

# Modify file then rollback to @s1 and verify exact restoration
printf 'MODIFIED_AFTER_SNAP_SHOULD_ROLLBACK\n' > /mnt/tp/fs1/hello.txt
sync
zfs rollback tp/fs1@s1
rb_hello_sha="$(sha256 -q /mnt/tp/fs1/hello.txt)"
echo "orig=$orig_hello_sha rollback=$rb_hello_sha"
[ "$orig_hello_sha" = "$rb_hello_sha" ]
echo "Z3_ROLLBACK_OK"

# Clone, rename, promote, destroy origin, snapshot & destroy snap
zfs clone tp/fs1@s1 tp/cl1
zfs list -t all -r tp
zfs mount
zfs rename tp/cl1 tp/cl2
zfs promote tp/cl2
zfs destroy tp/fs1
zfs snapshot tp/cl2@s2
zfs destroy tp/cl2@s2
zfs list -t all -r tp
zfs mount
zfs mount tp/cl2 2>/dev/null || true
sync

echo "===Z3_MB_SHA_BEGIN==="
printf "root.txt %s\n" "$(sha256 -q /mnt/tp/root.txt)"
printf "cl2/hello.txt %s\n" "$(sha256 -q /mnt/tp/cl2/hello.txt)"
printf "cl2/data.bin %s\n" "$(sha256 -q /mnt/tp/cl2/data.bin)"
echo "===Z3_MB_SHA_END==="
echo "Z3_DATASET_LIFECYCLE_OK"

# 5. ARC-compatible sysctls + stock top -b -n 1
sysctl kstat.zfs.misc.arcstats.size vfs.zfs.version.spa vfs.zfs.version.zpl vfs.zfs.lite.mode
top -b -n 1 | head -n 12
echo "Z3_TOP_ARCSTATS_OK"

# 6. Verify kldunload zfs is EBUSY while pool tp is imported
if kldunload zfs 2>/dev/null; then
    echo "ERROR: kldunload zfs succeeded while pool tp was active!"
    exit 1
fi
echo "Z3_KLDUNLOAD_EBUSY_OK"

# 7. Export, import discovery, re-import, re-export, and clean kldunload zfs
zfs umount -a
zpool export tp
zpool import -d /dev
zpool import -d /dev -N tp
zpool status tp
zpool export tp
kldunload zfs
if kldstat | grep -q zfs.ko; then
    echo "ERROR: zfs.ko still listed in kldstat after unload!"
    exit 1
fi
echo "Z3_EXPORT_IMPORT_UNLOAD_OK"
echo "Z3_PHASE_A_ALL_OK"
echo "===Z3_PHASE_A_END==="
