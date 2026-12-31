#!/bin/sh
# SPDX-License-Identifier: BSD-2-Clause
# Copyright (c) 2026, James R Kane
# Phase A4: Stock FreeBSD 16 bidirectional oracle verification of pools mutated
# by ModernBSD ZFS-Lite: SHA-256 parity + zpool scrub -w (0 errors) + zdb -c -b!
set -e
export PATH=/sbin:/bin:/usr/sbin:/usr/bin

mount -t tmpfs tmpfs /tmp
kldload zfs

echo "===Z2_STOCK_VERIFY_BEGIN==="

mkdir -p /tmp/verify
zpool import -f -d /dev -R /tmp/verify zrw
zpool import -f -d /dev -R /tmp/verify zmirrw

# Mount datasets explicitly (mountpoints may be /tmp/zrw etc. from build)
zfs mount -a || true
ZRW_MP=$(zfs get -H -o value mountpoint zrw)
ZCLONE_MP=$(zfs get -H -o value mountpoint zrw/mb_clone)
ZMIR_MP=$(zfs get -H -o value mountpoint zmirrw)
echo "mountpoints: zrw=$ZRW_MP clone=$ZCLONE_MP zmirrw=$ZMIR_MP"

# 1. Verify symlink, hardlink, chmod/chown, FatZAP entry count
sym_t=$(readlink "$ZRW_MP/mb_sym")
echo "stock_symlink=$sym_t"
[ "$sym_t" = "stock_base.txt" ]

ino_a=$(stat -f '%i' "$ZRW_MP/fsync_txg.txt")
ino_b=$(stat -f '%i' "$ZRW_MP/mb_hard")
nlink_a=$(stat -f '%l' "$ZRW_MP/fsync_txg.txt")
echo "stock_hardlink: ino_a=$ino_a ino_b=$ino_b nlink=$nlink_a"
[ "$ino_a" = "$ino_b" ]
[ "$nlink_a" = "2" ]

mode_u=$(stat -f '%Op' "$ZRW_MP/attr_test.txt")
uid_g=$(stat -f '%u:%g' "$ZRW_MP/attr_test.txt")
echo "stock_attr: mode=$mode_u uid_gid=$uid_g"
[ "$mode_u" = "100640" ]
[ "$uid_g" = "1000:1000" ]

fat_cnt=$(ls "$ZRW_MP/mb_fatdir" | wc -l | tr -d ' ')
echo "stock_fatdir_cnt=$fat_cnt"
[ "$fat_cnt" = "110" ]

# 2. Verify exact SHA-256 of every ModernBSD-written file, snapshot, clone, and mirror
{
    printf "zrw/stock_base.txt %s\n" "$(sha256 -q "$ZRW_MP/stock_base.txt")"
    printf "zrw/big_mb.bin %s\n" "$(sha256 -q "$ZRW_MP/big_mb.bin")"
    printf "zrw/trunc_test.bin %s\n" "$(sha256 -q "$ZRW_MP/trunc_test.bin")"
    printf "zrw/mmap_rw.bin %s\n" "$(sha256 -q "$ZRW_MP/mmap_rw.bin")"
    printf "zrw/fsync_txg.txt %s\n" "$(sha256 -q "$ZRW_MP/fsync_txg.txt")"
    printf "zrw/mb_hard %s\n" "$(sha256 -q "$ZRW_MP/mb_hard")"
    printf "zrw/fsync_zil.txt %s\n" "$(sha256 -q "$ZRW_MP/fsync_zil.txt")"
    printf "zrw/mb_fatdir/entry_000.txt %s\n" "$(sha256 -q "$ZRW_MP/mb_fatdir/entry_000.txt")"
    printf "zrw/mb_fatdir/entry_049.txt %s\n" "$(sha256 -q "$ZRW_MP/mb_fatdir/entry_049.txt")"
    printf "zrw/mb_fatdir/entry_060.txt %s\n" "$(sha256 -q "$ZRW_MP/mb_fatdir/entry_060.txt")"
    printf "zrw/mb_fatdir/entry_119.txt %s\n" "$(sha256 -q "$ZRW_MP/mb_fatdir/entry_119.txt")"
    printf "zrw/stock_dir/ren_dst.txt %s\n" "$(sha256 -q "$ZRW_MP/stock_dir/ren_dst.txt")"
    printf "zrw/attr_test.txt %s\n" "$(sha256 -q "$ZRW_MP/attr_test.txt")"
    printf "zrw/.zfs/snapshot/mb_s1/fsync_txg.txt %s\n" "$(sha256 -q "$ZRW_MP/.zfs/snapshot/mb_s1/fsync_txg.txt")"
    printf "zrw/mb_clone/fsync_txg.txt %s\n" "$(sha256 -q "$ZCLONE_MP/fsync_txg.txt")"
    printf "zrw/mb_clone/clone_extra.txt %s\n" "$(sha256 -q "$ZCLONE_MP/clone_extra.txt")"
    printf "zmirrw/mir_base.bin %s\n" "$(sha256 -q "$ZMIR_MP/mir_base.bin")"
    printf "zmirrw/mb_mir_file.bin %s\n" "$(sha256 -q "$ZMIR_MP/mb_mir_file.bin")"
    printf "zmirrw/mb_mir_note.txt %s\n" "$(sha256 -q "$ZMIR_MP/mb_mir_note.txt")"
} > /tmp/stock_actual.sha256

diff -u /mb/expected_mb.sha256 /tmp/stock_actual.sha256
echo "Z2_STOCK_SHA256_OK"

# 3. Stock FreeBSD 16 zpool scrub -w (MUST report 0 errors on ALL vdevs!)
zpool scrub -w zrw
zpool status zrw
zpool status zrw | grep -q "errors: No known data errors"
zpool status -x zrw | grep -q "healthy"

zpool scrub -w zmirrw
zpool status zmirrw
zpool status zmirrw | grep -q "errors: No known data errors"
zpool status -x zmirrw | grep -q "healthy"
echo "Z2_STOCK_SCRUB_OK"

# 4. Stock FreeBSD 16 zdb -c -b (block checksum + space-map leak/double-alloc audit!)
zpool export zrw
zpool export zmirrw
zdb -e -p /dev -c -b zrw
zdb -e -p /dev -c -b zmirrw
echo "Z2_STOCK_ZDB_OK"

echo "Z2_STOCK_VERIFY_ALL_OK"
echo "===Z2_STOCK_VERIFY_END==="
