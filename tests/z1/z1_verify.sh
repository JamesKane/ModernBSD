#!/bin/sh
# SPDX-License-Identifier: BSD-2-Clause
# Copyright (c) 2026, James R Kane
# Verifies Track Z1 ZFS-Lite Read-Only Import inside ModernBSD against stock
# FreeBSD 16 SHA-256 ground truth across LZ4, ZSTD, OFF, Fletcher4, SHA256,
# BLAKE3, FatZAP, symlinks, hardlinks, .zfs/snapshot, clones, mmap, and mirror
# checksum self-healing failover.
set -e
export PATH=/sbin:/bin:/usr/sbin:/usr/bin

echo "===Z1_VERIFY_BEGIN==="

# 1. Check ZFS-Lite sysctls
mode=$(sysctl -n vfs.zfs.lite.mode)
spa=$(sysctl -n vfs.zfs.version.spa)
zpl=$(sysctl -n vfs.zfs.version.zpl)
echo "sysctls: lite=$mode spa=$spa zpl=$zpl"
[ "$mode" = "1" ]
[ "$spa" = "5000" ]
[ "$zpl" = "5" ]

# 2. Mount all stock FreeBSD 16 datasets read-only
mkdir -p /mnt/zsingle /mnt/zstd_b3 /mnt/sha256_ds /mnt/zstd_clone /mnt/zmirror
mount -t zfs -o ro zsingle /mnt/zsingle
mount -t zfs -o ro zsingle/zstd_b3 /mnt/zstd_b3
mount -t zfs -o ro zsingle/sha256_ds /mnt/sha256_ds
mount -t zfs -o ro zsingle/zstd_clone /mnt/zstd_clone
mount -t zfs -o ro zmirror /mnt/zmirror

# 3. Verify symlink, hardlink, FatZAP 220-entry directory, and .zfs/snapshot/s1
link_target=$(readlink /mnt/zsingle/sym_hello)
echo "symlink: $link_target"
[ "$link_target" = "hello.txt" ]

ino_a=$(stat -f '%i' /mnt/zsingle/hello.txt)
ino_b=$(stat -f '%i' /mnt/zsingle/hard_hello)
nlink_a=$(stat -f '%l' /mnt/zsingle/hello.txt)
echo "hardlink: ino_a=$ino_a ino_b=$ino_b nlink=$nlink_a"
[ "$ino_a" = "$ino_b" ]
[ "$nlink_a" = "2" ]

fat_cnt=$(ls /mnt/zsingle/fatdir | wc -l | tr -d ' ')
echo "fatdir_count: $fat_cnt"
[ "$fat_cnt" = "220" ]

snap_list=$(ls /mnt/zsingle/.zfs/snapshot | tr -d ' ')
echo "snap_list: $snap_list"
[ "$snap_list" = "s1" ]

snap_before=$(cat /mnt/zsingle/.zfs/snapshot/s1/hello.txt)
live_after=$(cat /mnt/zsingle/hello.txt)
echo "snap_before=$snap_before live_after=$live_after"
[ "$snap_before" = "BEFORE_SNAP_S1_EMBEDDED" ]
[ "$live_after" = "AFTER_SNAP_S1_UPDATED" ]

# 4. Compute SHA-256 of every file across all datasets, snapshots, clones, and corrupted mirror
{
    printf "zsingle/hello.txt %s\n" "$(sha256 -q /mnt/zsingle/hello.txt)"
    printf "zsingle/hard_hello %s\n" "$(sha256 -q /mnt/zsingle/hard_hello)"
    printf "zsingle/big_lz4.bin %s\n" "$(sha256 -q /mnt/zsingle/big_lz4.bin)"
    printf "zsingle/after.txt %s\n" "$(sha256 -q /mnt/zsingle/after.txt)"
    printf "zsingle/fatdir/f_000.txt %s\n" "$(sha256 -q /mnt/zsingle/fatdir/f_000.txt)"
    printf "zsingle/fatdir/f_111.txt %s\n" "$(sha256 -q /mnt/zsingle/fatdir/f_111.txt)"
    printf "zsingle/fatdir/f_219.txt %s\n" "$(sha256 -q /mnt/zsingle/fatdir/f_219.txt)"
    printf "zsingle/.zfs/snapshot/s1/hello.txt %s\n" "$(sha256 -q /mnt/zsingle/.zfs/snapshot/s1/hello.txt)"
    printf "zsingle/.zfs/snapshot/s1/big_lz4.bin %s\n" "$(sha256 -q /mnt/zsingle/.zfs/snapshot/s1/big_lz4.bin)"
    printf "zsingle/zstd_b3/zstd_small.txt %s\n" "$(sha256 -q /mnt/zstd_b3/zstd_small.txt)"
    printf "zsingle/zstd_b3/zstd_big.bin %s\n" "$(sha256 -q /mnt/zstd_b3/zstd_big.bin)"
    printf "zsingle/sha256_ds/sha_file.bin %s\n" "$(sha256 -q /mnt/sha256_ds/sha_file.bin)"
    printf "zsingle/zstd_clone/zstd_big.bin %s\n" "$(sha256 -q /mnt/zstd_clone/zstd_big.bin)"
    printf "zsingle/zstd_clone/clone_only.txt %s\n" "$(sha256 -q /mnt/zstd_clone/clone_only.txt)"
    printf "zmirror/mirror_payload.bin %s\n" "$(sha256 -q /mnt/zmirror/mirror_payload.bin)"
    printf "zmirror/small.txt %s\n" "$(sha256 -q /mnt/zmirror/small.txt)"
} > /tmp/actual.sha256

diff -u /mb/expected.sha256 /tmp/actual.sha256
echo "Z1_SHA256_PARITY_OK"

# 5. Verify mmap(2) unified L3 page cache coherency + RO EROFS
/mb/z1_mmap_check

# 6. Verify mirror checksum error detection & failover telemetry
ckerr=$(sysctl -n vfs.zfs.ro.cksum_errors)
failovers=$(sysctl -n vfs.zfs.ro.failovers)
echo "mirror_telemetry: cksum_errors=$ckerr failovers=$failovers"
[ "$ckerr" -gt 0 ]
[ "$failovers" -gt 0 ]

# 7. Clean unmount all 5 datasets
for mp in /mnt/zmirror /mnt/zstd_clone /mnt/sha256_ds /mnt/zstd_b3 /mnt/zsingle; do
    echo "unmounting $mp"
    umount "$mp"
done

echo "Z1_VERIFY_ALL_OK"
echo "===Z1_VERIFY_END==="
