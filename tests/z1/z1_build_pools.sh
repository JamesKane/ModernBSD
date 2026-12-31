#!/bin/sh
# SPDX-License-Identifier: BSD-2-Clause
# Copyright (c) 2026, James R Kane
# Creates real stock FreeBSD 16 ZFS pools (single + 2-way mirror) for Track Z1
# byte-for-byte parity testing against ModernBSD ZFS-Lite.
set -e
export PATH=/sbin:/bin:/usr/sbin:/usr/bin

mount -t tmpfs tmpfs /tmp
kldload zfs

# 1. Single-disk pool with ashift=12, lz4, zstd+blake3, sha256, FatZAP, symlink, hardlink, snapshots, clone
zpool create -f -o ashift=12 -O compression=lz4 -O atime=off -m /tmp/zsingle zsingle /dev/vtbd1
zfs create -o compression=zstd -o checksum=blake3 zsingle/zstd_b3
zfs create -o compression=off -o checksum=sha256 zsingle/sha256_ds

printf 'BEFORE_SNAP_S1_EMBEDDED\n' > /tmp/zsingle/hello.txt
ln /tmp/zsingle/hello.txt /tmp/zsingle/hard_hello
ln -s hello.txt /tmp/zsingle/sym_hello

# 300 KiB compressible multi-block LZ4 file (spans multiple 128 KiB records & indirect blocks)
awk 'BEGIN { for (i = 0; i < 6000; i++) printf "LZ4-LINE-%06d-MODERNBSD-ZFS-LITE-TEST-DATA-0123456789\n", i }' > /tmp/zsingle/big_lz4.bin

# 260 KiB mixed compressible file under ZSTD + BLAKE3 (forces Huffman + FSE + repeat offsets + BLAKE3 keyed)
awk 'BEGIN { for (i = 0; i < 4200; i++) printf "ZSTD-BLAKE3-%05d-%x-abcdefghijklmnopqrstuvwxyz-0123456789-%05d\n", i, (i * 2654435761) % 65536, 4200 - i }' > /tmp/zsingle/zstd_b3/zstd_big.bin
printf 'ZSTD_SMALL_EMBEDDED_PAYLOAD\n' > /tmp/zsingle/zstd_b3/zstd_small.txt

# 160 KiB uncompressed file under SHA-256
awk 'BEGIN { for (i = 0; i < 3200; i++) printf "SHA256-BLOCK-%06d-INTEGRITY-CHECK-9876543210\n", i }' > /tmp/zsingle/sha256_ds/sha_file.bin

# 220-entry directory forcing FatZAP (MicroZAP upgrades to FatZAP well before 220 entries)
mkdir /tmp/zsingle/fatdir
i=0
while [ $i -lt 220 ]; do
    printf 'fat-entry-%03d\n' "$i" > "$(printf '/tmp/zsingle/fatdir/f_%03d.txt' "$i")"
    i=$((i + 1))
done

# Recursive snapshot @s1, then mutate live dataset and create a clone
zfs snapshot -r zsingle@s1
printf 'AFTER_SNAP_S1_UPDATED\n' > /tmp/zsingle/hello.txt
printf 'POST_SNAP_FILE\n' > /tmp/zsingle/after.txt

zfs clone zsingle/zstd_b3@s1 zsingle/zstd_clone
printf 'CLONE_EXTRA_DATA\n' > /tmp/zsingle/zstd_clone/clone_only.txt

# 2. 2-way Mirror pool (vtbd2 + vtbd3); host will corrupt vtbd2 data blocks after export
zpool create -f -o ashift=12 -O compression=lz4 -O atime=off -m /tmp/zmirror zmirror mirror /dev/vtbd2 /dev/vtbd3
awk 'BEGIN { for (i = 0; i < 4000; i++) printf "MIRROR-SELF-HEAL-%06d-VERIFIED-END-TO-END\n", i }' > /tmp/zmirror/mirror_payload.bin
printf 'MIRROR_SMALL_OK\n' > /tmp/zmirror/small.txt

sync

# Emit exact SHA-256 ground truth manifest
echo "===Z1_SHA_BEGIN==="
printf "zsingle/hello.txt %s\n" "$(sha256 -q /tmp/zsingle/hello.txt)"
printf "zsingle/hard_hello %s\n" "$(sha256 -q /tmp/zsingle/hard_hello)"
printf "zsingle/big_lz4.bin %s\n" "$(sha256 -q /tmp/zsingle/big_lz4.bin)"
printf "zsingle/after.txt %s\n" "$(sha256 -q /tmp/zsingle/after.txt)"
printf "zsingle/fatdir/f_000.txt %s\n" "$(sha256 -q /tmp/zsingle/fatdir/f_000.txt)"
printf "zsingle/fatdir/f_111.txt %s\n" "$(sha256 -q /tmp/zsingle/fatdir/f_111.txt)"
printf "zsingle/fatdir/f_219.txt %s\n" "$(sha256 -q /tmp/zsingle/fatdir/f_219.txt)"
printf "zsingle/.zfs/snapshot/s1/hello.txt %s\n" "$(sha256 -q /tmp/zsingle/.zfs/snapshot/s1/hello.txt)"
printf "zsingle/.zfs/snapshot/s1/big_lz4.bin %s\n" "$(sha256 -q /tmp/zsingle/.zfs/snapshot/s1/big_lz4.bin)"
printf "zsingle/zstd_b3/zstd_small.txt %s\n" "$(sha256 -q /tmp/zsingle/zstd_b3/zstd_small.txt)"
printf "zsingle/zstd_b3/zstd_big.bin %s\n" "$(sha256 -q /tmp/zsingle/zstd_b3/zstd_big.bin)"
printf "zsingle/sha256_ds/sha_file.bin %s\n" "$(sha256 -q /tmp/zsingle/sha256_ds/sha_file.bin)"
printf "zsingle/zstd_clone/zstd_big.bin %s\n" "$(sha256 -q /tmp/zsingle/zstd_clone/zstd_big.bin)"
printf "zsingle/zstd_clone/clone_only.txt %s\n" "$(sha256 -q /tmp/zsingle/zstd_clone/clone_only.txt)"
printf "zmirror/mirror_payload.bin %s\n" "$(sha256 -q /tmp/zmirror/mirror_payload.bin)"
printf "zmirror/small.txt %s\n" "$(sha256 -q /tmp/zmirror/small.txt)"
echo "===Z1_SHA_END==="

zpool export zsingle
zpool export zmirror
echo "Z1_POOLS_BUILT_OK"
