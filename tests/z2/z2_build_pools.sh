#!/bin/sh
# SPDX-License-Identifier: BSD-2-Clause
# Copyright (c) 2026, James R Kane
# Builds baseline stock FreeBSD 16 ZFS pools (single zrw + 2-way mirror zmirrw)
# for Track Z2 bidirectional Read-Write & Power-Cut Durability verification.
set -e
export PATH=/sbin:/bin:/usr/sbin:/usr/bin

mount -t tmpfs tmpfs /tmp
kldload zfs

# 1. Single-disk pool zrw (ashift=12, lz4, atime=off)
zpool create -f -o ashift=12 -O compression=lz4 -O atime=off -m /tmp/zrw zrw /dev/vtbd1
printf 'STOCK_FREEBSD16_BASELINE_FILE\n' > /tmp/zrw/stock_base.txt
mkdir /tmp/zrw/stock_dir
printf 'STOCK_SUBDIR_ORIG\n' > /tmp/zrw/stock_dir/orig.txt

# 2. 2-way mirror pool zmirrw (vtbd2 + vtbd3, ashift=12, lz4, atime=off)
zpool create -f -o ashift=12 -O compression=lz4 -O atime=off -m /tmp/zmirrw zmirrw mirror /dev/vtbd2 /dev/vtbd3
awk 'BEGIN { for (i = 0; i < 3200; i++) printf "MIRROR-BASE-%06d-SELF-HEAL-REPAIR-TEST-0123456789\n", i }' > /tmp/zmirrw/mir_base.bin
printf 'MIRROR_SMALL_BASE\n' > /tmp/zmirrw/mir_small.txt

sync

echo "===Z2_BASE_SHA_BEGIN==="
printf "zrw/stock_base.txt %s\n" "$(sha256 -q /tmp/zrw/stock_base.txt)"
printf "zrw/stock_dir/orig.txt %s\n" "$(sha256 -q /tmp/zrw/stock_dir/orig.txt)"
printf "zmirrw/mir_base.bin %s\n" "$(sha256 -q /tmp/zmirrw/mir_base.bin)"
printf "zmirrw/mir_small.txt %s\n" "$(sha256 -q /tmp/zmirrw/mir_small.txt)"
echo "===Z2_BASE_SHA_END==="

zpool export zrw
zpool export zmirrw
echo "Z2_POOLS_BUILT_OK"
