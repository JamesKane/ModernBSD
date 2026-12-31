#!/bin/sh
# SPDX-License-Identifier: BSD-2-Clause
# Copyright (c) 2026, James R Kane
# Phase A3: Exercises Track Z2 full POSIX RW, snapshots, clones, mirror
# self-healing read-repair, online scrub, and TRIM inside ModernBSD.
set -e
trap 'echo "===Z2_RW_VERIFY_END==="' EXIT
export PATH=/sbin:/bin:/usr/sbin:/usr/bin

echo "===Z2_RW_VERIFY_BEGIN==="

mkdir -p /mnt/zrw /mnt/zmirrw /mnt/zclone
mount -t zfs zrw /mnt/zrw
mount -t zfs zmirrw /mnt/zmirrw

# 1. Verify stock FreeBSD 16 baseline files (triggers mirror self-healing read-repair on zmirrw leg 0!)
{
    printf "zrw/stock_base.txt %s\n" "$(sha256 -q /mnt/zrw/stock_base.txt)"
    printf "zrw/stock_dir/orig.txt %s\n" "$(sha256 -q /mnt/zrw/stock_dir/orig.txt)"
    printf "zmirrw/mir_base.bin %s\n" "$(sha256 -q /mnt/zmirrw/mir_base.bin)"
    printf "zmirrw/mir_small.txt %s\n" "$(sha256 -q /mnt/zmirrw/mir_small.txt)"
} > /tmp/base_actual.sha256
diff -u /mb/base.sha256 /tmp/base_actual.sha256
echo "Z2_BASELINE_PARITY_OK"

# 2. Run C17 POSIX RW exerciser
/mb/z2_rw_check /mnt/zrw /mnt/zmirrw

# 3. Force TXG sync, create snapshot @mb_s1, then mutate live dataset
sysctl vfs.zfs.txg.sync=1
sysctl vfs.zfs.rw.snapshot=/mnt/zrw@mb_s1
printf 'POST_SNAP_MUTATED_LIVE_OK\n' > /mnt/zrw/fsync_txg.txt
sysctl vfs.zfs.txg.sync=1

snap_txt=$(cat /mnt/zrw/.zfs/snapshot/mb_s1/fsync_txg.txt)
live_txt=$(cat /mnt/zrw/fsync_txg.txt)
echo "snap_txt=$snap_txt live_txt=$live_txt"
[ "$snap_txt" = "PRE_SNAP_TXG_SYNC_OK" ]
[ "$live_txt" = "POST_SNAP_MUTATED_LIVE_OK" ]

# 4. Create writable clone zrw/mb_clone from @mb_s1, mount RW, write clone_extra.txt
sysctl vfs.zfs.rw.clone=/mnt/zrw@mb_s1:mb_clone
mount -t zfs zrw/mb_clone /mnt/zclone
clone_orig=$(cat /mnt/zclone/fsync_txg.txt)
[ "$clone_orig" = "PRE_SNAP_TXG_SYNC_OK" ]
printf 'MODERNBSD_CLONE_WRITABLE_OK\n' > /mnt/zclone/clone_extra.txt
sysctl vfs.zfs.txg.sync=1

# 5. Online scrub + mirror repair (heals any remaining corrupted blocks on zmirrw leg 0!)
sysctl vfs.zfs.rw.scrub=1
repaired=$(sysctl -n vfs.zfs.rw.repaired_blocks)
scrub_blks=$(sysctl -n vfs.zfs.rw.scrub_blocks)
scrub_errs=$(sysctl -n vfs.zfs.rw.scrub_errors)
echo "scrub: blocks=$scrub_blks repaired=$repaired errors=$scrub_errs"
[ "$repaired" -gt 0 ]
[ "$scrub_blks" -gt 0 ]
[ "$scrub_errs" = "0" ]

# 6. Explicit MB_BIO_DELETE TRIM pass
sysctl vfs.zfs.rw.trim=1
trim_bytes=$(sysctl -n vfs.zfs.rw.trim_bytes)
txgs=$(sysctl -n vfs.zfs.rw.txg_commits)
echo "trim: bytes=$trim_bytes txg_commits=$txgs"
[ "$trim_bytes" -gt 0 ]
[ "$txgs" -gt 0 ]

# 7. Emit exact SHA-256 manifest for stock FreeBSD 16 verification
echo "===Z2_MB_SHA_BEGIN==="
printf "zrw/stock_base.txt %s\n" "$(sha256 -q /mnt/zrw/stock_base.txt)"
printf "zrw/big_mb.bin %s\n" "$(sha256 -q /mnt/zrw/big_mb.bin)"
printf "zrw/trunc_test.bin %s\n" "$(sha256 -q /mnt/zrw/trunc_test.bin)"
printf "zrw/mmap_rw.bin %s\n" "$(sha256 -q /mnt/zrw/mmap_rw.bin)"
printf "zrw/fsync_txg.txt %s\n" "$(sha256 -q /mnt/zrw/fsync_txg.txt)"
printf "zrw/mb_hard %s\n" "$(sha256 -q /mnt/zrw/mb_hard)"
printf "zrw/fsync_zil.txt %s\n" "$(sha256 -q /mnt/zrw/fsync_zil.txt)"
printf "zrw/mb_fatdir/entry_000.txt %s\n" "$(sha256 -q /mnt/zrw/mb_fatdir/entry_000.txt)"
printf "zrw/mb_fatdir/entry_049.txt %s\n" "$(sha256 -q /mnt/zrw/mb_fatdir/entry_049.txt)"
printf "zrw/mb_fatdir/entry_060.txt %s\n" "$(sha256 -q /mnt/zrw/mb_fatdir/entry_060.txt)"
printf "zrw/mb_fatdir/entry_119.txt %s\n" "$(sha256 -q /mnt/zrw/mb_fatdir/entry_119.txt)"
printf "zrw/stock_dir/ren_dst.txt %s\n" "$(sha256 -q /mnt/zrw/stock_dir/ren_dst.txt)"
printf "zrw/attr_test.txt %s\n" "$(sha256 -q /mnt/zrw/attr_test.txt)"
printf "zrw/.zfs/snapshot/mb_s1/fsync_txg.txt %s\n" "$(sha256 -q /mnt/zrw/.zfs/snapshot/mb_s1/fsync_txg.txt)"
printf "zrw/mb_clone/fsync_txg.txt %s\n" "$(sha256 -q /mnt/zclone/fsync_txg.txt)"
printf "zrw/mb_clone/clone_extra.txt %s\n" "$(sha256 -q /mnt/zclone/clone_extra.txt)"
printf "zmirrw/mir_base.bin %s\n" "$(sha256 -q /mnt/zmirrw/mir_base.bin)"
printf "zmirrw/mb_mir_file.bin %s\n" "$(sha256 -q /mnt/zmirrw/mb_mir_file.bin)"
printf "zmirrw/mb_mir_note.txt %s\n" "$(sha256 -q /mnt/zmirrw/mb_mir_note.txt)"
echo "===Z2_MB_SHA_END==="

# 8. Cleanly unmount all datasets
umount /mnt/zclone
umount /mnt/zmirrw
umount /mnt/zrw

echo "Z2_RW_VERIFY_ALL_OK"
echo "===Z2_RW_VERIFY_END==="
