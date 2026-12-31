# SPDX-License-Identifier: BSD-2-Clause
# Copyright (c) 2026, James R Kane
# Desktop ZFS-Lite Phase Z0 contract measurement scenario on stock FreeBSD 16.
PATH=/sbin:/bin:/usr/sbin:/usr/bin; export PATH
HOME=/root; export HOME
sleep 5
step() {
	echo "== $*"
	timeout -f -k 5 60 "$@" </dev/null
	echo "-- $?"
}

step kldload zfs
step kldstat
step top -b -d1

# Single-disk pool with ashift=12 and desktop properties
step zpool create -f -o ashift=12 -O compression=lz4 -O atime=off -m /tmp/zsingle zsingle /dev/vtbd2
step zpool status zsingle
step zpool list
step zpool iostat zsingle
step zpool get all zsingle
step zfs create -o compression=zstd -o checksum=blake3 zsingle/docs
step zfs create -o checksum=sha256 zsingle/code
step sh -c 'echo "hello zfs-lite" > /tmp/zsingle/hello.txt && echo "zstd+blake3" > /tmp/zsingle/docs/note.txt && echo "sha256" > /tmp/zsingle/code/src.c'
step zfs snapshot -r zsingle@s1
step sh -c 'ls -la /tmp/zsingle/.zfs/snapshot/s1'
step zfs clone zsingle/docs@s1 zsingle/docs_clone
step zfs list -t all
step zfs get all zsingle
step zfs set quota=64M zsingle/docs
step zfs inherit quota zsingle/docs
step zfs rollback zsingle/docs@s1
step zfs promote zsingle/docs_clone
step zfs rename zsingle/docs_clone zsingle/docs_promoted
step zpool scrub -w zsingle
step zpool trim -w zsingle
step zpool history zsingle
step zfs umount -a
step zfs mount -a
step mount -t zfs

# Boot Environment workflow via bectl
step zfs create -o mountpoint=none zsingle/ROOT
step zfs create -o mountpoint=/tmp/zbe -o canmount=noauto zsingle/ROOT/default
step zpool set bootfs=zsingle/ROOT/default zsingle
step bectl -r zsingle/ROOT list
step bectl -r zsingle/ROOT create be2
step bectl -r zsingle/ROOT activate be2
step bectl -r zsingle/ROOT activate default
step bectl -r zsingle/ROOT destroy -o be2

# Export / Import / Destroy + 2-way Mirror pool
step zpool export zsingle
step zpool import -d /dev
step zpool import -d /dev -N zsingle
step zpool destroy zsingle

step zpool create -f -o ashift=12 -O compression=lz4 -m /tmp/zmirror zmirror mirror /dev/vtbd2 /dev/vtbd3
step sh -c 'echo "mirror-ok" > /tmp/zmirror/m.txt'
step zpool status zmirror
step zpool scrub -w zmirror
step zpool offline zmirror /dev/vtbd3
step zpool online zmirror /dev/vtbd3
step zpool detach zmirror /dev/vtbd3
step zpool attach zmirror /dev/vtbd2 /dev/vtbd3

# Record exact default feature flags, sysctl values, and zdb summary
{
	echo "=== ZPOOL_FEATURES ==="
	zpool get -H -o property,value all zmirror | grep '^feature@'
	echo "=== ZFS_SYSCTL ==="
	sysctl kstat.zfs.misc.arcstats.size vfs.zfs.version.spa vfs.zfs.version.zpl vfs.zfs.txg.timeout vfs.zfs.dirty_data_max 2>&1
	echo "=== ZDB_C ==="
	zdb -C zmirror 2>&1
} > /mnt/zfs_props.txt

step zpool destroy zmirror
step top -b -d1

pkill -TERM -x dtrace
while pgrep -x dtrace >/dev/null; do sleep 1; done
lines=$(wc -l < /mnt/trace)
tar -cf /dev/vtbd1 -C /mnt trace dtrace.log scenario.log zfs_props.txt
rc=$?
sysctl -q kern.consmute=1
{ echo; echo "===MB_BEGIN==="; echo "trace_lines=$lines"; echo "===MB_END $rc==="; } > /dev/console
