#!/bin/sh
# SPDX-License-Identifier: BSD-2-Clause
# Copyright (c) 2026, James R Kane
# Track Z3 Phase B: Stock FreeBSD 16 Oracle verification of ModernBSD zpool create'd pool
set -e
export PATH=/sbin:/bin:/usr/sbin:/usr/bin

mount -t tmpfs tmpfs /tmp
kldload zfs
sysctl vfs.zfs.dbgmsg_enable=1 >/dev/null 2>&1 || true

echo "=== Z3 Phase B: Stock FreeBSD 16 Oracle Check on ModernBSD Pool tp ==="
if ! zpool import -d /dev -R /tmp/chk tp; then
    echo "=== ZFS DBGMSG ==="
    sysctl -n kstat.zfs.misc.dbgmsg 2>&1 | tail -n 60
    echo "=== zdb -l /dev/vtbd1 ==="
    zdb -l /dev/vtbd1 2>&1 | head -n 60
    exit 1
fi
zpool status tp
zfs list -t all -r tp

# Verify SHA-256 of every file written under ModernBSD
while read -r rel expected; do
    [ -n "$rel" ] || continue
    actual="$(sha256 -q "/tmp/chk/mnt/tp/$rel")"
    echo "SHA $rel: actual=$actual expected=$expected"
    if [ "$actual" != "$expected" ]; then
        echo "MISMATCH on $rel!"
        exit 1
    fi
done < /mb/expected_z3.sha256
echo "Z3_STOCK_SHA_OK"

# Scrub and assert 0 errors
zpool scrub -w tp
zpool status tp
zpool status tp | grep -q "repaired 0B"
zpool status tp | grep -q "with 0 errors"
zpool status tp | grep -q "No known data errors"
echo "Z3_STOCK_SCRUB_OK"

# Export and run zdb -c -b (checksums + block leak accounting)
zpool export tp
zdb -e -p /dev -c -b tp
echo "Z3_STOCK_ZDB_OK"
echo "Z3_STOCK_VERIFY_OK"
