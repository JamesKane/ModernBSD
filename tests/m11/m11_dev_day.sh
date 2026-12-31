#!/bin/sh
# SPDX-License-Identifier: BSD-2-Clause
# Milestone M11: Development Machine (B650E Desktop) Self-Hosted Development Day Suite.
# Runs natively inside ModernBSD booted from a separate test disk (nda1p2) with
# internal host NVMe (nda0) kernel-locked read-only (hw.block.protect_internal=1).
set -eu

echo "=== M11_DEV_DAY_START ==="

# -----------------------------------------------------------------------------
# Phase 1: B650E Platform Hardware, Separate-Test-Disk Protection, GPU & Audio
# -----------------------------------------------------------------------------
echo "--- Phase 1: B650E hardware, RO host protection, GPU coexistence, audio & input ---"
B650E_ST="$(sysctl -n hw.b650e.selftest)"
echo "hw.b650e.selftest=${B650E_ST}"
echo "${B650E_ST}" | grep -q "ok gb203=0x1b3"
echo "${B650E_ST}" | grep -q "granite_ridge=1002:13c0"
echo "${B650E_ST}" | grep -q "killer=10ec:3000"
echo "${B650E_ST}" | grep -q "it87_noexit=1"
echo "${B650E_ST}" | grep -q "it86_smbus=1"
echo "${B650E_ST}" | grep -q "ro_latch=EROFS"
echo "${B650E_ST}" | grep -q "gop=1"

PROT="$(sysctl -n kern.geom.protected_disks)"
echo "kern.geom.protected_disks=${PROT}"
echo "${PROT}" | grep -q "nda0"
if echo "${PROT}" | grep -q "nda1"; then
    echo "FAIL: separate test disk nda1 must NOT be write-protected"
    exit 1
fi

# Prove internal host NVMe (/dev/nda0) is readable but rejects writes with EROFS!
dd if=/dev/nda0 of=/tmp/host_hdr.bin bs=512 count=1 status=none
test -s /tmp/host_hdr.bin
if dd if=/dev/zero of=/dev/nda0 bs=512 count=1 status=none 2>/dev/null; then
    echo "FAIL: write to protected internal host disk /dev/nda0 unexpectedly succeeded!"
    exit 1
fi
echo "protected-host-write-rejected=EROFS"
rm -f /tmp/host_hdr.bin

# Verify USB storage (da0) is read-write, and system introspection tools match contract.
printf 'M11_USB_DEV_RW_OK\n' | dd of=/dev/da0 bs=512 count=1 conv=sync status=none
dd if=/dev/da0 bs=512 count=1 status=none | grep -q "M11_USB_DEV_RW_OK"
pciconf -l | grep -q "nvme"
devinfo | grep -q "nexus0"
gpart show | grep -q "nda1"
test -c /dev/sndstat
cat /dev/sndstat | grep -q "pcm0"
test -c /dev/input/event0
test -c /dev/dri/card0

# Verify amdgpu.ko (Granite Ridge / RDNA2) loads alongside UEFI GOP simpledrm and unloads cleanly.
kldload /boot/kernel/amdgpu.ko
kldstat | grep -q "amdgpu.ko"
test -c /dev/dri/card0
GOP_SAFE="$(sysctl -n hw.b650e.nv_gop_safe)"
test "${GOP_SAFE}" = "1"
kldunload amdgpu.ko

echo "PHASE1_B650E_HW_OK"

# -----------------------------------------------------------------------------
# Phase 2: Self-Hosted ModernBSD Development Cycle (edit -> catch -> patch -> make -j4)
# -----------------------------------------------------------------------------
echo "--- Phase 2: Self-hosted ModernBSD edit / diff / patch / check / make -j4 / tests ---"
cd /usr/src/modernbsd

# 2a. Clean tree passes native ModernBSD policy checker.
/usr/local/bin/mb-check

# 2b. Simulate developer accidentally adding a raw-boundary escape to Layer 4 driver;
#     capture unified diff, prove native mb-check rejects it, then revert cleanly via patch -R.
cp drivers/src/b650e.c /tmp/b650e.c.orig
sed 's/return MB_OK;/__asm__ volatile("nop"); return MB_OK;/' /tmp/b650e.c.orig > drivers/src/b650e.c
if diff -u /tmp/b650e.c.orig drivers/src/b650e.c > /tmp/bad_raw.patch; then
    echo "FAIL: expected non-empty diff"
    exit 1
fi
if /usr/local/bin/mb-check >/dev/null 2>&1; then
    echo "FAIL: native mb-check failed to catch raw-boundary violation in drivers/"
    exit 1
fi
echo "native-mb-check-caught-raw-violation=OK"
patch -s -R drivers/src/b650e.c < /tmp/bad_raw.patch
cmp /tmp/b650e.c.orig drivers/src/b650e.c
rm -f /tmp/b650e.c.orig /tmp/bad_raw.patch
/usr/local/bin/mb-check

# 2c. Parallel 4-CPU developer build/test loop via stock FreeBSD make -j4
#     (runs mb-check + 4-thread libthr mb-test-foundation + 54-model mb-test-models + tar/cmp + metrics)
make -j4 all
echo "PHASE2_SELFHOST_DEV_LOOP_OK"

# -----------------------------------------------------------------------------
# Phase 3: Network, Package Manager, Firewall (pf), Jail Dev Sandbox & Process Tools
# -----------------------------------------------------------------------------
echo "--- Phase 3: Networking, pkg, pf firewall, jail sandbox & process tools ---"
dhclient em0
ping -c 2 10.0.2.2
fetch -q -o /tmp/mirror.txt http://10.0.2.2/test.txt
grep -q "MODERNBSD_MIRROR_OK" /tmp/mirror.txt
rm -f /tmp/mirror.txt

mkdir -p /usr/local/sbin /usr/local/bin
fetch -q -o /tmp/pkg.pkg http://10.0.2.2/Latest/pkg.pkg
tar -xf /tmp/pkg.pkg -C /
/usr/local/sbin/pkg-static install -y mbhello >/dev/null
PKG_OUT="$(/usr/local/bin/mbhello)"
test "${PKG_OUT}" = "MBHELLO_PKG_OK"
rm -f /tmp/pkg.pkg

# Configure pf stateful workstation firewall and inspect status.
cat > /tmp/dev_pf.conf <<'EOF'
pass out quick all keep state
pass in quick proto icmp all
EOF
pfctl -f /tmp/dev_pf.conf
pfctl -e || true
pfctl -sr | grep -q "pass out"
rm -f /tmp/dev_pf.conf

# Run ModernBSD policy checker inside an isolated FreeBSD jail.
jail -c name=mbdev path=/ command=/bin/sh -c "cd /usr/src/modernbsd && /usr/local/bin/mb-check"

# Inspect live system with standard developer utilities.
ps aux | grep -q "init"
procstat -a | grep -q "init"
sockstat | grep -q "COMMAND"
sysctl -n kern.ostype | grep -q "FreeBSD"

sync
echo "PHASE3_NET_PKG_PF_JAIL_OK"
echo "=== M11_DEV_DAY_OK ==="
