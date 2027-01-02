#!/bin/sh
# SPDX-License-Identifier: BSD-2-Clause
# Copyright (c) 2026, James R Kane
# Track Z3 Phase C Builder: Creates GPT + ESP (stock loader.efi) + freebsd-zfs
# (zroot/ROOT/default) disk image containing ModernBSD kernel, zfs.ko, and userland.
set -e
export PATH=/sbin:/bin:/usr/sbin:/usr/bin

mount -t tmpfs tmpfs /tmp
kldload zfs

echo "=== Z3 Phase C: Building Root-on-ZFS GPT Disk Image on /dev/vtbd2 ==="

# Partition /dev/vtbd2 with GPT: p1=40M efi, p2=freebsd-zfs
gpart create -s gpt vtbd2
gpart add -t efi -s 40M -l efiboot0 vtbd2
gpart add -t freebsd-zfs -l zfsroot0 vtbd2

# Copy exact target-ISA ESP FAT filesystem from /dev/vtbd1p1 -> /dev/vtbd2p1
newfs_msdos -F 32 -c 1 /dev/vtbd2p1
mkdir -p /tmp/esp_src /tmp/esp_dst /tmp/src_ufs /tmp/zr
mount_msdosfs -o ro /dev/vtbd1p1 /tmp/esp_src
mount_msdosfs /dev/vtbd2p1 /tmp/esp_dst
cp -R /tmp/esp_src/* /tmp/esp_dst/
umount /tmp/esp_dst
umount /tmp/esp_src

# Create zroot pool with ZFS-Lite compatible features + BE dataset hierarchy
zpool create -f -o ashift=12 -O compression=lz4 -O atime=off -O mountpoint=none -R /tmp/zr zroot /dev/vtbd2p2
zfs create -o mountpoint=none zroot/ROOT
zfs create -o mountpoint=/ -o canmount=noauto zroot/ROOT/default
zfs mount zroot/ROOT/default
zpool set bootfs=zroot/ROOT/default zroot

# Copy target ISA userland + ModernBSD kernel + zfs.ko + test script from UFS root
mount -t ufs -o ro /dev/vtbd1p2 /tmp/src_ufs
tar -C /tmp/src_ufs \
    --exclude='./usr/include' \
    --exclude='./usr/lib/debug' \
    --exclude='./usr/tests' \
    --exclude='./usr/share/man' \
    --exclude='./usr/share/doc' \
    --exclude='./usr/lib/*.a' \
    -cf - . | tar -C /tmp/zr -xpf -
umount /tmp/src_ufs

# Configure unmodified stock loader.efi to preload ModernBSD zfs.ko and boot zroot/ROOT/default
cat > /tmp/zr/boot/loader.conf <<'EOF'
autoboot_delay="-1"
beastie_disable="YES"
loader_color="NO"
boot_serial="YES"
zfs_load="YES"
vfs.root.mountfrom="zfs:zroot/ROOT/default"
EOF

# Empty fstab (root is mounted via vfs.root.mountfrom=zfs:zroot/ROOT/default)
printf '# Root-on-ZFS (ModernBSD Track Z3)\n' > /tmp/zr/etc/fstab

sync
zfs umount -a
zpool export zroot
echo "Z3_ZFSROOT_BUILT_OK"
