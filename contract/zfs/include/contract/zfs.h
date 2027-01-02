/* SPDX-License-Identifier: BSD-2-Clause */
/* Copyright (c) 2026, James R Kane */
/*
 * Layer 6 ZFS-Lite Control Plane Contract (/dev/zfs ioctl projection &
 * kstat.zfs.* / vfs.zfs.* sysctls, docs/lld/zfs-control.md).
 * Zero raw-boundary lines.
 */

#ifndef MB_CONTRACT_ZFS_H
#define MB_CONTRACT_ZFS_H

#include <mb/types.h>

void mb_zfs_contract_init(void);

#endif /* MB_CONTRACT_ZFS_H */
