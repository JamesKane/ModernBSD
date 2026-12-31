/* SPDX-License-Identifier: BSD-2-Clause */
/* Copyright (c) 2026, James R Kane */
/*
 * Layer 5 Persistent Filesystems: UFS2 (docs/lld/ufs.md) and msdosfs (FAT12/16/32).
 * Zero raw-boundary lines.
 */

#ifndef MB_SERVICES_FS_H
#define MB_SERVICES_FS_H

#include <services/geom.h>
#include <services/vfs.h>

[[nodiscard]] mb_errno_t mb_ufs_mount(mb_geom_provider_t *MB_NONNULL prov,
                                      mb_vnode_t *MB_NULLABLE covered,
                                      const char *MB_NONNULL mountpoint, bool read_only,
                                      mb_mount_t *MB_NULLABLE *MB_NONNULL out_mnt);

[[nodiscard]] mb_errno_t mb_msdos_mount(mb_geom_provider_t *MB_NONNULL prov,
                                        mb_vnode_t *MB_NULLABLE covered,
                                        const char *MB_NONNULL mountpoint, bool read_only,
                                        mb_mount_t *MB_NULLABLE *MB_NONNULL out_mnt);

void mb_zfs_init(void);
[[nodiscard]] mb_errno_t mb_zfs_mount(const char *MB_NONNULL from,
                                      mb_vnode_t *MB_NULLABLE covered,
                                      const char *MB_NONNULL mountpoint, bool read_only,
                                      mb_mount_t *MB_NULLABLE *MB_NONNULL out_mnt);
[[nodiscard]] mb_errno_t mb_zfs_mount_ro(const char *MB_NONNULL from,
                                         mb_vnode_t *MB_NULLABLE covered,
                                         const char *MB_NONNULL mountpoint, bool read_only,
                                         mb_mount_t *MB_NULLABLE *MB_NONNULL out_mnt);

#endif /* MB_SERVICES_FS_H */
