/* SPDX-License-Identifier: BSD-2-Clause */
/* Copyright (c) 2026, James R Kane */
/*
 * Pure C23 POSIX ustar/PAX tar reader for unpacking preloaded mfs_root
 * archives into tmpfs (docs/lld/vnode-layer.md). Zero raw-boundary lines.
 */

#ifndef MB_LIB_ARCHIVE_H
#define MB_LIB_ARCHIVE_H

#include <mb/types.h>

enum mb_tar_kind : uint8_t {
    MB_TAR_FILE = 0,
    MB_TAR_DIR,
    MB_TAR_HARDLINK,
    MB_TAR_SYMLINK,
    MB_TAR_OTHER,
};

typedef struct {
    enum mb_tar_kind kind;
    char path[256];
    char linkname[256];
    uint32_t mode;
    uint32_t uid;
    uint32_t gid;
    uint64_t size;
    uint64_t mtime;
    mb_span_t data;
} mb_tar_entry_t;

typedef mb_errno_t (*mb_tar_cb_t)(const mb_tar_entry_t *MB_NONNULL entry, void *MB_NULLABLE ctx);

/* Walks all entries in a POSIX ustar/PAX tar archive buffer. */
[[nodiscard]] mb_errno_t mb_tar_walk(mb_span_t archive, mb_tar_cb_t MB_NONNULL cb,
                                     void *MB_NULLABLE ctx);

#endif /* MB_LIB_ARCHIVE_H */
