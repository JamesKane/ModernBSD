/* SPDX-License-Identifier: BSD-2-Clause */
/* Copyright (c) 2026, James R Kane */
/*
 * Layer 4 Block Device Service Interface (docs/design/08-drivers.md).
 * Zero raw-boundary lines.
 */

#ifndef MB_DRIVERS_BLOCK_H
#define MB_DRIVERS_BLOCK_H

#include <core/exec.h>
#include <core/lease.h>
#include <mb/types.h>

enum mb_blk_op : uint8_t {
    MB_BLK_READ = 0,
    MB_BLK_WRITE = 1,
    MB_BLK_FLUSH = 2,
    MB_BLK_DISCARD = 3,
};

typedef struct mb_block_dev mb_block_dev_t;

typedef struct {
    [[nodiscard]] mb_errno_t (*MB_NONNULL io)(mb_block_dev_t *MB_NONNULL dev, enum mb_blk_op op,
                                              uint64_t byte_off, void *MB_NULLABLE buf, size_t len,
                                              mb_sleepable_t *MB_NONNULL ctx) MB_REQUIRES(ctx);
} mb_block_ops_t;

struct mb_block_dev {
    char name[16];
    uint64_t media_size;
    uint32_t sector_size;
    bool read_only;
    bool has_flush;
    bool has_discard;
    mb_lease_t *MB_NONNULL lease;
    const mb_block_ops_t *MB_NONNULL ops;
    void *MB_NULLABLE priv;
};

typedef void (*mb_block_attach_fn_t)(mb_block_dev_t *MB_NONNULL dev);
typedef void (*mb_block_detach_fn_t)(mb_block_dev_t *MB_NONNULL dev);

/* L5 GEOM registers attach/detach callbacks before L4 PCI enumerates disks. */
void mb_block_set_callbacks(mb_block_attach_fn_t MB_NULLABLE on_attach,
                            mb_block_detach_fn_t MB_NULLABLE on_detach);
void mb_block_notify_attach(mb_block_dev_t *MB_NONNULL dev);
void mb_block_notify_detach(mb_block_dev_t *MB_NONNULL dev);

#endif /* MB_DRIVERS_BLOCK_H */
