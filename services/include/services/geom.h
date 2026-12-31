/* SPDX-License-Identifier: BSD-2-Clause */
/* Copyright (c) 2026, James R Kane */
/*
 * Layer 5 GEOM-Compatible Storage Graph: DISK, PART (GPT/MBR), LABEL (/dev/gpt),
 * MD (memory disk), orphan/spoil over mb_gate_t, and kern.geom.confxml projection
 * (docs/lld/storage-graph.md). Zero raw-boundary lines.
 */

#ifndef MB_SERVICES_GEOM_H
#define MB_SERVICES_GEOM_H

#include <core/exec.h>
#include <drivers/block.h>
#include <lib/geom.h>
#include <lib/lease.h>
#include <lib/m11_dev.h>
#include <mb/types.h>

enum mb_geom_class : uint8_t {
    MB_GEOM_DISK = 0,
    MB_GEOM_PART = 1,
    MB_GEOM_LABEL = 2,
    MB_GEOM_MD = 3,
};

enum mb_bio_cmd : uint8_t {
    MB_BIO_READ = 0,
    MB_BIO_WRITE = 1,
    MB_BIO_FLUSH = 2,
    MB_BIO_DELETE = 3,
};

typedef struct mb_geom_provider {
    bool active;
    bool orphaned;
    bool read_only;
    mb_dev_ro_latch_t ro_latch;
    enum mb_geom_class cls;
    enum mb_part_kind part_kind;
    uint32_t part_index;
    char name[48]; /* e.g. "vtbd0", "vtbd0p2", "gpt/rootfs", "md0" */
    uint64_t media_size;
    uint32_t sector_size;
    uint64_t byte_offset; /* offset within parent provider */

    mb_gate_t gate;
    struct mb_geom_provider *MB_NULLABLE parent;
    mb_block_dev_t *MB_NULLABLE bdev;
    uint8_t *MB_NULLABLE md_data;
    size_t md_size;
} mb_geom_provider_t;

void mb_geom_init(void);
mb_geom_provider_t *MB_NULLABLE mb_geom_find(const char *MB_NONNULL name);
mb_geom_provider_t *MB_NULLABLE mb_geom_find_by_kind(enum mb_part_kind kind);
size_t mb_geom_list_providers(mb_geom_provider_t *MB_NULLABLE *MB_NONNULL out, size_t max_out);
[[nodiscard]] mb_errno_t mb_geom_io(mb_geom_provider_t *MB_NONNULL pp, enum mb_bio_cmd cmd,
                                    uint64_t byte_off, void *MB_NULLABLE buf, size_t len,
                                    mb_sleepable_t *MB_NONNULL ctx) MB_REQUIRES(ctx);

[[nodiscard]] mb_errno_t mb_geom_md_create(const char *MB_NONNULL name, size_t size_bytes,
                                           mb_geom_provider_t *MB_NULLABLE *MB_NULLABLE out);
void mb_geom_orphan(mb_geom_provider_t *MB_NONNULL pp);
void mb_geom_spoil(mb_geom_provider_t *MB_NONNULL pp);
/*
 * Irreversibly write-protects internal host disks (nda* / ada*) other than the
 * active root disk (e.g. "da0" or "nda1" from root_from="ufs:nda1p2").
 */
uint32_t mb_geom_protect_internal_disks(const char *MB_NULLABLE root_from);
size_t mb_geom_format_protected_disks(char *MB_NONNULL buf, size_t cap);

size_t mb_geom_format_confxml(char *MB_NONNULL buf, size_t cap);

#endif /* MB_SERVICES_GEOM_H */
