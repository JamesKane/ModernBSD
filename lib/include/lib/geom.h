/* SPDX-License-Identifier: BSD-2-Clause */
/* Copyright (c) 2026, James R Kane */
/*
 * Layer 2 pure C23 GPT and MBR partition table parser (docs/lld/storage-graph.md).
 * Zero raw-boundary lines; fuzzed on host with libFuzzer + ASan/UBSan.
 */

#ifndef MB_LIB_GEOM_H
#define MB_LIB_GEOM_H

#include <mb/types.h>

constexpr size_t MB_PART_MAX_ENTRIES = 32U;

enum mb_part_scheme : uint8_t {
    MB_PART_NONE = 0,
    MB_PART_GPT = 1,
    MB_PART_MBR = 2,
};

enum mb_part_kind : uint8_t {
    MB_PKIND_UNKNOWN = 0,
    MB_PKIND_EFI = 1,
    MB_PKIND_FREEBSD_UFS = 2,
    MB_PKIND_FREEBSD_BOOT = 3,
    MB_PKIND_FREEBSD_SWAP = 4,
    MB_PKIND_FREEBSD_ZFS = 5,
    MB_PKIND_MSDOS = 6,
};

typedef struct {
    uint32_t index; /* 1-based partition number (p1, p2 / s1, s2) */
    uint64_t start_lba;
    uint64_t sector_count;
    enum mb_part_kind kind;
    uint8_t type_guid[16];
    uint8_t part_guid[16];
    char label[40];
} mb_part_entry_t;

typedef struct {
    enum mb_part_scheme scheme;
    uint32_t sector_size;
    uint64_t total_sectors;
    uint64_t first_usable_lba;
    uint64_t last_usable_lba;
    uint8_t disk_guid[16];
    size_t count;
    mb_part_entry_t entries[MB_PART_MAX_ENTRIES];
} mb_part_table_t;

/* Standard IEEE CRC32 (used by GPT headers & partition arrays). */
uint32_t mb_crc32_ieee(const uint8_t *MB_NONNULL data, size_t len);

/*
 * Parse MBR or GPT partition table from the initial disk sectors (typically
 * first 34 sectors = 17408 bytes for 512-byte sectors). Validates signatures,
 * CRC32 checksums, LBA bounds, and non-overlapping ranges.
 */
[[nodiscard]] mb_errno_t mb_part_parse(mb_span_t head_sectors, uint32_t sector_size,
                                       uint64_t total_sectors, mb_part_table_t *MB_NONNULL out);

const char *MB_NONNULL mb_part_kind_name(enum mb_part_kind kind);

#endif /* MB_LIB_GEOM_H */
