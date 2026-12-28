/* SPDX-License-Identifier: BSD-2-Clause */
/* Copyright (c) 2026, James R Kane */
/*
 * Layer 2 pure C23 FAT12/16/32 (msdosfs) BPB, FAT table, and directory parser
 * (docs/lld/ufs.md). Zero raw-boundary lines; fuzzed on host with libFuzzer.
 */

#ifndef MB_LIB_MSDOS_H
#define MB_LIB_MSDOS_H

#include <mb/types.h>

enum mb_fat_type : uint8_t {
    MB_FAT_NONE = 0,
    MB_FAT_12 = 12,
    MB_FAT_16 = 16,
    MB_FAT_32 = 32,
};

typedef struct {
    enum mb_fat_type type;
    uint16_t bytes_per_sec;
    uint8_t sec_per_clus;
    uint16_t rsvd_sec_cnt;
    uint8_t num_fats;
    uint16_t root_ent_cnt;
    uint32_t total_sec;
    uint32_t fat_sz_sec;
    uint32_t root_clus; /* FAT32 only; 0 for FAT12/16 */
    uint32_t root_dir_sec;
    uint32_t root_dir_cnt;
    uint32_t first_data_sec;
    uint32_t data_sec_cnt;
    uint32_t cluster_count;
    uint32_t bytes_per_clus;
    char label[12];
} mb_msdos_bpb_t;

constexpr uint8_t MB_FAT_ATTR_RO = 0x01U;
constexpr uint8_t MB_FAT_ATTR_HIDDEN = 0x02U;
constexpr uint8_t MB_FAT_ATTR_SYS = 0x04U;
constexpr uint8_t MB_FAT_ATTR_VOLID = 0x08U;
constexpr uint8_t MB_FAT_ATTR_DIR = 0x10U;
constexpr uint8_t MB_FAT_ATTR_ARCHIVE = 0x20U;
constexpr uint8_t MB_FAT_ATTR_LFN = 0x0fU;

typedef struct {
    char name[256];
    uint8_t attr;
    uint32_t first_clus;
    uint32_t file_size;
    size_t entry_offset; /* byte offset of 8.3 entry within directory stream */
} mb_msdos_dirent_t;

[[nodiscard]] mb_errno_t mb_msdos_parse_bpb(mb_span_t boot_sec, mb_msdos_bpb_t *MB_NONNULL out);
uint64_t mb_msdos_clus_to_byte(const mb_msdos_bpb_t *MB_NONNULL bpb, uint32_t clus);
bool mb_msdos_is_eoc(const mb_msdos_bpb_t *MB_NONNULL bpb, uint32_t val);
uint32_t mb_msdos_eoc_value(const mb_msdos_bpb_t *MB_NONNULL bpb);
uint32_t mb_msdos_fat_get(const mb_msdos_bpb_t *MB_NONNULL bpb, mb_span_t fat_bytes,
                          uint32_t clus);
bool mb_msdos_fat_set(const mb_msdos_bpb_t *MB_NONNULL bpb, uint8_t *MB_NONNULL fat_bytes,
                      size_t fat_len, uint32_t clus, uint32_t val);

/* Iterate directory entries (combining VFAT LFN entries with 8.3 entries). */
[[nodiscard]] mb_errno_t mb_msdos_dir_next(mb_span_t dir_bytes, size_t *MB_NONNULL io_offset,
                                           mb_msdos_dirent_t *MB_NONNULL out);
bool mb_msdos_format_short_name(const char *MB_NONNULL name, uint8_t *MB_NONNULL out11);
bool mb_msdos_name_eq_ci(const char *MB_NONNULL a, const char *MB_NONNULL b);

#endif /* MB_LIB_MSDOS_H */
