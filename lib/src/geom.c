/* SPDX-License-Identifier: BSD-2-Clause */
/* Copyright (c) 2026, James R Kane */
/*
 * Pure C23 MBR & GPT partition table parser (docs/lld/storage-graph.md).
 * Bounds-checked byte decoding; zero raw-boundary lines.
 */

#include <lib/geom.h>
#include <mb/mem.h>

static uint16_t rd16(const uint8_t *MB_NONNULL p) {
    return (uint16_t)((uint32_t)p[0] | ((uint32_t)p[1] << 8));
}

static uint32_t rd32(const uint8_t *MB_NONNULL p) {
    return (uint32_t)p[0] | ((uint32_t)p[1] << 8) | ((uint32_t)p[2] << 16) | ((uint32_t)p[3] << 24);
}

static uint64_t rd64(const uint8_t *MB_NONNULL p) {
    return (uint64_t)rd32(p) | ((uint64_t)rd32(p + 4U) << 32);
}

uint32_t mb_crc32_ieee(const uint8_t *MB_NONNULL data, size_t len) {
    uint32_t crc = 0xffffffffU;
    for (size_t i = 0U; i < len; i++) {
        crc ^= data[i];
        for (uint32_t b = 0U; b < 8U; b++) {
            uint32_t mask = (crc & 1U) != 0U ? 0xedb88320U : 0U;
            crc = (crc >> 1) ^ mask;
        }
    }
    return crc ^ 0xffffffffU;
}

/* Well-known GPT type GUIDs in on-disk mixed-endian byte order. */
static const uint8_t k_guid_efi[16] = {
    0x28, 0x73, 0x2a, 0xc1, 0x1f, 0xf8, 0xd2, 0x11, 0xba, 0x4b, 0x00, 0xa0, 0xc9, 0x3e, 0xc9, 0x3b,
};
static const uint8_t k_guid_freebsd_ufs[16] = {
    0xb6, 0x7c, 0x6e, 0x51, 0xcf, 0x6e, 0xd6, 0x11, 0x8f, 0xf8, 0x00, 0x02, 0x2d, 0x09, 0x71, 0x2b,
};
static const uint8_t k_guid_freebsd_boot[16] = {
    0x9d, 0x6b, 0xbd, 0x83, 0x41, 0x7f, 0xdc, 0x11, 0xbe, 0x0b, 0x00, 0x15, 0x60, 0xb8, 0x4f, 0x0f,
};
static const uint8_t k_guid_freebsd_swap[16] = {
    0xb5, 0x7c, 0x6e, 0x51, 0xcf, 0x6e, 0xd6, 0x11, 0x8f, 0xf8, 0x00, 0x02, 0x2d, 0x09, 0x71, 0x2b,
};
static const uint8_t k_guid_freebsd_zfs[16] = {
    0xba, 0x7c, 0x6e, 0x51, 0xcf, 0x6e, 0xd6, 0x11, 0x8f, 0xf8, 0x00, 0x02, 0x2d, 0x09, 0x71, 0x2b,
};
static const uint8_t k_guid_ms_basic[16] = {
    0xa2, 0xa0, 0xd0, 0xeb, 0xe5, 0xb9, 0x33, 0x44, 0x87, 0xc0, 0x68, 0xb6, 0xb7, 0x26, 0x99, 0xc7,
};

static bool guid_is_zero(const uint8_t g[16]) {
    for (size_t i = 0U; i < 16U; i++) {
        if (g[i] != 0U) {
            return false;
        }
    }
    return true;
}

static enum mb_part_kind classify_gpt_guid(const uint8_t g[16]) {
    if (memcmp(g, k_guid_efi, 16U) == 0) {
        return MB_PKIND_EFI;
    }
    if (memcmp(g, k_guid_freebsd_ufs, 16U) == 0) {
        return MB_PKIND_FREEBSD_UFS;
    }
    if (memcmp(g, k_guid_freebsd_boot, 16U) == 0) {
        return MB_PKIND_FREEBSD_BOOT;
    }
    if (memcmp(g, k_guid_freebsd_swap, 16U) == 0) {
        return MB_PKIND_FREEBSD_SWAP;
    }
    if (memcmp(g, k_guid_freebsd_zfs, 16U) == 0) {
        return MB_PKIND_FREEBSD_ZFS;
    }
    if (memcmp(g, k_guid_ms_basic, 16U) == 0) {
        return MB_PKIND_MSDOS;
    }
    return MB_PKIND_UNKNOWN;
}

static bool range_overlaps_existing(const mb_part_table_t *MB_NONNULL tbl, uint64_t start,
                                    uint64_t count) {
    if (count == 0U || start > UINT64_MAX - count) {
        return true;
    }
    uint64_t end = start + count;
    for (size_t i = 0U; i < tbl->count; i++) {
        uint64_t s = tbl->entries[i].start_lba;
        uint64_t e = s + tbl->entries[i].sector_count;
        if (start < e && s < end) {
            return true;
        }
    }
    return false;
}

static void decode_gpt_label(const uint8_t *MB_NONNULL utf16le, char *MB_NONNULL out,
                             size_t out_cap) {
    size_t pos = 0U;
    for (size_t i = 0U; i < 36U && pos + 1U < out_cap; i++) {
        uint16_t ch = rd16(utf16le + i * 2U);
        if (ch == 0U) {
            break;
        }
        if (ch >= 0x20U && ch <= 0x7eU && ch != '/') {
            out[pos++] = (char)ch;
        } else {
            out[pos++] = '_';
        }
    }
    out[pos] = '\0';
}

static mb_errno_t parse_gpt(mb_span_t buf, uint32_t sector_size, uint64_t total_sectors,
                            mb_part_table_t *MB_NONNULL out) {
    if (buf.len < (size_t)sector_size * 2U) {
        return MB_ENOENT;
    }
    const uint8_t *hdr = buf.ptr + sector_size;
    if (memcmp(hdr, "EFI PART", 8U) != 0) {
        return MB_ENOENT;
    }
    uint32_t hdr_size = rd32(hdr + 12U);
    if (hdr_size < 92U || hdr_size > sector_size || hdr_size > 512U) {
        return MB_EINVAL;
    }
    uint32_t hdr_crc_stored = rd32(hdr + 16U);
    uint8_t hdr_copy[512];
    memcpy(hdr_copy, hdr, hdr_size);
    hdr_copy[16] = 0U;
    hdr_copy[17] = 0U;
    hdr_copy[18] = 0U;
    hdr_copy[19] = 0U;
    if (mb_crc32_ieee(hdr_copy, hdr_size) != hdr_crc_stored) {
        return MB_EINVAL;
    }

    uint64_t first_usable = rd64(hdr + 40U);
    uint64_t last_usable = rd64(hdr + 48U);
    uint64_t entries_lba = rd64(hdr + 72U);
    uint32_t num_entries = rd32(hdr + 80U);
    uint32_t entry_size = rd32(hdr + 84U);
    uint32_t entries_crc = rd32(hdr + 88U);

    if (entry_size < 128U || entry_size > 1024U || (entry_size & 7U) != 0U || num_entries == 0U ||
        num_entries > 4096U) {
        return MB_EINVAL;
    }
    if (first_usable > last_usable || (total_sectors > 0U && last_usable >= total_sectors)) {
        return MB_EINVAL;
    }
    uint64_t arr_bytes = (uint64_t)num_entries * (uint64_t)entry_size;
    if (entries_lba > UINT64_MAX / sector_size) {
        return MB_EINVAL;
    }
    uint64_t arr_off = entries_lba * (uint64_t)sector_size;
    if (arr_off > buf.len || arr_bytes > buf.len - arr_off) {
        return MB_EINVAL;
    }
    if (mb_crc32_ieee(buf.ptr + arr_off, (size_t)arr_bytes) != entries_crc) {
        return MB_EINVAL;
    }

    out->scheme = MB_PART_GPT;
    out->sector_size = sector_size;
    out->total_sectors = total_sectors;
    out->first_usable_lba = first_usable;
    out->last_usable_lba = last_usable;
    memcpy(out->disk_guid, hdr + 56U, 16U);
    out->count = 0U;

    for (uint32_t i = 0U; i < num_entries; i++) {
        const uint8_t *e = buf.ptr + arr_off + (size_t)i * (size_t)entry_size;
        if (guid_is_zero(e)) {
            continue;
        }
        uint64_t s_lba = rd64(e + 32U);
        uint64_t e_lba = rd64(e + 40U);
        if (s_lba < first_usable || e_lba > last_usable || e_lba < s_lba) {
            return MB_EINVAL;
        }
        uint64_t count = e_lba - s_lba + 1ULL;
        if (range_overlaps_existing(out, s_lba, count)) {
            return MB_EINVAL;
        }
        if (out->count < MB_PART_MAX_ENTRIES) {
            mb_part_entry_t *pe = &out->entries[out->count++];
            memset(pe, 0, sizeof(*pe));
            pe->index = i + 1U;
            pe->start_lba = s_lba;
            pe->sector_count = count;
            memcpy(pe->type_guid, e, 16U);
            memcpy(pe->part_guid, e + 16U, 16U);
            pe->kind = classify_gpt_guid(pe->type_guid);
            decode_gpt_label(e + 56U, pe->label, sizeof(pe->label));
        }
    }
    return MB_OK;
}

static enum mb_part_kind classify_mbr_type(uint8_t t) {
    switch (t) {
    case 0xefU:
        return MB_PKIND_EFI;
    case 0xa5U:
        return MB_PKIND_FREEBSD_UFS;
    case 0x01U:
    case 0x04U:
    case 0x06U:
    case 0x0bU:
    case 0x0cU:
    case 0x0eU:
        return MB_PKIND_MSDOS;
    default:
        return MB_PKIND_UNKNOWN;
    }
}

mb_errno_t mb_part_parse(mb_span_t head_sectors, uint32_t sector_size, uint64_t total_sectors,
                         mb_part_table_t *MB_NONNULL out) {
    memset(out, 0, sizeof(*out));
    if (sector_size < 512U || (sector_size & (sector_size - 1U)) != 0U || sector_size > 4096U) {
        return MB_EINVAL;
    }
    if (head_sectors.ptr == nullptr || head_sectors.len < 512U) {
        return MB_EINVAL;
    }

    /* Check GPT at LBA 1 first when protective MBR (0xEE) or valid EFI PART header exists. */
    mb_errno_t gpt_err = parse_gpt(head_sectors, sector_size, total_sectors, out);
    if (mb_is_ok(gpt_err)) {
        return MB_OK;
    }

    /* Fallback to classic MBR at LBA 0. */
    if (head_sectors.ptr[510] != 0x55U || head_sectors.ptr[511] != 0xaaU) {
        return MB_ENOENT;
    }

    bool has_protective = false;
    out->scheme = MB_PART_MBR;
    out->sector_size = sector_size;
    out->total_sectors = total_sectors;
    out->first_usable_lba = 1ULL;
    out->last_usable_lba = total_sectors > 0U ? total_sectors - 1ULL : UINT64_MAX;
    out->count = 0U;

    for (uint32_t i = 0U; i < 4U; i++) {
        const uint8_t *pe = head_sectors.ptr + 446U + i * 16U;
        uint8_t ptype = pe[4];
        uint32_t lba_start = rd32(pe + 8U);
        uint32_t lba_len = rd32(pe + 12U);
        if (ptype == 0U || lba_len == 0U) {
            continue;
        }
        if (ptype == 0xeeU) {
            has_protective = true;
            continue;
        }
        if (lba_start == 0U) {
            return MB_EINVAL;
        }
        if (total_sectors > 0U && ((uint64_t)lba_start + (uint64_t)lba_len > total_sectors)) {
            return MB_EINVAL;
        }
        if (range_overlaps_existing(out, lba_start, lba_len)) {
            return MB_EINVAL;
        }
        mb_part_entry_t *dst = &out->entries[out->count++];
        memset(dst, 0, sizeof(*dst));
        dst->index = i + 1U;
        dst->start_lba = lba_start;
        dst->sector_count = lba_len;
        dst->kind = classify_mbr_type(ptype);
    }

    if (out->count == 0U) {
        memset(out, 0, sizeof(*out));
        return has_protective ? gpt_err : MB_ENOENT;
    }
    return MB_OK;
}

const char *MB_NONNULL mb_part_kind_name(enum mb_part_kind kind) {
    switch (kind) {
    case MB_PKIND_EFI:
        return "efi";
    case MB_PKIND_FREEBSD_UFS:
        return "freebsd-ufs";
    case MB_PKIND_FREEBSD_BOOT:
        return "freebsd-boot";
    case MB_PKIND_FREEBSD_SWAP:
        return "freebsd-swap";
    case MB_PKIND_FREEBSD_ZFS:
        return "freebsd-zfs";
    case MB_PKIND_MSDOS:
        return "ms-basic-data";
    case MB_PKIND_UNKNOWN:
        return "unknown";
    }
    return "unknown";
}
