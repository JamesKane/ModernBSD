/* SPDX-License-Identifier: BSD-2-Clause */
/* Copyright (c) 2026, James R Kane */
/*
 * Pure C23 FAT12/16/32 BPB, FAT table, and VFAT LFN/8.3 directory parser
 * (docs/lld/ufs.md). Zero raw-boundary lines; host-fuzzed with libFuzzer.
 */

#include <lib/msdos.h>
#include <mb/mem.h>

static uint16_t rd16(const uint8_t *MB_NONNULL p) {
    return (uint16_t)((uint32_t)p[0] | ((uint32_t)p[1] << 8));
}
static uint32_t rd32(const uint8_t *MB_NONNULL p) {
    return (uint32_t)p[0] | ((uint32_t)p[1] << 8) | ((uint32_t)p[2] << 16) | ((uint32_t)p[3] << 24);
}
static void wr16(uint8_t *MB_NONNULL p, uint16_t v) {
    p[0] = (uint8_t)(v & 0xffU);
    p[1] = (uint8_t)((v >> 8) & 0xffU);
}
static void wr32(uint8_t *MB_NONNULL p, uint32_t v) {
    p[0] = (uint8_t)(v & 0xffU);
    p[1] = (uint8_t)((v >> 8) & 0xffU);
    p[2] = (uint8_t)((v >> 16) & 0xffU);
    p[3] = (uint8_t)((v >> 24) & 0xffU);
}

mb_errno_t mb_msdos_parse_bpb(mb_span_t boot_sec, mb_msdos_bpb_t *MB_NONNULL out) {
    memset(out, 0, sizeof(*out));
    if (boot_sec.ptr == nullptr || boot_sec.len < 512U) {
        return MB_EINVAL;
    }
    const uint8_t *b = boot_sec.ptr;
    if (b[510] != 0x55U || b[511] != 0xaaU) {
        return MB_ENOENT;
    }
    uint16_t bps = rd16(b + 11U);
    uint8_t spc = b[13];
    uint16_t rsvd = rd16(b + 14U);
    uint8_t nfats = b[16];
    uint16_t root_cnt = rd16(b + 17U);
    uint16_t tot16 = rd16(b + 19U);
    uint16_t fatsz16 = rd16(b + 22U);
    uint32_t tot32 = rd32(b + 32U);
    uint32_t fatsz32 = rd32(b + 36U);

    if (bps != 512U && bps != 1024U && bps != 2048U && bps != 4096U) {
        return MB_EINVAL;
    }
    if (spc == 0U || (spc & (spc - 1U)) != 0U || rsvd == 0U || nfats == 0U || nfats > 4U) {
        return MB_EINVAL;
    }
    uint32_t tot = (tot16 != 0U) ? (uint32_t)tot16 : tot32;
    uint32_t fatsz = (fatsz16 != 0U) ? (uint32_t)fatsz16 : fatsz32;
    if (tot == 0U || fatsz == 0U) {
        return MB_EINVAL;
    }

    uint32_t root_dir_secs = (((uint32_t)root_cnt * 32U) + (uint32_t)bps - 1U) / (uint32_t)bps;
    uint64_t fat_total = (uint64_t)nfats * (uint64_t)fatsz;
    uint64_t first_data = (uint64_t)rsvd + fat_total + (uint64_t)root_dir_secs;
    if (first_data >= tot || first_data > UINT32_MAX) {
        return MB_EINVAL;
    }
    uint32_t data_secs = tot - (uint32_t)first_data;
    uint32_t clus_cnt = data_secs / (uint32_t)spc;
    if (clus_cnt < 1U) {
        return MB_EINVAL;
    }

    out->bytes_per_sec = bps;
    out->sec_per_clus = spc;
    out->rsvd_sec_cnt = rsvd;
    out->num_fats = nfats;
    out->root_ent_cnt = root_cnt;
    out->total_sec = tot;
    out->fat_sz_sec = fatsz;
    out->root_dir_sec = (uint32_t)((uint64_t)rsvd + fat_total);
    out->root_dir_cnt = root_dir_secs;
    out->first_data_sec = (uint32_t)first_data;
    out->data_sec_cnt = data_secs;
    out->cluster_count = clus_cnt;
    out->bytes_per_clus = (uint32_t)bps * (uint32_t)spc;

    if (clus_cnt < 4085U) {
        out->type = MB_FAT_12;
    } else if (clus_cnt < 65525U) {
        out->type = MB_FAT_16;
    } else {
        out->type = MB_FAT_32;
        out->root_clus = rd32(b + 44U);
        if (out->root_clus < 2U || out->root_clus >= clus_cnt + 2U) {
            return MB_EINVAL;
        }
    }

    const uint8_t *lbl = (out->type == MB_FAT_32) ? (b + 71U) : (b + 43U);
    memcpy(out->label, lbl, 11U);
    out->label[11] = '\0';
    return MB_OK;
}

uint64_t mb_msdos_clus_to_byte(const mb_msdos_bpb_t *MB_NONNULL bpb, uint32_t clus) {
    if (clus < 2U) {
        return 0ULL;
    }
    uint64_t sec = (uint64_t)bpb->first_data_sec + (uint64_t)(clus - 2U) * (uint64_t)bpb->sec_per_clus;
    return sec * (uint64_t)bpb->bytes_per_sec;
}

bool mb_msdos_is_eoc(const mb_msdos_bpb_t *MB_NONNULL bpb, uint32_t val) {
    switch (bpb->type) {
    case MB_FAT_12:
        return val >= 0x0ff8U;
    case MB_FAT_16:
        return val >= 0xfff8U;
    case MB_FAT_32:
        return (val & 0x0fffffffU) >= 0x0ffffff8U;
    case MB_FAT_NONE:
        return true;
    }
    return true;
}

uint32_t mb_msdos_eoc_value(const mb_msdos_bpb_t *MB_NONNULL bpb) {
    switch (bpb->type) {
    case MB_FAT_12:
        return 0x0fffU;
    case MB_FAT_16:
        return 0xffffU;
    case MB_FAT_32:
        return 0x0fffffffU;
    case MB_FAT_NONE:
        return 0U;
    }
    return 0U;
}

uint32_t mb_msdos_fat_get(const mb_msdos_bpb_t *MB_NONNULL bpb, mb_span_t fat_bytes,
                          uint32_t clus) {
    if (fat_bytes.ptr == nullptr || clus < 2U || clus >= bpb->cluster_count + 2U) {
        return mb_msdos_eoc_value(bpb);
    }
    switch (bpb->type) {
    case MB_FAT_12: {
        size_t off = (size_t)clus + ((size_t)clus / 2U);
        if (off + 2U > fat_bytes.len) {
            return 0x0fffU;
        }
        uint16_t raw = rd16(fat_bytes.ptr + off);
        return (clus & 1U) != 0U ? (uint32_t)(raw >> 4) : (uint32_t)(raw & 0x0fffU);
    }
    case MB_FAT_16: {
        size_t off = (size_t)clus * 2U;
        if (off + 2U > fat_bytes.len) {
            return 0xffffU;
        }
        return rd16(fat_bytes.ptr + off);
    }
    case MB_FAT_32: {
        size_t off = (size_t)clus * 4U;
        if (off + 4U > fat_bytes.len) {
            return 0x0fffffffU;
        }
        return rd32(fat_bytes.ptr + off) & 0x0fffffffU;
    }
    case MB_FAT_NONE:
        return 0U;
    }
    return 0U;
}

bool mb_msdos_fat_set(const mb_msdos_bpb_t *MB_NONNULL bpb, uint8_t *MB_NONNULL fat_bytes,
                      size_t fat_len, uint32_t clus, uint32_t val) {
    if (clus < 2U || clus >= bpb->cluster_count + 2U) {
        return false;
    }
    switch (bpb->type) {
    case MB_FAT_12: {
        size_t off = (size_t)clus + ((size_t)clus / 2U);
        if (off + 2U > fat_len) {
            return false;
        }
        uint16_t cur = rd16(fat_bytes + off);
        if ((clus & 1U) != 0U) {
            cur = (uint16_t)((cur & 0x000fU) | ((val & 0x0fffU) << 4));
        } else {
            cur = (uint16_t)((cur & 0xf000U) | (val & 0x0fffU));
        }
        wr16(fat_bytes + off, cur);
        return true;
    }
    case MB_FAT_16: {
        size_t off = (size_t)clus * 2U;
        if (off + 2U > fat_len) {
            return false;
        }
        wr16(fat_bytes + off, (uint16_t)val);
        return true;
    }
    case MB_FAT_32: {
        size_t off = (size_t)clus * 4U;
        if (off + 4U > fat_len) {
            return false;
        }
        uint32_t cur = rd32(fat_bytes + off) & 0xf0000000U;
        wr32(fat_bytes + off, cur | (val & 0x0fffffffU));
        return true;
    }
    case MB_FAT_NONE:
        return false;
    }
    return false;
}

static uint8_t lfn_checksum(const uint8_t short11[11]) {
    uint8_t sum = 0U;
    for (size_t i = 0U; i < 11U; i++) {
        sum = (uint8_t)(((sum & 1U) != 0U ? 0x80U : 0U) + (sum >> 1) + short11[i]);
    }
    return sum;
}

static void decode_short_name(const uint8_t raw[11], char *MB_NONNULL out) {
    size_t n = 8U;
    while (n > 0U && raw[n - 1U] == ' ') {
        n--;
    }
    size_t e = 3U;
    while (e > 0U && raw[8U + e - 1U] == ' ') {
        e--;
    }
    size_t pos = 0U;
    for (size_t i = 0U; i < n; i++) {
        out[pos++] = (char)raw[i];
    }
    if (e > 0U) {
        out[pos++] = '.';
        for (size_t i = 0U; i < e; i++) {
            out[pos++] = (char)raw[8U + i];
        }
    }
    out[pos] = '\0';
}

mb_errno_t mb_msdos_dir_next(mb_span_t dir_bytes, size_t *MB_NONNULL io_offset,
                             mb_msdos_dirent_t *MB_NONNULL out) {
    if (dir_bytes.ptr == nullptr) {
        return MB_EINVAL;
    }
    char lfn_buf[260];
    memset(lfn_buf, 0, sizeof(lfn_buf));
    bool has_lfn = false;
    uint8_t lfn_sum = 0U;
    uint8_t lfn_expect = 0U;

    size_t off = *io_offset;
    while (off + 32U <= dir_bytes.len) {
        const uint8_t *e = dir_bytes.ptr + off;
        off += 32U;
        if (e[0] == 0x00U) {
            *io_offset = dir_bytes.len;
            return MB_ENOENT;
        }
        if (e[0] == 0xe5U) {
            has_lfn = false;
            continue;
        }
        uint8_t attr = e[11];
        if (attr == MB_FAT_ATTR_LFN) {
            uint8_t seq = e[0];
            bool is_last = (seq & 0x40U) != 0U;
            uint8_t ord = seq & 0x1fU;
            if (ord == 0U || ord > 20U) {
                has_lfn = false;
                continue;
            }
            if (is_last) {
                memset(lfn_buf, 0, sizeof(lfn_buf));
                lfn_sum = e[13];
                lfn_expect = ord;
                has_lfn = true;
            } else if (!has_lfn || ord != lfn_expect || e[13] != lfn_sum) {
                has_lfn = false;
                continue;
            }
            size_t base = (size_t)(ord - 1U) * 13U;
            static const size_t k_lfn_offs[13] = {
                1U, 3U, 5U, 7U, 9U, 14U, 16U, 18U, 20U, 22U, 24U, 28U, 30U,
            };
            for (size_t i = 0U; i < 13U && base + i < 255U; i++) {
                uint16_t ch = rd16(e + k_lfn_offs[i]);
                if (ch == 0x0000U || ch == 0xffffU) {
                    lfn_buf[base + i] = '\0';
                    break;
                }
                lfn_buf[base + i] = (ch < 0x80U) ? (char)ch : '_';
            }
            lfn_expect = (uint8_t)(ord - 1U);
            continue;
        }
        if ((attr & MB_FAT_ATTR_VOLID) != 0U) {
            has_lfn = false;
            continue;
        }
        memset(out, 0, sizeof(*out));
        if (has_lfn && lfn_expect == 0U && lfn_checksum(e) == lfn_sum && lfn_buf[0] != '\0') {
            memcpy(out->name, lfn_buf, 255U);
            out->name[255] = '\0';
        } else {
            decode_short_name(e, out->name);
        }
        out->attr = attr;
        out->first_clus = ((uint32_t)rd16(e + 20U) << 16) | (uint32_t)rd16(e + 26U);
        out->file_size = rd32(e + 28U);
        out->entry_offset = off - 32U;
        *io_offset = off;
        return MB_OK;
    }
    *io_offset = dir_bytes.len;
    return MB_ENOENT;
}

static char to_upper_ascii(char c) {
    if (c >= 'a' && c <= 'z') {
        return (char)(c - ('a' - 'A'));
    }
    return c;
}

bool mb_msdos_format_short_name(const char *MB_NONNULL name, uint8_t *MB_NONNULL out11) {
    memset(out11, ' ', 11U);
    if (name[0] == '\0' || strcmp(name, ".") == 0 || strcmp(name, "..") == 0) {
        return false;
    }
    const char *dot = nullptr;
    for (const char *p = name; *p != '\0'; p++) {
        if (*p == '.') {
            dot = p;
        }
    }
    size_t base_len = (dot != nullptr) ? (size_t)(dot - name) : strlen(name);
    size_t ext_len = (dot != nullptr) ? strlen(dot + 1) : 0U;
    if (base_len == 0U || base_len > 8U || ext_len > 3U) {
        return false;
    }
    for (size_t i = 0U; i < base_len; i++) {
        char c = to_upper_ascii(name[i]);
        if (c == '.' || c == '/' || c == ' ') {
            return false;
        }
        out11[i] = (uint8_t)c;
    }
    for (size_t i = 0U; i < ext_len; i++) {
        char c = to_upper_ascii(dot[1U + i]);
        if (c == '.' || c == '/' || c == ' ') {
            return false;
        }
        out11[8U + i] = (uint8_t)c;
    }
    return true;
}

bool mb_msdos_name_eq_ci(const char *MB_NONNULL a, const char *MB_NONNULL b) {
    size_t i = 0U;
    while (a[i] != '\0' && b[i] != '\0') {
        if (to_upper_ascii(a[i]) != to_upper_ascii(b[i])) {
            return false;
        }
        i++;
    }
    return a[i] == '\0' && b[i] == '\0';
}
