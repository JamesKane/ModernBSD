/* SPDX-License-Identifier: BSD-2-Clause */
/* Copyright (c) 2026, James R Kane */
/*
 * Layer 2 pure C23 clean-room ZFS-Lite SPA v5000 write-side encoders,
 * LZ4 block compressor, extent range tree, space map v1/v2 codec,
 * MicroZAP/FatZAP mutators & upgrader, SA packer, and minimal in-pool ZIL
 * codec (docs/lld/zfs-write.md). Zero raw-boundary lines, zero heap, zero float.
 */

#include <lib/zfs.h>
#include <mb/mem.h>
#include <stdckdint.h>

/* ---------------- Explicit Endian Helpers ---------------- */

static uint16_t rd16le(const uint8_t *MB_NONNULL p) {
    return (uint16_t)((uint16_t)p[0] | ((uint16_t)p[1] << 8));
}

static uint32_t rd32le(const uint8_t *MB_NONNULL p) {
    return (uint32_t)p[0] | ((uint32_t)p[1] << 8) | ((uint32_t)p[2] << 16) |
           ((uint32_t)p[3] << 24);
}

static uint64_t rd64le(const uint8_t *MB_NONNULL p) {
    uint64_t lo = (uint64_t)rd32le(p);
    uint64_t hi = (uint64_t)rd32le(p + 4U);
    return lo | (hi << 32);
}

static void wr16le(uint8_t *MB_NONNULL p, uint16_t v) {
    p[0] = (uint8_t)(v & 0xffU);
    p[1] = (uint8_t)((v >> 8) & 0xffU);
}

static void wr32le(uint8_t *MB_NONNULL p, uint32_t v) {
    p[0] = (uint8_t)(v & 0xffU);
    p[1] = (uint8_t)((v >> 8) & 0xffU);
    p[2] = (uint8_t)((v >> 16) & 0xffU);
    p[3] = (uint8_t)((v >> 24) & 0xffU);
}

static void wr32be(uint8_t *MB_NONNULL p, uint32_t v) {
    p[0] = (uint8_t)((v >> 24) & 0xffU);
    p[1] = (uint8_t)((v >> 16) & 0xffU);
    p[2] = (uint8_t)((v >> 8) & 0xffU);
    p[3] = (uint8_t)(v & 0xffU);
}

static void wr64le(uint8_t *MB_NONNULL p, uint64_t v) {
    wr32le(p, (uint32_t)(v & 0xffffffffULL));
    wr32le(p + 4U, (uint32_t)(v >> 32));
}

static void wr64be(uint8_t *MB_NONNULL p, uint64_t v) {
    wr32be(p, (uint32_t)(v >> 32));
    wr32be(p + 4U, (uint32_t)(v & 0xffffffffULL));
}

/* ---------------- Write Feature Eligibility ---------------- */

static const char *const k_features_for_write[] = {
    "com.delphix:async_destroy",
    "com.delphix:bookmarks",
    "com.delphix:embedded_data",
    "com.delphix:empty_bpobj",
    "com.delphix:enabled_txg",
    "com.delphix:extensible_dataset",
    "com.delphix:head_errlog",
    "com.delphix:hole_birth",
    "com.delphix:log_spacemap",
    "com.delphix:spacemap_histogram",
    "com.delphix:spacemap_v2",
    "com.klarasystems:vdev_zaps_v2",
    "org.freebsd:zstd_compress",
    "org.illumos:async_destroy",
    "org.illumos:empty_bpobj",
    "org.illumos:lz4_compress",
    "org.illumos:sha512",
    "org.open-zfs:large_blocks",
    "org.openzfs:blake3",
    "org.openzfs:head_errlog",
    "org.openzfs:zilsaxattr",
    "org.zfsonlinux:large_dnode",
    "org.zfsonlinux:project_quota",
    "org.zfsonlinux:userobj_accounting",
};

bool mb_zfs_feature_write_supported(const char *MB_NONNULL name, size_t len) {
    while (len > 0U && name[len - 1U] == '\0') {
        len--;
    }
    if (len == 0U) {
        return true;
    }
    for (size_t i = 0U; i < sizeof(k_features_for_write) / sizeof(k_features_for_write[0]); i++) {
        size_t flen = strlen(k_features_for_write[i]);
        if (flen == len && memcmp(name, k_features_for_write[i], len) == 0) {
            return true;
        }
    }
    return false;
}

/* ---------------- Checksums & Label/Uberblock ECK Stamping ---------------- */

void mb_zfs_compute_cksum(uint8_t alg, mb_span_t data, const uint8_t *MB_NULLABLE salt32,
                          mb_zfs_cksum_t *MB_NONNULL out) {
    memset(out, 0, sizeof(*out));
    switch ((enum mb_zfs_cksum_alg)alg) {
    case MB_ZFS_CKSUM_OFF:
    case MB_ZFS_CKSUM_NOPARITY:
        return;
    case MB_ZFS_CKSUM_FLETCHER_2:
        mb_zfs_fletcher2(data, false, out);
        return;
    case MB_ZFS_CKSUM_SHA256:
    case MB_ZFS_CKSUM_LABEL:
    case MB_ZFS_CKSUM_GANG_HEADER:
    case MB_ZFS_CKSUM_ZILOG2:
        mb_zfs_sha256_cksum(data, out);
        return;
    case MB_ZFS_CKSUM_SHA512:
        mb_zfs_sha512_256_cksum(data, out);
        return;
    case MB_ZFS_CKSUM_BLAKE3:
        mb_zfs_blake3_cksum(data, salt32, out);
        return;
    case MB_ZFS_CKSUM_INHERIT:
    case MB_ZFS_CKSUM_ON:
    case MB_ZFS_CKSUM_FLETCHER_4:
    case MB_ZFS_CKSUM_SKEIN:
    case MB_ZFS_CKSUM_EDONR:
    default:
        mb_zfs_fletcher4(data, false, out);
        return;
    }
}

void mb_zfs_stamp_eck_label(mb_mut_span_t block, uint64_t phys_offset) {
    if (block.ptr == nullptr || block.len < MB_ZFS_ZIO_ECK_SIZE) {
        return;
    }
    size_t eck_off = block.len - MB_ZFS_ZIO_ECK_SIZE;
    wr64le(block.ptr + eck_off + 0U, MB_ZFS_ZEC_MAGIC);
    wr64le(block.ptr + eck_off + 8U, phys_offset);
    wr64le(block.ptr + eck_off + 16U, 0ULL);
    wr64le(block.ptr + eck_off + 24U, 0ULL);
    wr64le(block.ptr + eck_off + 32U, 0ULL);

    mb_zfs_cksum_t cksum = {};
    mb_zfs_sha256_cksum((mb_span_t){ .ptr = block.ptr, .len = block.len }, &cksum);
    for (size_t i = 0U; i < 4U; i++) {
        wr64le(block.ptr + eck_off + 8U + i * 8U, cksum.word[i]);
    }
}

/* ---------------- Clean-Room LZ4 Block Compressor (OpenZFS 4-Byte BE Prefix) ---------------- */

static uint32_t lz4_hash4(const uint8_t *MB_NONNULL p) {
    uint32_t v = rd32le(p);
    return (v * 2654435761U) >> 20; /* 12-bit index into 4096-entry table */
}

static bool lz4_emit_len(uint8_t *MB_NONNULL dst, size_t dst_cap, size_t *MB_NONNULL op,
                         size_t len) {
    while (len >= 255U) {
        if (*op >= dst_cap) {
            return false;
        }
        dst[(*op)++] = 255U;
        len -= 255U;
    }
    if (*op >= dst_cap) {
        return false;
    }
    dst[(*op)++] = (uint8_t)len;
    return true;
}

mb_errno_t mb_zfs_compress_lz4(
    mb_span_t src, mb_mut_span_t dst,
    uint16_t hash_tbl[MB_NONNULL static MB_ZFS_LZ4_HASH_ENTRIES], size_t *MB_NONNULL out_len) {
    *out_len = 0U;
    if (src.ptr == nullptr || dst.ptr == nullptr || src.len == 0U || src.len > 1048576U ||
        dst.len < 8U) {
        return MB_EINVAL;
    }

    /* Require compressed output + 4-byte BE prefix to strictly beat src.len. */
    size_t max_out = dst.len;
    if (max_out > src.len) {
        max_out = src.len;
    }
    if (max_out <= 4U) {
        return MB_ENOSPC;
    }

    memset(hash_tbl, 0, MB_ZFS_LZ4_HASH_ENTRIES * sizeof(uint16_t));

    size_t op = 4U; /* reserve 4-byte BE compressed payload length */
    size_t ip = 0U;
    size_t anchor = 0U;
    size_t mflimit = (src.len > 12U) ? (src.len - 12U) : 0U;
    size_t matchlimit = (src.len > 5U) ? (src.len - 5U) : 0U;

    if (src.len >= 13U) {
        hash_tbl[lz4_hash4(src.ptr)] = 0U;
        ip = 1U;
        while (ip < mflimit) {
            uint32_t h = lz4_hash4(src.ptr + ip);
            size_t ref = (size_t)hash_tbl[h];
            if (ip <= 65535U) {
                hash_tbl[h] = (uint16_t)ip;
            } else {
                /* For >64 KiB inputs, slide reference base by 64 KiB chunks. */
                size_t base = ip & ~(size_t)0xffffU;
                size_t cand = base + ref;
                if (cand >= ip && base >= 65536U) {
                    cand -= 65536U;
                }
                hash_tbl[h] = (uint16_t)(ip & 0xffffU);
                ref = cand;
            }

            if (ref >= ip || (ip - ref) > 65535U || (ip - ref) == 0U ||
                rd32le(src.ptr + ref) != rd32le(src.ptr + ip)) {
                ip++;
                continue;
            }

            /* Found >= 4-byte match at (ref, ip). Emit literals + match. */
            size_t lit_len = ip - anchor;
            if (op >= max_out) {
                return MB_ENOSPC;
            }
            size_t token_pos = op++;
            uint8_t lit_nib = (lit_len >= 15U) ? 15U : (uint8_t)lit_len;
            if (lit_len >= 15U) {
                if (!lz4_emit_len(dst.ptr, max_out, &op, lit_len - 15U)) {
                    return MB_ENOSPC;
                }
            }
            if (lit_len > max_out - op) {
                return MB_ENOSPC;
            }
            if (lit_len > 0U) {
                memcpy(dst.ptr + op, src.ptr + anchor, lit_len);
                op += lit_len;
            }

            uint16_t offset = (uint16_t)(ip - ref);
            if (2U > max_out - op) {
                return MB_ENOSPC;
            }
            wr16le(dst.ptr + op, offset);
            op += 2U;

            size_t mlen = 4U;
            while (ip + mlen < matchlimit && src.ptr[ref + mlen] == src.ptr[ip + mlen]) {
                mlen++;
            }
            size_t extra = mlen - 4U;
            uint8_t mat_nib = (extra >= 15U) ? 15U : (uint8_t)extra;
            dst.ptr[token_pos] = (uint8_t)((lit_nib << 4) | mat_nib);
            if (extra >= 15U) {
                if (!lz4_emit_len(dst.ptr, max_out, &op, extra - 15U)) {
                    return MB_ENOSPC;
                }
            }

            ip += mlen;
            anchor = ip;
            if (ip < mflimit && ip >= 2U) {
                hash_tbl[lz4_hash4(src.ptr + ip - 2U)] = (uint16_t)((ip - 2U) & 0xffffU);
            }
        }
    }

    /* Emit final trailing literals. */
    size_t last_lit = src.len - anchor;
    if (op >= max_out) {
        return MB_ENOSPC;
    }
    uint8_t last_nib = (last_lit >= 15U) ? 15U : (uint8_t)last_lit;
    dst.ptr[op++] = (uint8_t)(last_nib << 4);
    if (last_lit >= 15U) {
        if (!lz4_emit_len(dst.ptr, max_out, &op, last_lit - 15U)) {
            return MB_ENOSPC;
        }
    }
    if (last_lit > max_out - op) {
        return MB_ENOSPC;
    }
    if (last_lit > 0U) {
        memcpy(dst.ptr + op, src.ptr + anchor, last_lit);
        op += last_lit;
    }

    wr32be(dst.ptr, (uint32_t)(op - 4U));
    *out_len = op;
    return MB_OK;
}

/* ---------------- Extent Range Tree (Metaslab Allocator) ---------------- */

void mb_zfs_rt_init(mb_zfs_range_tree_t *MB_NONNULL rt, mb_zfs_extent_t *MB_NONNULL segs,
                    size_t cap) {
    rt->segs = segs;
    rt->count = 0U;
    rt->cap = cap;
    rt->total_space = 0ULL;
}

mb_errno_t mb_zfs_rt_add(mb_zfs_range_tree_t *MB_NONNULL rt, uint64_t start, uint64_t len) {
    if (len == 0ULL) {
        return MB_OK;
    }
    uint64_t end = 0ULL;
    if (ckd_add(&end, start, len)) {
        return MB_EOVERFLOW;
    }

    /* Find first segment with seg_end >= start. */
    size_t pos = 0U;
    while (pos < rt->count && rt->segs[pos].start + rt->segs[pos].len < start) {
        pos++;
    }

    /* Merge with all overlapping or directly adjacent segments. */
    uint64_t merged_start = start;
    uint64_t merged_end = end;
    size_t merge_end = pos;
    uint64_t removed_space = 0ULL;

    while (merge_end < rt->count && rt->segs[merge_end].start <= merged_end) {
        uint64_t s = rt->segs[merge_end].start;
        uint64_t e = s + rt->segs[merge_end].len;
        if (s < merged_start) {
            merged_start = s;
        }
        if (e > merged_end) {
            merged_end = e;
        }
        removed_space += rt->segs[merge_end].len;
        merge_end++;
    }

    size_t merged_cnt = merge_end - pos;
    if (merged_cnt == 0U) {
        if (rt->count >= rt->cap) {
            return MB_ENOSPC;
        }
        if (pos < rt->count) {
            memmove(&rt->segs[pos + 1U], &rt->segs[pos],
                    (rt->count - pos) * sizeof(mb_zfs_extent_t));
        }
        rt->segs[pos] = (mb_zfs_extent_t){ .start = merged_start, .len = merged_end - merged_start };
        rt->count++;
    } else {
        rt->segs[pos] = (mb_zfs_extent_t){ .start = merged_start, .len = merged_end - merged_start };
        if (merged_cnt > 1U) {
            size_t tail = rt->count - merge_end;
            if (tail > 0U) {
                memmove(&rt->segs[pos + 1U], &rt->segs[merge_end], tail * sizeof(mb_zfs_extent_t));
            }
            rt->count -= (merged_cnt - 1U);
        }
    }
    rt->total_space = rt->total_space - removed_space + (merged_end - merged_start);
    return MB_OK;
}

mb_errno_t mb_zfs_rt_remove(mb_zfs_range_tree_t *MB_NONNULL rt, uint64_t start, uint64_t len) {
    if (len == 0ULL) {
        return MB_OK;
    }
    uint64_t end = 0ULL;
    if (ckd_add(&end, start, len)) {
        return MB_EOVERFLOW;
    }

    size_t i = 0U;
    while (i < rt->count) {
        uint64_t s = rt->segs[i].start;
        uint64_t e = s + rt->segs[i].len;
        if (e <= start) {
            i++;
            continue;
        }
        if (s >= end) {
            break;
        }
        uint64_t ov_s = (start > s) ? start : s;
        uint64_t ov_e = (end < e) ? end : e;
        uint64_t ov_len = ov_e - ov_s;

        if (ov_s == s && ov_e == e) {
            /* Remove entire segment. */
            if (i + 1U < rt->count) {
                memmove(&rt->segs[i], &rt->segs[i + 1U],
                        (rt->count - i - 1U) * sizeof(mb_zfs_extent_t));
            }
            rt->count--;
            rt->total_space -= ov_len;
            continue;
        }
        if (ov_s == s) {
            rt->segs[i].start = ov_e;
            rt->segs[i].len = e - ov_e;
            rt->total_space -= ov_len;
            i++;
            continue;
        }
        if (ov_e == e) {
            rt->segs[i].len = ov_s - s;
            rt->total_space -= ov_len;
            i++;
            continue;
        }
        /* Strictly inside: split into two segments. */
        if (rt->count >= rt->cap) {
            return MB_ENOSPC;
        }
        if (i + 1U < rt->count) {
            memmove(&rt->segs[i + 2U], &rt->segs[i + 1U],
                    (rt->count - i - 1U) * sizeof(mb_zfs_extent_t));
        }
        rt->segs[i].len = ov_s - s;
        rt->segs[i + 1U] = (mb_zfs_extent_t){ .start = ov_e, .len = e - ov_e };
        rt->count++;
        rt->total_space -= ov_len;
        break;
    }
    return MB_OK;
}

mb_errno_t mb_zfs_rt_alloc(mb_zfs_range_tree_t *MB_NONNULL rt, uint64_t len, uint64_t align,
                           uint64_t *MB_NONNULL out_start) {
    if (len == 0ULL) {
        return MB_EINVAL;
    }
    if (align == 0ULL) {
        align = 1ULL;
    }
    uint64_t mask = align - 1ULL;
    for (size_t i = 0U; i < rt->count; i++) {
        uint64_t s = rt->segs[i].start;
        uint64_t e = s + rt->segs[i].len;
        uint64_t aligned = (s + mask) & ~mask;
        if (aligned < s || aligned > e) {
            continue;
        }
        if (e - aligned >= len) {
            mb_errno_t err = mb_zfs_rt_remove(rt, aligned, len);
            if (mb_is_ok(err)) {
                *out_start = aligned;
            }
            return err;
        }
    }
    return MB_ENOSPC;
}

void mb_zfs_rt_histogram(const mb_zfs_range_tree_t *MB_NONNULL rt, uint32_t ashift,
                         uint64_t out_hist[MB_NONNULL static MB_ZFS_SM_HISTOGRAM_SIZE]) {
    memset(out_hist, 0, MB_ZFS_SM_HISTOGRAM_SIZE * sizeof(uint64_t));
    if (ashift > 24U) {
        ashift = 12U;
    }
    for (size_t i = 0U; i < rt->count; i++) {
        uint64_t blks = rt->segs[i].len >> ashift;
        if (blks == 0ULL) {
            continue;
        }
        uint32_t b = 0U;
        while ((blks >> 1) != 0ULL && b + 1U < MB_ZFS_SM_HISTOGRAM_SIZE) {
            blks >>= 1;
            b++;
        }
        out_hist[b]++;
    }
}

/* ---------------- Space Map v1 & v2 Codec + Replay ---------------- */

mb_errno_t mb_zfs_parse_sm_phys(mb_span_t bonus, mb_zfs_sm_phys_t *MB_NONNULL out) {
    memset(out, 0, sizeof(*out));
    if (bonus.ptr == nullptr || bonus.len < 24U) {
        return MB_EINVAL;
    }
    out->object = rd64le(bonus.ptr + 0U);
    out->objsize = rd64le(bonus.ptr + 8U);
    out->alloc = (int64_t)rd64le(bonus.ptr + 16U);
    if (bonus.len >= 64U) {
        for (size_t i = 0U; i < 5U; i++) {
            out->pad[i] = rd64le(bonus.ptr + 24U + i * 8U);
        }
    }
    if (bonus.len >= 320U) {
        for (size_t i = 0U; i < MB_ZFS_SM_HISTOGRAM_SIZE; i++) {
            out->histogram[i] = rd64le(bonus.ptr + 64U + i * 8U);
        }
    }
    return MB_OK;
}

void mb_zfs_encode_sm_phys(const mb_zfs_sm_phys_t *MB_NONNULL in, mb_mut_span_t out_bonus) {
    if (out_bonus.ptr == nullptr || out_bonus.len < 24U) {
        return;
    }
    wr64le(out_bonus.ptr + 0U, in->object);
    wr64le(out_bonus.ptr + 8U, in->objsize);
    wr64le(out_bonus.ptr + 16U, (uint64_t)in->alloc);
    if (out_bonus.len >= 64U) {
        for (size_t i = 0U; i < 5U; i++) {
            wr64le(out_bonus.ptr + 24U + i * 8U, in->pad[i]);
        }
    }
    if (out_bonus.len >= 320U) {
        for (size_t i = 0U; i < MB_ZFS_SM_HISTOGRAM_SIZE; i++) {
            wr64le(out_bonus.ptr + 64U + i * 8U, in->histogram[i]);
        }
    }
}

uint64_t mb_zfs_sm_encode_debug(uint8_t action, uint64_t sync_pass, uint64_t txg) {
    return (1ULL << 63) | (((uint64_t)(action & 3U)) << 60) |
           ((sync_pass & 0x3ffULL) << 50) | (txg & ((1ULL << 50) - 1ULL));
}

uint64_t mb_zfs_sm_encode_v1(uint64_t off_units, uint64_t run_units, bool is_free) {
    if (run_units == 0ULL) {
        run_units = 1ULL;
    }
    uint64_t r = (run_units - 1ULL) & 0x7fffULL;
    uint64_t o = off_units & ((1ULL << 47) - 1ULL);
    return (o << 16) | (is_free ? (1ULL << 15) : 0ULL) | r;
}

void mb_zfs_sm_encode_v2(uint32_t vdev_id, uint64_t off_units, uint64_t run_units, bool is_free,
                         uint64_t *MB_NONNULL out_w0, uint64_t *MB_NONNULL out_w1) {
    if (run_units == 0ULL) {
        run_units = 1ULL;
    }
    uint64_t r = (run_units - 1ULL) & ((1ULL << 36) - 1ULL);
    *out_w0 = (3ULL << 62) | (r << 24) | ((uint64_t)vdev_id & 0xffffffULL);
    *out_w1 = (is_free ? (1ULL << 63) : 0ULL) | (off_units & ((1ULL << 63) - 1ULL));
}

mb_errno_t mb_zfs_sm_replay(mb_span_t data, uint32_t sm_shift, uint64_t ms_base, uint64_t ms_size,
                            uint32_t want_vdev, bool v2_vdev_filter,
                            mb_zfs_range_tree_t *MB_NONNULL free_rt) {
    if (data.ptr == nullptr || sm_shift > 24U) {
        return MB_EINVAL;
    }
    size_t nwords = data.len / 8U;
    size_t i = 0U;
    while (i < nwords) {
        uint64_t w0 = rd64le(data.ptr + i * 8U);
        i++;
        uint64_t tag = w0 >> 62;
        if (tag == 2ULL) {
            /* SM_DEBUG header word: skip. */
            continue;
        }
        uint64_t off_bytes = 0ULL;
        uint64_t len_bytes = 0ULL;
        bool is_free = false;
        if (tag == 3ULL) {
            /* 2-word spacemap_v2 entry. */
            if (i >= nwords) {
                break;
            }
            uint64_t w1 = rd64le(data.ptr + i * 8U);
            i++;
            uint32_t vdev_id = (uint32_t)(w0 & 0xffffffULL);
            if (v2_vdev_filter && vdev_id != want_vdev) {
                continue;
            }
            uint64_t run_units = ((w0 >> 24) & ((1ULL << 36) - 1ULL)) + 1ULL;
            uint64_t off_units = w1 & ((1ULL << 63) - 1ULL);
            is_free = (w1 >> 63) != 0ULL;
            if (off_units > (UINT64_MAX >> sm_shift) || run_units > (UINT64_MAX >> sm_shift)) {
                return MB_EIO;
            }
            off_bytes = off_units << sm_shift;
            len_bytes = run_units << sm_shift;
            if (ms_size != 0ULL) {
                if (off_bytes < ms_base || off_bytes >= ms_base + ms_size) {
                    continue;
                }
            }
        } else {
            /* 1-word spacemap_v1 entry (bit 63 == 0): offset is relative to ms_base. */
            uint64_t run_units = (w0 & 0x7fffULL) + 1ULL;
            uint64_t off_units = (w0 >> 16) & ((1ULL << 47) - 1ULL);
            is_free = ((w0 >> 15) & 1ULL) != 0ULL;
            if (off_units > (UINT64_MAX >> sm_shift) || run_units > (UINT64_MAX >> sm_shift)) {
                return MB_EIO;
            }
            off_bytes = ms_base + (off_units << sm_shift);
            len_bytes = run_units << sm_shift;
        }
        mb_errno_t err = is_free ? mb_zfs_rt_add(free_rt, off_bytes, len_bytes)
                                 : mb_zfs_rt_remove(free_rt, off_bytes, len_bytes);
        if (mb_is_err(err)) {
            return err;
        }
    }
    return MB_OK;
}

/* ---------------- On-Disk Structure Encoders ---------------- */

void mb_zfs_encode_blkptr(const mb_zfs_blkptr_t *MB_NONNULL bp,
                          uint8_t out128[MB_NONNULL static MB_ZFS_BLKPTR_SIZE]) {
    memset(out128, 0, MB_ZFS_BLKPTR_SIZE);
    if (bp->is_hole) {
        wr64le(out128 + 80U, bp->birth);
        return;
    }
    if (bp->embedded) {
        memcpy(out128, bp->raw, MB_ZFS_BLKPTR_SIZE);
        uint64_t prop = 0ULL;
        if (bp->lsize > 0U) {
            prop |= (uint64_t)(bp->lsize - 1U) & 0x1ffffffULL;
        }
        if (bp->psize > 0U) {
            prop |= ((uint64_t)(bp->psize - 1U) & 0x7fULL) << 25;
        }
        prop |= ((uint64_t)bp->comp & 0x7fULL) << 32;
        prop |= (1ULL << 39);
        prop |= ((uint64_t)bp->etype & 0xffULL) << 40;
        prop |= ((uint64_t)bp->obj_type & 0xffULL) << 48;
        prop |= ((uint64_t)bp->level & 0x1fULL) << 56;
        prop |= (1ULL << 63); /* LE */
        wr64le(out128 + 48U, prop);
        wr64le(out128 + 80U, bp->birth);
        return;
    }

    for (size_t i = 0U; i < 3U; i++) {
        if (!bp->dva[i].valid || bp->dva[i].asize == 0U) {
            continue;
        }
        uint64_t w0 = (((uint64_t)bp->dva[i].vdev) << 32) |
                      ((uint64_t)(bp->dva[i].asize >> 9) & 0xffffffULL);
        uint64_t w1 = ((bp->dva[i].offset >> 9) & 0x7fffffffffffffffULL) |
                      (bp->dva[i].gang ? (1ULL << 63) : 0ULL);
        wr64le(out128 + i * 16U + 0U, w0);
        wr64le(out128 + i * 16U + 8U, w1);
    }

    uint64_t lsec = (bp->lsize >= 512U) ? ((bp->lsize >> 9) - 1U) : 0U;
    uint64_t psec = (bp->psize >= 512U) ? ((bp->psize >> 9) - 1U) : 0U;
    uint64_t prop = (lsec & 0xffffULL) | ((psec & 0xffffULL) << 16) |
                    (((uint64_t)bp->comp & 0x7fULL) << 32) |
                    (((uint64_t)bp->cksum_alg & 0xffULL) << 40) |
                    (((uint64_t)bp->obj_type & 0xffULL) << 48) |
                    (((uint64_t)bp->level & 0x1fULL) << 56) |
                    (bp->encrypted ? (1ULL << 61) : 0ULL) |
                    (bp->dedup ? (1ULL << 62) : 0ULL) |
                    (bp->byteorder_le ? (1ULL << 63) : 0ULL);
    wr64le(out128 + 48U, prop);
    wr64le(out128 + 72U, bp->phys_birth);
    wr64le(out128 + 80U, bp->birth);
    wr64le(out128 + 88U, bp->fill);
    for (size_t i = 0U; i < 4U; i++) {
        wr64le(out128 + 96U + i * 8U, bp->cksum.word[i]);
    }
}

void mb_zfs_encode_dnode(const mb_zfs_dnode_t *MB_NONNULL dn,
                         uint8_t out512[MB_NONNULL static MB_ZFS_DNODE_SIZE]) {
    memset(out512, 0, MB_ZFS_DNODE_SIZE);
    out512[0] = dn->type;
    out512[1] = dn->indblkshift;
    out512[2] = dn->nlevels;
    out512[3] = dn->nblkptr;
    out512[4] = dn->bonustype;
    out512[5] = dn->checksum;
    out512[6] = dn->compress;
    out512[7] = dn->flags;
    wr16le(out512 + 8U, dn->datablkszsec);
    wr16le(out512 + 10U, dn->bonuslen);
    out512[12] = dn->extra_slots;
    wr64le(out512 + 16U, dn->maxblkid);
    wr64le(out512 + 24U, dn->used);

    uint8_t nb = (dn->nblkptr <= 3U) ? dn->nblkptr : 3U;
    for (uint8_t i = 0U; i < nb; i++) {
        mb_zfs_encode_blkptr(&dn->blkptr[i], out512 + 64U + (size_t)i * MB_ZFS_BLKPTR_SIZE);
    }

    size_t bonus_off = 64U + (size_t)nb * MB_ZFS_BLKPTR_SIZE;
    size_t bonus_end = dn->has_spill ? (MB_ZFS_DNODE_SIZE - MB_ZFS_BLKPTR_SIZE) : MB_ZFS_DNODE_SIZE;
    if (bonus_off < bonus_end && dn->bonuslen > 0U) {
        size_t blen = dn->bonuslen;
        if (blen > bonus_end - bonus_off) {
            blen = bonus_end - bonus_off;
        }
        if (blen > sizeof(dn->bonus)) {
            blen = sizeof(dn->bonus);
        }
        memcpy(out512 + bonus_off, dn->bonus, blen);
    }

    if (dn->has_spill) {
        mb_zfs_encode_blkptr(&dn->spill_bp, out512 + MB_ZFS_DNODE_SIZE - MB_ZFS_BLKPTR_SIZE);
    }
}

void mb_zfs_encode_objset(const mb_zfs_objset_t *MB_NONNULL os,
                          const mb_zfs_zil_hdr_t *MB_NULLABLE zil, mb_mut_span_t inout_raw4096) {
    if (inout_raw4096.ptr == nullptr || inout_raw4096.len < MB_ZFS_OBJSET_MIN_SIZE) {
        return;
    }
    mb_zfs_encode_dnode(&os->meta_dnode, inout_raw4096.ptr);
    if (zil != nullptr) {
        mb_zfs_encode_zil_hdr(zil, inout_raw4096);
    }
    wr64le(inout_raw4096.ptr + 704U, os->os_type);
    wr64le(inout_raw4096.ptr + 712U, os->os_flags);
}

void mb_zfs_encode_dsl_dir(const mb_zfs_dsl_dir_t *MB_NONNULL dd, mb_mut_span_t inout_bonus) {
    if (inout_bonus.ptr == nullptr || inout_bonus.len < 96U) {
        return;
    }
    wr64le(inout_bonus.ptr + 0U, dd->creation_time);
    wr64le(inout_bonus.ptr + 8U, dd->head_dataset_obj);
    wr64le(inout_bonus.ptr + 16U, dd->parent_obj);
    wr64le(inout_bonus.ptr + 24U, dd->origin_obj);
    wr64le(inout_bonus.ptr + 32U, dd->child_dir_zapobj);
    wr64le(inout_bonus.ptr + 40U, dd->used_bytes);
    wr64le(inout_bonus.ptr + 48U, dd->compressed_bytes);
    wr64le(inout_bonus.ptr + 56U, dd->uncompressed_bytes);
    wr64le(inout_bonus.ptr + 64U, dd->quota);
    wr64le(inout_bonus.ptr + 72U, dd->reserved);
    wr64le(inout_bonus.ptr + 80U, dd->props_zapobj);
}

void mb_zfs_encode_dsl_dataset(const mb_zfs_dsl_dataset_t *MB_NONNULL ds,
                               mb_mut_span_t inout_bonus) {
    if (inout_bonus.ptr == nullptr || inout_bonus.len < 256U) {
        return;
    }
    wr64le(inout_bonus.ptr + 0U, ds->dir_obj);
    wr64le(inout_bonus.ptr + 8U, ds->prev_snap_obj);
    wr64le(inout_bonus.ptr + 16U, ds->prev_snap_txg);
    wr64le(inout_bonus.ptr + 24U, ds->next_snap_obj);
    wr64le(inout_bonus.ptr + 32U, ds->snapnames_zapobj);
    wr64le(inout_bonus.ptr + 40U, ds->num_children);
    wr64le(inout_bonus.ptr + 48U, ds->creation_time);
    wr64le(inout_bonus.ptr + 56U, ds->creation_txg);
    wr64le(inout_bonus.ptr + 72U, ds->referenced_bytes);
    wr64le(inout_bonus.ptr + 80U, ds->compressed_bytes);
    wr64le(inout_bonus.ptr + 88U, ds->uncompressed_bytes);
    wr64le(inout_bonus.ptr + 96U, ds->unique_bytes);
    wr64le(inout_bonus.ptr + 104U, ds->fsid_guid);
    wr64le(inout_bonus.ptr + 112U, ds->guid);
    wr64le(inout_bonus.ptr + 120U, ds->flags);
    mb_zfs_encode_blkptr(&ds->bp, inout_bonus.ptr + 128U);
}

mb_errno_t mb_zfs_encode_uberblock(const mb_zfs_uberblock_t *MB_NONNULL ub, uint64_t phys_offset,
                                   mb_mut_span_t out_slot) {
    if (out_slot.ptr == nullptr || out_slot.len < 1024U) {
        return MB_EINVAL;
    }
    memset(out_slot.ptr, 0, out_slot.len);
    wr64le(out_slot.ptr + 0U, ub->magic != 0ULL ? ub->magic : MB_ZFS_UBERBLOCK_MAGIC);
    wr64le(out_slot.ptr + 8U, ub->version != 0ULL ? ub->version : MB_ZFS_SPA_VERSION_5000);
    wr64le(out_slot.ptr + 16U, ub->txg);
    wr64le(out_slot.ptr + 24U, ub->guid_sum);
    wr64le(out_slot.ptr + 32U, ub->timestamp);
    mb_zfs_encode_blkptr(&ub->rootbp, out_slot.ptr + 40U);
    wr64le(out_slot.ptr + 168U,
           ub->software_version != 0ULL ? ub->software_version : MB_ZFS_SPA_VERSION_5000);
    wr64le(out_slot.ptr + 200U, ub->checkpoint_txg);
    mb_zfs_stamp_eck_label(out_slot, phys_offset);
    return MB_OK;
}

/* ---------------- ZAP Mutators (MicroZAP + FatZAP + Split + Upgrade) ---------------- */

void mb_zfs_mzap_init(mb_mut_span_t blk, uint64_t salt) {
    if (blk.ptr == nullptr || blk.len < 128U) {
        return;
    }
    memset(blk.ptr, 0, blk.len);
    wr64le(blk.ptr + 0U, MB_ZFS_ZBT_MICRO);
    wr64le(blk.ptr + 8U, salt != 0ULL ? salt : 0x2f52ab2abULL);
    wr64le(blk.ptr + 16U, 0ULL); /* normflags */
}

mb_errno_t mb_zfs_mzap_set(mb_mut_span_t blk, const char *MB_NONNULL name, uint64_t val) {
    if (blk.ptr == nullptr || blk.len < 128U || rd64le(blk.ptr) != MB_ZFS_ZBT_MICRO) {
        return MB_EINVAL;
    }
    size_t nlen = strlen(name);
    if (nlen == 0U || nlen >= 50U) {
        return MB_ENOSPC; /* triggers upgrade to FatZAP */
    }
    size_t nents = (blk.len / 64U) - 1U;
    size_t free_idx = nents;

    for (size_t i = 0U; i < nents; i++) {
        uint8_t *ent = blk.ptr + (i + 1U) * 64U;
        const char *ename = (const char *)(ent + 14U);
        if (ename[0] == '\0') {
            if (free_idx == nents) {
                free_idx = i;
            }
            continue;
        }
        size_t elen = strnlen(ename, 50U);
        if (elen == nlen && memcmp(ename, name, nlen) == 0) {
            wr64le(ent, val);
            return MB_OK;
        }
    }
    if (free_idx == nents) {
        return MB_ENOSPC;
    }
    uint8_t *ent = blk.ptr + (free_idx + 1U) * 64U;
    memset(ent, 0, 64U);
    wr64le(ent, val);
    memcpy(ent + 14U, name, nlen);
    ent[14U + nlen] = '\0';
    return MB_OK;
}

mb_errno_t mb_zfs_mzap_remove(mb_mut_span_t blk, const char *MB_NONNULL name) {
    if (blk.ptr == nullptr || blk.len < 128U || rd64le(blk.ptr) != MB_ZFS_ZBT_MICRO) {
        return MB_EINVAL;
    }
    size_t nlen = strlen(name);
    if (nlen >= 50U) {
        return MB_ENOENT;
    }
    size_t nents = (blk.len / 64U) - 1U;
    for (size_t i = 0U; i < nents; i++) {
        uint8_t *ent = blk.ptr + (i + 1U) * 64U;
        const char *ename = (const char *)(ent + 14U);
        if (ename[0] == '\0') {
            continue;
        }
        size_t elen = strnlen(ename, 50U);
        if (elen == nlen && memcmp(ename, name, nlen) == 0) {
            memset(ent, 0, 64U);
            return MB_OK;
        }
    }
    return MB_ENOENT;
}

static bool fzap_geom(size_t leaf_len, uint32_t *MB_NONNULL out_bs, uint32_t *MB_NONNULL out_hash_n,
                      size_t *MB_NONNULL out_chunks_off, uint32_t *MB_NONNULL out_nchunks) {
    if (leaf_len < 512U || leaf_len > 131072U || (leaf_len & (leaf_len - 1U)) != 0U) {
        return false;
    }
    uint32_t bs = 0U;
    size_t t = leaf_len;
    while (t > 1U) {
        t >>= 1;
        bs++;
    }
    if (bs < 9U) {
        return false;
    }
    uint32_t hash_n = 1U << (bs - 5U);
    size_t chunks_off = 48U + (size_t)hash_n * 2U;
    if (chunks_off >= leaf_len) {
        return false;
    }
    *out_bs = bs;
    *out_hash_n = hash_n;
    *out_chunks_off = chunks_off;
    *out_nchunks = (uint32_t)((leaf_len - chunks_off) / 24U);
    return *out_nchunks > 0U;
}

void mb_zfs_fzap_init_hdr(mb_mut_span_t blk0, uint64_t salt, uint64_t num_leafs,
                          uint64_t ptrtbl_shift, const uint64_t *MB_NONNULL leaf_blks,
                          size_t n_ptrs) {
    if (blk0.ptr == nullptr || blk0.len < 512U) {
        return;
    }
    /* Embedded pointer table lives in the second half of blk0 (max_ptrs = blk0.len / 16). */
    size_t half = blk0.len / 2U;
    size_t max_ptrs = half / 8U;
    uint64_t emb_shift = 0ULL;
    for (size_t m = max_ptrs; m > 1U; m >>= 1) {
        emb_shift++;
    }
    (void)ptrtbl_shift;

    memset(blk0.ptr, 0, blk0.len);
    wr64le(blk0.ptr + 0U, MB_ZFS_ZBT_HEADER);
    wr64le(blk0.ptr + 8U, MB_ZFS_ZAP_MAGIC);
    wr64le(blk0.ptr + 16U, 0ULL); /* embedded ptrtbl (ptrtbl_blk == 0) */
    wr64le(blk0.ptr + 24U, 0ULL); /* ptrtbl_numblks */
    wr64le(blk0.ptr + 32U, emb_shift);
    wr64le(blk0.ptr + 40U, 0ULL);
    wr64le(blk0.ptr + 48U, 0ULL);
    wr64le(blk0.ptr + 56U, 1ULL + num_leafs); /* zap_freeblk */
    wr64le(blk0.ptr + 64U, num_leafs);
    wr64le(blk0.ptr + 72U, 0ULL); /* num_entries updated by caller */
    wr64le(blk0.ptr + 80U, salt != 0ULL ? salt : 0x2f52ab2abULL);
    wr64le(blk0.ptr + 88U, 0ULL); /* normflags */
    wr64le(blk0.ptr + 96U, 0ULL); /* flags */

    if (n_ptrs > 0U && max_ptrs > 0U) {
        for (size_t i = 0U; i < max_ptrs; i++) {
            size_t src_i = (i * n_ptrs) / max_ptrs;
            if (src_i >= n_ptrs) {
                src_i = n_ptrs - 1U;
            }
            wr64le(blk0.ptr + half + i * 8U, leaf_blks[src_i]);
        }
    }
}

void mb_zfs_fzap_init_leaf(mb_mut_span_t leaf, uint64_t prefix, uint16_t prefix_len) {
    uint32_t bs = 0U, hash_n = 0U, nchunks = 0U;
    size_t chunks_off = 0U;
    if (leaf.ptr == nullptr || !fzap_geom(leaf.len, &bs, &hash_n, &chunks_off, &nchunks)) {
        return;
    }
    memset(leaf.ptr, 0, leaf.len);
    wr64le(leaf.ptr + 0U, MB_ZFS_ZBT_LEAF);
    wr64le(leaf.ptr + 16U, prefix);
    wr32le(leaf.ptr + 24U, MB_ZFS_ZAP_LEAF_MAGIC);
    wr16le(leaf.ptr + 28U, (uint16_t)nchunks); /* lh_nfree */
    wr16le(leaf.ptr + 30U, 0U); /* lh_nentries */
    wr16le(leaf.ptr + 32U, prefix_len);
    wr16le(leaf.ptr + 34U, 0U); /* lh_freelist = chunk 0 */

    for (uint32_t i = 0U; i < hash_n; i++) {
        wr16le(leaf.ptr + 48U + (size_t)i * 2U, MB_ZFS_ZAP_CHAIN_END);
    }
    uint8_t *chunks = leaf.ptr + chunks_off;
    for (uint32_t i = 0U; i < nchunks; i++) {
        uint8_t *c = chunks + (size_t)i * 24U;
        c[0] = MB_ZFS_ZAP_CHUNK_FREE;
        uint16_t nxt = (i + 1U < nchunks) ? (uint16_t)(i + 1U) : MB_ZFS_ZAP_CHAIN_END;
        wr16le(c + 22U, nxt);
    }
}

static bool fzap_alloc_chunk(uint8_t *MB_NONNULL leaf_ptr, uint8_t *MB_NONNULL chunks,
                             uint32_t nchunks, uint16_t *MB_NONNULL out_idx) {
    uint16_t head = rd16le(leaf_ptr + 34U);
    uint16_t nfree = rd16le(leaf_ptr + 28U);
    if (head == MB_ZFS_ZAP_CHAIN_END || head >= nchunks || nfree == 0U) {
        return false;
    }
    uint8_t *c = chunks + (size_t)head * 24U;
    uint16_t nxt = rd16le(c + 22U);
    wr16le(leaf_ptr + 34U, nxt);
    wr16le(leaf_ptr + 28U, (uint16_t)(nfree - 1U));
    memset(c, 0, 24U);
    *out_idx = head;
    return true;
}

static void fzap_free_chunk(uint8_t *MB_NONNULL leaf_ptr, uint8_t *MB_NONNULL chunks,
                            uint32_t nchunks, uint16_t idx) {
    if (idx >= nchunks) {
        return;
    }
    uint16_t head = rd16le(leaf_ptr + 34U);
    uint16_t nfree = rd16le(leaf_ptr + 28U);
    uint8_t *c = chunks + (size_t)idx * 24U;
    memset(c, 0, 24U);
    c[0] = MB_ZFS_ZAP_CHUNK_FREE;
    wr16le(c + 22U, head);
    wr16le(leaf_ptr + 34U, idx);
    wr16le(leaf_ptr + 28U, (uint16_t)(nfree + 1U));
}

static void fzap_free_array_chain(uint8_t *MB_NONNULL leaf_ptr, uint8_t *MB_NONNULL chunks,
                                  uint32_t nchunks, uint16_t start) {
    uint16_t cur = start;
    uint32_t guard = 0U;
    while (cur != MB_ZFS_ZAP_CHAIN_END && cur < nchunks && guard++ < nchunks) {
        uint8_t *c = chunks + (size_t)cur * 24U;
        uint16_t nxt = rd16le(c + 22U);
        fzap_free_chunk(leaf_ptr, chunks, nchunks, cur);
        cur = nxt;
    }
}

static bool fzap_match_entry_name(const uint8_t *MB_NONNULL chunks, uint32_t nchunks,
                                  uint16_t start_chunk, uint16_t name_numints,
                                  const char *MB_NONNULL name, size_t nlen) {
    if (name_numints != nlen + 1U) {
        return false;
    }
    size_t pos = 0U;
    size_t rem = name_numints;
    uint16_t cur = start_chunk;
    uint32_t steps = 0U;
    while (rem > 0U) {
        if (cur >= nchunks || steps++ > nchunks) {
            return false;
        }
        const uint8_t *c = chunks + (size_t)cur * 24U;
        if (c[0] != MB_ZFS_ZAP_CHUNK_ARRAY) {
            return false;
        }
        size_t take = (rem > 21U) ? 21U : rem;
        for (size_t i = 0U; i < take; i++) {
            uint8_t expected = (pos < nlen) ? (uint8_t)name[pos] : 0U;
            if (c[1U + i] != expected) {
                return false;
            }
            pos++;
        }
        rem -= take;
        cur = rd16le(c + 22U);
    }
    return true;
}

mb_errno_t mb_zfs_fzap_leaf_insert(mb_mut_span_t leaf, uint64_t hash, const char *MB_NONNULL name,
                                   uint64_t val) {
    uint32_t bs = 0U, hash_n = 0U, nchunks = 0U;
    size_t chunks_off = 0U;
    if (leaf.ptr == nullptr || !fzap_geom(leaf.len, &bs, &hash_n, &chunks_off, &nchunks)) {
        return MB_EINVAL;
    }
    if (rd64le(leaf.ptr) != MB_ZFS_ZBT_LEAF || rd32le(leaf.ptr + 24U) != MB_ZFS_ZAP_LEAF_MAGIC) {
        return MB_EIO;
    }

    size_t nlen = strlen(name);
    if (nlen == 0U || nlen >= 256U) {
        return MB_EINVAL;
    }
    uint16_t lh_prefix_len = rd16le(leaf.ptr + 32U);
    uint32_t hash_shift = bs - 5U;
    uint32_t shift_amt = 64U - hash_shift - (uint32_t)lh_prefix_len;
    uint32_t hidx = (shift_amt < 64U) ? (uint32_t)((hash >> shift_amt) & (hash_n - 1U)) : 0U;

    uint8_t *chunks = leaf.ptr + chunks_off;
    uint16_t cur = rd16le(leaf.ptr + 48U + (size_t)hidx * 2U);
    uint32_t steps = 0U;

    /* Update in place if name already exists. */
    while (cur != MB_ZFS_ZAP_CHAIN_END) {
        if (cur >= nchunks || steps++ > nchunks) {
            return MB_EIO;
        }
        uint8_t *ent = chunks + (size_t)cur * 24U;
        if (ent[0] != MB_ZFS_ZAP_CHUNK_ENTRY) {
            return MB_EIO;
        }
        uint64_t le_hash = rd64le(ent + 16U);
        if ((le_hash & 0xfffffff000000000ULL) == (hash & 0xfffffff000000000ULL) &&
            fzap_match_entry_name(chunks, nchunks, rd16le(ent + 4U), rd16le(ent + 6U), name,
                                  nlen)) {
            uint16_t vc = rd16le(ent + 8U);
            if (vc >= nchunks) {
                return MB_EIO;
            }
            uint8_t *vchunk = chunks + (size_t)vc * 24U;
            ent[1] = 8U;
            wr16le(ent + 10U, 1U);
            wr64be(vchunk + 1U, val);
            return MB_OK;
        }
        cur = rd16le(ent + 2U);
    }

    /* Check free chunk budget: 1 entry + ceil((nlen+1)/21) name chunks + 1 value chunk. */
    size_t name_bytes = nlen + 1U;
    uint32_t name_chunks = (uint32_t)((name_bytes + 20U) / 21U);
    uint32_t need = 1U + name_chunks + 1U;
    if (rd16le(leaf.ptr + 28U) < need) {
        return MB_ENOSPC;
    }

    uint16_t ent_idx = 0U, val_idx = 0U;
    if (!fzap_alloc_chunk(leaf.ptr, chunks, nchunks, &ent_idx) ||
        !fzap_alloc_chunk(leaf.ptr, chunks, nchunks, &val_idx)) {
        return MB_ENOSPC;
    }

    /* Allocate and fill name chunk chain. */
    uint16_t name_head = MB_ZFS_ZAP_CHAIN_END;
    uint16_t name_prev = MB_ZFS_ZAP_CHAIN_END;
    size_t written = 0U;
    for (uint32_t ci = 0U; ci < name_chunks; ci++) {
        uint16_t nidx = 0U;
        if (!fzap_alloc_chunk(leaf.ptr, chunks, nchunks, &nidx)) {
            fzap_free_array_chain(leaf.ptr, chunks, nchunks, name_head);
            fzap_free_chunk(leaf.ptr, chunks, nchunks, val_idx);
            fzap_free_chunk(leaf.ptr, chunks, nchunks, ent_idx);
            return MB_ENOSPC;
        }
        uint8_t *nc = chunks + (size_t)nidx * 24U;
        nc[0] = MB_ZFS_ZAP_CHUNK_ARRAY;
        size_t take = name_bytes - written;
        if (take > 21U) {
            take = 21U;
        }
        for (size_t k = 0U; k < take; k++) {
            size_t pos = written + k;
            nc[1U + k] = (pos < nlen) ? (uint8_t)name[pos] : 0U;
        }
        wr16le(nc + 22U, MB_ZFS_ZAP_CHAIN_END);
        if (name_head == MB_ZFS_ZAP_CHAIN_END) {
            name_head = nidx;
        } else {
            wr16le(chunks + (size_t)name_prev * 24U + 22U, nidx);
        }
        name_prev = nidx;
        written += take;
    }

    /* Fill 8-byte BE value chunk. */
    uint8_t *vc = chunks + (size_t)val_idx * 24U;
    vc[0] = MB_ZFS_ZAP_CHUNK_ARRAY;
    wr64be(vc + 1U, val);
    wr16le(vc + 22U, MB_ZFS_ZAP_CHAIN_END);

    /* Fill entry chunk and prepend to hash bucket. */
    uint16_t old_head = rd16le(leaf.ptr + 48U + (size_t)hidx * 2U);
    uint8_t *ent = chunks + (size_t)ent_idx * 24U;
    ent[0] = MB_ZFS_ZAP_CHUNK_ENTRY;
    ent[1] = 8U; /* val_intlen */
    wr16le(ent + 2U, old_head);
    wr16le(ent + 4U, name_head);
    wr16le(ent + 6U, (uint16_t)name_bytes);
    wr16le(ent + 8U, val_idx);
    wr16le(ent + 10U, 1U); /* val_numints */
    wr32le(ent + 12U, 0U); /* le_cd */
    wr64le(ent + 16U, hash & 0xfffffff000000000ULL);

    wr16le(leaf.ptr + 48U + (size_t)hidx * 2U, ent_idx);
    wr16le(leaf.ptr + 30U, (uint16_t)(rd16le(leaf.ptr + 30U) + 1U));
    return MB_OK;
}

mb_errno_t mb_zfs_fzap_leaf_insert_u16_array(mb_mut_span_t leaf, uint64_t hash,
                                             const char *MB_NONNULL name,
                                             const uint16_t *MB_NONNULL vals, size_t count) {
    uint32_t bs = 0U, hash_n = 0U, nchunks = 0U;
    size_t chunks_off = 0U;
    if (leaf.ptr == nullptr || count == 0U || count > 64U ||
        !fzap_geom(leaf.len, &bs, &hash_n, &chunks_off, &nchunks)) {
        return MB_EINVAL;
    }
    if (rd64le(leaf.ptr) != MB_ZFS_ZBT_LEAF || rd32le(leaf.ptr + 24U) != MB_ZFS_ZAP_LEAF_MAGIC) {
        return MB_EIO;
    }
    size_t nlen = strlen(name);
    if (nlen == 0U || nlen >= 256U) {
        return MB_EINVAL;
    }
    uint16_t lh_prefix_len = rd16le(leaf.ptr + 32U);
    uint32_t hash_shift = bs - 5U;
    uint32_t shift_amt = 64U - hash_shift - (uint32_t)lh_prefix_len;
    uint32_t hidx = (shift_amt < 64U) ? (uint32_t)((hash >> shift_amt) & (hash_n - 1U)) : 0U;
    uint8_t *chunks = leaf.ptr + chunks_off;

    size_t name_bytes = nlen + 1U;
    size_t val_bytes = count * 2U;
    uint32_t name_chunks = (uint32_t)((name_bytes + 20U) / 21U);
    uint32_t val_chunks = (uint32_t)((val_bytes + 20U) / 21U);
    uint32_t need = 1U + name_chunks + val_chunks;
    if (rd16le(leaf.ptr + 28U) < need) {
        return MB_ENOSPC;
    }

    uint16_t ent_idx = 0U;
    if (!fzap_alloc_chunk(leaf.ptr, chunks, nchunks, &ent_idx)) {
        return MB_ENOSPC;
    }

    uint16_t name_head = MB_ZFS_ZAP_CHAIN_END, name_prev = MB_ZFS_ZAP_CHAIN_END;
    size_t written = 0U;
    for (uint32_t ci = 0U; ci < name_chunks; ci++) {
        uint16_t nidx = 0U;
        if (!fzap_alloc_chunk(leaf.ptr, chunks, nchunks, &nidx)) {
            fzap_free_array_chain(leaf.ptr, chunks, nchunks, name_head);
            fzap_free_chunk(leaf.ptr, chunks, nchunks, ent_idx);
            return MB_ENOSPC;
        }
        uint8_t *nc = chunks + (size_t)nidx * 24U;
        nc[0] = MB_ZFS_ZAP_CHUNK_ARRAY;
        size_t take = name_bytes - written;
        if (take > 21U) {
            take = 21U;
        }
        for (size_t k = 0U; k < take; k++) {
            size_t pos = written + k;
            nc[1U + k] = (pos < nlen) ? (uint8_t)name[pos] : 0U;
        }
        wr16le(nc + 22U, MB_ZFS_ZAP_CHAIN_END);
        if (name_head == MB_ZFS_ZAP_CHAIN_END) {
            name_head = nidx;
        } else {
            wr16le(chunks + (size_t)name_prev * 24U + 22U, nidx);
        }
        name_prev = nidx;
        written += take;
    }

    uint16_t val_head = MB_ZFS_ZAP_CHAIN_END, val_prev = MB_ZFS_ZAP_CHAIN_END;
    written = 0U;
    for (uint32_t ci = 0U; ci < val_chunks; ci++) {
        uint16_t vidx = 0U;
        if (!fzap_alloc_chunk(leaf.ptr, chunks, nchunks, &vidx)) {
            fzap_free_array_chain(leaf.ptr, chunks, nchunks, val_head);
            fzap_free_array_chain(leaf.ptr, chunks, nchunks, name_head);
            fzap_free_chunk(leaf.ptr, chunks, nchunks, ent_idx);
            return MB_ENOSPC;
        }
        uint8_t *vc = chunks + (size_t)vidx * 24U;
        vc[0] = MB_ZFS_ZAP_CHUNK_ARRAY;
        size_t take = val_bytes - written;
        if (take > 21U) {
            take = 21U;
        }
        for (size_t k = 0U; k < take; k++) {
            size_t pos = written + k;
            uint16_t v = vals[pos / 2U];
            vc[1U + k] = (pos & 1U) == 0U ? (uint8_t)(v >> 8) : (uint8_t)(v & 0xffU);
        }
        wr16le(vc + 22U, MB_ZFS_ZAP_CHAIN_END);
        if (val_head == MB_ZFS_ZAP_CHAIN_END) {
            val_head = vidx;
        } else {
            wr16le(chunks + (size_t)val_prev * 24U + 22U, vidx);
        }
        val_prev = vidx;
        written += take;
    }

    uint16_t old_head = rd16le(leaf.ptr + 48U + (size_t)hidx * 2U);
    uint8_t *ent = chunks + (size_t)ent_idx * 24U;
    ent[0] = MB_ZFS_ZAP_CHUNK_ENTRY;
    ent[1] = 2U; /* uint16_t */
    wr16le(ent + 2U, old_head);
    wr16le(ent + 4U, name_head);
    wr16le(ent + 6U, (uint16_t)name_bytes);
    wr16le(ent + 8U, val_head);
    wr16le(ent + 10U, (uint16_t)count);
    wr16le(ent + 12U, 0U);
    wr16le(ent + 14U, 0U);
    wr64le(ent + 16U, hash & 0xfffffff000000000ULL);
    wr16le(leaf.ptr + 48U + (size_t)hidx * 2U, ent_idx);
    wr16le(leaf.ptr + 30U, (uint16_t)(rd16le(leaf.ptr + 30U) + 1U));
    return MB_OK;
}

mb_errno_t mb_zfs_fzap_leaf_remove(mb_mut_span_t leaf, uint64_t hash, const char *MB_NONNULL name) {
    uint32_t bs = 0U, hash_n = 0U, nchunks = 0U;
    size_t chunks_off = 0U;
    if (leaf.ptr == nullptr || !fzap_geom(leaf.len, &bs, &hash_n, &chunks_off, &nchunks)) {
        return MB_EINVAL;
    }
    if (rd64le(leaf.ptr) != MB_ZFS_ZBT_LEAF || rd32le(leaf.ptr + 24U) != MB_ZFS_ZAP_LEAF_MAGIC) {
        return MB_EIO;
    }
    size_t nlen = strlen(name);
    uint16_t lh_prefix_len = rd16le(leaf.ptr + 32U);
    uint32_t hash_shift = bs - 5U;
    uint32_t shift_amt = 64U - hash_shift - (uint32_t)lh_prefix_len;
    uint32_t hidx = (shift_amt < 64U) ? (uint32_t)((hash >> shift_amt) & (hash_n - 1U)) : 0U;

    uint8_t *chunks = leaf.ptr + chunks_off;
    uint16_t cur = rd16le(leaf.ptr + 48U + (size_t)hidx * 2U);
    uint16_t prev = MB_ZFS_ZAP_CHAIN_END;
    uint32_t steps = 0U;

    while (cur != MB_ZFS_ZAP_CHAIN_END) {
        if (cur >= nchunks || steps++ > nchunks) {
            return MB_EIO;
        }
        uint8_t *ent = chunks + (size_t)cur * 24U;
        if (ent[0] != MB_ZFS_ZAP_CHUNK_ENTRY) {
            return MB_EIO;
        }
        uint16_t nxt = rd16le(ent + 2U);
        uint64_t le_hash = rd64le(ent + 16U);
        if ((le_hash & 0xfffffff000000000ULL) == (hash & 0xfffffff000000000ULL) &&
            fzap_match_entry_name(chunks, nchunks, rd16le(ent + 4U), rd16le(ent + 6U), name,
                                  nlen)) {
            if (prev == MB_ZFS_ZAP_CHAIN_END) {
                wr16le(leaf.ptr + 48U + (size_t)hidx * 2U, nxt);
            } else {
                wr16le(chunks + (size_t)prev * 24U + 2U, nxt);
            }
            uint16_t nc = rd16le(ent + 4U);
            uint16_t vc = rd16le(ent + 8U);
            fzap_free_array_chain(leaf.ptr, chunks, nchunks, nc);
            fzap_free_array_chain(leaf.ptr, chunks, nchunks, vc);
            fzap_free_chunk(leaf.ptr, chunks, nchunks, cur);
            uint16_t nent = rd16le(leaf.ptr + 30U);
            if (nent > 0U) {
                wr16le(leaf.ptr + 30U, (uint16_t)(nent - 1U));
            }
            return MB_OK;
        }
        prev = cur;
        cur = nxt;
    }
    return MB_ENOENT;
}

mb_errno_t mb_zfs_fzap_leaf_split(mb_mut_span_t src_leaf, mb_mut_span_t dst_leaf) {
    if (src_leaf.ptr == nullptr || dst_leaf.ptr == nullptr || src_leaf.len != dst_leaf.len) {
        return MB_EINVAL;
    }
    uint32_t bs = 0U, hash_n = 0U, nchunks = 0U;
    size_t chunks_off = 0U;
    if (!fzap_geom(src_leaf.len, &bs, &hash_n, &chunks_off, &nchunks)) {
        return MB_EINVAL;
    }
    if (rd64le(src_leaf.ptr) != MB_ZFS_ZBT_LEAF ||
        rd32le(src_leaf.ptr + 24U) != MB_ZFS_ZAP_LEAF_MAGIC) {
        return MB_EIO;
    }

    uint64_t old_prefix = rd64le(src_leaf.ptr + 16U);
    uint16_t old_plen = rd16le(src_leaf.ptr + 32U);
    if (old_plen >= 20U) {
        return MB_ENOSPC;
    }
    uint16_t new_plen = (uint16_t)(old_plen + 1U);
    uint64_t new_src_prefix = old_prefix << 1;
    uint64_t new_dst_prefix = (old_prefix << 1) | 1ULL;

    mb_zfs_fzap_init_leaf(dst_leaf, new_dst_prefix, new_plen);

    /* Walk every entry in src_leaf, migrate high-bit entries to dst_leaf, and rehash src_leaf. */
    uint8_t *chunks = src_leaf.ptr + chunks_off;
    /* Clear src hash table and rebuild with new prefix_len. */
    for (uint32_t i = 0U; i < hash_n; i++) {
        wr16le(src_leaf.ptr + 48U + (size_t)i * 2U, MB_ZFS_ZAP_CHAIN_END);
    }
    wr64le(src_leaf.ptr + 16U, new_src_prefix);
    wr16le(src_leaf.ptr + 32U, new_plen);

    uint32_t hash_shift = bs - 5U;
    uint32_t shift_amt = 64U - hash_shift - (uint32_t)new_plen;
    uint32_t split_bit = 64U - (uint32_t)new_plen;

    for (uint32_t i = 0U; i < nchunks; i++) {
        uint8_t *ent = chunks + (size_t)i * 24U;
        if (ent[0] != MB_ZFS_ZAP_CHUNK_ENTRY) {
            continue;
        }
        uint64_t le_hash = rd64le(ent + 16U);
        if (((le_hash >> split_bit) & 1ULL) != 0ULL) {
            /* Move entry to dst_leaf. */
            char name_buf[260];
            uint16_t nc = rd16le(ent + 4U);
            uint16_t nnum = rd16le(ent + 6U);
            uint16_t vc = rd16le(ent + 8U);
            if (nnum == 0U || nnum >= sizeof(name_buf) || vc >= nchunks) {
                return MB_EIO;
            }
            size_t pos = 0U;
            size_t rem = nnum;
            uint16_t cur = nc;
            uint32_t steps = 0U;
            while (rem > 0U) {
                if (cur >= nchunks || steps++ > nchunks) {
                    return MB_EIO;
                }
                const uint8_t *c = chunks + (size_t)cur * 24U;
                size_t take = (rem > 21U) ? 21U : rem;
                for (size_t k = 0U; k < take; k++) {
                    name_buf[pos++] = (char)c[1U + k];
                }
                rem -= take;
                cur = rd16le(c + 22U);
            }
            name_buf[nnum - 1U] = '\0';
            uint64_t val = 0ULL;
            const uint8_t *vch = chunks + (size_t)vc * 24U;
            for (size_t k = 0U; k < 8U; k++) {
                val = (val << 8) | (uint64_t)vch[1U + k];
            }
            mb_errno_t err = mb_zfs_fzap_leaf_insert(dst_leaf, le_hash, name_buf, val);
            if (mb_is_err(err)) {
                return err;
            }
            fzap_free_array_chain(src_leaf.ptr, chunks, nchunks, nc);
            fzap_free_array_chain(src_leaf.ptr, chunks, nchunks, vc);
            fzap_free_chunk(src_leaf.ptr, chunks, nchunks, (uint16_t)i);
            uint16_t nent = rd16le(src_leaf.ptr + 30U);
            if (nent > 0U) {
                wr16le(src_leaf.ptr + 30U, (uint16_t)(nent - 1U));
            }
        } else {
            /* Keep in src_leaf under new hash bucket. */
            uint32_t hidx =
                (shift_amt < 64U) ? (uint32_t)((le_hash >> shift_amt) & (hash_n - 1U)) : 0U;
            uint16_t old_head = rd16le(src_leaf.ptr + 48U + (size_t)hidx * 2U);
            wr16le(ent + 2U, old_head);
            wr16le(src_leaf.ptr + 48U + (size_t)hidx * 2U, (uint16_t)i);
        }
    }
    return MB_OK;
}

mb_errno_t mb_zfs_mzap_to_fzap(mb_span_t mzap_blk, mb_mut_span_t fzap_hdr,
                               mb_mut_span_t fzap_leaf0) {
    if (mzap_blk.ptr == nullptr || mzap_blk.len < 128U ||
        rd64le(mzap_blk.ptr) != MB_ZFS_ZBT_MICRO) {
        return MB_EINVAL;
    }
    uint64_t salt = rd64le(mzap_blk.ptr + 8U);
    if (salt == 0ULL) {
        salt = 0x2f52ab2abULL;
    }
    uint64_t leaf0_blk = 1ULL;
    mb_zfs_fzap_init_hdr(fzap_hdr, salt, 1ULL, 0ULL, &leaf0_blk, 1U);
    mb_zfs_fzap_init_leaf(fzap_leaf0, 0ULL, 0U);

    uint64_t count = 0ULL;
    size_t nents = (mzap_blk.len / 64U) - 1U;
    for (size_t i = 0U; i < nents; i++) {
        const uint8_t *ent = mzap_blk.ptr + (i + 1U) * 64U;
        const char *ename = (const char *)(ent + 14U);
        if (ename[0] == '\0') {
            continue;
        }
        char name_buf[52];
        size_t elen = strnlen(ename, 50U);
        memcpy(name_buf, ename, elen);
        name_buf[elen] = '\0';
        uint64_t val = rd64le(ent);
        uint64_t h = mb_zfs_zap_hash(salt, name_buf);
        mb_errno_t err = mb_zfs_fzap_leaf_insert(fzap_leaf0, h, name_buf, val);
        if (mb_is_err(err)) {
            return err;
        }
        count++;
    }
    wr64le(fzap_hdr.ptr + 72U, count);
    return MB_OK;
}

/* ---------------- System Attributes (SA) Packer ---------------- */

mb_errno_t mb_zfs_sa_pack(
    uint16_t layout_num, const uint16_t *MB_NONNULL layout_attrs, size_t layout_count,
    const uint64_t sa_registry[MB_NONNULL static MB_ZFS_SA_COUNT],
    const mb_zfs_stat_t *MB_NONNULL st, uint64_t parent_obj, uint64_t gen,
    const char *MB_NULLABLE symlink_target, size_t symlink_len, mb_mut_span_t out_bonus,
    uint16_t *MB_NONNULL out_bonuslen) {
    if (out_bonus.ptr == nullptr || out_bonus.len < 16U) {
        return MB_EINVAL;
    }
    memset(out_bonus.ptr, 0, out_bonus.len);

    /* Count variable-length attributes first to compute exact 8-byte-aligned header size. */
    size_t n_var = 0U;
    for (size_t i = 0U; i < layout_count && layout_attrs[i] != UINT16_MAX; i++) {
        uint16_t attr_id = layout_attrs[i];
        size_t reg_idx = MB_ZFS_SA_COUNT;
        for (size_t j = 0U; j < MB_ZFS_SA_COUNT; j++) {
            if (sa_registry[j] != UINT64_MAX && (sa_registry[j] & 0xffffULL) == attr_id) {
                reg_idx = j;
                break;
            }
        }
        if (reg_idx == MB_ZFS_SA_COUNT) {
            return MB_EINVAL;
        }
        size_t attr_len = (size_t)((sa_registry[reg_idx] >> 24) & 0xffffULL);
        if (attr_len == 0U) {
            n_var++;
        }
    }

    size_t hdrsize = (6U + n_var * 2U + 7U) & ~(size_t)7U;
    if (hdrsize > out_bonus.len) {
        return MB_EOVERFLOW;
    }

    wr32le(out_bonus.ptr + 0U, MB_ZFS_SA_MAGIC);
    uint16_t info = (uint16_t)((layout_num & 0x3ffU) | (((hdrsize / 8U) & 0x3fU) << 10));
    wr16le(out_bonus.ptr + 4U, info);

    size_t off = hdrsize;
    size_t var_i = 0U;

    for (size_t i = 0U; i < layout_count && layout_attrs[i] != UINT16_MAX; i++) {
        uint16_t attr_id = layout_attrs[i];
        size_t reg_idx = MB_ZFS_SA_COUNT;
        for (size_t j = 0U; j < MB_ZFS_SA_COUNT; j++) {
            if (sa_registry[j] != UINT64_MAX && (sa_registry[j] & 0xffffULL) == attr_id) {
                reg_idx = j;
                break;
            }
        }
        if (reg_idx == MB_ZFS_SA_COUNT) {
            return MB_EINVAL;
        }

        size_t fixed_len = (size_t)((sa_registry[reg_idx] >> 24) & 0xffffULL);
        size_t attr_len = fixed_len;
        if (fixed_len == 0U) {
            if ((enum mb_zfs_sa_attr)reg_idx == MB_ZFS_SA_SYMLINK && symlink_target != nullptr) {
                attr_len = symlink_len;
            } else if ((enum mb_zfs_sa_attr)reg_idx == MB_ZFS_SA_DACL_ACES) {
                attr_len = 24U; /* 3 compact POSIX ACL ACEs (owner@, group@, everyone@) */
            } else {
                attr_len = 0U;
            }
            wr16le(out_bonus.ptr + 6U + var_i * 2U, (uint16_t)attr_len);
            var_i++;
        }

        if (off > out_bonus.len || attr_len > out_bonus.len - off) {
            return MB_EOVERFLOW;
        }
        uint8_t *dst = out_bonus.ptr + off;

        switch ((enum mb_zfs_sa_attr)reg_idx) {
        case MB_ZFS_SA_ATIME:
            if (attr_len >= 16U) {
                wr64le(dst + 0U, st->atime_sec);
                wr64le(dst + 8U, st->atime_nsec);
            }
            break;
        case MB_ZFS_SA_MTIME:
            if (attr_len >= 16U) {
                wr64le(dst + 0U, st->mtime_sec);
                wr64le(dst + 8U, st->mtime_nsec);
            }
            break;
        case MB_ZFS_SA_CTIME:
        case MB_ZFS_SA_CRTIME:
            if (attr_len >= 16U) {
                wr64le(dst + 0U, st->ctime_sec);
                wr64le(dst + 8U, st->ctime_nsec);
            }
            break;
        case MB_ZFS_SA_GEN:
            if (attr_len >= 8U) {
                wr64le(dst, gen);
            }
            break;
        case MB_ZFS_SA_MODE:
            if (attr_len >= 8U) {
                wr64le(dst, st->mode);
            }
            break;
        case MB_ZFS_SA_SIZE:
            if (attr_len >= 8U) {
                wr64le(dst, st->size);
            }
            break;
        case MB_ZFS_SA_PARENT:
            if (attr_len >= 8U) {
                wr64le(dst, parent_obj);
            }
            break;
        case MB_ZFS_SA_LINKS:
            if (attr_len >= 8U) {
                wr64le(dst, st->links);
            }
            break;
        case MB_ZFS_SA_RDEV:
            if (attr_len >= 8U) {
                wr64le(dst, st->rdev);
            }
            break;
        case MB_ZFS_SA_FLAGS:
            if (attr_len >= 8U) {
                wr64le(dst, st->flags);
            }
            break;
        case MB_ZFS_SA_UID:
            if (attr_len >= 8U) {
                wr64le(dst, st->uid);
            }
            break;
        case MB_ZFS_SA_GID:
            if (attr_len >= 8U) {
                wr64le(dst, st->gid);
            }
            break;
        case MB_ZFS_SA_SYMLINK:
            if (symlink_target != nullptr && attr_len > 0U) {
                memcpy(dst, symlink_target, attr_len);
            }
            break;
        case MB_ZFS_SA_DACL_COUNT:
            if (attr_len >= 8U) {
                wr64le(dst, 3ULL);
            }
            break;
        case MB_ZFS_SA_DACL_ACES:
            if (attr_len >= 24U) {
                /* 3 compact ZFS NFSv4 POSIX-equivalent ACEs: owner@, group@, everyone@. */
                uint32_t m = (uint32_t)(st->mode & 0777U);
                uint32_t om = 0x001e0080U | ((m & 0400U) ? 0x00120089U : 0U) |
                              ((m & 0200U) ? 0x000c0116U : 0U) | ((m & 0100U) ? 0x00100020U : 0U);
                uint32_t gm = 0x00120080U | ((m & 0040U) ? 0x00120089U : 0U) |
                              ((m & 0020U) ? 0x000c0116U : 0U) | ((m & 0010U) ? 0x00100020U : 0U);
                uint32_t em = 0x00120080U | ((m & 0004U) ? 0x00120089U : 0U) |
                              ((m & 0002U) ? 0x000c0116U : 0U) | ((m & 0001U) ? 0x00100020U : 0U);
                wr16le(dst + 0U, 0U);
                wr16le(dst + 2U, 0x1000U); /* ACE_OWNER */
                wr32le(dst + 4U, om);
                wr16le(dst + 8U, 0U);
                wr16le(dst + 10U, 0x2040U); /* ACE_GROUP | ACE_IDENTIFIER_GROUP */
                wr32le(dst + 12U, gm);
                wr16le(dst + 16U, 0U);
                wr16le(dst + 18U, 0x4000U); /* ACE_EVERYONE */
                wr32le(dst + 20U, em);
            }
            break;
        case MB_ZFS_SA_XATTR:
        case MB_ZFS_SA_PAD:
        case MB_ZFS_SA_ZNODE_ACL:
        case MB_ZFS_SA_SCANSTAMP:
        case MB_ZFS_SA_DXATTR:
        case MB_ZFS_SA_PROJID:
        case MB_ZFS_SA_SEQ:
        case MB_ZFS_SA_COUNT:
        default:
            break;
        }

        off = (off + attr_len + 7U) & ~(size_t)7U;
    }

    *out_bonuslen = (uint16_t)off;
    return MB_OK;
}

/* ---------------- Minimal In-Pool ZIL Codec (Z2b) ---------------- */

mb_errno_t mb_zfs_parse_zil_hdr(mb_span_t os_raw, mb_zfs_zil_hdr_t *MB_NONNULL out) {
    memset(out, 0, sizeof(*out));
    if (os_raw.ptr == nullptr || os_raw.len < MB_ZFS_ZIL_HDR_OFF + MB_ZFS_ZIL_HDR_SIZE) {
        return MB_EINVAL;
    }
    const uint8_t *z = os_raw.ptr + MB_ZFS_ZIL_HDR_OFF;
    out->claim_txg = rd64le(z + 0U);
    out->replay_seq = rd64le(z + 8U);
    mb_errno_t err =
        mb_zfs_parse_blkptr((mb_span_t){ .ptr = z + 16U, .len = MB_ZFS_BLKPTR_SIZE }, &out->log_bp);
    if (mb_is_err(err)) {
        return err;
    }
    out->claim_blk_seq = rd64le(z + 144U);
    out->flags = rd64le(z + 152U);
    out->claim_lr_seq = rd64le(z + 160U);
    return MB_OK;
}

void mb_zfs_encode_zil_hdr(const mb_zfs_zil_hdr_t *MB_NONNULL hdr, mb_mut_span_t os_raw) {
    if (os_raw.ptr == nullptr || os_raw.len < MB_ZFS_ZIL_HDR_OFF + MB_ZFS_ZIL_HDR_SIZE) {
        return;
    }
    uint8_t *z = os_raw.ptr + MB_ZFS_ZIL_HDR_OFF;
    memset(z, 0, MB_ZFS_ZIL_HDR_SIZE);
    wr64le(z + 0U, hdr->claim_txg);
    wr64le(z + 8U, hdr->replay_seq);
    mb_zfs_encode_blkptr(&hdr->log_bp, z + 16U);
    wr64le(z + 144U, hdr->claim_blk_seq);
    wr64le(z + 152U, hdr->flags);
    wr64le(z + 160U, hdr->claim_lr_seq);
}

void mb_zfs_zil_chain_init(mb_mut_span_t blk, uint64_t seq) {
    if (blk.ptr == nullptr || blk.len < MB_ZFS_ZIL_CHAIN_HDR_SIZE + 64U) {
        return;
    }
    memset(blk.ptr, 0, blk.len);
    /* zil_chain_t: 0..127 zc_next_blk, 128..135 zc_nused, 136..143 zc_pad, 144..183 zc_eck */
    wr64le(blk.ptr + 128U, (uint64_t)MB_ZFS_ZIL_CHAIN_HDR_SIZE);
    wr64le(blk.ptr + 136U, seq);
}

mb_errno_t mb_zfs_zil_chain_append(mb_mut_span_t blk, uint64_t txtype, uint64_t txg,
                                   uint64_t lr_seq, mb_span_t payload) {
    if (blk.ptr == nullptr || blk.len < MB_ZFS_ZIL_CHAIN_HDR_SIZE + 64U) {
        return MB_EINVAL;
    }
    uint64_t nused = rd64le(blk.ptr + 128U);
    if (nused < MB_ZFS_ZIL_CHAIN_HDR_SIZE || nused > blk.len) {
        return MB_EIO;
    }
    size_t reclen = (32U + payload.len + 7U) & ~(size_t)7U;
    if (reclen > blk.len - (size_t)nused) {
        return MB_ENOSPC;
    }
    uint8_t *dst = blk.ptr + (size_t)nused;
    memset(dst, 0, reclen);
    wr64le(dst + 0U, txtype);
    wr64le(dst + 8U, (uint64_t)reclen);
    wr64le(dst + 16U, txg);
    wr64le(dst + 24U, lr_seq);
    if (payload.len > 0U && payload.ptr != nullptr) {
        memcpy(dst + 32U, payload.ptr, payload.len);
    }
    wr64le(blk.ptr + 128U, nused + (uint64_t)reclen);
    return MB_OK;
}

void mb_zfs_zil_chain_seal(mb_mut_span_t blk, const mb_zfs_cksum_t *MB_NONNULL bp_seed) {
    if (blk.ptr == nullptr || blk.len < MB_ZFS_ZIL_CHAIN_HDR_SIZE) {
        return;
    }
    uint64_t nused = rd64le(blk.ptr + 128U);
    if (nused < MB_ZFS_ZIL_CHAIN_HDR_SIZE || nused > blk.len) {
        nused = MB_ZFS_ZIL_CHAIN_HDR_SIZE;
    }
    /* Stamp zc_eck at offset 144..183 with seed, then SHA-256 over [0..nused). */
    wr64le(blk.ptr + 144U, MB_ZFS_ZEC_MAGIC);
    for (size_t i = 0U; i < 4U; i++) {
        wr64le(blk.ptr + 152U + i * 8U, bp_seed->word[i]);
    }
    mb_zfs_cksum_t digest = {};
    mb_zfs_sha256_cksum((mb_span_t){ .ptr = blk.ptr, .len = (size_t)nused }, &digest);
    for (size_t i = 0U; i < 4U; i++) {
        wr64le(blk.ptr + 152U + i * 8U, digest.word[i]);
    }
}

bool mb_zfs_zil_chain_verify(mb_span_t blk, const mb_zfs_cksum_t *MB_NONNULL bp_seed,
                             uint64_t *MB_NULLABLE out_seq,
                             mb_zfs_blkptr_t *MB_NULLABLE out_next_bp) {
    if (blk.ptr == nullptr || blk.len < MB_ZFS_ZIL_CHAIN_HDR_SIZE || blk.len > 131072U) {
        return false;
    }
    if (rd64le(blk.ptr + 144U) != MB_ZFS_ZEC_MAGIC) {
        return false;
    }
    uint64_t nused = rd64le(blk.ptr + 128U);
    if (nused < MB_ZFS_ZIL_CHAIN_HDR_SIZE || nused > blk.len) {
        return false;
    }
    mb_zfs_cksum_t expected = {};
    for (size_t i = 0U; i < 4U; i++) {
        expected.word[i] = rd64le(blk.ptr + 152U + i * 8U);
    }

    /* Stream SHA-256 with the 32-byte eck_cksum slot replaced by bp_seed (zero heap, tiny stack). */
    uint8_t tmp_hdr[MB_ZFS_ZIL_CHAIN_HDR_SIZE];
    memcpy(tmp_hdr, blk.ptr, sizeof(tmp_hdr));
    for (size_t i = 0U; i < 4U; i++) {
        wr64le(tmp_hdr + 152U + i * 8U, bp_seed->word[i]);
    }

    /* Compute SHA-256 over tmp_hdr + blk.ptr[192..nused) without large stack allocation:
     * Since we already expose mb_zfs_sha256_cksum over a contiguous span, we verify
     * by checking the header+payload in place if nused == hdr or hashing a bounded copy.
     * For >1024 B blocks, we reuse a clean 2-chunk SHA-256 helper below? Even better:
     * let's hash via a small 64-byte block SHA-256 incremental context (zero stack bloat!). */
    uint32_t h[8] = {
        0x6a09e667U, 0xbb67ae85U, 0x3c6ef372U, 0xa54ff53aU,
        0x510e527fU, 0x9b05688cU, 0x1f83d9abU, 0x5be0cd19U,
    };
    static const uint32_t k_sha[64] = {
        0x428a2f98U, 0x71374491U, 0xb5c0fbcfU, 0xe9b5dba5U, 0x3956c25bU, 0x59f111f1U, 0x923f82a4U,
        0xab1c5ed5U, 0xd807aa98U, 0x12835b01U, 0x243185beU, 0x550c7dc3U, 0x72be5d74U, 0x80deb1feU,
        0x9bdc06a7U, 0xc19bf174U, 0xe49b69c1U, 0xefbe4786U, 0x0fc19dc6U, 0x240ca1ccU, 0x2de92c6fU,
        0x4a7484aaU, 0x5cb0a9dcU, 0x76f988daU, 0x983e5152U, 0xa831c66dU, 0xb00327c8U, 0xbf597fc7U,
        0xc6e00bf3U, 0xd5a79147U, 0x06ca6351U, 0x14292967U, 0x27b70a85U, 0x2e1b2138U, 0x4d2c6dfcU,
        0x53380d13U, 0x650a7354U, 0x766a0abbU, 0x81c2c92eU, 0x92722c85U, 0xa2bfe8a1U, 0xa81a664bU,
        0xc24b8b70U, 0xc76c51a3U, 0xd192e819U, 0xd6990624U, 0xf40e3585U, 0x106aa070U, 0x19a4c116U,
        0x1e376c08U, 0x2748774cU, 0x34b0bcb5U, 0x391c0cb3U, 0x4ed8aa4aU, 0x5b9cca4fU, 0x682e6ff3U,
        0x748f82eeU, 0x78a5636fU, 0x84c87814U, 0x8cc70208U, 0x90befffaU, 0xa4506cebU, 0xbef9a3f7U,
        0xc67178f2U,
    };

    uint8_t sblk[64];
    size_t sblk_len = 0U;
    size_t total = (size_t)nused;
    for (size_t pos = 0U; pos < total;) {
        size_t take = 64U - sblk_len;
        if (take > total - pos) {
            take = total - pos;
        }
        for (size_t k = 0U; k < take; k++) {
            size_t idx = pos + k;
            sblk[sblk_len + k] = (idx < sizeof(tmp_hdr)) ? tmp_hdr[idx] : blk.ptr[idx];
        }
        sblk_len += take;
        pos += take;
        if (sblk_len == 64U) {
            uint32_t w[64];
            for (size_t j = 0U; j < 16U; j++) {
                w[j] = ((uint32_t)sblk[j * 4U] << 24) | ((uint32_t)sblk[j * 4U + 1U] << 16) |
                       ((uint32_t)sblk[j * 4U + 2U] << 8) | (uint32_t)sblk[j * 4U + 3U];
            }
            for (size_t j = 16U; j < 64U; j++) {
                uint32_t s0 = ((w[j - 15U] >> 7) | (w[j - 15U] << 25)) ^
                              ((w[j - 15U] >> 18) | (w[j - 15U] << 14)) ^ (w[j - 15U] >> 3);
                uint32_t s1 = ((w[j - 2U] >> 17) | (w[j - 2U] << 15)) ^
                              ((w[j - 2U] >> 19) | (w[j - 2U] << 13)) ^ (w[j - 2U] >> 10);
                w[j] = w[j - 16U] + s0 + w[j - 7U] + s1;
            }
            uint32_t a = h[0], b = h[1], c = h[2], d = h[3];
            uint32_t e = h[4], f = h[5], g = h[6], hh = h[7];
            for (size_t j = 0U; j < 64U; j++) {
                uint32_t S1 = ((e >> 6) | (e << 26)) ^ ((e >> 11) | (e << 21)) ^
                              ((e >> 25) | (e << 7));
                uint32_t ch = (e & f) ^ ((~e) & g);
                uint32_t t1 = hh + S1 + ch + k_sha[j] + w[j];
                uint32_t S0 = ((a >> 2) | (a << 30)) ^ ((a >> 13) | (a << 19)) ^
                              ((a >> 22) | (a << 10));
                uint32_t maj = (a & b) ^ (a & c) ^ (b & c);
                uint32_t t2 = S0 + maj;
                hh = g;
                g = f;
                f = e;
                e = d + t1;
                d = c;
                c = b;
                b = a;
                a = t1 + t2;
            }
            h[0] += a;
            h[1] += b;
            h[2] += c;
            h[3] += d;
            h[4] += e;
            h[5] += f;
            h[6] += g;
            h[7] += hh;
            sblk_len = 0U;
        }
    }
    /* Final SHA-256 padding block(s). */
    sblk[sblk_len++] = 0x80U;
    if (sblk_len > 56U) {
        memset(sblk + sblk_len, 0, 64U - sblk_len);
        uint32_t w[64];
        for (size_t j = 0U; j < 16U; j++) {
            w[j] = ((uint32_t)sblk[j * 4U] << 24) | ((uint32_t)sblk[j * 4U + 1U] << 16) |
                   ((uint32_t)sblk[j * 4U + 2U] << 8) | (uint32_t)sblk[j * 4U + 3U];
        }
        for (size_t j = 16U; j < 64U; j++) {
            uint32_t s0 = ((w[j - 15U] >> 7) | (w[j - 15U] << 25)) ^
                          ((w[j - 15U] >> 18) | (w[j - 15U] << 14)) ^ (w[j - 15U] >> 3);
            uint32_t s1 = ((w[j - 2U] >> 17) | (w[j - 2U] << 15)) ^
                          ((w[j - 2U] >> 19) | (w[j - 2U] << 13)) ^ (w[j - 2U] >> 10);
            w[j] = w[j - 16U] + s0 + w[j - 7U] + s1;
        }
        uint32_t a = h[0], b = h[1], c = h[2], d = h[3];
        uint32_t e = h[4], f = h[5], g = h[6], hh = h[7];
        for (size_t j = 0U; j < 64U; j++) {
            uint32_t S1 = ((e >> 6) | (e << 26)) ^ ((e >> 11) | (e << 21)) ^
                          ((e >> 25) | (e << 7));
            uint32_t ch = (e & f) ^ ((~e) & g);
            uint32_t t1 = hh + S1 + ch + k_sha[j] + w[j];
            uint32_t S0 = ((a >> 2) | (a << 30)) ^ ((a >> 13) | (a << 19)) ^
                          ((a >> 22) | (a << 10));
            uint32_t maj = (a & b) ^ (a & c) ^ (b & c);
            uint32_t t2 = S0 + maj;
            hh = g;
            g = f;
            f = e;
            e = d + t1;
            d = c;
            c = b;
            b = a;
            a = t1 + t2;
        }
        h[0] += a;
        h[1] += b;
        h[2] += c;
        h[3] += d;
        h[4] += e;
        h[5] += f;
        h[6] += g;
        h[7] += hh;
        sblk_len = 0U;
    }
    memset(sblk + sblk_len, 0, 56U - sblk_len);
    wr64be(sblk + 56U, (uint64_t)total * 8ULL);
    {
        uint32_t w[64];
        for (size_t j = 0U; j < 16U; j++) {
            w[j] = ((uint32_t)sblk[j * 4U] << 24) | ((uint32_t)sblk[j * 4U + 1U] << 16) |
                   ((uint32_t)sblk[j * 4U + 2U] << 8) | (uint32_t)sblk[j * 4U + 3U];
        }
        for (size_t j = 16U; j < 64U; j++) {
            uint32_t s0 = ((w[j - 15U] >> 7) | (w[j - 15U] << 25)) ^
                          ((w[j - 15U] >> 18) | (w[j - 15U] << 14)) ^ (w[j - 15U] >> 3);
            uint32_t s1 = ((w[j - 2U] >> 17) | (w[j - 2U] << 15)) ^
                          ((w[j - 2U] >> 19) | (w[j - 2U] << 13)) ^ (w[j - 2U] >> 10);
            w[j] = w[j - 16U] + s0 + w[j - 7U] + s1;
        }
        uint32_t a = h[0], b = h[1], c = h[2], d = h[3];
        uint32_t e = h[4], f = h[5], g = h[6], hh = h[7];
        for (size_t j = 0U; j < 64U; j++) {
            uint32_t S1 = ((e >> 6) | (e << 26)) ^ ((e >> 11) | (e << 21)) ^
                          ((e >> 25) | (e << 7));
            uint32_t ch = (e & f) ^ ((~e) & g);
            uint32_t t1 = hh + S1 + ch + k_sha[j] + w[j];
            uint32_t S0 = ((a >> 2) | (a << 30)) ^ ((a >> 13) | (a << 19)) ^
                          ((a >> 22) | (a << 10));
            uint32_t maj = (a & b) ^ (a & c) ^ (b & c);
            uint32_t t2 = S0 + maj;
            hh = g;
            g = f;
            f = e;
            e = d + t1;
            d = c;
            c = b;
            b = a;
            a = t1 + t2;
        }
        h[0] += a;
        h[1] += b;
        h[2] += c;
        h[3] += d;
        h[4] += e;
        h[5] += f;
        h[6] += g;
        h[7] += hh;
    }

    mb_zfs_cksum_t actual = {};
    for (size_t i = 0U; i < 4U; i++) {
        actual.word[i] = ((uint64_t)h[i * 2U] << 32) | (uint64_t)h[i * 2U + 1U];
    }
    if (actual.word[0] != expected.word[0] || actual.word[1] != expected.word[1] ||
        actual.word[2] != expected.word[2] || actual.word[3] != expected.word[3]) {
        return false;
    }
    if (out_seq != nullptr) {
        *out_seq = rd64le(blk.ptr + 136U);
    }
    if (out_next_bp != nullptr) {
        (void)mb_zfs_parse_blkptr((mb_span_t){ .ptr = blk.ptr, .len = MB_ZFS_BLKPTR_SIZE },
                                  out_next_bp);
    }
    return true;
}

mb_errno_t mb_zfs_zil_chain_iter(mb_span_t blk, size_t *MB_NONNULL inout_off,
                                 mb_zfs_zil_rec_t *MB_NONNULL out_rec, bool *MB_NONNULL out_eof) {
    *out_eof = true;
    memset(out_rec, 0, sizeof(*out_rec));
    if (blk.ptr == nullptr || blk.len < MB_ZFS_ZIL_CHAIN_HDR_SIZE) {
        return MB_EINVAL;
    }
    uint64_t nused = rd64le(blk.ptr + 128U);
    if (nused < MB_ZFS_ZIL_CHAIN_HDR_SIZE || nused > blk.len) {
        return MB_EIO;
    }
    size_t off = *inout_off;
    if (off < MB_ZFS_ZIL_CHAIN_HDR_SIZE) {
        off = MB_ZFS_ZIL_CHAIN_HDR_SIZE;
    }
    if (off >= (size_t)nused) {
        return MB_OK;
    }
    if (off + 32U > (size_t)nused) {
        return MB_EIO;
    }
    uint64_t txtype = rd64le(blk.ptr + off + 0U);
    uint64_t reclen = rd64le(blk.ptr + off + 8U);
    uint64_t txg = rd64le(blk.ptr + off + 16U);
    uint64_t seq = rd64le(blk.ptr + off + 24U);
    if (reclen < 32U || (reclen & 7U) != 0ULL || reclen > (uint64_t)nused - (uint64_t)off) {
        return MB_EIO;
    }
    out_rec->txtype = txtype;
    out_rec->reclen = reclen;
    out_rec->txg = txg;
    out_rec->seq = seq;
    out_rec->payload = blk.ptr + off + 32U;
    out_rec->payload_len = (size_t)reclen - 32U;
    *inout_off = off + (size_t)reclen;
    *out_eof = false;
    return MB_OK;
}

/* ---------------- Track Z3 FatZAP Typed Inserts, BPOBJ & Vdev Label Encoders ---------------- */

mb_errno_t mb_zfs_fzap_leaf_insert_bytes(mb_mut_span_t leaf, uint64_t hash,
                                         const char *MB_NONNULL name,
                                         const uint8_t *MB_NONNULL vals, size_t count) {
    uint32_t bs = 0U, hash_n = 0U, nchunks = 0U;
    size_t chunks_off = 0U;
    if (leaf.ptr == nullptr || !fzap_geom(leaf.len, &bs, &hash_n, &chunks_off, &nchunks)) {
        return MB_EINVAL;
    }
    if (rd64le(leaf.ptr) != MB_ZFS_ZBT_LEAF || rd32le(leaf.ptr + 24U) != MB_ZFS_ZAP_LEAF_MAGIC) {
        return MB_EIO;
    }
    size_t nlen = strlen(name);
    if (nlen == 0U || nlen > 255U || count > 2048U) {
        return MB_EINVAL;
    }
    (void)mb_zfs_fzap_leaf_remove(leaf, hash, name);
    uint16_t lh_prefix_len = rd16le(leaf.ptr + 32U);
    uint32_t hash_shift = bs - 5U;
    uint32_t shift_amt = 64U - hash_shift - (uint32_t)lh_prefix_len;
    uint32_t hidx = (shift_amt < 64U) ? (uint32_t)((hash >> shift_amt) & (hash_n - 1U)) : 0U;
    uint8_t *chunks = leaf.ptr + chunks_off;

    size_t name_bytes = nlen + 1U;
    uint32_t name_chunks = (uint32_t)((name_bytes + 20U) / 21U);
    uint32_t val_chunks = (count > 0U) ? (uint32_t)((count + 20U) / 21U) : 0U;
    uint32_t need = 1U + name_chunks + val_chunks;
    if (rd16le(leaf.ptr + 28U) < need) {
        return MB_ENOSPC;
    }

    uint16_t ent_idx = 0U;
    if (!fzap_alloc_chunk(leaf.ptr, chunks, nchunks, &ent_idx)) {
        return MB_ENOSPC;
    }

    uint16_t name_head = MB_ZFS_ZAP_CHAIN_END, name_prev = MB_ZFS_ZAP_CHAIN_END;
    size_t written = 0U;
    for (uint32_t ci = 0U; ci < name_chunks; ci++) {
        uint16_t nidx = 0U;
        if (!fzap_alloc_chunk(leaf.ptr, chunks, nchunks, &nidx)) {
            fzap_free_array_chain(leaf.ptr, chunks, nchunks, name_head);
            fzap_free_chunk(leaf.ptr, chunks, nchunks, ent_idx);
            return MB_ENOSPC;
        }
        uint8_t *nc = chunks + (size_t)nidx * 24U;
        nc[0] = MB_ZFS_ZAP_CHUNK_ARRAY;
        size_t take = name_bytes - written;
        if (take > 21U) {
            take = 21U;
        }
        for (size_t k = 0U; k < take; k++) {
            size_t pos = written + k;
            nc[1U + k] = (pos < nlen) ? (uint8_t)name[pos] : 0U;
        }
        wr16le(nc + 22U, MB_ZFS_ZAP_CHAIN_END);
        if (name_head == MB_ZFS_ZAP_CHAIN_END) {
            name_head = nidx;
        } else {
            wr16le(chunks + (size_t)name_prev * 24U + 22U, nidx);
        }
        name_prev = nidx;
        written += take;
    }

    uint16_t val_head = MB_ZFS_ZAP_CHAIN_END, val_prev = MB_ZFS_ZAP_CHAIN_END;
    written = 0U;
    for (uint32_t ci = 0U; ci < val_chunks; ci++) {
        uint16_t vidx = 0U;
        if (!fzap_alloc_chunk(leaf.ptr, chunks, nchunks, &vidx)) {
            fzap_free_array_chain(leaf.ptr, chunks, nchunks, val_head);
            fzap_free_array_chain(leaf.ptr, chunks, nchunks, name_head);
            fzap_free_chunk(leaf.ptr, chunks, nchunks, ent_idx);
            return MB_ENOSPC;
        }
        uint8_t *vc = chunks + (size_t)vidx * 24U;
        vc[0] = MB_ZFS_ZAP_CHUNK_ARRAY;
        size_t take = count - written;
        if (take > 21U) {
            take = 21U;
        }
        for (size_t k = 0U; k < take; k++) {
            vc[1U + k] = vals[written + k];
        }
        wr16le(vc + 22U, MB_ZFS_ZAP_CHAIN_END);
        if (val_head == MB_ZFS_ZAP_CHAIN_END) {
            val_head = vidx;
        } else {
            wr16le(chunks + (size_t)val_prev * 24U + 22U, vidx);
        }
        val_prev = vidx;
        written += take;
    }

    uint16_t old_head = rd16le(leaf.ptr + 48U + (size_t)hidx * 2U);
    uint8_t *ent = chunks + (size_t)ent_idx * 24U;
    ent[0] = MB_ZFS_ZAP_CHUNK_ENTRY;
    ent[1] = 1U; /* uint8_t / char */
    wr16le(ent + 2U, old_head);
    wr16le(ent + 4U, name_head);
    wr16le(ent + 6U, (uint16_t)name_bytes);
    wr16le(ent + 8U, val_head);
    wr16le(ent + 10U, (uint16_t)count);
    wr16le(ent + 12U, 0U);
    wr16le(ent + 14U, 0U);
    wr64le(ent + 16U, hash & 0xfffffff000000000ULL);
    wr16le(leaf.ptr + 48U + (size_t)hidx * 2U, ent_idx);
    wr16le(leaf.ptr + 30U, (uint16_t)(rd16le(leaf.ptr + 30U) + 1U));
    return MB_OK;
}

mb_errno_t mb_zfs_fzap_leaf_insert_u64_array(mb_mut_span_t leaf, uint64_t hash,
                                             const char *MB_NONNULL name,
                                             const uint64_t *MB_NONNULL vals, size_t count) {
    uint32_t bs = 0U, hash_n = 0U, nchunks = 0U;
    size_t chunks_off = 0U;
    if (leaf.ptr == nullptr || !fzap_geom(leaf.len, &bs, &hash_n, &chunks_off, &nchunks)) {
        return MB_EINVAL;
    }
    if (rd64le(leaf.ptr) != MB_ZFS_ZBT_LEAF || rd32le(leaf.ptr + 24U) != MB_ZFS_ZAP_LEAF_MAGIC) {
        return MB_EIO;
    }
    size_t nlen = strlen(name);
    if (nlen == 0U || nlen > 255U || count > 256U) {
        return MB_EINVAL;
    }
    (void)mb_zfs_fzap_leaf_remove(leaf, hash, name);
    uint16_t lh_prefix_len = rd16le(leaf.ptr + 32U);
    uint32_t hash_shift = bs - 5U;
    uint32_t shift_amt = 64U - hash_shift - (uint32_t)lh_prefix_len;
    uint32_t hidx = (shift_amt < 64U) ? (uint32_t)((hash >> shift_amt) & (hash_n - 1U)) : 0U;
    uint8_t *chunks = leaf.ptr + chunks_off;

    size_t name_bytes = nlen + 1U;
    size_t val_bytes = count * 8U;
    uint32_t name_chunks = (uint32_t)((name_bytes + 20U) / 21U);
    uint32_t val_chunks = (val_bytes > 0U) ? (uint32_t)((val_bytes + 20U) / 21U) : 0U;
    uint32_t need = 1U + name_chunks + val_chunks;
    if (rd16le(leaf.ptr + 28U) < need) {
        return MB_ENOSPC;
    }

    uint16_t ent_idx = 0U;
    if (!fzap_alloc_chunk(leaf.ptr, chunks, nchunks, &ent_idx)) {
        return MB_ENOSPC;
    }

    uint16_t name_head = MB_ZFS_ZAP_CHAIN_END, name_prev = MB_ZFS_ZAP_CHAIN_END;
    size_t written = 0U;
    for (uint32_t ci = 0U; ci < name_chunks; ci++) {
        uint16_t nidx = 0U;
        if (!fzap_alloc_chunk(leaf.ptr, chunks, nchunks, &nidx)) {
            fzap_free_array_chain(leaf.ptr, chunks, nchunks, name_head);
            fzap_free_chunk(leaf.ptr, chunks, nchunks, ent_idx);
            return MB_ENOSPC;
        }
        uint8_t *nc = chunks + (size_t)nidx * 24U;
        nc[0] = MB_ZFS_ZAP_CHUNK_ARRAY;
        size_t take = name_bytes - written;
        if (take > 21U) {
            take = 21U;
        }
        for (size_t k = 0U; k < take; k++) {
            size_t pos = written + k;
            nc[1U + k] = (pos < nlen) ? (uint8_t)name[pos] : 0U;
        }
        wr16le(nc + 22U, MB_ZFS_ZAP_CHAIN_END);
        if (name_head == MB_ZFS_ZAP_CHAIN_END) {
            name_head = nidx;
        } else {
            wr16le(chunks + (size_t)name_prev * 24U + 22U, nidx);
        }
        name_prev = nidx;
        written += take;
    }

    uint16_t val_head = MB_ZFS_ZAP_CHAIN_END, val_prev = MB_ZFS_ZAP_CHAIN_END;
    written = 0U;
    for (uint32_t ci = 0U; ci < val_chunks; ci++) {
        uint16_t vidx = 0U;
        if (!fzap_alloc_chunk(leaf.ptr, chunks, nchunks, &vidx)) {
            fzap_free_array_chain(leaf.ptr, chunks, nchunks, val_head);
            fzap_free_array_chain(leaf.ptr, chunks, nchunks, name_head);
            fzap_free_chunk(leaf.ptr, chunks, nchunks, ent_idx);
            return MB_ENOSPC;
        }
        uint8_t *vc = chunks + (size_t)vidx * 24U;
        vc[0] = MB_ZFS_ZAP_CHUNK_ARRAY;
        size_t take = val_bytes - written;
        if (take > 21U) {
            take = 21U;
        }
        for (size_t k = 0U; k < take; k++) {
            size_t pos = written + k;
            uint64_t v = vals[pos / 8U];
            uint32_t shift = (uint32_t)((7U - (pos & 7U)) * 8U);
            vc[1U + k] = (uint8_t)((v >> shift) & 0xffU);
        }
        wr16le(vc + 22U, MB_ZFS_ZAP_CHAIN_END);
        if (val_head == MB_ZFS_ZAP_CHAIN_END) {
            val_head = vidx;
        } else {
            wr16le(chunks + (size_t)val_prev * 24U + 22U, vidx);
        }
        val_prev = vidx;
        written += take;
    }

    uint16_t old_head = rd16le(leaf.ptr + 48U + (size_t)hidx * 2U);
    uint8_t *ent = chunks + (size_t)ent_idx * 24U;
    ent[0] = MB_ZFS_ZAP_CHUNK_ENTRY;
    ent[1] = 8U; /* uint64_t */
    wr16le(ent + 2U, old_head);
    wr16le(ent + 4U, name_head);
    wr16le(ent + 6U, (uint16_t)name_bytes);
    wr16le(ent + 8U, val_head);
    wr16le(ent + 10U, (uint16_t)count);
    wr16le(ent + 12U, 0U);
    wr16le(ent + 14U, 0U);
    wr64le(ent + 16U, hash & 0xfffffff000000000ULL);
    wr16le(leaf.ptr + 48U + (size_t)hidx * 2U, ent_idx);
    wr16le(leaf.ptr + 30U, (uint16_t)(rd16le(leaf.ptr + 30U) + 1U));
    return MB_OK;
}

void mb_zfs_encode_bpobj_hdr(uint64_t num_blkptrs, uint64_t bytes, uint64_t comp, uint64_t uncomp,
                             mb_mut_span_t out_bonus) {
    if (out_bonus.ptr == nullptr || out_bonus.len < 32U) {
        return;
    }
    memset(out_bonus.ptr, 0, out_bonus.len);
    wr64le(out_bonus.ptr + 0U, num_blkptrs);
    wr64le(out_bonus.ptr + 8U, bytes);
    wr64le(out_bonus.ptr + 16U, comp);
    wr64le(out_bonus.ptr + 24U, uncomp);
}

static mb_errno_t encode_top_vdev_xdr_body(const mb_zfs_label_create_t *MB_NONNULL cfg,
                                           mb_mut_span_t dst, mb_mut_span_t scratch,
                                           size_t *MB_NONNULL out_len) {
    mb_nvl_enc_t e = {};
    mb_nvl_enc_init(&e, dst, false, MB_NVL_UNIQUE_NAME);
    if (cfg->top_kind == 2U && cfg->n_mirror_leaves > 0U && cfg->n_mirror_leaves <= 4U) {
        mb_nvl_enc_add_string(&e, "type", "mirror");
        mb_nvl_enc_add_u64(&e, "id", cfg->top_id);
        mb_nvl_enc_add_u64(&e, "guid", cfg->top_guid);
        mb_nvl_enc_add_u64(&e, "metaslab_array", cfg->metaslab_array);
        mb_nvl_enc_add_u64(&e, "metaslab_shift", cfg->metaslab_shift);
        mb_nvl_enc_add_u64(&e, "ashift", cfg->ashift);
        mb_nvl_enc_add_u64(&e, "asize", cfg->asize);
        mb_nvl_enc_add_u64(&e, "is_log", 0ULL);
        mb_nvl_enc_add_u64(&e, "create_txg", 1ULL);
        if (cfg->vdev_zap_top != 0ULL) {
            mb_nvl_enc_add_u64(&e, "com.delphix:vdev_zap_top", cfg->vdev_zap_top);
        }
        mb_span_t child_spans[4] = {};
        size_t coff = 0U;
        for (uint32_t i = 0U; i < cfg->n_mirror_leaves; i++) {
            if (coff >= scratch.len) {
                return MB_ENOSPC;
            }
            mb_nvl_enc_t ce = {};
            mb_nvl_enc_init(
                &ce, (mb_mut_span_t){ .ptr = scratch.ptr + coff, .len = scratch.len - coff },
                false, MB_NVL_UNIQUE_NAME);
            mb_nvl_enc_add_string(&ce, "type", "disk");
            mb_nvl_enc_add_u64(&ce, "id", (uint64_t)i);
            mb_nvl_enc_add_u64(&ce, "guid", cfg->mirror_leaf_guids[i]);
            mb_nvl_enc_add_string(&ce, "path", cfg->mirror_leaf_paths[i]);
            mb_nvl_enc_add_u64(&ce, "whole_disk", 1ULL);
            mb_nvl_enc_add_u64(&ce, "DTL", cfg->dtl_obj);
            mb_nvl_enc_add_u64(&ce, "create_txg", 1ULL);
            if (cfg->mirror_leaf_zaps[i] != 0ULL) {
                mb_nvl_enc_add_u64(&ce, "com.delphix:vdev_zap_leaf", cfg->mirror_leaf_zaps[i]);
            }
            size_t clen = 0U;
            mb_errno_t err = mb_nvl_enc_finish(&ce, &clen);
            if (mb_is_err(err)) {
                return err;
            }
            child_spans[i].ptr = scratch.ptr + coff;
            child_spans[i].len = clen;
            coff += clen;
        }
        mb_nvl_enc_add_nvlist_array(&e, "children", child_spans, cfg->n_mirror_leaves);
    } else {
        mb_nvl_enc_add_string(&e, "type", "disk");
        mb_nvl_enc_add_u64(&e, "id", cfg->top_id);
        mb_nvl_enc_add_u64(&e, "guid", cfg->leaf_guid);
        mb_nvl_enc_add_string(&e, "path", cfg->leaf_path);
        mb_nvl_enc_add_u64(&e, "whole_disk", 1ULL);
        mb_nvl_enc_add_u64(&e, "metaslab_array", cfg->metaslab_array);
        mb_nvl_enc_add_u64(&e, "metaslab_shift", cfg->metaslab_shift);
        mb_nvl_enc_add_u64(&e, "ashift", cfg->ashift);
        mb_nvl_enc_add_u64(&e, "asize", cfg->asize);
        mb_nvl_enc_add_u64(&e, "is_log", 0ULL);
        mb_nvl_enc_add_u64(&e, "DTL", cfg->dtl_obj);
        mb_nvl_enc_add_u64(&e, "create_txg", 1ULL);
        if (cfg->vdev_zap_leaf != 0ULL) {
            mb_nvl_enc_add_u64(&e, "com.delphix:vdev_zap_leaf", cfg->vdev_zap_leaf);
        }
        if (cfg->vdev_zap_top != 0ULL) {
            mb_nvl_enc_add_u64(&e, "com.delphix:vdev_zap_top", cfg->vdev_zap_top);
        }
    }
    return mb_nvl_enc_finish(&e, out_len);
}

static mb_errno_t encode_features_for_read_xdr_body(mb_mut_span_t dst, size_t *MB_NONNULL out_len) {
    mb_nvl_enc_t fe = {};
    mb_nvl_enc_init(&fe, dst, false, MB_NVL_UNIQUE_NAME);
    mb_nvl_enc_add_bool(&fe, "com.delphix:hole_birth");
    mb_nvl_enc_add_bool(&fe, "com.delphix:embedded_data");
    mb_nvl_enc_add_bool(&fe, "com.delphix:extensible_dataset");
    mb_nvl_enc_add_bool(&fe, "org.illumos:lz4_compress");
    return mb_nvl_enc_finish(&fe, out_len);
}

mb_errno_t mb_zfs_encode_vdev_label_phys(const mb_zfs_label_create_t *MB_NONNULL cfg,
                                         mb_mut_span_t out_phys112k) {
    if (out_phys112k.ptr == nullptr || out_phys112k.len < MB_ZFS_VDEV_PHYS_SIZE) {
        return MB_EINVAL;
    }
    memset(out_phys112k.ptr, 0, MB_ZFS_VDEV_PHYS_SIZE);

    /* Use the upper half of out_phys112k (64 KiB..112 KiB) as temporary scratch, then zero it. */
    uint8_t *tree_buf = out_phys112k.ptr + 65536U;
    uint8_t *child_scratch = out_phys112k.ptr + 73728U;
    uint8_t *feat_buf = out_phys112k.ptr + 81920U;

    size_t tree_len = 0U;
    mb_errno_t err = encode_top_vdev_xdr_body(
        cfg, (mb_mut_span_t){ .ptr = tree_buf, .len = 8192U },
        (mb_mut_span_t){ .ptr = child_scratch, .len = 8192U }, &tree_len);
    if (mb_is_err(err)) {
        return err;
    }

    size_t feat_len = 0U;
    err = encode_features_for_read_xdr_body((mb_mut_span_t){ .ptr = feat_buf, .len = 4096U },
                                            &feat_len);
    if (mb_is_err(err)) {
        return err;
    }

    mb_nvl_enc_t top = {};
    mb_nvl_enc_init(&top, (mb_mut_span_t){ .ptr = out_phys112k.ptr, .len = 65536U }, true,
                    MB_NVL_UNIQUE_NAME);
    mb_nvl_enc_add_u64(&top, "version", MB_ZFS_SPA_VERSION_5000);
    mb_nvl_enc_add_string(&top, "name", cfg->pool_name);
    mb_nvl_enc_add_u64(&top, "state", cfg->pool_state);
    mb_nvl_enc_add_u64(&top, "txg", cfg->txg);
    mb_nvl_enc_add_u64(&top, "pool_guid", cfg->pool_guid);
    mb_nvl_enc_add_u64(&top, "hostid", 0x12345678ULL);
    mb_nvl_enc_add_string(&top, "hostname", "modernbsd");
    mb_nvl_enc_add_u64(&top, "top_guid", cfg->top_guid);
    mb_nvl_enc_add_u64(&top, "guid", cfg->leaf_guid);
    mb_nvl_enc_add_u64(&top, "vdev_children", cfg->vdev_children);
    mb_nvl_enc_add_nvlist_body(&top, "vdev_tree",
                               (mb_span_t){ .ptr = tree_buf, .len = tree_len });
    mb_nvl_enc_add_nvlist_body(&top, "features_for_read",
                               (mb_span_t){ .ptr = feat_buf, .len = feat_len });
    size_t packed_len = 0U;
    err = mb_nvl_enc_finish(&top, &packed_len);
    if (mb_is_err(err)) {
        return err;
    }

    /* Zero scratch & padding tail before stamping zio_eck_t checksum. */
    memset(out_phys112k.ptr + packed_len, 0, MB_ZFS_VDEV_PHYS_SIZE - packed_len);
    mb_zfs_stamp_eck_label((mb_mut_span_t){ .ptr = out_phys112k.ptr, .len = MB_ZFS_VDEV_PHYS_SIZE },
                           cfg->phys_offset);
    return MB_OK;
}

mb_errno_t mb_zfs_encode_mos_config_xdr(const mb_zfs_label_create_t *MB_NONNULL tops,
                                        uint32_t n_tops, uint64_t vdev_zap_root,
                                        mb_mut_span_t out_xdr, size_t *MB_NONNULL out_len) {
    if (n_tops == 0U || n_tops > 4U || out_xdr.ptr == nullptr || out_xdr.len < 12288U) {
        return MB_EINVAL;
    }
    /* Partition out_xdr into [0..half) output, [half..3/4) children/root, [3/4..end) leaf scratch. */
    size_t half = out_xdr.len / 2U;
    size_t q3 = (out_xdr.len * 3U) / 4U;
    uint8_t *scratch = out_xdr.ptr + half;
    size_t srem = q3 - half;
    mb_mut_span_t leaf_scratch = { .ptr = out_xdr.ptr + q3, .len = out_xdr.len - q3 };

    mb_span_t child_spans[4] = {};
    size_t soff = 0U;
    for (uint32_t i = 0U; i < n_tops; i++) {
        if (soff >= srem) {
            return MB_ENOSPC;
        }
        size_t clen = 0U;
        mb_errno_t err = encode_top_vdev_xdr_body(
            &tops[i], (mb_mut_span_t){ .ptr = scratch + soff, .len = srem - soff }, leaf_scratch,
            &clen);
        if (mb_is_err(err)) {
            return err;
        }
        child_spans[i].ptr = scratch + soff;
        child_spans[i].len = clen;
        soff += clen;
    }

    if (soff >= srem) {
        return MB_ENOSPC;
    }
    uint8_t *root_tree = scratch + soff;
    mb_nvl_enc_t re = {};
    mb_nvl_enc_init(&re, (mb_mut_span_t){ .ptr = root_tree, .len = srem - soff }, false,
                    MB_NVL_UNIQUE_NAME);
    mb_nvl_enc_add_string(&re, "type", "root");
    mb_nvl_enc_add_u64(&re, "id", 0ULL);
    mb_nvl_enc_add_u64(&re, "guid", tops[0].pool_guid);
    mb_nvl_enc_add_u64(&re, "create_txg", 1ULL);
    if (vdev_zap_root != 0ULL) {
        mb_nvl_enc_add_u64(&re, "com.klarasystems:vdev_zap_root", vdev_zap_root);
    }
    mb_nvl_enc_add_nvlist_array(&re, "children", child_spans, n_tops);
    size_t root_len = 0U;
    mb_errno_t err = mb_nvl_enc_finish(&re, &root_len);
    if (mb_is_err(err)) {
        return err;
    }

    mb_nvl_enc_t top = {};
    mb_nvl_enc_init(&top, (mb_mut_span_t){ .ptr = out_xdr.ptr, .len = half }, true,
                    MB_NVL_UNIQUE_NAME);
    mb_nvl_enc_add_u64(&top, "version", MB_ZFS_SPA_VERSION_5000);
    mb_nvl_enc_add_string(&top, "name", tops[0].pool_name);
    mb_nvl_enc_add_u64(&top, "state", tops[0].pool_state);
    mb_nvl_enc_add_u64(&top, "txg", tops[0].txg);
    mb_nvl_enc_add_u64(&top, "pool_guid", tops[0].pool_guid);
    mb_nvl_enc_add_u64(&top, "hostid", 0x12345678ULL);
    mb_nvl_enc_add_string(&top, "hostname", "modernbsd");
    mb_nvl_enc_add_u64(&top, "vdev_children", (uint64_t)n_tops);
    mb_nvl_enc_add_nvlist_body(&top, "vdev_tree",
                               (mb_span_t){ .ptr = root_tree, .len = root_len });
    return mb_nvl_enc_finish(&top, out_len);
}
