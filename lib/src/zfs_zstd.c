/* SPDX-License-Identifier: BSD-2-Clause */
/* Copyright (c) 2026, James R Kane */
/*
 * Clean-room pure C23 RFC 8878 Zstandard frame decompressor for ZFS-Lite
 * (docs/lld/zfs-read.md). Zero raw-boundary lines, zero heap, zero float,
 * bounded stack via caller-supplied mb_zfs_zstd_ws_t workspace.
 */

#include <lib/zfs.h>
#include <mb/mem.h>

constexpr uint32_t ZSTD_FRAME_MAGIC = 0xFD2FB528U;
constexpr uint32_t ZSTD_SKIPPABLE_MASK = 0xFFFFFFF0U;
constexpr uint32_t ZSTD_SKIPPABLE_BASE = 0x184D2A50U;
constexpr size_t ZSTD_MAX_BLOCK_SIZE = 131072U;

static uint16_t rd16le(const uint8_t *MB_NONNULL p) {
    return (uint16_t)((uint32_t)p[0] | ((uint32_t)p[1] << 8));
}

static uint32_t rd24le(const uint8_t *MB_NONNULL p) {
    return (uint32_t)p[0] | ((uint32_t)p[1] << 8) | ((uint32_t)p[2] << 16);
}

static uint32_t rd32le(const uint8_t *MB_NONNULL p) {
    return (uint32_t)p[0] | ((uint32_t)p[1] << 8) | ((uint32_t)p[2] << 16) | ((uint32_t)p[3] << 24);
}

static uint32_t rd32be(const uint8_t *MB_NONNULL p) {
    return ((uint32_t)p[0] << 24) | ((uint32_t)p[1] << 16) | ((uint32_t)p[2] << 8) | (uint32_t)p[3];
}

static uint64_t rd64le(const uint8_t *MB_NONNULL p) {
    return (uint64_t)rd32le(p) | ((uint64_t)rd32le(p + 4U) << 32);
}

/* ---------------- XXH64 (for optional RFC 8878 content checksum) ---------------- */

static uint64_t xxh_rotl64(uint64_t x, uint32_t r) {
    return (x << r) | (x >> (64U - r));
}

static uint64_t xxh64_round(uint64_t acc, uint64_t input) {
    constexpr uint64_t P1 = 11400714785074694791ULL;
    constexpr uint64_t P2 = 14029467366897019727ULL;
    acc += input * P2;
    acc = xxh_rotl64(acc, 31U);
    acc *= P1;
    return acc;
}

static uint64_t xxh64_merge(uint64_t acc, uint64_t val) {
    constexpr uint64_t P1 = 11400714785074694791ULL;
    constexpr uint64_t P4 = 9650029242287828579ULL;
    val = xxh64_round(0ULL, val);
    acc ^= val;
    acc = acc * P1 + P4;
    return acc;
}

static uint64_t xxh64_compute(const uint8_t *MB_NONNULL data, size_t len) {
    constexpr uint64_t P1 = 11400714785074694791ULL;
    constexpr uint64_t P2 = 14029467366897019727ULL;
    constexpr uint64_t P3 = 1609587929392839161ULL;
    constexpr uint64_t P4 = 9650029242287828579ULL;
    constexpr uint64_t P5 = 2870177450012600261ULL;

    size_t i = 0U;
    uint64_t h64 = 0ULL;
    if (len >= 32U) {
        uint64_t v1 = P1 + P2;
        uint64_t v2 = P2;
        uint64_t v3 = 0ULL;
        uint64_t v4 = 0ULL - P1;
        while (i + 32U <= len) {
            v1 = xxh64_round(v1, rd64le(data + i));
            v2 = xxh64_round(v2, rd64le(data + i + 8U));
            v3 = xxh64_round(v3, rd64le(data + i + 16U));
            v4 = xxh64_round(v4, rd64le(data + i + 24U));
            i += 32U;
        }
        h64 = xxh_rotl64(v1, 1U) + xxh_rotl64(v2, 7U) + xxh_rotl64(v3, 12U) + xxh_rotl64(v4, 18U);
        h64 = xxh64_merge(h64, v1);
        h64 = xxh64_merge(h64, v2);
        h64 = xxh64_merge(h64, v3);
        h64 = xxh64_merge(h64, v4);
    } else {
        h64 = P5;
    }
    h64 += (uint64_t)len;
    while (i + 8U <= len) {
        uint64_t k1 = xxh64_round(0ULL, rd64le(data + i));
        h64 ^= k1;
        h64 = xxh_rotl64(h64, 27U) * P1 + P4;
        i += 8U;
    }
    if (i + 4U <= len) {
        h64 ^= (uint64_t)rd32le(data + i) * P1;
        h64 = xxh_rotl64(h64, 23U) * P2 + P3;
        i += 4U;
    }
    while (i < len) {
        h64 ^= (uint64_t)data[i] * P5;
        h64 = xxh_rotl64(h64, 11U) * P1;
        i++;
    }
    h64 ^= h64 >> 33;
    h64 *= P2;
    h64 ^= h64 >> 29;
    h64 *= P3;
    h64 ^= h64 >> 32;
    return h64;
}

/* ---------------- Forward & Backward Bitstream Readers ---------------- */

typedef struct {
    const uint8_t *MB_NONNULL ptr;
    size_t len;
    size_t bit_pos;
} fwd_bits_t;

static uint32_t fwd_read(fwd_bits_t *MB_NONNULL fb, uint32_t nbits) {
    uint32_t v = 0U;
    for (uint32_t i = 0U; i < nbits; i++) {
        size_t byte_i = fb->bit_pos >> 3;
        uint32_t bit_i = (uint32_t)(fb->bit_pos & 7U);
        if (byte_i < fb->len) {
            v |= (uint32_t)((fb->ptr[byte_i] >> bit_i) & 1U) << i;
        }
        fb->bit_pos++;
    }
    return v;
}

static uint32_t fwd_peek(const fwd_bits_t *MB_NONNULL fb, uint32_t nbits) {
    fwd_bits_t tmp = *fb;
    return fwd_read(&tmp, nbits);
}

typedef struct {
    const uint8_t *MB_NONNULL ptr;
    size_t total_bits;
    size_t bits_left;
} rev_bits_t;

static bool rev_init(rev_bits_t *MB_NONNULL rb, const uint8_t *MB_NONNULL data, size_t len) {
    if (len == 0U) {
        return false;
    }
    uint8_t last = data[len - 1U];
    if (last == 0U) {
        return false;
    }
    uint32_t highest = 7U;
    while (highest > 0U && ((last >> highest) & 1U) == 0U) {
        highest--;
    }
    rb->ptr = data;
    rb->total_bits = (len - 1U) * 8U + (size_t)highest;
    rb->bits_left = rb->total_bits;
    return true;
}

/* Read nbits from MSB down (RFC 8878 backward bitstream). Zero-pads past start if allowed. */
static uint32_t rev_read_pad(rev_bits_t *MB_NONNULL rb, uint32_t nbits) {
    uint32_t v = 0U;
    for (uint32_t i = 0U; i < nbits; i++) {
        v <<= 1;
        if (rb->bits_left > 0U) {
            rb->bits_left--;
            size_t bi = rb->bits_left >> 3;
            uint32_t b = (uint32_t)(rb->bits_left & 7U);
            v |= (uint32_t)((rb->ptr[bi] >> b) & 1U);
        }
    }
    return v;
}

static bool rev_read_exact(rev_bits_t *MB_NONNULL rb, uint32_t nbits, uint32_t *MB_NONNULL out) {
    if (nbits > rb->bits_left) {
        return false;
    }
    *out = rev_read_pad(rb, nbits);
    return true;
}

static uint32_t rev_peek_pad(const rev_bits_t *MB_NONNULL rb, uint32_t nbits) {
    rev_bits_t tmp = *rb;
    return rev_read_pad(&tmp, nbits);
}

/* ---------------- RFC 8878 Predefined Tables ---------------- */

static const int16_t k_ll_default_dist[36] = {
    4, 3, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 1, 1,  1,  2,  2,
    2, 2, 2, 2, 2, 2, 2, 3, 2, 1, 1, 1, 1, 1, -1, -1, -1, -1,
};

static const int16_t k_of_default_dist[29] = {
    1, 1, 1, 1, 1, 1, 2, 2, 2, 1, 1, 1, 1, 1, 1,
    1, 1, 1, 1, 1, 1, 1, 1, 1, -1, -1, -1, -1, -1,
};

static const int16_t k_ml_default_dist[53] = {
    1, 4, 3, 2, 2, 2, 2, 2, 2, 1, 1,  1,  1,  1,  1,  1,  1, 1,
    1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1,  1,  1,  1,  1,  1,  1, 1,
    1, 1, 1, 1, 1, 1, 1, 1, 1, 1, -1, -1, -1, -1, -1, -1, -1,
};

static const uint32_t k_ll_base[36] = {
    0U,    1U,    2U,    3U,    4U,     5U,     6U,     7U,     8U,     9U,     10U,   11U,
    12U,   13U,   14U,   15U,   16U,    18U,    20U,    22U,    24U,    28U,    32U,   40U,
    48U,   64U,   128U,  256U,  512U,   1024U,  2048U,  4096U,  8192U,  16384U, 32768U, 65536U,
};

static const uint8_t k_ll_bits[36] = {
    0U, 0U, 0U, 0U, 0U, 0U, 0U, 0U, 0U, 0U, 0U, 0U, 0U, 0U, 0U, 0U, 1U, 1U,
    1U, 1U, 2U, 2U, 3U, 3U, 4U, 6U, 7U, 8U, 9U, 10U, 11U, 12U, 13U, 14U, 15U, 16U,
};

static const uint32_t k_ml_base[53] = {
    3U,    4U,    5U,    6U,    7U,     8U,     9U,     10U,    11U,    12U,    13U,   14U,
    15U,   16U,   17U,   18U,   19U,    20U,    21U,    22U,    23U,    24U,    25U,   26U,
    27U,   28U,   29U,   30U,   31U,    32U,    33U,    34U,    35U,    37U,    39U,   41U,
    43U,   47U,   51U,   59U,   67U,    83U,    99U,    131U,   259U,   515U,   1027U, 2051U,
    4099U, 8195U, 16387U, 32771U, 65539U,
};

static const uint8_t k_ml_bits[53] = {
    0U, 0U, 0U, 0U, 0U, 0U, 0U, 0U, 0U, 0U, 0U, 0U, 0U, 0U, 0U, 0U, 0U, 0U,
    0U, 0U, 0U, 0U, 0U, 0U, 0U, 0U, 0U, 0U, 0U, 0U, 0U, 0U, 1U, 1U, 1U, 1U,
    2U, 2U, 3U, 3U, 4U, 4U, 5U, 7U, 8U, 9U, 10U, 11U, 12U, 13U, 14U, 15U, 16U,
};

/* ---------------- FSE Table Builder & Reader ---------------- */

static uint32_t high_bit32(uint32_t v) {
    uint32_t b = 0U;
    while (v > 1U) {
        v >>= 1;
        b++;
    }
    return b;
}

static bool fse_build_table(const int16_t *MB_NONNULL norm, uint32_t num_syms, uint8_t acc_log,
                            mb_zstd_fse_ent_t *MB_NONNULL tbl, uint32_t max_tbl_sz) {
    if (acc_log > 9U) {
        return false;
    }
    uint32_t table_sz = 1U << acc_log;
    if (table_sz > max_tbl_sz || num_syms == 0U || num_syms > 256U) {
        return false;
    }

    uint16_t sym_next[256];
    uint8_t sym_buf[512];
    memset(sym_buf, 0, table_sz);

    uint32_t high_thresh = table_sz - 1U;
    uint32_t sum = 0U;
    for (uint32_t s = 0U; s < num_syms; s++) {
        if (norm[s] == -1) {
            if (high_thresh >= table_sz) {
                return false;
            }
            sym_buf[high_thresh] = (uint8_t)s;
            high_thresh--;
            sym_next[s] = 1U;
            sum += 1U;
        } else if (norm[s] > 0) {
            sym_next[s] = (uint16_t)norm[s];
            sum += (uint32_t)norm[s];
        } else {
            sym_next[s] = 0U;
        }
    }
    if (sum != table_sz) {
        return false;
    }

    uint32_t pos = 0U;
    uint32_t step = (table_sz >> 1) + (table_sz >> 3) + 3U;
    uint32_t mask = table_sz - 1U;
    for (uint32_t s = 0U; s < num_syms; s++) {
        if (norm[s] <= 0) {
            continue;
        }
        for (int16_t k = 0; k < norm[s]; k++) {
            sym_buf[pos] = (uint8_t)s;
            do {
                pos = (pos + step) & mask;
            } while (pos > high_thresh);
        }
    }
    if (pos != 0U) {
        return false;
    }

    for (uint32_t u = 0U; u < table_sz; u++) {
        uint8_t s = sym_buf[u];
        uint16_t next_st = sym_next[s]++;
        if (next_st == 0U) {
            return false;
        }
        uint32_t nb = acc_log - high_bit32((uint32_t)next_st);
        tbl[u].sym = s;
        tbl[u].nbits = (uint8_t)nb;
        tbl[u].baseline = (uint16_t)(((uint32_t)next_st << nb) - table_sz);
    }
    return true;
}

static bool fse_read_table(const uint8_t *MB_NONNULL src, size_t src_len, uint32_t max_sym,
                           uint8_t max_log, mb_zstd_fse_ent_t *MB_NONNULL tbl, uint32_t max_tbl_sz,
                           uint8_t *MB_NONNULL out_log, size_t *MB_NONNULL out_consumed) {
    if (src_len == 0U || max_sym >= 256U) {
        return false;
    }
    fwd_bits_t fb = { .ptr = src, .len = src_len, .bit_pos = 0U };
    uint8_t acc_log = (uint8_t)(fwd_read(&fb, 4U) + 5U);
    if (acc_log > max_log) {
        return false;
    }

    int16_t norm[256];
    memset(norm, 0, sizeof(norm));

    int32_t remaining = (int32_t)(1U << acc_log) + 1;
    uint32_t threshold = 1U << acc_log;
    uint32_t nb_bits = (uint32_t)acc_log + 1U;
    uint32_t sym = 0U;
    bool prev_zero = false;

    while (remaining > 1 && sym <= max_sym) {
        if ((fb.bit_pos >> 3) >= src_len) {
            return false;
        }
        if (prev_zero) {
            uint32_t rep = fwd_read(&fb, 2U);
            while (rep == 3U) {
                sym += 3U;
                if (sym > max_sym + 1U || (fb.bit_pos >> 3) >= src_len) {
                    return false;
                }
                rep = fwd_read(&fb, 2U);
            }
            sym += rep;
            if (sym > max_sym) {
                break;
            }
            prev_zero = false;
        }

        uint32_t max_val = (2U * threshold) - 1U - (uint32_t)remaining;
        uint32_t low = fwd_peek(&fb, nb_bits - 1U);
        uint32_t val = 0U;
        if (low < max_val) {
            val = fwd_read(&fb, nb_bits - 1U);
        } else {
            val = fwd_read(&fb, nb_bits);
            if (val >= threshold) {
                val -= max_val;
            }
        }
        int32_t count = (int32_t)val - 1;
        if (count == -1) {
            remaining -= 1;
        } else {
            remaining -= count;
        }
        if (remaining < 1) {
            return false;
        }
        norm[sym++] = (int16_t)count;
        prev_zero = (count == 0);

        while (remaining < (int32_t)threshold) {
            nb_bits--;
            threshold >>= 1;
        }
    }

    if (remaining != 1) {
        return false;
    }

    size_t consumed = (fb.bit_pos + 7U) >> 3;
    if (consumed > src_len) {
        return false;
    }
    if (!fse_build_table(norm, sym, acc_log, tbl, max_tbl_sz)) {
        return false;
    }
    *out_log = acc_log;
    *out_consumed = consumed;
    return true;
}

static void fse_build_rle(uint8_t sym, mb_zstd_fse_ent_t *MB_NONNULL tbl,
                          uint8_t *MB_NONNULL out_log) {
    tbl[0].sym = sym;
    tbl[0].nbits = 0U;
    tbl[0].baseline = 0U;
    *out_log = 0U;
}

/* ---------------- Huffman Decoder (RFC 8878 Section 4.2) ---------------- */

static bool huf_build_from_weights(mb_zfs_zstd_ws_t *MB_NONNULL ws, uint32_t num_syms) {
    if (num_syms == 0U || num_syms >= 256U) {
        return false;
    }
    uint32_t weight_sum = 0U;
    for (uint32_t i = 0U; i < num_syms; i++) {
        uint8_t w = ws->huf_weights[i];
        if (w > 11U) {
            return false;
        }
        if (w > 0U) {
            weight_sum += 1U << (w - 1U);
        }
    }
    if (weight_sum == 0U) {
        return false;
    }
    uint32_t max_bits = high_bit32(weight_sum) + 1U;
    if (max_bits > 11U) {
        return false;
    }
    uint32_t total = 1U << max_bits;
    uint32_t rem = total - weight_sum;
    if (rem == 0U || (rem & (rem - 1U)) != 0U) {
        return false;
    }
    uint32_t last_w = high_bit32(rem) + 1U;
    if (last_w > 11U) {
        return false;
    }
    ws->huf_weights[num_syms] = (uint8_t)last_w;
    uint32_t total_syms = num_syms + 1U;

    uint32_t rank_count[13];
    memset(rank_count, 0, sizeof(rank_count));
    for (uint32_t i = 0U; i < total_syms; i++) {
        rank_count[ws->huf_weights[i]]++;
    }

    uint32_t rank_idx[13];
    memset(rank_idx, 0, sizeof(rank_idx));
    uint32_t cur = 0U;
    for (uint32_t w = 1U; w <= max_bits; w++) {
        rank_idx[w] = cur;
        cur += rank_count[w] * (1U << (w - 1U));
    }
    if (cur != total) {
        return false;
    }

    for (uint32_t s = 0U; s < total_syms; s++) {
        uint8_t w = ws->huf_weights[s];
        if (w == 0U) {
            continue;
        }
        uint8_t nb = (uint8_t)(max_bits + 1U - w);
        uint32_t span = 1U << (w - 1U);
        uint32_t base = rank_idx[w];
        for (uint32_t k = 0U; k < span; k++) {
            ws->huf_tbl[base + k].sym = (uint8_t)s;
            ws->huf_tbl[base + k].nbits = nb;
        }
        rank_idx[w] += span;
    }
    ws->huf_maxbits = (uint8_t)max_bits;
    ws->huf_valid = true;
    return true;
}

static bool huf_read_tree(mb_zfs_zstd_ws_t *MB_NONNULL ws, const uint8_t *MB_NONNULL src,
                          size_t src_len, size_t *MB_NONNULL out_consumed) {
    if (src_len == 0U) {
        return false;
    }
    uint8_t hdr = src[0];
    if (hdr >= 128U) {
        uint32_t num_syms = (uint32_t)hdr - 127U;
        size_t need = 1U + ((size_t)(num_syms + 1U) >> 1);
        if (need > src_len || num_syms >= 256U) {
            return false;
        }
        for (uint32_t i = 0U; i < num_syms; i++) {
            uint8_t b = src[1U + (i >> 1)];
            ws->huf_weights[i] = ((i & 1U) == 0U) ? (uint8_t)(b >> 4) : (uint8_t)(b & 0xfU);
        }
        *out_consumed = need;
        return huf_build_from_weights(ws, num_syms);
    }

    size_t comp_len = (size_t)hdr;
    if (1U + comp_len > src_len || comp_len == 0U) {
        return false;
    }
    uint8_t fse_log = 0U;
    size_t fse_hdr_len = 0U;
    if (!fse_read_table(src + 1U, comp_len, 12U, 6U, ws->tmp_fse, 64U, &fse_log, &fse_hdr_len)) {
        return false;
    }
    if (fse_hdr_len >= comp_len) {
        return false;
    }

    rev_bits_t rb = {};
    if (!rev_init(&rb, src + 1U + fse_hdr_len, comp_len - fse_hdr_len)) {
        return false;
    }
    uint32_t st1 = 0U;
    uint32_t st2 = 0U;
    if (!rev_read_exact(&rb, fse_log, &st1) || !rev_read_exact(&rb, fse_log, &st2)) {
        return false;
    }

    uint32_t n = 0U;
    for (;;) {
        if (n >= 255U) {
            return false;
        }
        mb_zstd_fse_ent_t e1 = ws->tmp_fse[st1];
        ws->huf_weights[n++] = e1.sym;
        if (rb.bits_left < e1.nbits) {
            if (n >= 255U) {
                return false;
            }
            ws->huf_weights[n++] = ws->tmp_fse[st2].sym;
            break;
        }
        st1 = (uint32_t)e1.baseline + rev_read_pad(&rb, e1.nbits);

        if (n >= 255U) {
            return false;
        }
        mb_zstd_fse_ent_t e2 = ws->tmp_fse[st2];
        ws->huf_weights[n++] = e2.sym;
        if (rb.bits_left < e2.nbits) {
            if (n >= 255U) {
                return false;
            }
            ws->huf_weights[n++] = ws->tmp_fse[st1].sym;
            break;
        }
        st2 = (uint32_t)e2.baseline + rev_read_pad(&rb, e2.nbits);
    }

    *out_consumed = 1U + comp_len;
    return huf_build_from_weights(ws, n);
}

static bool huf_decode_stream(const mb_zfs_zstd_ws_t *MB_NONNULL ws, const uint8_t *MB_NONNULL src,
                              size_t src_len, uint8_t *MB_NONNULL dst, size_t dst_len) {
    rev_bits_t rb = {};
    if (!rev_init(&rb, src, src_len)) {
        return false;
    }
    uint32_t mb = ws->huf_maxbits;
    for (size_t i = 0U; i < dst_len; i++) {
        uint32_t idx = rev_peek_pad(&rb, mb);
        mb_zstd_huf_ent_t e = ws->huf_tbl[idx];
        if (e.nbits == 0U || e.nbits > rb.bits_left) {
            return false;
        }
        (void)rev_read_pad(&rb, e.nbits);
        dst[i] = e.sym;
    }
    return rb.bits_left == 0U;
}

/* ---------------- Compressed Block Decoder ---------------- */

static mb_errno_t zstd_decode_literals(mb_zfs_zstd_ws_t *MB_NONNULL ws,
                                       const uint8_t *MB_NONNULL src, size_t src_len,
                                       size_t *MB_NONNULL out_lit_len,
                                       size_t *MB_NONNULL out_consumed) {
    if (src_len == 0U) {
        return MB_EINVAL;
    }
    uint8_t b0 = src[0];
    uint8_t ltype = b0 & 3U;
    uint8_t sfmt = (b0 >> 2) & 3U;

    if (ltype == 0U || ltype == 1U) {
        size_t regen = 0U;
        size_t hdr_len = 0U;
        if (sfmt == 0U || sfmt == 2U) {
            regen = (size_t)(b0 >> 3);
            hdr_len = 1U;
        } else if (sfmt == 1U) {
            if (src_len < 2U) {
                return MB_EINVAL;
            }
            regen = (size_t)((rd16le(src) >> 4) & 0xfffU);
            hdr_len = 2U;
        } else {
            if (src_len < 3U) {
                return MB_EINVAL;
            }
            regen = (size_t)((rd24le(src) >> 4) & 0xfffffU);
            hdr_len = 3U;
        }
        if (regen > ZSTD_MAX_BLOCK_SIZE) {
            return MB_EINVAL;
        }
        if (ltype == 0U) {
            if (hdr_len + regen > src_len) {
                return MB_EINVAL;
            }
            if (regen > 0U) {
                memcpy(ws->lit_buf, src + hdr_len, regen);
            }
            *out_lit_len = regen;
            *out_consumed = hdr_len + regen;
            return MB_OK;
        }
        if (hdr_len + 1U > src_len) {
            return MB_EINVAL;
        }
        if (regen > 0U) {
            memset(ws->lit_buf, src[hdr_len], regen);
        }
        *out_lit_len = regen;
        *out_consumed = hdr_len + 1U;
        return MB_OK;
    }

    /* Compressed (2) or Treeless (3) Huffman literals. */
    size_t regen = 0U;
    size_t comp = 0U;
    size_t hdr_len = 0U;
    bool four_streams = (sfmt != 0U);
    if (sfmt == 0U || sfmt == 1U) {
        if (src_len < 3U) {
            return MB_EINVAL;
        }
        uint32_t v = rd24le(src);
        regen = (size_t)((v >> 4) & 0x3ffU);
        comp = (size_t)((v >> 14) & 0x3ffU);
        hdr_len = 3U;
    } else if (sfmt == 2U) {
        if (src_len < 4U) {
            return MB_EINVAL;
        }
        uint32_t v = rd32le(src);
        regen = (size_t)((v >> 4) & 0x3fffU);
        comp = (size_t)((v >> 18) & 0x3fffU);
        hdr_len = 4U;
    } else {
        if (src_len < 5U) {
            return MB_EINVAL;
        }
        uint64_t v = (uint64_t)rd32le(src) | ((uint64_t)src[4] << 32);
        regen = (size_t)((v >> 4) & 0x3ffffU);
        comp = (size_t)((v >> 22) & 0x3ffffU);
        hdr_len = 5U;
    }

    if (regen > ZSTD_MAX_BLOCK_SIZE || hdr_len + comp > src_len) {
        return MB_EINVAL;
    }
    const uint8_t *p = src + hdr_len;
    size_t rem = comp;
    if (ltype == 2U) {
        size_t tree_len = 0U;
        if (!huf_read_tree(ws, p, rem, &tree_len) || tree_len > rem) {
            return MB_EINVAL;
        }
        p += tree_len;
        rem -= tree_len;
    } else if (!ws->huf_valid) {
        return MB_EINVAL;
    }

    if (!four_streams) {
        if (!huf_decode_stream(ws, p, rem, ws->lit_buf, regen)) {
            return MB_EINVAL;
        }
    } else {
        if (rem < 6U || regen < 6U) {
            return MB_EINVAL;
        }
        size_t s1 = rd16le(p);
        size_t s2 = rd16le(p + 2U);
        size_t s3 = rd16le(p + 4U);
        p += 6U;
        rem -= 6U;
        if (s1 + s2 + s3 > rem) {
            return MB_EINVAL;
        }
        size_t s4 = rem - s1 - s2 - s3;
        size_t seg = (regen + 3U) / 4U;
        if (seg * 3U > regen) {
            return MB_EINVAL;
        }
        size_t seg4 = regen - seg * 3U;
        if (!huf_decode_stream(ws, p, s1, ws->lit_buf, seg) ||
            !huf_decode_stream(ws, p + s1, s2, ws->lit_buf + seg, seg) ||
            !huf_decode_stream(ws, p + s1 + s2, s3, ws->lit_buf + seg * 2U, seg) ||
            !huf_decode_stream(ws, p + s1 + s2 + s3, s4, ws->lit_buf + seg * 3U, seg4)) {
            return MB_EINVAL;
        }
    }

    *out_lit_len = regen;
    *out_consumed = hdr_len + comp;
    return MB_OK;
}

static mb_errno_t zstd_decode_compressed_block(mb_zfs_zstd_ws_t *MB_NONNULL ws,
                                               const uint8_t *MB_NONNULL src, size_t src_len,
                                               uint8_t *MB_NONNULL dst, size_t dst_cap,
                                               size_t *MB_NONNULL out_pos) {
    size_t lit_len = 0U;
    size_t off = 0U;
    mb_errno_t err = zstd_decode_literals(ws, src, src_len, &lit_len, &off);
    if (mb_is_err(err) || off >= src_len) {
        return MB_EINVAL;
    }

    /* Sequences_Section header. */
    uint32_t num_seq = 0U;
    uint8_t b0 = src[off++];
    if (b0 == 0U) {
        num_seq = 0U;
    } else if (b0 < 128U) {
        num_seq = b0;
    } else if (b0 < 255U) {
        if (off >= src_len) {
            return MB_EINVAL;
        }
        num_seq = ((uint32_t)(b0 - 128U) << 8) + (uint32_t)src[off++];
    } else {
        if (off + 2U > src_len) {
            return MB_EINVAL;
        }
        num_seq = (uint32_t)rd16le(src + off) + 0x7F00U;
        off += 2U;
    }

    if (num_seq == 0U) {
        if (lit_len > dst_cap - *out_pos) {
            return MB_ENOSPC;
        }
        if (lit_len > 0U) {
            memcpy(dst + *out_pos, ws->lit_buf, lit_len);
            *out_pos += lit_len;
        }
        return MB_OK;
    }

    if (off >= src_len) {
        return MB_EINVAL;
    }
    uint8_t modes = src[off++];
    if ((modes & 3U) != 0U) {
        return MB_EINVAL;
    }
    uint8_t ll_mode = (modes >> 6) & 3U;
    uint8_t of_mode = (modes >> 4) & 3U;
    uint8_t ml_mode = (modes >> 2) & 3U;

    /* Load LL table. */
    if (ll_mode == 0U) {
        if (!fse_build_table(k_ll_default_dist, 36U, 6U, ws->ll_tbl, 512U)) {
            return MB_EINVAL;
        }
        ws->ll_bits = 6U;
        ws->ll_valid = true;
    } else if (ll_mode == 1U) {
        if (off >= src_len || src[off] > 35U) {
            return MB_EINVAL;
        }
        fse_build_rle(src[off++], ws->ll_tbl, &ws->ll_bits);
        ws->ll_valid = true;
    } else if (ll_mode == 2U) {
        size_t used = 0U;
        if (!fse_read_table(src + off, src_len - off, 35U, 9U, ws->ll_tbl, 512U, &ws->ll_bits,
                            &used)) {
            return MB_EINVAL;
        }
        off += used;
        ws->ll_valid = true;
    } else if (!ws->ll_valid) {
        return MB_EINVAL;
    }

    /* Load OF table. */
    if (of_mode == 0U) {
        if (!fse_build_table(k_of_default_dist, 29U, 5U, ws->of_tbl, 256U)) {
            return MB_EINVAL;
        }
        ws->of_bits = 5U;
        ws->of_valid = true;
    } else if (of_mode == 1U) {
        if (off >= src_len || src[off] > 31U) {
            return MB_EINVAL;
        }
        fse_build_rle(src[off++], ws->of_tbl, &ws->of_bits);
        ws->of_valid = true;
    } else if (of_mode == 2U) {
        size_t used = 0U;
        if (!fse_read_table(src + off, src_len - off, 31U, 8U, ws->of_tbl, 256U, &ws->of_bits,
                            &used)) {
            return MB_EINVAL;
        }
        off += used;
        ws->of_valid = true;
    } else if (!ws->of_valid) {
        return MB_EINVAL;
    }

    /* Load ML table. */
    if (ml_mode == 0U) {
        if (!fse_build_table(k_ml_default_dist, 53U, 6U, ws->ml_tbl, 512U)) {
            return MB_EINVAL;
        }
        ws->ml_bits = 6U;
        ws->ml_valid = true;
    } else if (ml_mode == 1U) {
        if (off >= src_len || src[off] > 52U) {
            return MB_EINVAL;
        }
        fse_build_rle(src[off++], ws->ml_tbl, &ws->ml_bits);
        ws->ml_valid = true;
    } else if (ml_mode == 2U) {
        size_t used = 0U;
        if (!fse_read_table(src + off, src_len - off, 52U, 9U, ws->ml_tbl, 512U, &ws->ml_bits,
                            &used)) {
            return MB_EINVAL;
        }
        off += used;
        ws->ml_valid = true;
    } else if (!ws->ml_valid) {
        return MB_EINVAL;
    }

    if (off >= src_len) {
        return MB_EINVAL;
    }
    rev_bits_t rb = {};
    if (!rev_init(&rb, src + off, src_len - off)) {
        return MB_EINVAL;
    }

    uint32_t ll_st = 0U;
    uint32_t of_st = 0U;
    uint32_t ml_st = 0U;
    if (!rev_read_exact(&rb, ws->ll_bits, &ll_st) || !rev_read_exact(&rb, ws->of_bits, &of_st) ||
        !rev_read_exact(&rb, ws->ml_bits, &ml_st)) {
        return MB_EINVAL;
    }

    size_t lit_pos = 0U;
    for (uint32_t s = 0U; s < num_seq; s++) {
        mb_zstd_fse_ent_t lle = ws->ll_tbl[ll_st];
        mb_zstd_fse_ent_t ofe = ws->of_tbl[of_st];
        mb_zstd_fse_ent_t mle = ws->ml_tbl[ml_st];
        if (lle.sym > 35U || ofe.sym > 31U || mle.sym > 52U) {
            return MB_EINVAL;
        }

        /* RFC 8878 extra bit read order: OF, ML, LL. */
        uint32_t of_extra = 0U;
        uint32_t ml_extra = 0U;
        uint32_t ll_extra = 0U;
        if (!rev_read_exact(&rb, ofe.sym, &of_extra) ||
            !rev_read_exact(&rb, k_ml_bits[mle.sym], &ml_extra) ||
            !rev_read_exact(&rb, k_ll_bits[lle.sym], &ll_extra)) {
            return MB_EINVAL;
        }

        uint32_t ll_len = k_ll_base[lle.sym] + ll_extra;
        uint32_t ml_len = k_ml_base[mle.sym] + ml_extra;
        uint32_t offset = 0U;

        uint32_t offset_val = (1U << ofe.sym) + of_extra;
        if (offset_val > 3U) {
            offset = offset_val - 3U;
            ws->rep[2] = ws->rep[1];
            ws->rep[1] = ws->rep[0];
            ws->rep[0] = offset;
        } else {
            uint32_t raw_off = offset_val;
            if (ll_len == 0U) {
                raw_off++;
            }
            if (raw_off == 1U) {
                offset = ws->rep[0];
            } else if (raw_off == 2U) {
                offset = ws->rep[1];
                ws->rep[1] = ws->rep[0];
                ws->rep[0] = offset;
            } else if (raw_off == 3U) {
                offset = ws->rep[2];
                ws->rep[2] = ws->rep[1];
                ws->rep[1] = ws->rep[0];
                ws->rep[0] = offset;
            } else {
                if (ws->rep[0] <= 1U) {
                    return MB_EINVAL;
                }
                offset = ws->rep[0] - 1U;
                ws->rep[2] = ws->rep[1];
                ws->rep[1] = ws->rep[0];
                ws->rep[0] = offset;
            }
        }

        /* Execute sequence: copy literals, then copy match bytes. */
        if (ll_len > lit_len - lit_pos || ll_len > dst_cap - *out_pos) {
            return MB_EINVAL;
        }
        if (ll_len > 0U) {
            memcpy(dst + *out_pos, ws->lit_buf + lit_pos, ll_len);
            lit_pos += ll_len;
            *out_pos += ll_len;
        }
        if (offset == 0U || (size_t)offset > *out_pos || ml_len > dst_cap - *out_pos) {
            return MB_EINVAL;
        }
        for (uint32_t m = 0U; m < ml_len; m++) {
            dst[*out_pos] = dst[*out_pos - offset];
            (*out_pos)++;
        }

        /* RFC 8878 state update order: LL, ML, OF. */
        if (s + 1U < num_seq) {
            uint32_t d_ll = 0U;
            uint32_t d_ml = 0U;
            uint32_t d_of = 0U;
            if (!rev_read_exact(&rb, lle.nbits, &d_ll) || !rev_read_exact(&rb, mle.nbits, &d_ml) ||
                !rev_read_exact(&rb, ofe.nbits, &d_of)) {
                return MB_EINVAL;
            }
            ll_st = (uint32_t)lle.baseline + d_ll;
            ml_st = (uint32_t)mle.baseline + d_ml;
            of_st = (uint32_t)ofe.baseline + d_of;
            if (ll_st >= (1U << ws->ll_bits) || ml_st >= (1U << ws->ml_bits) ||
                of_st >= (1U << ws->of_bits)) {
                return MB_EINVAL;
            }
        }
    }

    /* Trailing literals. */
    size_t rem_lit = lit_len - lit_pos;
    if (rem_lit > dst_cap - *out_pos) {
        return MB_ENOSPC;
    }
    if (rem_lit > 0U) {
        memcpy(dst + *out_pos, ws->lit_buf + lit_pos, rem_lit);
        *out_pos += rem_lit;
    }
    return MB_OK;
}

/* ---------------- Top-Level ZFS ZSTD Block Decompressor ---------------- */

static mb_errno_t zstd_decompress_frame(mb_span_t frame, mb_mut_span_t dst,
                                        mb_zfs_zstd_ws_t *MB_NONNULL ws,
                                        size_t *MB_NONNULL out_written) {
    size_t pos = 0U;
    size_t out_pos = 0U;

    while (pos < frame.len) {
        if (frame.len - pos >= 4U) {
            uint32_t magic = rd32le(frame.ptr + pos);
            if ((magic & ZSTD_SKIPPABLE_MASK) == ZSTD_SKIPPABLE_BASE) {
                pos += 4U;
                if (frame.len - pos < 4U) {
                    return MB_EINVAL;
                }
                uint32_t skip_sz = rd32le(frame.ptr + pos);
                pos += 4U;
                if (skip_sz > frame.len - pos) {
                    return MB_EINVAL;
                }
                pos += skip_sz;
                continue;
            }
            if (magic == ZSTD_FRAME_MAGIC) {
                pos += 4U;
            }
            /* Else: OpenZFS magicless ZSTD frame (ZSTD_f_zstd1_magicless) starts at FHD. */
        }
        if (pos >= frame.len) {
            return MB_EINVAL;
        }

        uint8_t fhd = frame.ptr[pos++];
        if ((fhd & 0x08U) != 0U) {
            return MB_EINVAL; /* reserved bit must be 0 */
        }
        uint8_t fcs_flag = (fhd >> 6) & 3U;
        bool single_seg = ((fhd >> 5) & 1U) != 0U;
        bool has_cksum = ((fhd >> 2) & 1U) != 0U;
        uint8_t did_flag = fhd & 3U;

        if (!single_seg) {
            if (pos >= frame.len) {
                return MB_EINVAL;
            }
            pos++; /* Window_Descriptor */
        }
        static const uint8_t k_did_bytes[4] = { 0U, 1U, 2U, 4U };
        size_t did_sz = k_did_bytes[did_flag];
        if (did_sz > frame.len - pos) {
            return MB_EINVAL;
        }
        if (did_sz != 0U) {
            return MB_ENOTSUP; /* ZFS never uses external dictionaries */
        }

        size_t fcs_sz = 0U;
        if (fcs_flag == 0U) {
            fcs_sz = single_seg ? 1U : 0U;
        } else if (fcs_flag == 1U) {
            fcs_sz = 2U;
        } else if (fcs_flag == 2U) {
            fcs_sz = 4U;
        } else {
            fcs_sz = 8U;
        }
        if (fcs_sz > frame.len - pos) {
            return MB_EINVAL;
        }
        uint64_t expected_fcs = 0ULL;
        bool has_fcs = (fcs_sz > 0U);
        if (fcs_sz == 1U) {
            expected_fcs = frame.ptr[pos];
        } else if (fcs_sz == 2U) {
            expected_fcs = (uint64_t)rd16le(frame.ptr + pos) + 256ULL;
        } else if (fcs_sz == 4U) {
            expected_fcs = (uint64_t)rd32le(frame.ptr + pos);
        } else if (fcs_sz == 8U) {
            expected_fcs = rd64le(frame.ptr + pos);
        }
        pos += fcs_sz;

        ws->huf_valid = false;
        ws->ll_valid = false;
        ws->of_valid = false;
        ws->ml_valid = false;
        ws->rep[0] = 1U;
        ws->rep[1] = 4U;
        ws->rep[2] = 8U;

        size_t frame_out_start = out_pos;
        for (;;) {
            if (frame.len - pos < 3U) {
                return MB_EINVAL;
            }
            uint32_t bh = rd24le(frame.ptr + pos);
            pos += 3U;
            bool last_blk = (bh & 1U) != 0U;
            uint32_t btype = (bh >> 1) & 3U;
            uint32_t bsize = bh >> 3;

            if (btype == 0U) {
                /* Raw block */
                if (bsize > frame.len - pos || bsize > dst.len - out_pos) {
                    return MB_EINVAL;
                }
                if (bsize > 0U) {
                    memcpy(dst.ptr + out_pos, frame.ptr + pos, bsize);
                    pos += bsize;
                    out_pos += bsize;
                }
            } else if (btype == 1U) {
                /* RLE block */
                if (frame.len - pos < 1U || bsize > dst.len - out_pos) {
                    return MB_EINVAL;
                }
                uint8_t byte_val = frame.ptr[pos++];
                if (bsize > 0U) {
                    memset(dst.ptr + out_pos, byte_val, bsize);
                    out_pos += bsize;
                }
            } else if (btype == 2U) {
                /* Compressed block */
                if (bsize > frame.len - pos || bsize > ZSTD_MAX_BLOCK_SIZE) {
                    return MB_EINVAL;
                }
                mb_errno_t err = zstd_decode_compressed_block(ws, frame.ptr + pos, bsize, dst.ptr,
                                                              dst.len, &out_pos);
                if (mb_is_err(err)) {
                    return err;
                }
                pos += bsize;
            } else {
                return MB_EINVAL;
            }

            if (last_blk) {
                break;
            }
        }

        size_t frame_out_len = out_pos - frame_out_start;
        if (has_fcs && frame_out_len != expected_fcs) {
            return MB_EINVAL;
        }
        if (has_cksum) {
            if (frame.len - pos < 4U) {
                return MB_EINVAL;
            }
            uint32_t expect_ck = rd32le(frame.ptr + pos);
            pos += 4U;
            uint32_t actual_ck = (uint32_t)xxh64_compute(dst.ptr + frame_out_start, frame_out_len);
            if (actual_ck != expect_ck) {
                return MB_EIO;
            }
        }
        break; /* ZFS wraps a single ZSTD frame per block */
    }

    *out_written = out_pos;
    return MB_OK;
}

mb_errno_t mb_zfs_decompress_zstd(mb_span_t src, mb_mut_span_t dst,
                                  mb_zfs_zstd_ws_t *MB_NONNULL ws) {
    if (src.ptr == nullptr || dst.ptr == nullptr || src.len < 12U) {
        return MB_EINVAL;
    }
    /* OpenZFS ZSTD header: 4-byte BE compressed length + 4-byte BE version/level. */
    uint32_t csize = rd32be(src.ptr);
    if (csize == 0U || (size_t)csize > src.len - 8U) {
        return MB_EINVAL;
    }
    mb_span_t frame = { .ptr = src.ptr + 8U, .len = (size_t)csize };
    size_t written = 0U;
    mb_errno_t err = zstd_decompress_frame(frame, dst, ws, &written);
    if (mb_is_err(err)) {
        return err;
    }
    if (written < dst.len) {
        memset(dst.ptr + written, 0, dst.len - written);
    }
    return MB_OK;
}
