/* SPDX-License-Identifier: BSD-2-Clause */
/* Copyright (c) 2026, James R Kane */
/*
 * Layer 2 pure C23 clean-room ZFS-Lite SPA v5000 on-disk format, checksums
 * (Fletcher2/4, SHA-256, SHA-512/256, BLAKE3), decompression (LZ4, LZJB,
 * ZLE, ZSTD dispatch), ZAP (Micro + Fat), System Attributes (SA), and DSL
 * parser (docs/lld/zfs-read.md). Zero raw-boundary lines, zero heap, zero float.
 *
 * Format constants & read-only algorithms cross-checked against Sun's 2006
 * ZFS On-Disk Specification and FreeBSD's BSD-2-Clause stand/libsa/zfs/zfsimpl.c
 * (Copyright (c) 2007 Doug Rabson).
 */

#include <lib/zfs.h>
#include <mb/mem.h>

/* ---------------- Endian Helpers ---------------- */

static uint16_t rd16le(const uint8_t *MB_NONNULL p) {
    return (uint16_t)((uint32_t)p[0] | ((uint32_t)p[1] << 8));
}

static uint32_t rd32le(const uint8_t *MB_NONNULL p) {
    return (uint32_t)p[0] | ((uint32_t)p[1] << 8) | ((uint32_t)p[2] << 16) | ((uint32_t)p[3] << 24);
}

static uint64_t rd64le(const uint8_t *MB_NONNULL p) {
    return (uint64_t)rd32le(p) | ((uint64_t)rd32le(p + 4U) << 32);
}

static uint32_t rd32be(const uint8_t *MB_NONNULL p) {
    return ((uint32_t)p[0] << 24) | ((uint32_t)p[1] << 16) | ((uint32_t)p[2] << 8) | (uint32_t)p[3];
}

static uint64_t rd64be(const uint8_t *MB_NONNULL p) {
    return ((uint64_t)rd32be(p) << 32) | (uint64_t)rd32be(p + 4U);
}

static void wr32le(uint8_t *MB_NONNULL p, uint32_t v) {
    p[0] = (uint8_t)(v & 0xffU);
    p[1] = (uint8_t)((v >> 8) & 0xffU);
    p[2] = (uint8_t)((v >> 16) & 0xffU);
    p[3] = (uint8_t)((v >> 24) & 0xffU);
}

static void wr64le(uint8_t *MB_NONNULL p, uint64_t v) {
    wr32le(p, (uint32_t)(v & 0xffffffffULL));
    wr32le(p + 4U, (uint32_t)(v >> 32));
}

static void wr32be(uint8_t *MB_NONNULL p, uint32_t v) {
    p[0] = (uint8_t)((v >> 24) & 0xffU);
    p[1] = (uint8_t)((v >> 16) & 0xffU);
    p[2] = (uint8_t)((v >> 8) & 0xffU);
    p[3] = (uint8_t)(v & 0xffU);
}

static void wr64be(uint8_t *MB_NONNULL p, uint64_t v) {
    wr32be(p, (uint32_t)(v >> 32));
    wr32be(p + 4U, (uint32_t)(v & 0xffffffffULL));
}

static uint64_t bswap64(uint64_t v) {
    return ((v & 0x00000000000000ffULL) << 56) | ((v & 0x000000000000ff00ULL) << 40) |
           ((v & 0x0000000000ff0000ULL) << 24) | ((v & 0x00000000ff000000ULL) << 8) |
           ((v & 0x000000ff00000000ULL) >> 8) | ((v & 0x0000ff0000000000ULL) >> 24) |
           ((v & 0x00ff000000000000ULL) >> 40) | ((v & 0xff00000000000000ULL) >> 56);
}

static uint32_t rotr32(uint32_t x, uint32_t n) {
    return (x >> n) | (x << (32U - n));
}

static uint64_t rotr64(uint64_t x, uint32_t n) {
    return (x >> n) | (x << (64U - n));
}

/* ---------------- Label & Uberblock Geometry ---------------- */

uint64_t mb_zfs_label_offset(uint64_t psize_aligned, uint32_t label_idx, uint64_t inner_off) {
    uint64_t base = 0ULL;
    if (label_idx >= 2U) {
        if (psize_aligned >= MB_ZFS_VDEV_LABELS * MB_ZFS_VDEV_LABEL_SIZE) {
            base = psize_aligned - MB_ZFS_VDEV_LABELS * MB_ZFS_VDEV_LABEL_SIZE;
        }
    }
    return base + (uint64_t)label_idx * MB_ZFS_VDEV_LABEL_SIZE + inner_off;
}

uint32_t mb_zfs_uberblock_shift(uint64_t ashift) {
    uint32_t sh = (ashift < 10ULL) ? 10U : (uint32_t)ashift;
    if (sh > 13U) {
        sh = 13U;
    }
    return sh;
}

uint32_t mb_zfs_uberblock_count(uint64_t ashift) {
    uint32_t sh = mb_zfs_uberblock_shift(ashift);
    return (uint32_t)(MB_ZFS_VDEV_UBERBLOCK_RING >> sh);
}

/* ---------------- Fletcher-2 & Fletcher-4 ---------------- */

void mb_zfs_fletcher2(mb_span_t data, bool byteswap, mb_zfs_cksum_t *MB_NONNULL out) {
    uint64_t a0 = 0ULL;
    uint64_t a1 = 0ULL;
    uint64_t b0 = 0ULL;
    uint64_t b1 = 0ULL;
    if (data.ptr != nullptr) {
        size_t n = data.len & ~(size_t)15U;
        for (size_t i = 0U; i < n; i += 16U) {
            uint64_t w0 = byteswap ? rd64be(data.ptr + i) : rd64le(data.ptr + i);
            uint64_t w1 = byteswap ? rd64be(data.ptr + i + 8U) : rd64le(data.ptr + i + 8U);
            a0 += w0;
            a1 += w1;
            b0 += a0;
            b1 += a1;
        }
    }
    out->word[0] = a0;
    out->word[1] = a1;
    out->word[2] = b0;
    out->word[3] = b1;
}

void mb_zfs_fletcher4(mb_span_t data, bool byteswap, mb_zfs_cksum_t *MB_NONNULL out) {
    uint64_t a = 0ULL;
    uint64_t b = 0ULL;
    uint64_t c = 0ULL;
    uint64_t d = 0ULL;
    if (data.ptr != nullptr) {
        size_t n = data.len & ~(size_t)3U;
        for (size_t i = 0U; i < n; i += 4U) {
            uint64_t w = (uint64_t)(byteswap ? rd32be(data.ptr + i) : rd32le(data.ptr + i));
            a += w;
            b += a;
            c += b;
            d += c;
        }
    }
    out->word[0] = a;
    out->word[1] = b;
    out->word[2] = c;
    out->word[3] = d;
}

/* ---------------- SHA-256 (FIPS 180-4) ---------------- */

typedef struct {
    uint32_t state[8];
    uint64_t total_len;
    uint8_t buf[64];
    size_t buf_len;
} sha256_ctx_t;

static const uint32_t k_sha256_k[64] = {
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

static void sha256_init(sha256_ctx_t *MB_NONNULL c) {
    c->state[0] = 0x6a09e667U;
    c->state[1] = 0xbb67ae85U;
    c->state[2] = 0x3c6ef372U;
    c->state[3] = 0xa54ff53aU;
    c->state[4] = 0x510e527fU;
    c->state[5] = 0x9b05688cU;
    c->state[6] = 0x1f83d9abU;
    c->state[7] = 0x5be0cd19U;
    c->total_len = 0ULL;
    c->buf_len = 0U;
}

static void sha256_block(sha256_ctx_t *MB_NONNULL c, const uint8_t blk[MB_NONNULL static 64]) {
    uint32_t w[64];
    for (size_t i = 0U; i < 16U; i++) {
        w[i] = rd32be(blk + i * 4U);
    }
    for (size_t i = 16U; i < 64U; i++) {
        uint32_t s0 = rotr32(w[i - 15U], 7U) ^ rotr32(w[i - 15U], 18U) ^ (w[i - 15U] >> 3);
        uint32_t s1 = rotr32(w[i - 2U], 17U) ^ rotr32(w[i - 2U], 19U) ^ (w[i - 2U] >> 10);
        w[i] = w[i - 16U] + s0 + w[i - 7U] + s1;
    }
    uint32_t a = c->state[0];
    uint32_t b = c->state[1];
    uint32_t cc = c->state[2];
    uint32_t d = c->state[3];
    uint32_t e = c->state[4];
    uint32_t f = c->state[5];
    uint32_t g = c->state[6];
    uint32_t h = c->state[7];
    for (size_t i = 0U; i < 64U; i++) {
        uint32_t S1 = rotr32(e, 6U) ^ rotr32(e, 11U) ^ rotr32(e, 25U);
        uint32_t ch = (e & f) ^ ((~e) & g);
        uint32_t temp1 = h + S1 + ch + k_sha256_k[i] + w[i];
        uint32_t S0 = rotr32(a, 2U) ^ rotr32(a, 13U) ^ rotr32(a, 22U);
        uint32_t maj = (a & b) ^ (a & cc) ^ (b & cc);
        uint32_t temp2 = S0 + maj;
        h = g;
        g = f;
        f = e;
        e = d + temp1;
        d = cc;
        cc = b;
        b = a;
        a = temp1 + temp2;
    }
    c->state[0] += a;
    c->state[1] += b;
    c->state[2] += cc;
    c->state[3] += d;
    c->state[4] += e;
    c->state[5] += f;
    c->state[6] += g;
    c->state[7] += h;
}

static void sha256_update(sha256_ctx_t *MB_NONNULL c, const uint8_t *MB_NULLABLE data, size_t len) {
    if (data == nullptr || len == 0U) {
        return;
    }
    c->total_len += (uint64_t)len;
    size_t pos = 0U;
    if (c->buf_len > 0U) {
        size_t take = 64U - c->buf_len;
        if (take > len) {
            take = len;
        }
        memcpy(c->buf + c->buf_len, data, take);
        c->buf_len += take;
        pos += take;
        if (c->buf_len == 64U) {
            sha256_block(c, c->buf);
            c->buf_len = 0U;
        }
    }
    while (pos + 64U <= len) {
        sha256_block(c, data + pos);
        pos += 64U;
    }
    if (pos < len) {
        size_t rem = len - pos;
        memcpy(c->buf, data + pos, rem);
        c->buf_len = rem;
    }
}

static void sha256_final(sha256_ctx_t *MB_NONNULL c, uint8_t out[MB_NONNULL static 32]) {
    uint64_t bit_len = c->total_len * 8ULL;
    c->buf[c->buf_len++] = 0x80U;
    if (c->buf_len > 56U) {
        memset(c->buf + c->buf_len, 0, 64U - c->buf_len);
        sha256_block(c, c->buf);
        c->buf_len = 0U;
    }
    memset(c->buf + c->buf_len, 0, 56U - c->buf_len);
    wr64be(c->buf + 56U, bit_len);
    sha256_block(c, c->buf);
    for (size_t i = 0U; i < 8U; i++) {
        wr32be(out + i * 4U, c->state[i]);
    }
}

void mb_zfs_sha256_raw(mb_span_t data, uint8_t out_digest[MB_NONNULL static 32]) {
    sha256_ctx_t ctx = {};
    sha256_init(&ctx);
    sha256_update(&ctx, data.ptr, data.len);
    sha256_final(&ctx, out_digest);
}

void mb_zfs_sha256_cksum(mb_span_t data, mb_zfs_cksum_t *MB_NONNULL out) {
    uint8_t digest[32];
    mb_zfs_sha256_raw(data, digest);
    out->word[0] = rd64be(digest + 0U);
    out->word[1] = rd64be(digest + 8U);
    out->word[2] = rd64be(digest + 16U);
    out->word[3] = rd64be(digest + 24U);
}

/* ---------------- SHA-512/256 (FIPS 180-4) ---------------- */

static const uint64_t k_sha512_k[80] = {
    0x428a2f98d728ae22ULL, 0x7137449123ef65cdULL, 0xb5c0fbcfec4d3b2fULL, 0xe9b5dba58189dbbcULL,
    0x3956c25bf348b538ULL, 0x59f111f1b605d019ULL, 0x923f82a4af194f9bULL, 0xab1c5ed5da6d8118ULL,
    0xd807aa98a3030242ULL, 0x12835b0145706fbeULL, 0x243185be4ee4b28cULL, 0x550c7dc3d5ffb4e2ULL,
    0x72be5d74f27b896fULL, 0x80deb1fe3b1696b1ULL, 0x9bdc06a725c71235ULL, 0xc19bf174cf692694ULL,
    0xe49b69c19ef14ad2ULL, 0xefbe4786384f25e3ULL, 0x0fc19dc68b8cd5b5ULL, 0x240ca1cc77ac9c65ULL,
    0x2de92c6f592b0275ULL, 0x4a7484aa6ea6e483ULL, 0x5cb0a9dcbd41fbd4ULL, 0x76f988da831153b5ULL,
    0x983e5152ee66dfabULL, 0xa831c66d2db43210ULL, 0xb00327c898fb213fULL, 0xbf597fc7beef0ee4ULL,
    0xc6e00bf33da88fc2ULL, 0xd5a79147930aa725ULL, 0x06ca6351e003826fULL, 0x142929670a0e6e70ULL,
    0x27b70a8546d22ffcULL, 0x2e1b21385c26c926ULL, 0x4d2c6dfc5ac42aedULL, 0x53380d139d95b3dfULL,
    0x650a73548baf63deULL, 0x766a0abb3c77b2a8ULL, 0x81c2c92e47edaee6ULL, 0x92722c851482353bULL,
    0xa2bfe8a14cf10364ULL, 0xa81a664bbc423001ULL, 0xc24b8b70d0f89791ULL, 0xc76c51a30654be30ULL,
    0xd192e819d6ef5218ULL, 0xd69906245565a910ULL, 0xf40e35855771202aULL, 0x106aa07032bbd1b8ULL,
    0x19a4c116b8d2d0c8ULL, 0x1e376c085141ab53ULL, 0x2748774cdf8eeb99ULL, 0x34b0bcb5e19b48a8ULL,
    0x391c0cb3c5c95a63ULL, 0x4ed8aa4ae3418acbULL, 0x5b9cca4f7763e373ULL, 0x682e6ff3d6b2b8a3ULL,
    0x748f82ee5defb2fcULL, 0x78a5636f43172f60ULL, 0x84c87814a1f0ab72ULL, 0x8cc702081a6439ecULL,
    0x90befffa23631e28ULL, 0xa4506cebde82bde9ULL, 0xbef9a3f7b2c67915ULL, 0xc67178f2e372532bULL,
    0xca273eceea26619cULL, 0xd186b8c721c0c207ULL, 0xeada7dd6cde0eb1eULL, 0xf57d4f7fee6ed178ULL,
    0x06f067aa72176fbaULL, 0x0a637dc5a2c898a6ULL, 0x113f9804bef90daeULL, 0x1b710b35131c471bULL,
    0x28db77f523047d84ULL, 0x32caab7b40c72493ULL, 0x3c9ebe0a15c9bebcULL, 0x431d67c49c100d4cULL,
    0x4cc5d4becb3e42b6ULL, 0x597f299cfc657e2aULL, 0x5fcb6fab3ad6faecULL, 0x6c44198c4a475817ULL,
};

static void sha512_block(uint64_t st[MB_NONNULL static 8], const uint8_t blk[MB_NONNULL static 128]) {
    uint64_t w[80];
    for (size_t i = 0U; i < 16U; i++) {
        w[i] = rd64be(blk + i * 8U);
    }
    for (size_t i = 16U; i < 80U; i++) {
        uint64_t s0 = rotr64(w[i - 15U], 1U) ^ rotr64(w[i - 15U], 8U) ^ (w[i - 15U] >> 7);
        uint64_t s1 = rotr64(w[i - 2U], 19U) ^ rotr64(w[i - 2U], 61U) ^ (w[i - 2U] >> 6);
        w[i] = w[i - 16U] + s0 + w[i - 7U] + s1;
    }
    uint64_t a = st[0], b = st[1], cc = st[2], d = st[3];
    uint64_t e = st[4], f = st[5], g = st[6], h = st[7];
    for (size_t i = 0U; i < 80U; i++) {
        uint64_t S1 = rotr64(e, 14U) ^ rotr64(e, 18U) ^ rotr64(e, 41U);
        uint64_t ch = (e & f) ^ ((~e) & g);
        uint64_t t1 = h + S1 + ch + k_sha512_k[i] + w[i];
        uint64_t S0 = rotr64(a, 28U) ^ rotr64(a, 34U) ^ rotr64(a, 39U);
        uint64_t maj = (a & b) ^ (a & cc) ^ (b & cc);
        uint64_t t2 = S0 + maj;
        h = g;
        g = f;
        f = e;
        e = d + t1;
        d = cc;
        cc = b;
        b = a;
        a = t1 + t2;
    }
    st[0] += a;
    st[1] += b;
    st[2] += cc;
    st[3] += d;
    st[4] += e;
    st[5] += f;
    st[6] += g;
    st[7] += h;
}

void mb_zfs_sha512_256_cksum(mb_span_t data, mb_zfs_cksum_t *MB_NONNULL out) {
    uint64_t st[8] = {
        0x22312194fc2bf72cULL, 0x9f555fa3c84c64c2ULL, 0x2393b86b6f53b151ULL, 0x963877195940eabdULL,
        0x96283ee2a88effe3ULL, 0xbe5e1e2553863992ULL, 0x2b0199fc2c85b8aaULL, 0x0eb72ddc81c52ca2ULL,
    };
    uint8_t buf[128];
    size_t pos = 0U;
    if (data.ptr != nullptr) {
        while (pos + 128U <= data.len) {
            sha512_block(st, data.ptr + pos);
            pos += 128U;
        }
    }
    size_t rem = (data.ptr != nullptr) ? (data.len - pos) : 0U;
    memset(buf, 0, sizeof(buf));
    if (rem > 0U && data.ptr != nullptr) {
        memcpy(buf, data.ptr + pos, rem);
    }
    buf[rem++] = 0x80U;
    if (rem > 112U) {
        sha512_block(st, buf);
        memset(buf, 0, sizeof(buf));
    }
    uint64_t bit_lo = (uint64_t)data.len << 3;
    uint64_t bit_hi = (uint64_t)data.len >> 61;
    wr64be(buf + 112U, bit_hi);
    wr64be(buf + 120U, bit_lo);
    sha512_block(st, buf);

    out->word[0] = st[0];
    out->word[1] = st[1];
    out->word[2] = st[2];
    out->word[3] = st[3];
}

/* ---------------- BLAKE3 (Keyed & Unkeyed, Arbitrary Length) ---------------- */

static const uint32_t k_b3_iv[8] = {
    0x6A09E667U, 0xBB67AE85U, 0x3C6EF372U, 0xA54FF53AU,
    0x510E527FU, 0x9B05688CU, 0x1F83D9ABU, 0x5BE0CD19U,
};

static const uint8_t k_b3_perm[16] = {
    2U, 6U, 3U, 10U, 7U, 0U, 4U, 13U, 1U, 11U, 12U, 5U, 9U, 14U, 15U, 8U,
};

constexpr uint32_t B3_CHUNK_START = 1U << 0;
constexpr uint32_t B3_CHUNK_END = 1U << 1;
constexpr uint32_t B3_PARENT = 1U << 2;
constexpr uint32_t B3_ROOT = 1U << 3;
constexpr uint32_t B3_KEYED_HASH = 1U << 4;

static void b3_g(uint32_t v[MB_NONNULL static 16], size_t a, size_t b, size_t c, size_t d,
                 uint32_t mx, uint32_t my) {
    v[a] = v[a] + v[b] + mx;
    v[d] = rotr32(v[d] ^ v[a], 16U);
    v[c] = v[c] + v[d];
    v[b] = rotr32(v[b] ^ v[c], 12U);
    v[a] = v[a] + v[b] + my;
    v[d] = rotr32(v[d] ^ v[a], 8U);
    v[c] = v[c] + v[d];
    v[b] = rotr32(v[b] ^ v[c], 7U);
}

static void b3_compress(const uint32_t cv[MB_NONNULL static 8],
                        const uint32_t m_in[MB_NONNULL static 16], uint64_t counter,
                        uint32_t block_len, uint32_t flags, uint32_t out[MB_NONNULL static 8]) {
    uint32_t m[16];
    memcpy(m, m_in, sizeof(m));
    uint32_t v[16] = {
        cv[0], cv[1], cv[2], cv[3], cv[4], cv[5], cv[6], cv[7],
        k_b3_iv[0], k_b3_iv[1], k_b3_iv[2], k_b3_iv[3],
        (uint32_t)(counter & 0xffffffffULL), (uint32_t)(counter >> 32), block_len, flags,
    };

    for (uint32_t r = 0U; r < 7U; r++) {
        b3_g(v, 0U, 4U, 8U, 12U, m[0], m[1]);
        b3_g(v, 1U, 5U, 9U, 13U, m[2], m[3]);
        b3_g(v, 2U, 6U, 10U, 14U, m[4], m[5]);
        b3_g(v, 3U, 7U, 11U, 15U, m[6], m[7]);
        b3_g(v, 0U, 5U, 10U, 15U, m[8], m[9]);
        b3_g(v, 1U, 6U, 11U, 12U, m[10], m[11]);
        b3_g(v, 2U, 7U, 8U, 13U, m[12], m[13]);
        b3_g(v, 3U, 4U, 9U, 14U, m[14], m[15]);
        if (r < 6U) {
            uint32_t perm[16];
            for (size_t i = 0U; i < 16U; i++) {
                perm[i] = m[k_b3_perm[i]];
            }
            memcpy(m, perm, sizeof(m));
        }
    }
    for (size_t i = 0U; i < 8U; i++) {
        out[i] = v[i] ^ v[i + 8U];
    }
}

static void b3_hash_chunk(const uint32_t key[MB_NONNULL static 8], uint32_t base_flags,
                          uint64_t chunk_idx, const uint8_t *MB_NULLABLE ptr, size_t len,
                          bool is_root, uint32_t out_cv[MB_NONNULL static 8]) {
    uint32_t cv[8];
    memcpy(cv, key, sizeof(cv));
    size_t pos = 0U;
    uint32_t blk_idx = 0U;
    do {
        size_t take = (len > pos) ? (len - pos) : 0U;
        if (take > 64U) {
            take = 64U;
        }
        uint8_t bbuf[64];
        memset(bbuf, 0, sizeof(bbuf));
        if (take > 0U && ptr != nullptr) {
            memcpy(bbuf, ptr + pos, take);
        }
        uint32_t m[16];
        for (size_t i = 0U; i < 16U; i++) {
            m[i] = rd32le(bbuf + i * 4U);
        }
        bool is_last = (pos + take >= len);
        uint32_t flags = base_flags;
        if (blk_idx == 0U) {
            flags |= B3_CHUNK_START;
        }
        if (is_last) {
            flags |= B3_CHUNK_END;
            if (is_root) {
                flags |= B3_ROOT;
            }
        }
        uint32_t next_cv[8];
        b3_compress(cv, m, chunk_idx, (uint32_t)take, flags, next_cv);
        memcpy(cv, next_cv, sizeof(cv));
        pos += take;
        blk_idx++;
    } while (pos < len);
    memcpy(out_cv, cv, sizeof(cv));
}

void mb_zfs_blake3_cksum(mb_span_t data, const uint8_t *MB_NULLABLE salt32,
                         mb_zfs_cksum_t *MB_NONNULL out) {
    uint32_t key[8];
    uint32_t base_flags = 0U;
    if (salt32 != nullptr) {
        for (size_t i = 0U; i < 8U; i++) {
            key[i] = rd32le(salt32 + i * 4U);
        }
        base_flags = B3_KEYED_HASH;
    } else {
        memcpy(key, k_b3_iv, sizeof(key));
    }

    uint32_t cv_stack[32][8];
    size_t stack_len = 0U;

    if (data.len <= 1024U) {
        uint32_t root[8];
        b3_hash_chunk(key, base_flags, 0ULL, data.ptr, data.len, true, root);
        uint8_t digest[32];
        for (size_t i = 0U; i < 8U; i++) {
            wr32le(digest + i * 4U, root[i]);
        }
        out->word[0] = rd64le(digest + 0U);
        out->word[1] = rd64le(digest + 8U);
        out->word[2] = rd64le(digest + 16U);
        out->word[3] = rd64le(digest + 24U);
        return;
    }

    uint64_t chunk_idx = 0ULL;
    size_t pos = 0U;
    while (pos < data.len) {
        size_t take = data.len - pos;
        if (take > 1024U) {
            take = 1024U;
        }
        uint32_t cv[8];
        b3_hash_chunk(key, base_flags, chunk_idx, data.ptr + pos, take, false, cv);
        chunk_idx++;
        pos += take;

        uint64_t total_chunks = chunk_idx;
        if (pos < data.len) {
            while ((total_chunks & 1ULL) == 0ULL && stack_len > 0U) {
                uint32_t m[16];
                memcpy(m, cv_stack[stack_len - 1U], 32U);
                memcpy(m + 8U, cv, 32U);
                stack_len--;
                uint32_t parent[8];
                b3_compress(key, m, 0ULL, 64U, base_flags | B3_PARENT, parent);
                memcpy(cv, parent, 32U);
                total_chunks >>= 1;
            }
        }
        if (stack_len < 32U) {
            memcpy(cv_stack[stack_len++], cv, 32U);
        }
    }

    uint32_t cur[8];
    memcpy(cur, cv_stack[stack_len - 1U], 32U);
    stack_len--;
    while (stack_len > 0U) {
        uint32_t m[16];
        memcpy(m, cv_stack[stack_len - 1U], 32U);
        memcpy(m + 8U, cur, 32U);
        stack_len--;
        uint32_t flags = base_flags | B3_PARENT | (stack_len == 0U ? B3_ROOT : 0U);
        uint32_t parent[8];
        b3_compress(key, m, 0ULL, 64U, flags, parent);
        memcpy(cur, parent, 32U);
    }

    uint8_t digest[32];
    for (size_t i = 0U; i < 8U; i++) {
        wr32le(digest + i * 4U, cur[i]);
    }
    out->word[0] = rd64le(digest + 0U);
    out->word[1] = rd64le(digest + 8U);
    out->word[2] = rd64le(digest + 16U);
    out->word[3] = rd64le(digest + 24U);
}

/* ---------------- Embedded zio_eck_t & Block Pointer Verification ---------------- */

bool mb_zfs_verify_eck_label(mb_span_t block, uint64_t phys_offset) {
    if (block.ptr == nullptr || block.len < MB_ZFS_ZIO_ECK_SIZE) {
        return false;
    }
    size_t eck_off = block.len - MB_ZFS_ZIO_ECK_SIZE;
    uint64_t magic = rd64le(block.ptr + eck_off);
    bool swapped = false;
    if (magic == bswap64(MB_ZFS_ZEC_MAGIC)) {
        swapped = true;
    } else if (magic != MB_ZFS_ZEC_MAGIC) {
        return false;
    }

    mb_zfs_cksum_t expected = {};
    for (size_t i = 0U; i < 4U; i++) {
        uint64_t w = rd64le(block.ptr + eck_off + 8U + i * 8U);
        expected.word[i] = swapped ? bswap64(w) : w;
    }

    /* Hash block[0 .. block.len - 32] followed by 32-byte verifier {phys_offset, 0, 0, 0}. */
    uint8_t verifier[32];
    memset(verifier, 0, sizeof(verifier));
    if (swapped) {
        wr64be(verifier, phys_offset);
    } else {
        wr64le(verifier, phys_offset);
    }

    sha256_ctx_t ctx = {};
    sha256_init(&ctx);
    sha256_update(&ctx, block.ptr, eck_off + 8U);
    sha256_update(&ctx, verifier, 32U);
    uint8_t digest[32];
    sha256_final(&ctx, digest);

    mb_zfs_cksum_t actual = {};
    actual.word[0] = rd64be(digest + 0U);
    actual.word[1] = rd64be(digest + 8U);
    actual.word[2] = rd64be(digest + 16U);
    actual.word[3] = rd64be(digest + 24U);

    return actual.word[0] == expected.word[0] && actual.word[1] == expected.word[1] &&
           actual.word[2] == expected.word[2] && actual.word[3] == expected.word[3];
}

bool mb_zfs_verify_bp_cksum(const mb_zfs_blkptr_t *MB_NONNULL bp, mb_span_t phys_data,
                            const uint8_t *MB_NULLABLE salt32) {
    if (bp->embedded || bp->is_hole) {
        return true;
    }
    if (phys_data.ptr == nullptr || phys_data.len < bp->psize) {
        return false;
    }
    mb_span_t slice = { .ptr = phys_data.ptr, .len = bp->psize };
    bool bswap = !bp->byteorder_le;
    mb_zfs_cksum_t actual = {};

    switch ((enum mb_zfs_cksum_alg)bp->cksum_alg) {
    case MB_ZFS_CKSUM_OFF:
    case MB_ZFS_CKSUM_NOPARITY:
        return true;
    case MB_ZFS_CKSUM_FLETCHER_2:
        mb_zfs_fletcher2(slice, bswap, &actual);
        break;
    case MB_ZFS_CKSUM_FLETCHER_4:
        mb_zfs_fletcher4(slice, bswap, &actual);
        break;
    case MB_ZFS_CKSUM_SHA256:
        mb_zfs_sha256_cksum(slice, &actual);
        break;
    case MB_ZFS_CKSUM_ZILOG2:
        return mb_zfs_zil_chain_verify(slice, &bp->cksum, nullptr, nullptr);
    case MB_ZFS_CKSUM_SHA512:
        mb_zfs_sha512_256_cksum(slice, &actual);
        break;
    case MB_ZFS_CKSUM_BLAKE3:
        mb_zfs_blake3_cksum(slice, salt32, &actual);
        break;
    case MB_ZFS_CKSUM_LABEL:
    case MB_ZFS_CKSUM_GANG_HEADER:
        return mb_zfs_verify_eck_label(slice, bp->dva[0].offset);
    case MB_ZFS_CKSUM_INHERIT:
    case MB_ZFS_CKSUM_ON:
    case MB_ZFS_CKSUM_SKEIN:
    case MB_ZFS_CKSUM_EDONR:
    default:
        return false;
    }

    return actual.word[0] == bp->cksum.word[0] && actual.word[1] == bp->cksum.word[1] &&
           actual.word[2] == bp->cksum.word[2] && actual.word[3] == bp->cksum.word[3];
}

/* ---------------- Decompression (LZ4, LZJB, ZLE, ZSTD) ---------------- */

mb_errno_t mb_zfs_decompress_lz4(mb_span_t src, mb_mut_span_t dst) {
    if (src.ptr == nullptr || dst.ptr == nullptr || src.len < 4U) {
        return MB_EINVAL;
    }
    uint32_t csize = rd32be(src.ptr);
    if (csize == 0U || (size_t)csize > src.len - 4U) {
        return MB_EINVAL;
    }
    const uint8_t *ip = src.ptr + 4U;
    size_t in_len = (size_t)csize;
    size_t ipos = 0U;
    size_t opos = 0U;

    while (ipos < in_len) {
        uint8_t token = ip[ipos++];
        size_t lit_len = (size_t)(token >> 4);
        if (lit_len == 15U) {
            uint8_t b = 255U;
            while (b == 255U) {
                if (ipos >= in_len) {
                    return MB_EINVAL;
                }
                b = ip[ipos++];
                lit_len += b;
                if (lit_len > dst.len) {
                    return MB_EINVAL;
                }
            }
        }
        if (lit_len > in_len - ipos || lit_len > dst.len - opos) {
            return MB_EINVAL;
        }
        if (lit_len > 0U) {
            memcpy(dst.ptr + opos, ip + ipos, lit_len);
            ipos += lit_len;
            opos += lit_len;
        }
        if (ipos == in_len) {
            break;
        }
        if (in_len - ipos < 2U) {
            return MB_EINVAL;
        }
        size_t offset = (size_t)rd16le(ip + ipos);
        ipos += 2U;
        if (offset == 0U || offset > opos) {
            return MB_EINVAL;
        }
        size_t match_len = (size_t)(token & 0xfU) + 4U;
        if ((token & 0xfU) == 15U) {
            uint8_t b = 255U;
            while (b == 255U) {
                if (ipos >= in_len) {
                    return MB_EINVAL;
                }
                b = ip[ipos++];
                match_len += b;
                if (match_len > dst.len) {
                    return MB_EINVAL;
                }
            }
        }
        if (match_len > dst.len - opos) {
            return MB_EINVAL;
        }
        for (size_t m = 0U; m < match_len; m++) {
            dst.ptr[opos] = dst.ptr[opos - offset];
            opos++;
        }
    }

    if (opos < dst.len) {
        memset(dst.ptr + opos, 0, dst.len - opos);
    }
    return MB_OK;
}

mb_errno_t mb_zfs_decompress_lzjb(mb_span_t src, mb_mut_span_t dst) {
    if (src.ptr == nullptr || dst.ptr == nullptr) {
        return MB_EINVAL;
    }
    size_t ipos = 0U;
    size_t opos = 0U;
    uint8_t copymap = 0U;
    uint32_t copymask = 1U << 7;

    while (opos < dst.len) {
        if ((copymask <<= 1) == (1U << 8)) {
            if (ipos >= src.len) {
                return MB_EINVAL;
            }
            copymask = 1U;
            copymap = src.ptr[ipos++];
        }
        if ((copymap & copymask) != 0U) {
            if (src.len - ipos < 2U) {
                return MB_EINVAL;
            }
            uint8_t b0 = src.ptr[ipos++];
            uint8_t b1 = src.ptr[ipos++];
            size_t mlen = (size_t)(b0 >> 2) + 3U;
            size_t offset = (((size_t)(b0 & 3U)) << 8) | (size_t)b1;
            if (offset == 0U || offset > opos) {
                return MB_EINVAL;
            }
            for (size_t k = 0U; k < mlen && opos < dst.len; k++) {
                dst.ptr[opos] = dst.ptr[opos - offset];
                opos++;
            }
        } else {
            if (ipos >= src.len) {
                return MB_EINVAL;
            }
            dst.ptr[opos++] = src.ptr[ipos++];
        }
    }
    return MB_OK;
}

mb_errno_t mb_zfs_decompress_zle(mb_span_t src, mb_mut_span_t dst) {
    if (src.ptr == nullptr || dst.ptr == nullptr) {
        return MB_EINVAL;
    }
    size_t ipos = 0U;
    size_t opos = 0U;
    while (ipos < src.len && opos < dst.len) {
        uint8_t code = src.ptr[ipos++];
        size_t len = (size_t)(code & 0x3fU) + 1U;
        if ((code & 0x40U) != 0U) {
            /* Zero run (note: bit 7 set means 64-unit multiplier? Standard ZLE uses 64-byte max). */
            if (len > dst.len - opos) {
                len = dst.len - opos;
            }
            memset(dst.ptr + opos, 0, len);
            opos += len;
        } else {
            if (len > src.len - ipos || len > dst.len - opos) {
                return MB_EINVAL;
            }
            memcpy(dst.ptr + opos, src.ptr + ipos, len);
            ipos += len;
            opos += len;
        }
    }
    if (opos < dst.len) {
        memset(dst.ptr + opos, 0, dst.len - opos);
    }
    return MB_OK;
}

mb_errno_t mb_zfs_decompress_block(uint8_t comp_alg, mb_span_t src, mb_mut_span_t dst,
                                   mb_zfs_zstd_ws_t *MB_NULLABLE zstd_ws) {
    if (dst.ptr == nullptr) {
        return MB_EINVAL;
    }
    switch ((enum mb_zfs_comp_alg)comp_alg) {
    case MB_ZFS_COMP_OFF:
    case MB_ZFS_COMP_INHERIT:
    case MB_ZFS_COMP_ON:
        if (src.ptr == nullptr || src.len < dst.len) {
            return MB_EINVAL;
        }
        memcpy(dst.ptr, src.ptr, dst.len);
        return MB_OK;
    case MB_ZFS_COMP_EMPTY:
        memset(dst.ptr, 0, dst.len);
        return MB_OK;
    case MB_ZFS_COMP_LZ4:
        return mb_zfs_decompress_lz4(src, dst);
    case MB_ZFS_COMP_LZJB:
        return mb_zfs_decompress_lzjb(src, dst);
    case MB_ZFS_COMP_ZLE:
        return mb_zfs_decompress_zle(src, dst);
    case MB_ZFS_COMP_ZSTD:
        if (zstd_ws == nullptr) {
            return MB_ENOTSUP;
        }
        return mb_zfs_decompress_zstd(src, dst, zstd_ws);
    case MB_ZFS_COMP_GZIP_1:
    case MB_ZFS_COMP_GZIP_9:
    default:
        return MB_ENOTSUP;
    }
}

/* ---------------- Block Pointer & Uberblock Parsers ---------------- */

mb_errno_t mb_zfs_parse_blkptr(mb_span_t raw128, mb_zfs_blkptr_t *MB_NONNULL out) {
    memset(out, 0, sizeof(*out));
    if (raw128.ptr == nullptr || raw128.len < MB_ZFS_BLKPTR_SIZE) {
        return MB_EINVAL;
    }
    memcpy(out->raw, raw128.ptr, MB_ZFS_BLKPTR_SIZE);

    uint64_t prop = rd64le(raw128.ptr + 48U);
    out->prop = prop;
    out->phys_birth = rd64le(raw128.ptr + 72U);
    out->birth = rd64le(raw128.ptr + 80U);
    out->fill = rd64le(raw128.ptr + 88U);
    out->cksum.word[0] = rd64le(raw128.ptr + 96U);
    out->cksum.word[1] = rd64le(raw128.ptr + 104U);
    out->cksum.word[2] = rd64le(raw128.ptr + 112U);
    out->cksum.word[3] = rd64le(raw128.ptr + 120U);

    out->comp = (uint8_t)((prop >> 32) & 0x7fULL);
    out->embedded = ((prop >> 39) & 1ULL) != 0ULL;
    out->obj_type = (uint8_t)((prop >> 48) & 0xffULL);
    out->level = (uint8_t)((prop >> 56) & 0x1fULL);
    out->encrypted = ((prop >> 61) & 1ULL) != 0ULL;
    out->dedup = ((prop >> 62) & 1ULL) != 0ULL;
    out->byteorder_le = ((prop >> 63) & 1ULL) != 0ULL;

    if (out->embedded) {
        out->lsize = (uint32_t)((prop & 0x01ffffffULL) + 1ULL);
        out->psize = (uint32_t)(((prop >> 25) & 0x7fULL) + 1ULL);
        out->etype = (uint8_t)((prop >> 40) & 0xffULL);
        out->is_hole = false;
        return MB_OK;
    }

    out->lsize = (uint32_t)(((prop & 0xffffULL) + 1ULL) << 9);
    out->psize = (uint32_t)((((prop >> 16) & 0xffffULL) + 1ULL) << 9);
    out->cksum_alg = (uint8_t)((prop >> 40) & 0xffULL);

    bool any_dva = false;
    for (size_t i = 0U; i < 3U; i++) {
        uint64_t w0 = rd64le(raw128.ptr + i * 16U);
        uint64_t w1 = rd64le(raw128.ptr + i * 16U + 8U);
        if (w0 != 0ULL || w1 != 0ULL) {
            out->dva[i].valid = true;
            out->dva[i].asize = (uint32_t)((w0 & 0xffffffULL) << 9);
            out->dva[i].vdev = (uint32_t)(w0 >> 32);
            out->dva[i].gang = ((w1 >> 63) & 1ULL) != 0ULL;
            out->dva[i].offset = (w1 & ((1ULL << 63) - 1ULL)) << 9;
            any_dva = true;
        }
    }
    out->is_hole = !any_dva;
    return MB_OK;
}

mb_errno_t mb_zfs_decode_embedded_bp(const mb_zfs_blkptr_t *MB_NONNULL bp,
                                     uint8_t out_buf[MB_NONNULL static 112],
                                     size_t *MB_NONNULL out_len) {
    if (!bp->embedded || bp->etype != 0U || bp->psize > MB_ZFS_BPE_PAYLOAD_SIZE) {
        return MB_EINVAL;
    }
    /*
     * Embedded payload occupies 112 bytes inside blkptr_t skipping:
     *   bytes 48..55 (blk_prop) and bytes 80..87 (blk_birth).
     */
    size_t dst = 0U;
    size_t need = bp->psize;
    for (size_t i = 0U; i < MB_ZFS_BLKPTR_SIZE && dst < need; i++) {
        if ((i >= 48U && i < 56U) || (i >= 80U && i < 88U)) {
            continue;
        }
        out_buf[dst++] = bp->raw[i];
    }
    *out_len = dst;
    return MB_OK;
}

mb_errno_t mb_zfs_parse_uberblock(mb_span_t raw, mb_zfs_uberblock_t *MB_NONNULL out) {
    memset(out, 0, sizeof(*out));
    if (raw.ptr == nullptr || raw.len < 208U) {
        return MB_EINVAL;
    }
    uint64_t magic = rd64le(raw.ptr);
    bool swap = false;
    if (magic == bswap64(MB_ZFS_UBERBLOCK_MAGIC)) {
        swap = true;
        magic = MB_ZFS_UBERBLOCK_MAGIC;
    }
    if (magic != MB_ZFS_UBERBLOCK_MAGIC) {
        return MB_ENOENT;
    }

    uint64_t version = swap ? rd64be(raw.ptr + 8U) : rd64le(raw.ptr + 8U);
    if (version == 0ULL || (version > 28ULL && version != MB_ZFS_SPA_VERSION_5000)) {
        return MB_ENOTSUP;
    }

    out->magic = magic;
    out->version = version;
    out->txg = swap ? rd64be(raw.ptr + 16U) : rd64le(raw.ptr + 16U);
    out->guid_sum = swap ? rd64be(raw.ptr + 24U) : rd64le(raw.ptr + 24U);
    out->timestamp = swap ? rd64be(raw.ptr + 32U) : rd64le(raw.ptr + 32U);

    uint8_t bp_bytes[MB_ZFS_BLKPTR_SIZE];
    if (swap) {
        for (size_t i = 0U; i < 16U; i++) {
            wr64le(bp_bytes + i * 8U, rd64be(raw.ptr + 40U + i * 8U));
        }
    } else {
        memcpy(bp_bytes, raw.ptr + 40U, MB_ZFS_BLKPTR_SIZE);
    }
    mb_errno_t err =
        mb_zfs_parse_blkptr((mb_span_t){ .ptr = bp_bytes, .len = sizeof(bp_bytes) }, &out->rootbp);
    if (mb_is_err(err)) {
        return err;
    }

    out->software_version = swap ? rd64be(raw.ptr + 168U) : rd64le(raw.ptr + 168U);
    if (raw.len >= 208U) {
        out->checkpoint_txg = swap ? rd64be(raw.ptr + 200U) : rd64le(raw.ptr + 200U);
    }
    return MB_OK;
}

int mb_zfs_uberblock_cmp(const mb_zfs_uberblock_t *MB_NONNULL a,
                         const mb_zfs_uberblock_t *MB_NONNULL b) {
    if (a->txg != b->txg) {
        return (a->txg > b->txg) ? 1 : -1;
    }
    if (a->timestamp != b->timestamp) {
        return (a->timestamp > b->timestamp) ? 1 : -1;
    }
    return 0;
}

/* ---------------- Feature Flags & Vdev Label Parser ---------------- */

static const char *const k_features_for_read[] = {
    "com.datto:bookmark_v2",
    "com.delphix:bookmark_written",
    "com.delphix:device_removal",
    "com.delphix:embedded_data",
    "com.delphix:extensible_dataset",
    "com.delphix:head_errlog",
    "com.delphix:hole_birth",
    "com.joyent:multi_vdev_crash_dump",
    "com.klarasystems:dynamic_gang_header",
    "com.klarasystems:vdev_zaps_v2",
    "org.freebsd:zstd_compress",
    "org.illumos:lz4_compress",
    "org.illumos:sha512",
    "org.open-zfs:large_blocks",
    "org.openzfs:blake3",
    "org.zfsonlinux:large_dnode",
};

bool mb_zfs_feature_read_supported(const char *MB_NONNULL name, size_t len) {
    while (len > 0U && name[len - 1U] == '\0') {
        len--;
    }
    if (len == 0U) {
        return true;
    }
    for (size_t i = 0U; i < sizeof(k_features_for_read) / sizeof(k_features_for_read[0]); i++) {
        size_t flen = strlen(k_features_for_read[i]);
        if (flen == len && memcmp(name, k_features_for_read[i], len) == 0) {
            return true;
        }
    }
    return false;
}

mb_errno_t mb_zfs_check_label_features(const mb_nvl_view_t *MB_NONNULL label_nvl) {
    mb_nvl_view_t feats = {};
    mb_errno_t err = mb_nvl_get_nvlist(label_nvl, "features_for_read", &feats);
    if (err.code == MB_ENOENT.code) {
        return MB_OK;
    }
    if (mb_is_err(err)) {
        return err;
    }
    size_t cursor = 8U;
    mb_nvpair_view_t pair = {};
    while (mb_nvl_next(&feats, &cursor, &pair)) {
        if (!mb_zfs_feature_read_supported(pair.name, pair.name_len)) {
            return MB_ENOTSUP;
        }
    }
    return MB_OK;
}

mb_errno_t mb_zfs_parse_label_nvlist(mb_span_t vdev_phys, mb_zfs_label_info_t *MB_NONNULL out) {
    memset(out, 0, sizeof(*out));
    if (vdev_phys.ptr == nullptr || vdev_phys.len < 64U) {
        return MB_EINVAL;
    }
    size_t nvl_len = vdev_phys.len;
    if (nvl_len >= MB_ZFS_VDEV_PHYS_SIZE) {
        nvl_len = MB_ZFS_VDEV_PHYS_SIZE - MB_ZFS_ZIO_ECK_SIZE;
    }
    mb_nvl_view_t root = {};
    mb_errno_t err = mb_nvl_open((mb_span_t){ .ptr = vdev_phys.ptr, .len = nvl_len }, &root);
    if (mb_is_err(err)) {
        return err;
    }

    if (mb_is_err(mb_nvl_get_u64(&root, "version", &out->version)) ||
        mb_is_err(mb_nvl_get_u64(&root, "state", &out->state)) ||
        mb_is_err(mb_nvl_get_u64(&root, "txg", &out->txg)) ||
        mb_is_err(mb_nvl_get_u64(&root, "pool_guid", &out->pool_guid)) ||
        mb_is_err(mb_nvl_get_u64(&root, "top_guid", &out->top_guid)) ||
        mb_is_err(mb_nvl_get_u64(&root, "guid", &out->guid)) ||
        mb_is_err(mb_nvl_copy_string(&root, "name", out->pool_name, sizeof(out->pool_name)))) {
        return MB_EINVAL;
    }

    if (out->version == 0ULL || (out->version > 28ULL && out->version != MB_ZFS_SPA_VERSION_5000)) {
        return MB_ENOTSUP;
    }
    if (out->state == MB_ZFS_POOL_STATE_DESTROYED) {
        return MB_ENOENT;
    }
    err = mb_zfs_check_label_features(&root);
    if (mb_is_err(err)) {
        return err;
    }

    mb_nvl_view_t vtree = {};
    if (mb_is_ok(mb_nvl_get_nvlist(&root, "vdev_tree", &vtree))) {
        (void)mb_nvl_get_u64(&vtree, "id", &out->top_id);
        (void)mb_nvl_get_u64(&vtree, "ashift", &out->ashift);
        (void)mb_nvl_get_u64(&vtree, "asize", &out->asize);
        (void)mb_nvl_get_u64(&vtree, "DTL", &out->dtl_obj);
        (void)mb_nvl_get_u64(&vtree, "com.delphix:vdev_zap_top", &out->vdev_zap_top);
        (void)mb_nvl_get_u64(&vtree, "com.delphix:vdev_zap_leaf", &out->vdev_zap_leaf);
        const char *vtype = nullptr;
        size_t vtype_len = 0U;
        if (mb_is_ok(mb_nvl_get_string(&vtree, "type", &vtype, &vtype_len)) && vtype != nullptr) {
            if ((vtype_len == 4U && memcmp(vtype, "disk", 4U) == 0) ||
                (vtype_len == 4U && memcmp(vtype, "file", 4U) == 0)) {
                out->top_kind = 1U;
            } else if (vtype_len == 6U && memcmp(vtype, "mirror", 6U) == 0) {
                out->top_kind = 2U;
                mb_nvpair_view_t kids = {};
                if (mb_is_ok(mb_nvl_find(&vtree, "children", &kids)) &&
                    kids.type == MB_NVL_NVLIST_ARRAY) {
                    uint32_t lim = kids.nelem;
                    if (lim > MB_ZFS_MAX_VDEV_CHILDREN) {
                        lim = MB_ZFS_MAX_VDEV_CHILDREN;
                    }
                    for (uint32_t i = 0U; i < lim; i++) {
                        mb_nvl_view_t kv = {};
                        uint64_t kg = 0ULL;
                        if (mb_is_ok(mb_nvl_array_elem(&kids, i, &kv)) &&
                            mb_is_ok(mb_nvl_get_u64(&kv, "guid", &kg))) {
                            out->child_guids[out->n_children++] = kg;
                        }
                    }
                }
            } else {
                out->top_kind = 3U;
            }
        }
    }
    return MB_OK;
}

/* ---------------- Dnode, Objset & DSL Parsers ---------------- */

mb_errno_t mb_zfs_parse_dnode(mb_span_t raw512, mb_zfs_dnode_t *MB_NONNULL out) {
    memset(out, 0, sizeof(*out));
    if (raw512.ptr == nullptr || raw512.len < MB_ZFS_DNODE_SIZE) {
        return MB_EINVAL;
    }
    out->type = raw512.ptr[0];
    out->indblkshift = raw512.ptr[1];
    out->nlevels = raw512.ptr[2];
    out->nblkptr = raw512.ptr[3];
    out->bonustype = raw512.ptr[4];
    out->checksum = raw512.ptr[5];
    out->compress = raw512.ptr[6];
    out->flags = raw512.ptr[7];
    out->datablkszsec = rd16le(raw512.ptr + 8U);
    out->bonuslen = rd16le(raw512.ptr + 10U);
    out->extra_slots = raw512.ptr[12];
    out->maxblkid = rd64le(raw512.ptr + 16U);
    out->used = rd64le(raw512.ptr + 24U);

    if (out->nblkptr > 3U) {
        return MB_EINVAL;
    }
    for (uint8_t i = 0U; i < out->nblkptr; i++) {
        mb_span_t bps = { .ptr = raw512.ptr + 64U + (size_t)i * MB_ZFS_BLKPTR_SIZE,
                          .len = MB_ZFS_BLKPTR_SIZE };
        mb_errno_t err = mb_zfs_parse_blkptr(bps, &out->blkptr[i]);
        if (mb_is_err(err)) {
            return err;
        }
    }

    size_t bonus_off = 64U + (size_t)out->nblkptr * MB_ZFS_BLKPTR_SIZE;
    size_t total_dn_sz = MB_ZFS_DNODE_SIZE;
    if ((out->flags & MB_ZFS_DNODE_FLAG_SPILL_BLKPTR) != 0U) {
        out->has_spill = true;
        mb_span_t sbp = { .ptr = raw512.ptr + total_dn_sz - MB_ZFS_BLKPTR_SIZE,
                          .len = MB_ZFS_BLKPTR_SIZE };
        if (mb_is_err(mb_zfs_parse_blkptr(sbp, &out->spill_bp))) {
            return MB_EINVAL;
        }
        total_dn_sz -= MB_ZFS_BLKPTR_SIZE;
    }

    if (bonus_off <= total_dn_sz && out->bonuslen > 0U) {
        size_t max_bonus = total_dn_sz - bonus_off;
        size_t copy_len = out->bonuslen;
        if (copy_len > max_bonus) {
            copy_len = max_bonus;
        }
        if (copy_len > sizeof(out->bonus)) {
            copy_len = sizeof(out->bonus);
        }
        memcpy(out->bonus, raw512.ptr + bonus_off, copy_len);
    }
    return MB_OK;
}

mb_errno_t mb_zfs_parse_objset(mb_span_t raw, mb_zfs_objset_t *MB_NONNULL out) {
    memset(out, 0, sizeof(*out));
    if (raw.ptr == nullptr || raw.len < MB_ZFS_OBJSET_MIN_SIZE) {
        return MB_EINVAL;
    }
    mb_errno_t err = mb_zfs_parse_dnode((mb_span_t){ .ptr = raw.ptr, .len = MB_ZFS_DNODE_SIZE },
                                        &out->meta_dnode);
    if (mb_is_err(err)) {
        return err;
    }
    /* os_meta_dnode (512B) + os_zil_header (192B) -> os_type at 0x2c0, os_flags at 0x2c8. */
    out->os_type = rd64le(raw.ptr + 704U);
    out->os_flags = rd64le(raw.ptr + 712U);
    return MB_OK;
}

mb_errno_t mb_zfs_parse_dsl_dir(mb_span_t bonus, mb_zfs_dsl_dir_t *MB_NONNULL out) {
    memset(out, 0, sizeof(*out));
    if (bonus.ptr == nullptr || bonus.len < 96U) {
        return MB_EINVAL;
    }
    out->creation_time = rd64le(bonus.ptr + 0U);
    out->head_dataset_obj = rd64le(bonus.ptr + 8U);
    out->parent_obj = rd64le(bonus.ptr + 16U);
    out->origin_obj = rd64le(bonus.ptr + 24U);
    out->child_dir_zapobj = rd64le(bonus.ptr + 32U);
    out->used_bytes = rd64le(bonus.ptr + 40U);
    out->compressed_bytes = rd64le(bonus.ptr + 48U);
    out->uncompressed_bytes = rd64le(bonus.ptr + 56U);
    out->quota = rd64le(bonus.ptr + 64U);
    out->reserved = rd64le(bonus.ptr + 72U);
    out->props_zapobj = rd64le(bonus.ptr + 80U);
    return MB_OK;
}

mb_errno_t mb_zfs_parse_dsl_dataset(mb_span_t bonus, mb_zfs_dsl_dataset_t *MB_NONNULL out) {
    memset(out, 0, sizeof(*out));
    if (bonus.ptr == nullptr || bonus.len < 256U) {
        return MB_EINVAL;
    }
    out->dir_obj = rd64le(bonus.ptr + 0U);
    out->prev_snap_obj = rd64le(bonus.ptr + 8U);
    out->prev_snap_txg = rd64le(bonus.ptr + 16U);
    out->next_snap_obj = rd64le(bonus.ptr + 24U);
    out->snapnames_zapobj = rd64le(bonus.ptr + 32U);
    out->num_children = rd64le(bonus.ptr + 40U);
    out->creation_time = rd64le(bonus.ptr + 48U);
    out->creation_txg = rd64le(bonus.ptr + 56U);
    /* 64U = ds_deadlist_obj */
    out->referenced_bytes = rd64le(bonus.ptr + 72U);
    out->compressed_bytes = rd64le(bonus.ptr + 80U);
    out->uncompressed_bytes = rd64le(bonus.ptr + 88U);
    out->unique_bytes = rd64le(bonus.ptr + 96U);
    out->fsid_guid = rd64le(bonus.ptr + 104U);
    out->guid = rd64le(bonus.ptr + 112U);
    out->flags = rd64le(bonus.ptr + 120U);
    return mb_zfs_parse_blkptr((mb_span_t){ .ptr = bonus.ptr + 128U, .len = MB_ZFS_BLKPTR_SIZE },
                               &out->bp);
}

/* ---------------- ZAP (MicroZAP + FatZAP) ---------------- */

uint64_t mb_zfs_zap_hash(uint64_t salt, const char *MB_NONNULL name) {
    constexpr uint64_t ZFS_CRC64_POLY = 0xC96C5795D7870F42ULL;
    uint64_t crc = salt;
    for (const uint8_t *p = (const uint8_t *)name; *p != 0U; p++) {
        uint64_t idx = (crc ^ (uint64_t)(*p)) & 0xffULL;
        uint64_t c = idx;
        for (uint32_t b = 0U; b < 8U; b++) {
            c = ((c & 1ULL) != 0ULL) ? ((c >> 1) ^ ZFS_CRC64_POLY) : (c >> 1);
        }
        crc = (crc >> 8) ^ c;
    }
    return crc;
}

mb_errno_t mb_zfs_mzap_lookup(mb_span_t blk, const char *MB_NONNULL name,
                              uint64_t *MB_NONNULL out_val) {
    if (blk.ptr == nullptr || blk.len < 128U) {
        return MB_EINVAL;
    }
    if (rd64le(blk.ptr) != MB_ZFS_ZBT_MICRO) {
        return MB_EINVAL;
    }
    size_t nlen = strlen(name);
    if (nlen >= 50U) {
        return MB_ENOENT;
    }
    size_t nents = (blk.len / 64U) - 1U;
    for (size_t i = 0U; i < nents; i++) {
        const uint8_t *ent = blk.ptr + (i + 1U) * 64U;
        const char *ename = (const char *)(ent + 14U);
        if (ename[0] == '\0') {
            continue;
        }
        size_t elen = strnlen(ename, 50U);
        if (elen == nlen && memcmp(ename, name, nlen) == 0) {
            *out_val = rd64le(ent);
            return MB_OK;
        }
    }
    return MB_ENOENT;
}

mb_errno_t mb_zfs_mzap_iter(mb_span_t blk, uint64_t index, char *MB_NONNULL out_name,
                            size_t name_cap, uint64_t *MB_NONNULL out_val,
                            bool *MB_NONNULL out_eof) {
    *out_eof = true;
    if (blk.ptr == nullptr || blk.len < 128U || name_cap == 0U ||
        rd64le(blk.ptr) != MB_ZFS_ZBT_MICRO) {
        return MB_EINVAL;
    }
    size_t nents = (blk.len / 64U) - 1U;
    uint64_t seen = 0ULL;
    for (size_t i = 0U; i < nents; i++) {
        const uint8_t *ent = blk.ptr + (i + 1U) * 64U;
        const char *ename = (const char *)(ent + 14U);
        if (ename[0] == '\0') {
            continue;
        }
        if (seen == index) {
            size_t elen = strnlen(ename, 50U);
            if (elen >= name_cap) {
                elen = name_cap - 1U;
            }
            memcpy(out_name, ename, elen);
            out_name[elen] = '\0';
            *out_val = rd64le(ent);
            *out_eof = false;
            return MB_OK;
        }
        seen++;
    }
    return MB_OK;
}

mb_errno_t mb_zfs_fzap_parse_hdr(mb_span_t blk0, mb_zfs_fzap_hdr_t *MB_NONNULL out) {
    memset(out, 0, sizeof(*out));
    if (blk0.ptr == nullptr || blk0.len < 128U) {
        return MB_EINVAL;
    }
    out->block_type = rd64le(blk0.ptr + 0U);
    out->magic = rd64le(blk0.ptr + 8U);
    if (out->block_type != MB_ZFS_ZBT_HEADER || out->magic != MB_ZFS_ZAP_MAGIC) {
        return MB_EINVAL;
    }
    out->ptrtbl_blk = rd64le(blk0.ptr + 16U);
    out->ptrtbl_numblks = rd64le(blk0.ptr + 24U);
    out->ptrtbl_shift = rd64le(blk0.ptr + 32U);
    out->num_leafs = rd64le(blk0.ptr + 64U);
    out->num_entries = rd64le(blk0.ptr + 72U);
    out->salt = rd64le(blk0.ptr + 80U);
    out->normflags = rd64le(blk0.ptr + 88U);
    out->flags = rd64le(blk0.ptr + 96U);
    return MB_OK;
}

static bool fzap_leaf_geom(size_t leaf_len, uint32_t *MB_NONNULL out_bs,
                           uint32_t *MB_NONNULL out_hash_n, size_t *MB_NONNULL out_chunks_off,
                           uint32_t *MB_NONNULL out_nchunks) {
    if (leaf_len < 512U || leaf_len > 131072U || (leaf_len & (leaf_len - 1U)) != 0U) {
        return false;
    }
    uint32_t bs = 0U;
    size_t tmp = leaf_len;
    while (tmp > 1U) {
        tmp >>= 1;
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

static bool fzap_read_chunk_name(const uint8_t *MB_NONNULL chunks, uint32_t nchunks,
                                 uint16_t start_chunk, uint16_t name_numints, char *MB_NONNULL out,
                                 size_t out_cap) {
    if (name_numints == 0U || out_cap == 0U) {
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
            if (pos + 1U < out_cap) {
                out[pos] = (char)c[1U + i];
            }
            pos++;
        }
        rem -= take;
        cur = rd16le(c + 22U);
    }
    size_t term = (pos < out_cap) ? pos : (out_cap - 1U);
    out[term] = '\0';
    return true;
}

static bool fzap_read_chunk_value(const uint8_t *MB_NONNULL chunks, uint32_t nchunks,
                                  uint16_t start_chunk, uint8_t src_intlen, uint16_t src_numints,
                                  uint64_t dst_intlen, uint64_t dst_numints, void *MB_NONNULL dst,
                                  size_t *MB_NULLABLE out_count) {
    if (src_intlen == 0U || src_intlen > 8U || src_intlen > dst_intlen) {
        return false;
    }
    if (dst_intlen != 1U && dst_intlen != 2U && dst_intlen != 4U && dst_intlen != 8U) {
        return false;
    }
    size_t count = src_numints;
    if (count > dst_numints) {
        count = (size_t)dst_numints;
    }
    uint8_t *outp = (uint8_t *)dst;
    uint16_t cur = start_chunk;
    uint32_t steps = 0U;
    size_t done = 0U;
    uint64_t acc = 0ULL;
    uint8_t byte_i = 0U;

    while (done < count) {
        if (cur >= nchunks || steps++ > nchunks) {
            return false;
        }
        const uint8_t *c = chunks + (size_t)cur * 24U;
        if (c[0] != MB_ZFS_ZAP_CHUNK_ARRAY) {
            return false;
        }
        for (size_t i = 0U; i < 21U && done < count; i++) {
            acc = (acc << 8) | (uint64_t)c[1U + i];
            byte_i++;
            if (byte_i == src_intlen) {
                if (dst_intlen == 1U) {
                    outp[done] = (uint8_t)acc;
                } else if (dst_intlen == 2U) {
                    uint16_t v16 = (uint16_t)acc;
                    memcpy(outp + done * 2U, &v16, 2U);
                } else if (dst_intlen == 4U) {
                    uint32_t v32 = (uint32_t)acc;
                    memcpy(outp + done * 4U, &v32, 4U);
                } else {
                    memcpy(outp + done * 8U, &acc, 8U);
                }
                acc = 0ULL;
                byte_i = 0U;
                done++;
            }
        }
        cur = rd16le(c + 22U);
    }
    if (out_count != nullptr) {
        *out_count = done;
    }
    return true;
}

mb_errno_t mb_zfs_fzap_leaf_lookup(mb_span_t leaf_blk, uint64_t hash, const char *MB_NONNULL name,
                                   uint64_t int_size, uint64_t num_ints, void *MB_NONNULL out_val,
                                   size_t *MB_NULLABLE out_count) {
    if (leaf_blk.ptr == nullptr) {
        return MB_EINVAL;
    }
    uint32_t bs = 0U;
    uint32_t hash_n = 0U;
    size_t chunks_off = 0U;
    uint32_t nchunks = 0U;
    if (!fzap_leaf_geom(leaf_blk.len, &bs, &hash_n, &chunks_off, &nchunks)) {
        return MB_EINVAL;
    }
    if (rd64le(leaf_blk.ptr) != MB_ZFS_ZBT_LEAF ||
        rd32le(leaf_blk.ptr + 24U) != MB_ZFS_ZAP_LEAF_MAGIC) {
        return MB_EIO;
    }
    uint64_t lh_prefix = rd64le(leaf_blk.ptr + 16U);
    uint16_t lh_prefix_len = rd16le(leaf_blk.ptr + 32U);
    if (lh_prefix_len > 0U) {
        if (lh_prefix_len >= 64U || (hash >> (64U - lh_prefix_len)) != lh_prefix) {
            return MB_EIO;
        }
    }

    uint32_t hash_shift = bs - 5U;
    uint32_t shift_amt = 64U - hash_shift - (uint32_t)lh_prefix_len;
    uint32_t hidx = (shift_amt < 64U) ? (uint32_t)((hash >> shift_amt) & (hash_n - 1U)) : 0U;
    uint16_t chunk = rd16le(leaf_blk.ptr + 48U + (size_t)hidx * 2U);

    const uint8_t *chunks = leaf_blk.ptr + chunks_off;
    size_t target_len = strlen(name);
    uint32_t steps = 0U;
    char name_buf[260];

    while (chunk != MB_ZFS_ZAP_CHAIN_END) {
        if (chunk >= nchunks || steps++ > nchunks) {
            return MB_EIO;
        }
        const uint8_t *ent = chunks + (size_t)chunk * 24U;
        if (ent[0] != MB_ZFS_ZAP_CHUNK_ENTRY) {
            return MB_EIO;
        }
        uint8_t val_intlen = ent[1];
        uint16_t next = rd16le(ent + 2U);
        uint16_t name_chunk = rd16le(ent + 4U);
        uint16_t name_numints = rd16le(ent + 6U);
        uint16_t val_chunk = rd16le(ent + 8U);
        uint16_t val_numints = rd16le(ent + 10U);
        uint64_t le_hash = rd64le(ent + 16U);

        if ((le_hash & 0xfffffff000000000ULL) == (hash & 0xfffffff000000000ULL) &&
            name_numints == target_len + 1U && name_numints < sizeof(name_buf)) {
            if (fzap_read_chunk_name(chunks, nchunks, name_chunk, name_numints, name_buf,
                                     sizeof(name_buf)) &&
                memcmp(name_buf, name, target_len) == 0 && name_buf[target_len] == '\0') {
                if (!fzap_read_chunk_value(chunks, nchunks, val_chunk, val_intlen, val_numints,
                                           int_size, num_ints, out_val, out_count)) {
                    return MB_EINVAL;
                }
                return MB_OK;
            }
        }
        chunk = next;
    }
    return MB_ENOENT;
}

mb_errno_t mb_zfs_fzap_leaf_entry_at(mb_span_t leaf_blk, uint32_t entry_idx,
                                     char *MB_NONNULL out_name, size_t name_cap,
                                     uint64_t *MB_NONNULL out_u64, bool *MB_NONNULL out_eof) {
    *out_eof = true;
    if (leaf_blk.ptr == nullptr || name_cap == 0U) {
        return MB_EINVAL;
    }
    uint32_t bs = 0U;
    uint32_t hash_n = 0U;
    size_t chunks_off = 0U;
    uint32_t nchunks = 0U;
    if (!fzap_leaf_geom(leaf_blk.len, &bs, &hash_n, &chunks_off, &nchunks)) {
        return MB_EINVAL;
    }
    if (rd64le(leaf_blk.ptr) != MB_ZFS_ZBT_LEAF ||
        rd32le(leaf_blk.ptr + 24U) != MB_ZFS_ZAP_LEAF_MAGIC) {
        return MB_EIO;
    }
    const uint8_t *chunks = leaf_blk.ptr + chunks_off;
    uint32_t seen = 0U;
    for (uint32_t i = 0U; i < nchunks; i++) {
        const uint8_t *ent = chunks + (size_t)i * 24U;
        if (ent[0] != MB_ZFS_ZAP_CHUNK_ENTRY) {
            continue;
        }
        if (seen == entry_idx) {
            uint8_t val_intlen = ent[1];
            uint16_t name_chunk = rd16le(ent + 4U);
            uint16_t name_numints = rd16le(ent + 6U);
            uint16_t val_chunk = rd16le(ent + 8U);
            uint16_t val_numints = rd16le(ent + 10U);
            if (!fzap_read_chunk_name(chunks, nchunks, name_chunk, name_numints, out_name,
                                      name_cap)) {
                return MB_EIO;
            }
            uint64_t v = 0ULL;
            if (val_numints >= 1U && val_intlen >= 1U && val_intlen <= 8U) {
                (void)fzap_read_chunk_value(chunks, nchunks, val_chunk, val_intlen, 1U, 8U, 1U, &v,
                                            nullptr);
            }
            *out_u64 = v;
            *out_eof = false;
            return MB_OK;
        }
        seen++;
    }
    return MB_OK;
}

/* ---------------- System Attributes (SA) & Legacy Znode ---------------- */

static const char *const k_sa_attr_names[MB_ZFS_SA_COUNT] = {
    [MB_ZFS_SA_ATIME] = "ZPL_ATIME",
    [MB_ZFS_SA_MTIME] = "ZPL_MTIME",
    [MB_ZFS_SA_CTIME] = "ZPL_CTIME",
    [MB_ZFS_SA_CRTIME] = "ZPL_CRTIME",
    [MB_ZFS_SA_GEN] = "ZPL_GEN",
    [MB_ZFS_SA_MODE] = "ZPL_MODE",
    [MB_ZFS_SA_SIZE] = "ZPL_SIZE",
    [MB_ZFS_SA_PARENT] = "ZPL_PARENT",
    [MB_ZFS_SA_LINKS] = "ZPL_LINKS",
    [MB_ZFS_SA_XATTR] = "ZPL_XATTR",
    [MB_ZFS_SA_RDEV] = "ZPL_RDEV",
    [MB_ZFS_SA_FLAGS] = "ZPL_FLAGS",
    [MB_ZFS_SA_UID] = "ZPL_UID",
    [MB_ZFS_SA_GID] = "ZPL_GID",
    [MB_ZFS_SA_PAD] = "ZPL_PAD",
    [MB_ZFS_SA_ZNODE_ACL] = "ZPL_ZNODE_ACL",
    [MB_ZFS_SA_DACL_COUNT] = "ZPL_DACL_COUNT",
    [MB_ZFS_SA_SYMLINK] = "ZPL_SYMLINK",
    [MB_ZFS_SA_SCANSTAMP] = "ZPL_SCANSTAMP",
    [MB_ZFS_SA_DACL_ACES] = "ZPL_DACL_ACES",
    [MB_ZFS_SA_DXATTR] = "ZPL_DXATTR",
    [MB_ZFS_SA_PROJID] = "ZPL_PROJID",
    [MB_ZFS_SA_SEQ] = "ZPL_SEQ",
};

const char *MB_NULLABLE mb_zfs_sa_attr_name(enum mb_zfs_sa_attr attr) {
    if ((uint8_t)attr >= MB_ZFS_SA_COUNT) {
        return nullptr;
    }
    return k_sa_attr_names[attr];
}

mb_errno_t mb_zfs_sa_hdr_info(mb_span_t bundle, uint16_t *MB_NONNULL out_layout,
                              size_t *MB_NONNULL out_hdrsize) {
    if (bundle.ptr == nullptr || bundle.len < 8U) {
        return MB_EINVAL;
    }
    uint32_t magic = rd32le(bundle.ptr);
    if (magic != MB_ZFS_SA_MAGIC) {
        return MB_EINVAL;
    }
    uint16_t info = rd16le(bundle.ptr + 4U);
    uint16_t layout = info & 0x3ffU;
    if (layout == 0U) {
        layout = 1U;
    }
    size_t hdrsize = ((size_t)(info >> 10)) * 8U;
    if (hdrsize < 8U || hdrsize > bundle.len) {
        return MB_EINVAL;
    }
    *out_layout = layout;
    *out_hdrsize = hdrsize;
    return MB_OK;
}

mb_errno_t mb_zfs_sa_extract(mb_span_t bundle, const uint16_t *MB_NONNULL layout_attrs,
                             size_t layout_count,
                             const uint64_t sa_registry[MB_NONNULL static MB_ZFS_SA_COUNT],
                             enum mb_zfs_sa_attr target, void *MB_NONNULL out_buf,
                             size_t *MB_NONNULL inout_len) {
    uint16_t layout_num = 0U;
    size_t hdrsize = 0U;
    mb_errno_t err = mb_zfs_sa_hdr_info(bundle, &layout_num, &hdrsize);
    if (mb_is_err(err)) {
        return err;
    }
    (void)layout_num;

    size_t offset = hdrsize;
    size_t len_idx = 0U;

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
            return MB_EIO;
        }
        size_t attr_len = (size_t)((sa_registry[reg_idx] >> 24) & 0xffffULL);
        if (attr_len == 0U) {
            size_t len_off = 6U + len_idx * 2U;
            if (len_off + 2U > hdrsize) {
                return MB_EIO;
            }
            attr_len = rd16le(bundle.ptr + len_off);
            len_idx++;
        }
        if (offset > bundle.len || attr_len > bundle.len - offset) {
            return MB_EIO;
        }
        if (reg_idx == (size_t)target) {
            if (*inout_len < attr_len) {
                return MB_EOVERFLOW;
            }
            if (attr_len > 0U) {
                memcpy(out_buf, bundle.ptr + offset, attr_len);
            }
            *inout_len = attr_len;
            return MB_OK;
        }
        size_t next_off = 0U;
        if (ckd_add(&next_off, offset, attr_len) || ckd_add(&next_off, next_off, (size_t)7U)) {
            return MB_EIO;
        }
        offset = next_off & ~(size_t)7U;
    }
    return MB_ENOENT;
}

mb_errno_t mb_zfs_parse_legacy_znode(mb_span_t bonus, mb_zfs_stat_t *MB_NONNULL out) {
    memset(out, 0, sizeof(*out));
    if (bonus.ptr == nullptr || bonus.len < 168U) {
        return MB_EINVAL;
    }
    out->atime_sec = rd64le(bonus.ptr + 0U);
    out->atime_nsec = rd64le(bonus.ptr + 8U);
    out->mtime_sec = rd64le(bonus.ptr + 16U);
    out->mtime_nsec = rd64le(bonus.ptr + 24U);
    out->ctime_sec = rd64le(bonus.ptr + 32U);
    out->ctime_nsec = rd64le(bonus.ptr + 40U);
    /* 48..63 = crtime, 64 = gen */
    out->mode = rd64le(bonus.ptr + 72U);
    out->size = rd64le(bonus.ptr + 80U);
    /* 88 = parent */
    out->links = rd64le(bonus.ptr + 96U);
    /* 104 = xattr */
    out->rdev = rd64le(bonus.ptr + 112U);
    out->flags = rd64le(bonus.ptr + 120U);
    out->uid = rd64le(bonus.ptr + 128U);
    out->gid = rd64le(bonus.ptr + 136U);
    return MB_OK;
}
