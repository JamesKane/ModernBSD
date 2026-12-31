/* SPDX-License-Identifier: BSD-2-Clause */
/* Copyright (c) 2026, James R Kane */
/*
 * Layer 2 pure C23 clean-room ZFS-Lite SPA v5000 on-disk format, checksums
 * (Fletcher2/4, SHA-256, SHA-512/256, BLAKE3), decompression (LZ4, ZSTD,
 * LZJB, ZLE), ZAP (Micro + Fat), System Attributes (SA), and DSL parser
 * (docs/lld/zfs-read.md). Zero raw-boundary lines, zero heap, zero float.
 */

#ifndef MB_LIB_ZFS_H
#define MB_LIB_ZFS_H

#include <lib/nvlist.h>
#include <mb/types.h>

/* ---------------- SPA v5000 On-Disk Constants ---------------- */

constexpr uint64_t MB_ZFS_SPA_VERSION_5000 = 5000ULL;
constexpr uint64_t MB_ZFS_UBERBLOCK_MAGIC = 0x00bab10cULL;
constexpr uint64_t MB_ZFS_ZEC_MAGIC = 0x210da7ab10c7a11ULL;

constexpr uint64_t MB_ZFS_VDEV_LABEL_SIZE = 256ULL * 1024ULL;
constexpr uint64_t MB_ZFS_VDEV_LABEL_START_SIZE = 4ULL * 1024ULL * 1024ULL;
constexpr uint64_t MB_ZFS_VDEV_LABEL_END_SIZE = 512ULL * 1024ULL;
constexpr uint64_t MB_ZFS_VDEV_PAD_SIZE = 8ULL * 1024ULL;
constexpr uint64_t MB_ZFS_VDEV_PHYS_OFF = 16ULL * 1024ULL;
constexpr uint64_t MB_ZFS_VDEV_PHYS_SIZE = 112ULL * 1024ULL;
constexpr uint64_t MB_ZFS_VDEV_UBERBLOCK_OFF = 128ULL * 1024ULL;
constexpr uint64_t MB_ZFS_VDEV_UBERBLOCK_RING = 128ULL * 1024ULL;
constexpr uint32_t MB_ZFS_VDEV_LABELS = 4U;
constexpr uint64_t MB_ZFS_SPA_MINDEVSIZE = 64ULL * 1024ULL * 1024ULL;

constexpr size_t MB_ZFS_BLKPTR_SIZE = 128U;
constexpr size_t MB_ZFS_DNODE_SIZE = 512U;
constexpr size_t MB_ZFS_OBJSET_MIN_SIZE = 1024U;
constexpr size_t MB_ZFS_OBJSET_SIZE = 4096U;
constexpr size_t MB_ZFS_MAX_BLOCK_SIZE = 1024U * 1024U;
constexpr size_t MB_ZFS_BPE_PAYLOAD_SIZE = 112U;
constexpr size_t MB_ZFS_ZIO_ECK_SIZE = 40U;

/* Pool states in vdev label nvlist. */
constexpr uint64_t MB_ZFS_POOL_STATE_ACTIVE = 0ULL;
constexpr uint64_t MB_ZFS_POOL_STATE_EXPORTED = 1ULL;
constexpr uint64_t MB_ZFS_POOL_STATE_DESTROYED = 2ULL;

/* Well-known MOS / ZPL object numbers & ZAP keys. */
constexpr uint64_t MB_ZFS_DMU_POOL_DIRECTORY_OBJ = 1ULL;
constexpr uint64_t MB_ZFS_MASTER_NODE_OBJ = 1ULL;

/* Objset types. */
constexpr uint64_t MB_ZFS_DMU_OST_META = 1ULL;
constexpr uint64_t MB_ZFS_DMU_OST_ZFS = 2ULL;

/* Dnode object & bonus types. */
constexpr uint8_t MB_ZFS_DMU_OT_OBJECT_DIRECTORY = 1U;
constexpr uint8_t MB_ZFS_DMU_OT_PACKED_NVLIST = 4U;
constexpr uint8_t MB_ZFS_DMU_OT_PACKED_NVLIST_SIZE = 5U;
constexpr uint8_t MB_ZFS_DMU_OT_SA = 44U;
constexpr uint8_t MB_ZFS_DMU_OTN_ZAP_METADATA = 0x80U | 0x40U | 0x05U;

constexpr uint8_t MB_ZFS_DNODE_FLAG_SPILL_BLKPTR = 1U << 2;

/* ZAP block types & magics. */
constexpr uint64_t MB_ZFS_ZBT_LEAF = (1ULL << 63) + 0ULL;
constexpr uint64_t MB_ZFS_ZBT_HEADER = (1ULL << 63) + 1ULL;
constexpr uint64_t MB_ZFS_ZBT_MICRO = (1ULL << 63) + 3ULL;
constexpr uint64_t MB_ZFS_ZAP_MAGIC = 0x2F52AB2ABULL;
constexpr uint32_t MB_ZFS_ZAP_LEAF_MAGIC = 0x2AB1EAFU;
constexpr uint8_t MB_ZFS_ZAP_CHUNK_ARRAY = 251U;
constexpr uint8_t MB_ZFS_ZAP_CHUNK_ENTRY = 252U;
constexpr uint8_t MB_ZFS_ZAP_CHUNK_FREE = 253U;
constexpr uint16_t MB_ZFS_ZAP_CHAIN_END = 0xffffU;

/* System Attributes (SA). */
constexpr uint32_t MB_ZFS_SA_MAGIC = 0x2F505AU;

/* Directory entry encoding in ZPL ZAP values. */
static inline uint64_t mb_zfs_dirent_obj(uint64_t val) {
    return val & ((1ULL << 48) - 1ULL);
}
static inline uint8_t mb_zfs_dirent_type(uint64_t val) {
    return (uint8_t)(val >> 60);
}

/* ZIO checksum algorithms (SPA v5000 on-disk enum values). */
enum mb_zfs_cksum_alg : uint8_t {
    MB_ZFS_CKSUM_INHERIT = 0U,
    MB_ZFS_CKSUM_ON = 1U,
    MB_ZFS_CKSUM_OFF = 2U,
    MB_ZFS_CKSUM_LABEL = 4U,
    MB_ZFS_CKSUM_GANG_HEADER = 5U,
    MB_ZFS_CKSUM_FLETCHER_2 = 6U,
    MB_ZFS_CKSUM_FLETCHER_4 = 7U,
    MB_ZFS_CKSUM_SHA256 = 8U,
    MB_ZFS_CKSUM_NOPARITY = 10U,
    MB_ZFS_CKSUM_SHA512 = 11U,
    MB_ZFS_CKSUM_SKEIN = 12U,
    MB_ZFS_CKSUM_EDONR = 13U,
    MB_ZFS_CKSUM_BLAKE3 = 14U,
};

/* ZIO compression algorithms (SPA v5000 on-disk enum values). */
enum mb_zfs_comp_alg : uint8_t {
    MB_ZFS_COMP_INHERIT = 0U,
    MB_ZFS_COMP_ON = 1U,
    MB_ZFS_COMP_OFF = 2U,
    MB_ZFS_COMP_LZJB = 3U,
    MB_ZFS_COMP_EMPTY = 4U,
    MB_ZFS_COMP_GZIP_1 = 5U,
    MB_ZFS_COMP_GZIP_9 = 13U,
    MB_ZFS_COMP_ZLE = 14U,
    MB_ZFS_COMP_LZ4 = 15U,
    MB_ZFS_COMP_ZSTD = 16U,
};

/* ZFS SA well-known attribute indices. */
enum mb_zfs_sa_attr : uint8_t {
    MB_ZFS_SA_ATIME = 0U,
    MB_ZFS_SA_MTIME = 1U,
    MB_ZFS_SA_CTIME = 2U,
    MB_ZFS_SA_CRTIME = 3U,
    MB_ZFS_SA_GEN = 4U,
    MB_ZFS_SA_MODE = 5U,
    MB_ZFS_SA_SIZE = 6U,
    MB_ZFS_SA_PARENT = 7U,
    MB_ZFS_SA_LINKS = 8U,
    MB_ZFS_SA_XATTR = 9U,
    MB_ZFS_SA_RDEV = 10U,
    MB_ZFS_SA_FLAGS = 11U,
    MB_ZFS_SA_UID = 12U,
    MB_ZFS_SA_GID = 13U,
    MB_ZFS_SA_PAD = 14U,
    MB_ZFS_SA_ZNODE_ACL = 15U,
    MB_ZFS_SA_DACL_COUNT = 16U,
    MB_ZFS_SA_SYMLINK = 17U,
    MB_ZFS_SA_SCANSTAMP = 18U,
    MB_ZFS_SA_DACL_ACES = 19U,
    MB_ZFS_SA_DXATTR = 20U,
    MB_ZFS_SA_PROJID = 21U,
    MB_ZFS_SA_SEQ = 22U,
    MB_ZFS_SA_COUNT = 23U,
};

/* ---------------- Parsed On-Disk Structures ---------------- */

typedef struct {
    uint64_t word[4];
} mb_zfs_cksum_t;

typedef struct {
    uint32_t vdev;
    uint32_t asize; /* in bytes (512B sector field << 9) */
    uint64_t offset; /* in bytes from VDEV_LABEL_START_SIZE */
    bool gang;
    bool valid;
} mb_zfs_dva_t;

typedef struct {
    mb_zfs_dva_t dva[3];
    uint64_t prop;
    uint64_t phys_birth;
    uint64_t birth;
    uint64_t fill;
    mb_zfs_cksum_t cksum;
    uint32_t lsize; /* logical bytes */
    uint32_t psize; /* physical bytes */
    uint8_t comp;
    uint8_t cksum_alg;
    uint8_t obj_type;
    uint8_t level;
    uint8_t etype;
    bool embedded;
    bool encrypted;
    bool dedup;
    bool byteorder_le;
    bool is_hole;
    uint8_t raw[MB_ZFS_BLKPTR_SIZE]; /* preserved for embedded decode & gang */
} mb_zfs_blkptr_t;

typedef struct {
    uint64_t magic;
    uint64_t version;
    uint64_t txg;
    uint64_t guid_sum;
    uint64_t timestamp;
    mb_zfs_blkptr_t rootbp;
    uint64_t software_version;
    uint64_t checkpoint_txg;
} mb_zfs_uberblock_t;

typedef struct {
    uint8_t type;
    uint8_t indblkshift;
    uint8_t nlevels;
    uint8_t nblkptr;
    uint8_t bonustype;
    uint8_t checksum;
    uint8_t compress;
    uint8_t flags;
    uint16_t datablkszsec;
    uint16_t bonuslen;
    uint8_t extra_slots;
    uint64_t maxblkid;
    uint64_t used;
    mb_zfs_blkptr_t blkptr[3];
    mb_zfs_blkptr_t spill_bp;
    bool has_spill;
    uint8_t bonus[320]; /* max standard bonus buffer (320 bytes when nblkptr==1) */
} mb_zfs_dnode_t;

typedef struct {
    mb_zfs_dnode_t meta_dnode;
    uint64_t os_type;
    uint64_t os_flags;
} mb_zfs_objset_t;

typedef struct {
    uint64_t creation_time;
    uint64_t head_dataset_obj;
    uint64_t parent_obj;
    uint64_t origin_obj;
    uint64_t child_dir_zapobj;
    uint64_t used_bytes;
    uint64_t compressed_bytes;
    uint64_t uncompressed_bytes;
    uint64_t quota;
    uint64_t reserved;
    uint64_t props_zapobj;
} mb_zfs_dsl_dir_t;

typedef struct {
    uint64_t dir_obj;
    uint64_t prev_snap_obj;
    uint64_t prev_snap_txg;
    uint64_t next_snap_obj;
    uint64_t snapnames_zapobj;
    uint64_t num_children;
    uint64_t creation_time;
    uint64_t creation_txg;
    uint64_t referenced_bytes;
    uint64_t compressed_bytes;
    uint64_t uncompressed_bytes;
    uint64_t unique_bytes;
    uint64_t fsid_guid;
    uint64_t guid;
    uint64_t flags;
    mb_zfs_blkptr_t bp;
} mb_zfs_dsl_dataset_t;

typedef struct {
    uint64_t block_type;
    uint64_t magic;
    uint64_t ptrtbl_blk;
    uint64_t ptrtbl_numblks;
    uint64_t ptrtbl_shift;
    uint64_t num_leafs;
    uint64_t num_entries;
    uint64_t salt;
    uint64_t normflags;
    uint64_t flags;
} mb_zfs_fzap_hdr_t;

typedef struct {
    uint64_t mode;
    uint64_t size;
    uint64_t uid;
    uint64_t gid;
    uint64_t links;
    uint64_t rdev;
    uint64_t flags;
    uint64_t atime_sec;
    uint64_t atime_nsec;
    uint64_t mtime_sec;
    uint64_t mtime_nsec;
    uint64_t ctime_sec;
    uint64_t ctime_nsec;
} mb_zfs_stat_t;

/* Caller-supplied ZSTD decompressor workspace (keeps kernel stacks < 2 KiB). */
typedef struct {
    uint8_t sym;
    uint8_t nbits;
    uint16_t baseline;
} mb_zstd_fse_ent_t;

typedef struct {
    uint8_t sym;
    uint8_t nbits;
} mb_zstd_huf_ent_t;

typedef struct {
    mb_zstd_huf_ent_t huf_tbl[2048];
    uint8_t huf_maxbits;
    bool huf_valid;

    mb_zstd_fse_ent_t ll_tbl[512];
    uint8_t ll_bits;
    bool ll_valid;

    mb_zstd_fse_ent_t of_tbl[256];
    uint8_t of_bits;
    bool of_valid;

    mb_zstd_fse_ent_t ml_tbl[512];
    uint8_t ml_bits;
    bool ml_valid;

    mb_zstd_fse_ent_t tmp_fse[64]; /* Huffman weights FSE (max log 6 -> 64 entries) */
    uint8_t huf_weights[256];
    uint8_t lit_buf[131072]; /* RFC 8878 max block size = 128 KiB */
    uint32_t rep[3];
} mb_zfs_zstd_ws_t;

/* Parsed vdev label summary (extracted from XDR nvlist). */
constexpr size_t MB_ZFS_MAX_VDEV_CHILDREN = 8U;

typedef struct {
    uint64_t version;
    uint64_t state;
    uint64_t txg;
    uint64_t pool_guid;
    uint64_t top_guid;
    uint64_t guid;
    uint64_t top_id;
    uint64_t ashift;
    uint64_t asize;
    uint32_t top_kind; /* 0=unknown, 1=disk, 2=mirror, 3=unsupported */
    uint32_t n_children;
    uint64_t child_guids[MB_ZFS_MAX_VDEV_CHILDREN];
    char pool_name[64];
} mb_zfs_label_info_t;

/* ---------------- Pure C23 APIs ---------------- */

/* Vdev label offset calculation (0..3) and uberblock ring geometry. */
uint64_t mb_zfs_label_offset(uint64_t psize_aligned, uint32_t label_idx, uint64_t inner_off);
uint32_t mb_zfs_uberblock_shift(uint64_t ashift);
uint32_t mb_zfs_uberblock_count(uint64_t ashift);

/* Checksum computation & verification. */
void mb_zfs_fletcher2(mb_span_t data, bool byteswap, mb_zfs_cksum_t *MB_NONNULL out);
void mb_zfs_fletcher4(mb_span_t data, bool byteswap, mb_zfs_cksum_t *MB_NONNULL out);
void mb_zfs_sha256_raw(mb_span_t data, uint8_t out_digest[MB_NONNULL static 32]);
void mb_zfs_sha256_cksum(mb_span_t data, mb_zfs_cksum_t *MB_NONNULL out);
void mb_zfs_sha512_256_cksum(mb_span_t data, mb_zfs_cksum_t *MB_NONNULL out);
void mb_zfs_blake3_cksum(mb_span_t data, const uint8_t *MB_NULLABLE salt32,
                         mb_zfs_cksum_t *MB_NONNULL out);

[[nodiscard]] bool mb_zfs_verify_eck_label(mb_span_t block, uint64_t phys_offset);
[[nodiscard]] bool mb_zfs_verify_bp_cksum(const mb_zfs_blkptr_t *MB_NONNULL bp, mb_span_t phys_data,
                                          const uint8_t *MB_NULLABLE salt32);

/* Decompression. */
[[nodiscard]] mb_errno_t mb_zfs_decompress_lz4(mb_span_t src, mb_mut_span_t dst);
[[nodiscard]] mb_errno_t mb_zfs_decompress_lzjb(mb_span_t src, mb_mut_span_t dst);
[[nodiscard]] mb_errno_t mb_zfs_decompress_zle(mb_span_t src, mb_mut_span_t dst);
[[nodiscard]] mb_errno_t mb_zfs_decompress_zstd(mb_span_t src, mb_mut_span_t dst,
                                                mb_zfs_zstd_ws_t *MB_NONNULL ws);
[[nodiscard]] mb_errno_t mb_zfs_decompress_block(uint8_t comp_alg, mb_span_t src,
                                                 mb_mut_span_t dst,
                                                 mb_zfs_zstd_ws_t *MB_NULLABLE zstd_ws);

/* On-disk structure parsers. */
[[nodiscard]] mb_errno_t mb_zfs_parse_blkptr(mb_span_t raw128, mb_zfs_blkptr_t *MB_NONNULL out);
[[nodiscard]] mb_errno_t mb_zfs_decode_embedded_bp(const mb_zfs_blkptr_t *MB_NONNULL bp,
                                                   uint8_t out_buf[MB_NONNULL static 112],
                                                   size_t *MB_NONNULL out_len);
[[nodiscard]] mb_errno_t mb_zfs_parse_uberblock(mb_span_t raw, mb_zfs_uberblock_t *MB_NONNULL out);
int mb_zfs_uberblock_cmp(const mb_zfs_uberblock_t *MB_NONNULL a,
                         const mb_zfs_uberblock_t *MB_NONNULL b);
[[nodiscard]] mb_errno_t mb_zfs_parse_label_nvlist(mb_span_t vdev_phys,
                                                   mb_zfs_label_info_t *MB_NONNULL out);
[[nodiscard]] bool mb_zfs_feature_read_supported(const char *MB_NONNULL name, size_t len);
[[nodiscard]] mb_errno_t mb_zfs_check_label_features(const mb_nvl_view_t *MB_NONNULL label_nvl);

[[nodiscard]] mb_errno_t mb_zfs_parse_dnode(mb_span_t raw512, mb_zfs_dnode_t *MB_NONNULL out);
[[nodiscard]] mb_errno_t mb_zfs_parse_objset(mb_span_t raw, mb_zfs_objset_t *MB_NONNULL out);
[[nodiscard]] mb_errno_t mb_zfs_parse_dsl_dir(mb_span_t bonus, mb_zfs_dsl_dir_t *MB_NONNULL out);
[[nodiscard]] mb_errno_t mb_zfs_parse_dsl_dataset(mb_span_t bonus,
                                                  mb_zfs_dsl_dataset_t *MB_NONNULL out);

/* ZAP helpers (MicroZAP + FatZAP). */
uint64_t mb_zfs_zap_hash(uint64_t salt, const char *MB_NONNULL name);
[[nodiscard]] mb_errno_t mb_zfs_mzap_lookup(mb_span_t blk, const char *MB_NONNULL name,
                                            uint64_t *MB_NONNULL out_val);
[[nodiscard]] mb_errno_t mb_zfs_mzap_iter(mb_span_t blk, uint64_t index, char *MB_NONNULL out_name,
                                          size_t name_cap, uint64_t *MB_NONNULL out_val,
                                          bool *MB_NONNULL out_eof);

[[nodiscard]] mb_errno_t mb_zfs_fzap_parse_hdr(mb_span_t blk0, mb_zfs_fzap_hdr_t *MB_NONNULL out);
[[nodiscard]] mb_errno_t mb_zfs_fzap_leaf_lookup(mb_span_t leaf_blk, uint64_t hash,
                                                 const char *MB_NONNULL name, uint64_t int_size,
                                                 uint64_t num_ints, void *MB_NONNULL out_val,
                                                 size_t *MB_NULLABLE out_count);
[[nodiscard]] mb_errno_t mb_zfs_fzap_leaf_entry_at(mb_span_t leaf_blk, uint32_t entry_idx,
                                                   char *MB_NONNULL out_name, size_t name_cap,
                                                   uint64_t *MB_NONNULL out_u64,
                                                   bool *MB_NONNULL out_eof);

/* System Attributes (SA) & legacy znode_phys helpers. */
const char *MB_NULLABLE mb_zfs_sa_attr_name(enum mb_zfs_sa_attr attr);
[[nodiscard]] mb_errno_t mb_zfs_sa_hdr_info(mb_span_t bundle, uint16_t *MB_NONNULL out_layout,
                                            size_t *MB_NONNULL out_hdrsize);
[[nodiscard]] mb_errno_t mb_zfs_sa_extract(mb_span_t bundle,
                                           const uint16_t *MB_NONNULL layout_attrs,
                                           size_t layout_count,
                                           const uint64_t sa_registry[MB_NONNULL static MB_ZFS_SA_COUNT],
                                           enum mb_zfs_sa_attr target, void *MB_NONNULL out_buf,
                                           size_t *MB_NONNULL inout_len);
[[nodiscard]] mb_errno_t mb_zfs_parse_legacy_znode(mb_span_t bonus, mb_zfs_stat_t *MB_NONNULL out);

#endif /* MB_LIB_ZFS_H */
