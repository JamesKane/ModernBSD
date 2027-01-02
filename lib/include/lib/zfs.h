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
constexpr uint8_t MB_ZFS_DMU_OT_NONE = 0x00U;
constexpr uint8_t MB_ZFS_DMU_OT_OBJECT_DIRECTORY = 0x01U;
constexpr uint8_t MB_ZFS_DMU_OT_OBJECT_ARRAY = 0x02U;
constexpr uint8_t MB_ZFS_DMU_OT_PACKED_NVLIST = 0x03U;
constexpr uint8_t MB_ZFS_DMU_OT_PACKED_NVLIST_SIZE = 0x04U;
constexpr uint8_t MB_ZFS_DMU_OT_BPOBJ = 0x05U;
constexpr uint8_t MB_ZFS_DMU_OT_BPOBJ_HDR = 0x06U;
constexpr uint8_t MB_ZFS_DMU_OT_SPACE_MAP_HEADER = 0x07U;
constexpr uint8_t MB_ZFS_DMU_OT_SPACE_MAP = 0x08U;
constexpr uint8_t MB_ZFS_DMU_OT_INTENT_LOG = 0x09U;
constexpr uint8_t MB_ZFS_DMU_OT_DNODE = 0x0aU;
constexpr uint8_t MB_ZFS_DMU_OT_OBJSET = 0x0bU;
constexpr uint8_t MB_ZFS_DMU_OT_DSL_DIR = 0x0cU;
constexpr uint8_t MB_ZFS_DMU_OT_DSL_DIR_CHILD_MAP = 0x0dU;
constexpr uint8_t MB_ZFS_DMU_OT_DSL_DS_SNAP_MAP = 0x0eU;
constexpr uint8_t MB_ZFS_DMU_OT_DSL_PROPS = 0x0fU;
constexpr uint8_t MB_ZFS_DMU_OT_DSL_DATASET = 0x10U;
constexpr uint8_t MB_ZFS_DMU_OT_PLAIN_FILE_CONTENTS = 0x13U;
constexpr uint8_t MB_ZFS_DMU_OT_DIRECTORY_CONTENTS = 0x14U;
constexpr uint8_t MB_ZFS_DMU_OT_MASTER_NODE = 0x15U;
constexpr uint8_t MB_ZFS_DMU_OT_ZAP_OTHER = 0x1cU;
constexpr uint8_t MB_ZFS_DMU_OT_SA = 0x2cU;
constexpr uint8_t MB_ZFS_DMU_OT_SA_MASTER_NODE = 0x2dU;
constexpr uint8_t MB_ZFS_DMU_OT_SA_ATTR_REGISTRATION = 0x2eU;
constexpr uint8_t MB_ZFS_DMU_OT_SA_ATTR_LAYOUTS = 0x2fU;
constexpr uint8_t MB_ZFS_DMU_OT_DEADLIST = 0x32U;
constexpr uint8_t MB_ZFS_DMU_OT_DEADLIST_HDR = 0x33U;
constexpr uint8_t MB_ZFS_DMU_OTN_ZAP_METADATA = 0x80U | 0x40U | 0x05U;

constexpr uint8_t MB_ZFS_DNODE_FLAG_USED_BYTES = 1U << 0;
constexpr uint8_t MB_ZFS_DNODE_FLAG_USERUSED_ACCOUNTED = 1U << 1;
constexpr uint8_t MB_ZFS_DNODE_FLAG_SPILL_BLKPTR = 1U << 2;
constexpr uint8_t MB_ZFS_DNODE_FLAG_USEROBJUSED_ACCOUNTED = 1U << 3;

/* Tagged Z2 state machines (-Wswitch-enum). */
enum mb_zfs_txg_state : uint8_t {
    MB_ZFS_TXG_OPEN = 0,
    MB_ZFS_TXG_QUIESCING = 1,
    MB_ZFS_TXG_SYNCING = 2,
    MB_ZFS_TXG_COMMITTED = 3,
};

enum mb_zbc_state : uint8_t {
    MB_ZBC_EMPTY = 0,
    MB_ZBC_LOADING = 1,
    MB_ZBC_CLEAN = 2,
    MB_ZBC_DIRTY = 3,
    MB_ZBC_SYNCING = 4,
    MB_ZBC_EVICTING = 5,
};

enum mb_zfs_zil_state : uint8_t {
    MB_ZFS_ZIL_IDLE = 0,
    MB_ZFS_ZIL_LOGGING = 1,
    MB_ZFS_ZIL_COMMITTING = 2,
    MB_ZFS_ZIL_REPLAYING = 3,
    MB_ZFS_ZIL_DISABLED = 4,
};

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
    MB_ZFS_CKSUM_ZILOG2 = 9U,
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
    uint64_t dtl_obj;
    uint64_t vdev_zap_top;
    uint64_t vdev_zap_leaf;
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

/* ---------------- Track Z2 Read-Write Encoders, Space Maps, Range Tree & ZIL ---------------- */

constexpr size_t MB_ZFS_SM_HISTOGRAM_SIZE = 32U;
constexpr size_t MB_ZFS_LZ4_HASH_ENTRIES = 4096U;
constexpr size_t MB_ZFS_ZIL_HDR_OFF = 512U;
constexpr size_t MB_ZFS_ZIL_HDR_SIZE = 192U;
constexpr size_t MB_ZFS_ZIL_CHAIN_HDR_SIZE = 192U;

typedef struct {
    uint64_t object;
    uint64_t objsize;
    int64_t alloc;
    uint64_t pad[5];
    uint64_t histogram[MB_ZFS_SM_HISTOGRAM_SIZE];
} mb_zfs_sm_phys_t;

typedef struct {
    uint64_t start;
    uint64_t len;
} mb_zfs_extent_t;

typedef struct {
    mb_zfs_extent_t *MB_NONNULL segs;
    size_t count;
    size_t cap;
    uint64_t total_space;
} mb_zfs_range_tree_t;

typedef struct {
    uint64_t claim_txg;
    uint64_t replay_seq;
    mb_zfs_blkptr_t log_bp;
    uint64_t claim_blk_seq;
    uint64_t flags;
    uint64_t claim_lr_seq;
} mb_zfs_zil_hdr_t;

enum mb_zfs_zil_txtype : uint64_t {
    MB_ZFS_TX_CREATE = 1ULL,
    MB_ZFS_TX_MKDIR = 2ULL,
    MB_ZFS_TX_MKXATTR = 3ULL,
    MB_ZFS_TX_SYMLINK = 4ULL,
    MB_ZFS_TX_REMOVE = 5ULL,
    MB_ZFS_TX_RMDIR = 6ULL,
    MB_ZFS_TX_LINK = 7ULL,
    MB_ZFS_TX_RENAME = 8ULL,
    MB_ZFS_TX_WRITE = 9ULL,
    MB_ZFS_TX_TRUNCATE = 10ULL,
    MB_ZFS_TX_SETATTR = 11ULL,
};

typedef struct {
    uint64_t txtype;
    uint64_t reclen;
    uint64_t txg;
    uint64_t seq;
    const uint8_t *MB_NULLABLE payload;
    size_t payload_len;
} mb_zfs_zil_rec_t;

/* Feature flag RW eligibility check. */
[[nodiscard]] bool mb_zfs_feature_write_supported(const char *MB_NONNULL name, size_t len);

/* Checksum computation & label/uberblock ECK stamping. */
void mb_zfs_compute_cksum(uint8_t alg, mb_span_t data, const uint8_t *MB_NULLABLE salt32,
                          mb_zfs_cksum_t *MB_NONNULL out);
void mb_zfs_stamp_eck_label(mb_mut_span_t block, uint64_t phys_offset);

/* LZ4 block compression (OpenZFS 4-byte BE compressed length prefix). */
[[nodiscard]] mb_errno_t mb_zfs_compress_lz4(mb_span_t src, mb_mut_span_t dst,
                                             uint16_t hash_tbl[MB_NONNULL static MB_ZFS_LZ4_HASH_ENTRIES],
                                             size_t *MB_NONNULL out_len);

/* Extent range tree (metaslab allocator & histogram). */
void mb_zfs_rt_init(mb_zfs_range_tree_t *MB_NONNULL rt, mb_zfs_extent_t *MB_NONNULL segs,
                    size_t cap);
[[nodiscard]] mb_errno_t mb_zfs_rt_add(mb_zfs_range_tree_t *MB_NONNULL rt, uint64_t start,
                                       uint64_t len);
[[nodiscard]] mb_errno_t mb_zfs_rt_remove(mb_zfs_range_tree_t *MB_NONNULL rt, uint64_t start,
                                          uint64_t len);
[[nodiscard]] mb_errno_t mb_zfs_rt_alloc(mb_zfs_range_tree_t *MB_NONNULL rt, uint64_t len,
                                         uint64_t align, uint64_t *MB_NONNULL out_start);
void mb_zfs_rt_histogram(const mb_zfs_range_tree_t *MB_NONNULL rt, uint32_t ashift,
                         uint64_t out_hist[MB_NONNULL static MB_ZFS_SM_HISTOGRAM_SIZE]);

/* Space map v1 & v2 codec + replay. */
[[nodiscard]] mb_errno_t mb_zfs_parse_sm_phys(mb_span_t bonus, mb_zfs_sm_phys_t *MB_NONNULL out);
void mb_zfs_encode_sm_phys(const mb_zfs_sm_phys_t *MB_NONNULL in, mb_mut_span_t out_bonus);
uint64_t mb_zfs_sm_encode_debug(uint8_t action, uint64_t sync_pass, uint64_t txg);
uint64_t mb_zfs_sm_encode_v1(uint64_t off_units, uint64_t run_units, bool is_free);
void mb_zfs_sm_encode_v2(uint32_t vdev_id, uint64_t off_units, uint64_t run_units, bool is_free,
                         uint64_t *MB_NONNULL out_w0, uint64_t *MB_NONNULL out_w1);
[[nodiscard]] mb_errno_t mb_zfs_sm_replay(mb_span_t data, uint32_t sm_shift, uint64_t ms_base,
                                          uint64_t ms_size, uint32_t want_vdev, bool v2_vdev_filter,
                                          mb_zfs_range_tree_t *MB_NONNULL free_rt);

/* On-disk structure encoders. */
void mb_zfs_encode_blkptr(const mb_zfs_blkptr_t *MB_NONNULL bp,
                          uint8_t out128[MB_NONNULL static MB_ZFS_BLKPTR_SIZE]);
void mb_zfs_encode_dnode(const mb_zfs_dnode_t *MB_NONNULL dn,
                         uint8_t out512[MB_NONNULL static MB_ZFS_DNODE_SIZE]);
void mb_zfs_encode_objset(const mb_zfs_objset_t *MB_NONNULL os,
                          const mb_zfs_zil_hdr_t *MB_NULLABLE zil,
                          mb_mut_span_t inout_raw4096);
void mb_zfs_encode_dsl_dir(const mb_zfs_dsl_dir_t *MB_NONNULL dd, mb_mut_span_t inout_bonus);
void mb_zfs_encode_dsl_dataset(const mb_zfs_dsl_dataset_t *MB_NONNULL ds,
                               mb_mut_span_t inout_bonus);
[[nodiscard]] mb_errno_t mb_zfs_encode_uberblock(const mb_zfs_uberblock_t *MB_NONNULL ub,
                                                 uint64_t phys_offset, mb_mut_span_t out_slot);

/* ZAP mutators (MicroZAP, FatZAP, split, and MicroZAP -> FatZAP upgrade). */
void mb_zfs_mzap_init(mb_mut_span_t blk, uint64_t salt);
[[nodiscard]] mb_errno_t mb_zfs_mzap_set(mb_mut_span_t blk, const char *MB_NONNULL name,
                                         uint64_t val);
[[nodiscard]] mb_errno_t mb_zfs_mzap_remove(mb_mut_span_t blk, const char *MB_NONNULL name);
void mb_zfs_fzap_init_hdr(mb_mut_span_t blk0, uint64_t salt, uint64_t num_leafs,
                          uint64_t ptrtbl_shift, const uint64_t *MB_NONNULL leaf_blks,
                          size_t n_ptrs);
void mb_zfs_fzap_init_leaf(mb_mut_span_t leaf, uint64_t prefix, uint16_t prefix_len);
[[nodiscard]] mb_errno_t mb_zfs_fzap_leaf_insert(mb_mut_span_t leaf, uint64_t hash,
                                                 const char *MB_NONNULL name, uint64_t val);
[[nodiscard]] mb_errno_t mb_zfs_fzap_leaf_insert_u16_array(mb_mut_span_t leaf, uint64_t hash,
                                                           const char *MB_NONNULL name,
                                                           const uint16_t *MB_NONNULL vals,
                                                           size_t count);
[[nodiscard]] mb_errno_t mb_zfs_fzap_leaf_insert_bytes(mb_mut_span_t leaf, uint64_t hash,
                                                       const char *MB_NONNULL name,
                                                       const uint8_t *MB_NONNULL vals,
                                                       size_t count);
[[nodiscard]] mb_errno_t mb_zfs_fzap_leaf_insert_u64_array(mb_mut_span_t leaf, uint64_t hash,
                                                           const char *MB_NONNULL name,
                                                           const uint64_t *MB_NONNULL vals,
                                                           size_t count);
void mb_zfs_encode_bpobj_hdr(uint64_t num_blkptrs, uint64_t bytes, uint64_t comp, uint64_t uncomp,
                             mb_mut_span_t out_bonus);

/* Track Z3 Vdev label XDR config & label checksum encoder for zpool create / export. */
typedef struct {
    char pool_name[64];
    uint64_t pool_guid;
    uint64_t pool_state; /* MB_ZFS_POOL_STATE_ACTIVE / EXPORTED */
    uint64_t txg;
    uint64_t vdev_children;
    uint64_t top_id;
    uint64_t top_guid;
    uint64_t leaf_guid;
    uint64_t ashift;
    uint64_t asize;
    uint64_t metaslab_array;
    uint64_t metaslab_shift;
    uint64_t vdev_zap_top;
    uint64_t vdev_zap_leaf;
    uint64_t dtl_obj;
    uint32_t top_kind; /* 1=disk, 2=mirror */
    uint32_t n_mirror_leaves;
    uint64_t mirror_leaf_guids[4];
    uint64_t mirror_leaf_zaps[4];
    char mirror_leaf_paths[4][64];
    char leaf_path[64];
    uint64_t phys_offset; /* byte offset of label vdev_phys on disk */
} mb_zfs_label_create_t;

[[nodiscard]] mb_errno_t mb_zfs_encode_vdev_label_phys(const mb_zfs_label_create_t *MB_NONNULL cfg,
                                                       mb_mut_span_t out_phys112k);
[[nodiscard]] mb_errno_t mb_zfs_encode_mos_config_xdr(const mb_zfs_label_create_t *MB_NONNULL tops,
                                                      uint32_t n_tops, uint64_t vdev_zap_root,
                                                      mb_mut_span_t out_xdr,
                                                      size_t *MB_NONNULL out_len);
[[nodiscard]] mb_errno_t mb_zfs_fzap_leaf_remove(mb_mut_span_t leaf, uint64_t hash,
                                                 const char *MB_NONNULL name);
[[nodiscard]] mb_errno_t mb_zfs_fzap_leaf_split(mb_mut_span_t src_leaf, mb_mut_span_t dst_leaf);
[[nodiscard]] mb_errno_t mb_zfs_mzap_to_fzap(mb_span_t mzap_blk, mb_mut_span_t fzap_hdr,
                                             mb_mut_span_t fzap_leaf0);

/* System Attributes (SA) packer matching dataset SA_LAYOUTS. */
[[nodiscard]] mb_errno_t mb_zfs_sa_pack(
    uint16_t layout_num, const uint16_t *MB_NONNULL layout_attrs, size_t layout_count,
    const uint64_t sa_registry[MB_NONNULL static MB_ZFS_SA_COUNT],
    const mb_zfs_stat_t *MB_NONNULL st, uint64_t parent_obj, uint64_t gen,
    const char *MB_NULLABLE symlink_target, size_t symlink_len, mb_mut_span_t out_bonus,
    uint16_t *MB_NONNULL out_bonuslen);

/* Minimal in-pool ZIL header, chain, log records & ZILOG2 checksum codec. */
[[nodiscard]] mb_errno_t mb_zfs_parse_zil_hdr(mb_span_t os_raw, mb_zfs_zil_hdr_t *MB_NONNULL out);
void mb_zfs_encode_zil_hdr(const mb_zfs_zil_hdr_t *MB_NONNULL hdr, mb_mut_span_t os_raw);
void mb_zfs_zil_chain_init(mb_mut_span_t blk, uint64_t seq);
[[nodiscard]] mb_errno_t mb_zfs_zil_chain_append(mb_mut_span_t blk, uint64_t txtype, uint64_t txg,
                                                 uint64_t lr_seq, mb_span_t payload);
void mb_zfs_zil_chain_seal(mb_mut_span_t blk, const mb_zfs_cksum_t *MB_NONNULL bp_seed);
[[nodiscard]] bool mb_zfs_zil_chain_verify(mb_span_t blk, const mb_zfs_cksum_t *MB_NONNULL bp_seed,
                                           uint64_t *MB_NULLABLE out_seq,
                                           mb_zfs_blkptr_t *MB_NULLABLE out_next_bp);
[[nodiscard]] mb_errno_t mb_zfs_zil_chain_iter(mb_span_t blk, size_t *MB_NONNULL inout_off,
                                               mb_zfs_zil_rec_t *MB_NONNULL out_rec,
                                               bool *MB_NONNULL out_eof);

#endif /* MB_LIB_ZFS_H */
