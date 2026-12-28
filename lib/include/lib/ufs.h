/* SPDX-License-Identifier: BSD-2-Clause */
/* Copyright (c) 2026, James R Kane */
/*
 * Layer 2 pure C23 FreeBSD 16 UFS2 format, CRC32C check-hash, cylinder-group,
 * directory, and SU+J journal library (docs/lld/ufs.md). Zero raw-boundary lines.
 */

#ifndef MB_LIB_UFS_H
#define MB_LIB_UFS_H

#include <mb/types.h>

constexpr uint32_t MB_UFS2_MAGIC = 0x19540119U;
constexpr uint32_t MB_UFS1_MAGIC = 0x00011954U;
constexpr uint32_t MB_UFS_CG_MAGIC = 0x00090255U;

constexpr uint64_t MB_UFS2_SBLOCK_LOC = 65536ULL;
constexpr uint64_t MB_UFS2_SBLOCK_PIGGY = 262144ULL;
constexpr size_t MB_UFS_SBLOCK_SIZE = 8192U;
constexpr size_t MB_UFS_SBLOCK_STRUCT_SIZE = 1376U;
constexpr size_t MB_UFS2_DINODE_SIZE = 256U;
constexpr size_t MB_UFS_DIRBLKSIZ = 512U;
constexpr size_t MB_UFS_NDADDR = 12U;
constexpr size_t MB_UFS_NIADDR = 3U;
constexpr uint32_t MB_UFS_ROOTINO = 2U;

/* FreeBSD fs_flags bits (sys/ufs/ffs/fs.h). */
constexpr uint32_t MB_UFS_FLAG_UNCLEAN = 0x00000001U;
constexpr uint32_t MB_UFS_FLAG_DOSOFTDEP = 0x00000002U;
constexpr uint32_t MB_UFS_FLAG_NEEDSFSCK = 0x00000004U;
constexpr uint32_t MB_UFS_FLAG_SUJ = 0x00000008U;
constexpr uint32_t MB_UFS_FLAG_METACKHASH = 0x00000200U;

/* FreeBSD fs_metackhash bits (sys/ufs/ffs/fs.h). */
constexpr uint32_t MB_UFS_CK_SUPERBLOCK = 0x0001U;
constexpr uint32_t MB_UFS_CK_CYLGRP = 0x0002U;
constexpr uint32_t MB_UFS_CK_INODE = 0x0004U;

/* FreeBSD SU+J journal record opcodes. */
constexpr size_t MB_UFS_JREC_SIZE = 32U;
enum mb_ufs_jop : uint32_t {
    MB_UFS_JOP_UNKNOWN = 0U,
    MB_UFS_JOP_ADDREF = 1U,
    MB_UFS_JOP_REMREF = 2U,
    MB_UFS_JOP_NEWBLK = 3U,
    MB_UFS_JOP_FREEBLK = 4U,
    MB_UFS_JOP_MVREF = 5U,
    MB_UFS_JOP_TRUNC = 6U,
    MB_UFS_JOP_SYNC = 7U,
};

typedef struct {
    int32_t cs_ndir;
    int32_t cs_nbfree;
    int32_t cs_nifree;
    int32_t cs_nffree;
} mb_ufs_csum_t;

typedef struct {
    int64_t cs_ndir;
    int64_t cs_nbfree;
    int64_t cs_nifree;
    int64_t cs_nffree;
    int64_t cs_numclusters;
} mb_ufs_csum_total_t;

typedef struct {
    int32_t sblkno;
    int32_t cblkno;
    int32_t iblkno;
    int32_t dblkno;
    uint32_t ncg;
    int32_t bsize;
    int32_t fsize;
    int32_t frag;
    int32_t bshift;
    int32_t fshift;
    int32_t fragshift;
    int32_t fsbtodb;
    int32_t sbsize;
    int32_t nindir;
    uint32_t inopb;
    int32_t cssize;
    int32_t cgsize;
    uint32_t ipg;
    int32_t fpg;
    int8_t fmod;
    int8_t clean;
    int8_t ronly;
    uint8_t old_flags;
    char volname[32];
    int64_t unrefs;
    int64_t metaspace;
    int64_t sblockloc;
    mb_ufs_csum_total_t cstotal;
    int64_t time;
    int64_t size; /* total fragments */
    int64_t dsize;
    int64_t csaddr; /* fragment addr of cg summary area */
    int64_t mtime;
    int32_t sujfree;
    uint32_t ckhash;
    uint32_t metackhash;
    uint32_t flags;
    int32_t contigsumsize;
    int32_t maxsymlinklen;
    uint64_t maxfilesize;
    int32_t state;
    uint32_t magic;
} mb_ufs_sb_t;

typedef struct {
    uint32_t cgx;
    uint32_t ndblk;
    mb_ufs_csum_t cs;
    uint32_t rotor;
    uint32_t frotor;
    uint32_t irotor;
    uint32_t frsum[8];
    uint32_t iusedoff;
    uint32_t freeoff;
    uint32_t nextfreeoff;
    uint32_t clustersumoff;
    uint32_t clusteroff;
    uint32_t nclusterblks;
    uint32_t niblk;
    uint32_t initediblk;
    uint32_t unrefs;
    uint32_t ckhash;
    int64_t time;
} mb_ufs_cg_hdr_t;

typedef struct {
    uint16_t mode;
    uint16_t nlink;
    uint32_t uid;
    uint32_t gid;
    uint32_t blksize;
    uint64_t size;
    uint64_t blocks; /* 512-byte blocks */
    int64_t atime;
    int64_t mtime;
    int64_t ctime;
    int64_t birthtime;
    int32_t mtimensec;
    int32_t atimensec;
    int32_t ctimensec;
    int32_t birthnsec;
    uint32_t gen;
    uint32_t kernflags;
    uint32_t flags;
    uint32_t extsize;
    int64_t extb[2];
    int64_t db[MB_UFS_NDADDR];
    int64_t ib[MB_UFS_NIADDR];
    uint8_t shortlink[120];
    uint64_t modrev;
    uint32_t freelink;
    uint32_t ckhash;
} mb_ufs2_dinode_t;

typedef struct {
    uint32_t ino;
    uint16_t reclen;
    uint8_t type;
    uint8_t namlen;
    char name[256];
} mb_ufs_dirent_t;

typedef struct {
    uint64_t seq;
    uint64_t oldest;
    uint16_t cnt;
    uint16_t blocks;
    uint32_t crc;
    int64_t time;
} mb_ufs_jseg_t;

typedef struct {
    enum mb_ufs_jop op;
    uint32_t ino;
    uint32_t parent;
    uint16_t nlink;
    uint16_t mode;
    int64_t diroff;
    int64_t blkno;
    int64_t lbn;
    uint16_t frags;
    int64_t trunc_size;
} mb_ufs_jrec_t;

/* Castagnoli CRC32C matching FreeBSD's calculate_crc32c(0xffffffffU, buf, len). */
uint32_t mb_crc32c_raw(uint32_t init, const uint8_t *MB_NONNULL data, size_t len);

/* Superblock decode/encode/hash (operates on 8192-byte superblock buffer). */
[[nodiscard]] mb_errno_t mb_ufs_sb_parse(mb_span_t raw, mb_ufs_sb_t *MB_NONNULL out);
void mb_ufs_sb_encode(const mb_ufs_sb_t *MB_NONNULL sb, uint8_t *MB_NONNULL raw, size_t raw_len);
uint32_t mb_ufs_sb_calc_ckhash(const uint8_t *MB_NONNULL raw, size_t sbsize);

/* Address calculations (fragment units -> byte offsets). */
static inline uint64_t mb_ufs_fsb_to_bytes(const mb_ufs_sb_t *MB_NONNULL sb, int64_t fsb) {
    return (uint64_t)fsb * (uint64_t)sb->fsize;
}
static inline int64_t mb_ufs_cg_base(const mb_ufs_sb_t *MB_NONNULL sb, uint32_t cg) {
    return (int64_t)cg * (int64_t)sb->fpg;
}
static inline int64_t mb_ufs_cg_tod(const mb_ufs_sb_t *MB_NONNULL sb, uint32_t cg) {
    return mb_ufs_cg_base(sb, cg) + sb->cblkno;
}
static inline int64_t mb_ufs_cg_imin(const mb_ufs_sb_t *MB_NONNULL sb, uint32_t cg) {
    return mb_ufs_cg_base(sb, cg) + sb->iblkno;
}
static inline int64_t mb_ufs_cg_dmin(const mb_ufs_sb_t *MB_NONNULL sb, uint32_t cg) {
    return mb_ufs_cg_base(sb, cg) + sb->dblkno;
}
static inline uint32_t mb_ufs_ino_to_cg(const mb_ufs_sb_t *MB_NONNULL sb, uint32_t ino) {
    return ino / sb->ipg;
}
static inline int64_t mb_ufs_ino_to_fsba(const mb_ufs_sb_t *MB_NONNULL sb, uint32_t ino) {
    uint32_t cg = ino / sb->ipg;
    uint32_t off = ino % sb->ipg;
    return mb_ufs_cg_imin(sb, cg) + (int64_t)(off / sb->inopb) * (int64_t)sb->frag;
}
static inline uint32_t mb_ufs_ino_to_fsbo(const mb_ufs_sb_t *MB_NONNULL sb, uint32_t ino) {
    return ino % sb->inopb;
}

/* Cylinder group parse/encode/hash & bitmap allocators. */
[[nodiscard]] mb_errno_t mb_ufs_cg_parse(const mb_ufs_sb_t *MB_NONNULL sb, mb_span_t raw,
                                         mb_ufs_cg_hdr_t *MB_NONNULL out);
void mb_ufs_cg_encode_hdr(const mb_ufs_sb_t *MB_NONNULL sb, const mb_ufs_cg_hdr_t *MB_NONNULL hdr,
                          uint8_t *MB_NONNULL raw, size_t raw_len);
void mb_ufs_cg_update_ckhash(const mb_ufs_sb_t *MB_NONNULL sb, uint8_t *MB_NONNULL raw,
                             size_t raw_len);
bool mb_ufs_cg_alloc_inode(const mb_ufs_sb_t *MB_NONNULL sb, mb_ufs_cg_hdr_t *MB_NONNULL hdr,
                           uint8_t *MB_NONNULL raw, size_t raw_len, bool is_dir,
                           uint32_t *MB_NONNULL out_ino, bool *MB_NONNULL out_needs_zero_iblk);
bool mb_ufs_cg_free_inode(const mb_ufs_sb_t *MB_NONNULL sb, mb_ufs_cg_hdr_t *MB_NONNULL hdr,
                          uint8_t *MB_NONNULL raw, size_t raw_len, uint32_t ino, bool is_dir);
bool mb_ufs_cg_alloc_block(const mb_ufs_sb_t *MB_NONNULL sb, mb_ufs_cg_hdr_t *MB_NONNULL hdr,
                           uint8_t *MB_NONNULL raw, size_t raw_len, int64_t *MB_NONNULL out_fsb);
bool mb_ufs_cg_alloc_frags(const mb_ufs_sb_t *MB_NONNULL sb, mb_ufs_cg_hdr_t *MB_NONNULL hdr,
                           uint8_t *MB_NONNULL raw, size_t raw_len, uint32_t nfrags,
                           int64_t *MB_NONNULL out_fsb);
bool mb_ufs_cg_free_frags(const mb_ufs_sb_t *MB_NONNULL sb, mb_ufs_cg_hdr_t *MB_NONNULL hdr,
                          uint8_t *MB_NONNULL raw, size_t raw_len, int64_t fsb, uint32_t nfrags);

/* UFS2 dinode decode/encode/hash. */
[[nodiscard]] mb_errno_t mb_ufs2_dinode_parse(const mb_ufs_sb_t *MB_NONNULL sb, mb_span_t raw,
                                              mb_ufs2_dinode_t *MB_NONNULL out);
void mb_ufs2_dinode_encode(const mb_ufs_sb_t *MB_NONNULL sb,
                           const mb_ufs2_dinode_t *MB_NONNULL ino, uint8_t *MB_NONNULL raw,
                           size_t raw_len);

/* Directory block parsing and mutation (512-byte DIRBLKSIZ chunks). */
[[nodiscard]] mb_errno_t mb_ufs_dir_next(mb_span_t dir_data, size_t *MB_NONNULL io_offset,
                                         mb_ufs_dirent_t *MB_NONNULL out);
[[nodiscard]] mb_errno_t mb_ufs_dir_find(mb_span_t dir_data, const char *MB_NONNULL name,
                                         size_t name_len, mb_ufs_dirent_t *MB_NONNULL out);
void mb_ufs_dir_init_empty(uint8_t *MB_NONNULL block512, uint32_t self_ino, uint32_t parent_ino);
void mb_ufs_dir_init_blank_chunk(uint8_t *MB_NONNULL chunk512);
bool mb_ufs_dir_insert(uint8_t *MB_NONNULL dir_data, size_t dir_len, uint32_t ino, uint8_t dtype,
                       const char *MB_NONNULL name, size_t name_len);
bool mb_ufs_dir_remove(uint8_t *MB_NONNULL dir_data, size_t dir_len, const char *MB_NONNULL name,
                       size_t name_len, uint32_t *MB_NULLABLE out_ino);

/* SU+J journal segment validation & record decoding (host-fuzzed). */
[[nodiscard]] mb_errno_t mb_ufs_suj_parse_seg(mb_span_t seg_block, mb_ufs_jseg_t *MB_NONNULL out);
[[nodiscard]] mb_errno_t mb_ufs_suj_parse_rec(mb_span_t rec32, mb_ufs_jrec_t *MB_NONNULL out);

#endif /* MB_LIB_UFS_H */
