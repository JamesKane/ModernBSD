# LLD: `ufs`

*Accepted on 2026-12-27.* M3. High-level designs: [11 Files and storage](../design/11-storage.md), [Charter D6](../charter.md#decisions).

**Purpose.** Implement a crash-consistent, FreeBSD-16-compatible UFS2 filesystem (`lib/fs-ufs` pure C23 format/journal library + `services/fs/ufs` kernel VFS driver) and FAT12/16/32 `msdosfs` (`lib/fs-msdos` + `services/fs/msdos`) so ModernBSD boots root directly from UFS2 on `virtio-blk`, mounts EFI System Partitions, and passes bidirectional `fsck_ffs` round trips with stock FreeBSD including after sudden QEMU power cuts.

## C23 Split Architecture

1. **`lib/fs-ufs` (pure C23, zero raw-boundary lines, host-fuzzed):**
   - Exact FreeBSD 16 UFS2 on-disk structures (`FS_UFS2_MAGIC = 0x19540119`, `SBLOCK_UFS2 = 65536`, `struct fs`, `struct cg`, `struct ufs2_dinode`, `struct direct`, `struct jsegrec` / `struct jblkrec` / `struct jmvrec` / `struct jrefrec` / `struct jtrncrec` SU+J records) parsed via explicit bounds-checked little-endian readers/writers — never raw unaligned pointer casts over disk bytes.
   - **FreeBSD 16 check-hashes (`CRC32C` / Castagnoli):** computes and verifies `fs_ckhash` (`FS_METACKHASH` / `CK_SUPERBLOCK`), cylinder group `cg_ckhash` (`CK_CYLGRP`), and `fs_csum` / `cg_cs` summaries so stock FreeBSD 16 `fsck_ffs` and `mount` accept every superblock and cylinder group with zero warnings.
   - **Bitmap & block-map helpers:** fragment/block allocation (`cg_blksfree`), inode bitmap allocation (`cg_inosused`), `cg_initediblk` lazy-init advancement, and direct + single/double/triple indirect block offset math (`NDADDR = 12`, `NIADDR = 3`).
   - **Directory parser/mutator:** FreeBSD `DIRBLKSIZ = 512` chunked directory entries (`d_ino`, `d_reclen`, `d_type`, `d_namlen`, `d_name`), validating `d_reclen` alignment/bounds, splitting/coalescing free space on create/unlink/rename.
   - **SU+J Journal parser & replay engine (`lib/src/ufs_suj.c`):** locates `.sujournal` (from `fs_suj` / `cg` / root `.sujournal` inode when `FS_SUJ` is set), validates `jsegrec` CRC/magic/sequence chain, and replays or cleanly clears uncommitted journal segments on mount so SU+J images created by stock FreeBSD mount cleanly and pass stock `fsck_ffs -p` / `-f`.
2. **`services/fs/ufs` (Layer 5 kernel module, zero raw-boundary lines):**
   - Mounts any GEOM provider (`vtbd0p2`, `gpt/rootfs`, `md0`) via `mb_geom_open`.
   - Uses an L3 page-cache `mb_vm_object_t` for block-device metadata and per-vnode `mb_vm_object_t` for file data (unified `read`/`write`/`mmap` coherency).
   - Implements full `mb_vnode_ops_t` + `mb_fs_ops_t`: `lookup`, `read`, `write`, `create`, `mkdir`, `rmdir`, `unlink`, `rename`, `link`, `symlink` (fast inline symlinks `<= 120` bytes + block symlinks), `readlink`, `readdir`, `getattr`, `setattr` (`chmod`, `chown`, `utimens`, `truncate`), `fsync`, `statfs`, `sync`, `unmount`.
3. **`lib/fs-msdos` + `services/fs/msdos` (FAT12/16/32 for EFI System Partition):**
   - Pure C23 BPB validator (`512`-byte sectors, `0x55AA`, FAT12/16/32 cluster-count detection, FAT table lookup/allocation, 8.3 + VFAT LFN UTF-16LE decoding) in `lib/src/msdos.c`, host-fuzzed.
   - Kernel read/write VFS driver in `services/fs/msdos.c` so ModernBSD can mount `/dev/vtbd0p1` (EFI System Partition) and read/write `/boot/loader.conf` or kernel files.

## Crash Consistency & Power-Cut Durability Protocol

Per the owner's M3 decision, UFS2 guarantees stock `fsck_ffs` cleanliness after sudden QEMU power cuts (`SIGKILL`) via strict ordered metadata writes + `MB_BIO_FLUSH` barriers + FreeBSD 16 check-hashes + SU+J recovery:

1. **Mount:**
   - Read and validate superblock (`SBLOCK_UFS2 = 65536`, fallback `SBLOCK_PIGGY = 262144`), verify `fs_magic == 0x19540119` and `fs_ckhash` (when `FS_METACKHASH` set).
   - If `FS_SUJ` is set and `fs_clean == 0` (or `FS_NEEDSFSCK` is set), run SU+J journal segment validation/replay via `lib/fs-ufs` and reconcile cylinder group summaries before clearing dirty journal state.
   - On RW mount, mark `fs_clean = 0`, recompute `fs_ckhash`, write superblock, and issue `MB_BIO_FLUSH`.
2. **Ordered Metadata Mutations (strict write ordering before visibility):**
   - **File write / extend:** allocate data blocks & update CG bitmap + `cg_ckhash` → write data blocks + flush → write indirect blocks + flush → update inode `di_db`/`di_ib`/`di_blocks`/`di_size` + flush.
   - **Create / mkdir / symlink / link:** allocate & initialize new inode (and `.` / `..` directory block for `mkdir`, updating `cg_ndir`) + flush → insert directory entry into parent directory + flush → update parent `di_nlink`/mtime + superblock `fs_cstotal` + `fs_ckhash`.
   - **Unlink / rmdir:** remove directory entry + flush → decrement target `di_nlink` (and parent `di_nlink` for `rmdir`) + flush → if `di_nlink == 0` and open count `== 0`, free data/indirect blocks and clear inode bitmap + update CG summary/`cg_ckhash` + superblock `fs_cstotal`/`fs_ckhash` + flush.
   - **Rename:** link destination (flushing new directory entry first so the file is never orphaned mid-crash), then unlink source and reclaim replaced target if any.
   - **SU+J consistency:** when mounted on an image with `FS_SUJ`, metadata updates maintain valid SU+J checkpoint/empty journal invariants (`fs_clean`, `fs_flags`, `cg_ckhash`, `fs_ckhash`) so stock `fsck_ffs -p` sees zero inconsistent refs or orphan inodes.
3. **`fsync(2)` / `sync(2)` / clean `unmount`:**
   - Flushes all dirty file pages via `mb_pcache_sync`, flushes inode/CG/superblock buffers, updates `fs_cstotal`/`fs_ckhash`, sets `fs_clean = 1` on unmount/readonly transition, and issues `MB_BIO_FLUSH`.

## Lock-Rank Ordering

- `MB_RANK_VFS (14)` protects mount-level UFS allocation/metadata serialization (`ufs_mount->meta_lock`) and per-vnode state; strictly ordered above `MB_RANK_OBJECT (30)` and `MB_RANK_FRAMES (50)`.
- Disk I/O (`mb_geom_io`) runs without holding spinlocks (uses sleepable mutex `mb_slock_t` for mount metadata serialization so I/O can block cleanly on 4 CPUs).

## Verification

- **Host unit tests (`tests/test_lib.c`):** superblock CRC32C check-hash round-trip against stock `makefs -t ffs` images, CG bitmap/summary invariants, directory entry pack/split/remove, SU+J segment parsing/replay, and FAT12/16/32 BPB + LFN decoding.
- **`libFuzzer` targets (`tests/fuzz/`):** `fuzz_ufs_superblock`, `fuzz_ufs_dir`, `fuzz_ufs_suj`, `fuzz_msdos_bpb`, and `fuzz_geom_gpt_mbr` run under ASan/UBSan on seed corpora + 100k+ iterations in `./mb disktest`.
- **Bidirectional QEMU round trips with stock FreeBSD (`./mb disktest`):**
  1. Stock FreeBSD creates UFS2 disk (and SU+J disk) → ModernBSD boots root from it, creates/modifies/renames/unlinks files & dirs, runs `fsync`, mounts & reads/writes ESP `msdosfs` → Stock FreeBSD boots and runs `fsck_ffs -f -n` (must report `FILE SYSTEM IS CLEAN` with exit 0) and verifies contents!
  2. ModernBSD writes continuously to UFS2 while QEMU is killed (`SIGKILL`) at random millisecond intervals across multiple power-cut cycles → Stock FreeBSD runs `fsck_ffs -p` + `fsck_ffs -f -n` (must recover cleanly with zero fatal errors and preserve all `fsync`'d files!).

## Non-Goals

- UFS1 (`FS_UFS1_MAGIC`) write support (read-only recognition only; FreeBSD 16 defaults to UFS2).
- POSIX.1e/NFSv4 extended attributes & ACLs (M4).
- Live snapshots (`mksnap_ffs` — Track C).
