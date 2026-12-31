/* SPDX-License-Identifier: BSD-2-Clause */
/*
 * Copyright (c) 2026, James R Kane
 *
 * Track Z2 POSIX Read-Write ZFS-Lite exerciser (cross-compiled against stock
 * FreeBSD 16 userland sysroot, executed inside ModernBSD).
 */

#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <sys/sysctl.h>
#include <unistd.h>

static void die(const char *msg) {
    fprintf(stderr, "z2_rw_check FAIL: %s (errno=%d: %s)\n", msg, errno, strerror(errno));
    exit(1);
}

static void write_full(int fd, const void *buf, size_t len) {
    const uint8_t *p = (const uint8_t *)buf;
    size_t off = 0;
    while (off < len) {
        ssize_t n = write(fd, p + off, len - off);
        if (n <= 0) {
            die("write_full");
        }
        off += (size_t)n;
    }
}

static void read_full(int fd, void *buf, size_t len) {
    uint8_t *p = (uint8_t *)buf;
    size_t off = 0;
    while (off < len) {
        ssize_t n = read(fd, p + off, len - off);
        if (n <= 0) {
            die("read_full");
        }
        off += (size_t)n;
    }
}

static void set_sysctl_i32(const char *name, int32_t val) {
    if (sysctlbyname(name, NULL, NULL, &val, sizeof(val)) != 0) {
        die(name);
    }
}

static uint64_t get_sysctl_u64(const char *name) {
    uint64_t v = 0;
    size_t sz = sizeof(v);
    if (sysctlbyname(name, &v, &sz, NULL, 0) != 0) {
        die(name);
    }
    return v;
}

int main(int argc, char **argv) {
    if (argc < 3) {
        fprintf(stderr, "usage: %s <zrw_mnt> <zmirrw_mnt>\n", argv[0]);
        return 2;
    }
    const char *zrw = argv[1];
    const char *zmir = argv[2];
    char p1[512], p2[512];

    /* 1. Multi-block >256 KiB compressible LZ4 write (300 KiB -> 3 x 128 KiB records). */
    snprintf(p1, sizeof(p1), "%s/big_mb.bin", zrw);
    const size_t big_sz = 307200;
    uint8_t *big = malloc(big_sz);
    uint8_t *rd = malloc(big_sz);
    if (!big || !rd) {
        die("malloc big");
    }
    for (size_t i = 0; i < big_sz; i++) {
        big[i] = (uint8_t)(((i / 64) ^ (i & 31)) & 0x7f);
    }
    int fd = open(p1, O_CREAT | O_TRUNC | O_RDWR, 0644);
    if (fd < 0) {
        die("open big_mb.bin");
    }
    write_full(fd, big, big_sz);
    if (lseek(fd, 0, SEEK_SET) != 0) {
        die("lseek big_mb.bin");
    }
    read_full(fd, rd, big_sz);
    if (memcmp(big, rd, big_sz) != 0) {
        die("big_mb.bin readback mismatch");
    }
    close(fd);
    free(big);
    free(rd);

    /* 2. Partial overwrite + ftruncate shrink & extend. */
    snprintf(p1, sizeof(p1), "%s/trunc_test.bin", zrw);
    fd = open(p1, O_CREAT | O_TRUNC | O_RDWR, 0644);
    if (fd < 0) {
        die("open trunc_test.bin");
    }
    uint8_t blk[8192];
    memset(blk, 'A', sizeof(blk));
    write_full(fd, blk, sizeof(blk));
    if (lseek(fd, 4096, SEEK_SET) != 4096) {
        die("lseek trunc");
    }
    write_full(fd, "MODERNBSD_OVERWRITE_OK", 22);
    if (ftruncate(fd, 4118) != 0) {
        die("ftruncate shrink");
    }
    if (ftruncate(fd, 6000) != 0) {
        die("ftruncate extend");
    }
    struct stat st = {};
    if (fstat(fd, &st) != 0 || st.st_size != 6000) {
        die("fstat trunc_test.bin size != 6000");
    }
    uint8_t verify[6000];
    if (lseek(fd, 0, SEEK_SET) != 0) {
        die("lseek trunc read");
    }
    read_full(fd, verify, sizeof(verify));
    if (verify[0] != 'A' || verify[4095] != 'A' ||
        memcmp(verify + 4096, "MODERNBSD_OVERWRITE_OK", 22) != 0 || verify[4118] != 0 ||
        verify[5999] != 0) {
        die("trunc_test.bin content mismatch");
    }
    close(fd);

    /* 3. mmap(PROT_READ|PROT_WRITE, MAP_SHARED) + msync(MS_SYNC). */
    snprintf(p1, sizeof(p1), "%s/mmap_rw.bin", zrw);
    const size_t map_sz = 32768;
    fd = open(p1, O_CREAT | O_TRUNC | O_RDWR, 0644);
    if (fd < 0) {
        die("open mmap_rw.bin");
    }
    if (ftruncate(fd, (off_t)map_sz) != 0) {
        die("ftruncate mmap_rw.bin");
    }
    uint8_t *m = mmap(NULL, map_sz, PROT_READ | PROT_WRITE, MAP_SHARED, fd, 0);
    if (m == MAP_FAILED) {
        die("mmap MAP_SHARED");
    }
    for (size_t i = 0; i < map_sz; i++) {
        m[i] = (uint8_t)((i * 13 + 7) & 0xff);
    }
    if (msync(m, map_sz, MS_SYNC) != 0) {
        die("msync MS_SYNC");
    }
    if (munmap(m, map_sz) != 0) {
        die("munmap");
    }
    uint8_t mchk[32768];
    if (lseek(fd, 0, SEEK_SET) != 0) {
        die("lseek mmap verify");
    }
    read_full(fd, mchk, sizeof(mchk));
    for (size_t i = 0; i < map_sz; i++) {
        if (mchk[i] != (uint8_t)((i * 13 + 7) & 0xff)) {
            die("mmap_rw.bin readback mismatch");
        }
    }
    close(fd);

    /* 4. fsync(2) in Z2a (TXG-sync) mode and Z2b (in-pool ZIL) mode. */
    set_sysctl_i32("vfs.zfs.zil.mode", 0);
    snprintf(p1, sizeof(p1), "%s/fsync_txg.txt", zrw);
    fd = open(p1, O_CREAT | O_TRUNC | O_RDWR, 0644);
    if (fd < 0) {
        die("open fsync_txg.txt");
    }
    write_full(fd, "PRE_SNAP_TXG_SYNC_OK\n", 21);
    if (fsync(fd) != 0) {
        die("fsync Z2a");
    }
    close(fd);

    set_sysctl_i32("vfs.zfs.zil.mode", 1);
    snprintf(p1, sizeof(p1), "%s/fsync_zil.txt", zrw);
    fd = open(p1, O_CREAT | O_TRUNC | O_RDWR, 0644);
    if (fd < 0) {
        die("open fsync_zil.txt");
    }
    write_full(fd, "ZIL_INITIAL_COMMIT\n", 19);
    if (fsync(fd) != 0) {
        die("fsync Z2b create");
    }
    /* Now overwrite existing file -> hits ZIL anchor + fast-path ZIL append! */
    uint64_t zc_before = get_sysctl_u64("vfs.zfs.rw.zil_commits");
    if (lseek(fd, 0, SEEK_SET) != 0) {
        die("lseek fsync_zil 1");
    }
    write_full(fd, "ZIL_ANCHOR_PASS_01\n", 19);
    if (fsync(fd) != 0) {
        die("fsync Z2b anchor");
    }
    if (lseek(fd, 0, SEEK_SET) != 0) {
        die("lseek fsync_zil 2");
    }
    write_full(fd, "ZIL_FASTPATH_OK_02\n", 19);
    if (fsync(fd) != 0) {
        die("fsync Z2b fastpath");
    }
    uint64_t zc_after = get_sysctl_u64("vfs.zfs.rw.zil_commits");
    if (zc_after < zc_before + 2) {
        die("vfs.zfs.rw.zil_commits did not advance on ZIL fsync");
    }
    close(fd);

    /* 5. mkdir + 120-entry FatZAP directory + unlink 10 entries. */
    snprintf(p1, sizeof(p1), "%s/mb_fatdir", zrw);
    if (mkdir(p1, 0755) != 0) {
        die("mkdir mb_fatdir");
    }
    for (int i = 0; i < 120; i++) {
        snprintf(p2, sizeof(p2), "%s/mb_fatdir/entry_%03d.txt", zrw, i);
        fd = open(p2, O_CREAT | O_TRUNC | O_RDWR, 0644);
        if (fd < 0) {
            die("open fatdir entry");
        }
        char line[64];
        int n = snprintf(line, sizeof(line), "MB-FATZAP-ENTRY-%03d\n", i);
        write_full(fd, line, (size_t)n);
        close(fd);
    }
    for (int i = 50; i < 60; i++) {
        snprintf(p2, sizeof(p2), "%s/mb_fatdir/entry_%03d.txt", zrw, i);
        if (unlink(p2) != 0) {
            die("unlink fatdir entry");
        }
    }
    DIR *dir = opendir(p1);
    if (!dir) {
        die("opendir mb_fatdir");
    }
    int count = 0;
    struct dirent *de = NULL;
    while ((de = readdir(dir)) != NULL) {
        if (strcmp(de->d_name, ".") != 0 && strcmp(de->d_name, "..") != 0) {
            count++;
        }
    }
    closedir(dir);
    if (count != 110) {
        fprintf(stderr, "fatdir count=%d expected 110\n", count);
        die("fatdir count mismatch");
    }

    /* 6. rmdir empty dir. */
    snprintf(p1, sizeof(p1), "%s/tmp_empty_dir", zrw);
    if (mkdir(p1, 0755) != 0) {
        die("mkdir tmp_empty_dir");
    }
    if (rmdir(p1) != 0) {
        die("rmdir tmp_empty_dir");
    }

    /* 7. rename (same-dir then cross-dir). */
    snprintf(p1, sizeof(p1), "%s/ren_src.txt", zrw);
    fd = open(p1, O_CREAT | O_TRUNC | O_RDWR, 0644);
    if (fd < 0) {
        die("open ren_src.txt");
    }
    write_full(fd, "RENAMED_CROSS_DIR_OK\n", 21);
    close(fd);
    snprintf(p2, sizeof(p2), "%s/ren_mid.txt", zrw);
    if (rename(p1, p2) != 0) {
        die("rename same-dir");
    }
    snprintf(p1, sizeof(p1), "%s/stock_dir/ren_dst.txt", zrw);
    if (rename(p2, p1) != 0) {
        die("rename cross-dir");
    }

    /* 8. symlink + readlink + hard link. */
    snprintf(p1, sizeof(p1), "%s/mb_sym", zrw);
    if (symlink("stock_base.txt", p1) != 0) {
        die("symlink mb_sym");
    }
    char symbuf[64];
    ssize_t sl = readlink(p1, symbuf, sizeof(symbuf) - 1);
    if (sl <= 0) {
        die("readlink mb_sym");
    }
    symbuf[sl] = '\0';
    if (strcmp(symbuf, "stock_base.txt") != 0) {
        die("readlink target mismatch");
    }

    snprintf(p1, sizeof(p1), "%s/fsync_txg.txt", zrw);
    snprintf(p2, sizeof(p2), "%s/mb_hard", zrw);
    if (link(p1, p2) != 0) {
        die("link mb_hard");
    }
    struct stat s1 = {}, s2 = {};
    if (stat(p1, &s1) != 0 || stat(p2, &s2) != 0 || s1.st_ino != s2.st_ino || s1.st_nlink != 2) {
        die("hardlink stat mismatch");
    }

    /* 9. chmod + chown + stat. */
    snprintf(p1, sizeof(p1), "%s/attr_test.txt", zrw);
    fd = open(p1, O_CREAT | O_TRUNC | O_RDWR, 0600);
    if (fd < 0) {
        die("open attr_test.txt");
    }
    write_full(fd, "ATTR_CHMOD_CHOWN_OK\n", 20);
    close(fd);
    if (chmod(p1, 0640) != 0) {
        die("chmod attr_test.txt");
    }
    if (chown(p1, 1000, 1000) != 0) {
        die("chown attr_test.txt");
    }
    if (stat(p1, &st) != 0 || (st.st_mode & 0777) != 0640 || st.st_uid != 1000 ||
        st.st_gid != 1000) {
        die("attr_test.txt stat mismatch");
    }

    /* 10. Mirror pool RW writes (192 KiB LZ4 + small note). */
    snprintf(p1, sizeof(p1), "%s/mb_mir_file.bin", zmir);
    const size_t mir_sz = 196608;
    uint8_t *mbuf = malloc(mir_sz);
    if (!mbuf) {
        die("malloc mbuf");
    }
    for (size_t i = 0; i < mir_sz; i++) {
        mbuf[i] = (uint8_t)(((i / 128) + (i & 15)) & 0x7f);
    }
    fd = open(p1, O_CREAT | O_TRUNC | O_RDWR, 0644);
    if (fd < 0) {
        die("open mb_mir_file.bin");
    }
    write_full(fd, mbuf, mir_sz);
    close(fd);
    free(mbuf);

    snprintf(p1, sizeof(p1), "%s/mb_mir_note.txt", zmir);
    fd = open(p1, O_CREAT | O_TRUNC | O_RDWR, 0644);
    if (fd < 0) {
        die("open mb_mir_note.txt");
    }
    write_full(fd, "MODERNBSD_MIRROR_RW_OK\n", 23);
    close(fd);

    printf("Z2_RW_CHECK_OK\n");
    return 0;
}
