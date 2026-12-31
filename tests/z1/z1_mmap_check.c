/* SPDX-License-Identifier: BSD-2-Clause */
/* Copyright (c) 2026, James R Kane */
/*
 * Track Z1 userspace mmap(2) + read(2) coherency and RO EROFS verifier.
 */

#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <unistd.h>

static int check_mmap_file(const char *path) {
    int fd = open(path, O_RDONLY);
    if (fd < 0) {
        fprintf(stderr, "z1_mmap_check: open(%s) failed: %s\n", path, strerror(errno));
        return 1;
    }
    struct stat st = {};
    if (fstat(fd, &st) != 0 || st.st_size <= 0) {
        fprintf(stderr, "z1_mmap_check: fstat(%s) failed\n", path);
        close(fd);
        return 1;
    }
    size_t sz = (size_t)st.st_size;
    unsigned char *rbuf = malloc(sz);
    if (rbuf == NULL) {
        close(fd);
        return 1;
    }
    size_t off = 0;
    while (off < sz) {
        ssize_t n = read(fd, rbuf + off, sz - off);
        if (n <= 0) {
            fprintf(stderr, "z1_mmap_check: read(%s) short\n", path);
            free(rbuf);
            close(fd);
            return 1;
        }
        off += (size_t)n;
    }
    void *mp = mmap(NULL, sz, PROT_READ, MAP_PRIVATE, fd, 0);
    if (mp == MAP_FAILED) {
        fprintf(stderr, "z1_mmap_check: mmap(%s) failed: %s\n", path, strerror(errno));
        free(rbuf);
        close(fd);
        return 1;
    }
    if (memcmp(mp, rbuf, sz) != 0) {
        fprintf(stderr, "z1_mmap_check: mmap != read on %s\n", path);
        munmap(mp, sz);
        free(rbuf);
        close(fd);
        return 1;
    }
    munmap(mp, sz);
    free(rbuf);
    close(fd);
    return 0;
}

int main(void) {
    if (check_mmap_file("/mnt/zsingle/big_lz4.bin") != 0) {
        return 1;
    }
    if (check_mmap_file("/mnt/zstd_b3/zstd_big.bin") != 0) {
        return 1;
    }
    if (check_mmap_file("/mnt/zmirror/mirror_payload.bin") != 0) {
        return 1;
    }

    /* Verify RO enforcement returns EROFS on write attempt. */
    int wfd = open("/mnt/zsingle/should_fail.txt", O_CREAT | O_WRONLY, 0644);
    if (wfd >= 0 || errno != EROFS) {
        fprintf(stderr, "z1_mmap_check: expected EROFS on RO ZFS mount (fd=%d errno=%d)\n", wfd,
                errno);
        if (wfd >= 0) {
            close(wfd);
        }
        return 1;
    }

    printf("Z1_MMAP_AND_EROFS_OK\n");
    return 0;
}
