/* SPDX-License-Identifier: BSD-2-Clause */
/*
 * Copyright (c) 2026, James R Kane
 *
 * Track Z2 Power-Cut Writer: commits a TXG checkpoint, logs a ZIL-fastpath
 * fsync'd update, prints ===Z2_PC_READY===, and streams active RW writes while
 * the host harness delivers SIGKILL to QEMU mid-write.
 */

#include <errno.h>
#include <fcntl.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/sysctl.h>
#include <unistd.h>

static void die(const char *msg) {
    fprintf(stderr, "z2_powercut_writer FAIL: %s (errno=%d: %s)\n", msg, errno, strerror(errno));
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

int main(int argc, char **argv) {
    if (argc < 3) {
        fprintf(stderr, "usage: %s <mnt> <round>\n", argv[0]);
        return 2;
    }
    const char *mnt = argv[1];
    int round = atoi(argv[2]);
    char path[256], msg[128];

    int32_t one = 1;
    if (sysctlbyname("vfs.zfs.zil.mode", NULL, NULL, &one, sizeof(one)) != 0) {
        die("sysctl vfs.zfs.zil.mode=1");
    }

    /* 1. Committed TXG checkpoint file. */
    snprintf(path, sizeof(path), "%s/pc_txg_r%d.txt", mnt, round);
    int fd = open(path, O_CREAT | O_TRUNC | O_RDWR, 0644);
    if (fd < 0) {
        die("open pc_txg");
    }
    int n = snprintf(msg, sizeof(msg), "TXG_COMMIT_ROUND_%d\n", round);
    write_full(fd, msg, (size_t)n);
    close(fd);

    /* 2. Create ZIL target file and commit both via TXG sync. */
    snprintf(path, sizeof(path), "%s/pc_zil_r%d.txt", mnt, round);
    int zfd = open(path, O_CREAT | O_TRUNC | O_RDWR, 0644);
    if (zfd < 0) {
        die("open pc_zil");
    }
    n = snprintf(msg, sizeof(msg), "ZIL_SEED_ROUND_%d___\n", round);
    write_full(zfd, msg, (size_t)n);
    if (sysctlbyname("vfs.zfs.txg.sync", NULL, NULL, &one, sizeof(one)) != 0) {
        die("sysctl vfs.zfs.txg.sync=1");
    }

    /* 3. Anchor ZIL block (fsync #1), then fast-path ZIL log (fsync #2, NO TXG sync!). */
    if (lseek(zfd, 0, SEEK_SET) != 0) {
        die("lseek zfd 1");
    }
    n = snprintf(msg, sizeof(msg), "ZIL_ANCHOR_ROUND_%d_\n", round);
    write_full(zfd, msg, (size_t)n);
    if (fsync(zfd) != 0) {
        die("fsync zfd anchor");
    }
    if (lseek(zfd, 0, SEEK_SET) != 0) {
        die("lseek zfd 2");
    }
    n = snprintf(msg, sizeof(msg), "ZIL_DURABLE_ROUND_%d_OK\n", round);
    write_full(zfd, msg, (size_t)n);
    if (fsync(zfd) != 0) {
        die("fsync zfd durable");
    }
    close(zfd);

    /* 4. Signal host harness that committed TXG + ZIL fast-path are durable; start heavy writes! */
    printf("===Z2_PC_READY===\n");
    fflush(stdout);

    snprintf(path, sizeof(path), "%s/pc_stream_r%d.bin", mnt, round);
    int sfd = open(path, O_CREAT | O_TRUNC | O_RDWR, 0644);
    if (sfd < 0) {
        die("open pc_stream");
    }
    uint8_t buf[8192];
    for (int iter = 0; iter < 50000; iter++) {
        memset(buf, (iter & 0x7f), sizeof(buf));
        if (lseek(sfd, (off_t)((iter % 16) * 8192), SEEK_SET) < 0) {
            break;
        }
        if (write(sfd, buf, sizeof(buf)) <= 0) {
            break;
        }
        if (round == 1 && (iter & 31) == 31) {
            /* Round 1: trigger mid-flight TXG syncs so SIGKILL can land mid-TXG!
             * Round 2: keep streaming uncommitted writes so SIGKILL exercises ZIL replay! */
            (void)sysctlbyname("vfs.zfs.txg.sync", NULL, NULL, &one, sizeof(one));
        }
    }
    close(sfd);
    return 0;
}
