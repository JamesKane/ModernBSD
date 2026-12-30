/* SPDX-License-Identifier: BSD-2-Clause */
/* Copyright (c) 2026, James R Kane */
/*
 * Track K1 Live In-Guest Verification Suite (cross-compiled for FreeBSD 16
 * amd64/arm64/riscv64 with -pthread):
 *   1. Preloaded mb_preload_drv.ko via stock loader.efi (/dev/mb_preload0 + kldunload)
 *   2. Strict build-time ABI fingerprint rejection (mb_bad_abi.ko -> ENOEXEC)
 *   3. Dynamic driver load (mb_sample_drv.ko) + kldstat/kldfind/modfind/modstat/kldsym
 *   4. Dependent module load (mb_dep_drv.ko) + cross-module call + EBUSY protection
 *   5. Load & unload native C23 driver under 4-thread active /dev/mb_kmod0 I/O load
 *   6. Load & unload native C23 filesystem (mb_sample_fs.ko / mbfs) under 4-thread load
 *      (EBUSY on normal unload while mounted; clean forced kldunload -f under load;
 *       reload + clean umount + kldunload)
 */

#include <errno.h>
#include <fcntl.h>
#include <pthread.h>
#include <stdatomic.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/linker.h>
#include <sys/module.h>
#include <sys/mount.h>
#include <sys/stat.h>
#include <sys/sysctl.h>
#include <sys/uio.h>
#include <unistd.h>

#define MB_KMOD_IOC_PING _IOWR('K', 1, uint32_t)

static void fail(const char *msg) {
    fprintf(stderr, "FAIL: %s (errno=%d: %s)\n", msg, errno, strerror(errno));
    exit(1);
}

static uint32_t sysctl_u32(const char *name) {
    uint32_t v = 0;
    size_t len = sizeof(v);
    if (sysctlbyname(name, &v, &len, NULL, 0) != 0) {
        fail(name);
    }
    return v;
}

static uint64_t sysctl_u64(const char *name) {
    uint64_t v = 0;
    size_t len = sizeof(v);
    if (sysctlbyname(name, &v, &len, NULL, 0) != 0) {
        fail(name);
    }
    return v;
}

static int mount_mbfs(const char *mp) {
    struct iovec iov[6];
    iov[0].iov_base = (void *)"fstype";
    iov[0].iov_len = 7;
    iov[1].iov_base = (void *)"mbfs";
    iov[1].iov_len = 5;
    iov[2].iov_base = (void *)"fspath";
    iov[2].iov_len = 7;
    iov[3].iov_base = (void *)mp;
    iov[3].iov_len = strlen(mp) + 1;
    iov[4].iov_base = (void *)"from";
    iov[4].iov_len = 5;
    iov[5].iov_base = (void *)"mbfs";
    iov[5].iov_len = 5;
    return nmount(iov, 6, 0);
}

/* ---------------- Concurrent Driver Stress Workers ---------------- */

static atomic_uint g_drv_ok = 0;
static atomic_uint g_drv_enxio = 0;
static atomic_bool g_drv_stop = false;

static void *drv_stress_worker(void *arg) {
    int id = (int)(intptr_t)arg;
    int fd = open("/dev/mb_kmod0", O_RDWR);
    if (fd < 0) {
        return NULL;
    }
    char wbuf[64], rbuf[64];
    snprintf(wbuf, sizeof(wbuf), "worker-%d-payload", id);
    for (int i = 0; i < 4000; i++) {
        ssize_t nw = write(fd, wbuf, strlen(wbuf));
        if (nw < 0) {
            if (errno == ENXIO) {
                atomic_fetch_add(&g_drv_enxio, 1);
                if (atomic_load(&g_drv_stop)) {
                    break;
                }
            }
            continue;
        }
        ssize_t nr = read(fd, rbuf, sizeof(rbuf));
        if (nr < 0) {
            if (errno == ENXIO) {
                atomic_fetch_add(&g_drv_enxio, 1);
                if (atomic_load(&g_drv_stop)) {
                    break;
                }
            }
            continue;
        }
        uint32_t ping = (uint32_t)(id * 1000 + i);
        if (ioctl(fd, MB_KMOD_IOC_PING, &ping) != 0) {
            if (errno == ENXIO) {
                atomic_fetch_add(&g_drv_enxio, 1);
                if (atomic_load(&g_drv_stop)) {
                    break;
                }
            }
            continue;
        }
        atomic_fetch_add(&g_drv_ok, 1);
        if (atomic_load(&g_drv_stop) && i > 1000) {
            break;
        }
    }
    close(fd);
    return NULL;
}

/* ---------------- Concurrent Filesystem Stress Workers ---------------- */

static atomic_uint g_fs_ok = 0;
static atomic_uint g_fs_enxio = 0;
static atomic_bool g_fs_stop = false;

static void *fs_stress_worker(void *arg) {
    int id = (int)(intptr_t)arg;
    char fpath[128];
    snprintf(fpath, sizeof(fpath), "/mnt/mbfs/w%d.dat", id);
    int fd = open(fpath, O_CREAT | O_RDWR, 0644);
    if (fd < 0) {
        return NULL;
    }
    char wbuf[64], rbuf[64];
    snprintf(wbuf, sizeof(wbuf), "mbfs-worker-%d", id);
    for (int i = 0; i < 4000; i++) {
        if (lseek(fd, 0, SEEK_SET) < 0) {
            if (errno == ENXIO) {
                atomic_fetch_add(&g_fs_enxio, 1);
                if (atomic_load(&g_fs_stop)) {
                    break;
                }
            }
        }
        ssize_t nw = write(fd, wbuf, strlen(wbuf));
        if (nw < 0) {
            if (errno == ENXIO || errno == EBADF) {
                atomic_fetch_add(&g_fs_enxio, 1);
                if (atomic_load(&g_fs_stop)) {
                    break;
                }
            }
            continue;
        }
        (void)lseek(fd, 0, SEEK_SET);
        ssize_t nr = read(fd, rbuf, sizeof(rbuf) - 1);
        if (nr < 0) {
            if (errno == ENXIO || errno == EBADF) {
                atomic_fetch_add(&g_fs_enxio, 1);
                if (atomic_load(&g_fs_stop)) {
                    break;
                }
            }
            continue;
        }
        atomic_fetch_add(&g_fs_ok, 1);
        if (atomic_load(&g_fs_stop) && i > 1000) {
            break;
        }
    }
    close(fd);
    return NULL;
}

int main(void) {
    /* 0. Verify foreign_modules is empty and ABI hash is published. */
    char foreign[64] = "sentinel";
    size_t flen = sizeof(foreign);
    if (sysctlbyname("kern.mb.foreign_modules", foreign, &flen, NULL, 0) != 0 ||
        foreign[0] != '\0') {
        fail("kern.mb.foreign_modules must be empty");
    }
    uint64_t abi_hash = sysctl_u64("kern.mb.modules.abi_hash");
    if (abi_hash == 0ULL) {
        fail("kern.mb.modules.abi_hash is zero");
    }
    printf("kld: abi_hash=0x%016llx foreign_modules=\"%s\"\n", (unsigned long long)abi_hash,
           foreign);

    /* 1. Verify preloaded mb_preload_drv.ko via loader.efi! */
    int pre_fid = kldfind("mb_preload_drv");
    if (pre_fid <= 1) {
        fail("mb_preload_drv was not preloaded by loader.efi");
    }
    struct kld_file_stat kst = { .version = sizeof(kst) };
    if (kldstat(pre_fid, &kst) != 0 || kst.id != pre_fid || kst.size == 0) {
        fail("kldstat on preloaded mb_preload_drv");
    }
    int pfd = open("/dev/mb_preload0", O_RDONLY);
    if (pfd < 0) {
        fail("open /dev/mb_preload0");
    }
    char pbuf[128] = {};
    ssize_t pn = read(pfd, pbuf, sizeof(pbuf) - 1);
    close(pfd);
    if (pn <= 0 || strstr(pbuf, "ModernBSD preloaded native C23 module OK") == NULL) {
        fail("unexpected /dev/mb_preload0 banner");
    }
    if (kldunload(pre_fid) != 0) {
        fail("kldunload preloaded mb_preload_drv");
    }
    if (open("/dev/mb_preload0", O_RDONLY) >= 0 || errno != ENOENT) {
        fail("/dev/mb_preload0 survived unload");
    }
    printf("kld: preloaded mb_preload_drv.ko verified & unloaded (ledger_rem=%u)\n",
           (unsigned)sysctl_u32("kern.mb.modules.last_unload_ledger_rem"));

    /* 2. Verify strict build-time ABI fingerprint rejection on mb_bad_abi.ko! */
    uint64_t rej_before = sysctl_u64("kern.mb.modules.abi_rejections");
    if (kldload("mb_bad_abi") >= 0 || errno != ENOEXEC) {
        fail("mb_bad_abi should have been rejected with ENOEXEC");
    }
    uint64_t rej_after = sysctl_u64("kern.mb.modules.abi_rejections");
    if (rej_after != rej_before + 1ULL) {
        fail("abi_rejections counter did not increment");
    }
    printf("kld: mb_bad_abi.ko strictly rejected with ENOEXEC (abi_rejections=%llu)\n",
           (unsigned long long)rej_after);

    /* 3. Dynamic load of mb_sample_drv.ko + kldsym + dependent mb_dep_drv.ko. */
    int drv_fid = kldload("mb_sample_drv");
    if (drv_fid <= 1) {
        fail("kldload mb_sample_drv");
    }
    if (kldfind("mb_sample_drv") != drv_fid) {
        fail("kldfind mb_sample_drv mismatch");
    }
    int drv_mid = modfind("mb_sample_drv");
    if (drv_mid <= 0) {
        fail("modfind mb_sample_drv");
    }
    struct module_stat mst = { .version = sizeof(mst) };
    if (modstat(drv_mid, &mst) != 0 || strcmp(mst.name, "mb_sample_drv") != 0) {
        fail("modstat mb_sample_drv");
    }
    struct kld_sym_lookup sym = {
        .version = sizeof(sym),
        .symname = "mb_sample_drv_ping",
    };
    if (kldsym(drv_fid, KLDSYM_LOOKUP, &sym) != 0 || sym.symvalue == 0UL) {
        fail("kldsym mb_sample_drv_ping");
    }
    printf("kld: loaded mb_sample_drv (fid=%d mid=%d ping_sym=0x%lx)\n", drv_fid, drv_mid,
           (unsigned long)sym.symvalue);

    /* Load dependent module calling mb_sample_drv_ping across modules. */
    int dep_fid = kldload("mb_dep_drv");
    if (dep_fid <= 1) {
        fail("kldload mb_dep_drv");
    }
    int dfd = open("/dev/mb_dep0", O_RDONLY);
    if (dfd < 0) {
        fail("open /dev/mb_dep0");
    }
    char dbuf[64] = {};
    ssize_t dn = read(dfd, dbuf, sizeof(dbuf) - 1);
    close(dfd);
    if (dn <= 0 || strstr(dbuf, "dep_ping=0x") == NULL) {
        fail("/dev/mb_dep0 cross-module call failed");
    }
    /* Unloading parent while dependent is live MUST fail with EBUSY! */
    if (kldunload(drv_fid) == 0 || errno != EBUSY) {
        fail("kldunload mb_sample_drv should fail EBUSY while mb_dep_drv is live");
    }
    if (kldunload(dep_fid) != 0) {
        fail("kldunload mb_dep_drv");
    }
    printf("kld: mb_dep_drv cross-module call & EBUSY dep protection OK (%s)\n", dbuf);

    /* 4. Unload native C23 driver under 4-thread active /dev/mb_kmod0 I/O load! */
    pthread_t drv_th[4];
    for (int i = 0; i < 4; i++) {
        if (pthread_create(&drv_th[i], NULL, drv_stress_worker, (void *)(intptr_t)i) != 0) {
            fail("pthread_create drv_stress_worker");
        }
    }
    while (atomic_load(&g_drv_ok) < 40) {
        usleep(1000);
    }
    atomic_store(&g_drv_stop, true);
    if (kldunload(drv_fid) != 0) {
        fail("kldunload mb_sample_drv under active 4-thread load");
    }
    for (int i = 0; i < 4; i++) {
        pthread_join(drv_th[i], NULL);
    }
    uint32_t drv_rem = sysctl_u32("kern.mb.modules.last_unload_ledger_rem");
    if (drv_rem != 0U) {
        fail("driver unload left non-zero lease ledger");
    }
    /* Verify clean reload & unload after stress unload. */
    int drv_fid2 = kldload("mb_sample_drv");
    if (drv_fid2 <= 1 || kldunload(drv_fid2) != 0) {
        fail("mb_sample_drv reload+unload after stress");
    }
    printf("kld: driver unload under 4-thread load OK (ok=%u enxio=%u ledger_rem=%u)\n",
           atomic_load(&g_drv_ok), atomic_load(&g_drv_enxio), (unsigned)drv_rem);

    /* 5. Load & unload native C23 filesystem (mbfs) under 4-thread active load! */
    int fs_fid = kldload("mb_sample_fs");
    if (fs_fid <= 1) {
        fail("kldload mb_sample_fs");
    }
    (void)mkdir("/mnt", 0755);
    (void)mkdir("/mnt/mbfs", 0755);
    if (mount_mbfs("/mnt/mbfs") != 0) {
        fail("nmount mbfs");
    }
    /* Normal unload while mounted MUST fail with EBUSY! */
    if (kldunload(fs_fid) == 0 || errno != EBUSY) {
        fail("normal kldunload mb_sample_fs should fail EBUSY while mounted");
    }

    pthread_t fs_th[4];
    for (int i = 0; i < 4; i++) {
        if (pthread_create(&fs_th[i], NULL, fs_stress_worker, (void *)(intptr_t)i) != 0) {
            fail("pthread_create fs_stress_worker");
        }
    }
    while (atomic_load(&g_fs_ok) < 40) {
        usleep(1000);
    }
    atomic_store(&g_fs_stop, true);
    /* Forced unload under active 4-thread file I/O load! */
    if (kldunloadf(fs_fid, LINKER_UNLOAD_FORCE) != 0) {
        fail("kldunloadf(FORCE) mb_sample_fs under active load");
    }
    for (int i = 0; i < 4; i++) {
        pthread_join(fs_th[i], NULL);
    }
    uint32_t fs_rem = sysctl_u32("kern.mb.modules.last_unload_ledger_rem");
    if (fs_rem != 0U) {
        fail("fs unload left non-zero lease ledger");
    }
    printf("kld: mbfs forced unload under 4-thread load OK (ok=%u enxio=%u ledger_rem=%u)\n",
           atomic_load(&g_fs_ok), atomic_load(&g_fs_enxio), (unsigned)fs_rem);

    /* Reload mbfs, mount, verify file R/W, clean unmount, and clean normal kldunload! */
    int fs_fid2 = kldload("mb_sample_fs");
    if (fs_fid2 <= 1) {
        fail("reload mb_sample_fs");
    }
    if (mount_mbfs("/mnt/mbfs") != 0) {
        fail("remount mbfs");
    }
    int fd = open("/mnt/mbfs/hello.txt", O_CREAT | O_RDWR, 0644);
    if (fd < 0) {
        fail("create /mnt/mbfs/hello.txt");
    }
    const char *msg = "hello from loadable mbfs.ko";
    if (write(fd, msg, strlen(msg)) != (ssize_t)strlen(msg)) {
        fail("write /mnt/mbfs/hello.txt");
    }
    (void)lseek(fd, 0, SEEK_SET);
    char checkbuf[64] = {};
    if (read(fd, checkbuf, sizeof(checkbuf) - 1) != (ssize_t)strlen(msg) ||
        strcmp(checkbuf, msg) != 0) {
        fail("read back /mnt/mbfs/hello.txt");
    }
    close(fd);
    if (unmount("/mnt/mbfs", 0) != 0) {
        fail("clean unmount /mnt/mbfs");
    }
    if (kldunload(fs_fid2) != 0) {
        fail("clean kldunload mb_sample_fs after unmount");
    }
    printf("kld: mbfs reload + R/W + clean umount + clean kldunload OK\n");
    printf("=== TRACK_K_MOD_OK ===\n");
    return 0;
}
