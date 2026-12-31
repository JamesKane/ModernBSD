/* SPDX-License-Identifier: BSD-2-Clause */
/* Copyright (c) 2026, James R Kane */
/*
 * M9 RISC-V Metal & Devices-Without-IOMMU In-Guest Verification Suite.
 * Cross-compiled against FreeBSD 16.0 userland sysroot and run live inside
 * ModernBSD under `./mb rvmetaltest` on riscv64, amd64, and arm64.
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
    fprintf(stderr, "M9_TEST_FAIL: %s (errno=%d: %s)\n", msg, errno, strerror(errno));
    exit(1);
}

static int get_i32(const char *name) {
    int32_t v = 0;
    size_t sz = sizeof(v);
    if (sysctlbyname(name, &v, &sz, NULL, 0) != 0) {
        die(name);
    }
    return (int)v;
}

static uint32_t get_u32(const char *name) {
    uint32_t v = 0;
    size_t sz = sizeof(v);
    if (sysctlbyname(name, &v, &sz, NULL, 0) != 0) {
        die(name);
    }
    return v;
}

static uint64_t get_u64(const char *name) {
    uint64_t v = 0;
    size_t sz = sizeof(v);
    if (sysctlbyname(name, &v, &sz, NULL, 0) != 0) {
        die(name);
    }
    return v;
}

static void get_str(const char *name, char *buf, size_t cap) {
    size_t sz = cap;
    if (sysctlbyname(name, buf, &sz, NULL, 0) != 0) {
        die(name);
    }
    buf[cap - 1] = '\0';
}

int main(void) {
    char iommu_be[64] = {};
    get_str("hw.iommu.backend", iommu_be, sizeof(iommu_be));
    int iommu_en = get_i32("hw.iommu.enabled");

    int bus_nc = get_i32("hw.dma.bus_noncoherent");
    int zicbom = get_i32("hw.dma.zicbom_enabled");
    uint32_t line_sz = get_u32("hw.dma.cache_line_bytes");
    uint32_t non_iommu_devs = get_u32("hw.dma.non_iommu_devices");
    uint64_t bounce_before = get_u64("hw.dma.bounce_allocs");
    uint64_t cache_before = get_u64("hw.dma.cache_ops");
    uint64_t quar_before = get_u64("hw.dma.quarantined_frames");
    uint64_t quar_max = get_u64("hw.dma.quarantine_max_frames");
    uint64_t low4g_free = get_u64("hw.dma.low4g_free_frames");

    printf("m9: iommu=(%s, en=%d) dma=(nc=%d zicbom=%d line=%u non_iommu_devs=%u bounce=%llu "
           "cache_ops=%llu quar=%llu/%llu low4g_free=%llu)\n",
           iommu_be, iommu_en, bus_nc, zicbom, line_sz, non_iommu_devs,
           (unsigned long long)bounce_before, (unsigned long long)cache_before,
           (unsigned long long)quar_before, (unsigned long long)quar_max,
           (unsigned long long)low4g_free);

    if (line_sz < 64U || quar_max < 64U) {
        die("invalid hw.dma cache line or quarantine cap");
    }
    if (iommu_en == 0 && non_iommu_devs == 0U) {
        die("non-IOMMU platform reported 0 non_iommu_devices");
    }

    /* Trigger live in-kernel non-IOMMU DMA bounce + cache sync + Step 5 isolation vs quarantine + ceiling test! */
    int32_t trigger = 1;
    int32_t result = 0;
    size_t rsz = sizeof(result);
    if (sysctlbyname("hw.dma.selftest", &result, &rsz, &trigger, sizeof(trigger)) != 0 ||
        result != 1) {
        die("hw.dma.selftest failed");
    }

    uint64_t bounce_after = get_u64("hw.dma.bounce_allocs");
    uint64_t cache_after = get_u64("hw.dma.cache_ops");
    uint64_t quar_after = get_u64("hw.dma.quarantined_frames");
    uint64_t qevents_after = get_u64("hw.dma.quarantine_events");
    uint64_t rej_after = get_u64("hw.dma.rejected_allocs");

    printf("m9: post-selftest bounce=%llu cache_ops=%llu quar=%llu events=%llu rejected=%llu\n",
           (unsigned long long)bounce_after, (unsigned long long)cache_after,
           (unsigned long long)quar_after, (unsigned long long)qevents_after,
           (unsigned long long)rej_after);

    if (bounce_after <= bounce_before) {
        die("hw.dma.bounce_allocs did not increase");
    }
    if (cache_after <= cache_before) {
        die("hw.dma.cache_ops did not increase for non-coherent DMA");
    }
    if (quar_after != quar_before + 1ULL || qevents_after == 0ULL) {
        die("failed Step 5 isolation did not quarantine lent frame");
    }
    if (rej_after == 0ULL) {
        die("quarantine ceiling did not reject excess non-IOMMU allocation");
    }

    /* Verify RISC-V extension & asymmetric hart scheduler sysctls. */
    int rv_zicbom = get_i32("hw.riscv.zicbom");
    int rv_sstc = get_i32("hw.riscv.sstc");
    int rv_aia = get_i32("hw.riscv.aia");
    uint32_t rv_cbo = get_u32("hw.riscv.cbo_block_size");
    uint32_t rv_asym = get_u32("hw.riscv.asym_harts");
    uint64_t rv_isa0 = get_u64("hw.riscv.cpu0_isa");
    int rv_asym_ok = get_i32("hw.riscv.asym_sched_ok");

    printf("m9: riscv=(zicbom=%d sstc=%d aia=%d cbo=%u asym=%u cpu0_isa=0x%llx asym_sched_ok=%d)\n",
           rv_zicbom, rv_sstc, rv_aia, rv_cbo, rv_asym, (unsigned long long)rv_isa0, rv_asym_ok);

    if (rv_cbo < 64U || rv_asym_ok != 1) {
        die("hw.riscv asymmetric hart policy check failed");
    }
#if defined(__riscv)
    if (rv_isa0 == 0ULL) {
        die("riscv64 boot CPU parsed ISA bitmask was 0");
    }
#endif

    /* Verify block device I/O under non-IOMMU DMA (read/write scratch file + fsync). */
    int fd = open("/tmp/m9_dma_io.bin", O_CREAT | O_RDWR | O_TRUNC, 0600);
    if (fd < 0) {
        die("open /tmp/m9_dma_io.bin");
    }
    uint8_t wbuf[8192];
    uint8_t rbuf[8192];
    for (size_t i = 0; i < sizeof(wbuf); i++) {
        wbuf[i] = (uint8_t)((i * 131U + 17U) & 0xffU);
    }
    if (write(fd, wbuf, sizeof(wbuf)) != (ssize_t)sizeof(wbuf) || fsync(fd) != 0) {
        die("write/fsync m9_dma_io.bin");
    }
    if (lseek(fd, 0, SEEK_SET) != 0 || read(fd, rbuf, sizeof(rbuf)) != (ssize_t)sizeof(rbuf)) {
        die("read m9_dma_io.bin");
    }
    if (memcmp(wbuf, rbuf, sizeof(wbuf)) != 0) {
        die("m9_dma_io.bin data mismatch");
    }
    close(fd);
    unlink("/tmp/m9_dma_io.bin");

    printf("=== M9_RVMETAL_API_OK ===\n");
    return 0;
}
