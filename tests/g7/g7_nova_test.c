/* SPDX-License-Identifier: BSD-2-Clause */
/* Copyright (c) 2026, James R Kane */
/*
 * Track G7 In-Guest NVIDIA Nova (`nova-drm` v0.0.0) Dual-Generation
 * (AD104 RTX 4070 + GB203 RTX 5070 Ti) End-to-End Verification Suite.
 */

#include <errno.h>
#include <fcntl.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <unistd.h>

#define CHECK(cond, msg)                                                                           \
    do {                                                                                           \
        if (!(cond)) {                                                                             \
            fprintf(stderr, "FAIL: %s (errno=%d %s)\n", (msg), errno, strerror(errno));            \
            exit(1);                                                                               \
        }                                                                                          \
    } while (0)

typedef struct {
    int version_major;
    int version_minor;
    int version_patchlevel;
    size_t name_len;
    char *name;
    size_t date_len;
    char *date;
    size_t desc_len;
    char *desc;
} drm_version_t;

typedef struct {
    uint32_t handle;
    uint32_t flags;
    int32_t fd;
} drm_prime_handle_t;

/* nova_drm.h UAPI structs (spec 04 §4.6.3) */
typedef struct {
    uint32_t id;
    uint32_t size;
    uint64_t data;
} drm_nova_info_t;

typedef struct {
    uint32_t architecture;
    uint32_t chipid;
    uint64_t vram_size;
    uint64_t vram_bar_size;
    uint8_t gpu_name[64];
    uint8_t gpu_short_name[64];
    uint8_t gpu_gid[16];
} drm_nova_info_gpu_t;

typedef struct {
    uint32_t handle;
    uint32_t pad;
    uint64_t size;
} drm_nova_gem_create_t;

typedef struct {
    uint32_t handle;
    uint32_t pad;
    uint64_t size;
} drm_nova_gem_info_t;

_Static_assert(sizeof(drm_nova_info_t) == 16, "drm_nova_info size");
_Static_assert(sizeof(drm_nova_info_gpu_t) == 168, "drm_nova_info_gpu size");
_Static_assert(sizeof(drm_nova_gem_create_t) == 16, "drm_nova_gem_create size");
_Static_assert(sizeof(drm_nova_gem_info_t) == 16, "drm_nova_gem_info size");

#define DRM_IOCTL_VERSION            _IOWR('d', 0x00, drm_version_t)
#define DRM_IOCTL_PRIME_HANDLE_TO_FD _IOWR('d', 0x2d, drm_prime_handle_t)
#define DRM_IOCTL_PRIME_FD_TO_HANDLE _IOWR('d', 0x2e, drm_prime_handle_t)
#define DRM_IOCTL_NOVA_INFO          _IOWR('d', 0x40, drm_nova_info_t)
#define DRM_IOCTL_NOVA_GEM_CREATE    _IOWR('d', 0x41, drm_nova_gem_create_t)
#define DRM_IOCTL_NOVA_GEM_INFO      _IOWR('d', 0x42, drm_nova_gem_info_t)

static void verify_nova_fd(int fd, int *saw_ad104, int *saw_gb203) {
    /* 1. Probe required size (data == 0 -> 168 bytes) */
    drm_nova_info_t probe = { .id = 0U, .size = 0U, .data = 0ULL };
    CHECK(ioctl(fd, DRM_IOCTL_NOVA_INFO, &probe) == 0 && probe.size == 168U,
          "NOVA_INFO size probe == 168");

    /* 2. Reject unknown info selector */
    drm_nova_info_t bad_id = { .id = 99U, .size = 168U, .data = 0ULL };
    CHECK(ioctl(fd, DRM_IOCTL_NOVA_INFO, &bad_id) < 0 && errno == EINVAL,
          "NOVA_INFO unknown id -> EINVAL");

    /* 3. Read full 168-byte drm_nova_info_gpu payload */
    drm_nova_info_gpu_t gpu = {};
    drm_nova_info_t req = { .id = 0U, .size = sizeof(gpu), .data = (uintptr_t)&gpu };
    CHECK(ioctl(fd, DRM_IOCTL_NOVA_INFO, &req) == 0 && req.size == 168U, "NOVA_INFO copyout");
    CHECK(gpu.vram_size > (8ULL << 30) && gpu.vram_bar_size == (256ULL << 20),
          "NOVA_INFO VRAM & BAR1 sizes");
    printf("  nova gpu: %s (%s) arch=0x%02x chipid=0x%03x vram=%llu MiB\n",
           (const char *)gpu.gpu_name, (const char *)gpu.gpu_short_name, gpu.architecture,
           gpu.chipid, (unsigned long long)(gpu.vram_size >> 20));

    if (gpu.architecture == 0x19U && gpu.chipid == 0x194U) {
        CHECK(strstr((const char *)gpu.gpu_name, "RTX 4070") != NULL, "AD104 name");
        *saw_ad104 = 1;
    } else if (gpu.architecture == 0x1bU && gpu.chipid == 0x1b3U) {
        CHECK(strstr((const char *)gpu.gpu_name, "RTX 5070 Ti") != NULL, "GB203 name");
        *saw_gb203 = 1;
    } else {
        CHECK(0, "unexpected nova chipid");
    }

    /* 4. GEM_CREATE (reject size=0, round 5000->8192) & GEM_INFO */
    drm_nova_gem_create_t bad_gc = { .size = 0ULL };
    CHECK(ioctl(fd, DRM_IOCTL_NOVA_GEM_CREATE, &bad_gc) < 0 && errno == EINVAL,
          "NOVA_GEM_CREATE size=0 -> EINVAL");

    drm_nova_gem_create_t gc = { .size = 5000ULL };
    CHECK(ioctl(fd, DRM_IOCTL_NOVA_GEM_CREATE, &gc) == 0 && gc.handle > 0U, "NOVA_GEM_CREATE");

    drm_nova_gem_info_t gi = { .handle = gc.handle };
    CHECK(ioctl(fd, DRM_IOCTL_NOVA_GEM_INFO, &gi) == 0 && gi.size == 8192ULL,
          "NOVA_GEM_INFO page-aligned 8192");

    drm_nova_gem_info_t miss = { .handle = 9999U };
    CHECK(ioctl(fd, DRM_IOCTL_NOVA_GEM_INFO, &miss) < 0 && errno == ENOENT,
          "NOVA_GEM_INFO missing handle -> ENOENT");

    /* 5. PRIME export/import */
    drm_prime_handle_t pe = { .handle = gc.handle, .flags = O_CLOEXEC, .fd = -1 };
    CHECK(ioctl(fd, DRM_IOCTL_PRIME_HANDLE_TO_FD, &pe) == 0 && pe.fd >= 0, "NOVA PRIME export");
    drm_prime_handle_t pi = { .fd = pe.fd };
    CHECK(ioctl(fd, DRM_IOCTL_PRIME_FD_TO_HANDLE, &pi) == 0 && pi.handle > 0U, "NOVA PRIME import");
    close(pe.fd);
}

int main(void) {
    /* Confirm active card0 display driver is preserved intact (nova does not hijack card0). */
    int c0 = open("/dev/dri/card0", O_RDWR);
    CHECK(c0 >= 0, "open /dev/dri/card0");
    char n0[32] = {}, d0[32] = {}, ds0[64] = {};
    drm_version_t v0 = {
        .name_len = sizeof(n0) - 1, .name = n0,
        .date_len = sizeof(d0) - 1, .date = d0,
        .desc_len = sizeof(ds0) - 1, .desc = ds0,
    };
    CHECK(ioctl(c0, DRM_IOCTL_VERSION, &v0) == 0 && strcmp(n0, "nova-drm") != 0,
          "active card0 display preserved intact");
    close(c0);

    int saw_ad104 = 0, saw_gb203 = 0;
    for (int i = 0; i < 12; i++) {
        char path[64], name[32], date[32], desc[64];
        snprintf(path, sizeof(path), "/dev/dri/renderD%d", 128 + i);
        int fd = open(path, O_RDWR);
        if (fd < 0) {
            continue;
        }
        memset(name, 0, sizeof(name));
        memset(date, 0, sizeof(date));
        memset(desc, 0, sizeof(desc));
        drm_version_t ver = {
            .name_len = sizeof(name) - 1, .name = name,
            .date_len = sizeof(date) - 1, .date = date,
            .desc_len = sizeof(desc) - 1, .desc = desc,
        };
        if (ioctl(fd, DRM_IOCTL_VERSION, &ver) == 0 && strcmp(name, "nova-drm") == 0) {
            CHECK(ver.version_major == 0 && ver.version_minor == 0 && ver.version_patchlevel == 0,
                  "nova-drm version == 0.0.0");
            CHECK(strcmp(desc, "NVIDIA Graphics and Compute") == 0, "nova-drm desc");
            verify_nova_fd(fd, &saw_ad104, &saw_gb203);
        }
        close(fd);
    }
    CHECK(saw_ad104 && saw_gb203, "verified both AD104 (RTX 4070) and GB203 (RTX 5070 Ti)");
    printf("=== TRACK_G7_NOVA_FULL_OK ===\n");
    return 0;
}
