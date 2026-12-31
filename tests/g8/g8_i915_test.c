/* SPDX-License-Identifier: BSD-2-Clause */
/* Copyright (c) 2026, James R Kane */
/*
 * Track G8 In-Guest Intel Gen 9.5 (i915 / UHD Graphics 630) End-to-End Test.
 * Compiled with stock FreeBSD C17 userland toolchain across amd64/arm64/riscv64.
 */

#include <errno.h>
#include <fcntl.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/mman.h>
#include <unistd.h>

#define CHECK(cond, msg)                                                                           \
    do {                                                                                           \
        if (!(cond)) {                                                                             \
            fprintf(stderr, "FAIL: %s (errno=%d %s)\n", (msg), errno, strerror(errno));            \
            exit(1);                                                                               \
        }                                                                                          \
    } while (0)

/* Standard DRM ioctl definitions matching upstream drm.h & ModernBSD contract. */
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

typedef struct {
    uint32_t height;
    uint32_t width;
    uint32_t bpp;
    uint32_t flags;
    uint32_t handle;
    uint32_t pitch;
    uint64_t size;
} drm_mode_create_dumb_t;

typedef struct {
    uint32_t fb_id;
    uint32_t width;
    uint32_t height;
    uint32_t pixel_format;
    uint32_t flags;
    uint32_t handles[4];
    uint32_t pitches[4];
    uint32_t offsets[4];
    uint64_t modifier[4];
} drm_mode_fb_cmd2_t;

typedef struct {
    uint32_t flags;
    uint32_t crtc_id;
    uint32_t fb_id;
    uint32_t src_w;
    uint32_t src_h;
    uint32_t crtc_w;
    uint32_t crtc_h;
    int32_t in_fence_fd;
    int32_t out_fence_fd;
    uint32_t pad;
} mb_drm_atomic_t;

typedef struct {
    uint32_t handle;
    uint32_t flags;
} drm_syncobj_create_t;

typedef struct {
    uint64_t handles;
    uint64_t points;
    uint32_t count_handles;
    uint32_t flags;
} drm_syncobj_timeline_array_t;

typedef struct {
    char name[32];
    int32_t status;
    uint32_t flags;
    uint32_t num_fences;
    uint32_t pad;
    uint64_t sync_fence_info;
} sync_file_info_t;

#define DRM_IOCTL_VERSION            _IOWR('d', 0x00, drm_version_t)
#define DRM_IOCTL_PRIME_HANDLE_TO_FD _IOWR('d', 0x2d, drm_prime_handle_t)
#define DRM_IOCTL_PRIME_FD_TO_HANDLE _IOWR('d', 0x2e, drm_prime_handle_t)
#define DRM_IOCTL_MODE_CREATE_DUMB   _IOWR('d', 0xb2, drm_mode_create_dumb_t)
#define DRM_IOCTL_MODE_ADDFB2        _IOWR('d', 0xb8, drm_mode_fb_cmd2_t)
#define DRM_IOCTL_MODE_ATOMIC        _IOWR('d', 0xbc, mb_drm_atomic_t)
#define DRM_IOCTL_SYNCOBJ_CREATE     _IOWR('d', 0xbf, drm_syncobj_create_t)
#define DRM_IOCTL_SYNCOBJ_DESTROY    _IOWR('d', 0xc0, drm_syncobj_create_t)
#define DRM_IOCTL_SYNCOBJ_QUERY      _IOWR('d', 0xcb, drm_syncobj_timeline_array_t)
#define SYNC_IOC_FILE_INFO           _IOWR('>', 0x04, sync_file_info_t)

/* i915 UAPI structs (MIT i915_drm.h). */
typedef struct {
    int32_t param;
    uint32_t pad;
    uint64_t value_ptr;
} i915_getparam_t;

typedef struct {
    uint64_t query_id;
    int32_t length;
    uint32_t flags;
    uint64_t data_ptr;
} i915_query_item_t;

typedef struct {
    uint32_t num_items;
    uint32_t flags;
    uint64_t items_ptr;
} i915_query_t;

typedef struct {
    uint64_t size;
    uint32_t handle;
    uint32_t pad;
} i915_gem_create_t;

typedef struct {
    uint64_t size;
    uint32_t handle;
    uint32_t flags;
    uint64_t extensions;
} i915_gem_create_ext_t;

typedef struct {
    uint64_t next_extension;
    uint32_t name;
    uint32_t flags;
    uint32_t rsvd[4];
} i915_user_ext_t;

typedef struct {
    i915_user_ext_t base;
    uint32_t pad;
    uint32_t num_regions;
    uint64_t regions;
} i915_gem_create_ext_regions_t;

typedef struct {
    uint32_t handle;
    uint32_t pad;
    uint64_t offset;
    uint64_t flags;
    uint64_t extensions;
} i915_gem_mmap_offset_t;

typedef struct {
    uint32_t handle;
    uint32_t pad;
    uint64_t offset;
    uint64_t size;
    uint64_t data_ptr;
} i915_gem_pread_pwrite_t;

typedef struct {
    uint32_t handle;
    uint32_t read_domains;
    uint32_t write_domain;
} i915_gem_set_domain_t;

typedef struct {
    uint32_t handle;
    uint32_t tiling_mode;
    uint32_t stride;
    uint32_t swizzle_mode;
} i915_gem_tiling_t;

typedef struct {
    uint32_t handle;
    uint32_t caching;
} i915_gem_caching_t;

typedef struct {
    uint32_t handle;
    uint32_t madv;
    uint32_t retained;
} i915_gem_madvise_t;

typedef struct {
    uint32_t handle;
    uint32_t busy;
} i915_gem_busy_t;

typedef struct {
    uint32_t handle;
    uint32_t flags;
    int64_t timeout_ns;
} i915_gem_wait_t;

typedef struct {
    uint64_t aper_size;
    uint64_t aper_available_size;
} i915_gem_aperture_t;

typedef struct {
    uint64_t offset;
    uint64_t val;
} i915_reg_read_t;

typedef struct {
    uint32_t crtc_id;
    uint32_t pipe;
} i915_pipe_from_crtc_t;

typedef struct {
    uint64_t extensions;
    uint32_t flags;
    uint32_t vm_id;
} i915_vm_create_t;

typedef struct {
    uint32_t flags;
    uint32_t vm_id;
} i915_vm_destroy_t;

typedef struct {
    uint32_t ctx_id;
    uint32_t flags;
    uint64_t extensions;
} i915_ctx_create_ext_t;

typedef struct {
    uint32_t ctx_id;
    uint32_t pad;
} i915_ctx_destroy_t;

typedef struct {
    uint32_t ctx_id;
    uint32_t size;
    uint64_t param;
    uint64_t value;
} i915_ctx_param_t;

typedef struct {
    i915_user_ext_t base;
    i915_ctx_param_t param;
} i915_ctx_create_ext_setparam_t;

typedef struct {
    uint32_t ctx_id;
    uint32_t flags;
    uint32_t reset_count;
    uint32_t batch_active;
    uint32_t batch_pending;
    uint32_t pad;
} i915_reset_stats_t;

typedef struct {
    uint32_t target_handle;
    uint32_t delta;
    uint64_t offset;
    uint64_t presumed_offset;
    uint32_t read_domains;
    uint32_t write_domain;
} i915_reloc_t;

typedef struct {
    uint32_t handle;
    uint32_t relocation_count;
    uint64_t relocs_ptr;
    uint64_t alignment;
    uint64_t offset;
    uint64_t flags;
    uint64_t rsvd1;
    uint64_t rsvd2;
} i915_exec_obj2_t;

typedef struct {
    uint32_t handle;
    uint32_t flags;
} i915_exec_fence_t;

typedef struct {
    i915_user_ext_t base;
    uint64_t fence_count;
    uint64_t handles_ptr;
    uint64_t values_ptr;
} i915_exec_ext_timeline_t;

typedef struct {
    uint64_t buffers_ptr;
    uint32_t buffer_count;
    uint32_t batch_start_offset;
    uint32_t batch_len;
    uint32_t DR1;
    uint32_t DR4;
    uint32_t num_cliprects;
    uint64_t cliprects_ptr;
    uint64_t flags;
    uint64_t rsvd1;
    uint64_t rsvd2;
} i915_execbuffer2_t;

#define DRM_IOCTL_I915_GETPARAM          _IOWR('d', 0x46, i915_getparam_t)
#define DRM_IOCTL_I915_GEM_BUSY          _IOWR('d', 0x57, i915_gem_busy_t)
#define DRM_IOCTL_I915_GEM_THROTTLE      _IO('d', 0x58)
#define DRM_IOCTL_I915_GEM_CREATE        _IOWR('d', 0x5b, i915_gem_create_t)
#define DRM_IOCTL_I915_GEM_PREAD         _IOW('d', 0x5c, i915_gem_pread_pwrite_t)
#define DRM_IOCTL_I915_GEM_PWRITE        _IOW('d', 0x5d, i915_gem_pread_pwrite_t)
#define DRM_IOCTL_I915_GEM_SET_DOMAIN    _IOW('d', 0x5f, i915_gem_set_domain_t)
#define DRM_IOCTL_I915_GEM_SET_TILING    _IOWR('d', 0x61, i915_gem_tiling_t)
#define DRM_IOCTL_I915_GEM_GET_TILING    _IOWR('d', 0x62, i915_gem_tiling_t)
#define DRM_IOCTL_I915_GEM_GET_APERTURE  _IOR('d', 0x63, i915_gem_aperture_t)
#define DRM_IOCTL_I915_GEM_MMAP_OFFSET   _IOWR('d', 0x64, i915_gem_mmap_offset_t)
#define DRM_IOCTL_I915_GET_PIPE_CRTC     _IOWR('d', 0x65, i915_pipe_from_crtc_t)
#define DRM_IOCTL_I915_GEM_MADVISE       _IOWR('d', 0x66, i915_gem_madvise_t)
#define DRM_IOCTL_I915_GEM_EXECBUFFER2   _IOWR('d', 0x69, i915_execbuffer2_t)
#define DRM_IOCTL_I915_GEM_WAIT          _IOWR('d', 0x6c, i915_gem_wait_t)
#define DRM_IOCTL_I915_CTX_CREATE_EXT    _IOWR('d', 0x6d, i915_ctx_create_ext_t)
#define DRM_IOCTL_I915_CTX_DESTROY       _IOW('d', 0x6e, i915_ctx_destroy_t)
#define DRM_IOCTL_I915_GEM_SET_CACHING   _IOW('d', 0x6f, i915_gem_caching_t)
#define DRM_IOCTL_I915_GEM_GET_CACHING   _IOWR('d', 0x70, i915_gem_caching_t)
#define DRM_IOCTL_I915_REG_READ          _IOWR('d', 0x71, i915_reg_read_t)
#define DRM_IOCTL_I915_GET_RESET_STATS   _IOWR('d', 0x72, i915_reset_stats_t)
#define DRM_IOCTL_I915_GEM_USERPTR       _IOWR('d', 0x73, i915_gem_create_ext_t)
#define DRM_IOCTL_I915_CTX_GETPARAM      _IOWR('d', 0x74, i915_ctx_param_t)
#define DRM_IOCTL_I915_CTX_SETPARAM      _IOWR('d', 0x75, i915_ctx_param_t)
#define DRM_IOCTL_I915_PERF_OPEN         _IOW('d', 0x76, i915_gem_create_t)
#define DRM_IOCTL_I915_QUERY             _IOWR('d', 0x79, i915_query_t)
#define DRM_IOCTL_I915_VM_CREATE         _IOWR('d', 0x7a, i915_vm_create_t)
#define DRM_IOCTL_I915_VM_DESTROY        _IOW('d', 0x7b, i915_vm_destroy_t)
#define DRM_IOCTL_I915_GEM_CREATE_EXT    _IOWR('d', 0x7c, i915_gem_create_ext_t)

static int open_i915_node(int is_render, char *out_path, size_t cap) {
    int base = is_render ? 128 : 0;
    for (int m = base; m < base + 8; m++) {
        char path[64];
        snprintf(path, sizeof(path), is_render ? "/dev/dri/renderD%d" : "/dev/dri/card%d", m);
        int fd = open(path, O_RDWR);
        if (fd < 0) {
            continue;
        }
        char name[32] = { 0 };
        char date[32] = { 0 };
        char desc[64] = { 0 };
        drm_version_t ver;
        memset(&ver, 0, sizeof(ver));
        ver.name_len = sizeof(name) - 1;
        ver.name = name;
        ver.date_len = sizeof(date) - 1;
        ver.date = date;
        ver.desc_len = sizeof(desc) - 1;
        ver.desc = desc;
        if (ioctl(fd, DRM_IOCTL_VERSION, &ver) == 0 && strcmp(name, "i915") == 0) {
            CHECK(ver.version_major == 1 && ver.version_minor == 6, "i915 version 1.6.0");
            snprintf(out_path, cap, "%s", path);
            return fd;
        }
        close(fd);
    }
    return -1;
}

static uint32_t getparam_u32(int fd, int32_t p) {
    uint32_t val = 0;
    i915_getparam_t gp = { p, 0, (uint64_t)(uintptr_t)&val };
    CHECK(ioctl(fd, DRM_IOCTL_I915_GETPARAM, &gp) == 0, "I915_GETPARAM");
    return val;
}

static uint32_t gem_create(int fd, uint64_t size) {
    i915_gem_create_t gc = { size, 0, 0 };
    CHECK(ioctl(fd, DRM_IOCTL_I915_GEM_CREATE, &gc) == 0 && gc.handle != 0, "GEM_CREATE");
    return gc.handle;
}

static void gem_pwrite(int fd, uint32_t handle, uint64_t off, const void *src, uint64_t len) {
    i915_gem_pread_pwrite_t pw = { handle, 0, off, len, (uint64_t)(uintptr_t)src };
    CHECK(ioctl(fd, DRM_IOCTL_I915_GEM_PWRITE, &pw) == 0, "GEM_PWRITE");
}

static void gem_pread(int fd, uint32_t handle, uint64_t off, void *dst, uint64_t len) {
    i915_gem_pread_pwrite_t pr = { handle, 0, off, len, (uint64_t)(uintptr_t)dst };
    CHECK(ioctl(fd, DRM_IOCTL_I915_GEM_PREAD, &pr) == 0, "GEM_PREAD");
}

int main(void) {
    char rpath[64] = { 0 };
    char cpath[64] = { 0 };
    int rfd = open_i915_node(1, rpath, sizeof(rpath));
    int cfd = open_i915_node(0, cpath, sizeof(cpath));
    CHECK(rfd >= 0 && cfd >= 0, "discover i915 render & card nodes");
    printf("i915: opened %s and %s (i915 1.6.0)\n", cpath, rpath);

    /* 1. GETPARAM & QUERY */
    CHECK(getparam_u32(rfd, 4) == 0x3e91U, "CHIPSET_ID == 0x3e91 (UHD 630)");
    CHECK(getparam_u32(rfd, 17) == 1U, "HAS_LLC == 1");
    CHECK(getparam_u32(rfd, 18) == 3U, "HAS_ALIASING_PPGTT == 3 (48-bit)");
    CHECK(getparam_u32(rfd, 28) == 10U, "CMD_PARSER_VERSION == 10");
    CHECK(getparam_u32(rfd, 33) == 3U, "SUBSLICE_TOTAL == 3");
    CHECK(getparam_u32(rfd, 34) == 23U, "EU_TOTAL == 23");
    CHECK(getparam_u32(rfd, 35) == 2U, "HAS_GPU_RESET == 2 (per-engine)");
    CHECK(getparam_u32(rfd, 41) == 7U, "HAS_SCHEDULER == 7");
    CHECK(getparam_u32(rfd, 51) == 12000000U, "CS_TIMESTAMP_FREQUENCY == 12 MHz");
    uint32_t huc_v = 0;
    i915_getparam_t gp_huc = { 42, 0, (uint64_t)(uintptr_t)&huc_v };
    CHECK(ioctl(rfd, DRM_IOCTL_I915_GETPARAM, &gp_huc) < 0 && errno == EOPNOTSUPP,
          "HUC_STATUS -> EOPNOTSUPP");

    uint8_t q_topo[64] = { 0 };
    uint8_t q_eng[256] = { 0 };
    uint8_t q_reg[128] = { 0 };
    i915_query_item_t qitems[4] = {
        { 1, sizeof(q_topo), 0, (uint64_t)(uintptr_t)q_topo },
        { 2, sizeof(q_eng), 0, (uint64_t)(uintptr_t)q_eng },
        { 4, sizeof(q_reg), 0, (uint64_t)(uintptr_t)q_reg },
        { 3, 0, 0, 0 },
    };
    i915_query_t qreq = { 4, 0, (uint64_t)(uintptr_t)qitems };
    CHECK(ioctl(rfd, DRM_IOCTL_I915_QUERY, &qreq) == 0, "I915_QUERY");
    CHECK(qitems[0].length == 32 && q_topo[16] == 1 && q_topo[17] == 7, "QUERY topology");
    CHECK(qitems[1].length == 240 && *(uint32_t *)q_eng == 4U, "QUERY 4 engines");
    CHECK(qitems[2].length == 104 && *(uint32_t *)q_reg == 1U, "QUERY 1 sysmem region");
    CHECK(qitems[3].length == -ENODEV, "QUERY unsupported ID -> -ENODEV");
    printf("i915: GETPARAM & QUERY OK (0x3e91, 23 EUs, 4 engines, 12 MHz CS clock)\n");

    /* 2. GEM_CREATE_EXT, MMAP_OFFSET, Tiling, Caching, SET_DOMAIN, MADVISE, REG_READ, Refusals */
    uint32_t sys_reg = 0;
    i915_gem_create_ext_regions_t reg_ext;
    memset(&reg_ext, 0, sizeof(reg_ext));
    reg_ext.base.name = 0;
    reg_ext.num_regions = 1;
    reg_ext.regions = (uint64_t)(uintptr_t)&sys_reg;
    i915_gem_create_ext_t cext = { 4096, 0, 0, (uint64_t)(uintptr_t)&reg_ext };
    CHECK(ioctl(rfd, DRM_IOCTL_I915_GEM_CREATE_EXT, &cext) == 0 && cext.handle != 0,
          "GEM_CREATE_EXT sysmem");

    i915_gem_mmap_offset_t mmo = { cext.handle, 0, 0, 1 /* WC */, 0 };
    CHECK(ioctl(rfd, DRM_IOCTL_I915_GEM_MMAP_OFFSET, &mmo) == 0 && mmo.offset != 0,
          "GEM_MMAP_OFFSET WC");
    i915_gem_mmap_offset_t mmo_gtt = { cext.handle, 0, 0, 0 /* GTT refused */, 0 };
    CHECK(ioctl(rfd, DRM_IOCTL_I915_GEM_MMAP_OFFSET, &mmo_gtt) < 0 && errno == ENODEV,
          "GEM_MMAP_OFFSET GTT -> ENODEV");
    void *mapped = mmap(NULL, 4096, PROT_READ | PROT_WRITE, MAP_SHARED, rfd, (off_t)mmo.offset);
    CHECK(mapped != MAP_FAILED, "mmap GEM_MMAP_OFFSET");
    *(uint32_t *)mapped = 0x1915cafeU;
    uint32_t rback = 0;
    gem_pread(rfd, cext.handle, 0, &rback, 4);
    CHECK(rback == 0x1915cafeU, "mmap write visible via GEM_PREAD");
    munmap(mapped, 4096);

    i915_gem_set_domain_t sdom = { cext.handle, 1 /* CPU */, 1 };
    CHECK(ioctl(rfd, DRM_IOCTL_I915_GEM_SET_DOMAIN, &sdom) == 0, "GEM_SET_DOMAIN (0x5f)");

    i915_gem_tiling_t til = { cext.handle, 1 /* X */, 1024, 0 };
    CHECK(ioctl(rfd, DRM_IOCTL_I915_GEM_SET_TILING, &til) == 0 && til.stride == 1024,
          "GEM_SET_TILING X 1024B");
    i915_gem_tiling_t gtil = { cext.handle, 0, 0, 0 };
    CHECK(ioctl(rfd, DRM_IOCTL_I915_GEM_GET_TILING, &gtil) == 0 && gtil.tiling_mode == 1,
          "GEM_GET_TILING X");

    i915_gem_caching_t sc = { cext.handle, 0 /* NONE / display */ };
    CHECK(ioctl(rfd, DRM_IOCTL_I915_GEM_SET_CACHING, &sc) == 0, "GEM_SET_CACHING NONE");
    i915_gem_caching_t gc2 = { cext.handle, 99 };
    CHECK(ioctl(rfd, DRM_IOCTL_I915_GEM_GET_CACHING, &gc2) == 0 && gc2.caching == 0,
          "GEM_GET_CACHING NONE");

    i915_gem_madvise_t madv = { cext.handle, 1 /* DONTNEED */, 0 };
    CHECK(ioctl(rfd, DRM_IOCTL_I915_GEM_MADVISE, &madv) == 0 && madv.retained == 1,
          "GEM_MADVISE DONTNEED");
    i915_gem_pread_pwrite_t bad_pr = { cext.handle, 0, 0, 4, (uint64_t)(uintptr_t)&rback };
    CHECK(ioctl(rfd, DRM_IOCTL_I915_GEM_PREAD, &bad_pr) < 0 && errno == EFAULT,
          "DONTNEED buffer pread -> EFAULT");
    madv.madv = 0; /* WILLNEED */
    CHECK(ioctl(rfd, DRM_IOCTL_I915_GEM_MADVISE, &madv) == 0, "GEM_MADVISE WILLNEED");

    i915_reg_read_t rr = { 0x2358ULL | 1ULL, 0 };
    CHECK(ioctl(rfd, DRM_IOCTL_I915_REG_READ, &rr) == 0 && rr.val > 0, "REG_READ RCS timestamp");
    i915_reg_read_t rr_bad = { 0x2000ULL, 0 };
    CHECK(ioctl(rfd, DRM_IOCTL_I915_REG_READ, &rr_bad) < 0 && errno == EINVAL,
          "REG_READ non-timestamp -> EINVAL");
    i915_gem_aperture_t ap = { 0, 0 };
    CHECK(ioctl(rfd, DRM_IOCTL_I915_GEM_GET_APERTURE, &ap) == 0 &&
              ap.aper_size == (4ULL << 30),
          "GEM_GET_APERTURE 4 GiB");
    i915_pipe_from_crtc_t pfc = { 31, 99 };
    CHECK(ioctl(cfd, DRM_IOCTL_I915_GET_PIPE_CRTC, &pfc) == 0 && pfc.pipe == 0,
          "GET_PIPE_FROM_CRTC_ID 31 -> pipe 0");
    CHECK(ioctl(rfd, DRM_IOCTL_I915_GEM_USERPTR, &cext) < 0 && errno == ENODEV,
          "USERPTR -> ENODEV");
    CHECK(ioctl(rfd, DRM_IOCTL_I915_PERF_OPEN, &cext) < 0 && errno == EOPNOTSUPP,
          "PERF_OPEN -> EOPNOTSUPP");
    printf("i915: GEM buffers, tiling, caching, madvise, REG_READ & refusals OK\n");

    /* 3. VM + Context creation with custom engine map [BCS0, RCS0, VCS0, VECS0] */
    i915_vm_create_t vmc = { 0, 0, 0 };
    CHECK(ioctl(rfd, DRM_IOCTL_I915_VM_CREATE, &vmc) == 0 && vmc.vm_id != 0, "VM_CREATE");
    struct {
        uint64_t ext;
        uint16_t cls_inst[4][2];
    } eng_cfg = { 0, { { 1, 0 }, { 0, 0 }, { 2, 0 }, { 3, 0 } } };
    i915_ctx_create_ext_setparam_t ext_eng;
    i915_ctx_create_ext_setparam_t ext_vm;
    memset(&ext_eng, 0, sizeof(ext_eng));
    memset(&ext_vm, 0, sizeof(ext_vm));
    ext_eng.base.name = 0;
    ext_eng.param.param = 0xa; /* ENGINES */
    ext_eng.param.size = sizeof(eng_cfg);
    ext_eng.param.value = (uint64_t)(uintptr_t)&eng_cfg;
    ext_vm.base.next_extension = (uint64_t)(uintptr_t)&ext_eng;
    ext_vm.base.name = 0;
    ext_vm.param.param = 9; /* VM */
    ext_vm.param.value = vmc.vm_id;
    i915_ctx_create_ext_t cc = { 0, 1 | 2 /* USE_EXT | SINGLE_TL */, (uint64_t)(uintptr_t)&ext_vm };
    CHECK(ioctl(rfd, DRM_IOCTL_I915_CTX_CREATE_EXT, &cc) == 0 && cc.ctx_id != 0,
          "CONTEXT_CREATE_EXT with VM + custom engines");
    i915_ctx_param_t cgp = { cc.ctx_id, 0, 3 /* GTT_SIZE */, 0 };
    CHECK(ioctl(rfd, DRM_IOCTL_I915_CTX_GETPARAM, &cgp) == 0 && cgp.value == (1ULL << 48),
          "CONTEXT_GETPARAM GTT_SIZE == 48-bit");
    printf("i915: VM + Context custom engine map OK (vm=%u ctx=%u)\n", vmc.vm_id, cc.ctx_id);

    /* 4. EXECBUFFER2: RCS0 softpin 48-bit + FENCE_OUT + TIMELINE_FENCES */
    uint32_t bo_batch = gem_create(rfd, 4096);
    uint32_t bo_dst = gem_create(rfd, 4096);
    uint64_t dst_va = 0x000012340000ULL;
    uint32_t rcs_cmd[8] = {
        (0x20U << 23) | 2U, (uint32_t)dst_va, (uint32_t)(dst_va >> 32), 0x0630feedU,
        0x0aU << 23, 0, 0, 0,
    };
    gem_pwrite(rfd, bo_batch, 0, rcs_cmd, sizeof(rcs_cmd));

    drm_syncobj_create_t so = { 0, 0 };
    CHECK(ioctl(rfd, DRM_IOCTL_SYNCOBJ_CREATE, &so) == 0 && so.handle != 0, "SYNCOBJ_CREATE");
    i915_exec_fence_t tl_f = { so.handle, 2 /* SIGNAL */ };
    uint64_t tl_pt = 7ULL;
    i915_exec_ext_timeline_t tl_ext;
    memset(&tl_ext, 0, sizeof(tl_ext));
    tl_ext.base.name = 0;
    tl_ext.fence_count = 1;
    tl_ext.handles_ptr = (uint64_t)(uintptr_t)&tl_f;
    tl_ext.values_ptr = (uint64_t)(uintptr_t)&tl_pt;

    i915_exec_obj2_t objs[2];
    memset(objs, 0, sizeof(objs));
    objs[0].handle = bo_dst;
    objs[0].offset = dst_va;
    objs[0].flags = (1ULL << 4) | (1ULL << 3) | (1ULL << 2); /* PINNED | HIGH | WRITE */
    objs[1].handle = bo_batch;
    objs[1].offset = 0x000012350000ULL;
    objs[1].flags = (1ULL << 4) | (1ULL << 3);

    i915_execbuffer2_t eb;
    memset(&eb, 0, sizeof(eb));
    eb.buffers_ptr = (uint64_t)(uintptr_t)objs;
    eb.buffer_count = 2;
    eb.batch_len = sizeof(rcs_cmd);
    eb.cliprects_ptr = (uint64_t)(uintptr_t)&tl_ext;
    /* In custom engine map, index 1 == RCS0! */
    eb.flags = 1ULL | (1ULL << 17) /* FENCE_OUT */ | (1ULL << 21) /* EXTENSIONS */;
    eb.rsvd1 = cc.ctx_id;
    CHECK(ioctl(rfd, DRM_IOCTL_I915_GEM_EXECBUFFER2, &eb) == 0, "EXECBUFFER2 RCS0 softpin");

    int out_sync_fd = (int)(eb.rsvd2 >> 32);
    CHECK(out_sync_fd >= 0, "EXECBUFFER2 FENCE_OUT fd");
    sync_file_info_t sfi;
    memset(&sfi, 0, sizeof(sfi));
    CHECK(ioctl(out_sync_fd, SYNC_IOC_FILE_INFO, &sfi) == 0 && sfi.status == 1,
          "SYNC_IOC_FILE_INFO signaled");

    uint64_t qpt = 0;
    drm_syncobj_timeline_array_t qtl = { (uint64_t)(uintptr_t)&so.handle,
                                         (uint64_t)(uintptr_t)&qpt, 1, 0 };
    CHECK(ioctl(rfd, DRM_IOCTL_SYNCOBJ_QUERY, &qtl) == 0 && qpt == 7ULL,
          "timeline syncobj point 7 signaled");

    uint32_t out_word = 0;
    gem_pread(rfd, bo_dst, 0, &out_word, 4);
    CHECK(out_word == 0x0630feedU, "RCS0 softpin wrote 0x0630feed");
    printf("i915: RCS0 48-bit softpin + sync_file + timeline syncobj OK\n");

    /* 5. Relocation (HANDLE_LUT) + FENCE_IN */
    uint32_t rel_cmd[8] = {
        (0x20U << 23) | 2U, 0xdeadbeefU, 0, 0x6304310cU, 0x0aU << 23, 0, 0, 0,
    };
    gem_pwrite(rfd, bo_batch, 0, rel_cmd, sizeof(rel_cmd));
    i915_reloc_t rel = { 0 /* index 0 in HANDLE_LUT = bo_dst */, 4, 4, 0, 0x2, 0x2 };
    memset(objs, 0, sizeof(objs));
    objs[0].handle = bo_dst;
    objs[1].handle = bo_batch;
    objs[1].relocation_count = 1;
    objs[1].relocs_ptr = (uint64_t)(uintptr_t)&rel;
    memset(&eb, 0, sizeof(eb));
    eb.buffers_ptr = (uint64_t)(uintptr_t)objs;
    eb.buffer_count = 2;
    eb.batch_len = sizeof(rel_cmd);
    eb.flags = 1ULL | (1ULL << 12) /* HANDLE_LUT */ | (1ULL << 16) /* FENCE_IN */;
    eb.rsvd1 = cc.ctx_id;
    eb.rsvd2 = (uint32_t)out_sync_fd;
    CHECK(ioctl(rfd, DRM_IOCTL_I915_GEM_EXECBUFFER2, &eb) == 0, "EXECBUFFER2 reloc HANDLE_LUT");
    close(out_sync_fd);
    gem_pread(rfd, bo_dst, 4, &out_word, 4);
    CHECK(out_word == 0x6304310cU && rel.presumed_offset != 0, "relocation patched & wrote 0x6304310c");
    printf("i915: HANDLE_LUT relocation + FENCE_IN OK\n");

    /* 6. BCS0 Copy Engine: valid XY_COLOR_BLT + security checker refusals */
    uint32_t bcs_fill[8] = {
        (2U << 29) | (0x50U << 22) | (3U << 20) | 5U,
        (3U << 24) | (0xf0U << 16) | 4096U,
        0U,
        (1U << 16) | 16U,
        (uint32_t)dst_va,
        (uint32_t)(dst_va >> 32),
        0xabcd1234U,
        0x0aU << 23,
    };
    gem_pwrite(rfd, bo_batch, 0, bcs_fill, sizeof(bcs_fill));
    memset(objs, 0, sizeof(objs));
    objs[0].handle = bo_dst;
    objs[0].offset = dst_va;
    objs[0].flags = (1ULL << 4) | (1ULL << 3) | (1ULL << 2);
    objs[1].handle = bo_batch;
    objs[1].offset = 0x000012350000ULL;
    objs[1].flags = (1ULL << 4) | (1ULL << 3);
    memset(&eb, 0, sizeof(eb));
    eb.buffers_ptr = (uint64_t)(uintptr_t)objs;
    eb.buffer_count = 2;
    eb.batch_len = sizeof(bcs_fill);
    eb.flags = 0ULL; /* index 0 in custom map == BCS0 */
    eb.rsvd1 = cc.ctx_id;
    CHECK(ioctl(rfd, DRM_IOCTL_I915_GEM_EXECBUFFER2, &eb) == 0, "BCS0 valid XY_COLOR_BLT");
    gem_pread(rfd, bo_dst, 16, &out_word, 4);
    CHECK(out_word == 0xabcd1234U, "BCS0 shadow copy executed XY_COLOR_BLT");

    /* Forbidden register write on BCS0 -> EACCES */
    uint32_t bcs_evil[4] = { (0x22U << 23) | 1U, 0x2209cU, 0x1U, 0x0aU << 23 };
    gem_pwrite(rfd, bo_batch, 0, bcs_evil, sizeof(bcs_evil));
    eb.batch_len = sizeof(bcs_evil);
    CHECK(ioctl(rfd, DRM_IOCTL_I915_GEM_EXECBUFFER2, &eb) < 0 && errno == EACCES,
          "BCS0 checker refuses privileged register 0x2209c -> EACCES");

    /* Broken command on BCS0 -> EINVAL */
    uint32_t bcs_bad[4] = { (3U << 29) | 1U, 0, 0, 0x0aU << 23 };
    gem_pwrite(rfd, bo_batch, 0, bcs_bad, sizeof(bcs_bad));
    CHECK(ioctl(rfd, DRM_IOCTL_I915_GEM_EXECBUFFER2, &eb) < 0 && errno == EINVAL,
          "BCS0 checker refuses 3D opcode on copy engine -> EINVAL");

    /* EXEC_SECURE -> EPERM */
    eb.flags = 0ULL | (1ULL << 9);
    CHECK(ioctl(rfd, DRM_IOCTL_I915_GEM_EXECBUFFER2, &eb) < 0 && errno == EPERM,
          "EXEC_SECURE -> EPERM");

    /* VCS0 (index 2) & VECS0 (index 3) */
    gem_pwrite(rfd, bo_batch, 0, rcs_cmd, sizeof(rcs_cmd));
    eb.batch_len = sizeof(rcs_cmd);
    eb.flags = 2ULL; /* VCS0 */
    CHECK(ioctl(rfd, DRM_IOCTL_I915_GEM_EXECBUFFER2, &eb) == 0, "VCS0 submit");
    eb.flags = 3ULL; /* VECS0 */
    CHECK(ioctl(rfd, DRM_IOCTL_I915_GEM_EXECBUFFER2, &eb) == 0, "VECS0 submit");
    printf("i915: BCS0 checker+shadow copy, VCS0 & VECS0 OK\n");

    /* 7. PRIME sharing across 2 FDs */
    drm_prime_handle_t pe = { bo_dst, 0, -1 };
    CHECK(ioctl(rfd, DRM_IOCTL_PRIME_HANDLE_TO_FD, &pe) == 0 && pe.fd >= 0, "PRIME export");
    int rfd2 = open(rpath, O_RDWR);
    CHECK(rfd2 >= 0, "open second render FD");
    drm_prime_handle_t pi = { 0, 0, pe.fd };
    CHECK(ioctl(rfd2, DRM_IOCTL_PRIME_FD_TO_HANDLE, &pi) == 0 && pi.handle != 0, "PRIME import");
    uint32_t imported_val = 0;
    gem_pread(rfd2, pi.handle, 0, &imported_val, 4);
    CHECK(imported_val == 0x0630feedU, "PRIME imported buffer preserves GPU output");
    close(pe.fd);
    close(rfd2);

    /* 8. KMS atomic flip + out_fence */
    drm_mode_create_dumb_t db;
    memset(&db, 0, sizeof(db));
    db.width = 1920;
    db.height = 1080;
    db.bpp = 32;
    CHECK(ioctl(cfd, DRM_IOCTL_MODE_CREATE_DUMB, &db) == 0 && db.handle != 0, "CREATE_DUMB");
    drm_mode_fb_cmd2_t fb2;
    memset(&fb2, 0, sizeof(fb2));
    fb2.width = 1920;
    fb2.height = 1080;
    fb2.pixel_format = 0x34325258U; /* XR24 */
    fb2.handles[0] = db.handle;
    fb2.pitches[0] = db.pitch;
    CHECK(ioctl(cfd, DRM_IOCTL_MODE_ADDFB2, &fb2) == 0 && fb2.fb_id != 0, "ADDFB2");
    mb_drm_atomic_t at = { 2, 31, fb2.fb_id, 1920, 1080, 1920, 1080, -1, -1, 0 };
    CHECK(ioctl(cfd, DRM_IOCTL_MODE_ATOMIC, &at) == 0 && at.out_fence_fd >= 0, "MODE_ATOMIC flip");
    close(at.out_fence_fd);
    printf("i915: PRIME 2-FD sharing & KMS atomic flip OK\n");

    /* 9. Hang recovery & 3-hang context ban (EIO) */
    i915_ctx_create_ext_t hang_cc = { 0, 0, 0 };
    CHECK(ioctl(rfd, DRM_IOCTL_I915_CTX_CREATE_EXT, &hang_cc) == 0 && hang_cc.ctx_id != 0,
          "create hang context");
    uint32_t hang_bo = gem_create(rfd, 4096);
    uint64_t hang_va = 0x00200000ULL;
    uint32_t endless[4] = { (0x31U << 23) | (1U << 8) | 1U, (uint32_t)hang_va, 0U, 0U };
    gem_pwrite(rfd, hang_bo, 0, endless, sizeof(endless));
    i915_exec_obj2_t hobj;
    memset(&hobj, 0, sizeof(hobj));
    hobj.handle = hang_bo;
    hobj.offset = hang_va;
    hobj.flags = (1ULL << 4); /* PINNED */
    memset(&eb, 0, sizeof(eb));
    eb.buffers_ptr = (uint64_t)(uintptr_t)&hobj;
    eb.buffer_count = 1;
    eb.batch_len = sizeof(endless);
    eb.flags = 1ULL; /* RCS0 */
    eb.rsvd1 = hang_cc.ctx_id;
    for (int i = 0; i < 3; i++) {
        CHECK(ioctl(rfd, DRM_IOCTL_I915_GEM_EXECBUFFER2, &eb) == 0, "submit hang batch");
    }
    i915_reset_stats_t rs = { hang_cc.ctx_id, 0, 0, 0, 0, 0 };
    CHECK(ioctl(rfd, DRM_IOCTL_I915_GET_RESET_STATS, &rs) == 0 && rs.batch_active == 3 &&
              rs.reset_count >= 3,
          "GET_RESET_STATS reports 3 hangs");
    CHECK(ioctl(rfd, DRM_IOCTL_I915_GEM_EXECBUFFER2, &eb) < 0 && errno == EIO,
          "4th submit on 3-hang banned context -> EIO");

    /* Clean context still runs after hang recovery! */
    gem_pwrite(rfd, bo_batch, 0, rcs_cmd, sizeof(rcs_cmd));
    memset(objs, 0, sizeof(objs));
    objs[0].handle = bo_dst;
    objs[0].offset = dst_va;
    objs[0].flags = (1ULL << 4) | (1ULL << 3) | (1ULL << 2);
    objs[1].handle = bo_batch;
    objs[1].offset = 0x000012350000ULL;
    objs[1].flags = (1ULL << 4) | (1ULL << 3);
    memset(&eb, 0, sizeof(eb));
    eb.buffers_ptr = (uint64_t)(uintptr_t)objs;
    eb.buffer_count = 2;
    eb.batch_len = sizeof(rcs_cmd);
    eb.flags = 1ULL;
    eb.rsvd1 = cc.ctx_id;
    CHECK(ioctl(rfd, DRM_IOCTL_I915_GEM_EXECBUFFER2, &eb) == 0,
          "clean context runs after hang recovery");
    printf("i915: hang recovery & 3-hang context ban (EIO) OK\n");

    /* Cleanup */
    i915_ctx_destroy_t cd0 = { 0, 0 };
    CHECK(ioctl(rfd, DRM_IOCTL_I915_CTX_DESTROY, &cd0) < 0 && errno == ENOENT,
          "cannot destroy default ctx 0");
    i915_ctx_destroy_t cd1 = { hang_cc.ctx_id, 0 };
    CHECK(ioctl(rfd, DRM_IOCTL_I915_CTX_DESTROY, &cd1) == 0, "destroy hang ctx");
    i915_ctx_destroy_t cd2 = { cc.ctx_id, 0 };
    CHECK(ioctl(rfd, DRM_IOCTL_I915_CTX_DESTROY, &cd2) == 0, "destroy custom ctx");
    i915_vm_destroy_t vmd = { 0, vmc.vm_id };
    CHECK(ioctl(rfd, DRM_IOCTL_I915_VM_DESTROY, &vmd) == 0, "destroy VM");
    CHECK(ioctl(rfd, DRM_IOCTL_SYNCOBJ_DESTROY, &so) == 0, "destroy syncobj");
    CHECK(ioctl(rfd, DRM_IOCTL_I915_GEM_THROTTLE) == 0, "GEM_THROTTLE OK");

    close(cfd);
    close(rfd);
    printf("=== TRACK_G8_I915_FULL_OK ===\n");
    return 0;
}
