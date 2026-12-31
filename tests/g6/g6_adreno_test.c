/* SPDX-License-Identifier: BSD-2-Clause */
/* Copyright (c) 2026, James R Kane */
/*
 * Track G6 In-Guest Qualcomm Adreno 690 (`msm` v1.13.0) & SC8280XP MDSS v8.1
 * End-to-End Verification Suite.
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

/* MSM v1.13.0 UAPI structs (spec 04-drm-msm-uapi.md) */
typedef struct {
    uint32_t pipe;
    uint32_t param;
    uint64_t value;
    uint32_t len;
    uint32_t pad;
} msm_param_t;

typedef struct {
    uint64_t size;
    uint32_t flags;
    uint32_t handle;
} msm_gem_new_t;

typedef struct {
    uint32_t handle;
    uint32_t info;
    uint64_t value;
    uint32_t len;
    uint32_t pad;
} msm_gem_info_t;

typedef struct {
    uint32_t handle;
    uint32_t op;
    int64_t tv_sec;
    int64_t tv_nsec;
} msm_gem_cpu_prep_t;

typedef struct {
    uint32_t handle;
} msm_gem_cpu_fini_t;

typedef struct {
    uint32_t handle;
    uint32_t madv;
    uint32_t retained;
} msm_gem_madvise_t;

typedef struct {
    uint32_t flags;
    uint32_t prio;
    uint32_t id;
} msm_submitqueue_t;

typedef struct {
    uint64_t data;
    uint32_t id;
    uint32_t param;
    uint32_t len;
    uint32_t pad;
} msm_submitqueue_query_t;

typedef struct {
    uint32_t flags;
    uint32_t handle;
    uint64_t presumed;
} msm_submit_bo_t;

typedef struct {
    uint32_t type;
    uint32_t submit_idx;
    uint32_t submit_offset;
    uint32_t size;
    uint32_t pad;
    uint32_t nr_relocs;
    uint64_t relocs;
} msm_submit_cmd_t;

typedef struct {
    uint32_t handle;
    uint32_t flags;
    uint64_t point;
} msm_submit_syncobj_t;

typedef struct {
    uint32_t flags;
    uint32_t fence;
    uint32_t nr_bos;
    uint32_t nr_cmds;
    uint64_t bos;
    uint64_t cmds;
    int32_t fence_fd;
    uint32_t queueid;
    uint64_t in_syncobjs;
    uint64_t out_syncobjs;
    uint32_t nr_in_syncobjs;
    uint32_t nr_out_syncobjs;
    uint32_t syncobj_stride;
    uint32_t pad;
} msm_gem_submit_t;

typedef struct {
    uint32_t fence;
    uint32_t flags;
    int64_t tv_sec;
    int64_t tv_nsec;
    uint32_t queueid;
    uint32_t pad;
} msm_wait_fence_t;

typedef struct {
    uint32_t op;
    uint32_t handle;
    uint64_t obj_offset;
    uint64_t iova;
    uint64_t range;
    uint32_t flags;
    uint32_t pad;
} msm_vm_bind_op_t;

typedef struct {
    uint32_t flags;
    uint32_t nr_ops;
    int32_t fence_fd;
    uint32_t queue_id;
    uint64_t in_syncobjs;
    uint64_t out_syncobjs;
    uint32_t nr_in_syncobjs;
    uint32_t nr_out_syncobjs;
    uint32_t syncobj_stride;
    uint32_t op_stride;
    msm_vm_bind_op_t op;
} msm_vm_bind_t;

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

#define DRM_IOCTL_MSM_GET_PARAM         _IOWR('d', 0x40, msm_param_t)
#define DRM_IOCTL_MSM_SET_PARAM         _IOW('d', 0x41, msm_param_t)
#define DRM_IOCTL_MSM_GEM_NEW           _IOWR('d', 0x42, msm_gem_new_t)
#define DRM_IOCTL_MSM_GEM_INFO          _IOWR('d', 0x43, msm_gem_info_t)
#define DRM_IOCTL_MSM_GEM_CPU_PREP      _IOW('d', 0x44, msm_gem_cpu_prep_t)
#define DRM_IOCTL_MSM_GEM_CPU_FINI      _IOW('d', 0x45, msm_gem_cpu_fini_t)
#define DRM_IOCTL_MSM_GEM_SUBMIT        _IOWR('d', 0x46, msm_gem_submit_t)
#define DRM_IOCTL_MSM_WAIT_FENCE        _IOW('d', 0x47, msm_wait_fence_t)
#define DRM_IOCTL_MSM_GEM_MADVISE       _IOWR('d', 0x48, msm_gem_madvise_t)
#define DRM_IOCTL_MSM_SUBMITQUEUE_NEW   _IOWR('d', 0x4a, msm_submitqueue_t)
#define DRM_IOCTL_MSM_SUBMITQUEUE_CLOSE _IOW('d', 0x4b, uint32_t)
#define DRM_IOCTL_MSM_SUBMITQUEUE_QUERY _IOW('d', 0x4c, msm_submitqueue_query_t)
#define DRM_IOCTL_MSM_VM_BIND           _IOWR('d', 0x4d, msm_vm_bind_t)

static int open_msm_node(const char *prefix, int start, int count) {
    char path[64], name[32], date[32], desc[64];
    for (int i = 0; i < count; i++) {
        snprintf(path, sizeof(path), "/dev/dri/%s%d", prefix, start + i);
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
        if (ioctl(fd, DRM_IOCTL_VERSION, &ver) == 0 && strcmp(name, "msm") == 0) {
            CHECK(ver.version_major == 1 && ver.version_minor == 13 && ver.version_patchlevel == 0,
                  "msm version 1.13.0");
            CHECK(strcmp(desc, "MSM Snapdragon") == 0, "msm desc");
            printf("  opened %s: %s %d.%d.%d (%s)\n", path, name, ver.version_major,
                   ver.version_minor, ver.version_patchlevel, desc);
            return fd;
        }
        close(fd);
    }
    return -1;
}

static uint64_t get_msm_param(int fd, uint32_t param) {
    msm_param_t p = { .pipe = 0x10U, .param = param };
    CHECK(ioctl(fd, DRM_IOCTL_MSM_GET_PARAM, &p) == 0, "MSM_GET_PARAM");
    return p.value;
}

int main(void) {
    int card_fd = open_msm_node("card", 0, 12);
    CHECK(card_fd >= 0, "find msm card node");
    int rend_fd = open_msm_node("renderD", 128, 12);
    CHECK(rend_fd >= 0, "find msm render node");

    /* 1. Adreno 690 Mesa Turnip/Freedreno startup contract parameters */
    CHECK(get_msm_param(rend_fd, 0x01U) == 0ULL, "GPU_ID == 0");
    CHECK(get_msm_param(rend_fd, 0x02U) == 0x00400000ULL, "GMEM_SIZE == 4 MiB");
    CHECK(get_msm_param(rend_fd, 0x03U) == 0x0000ffff06090000ULL, "CHIP_ID == Adreno 690");
    CHECK(get_msm_param(rend_fd, 0x04U) == 690000000ULL, "MAX_FREQ == 690 MHz");
    uint64_t ts0 = get_msm_param(rend_fd, 0x05U);
    uint64_t ts1 = get_msm_param(rend_fd, 0x05U);
    CHECK(ts1 > ts0, "TIMESTAMP advances");
    CHECK(get_msm_param(rend_fd, 0x06U) == 0ULL, "GMEM_BASE == 0");
    CHECK(get_msm_param(rend_fd, 0x07U) == 12ULL, "PRIORITIES == 12");
    CHECK(get_msm_param(rend_fd, 0x0eU) == 0x0000000100000000ULL, "VA_START == 4 GiB");
    CHECK(get_msm_param(rend_fd, 0x0fU) == 0x0000ffff00000000ULL, "VA_SIZE == 256 TiB - 4 GiB");
    CHECK(get_msm_param(rend_fd, 0x10U) == 16ULL, "HIGHEST_BANK_BIT == 16");
    CHECK(get_msm_param(rend_fd, 0x12U) == 0x6ULL, "UBWC_SWIZZLE == 0x6");
    CHECK(get_msm_param(rend_fd, 0x13U) == 1ULL, "MACROTILE_MODE == 1");
    CHECK(get_msm_param(rend_fd, 0x14U) == 0x00001ffffffff000ULL, "UCHE_TRAP_BASE");

    /* 2. SET_PARAM (SYSPROF, COMM) */
    const char *comm = "turnip-test";
    msm_param_t sp = { .pipe = 0x10U, .param = 0x0cU, .value = (uintptr_t)comm, .len = 11U };
    CHECK(ioctl(rend_fd, DRM_IOCTL_MSM_SET_PARAM, &sp) == 0, "SET_PARAM COMM");

    /* 3. GEM_NEW, GEM_INFO (OFFSET/mmap, GET_IOVA, SET_IOVA, NAME, FLAGS), CPU_PREP/FINI, MADVISE */
    msm_gem_new_t gn = { .size = 8192ULL, .flags = 0x00080000U | 0x00020000U };
    CHECK(ioctl(rend_fd, DRM_IOCTL_MSM_GEM_NEW, &gn) == 0 && gn.handle > 0U, "MSM_GEM_NEW");

    msm_gem_info_t gi = { .handle = gn.handle, .info = 0x00U };
    CHECK(ioctl(rend_fd, DRM_IOCTL_MSM_GEM_INFO, &gi) == 0 && gi.value != 0ULL, "GET_OFFSET");
    void *mp = mmap(NULL, 8192U, PROT_READ | PROT_WRITE, MAP_SHARED, rend_fd, (off_t)gi.value);
    CHECK(mp != MAP_FAILED, "mmap msm GEM");
    ((uint32_t *)mp)[0] = 0x0609a690U;
    CHECK(((uint32_t *)mp)[0] == 0x0609a690U, "mmap R/W verify");
    munmap(mp, 8192U);

    gi = (msm_gem_info_t){ .handle = gn.handle, .info = 0x04U, .value = 0x0000000200000000ULL };
    CHECK(ioctl(rend_fd, DRM_IOCTL_MSM_GEM_INFO, &gi) == 0, "SET_IOVA");
    gi = (msm_gem_info_t){ .handle = gn.handle, .info = 0x01U };
    CHECK(ioctl(rend_fd, DRM_IOCTL_MSM_GEM_INFO, &gi) == 0 &&
              gi.value == 0x0000000200000000ULL,
          "GET_IOVA matches SET_IOVA");

    const char *bname = "a690-ib1";
    gi = (msm_gem_info_t){ .handle = gn.handle, .info = 0x02U, .value = (uintptr_t)bname, .len = 8U };
    CHECK(ioctl(rend_fd, DRM_IOCTL_MSM_GEM_INFO, &gi) == 0, "SET_NAME");
    char got_name[16] = {};
    gi = (msm_gem_info_t){ .handle = gn.handle, .info = 0x03U, .value = (uintptr_t)got_name, .len = 16U };
    CHECK(ioctl(rend_fd, DRM_IOCTL_MSM_GEM_INFO, &gi) == 0 && strcmp(got_name, "a690-ib1") == 0,
          "GET_NAME");

    msm_gem_cpu_prep_t cp = { .handle = gn.handle, .op = 3U };
    CHECK(ioctl(rend_fd, DRM_IOCTL_MSM_GEM_CPU_PREP, &cp) == 0, "CPU_PREP");
    msm_gem_cpu_fini_t cf = { .handle = gn.handle };
    CHECK(ioctl(rend_fd, DRM_IOCTL_MSM_GEM_CPU_FINI, &cf) == 0, "CPU_FINI");

    msm_gem_madvise_t ma = { .handle = gn.handle, .madv = 1U };
    CHECK(ioctl(rend_fd, DRM_IOCTL_MSM_GEM_MADVISE, &ma) == 0 && ma.retained == 1U, "MADVISE");

    /* 4. Submitqueues + GEM_SUBMIT (relocs rejected, valid submit + sync_file + timeline syncobj) */
    msm_submitqueue_t sq = { .flags = 1U, .prio = 0U };
    CHECK(ioctl(rend_fd, DRM_IOCTL_MSM_SUBMITQUEUE_NEW, &sq) == 0 && sq.id > 0U, "SUBMITQUEUE_NEW");

    msm_submit_bo_t sbo = { .flags = 1U, .handle = gn.handle };
    msm_submit_cmd_t bad_cmd = { .type = 1U, .submit_idx = 0U, .size = 16U, .nr_relocs = 1U };
    msm_gem_submit_t bad_sub = {
        .flags = 0x10U, .nr_bos = 1U, .nr_cmds = 1U,
        .bos = (uintptr_t)&sbo, .cmds = (uintptr_t)&bad_cmd, .queueid = sq.id,
    };
    CHECK(ioctl(rend_fd, DRM_IOCTL_MSM_GEM_SUBMIT, &bad_sub) < 0 && errno == EINVAL,
          "A690 rejects nr_relocs != 0 with EINVAL");

    drm_syncobj_create_t sc = {};
    CHECK(ioctl(rend_fd, DRM_IOCTL_SYNCOBJ_CREATE, &sc) == 0 && sc.handle > 0U, "SYNCOBJ_CREATE");
    msm_submit_syncobj_t out_so = { .handle = sc.handle, .flags = 0U, .point = 7ULL };
    msm_submit_cmd_t good_cmd = { .type = 1U, .submit_idx = 0U, .size = 16U, .nr_relocs = 0U };
    msm_gem_submit_t sub = {
        .flags = 0x10U | 0x20000000U | 0x04000000U,
        .nr_bos = 1U, .nr_cmds = 1U,
        .bos = (uintptr_t)&sbo, .cmds = (uintptr_t)&good_cmd,
        .fence_fd = -1, .queueid = sq.id,
        .out_syncobjs = (uintptr_t)&out_so, .nr_out_syncobjs = 1U,
        .syncobj_stride = sizeof(msm_submit_syncobj_t),
    };
    CHECK(ioctl(rend_fd, DRM_IOCTL_MSM_GEM_SUBMIT, &sub) == 0 && sub.fence > 0U &&
              sub.fence_fd >= 0,
          "MSM_GEM_SUBMIT with sync_file & timeline syncobj");

    sync_file_info_t sfi = {};
    CHECK(ioctl(sub.fence_fd, SYNC_IOC_FILE_INFO, &sfi) == 0 && sfi.status == 1,
          "sync_file signalled");
    close(sub.fence_fd);

    uint64_t qpt = 0ULL;
    uint32_t qh = sc.handle;
    drm_syncobj_timeline_array_t ta = {
        .handles = (uintptr_t)&qh, .points = (uintptr_t)&qpt, .count_handles = 1U,
    };
    CHECK(ioctl(rend_fd, DRM_IOCTL_SYNCOBJ_QUERY, &ta) == 0 && qpt == 7ULL,
          "timeline syncobj reached point 7");
    CHECK(ioctl(rend_fd, DRM_IOCTL_SYNCOBJ_DESTROY, &sc) == 0, "SYNCOBJ_DESTROY");

    msm_wait_fence_t wf = { .fence = sub.fence, .queueid = sq.id };
    CHECK(ioctl(rend_fd, DRM_IOCTL_MSM_WAIT_FENCE, &wf) == 0, "WAIT_FENCE");

    uint32_t qfaults = 99U;
    msm_submitqueue_query_t sqq = {
        .data = (uintptr_t)&qfaults, .id = sq.id, .param = 0U, .len = sizeof(qfaults),
    };
    CHECK(ioctl(rend_fd, DRM_IOCTL_MSM_SUBMITQUEUE_QUERY, &sqq) == 0 && qfaults == 0U,
          "SUBMITQUEUE_QUERY faults == 0");
    CHECK(ioctl(rend_fd, DRM_IOCTL_MSM_SUBMITQUEUE_CLOSE, &sq.id) == 0, "SUBMITQUEUE_CLOSE");

    /* 5. Second DRM fd with explicit VM_BIND mode */
    int vm_fd = open_msm_node("renderD", 128, 12);
    CHECK(vm_fd >= 0, "open second msm render fd");
    msm_param_t en_vm = { .pipe = 0x10U, .param = 0x16U, .value = 1ULL };
    CHECK(ioctl(vm_fd, DRM_IOCTL_MSM_SET_PARAM, &en_vm) == 0, "SET_PARAM EN_VM_BIND=1");
    msm_gem_new_t vbo = { .size = 4096ULL, .flags = 0x00020000U };
    CHECK(ioctl(vm_fd, DRM_IOCTL_MSM_GEM_NEW, &vbo) == 0, "VM_BIND GEM_NEW");
    msm_gem_info_t bad_iova = { .handle = vbo.handle, .info = 0x01U };
    CHECK(ioctl(vm_fd, DRM_IOCTL_MSM_GEM_INFO, &bad_iova) < 0 && errno == EINVAL,
          "GET_IOVA rejected when EN_VM_BIND enabled");

    msm_vm_bind_t vb = {
        .flags = 0x02U, .nr_ops = 1U, .fence_fd = -1, .op_stride = sizeof(msm_vm_bind_op_t),
        .op = { .op = 2U, .handle = vbo.handle, .iova = 0x0000000300000000ULL, .range = 4096ULL },
    };
    CHECK(ioctl(vm_fd, DRM_IOCTL_MSM_VM_BIND, &vb) == 0 && vb.fence_fd >= 0, "VM_BIND MAP");
    close(vb.fence_fd);
    vb.flags = 0U;
    vb.op.op = 1U;
    CHECK(ioctl(vm_fd, DRM_IOCTL_MSM_VM_BIND, &vb) == 0, "VM_BIND UNMAP");
    close(vm_fd);

    /* 6. PRIME DMA-BUF export/import & MDSS v8.1 KMS atomic flip */
    drm_prime_handle_t pe = { .handle = gn.handle, .flags = O_CLOEXEC, .fd = -1 };
    CHECK(ioctl(rend_fd, DRM_IOCTL_PRIME_HANDLE_TO_FD, &pe) == 0 && pe.fd >= 0, "PRIME export");
    drm_prime_handle_t pi = { .fd = pe.fd };
    CHECK(ioctl(card_fd, DRM_IOCTL_PRIME_FD_TO_HANDLE, &pi) == 0 && pi.handle > 0U, "PRIME import");
    close(pe.fd);

    drm_mode_create_dumb_t dm = { .width = 1920U, .height = 1080U, .bpp = 32U };
    CHECK(ioctl(card_fd, DRM_IOCTL_MODE_CREATE_DUMB, &dm) == 0 && dm.handle > 0U, "CREATE_DUMB");
    drm_mode_fb_cmd2_t fb2 = {
        .width = 1920U, .height = 1080U, .pixel_format = 0x34325258U,
        .handles = { dm.handle }, .pitches = { dm.pitch },
    };
    CHECK(ioctl(card_fd, DRM_IOCTL_MODE_ADDFB2, &fb2) == 0 && fb2.fb_id > 0U, "ADDFB2");
    mb_drm_atomic_t at = {
        .crtc_id = 1U, .fb_id = fb2.fb_id, .src_w = 1920U, .src_h = 1080U,
        .crtc_w = 1920U, .crtc_h = 1080U, .in_fence_fd = -1, .out_fence_fd = -1,
    };
    CHECK(ioctl(card_fd, DRM_IOCTL_MODE_ATOMIC, &at) == 0 && at.out_fence_fd >= 0,
          "MDSS v8.1 MODE_ATOMIC");
    close(at.out_fence_fd);

    close(rend_fd);
    close(card_fd);
    printf("=== TRACK_G6_ADRENO_FULL_OK ===\n");
    return 0;
}
