/* SPDX-License-Identifier: BSD-2-Clause */
/* Copyright (c) 2026, James R Kane */
/*
 * Track G5 In-Guest Native AMD Radeon RDNA2 (Raphael 1002:164e) & Southern
 * Islands (Tahiti XT / Mac Pro 6,1 FirePro D700 1002:6798) UAPI Test Suite.
 * Compiled with stock FreeBSD userland clang (C17) and run inside QEMU across
 * amd64, arm64, and riscv64 via `./mb radtest`.
 */

#include <errno.h>
#include <fcntl.h>
#include <poll.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/event.h>
#include <sys/ioctl.h>
#include <sys/mman.h>
#include <sys/sysctl.h>
#include <sys/wait.h>
#include <unistd.h>

#define CHECK(cond, msg)                                                                           \
    do {                                                                                           \
        if (!(cond)) {                                                                             \
            fprintf(stderr, "FAIL [%s:%d]: %s (errno=%d: %s)\n", __FILE__, __LINE__, (msg), errno, \
                    strerror(errno));                                                              \
            exit(1);                                                                               \
        }                                                                                          \
    } while (0)

/* ---------------- Upstream MIT DRM & AMDGPU 3.64.0 Wire Definitions ---------------- */

struct drm_version_u {
    int version_major;
    int version_minor;
    int version_patchlevel;
    size_t name_len;
    char *name;
    size_t date_len;
    char *date;
    size_t desc_len;
    char *desc;
};

struct drm_prime_handle_u {
    uint32_t handle;
    uint32_t flags;
    int32_t fd;
};

struct drm_syncobj_create_u {
    uint32_t handle;
    uint32_t flags;
};

struct drm_syncobj_destroy_u {
    uint32_t handle;
    uint32_t pad;
};

struct drm_syncobj_handle_u {
    uint32_t handle;
    uint32_t flags;
    int32_t fd;
    uint32_t pad;
};

struct drm_syncobj_wait_u {
    uint64_t handles;
    int64_t timeout_nsec;
    uint32_t count_handles;
    uint32_t flags;
    uint32_t first_signaled;
    uint32_t pad;
};

struct drm_syncobj_array_u {
    uint64_t handles;
    uint32_t count_handles;
    uint32_t pad;
};

struct drm_syncobj_timeline_wait_u {
    uint64_t handles;
    uint64_t points;
    int64_t timeout_nsec;
    uint32_t count_handles;
    uint32_t flags;
    uint32_t first_signaled;
    uint32_t pad;
};

struct drm_syncobj_timeline_array_u {
    uint64_t handles;
    uint64_t points;
    uint32_t count_handles;
    uint32_t flags;
};

struct drm_syncobj_transfer_u {
    uint32_t src_handle;
    uint32_t dst_handle;
    uint64_t src_point;
    uint64_t dst_point;
    uint32_t flags;
    uint32_t pad;
};

struct sync_merge_data_u {
    char name[32];
    int32_t fd2;
    int32_t fence;
    uint32_t flags;
    uint32_t pad;
};

struct sync_file_info_u {
    char name[32];
    int32_t status;
    uint32_t flags;
    uint32_t num_fences;
    uint32_t pad;
    uint64_t sync_fence_info;
};

struct drm_mode_create_dumb_u {
    uint32_t height;
    uint32_t width;
    uint32_t bpp;
    uint32_t flags;
    uint32_t handle;
    uint32_t pitch;
    uint64_t size;
};

struct drm_mode_fb_cmd2_u {
    uint32_t fb_id;
    uint32_t width;
    uint32_t height;
    uint32_t pixel_format;
    uint32_t flags;
    uint32_t handles[4];
    uint32_t pitches[4];
    uint32_t offsets[4];
    uint64_t modifier[4];
};

struct drm_mode_atomic_u {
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
};

#define DRM_IOCTL_VERSION _IOWR('d', 0x00, struct drm_version_u)
#define DRM_IOCTL_PRIME_HANDLE_TO_FD _IOWR('d', 0x2d, struct drm_prime_handle_u)
#define DRM_IOCTL_PRIME_FD_TO_HANDLE _IOWR('d', 0x2e, struct drm_prime_handle_u)
#define DRM_IOCTL_MODE_RMFB _IOWR('d', 0xaf, uint32_t)
#define DRM_IOCTL_MODE_CREATE_DUMB _IOWR('d', 0xb2, struct drm_mode_create_dumb_u)
#define DRM_IOCTL_MODE_ADDFB2 _IOWR('d', 0xb8, struct drm_mode_fb_cmd2_u)
#define DRM_IOCTL_MODE_ATOMIC _IOWR('d', 0xbc, struct drm_mode_atomic_u)
#define DRM_IOCTL_SYNCOBJ_CREATE _IOWR('d', 0xbf, struct drm_syncobj_create_u)
#define DRM_IOCTL_SYNCOBJ_DESTROY _IOWR('d', 0xc0, struct drm_syncobj_destroy_u)
#define DRM_IOCTL_SYNCOBJ_HANDLE_TO_FD _IOWR('d', 0xc1, struct drm_syncobj_handle_u)
#define DRM_IOCTL_SYNCOBJ_FD_TO_HANDLE _IOWR('d', 0xc2, struct drm_syncobj_handle_u)
#define DRM_IOCTL_SYNCOBJ_WAIT _IOWR('d', 0xc3, struct drm_syncobj_wait_u)
#define DRM_IOCTL_SYNCOBJ_RESET _IOWR('d', 0xc4, struct drm_syncobj_array_u)
#define DRM_IOCTL_SYNCOBJ_SIGNAL _IOWR('d', 0xc5, struct drm_syncobj_array_u)
#define DRM_IOCTL_SYNCOBJ_TIMELINE_WAIT _IOWR('d', 0xca, struct drm_syncobj_timeline_wait_u)
#define DRM_IOCTL_SYNCOBJ_QUERY _IOWR('d', 0xcb, struct drm_syncobj_timeline_array_u)
#define DRM_IOCTL_SYNCOBJ_TRANSFER _IOWR('d', 0xcc, struct drm_syncobj_transfer_u)
#define DRM_IOCTL_SYNCOBJ_TIMELINE_SIGNAL _IOWR('d', 0xcd, struct drm_syncobj_timeline_array_u)

#define SYNC_IOC_MERGE _IOWR('>', 3, struct sync_merge_data_u)
#define SYNC_IOC_FILE_INFO _IOWR('>', 4, struct sync_file_info_u)

/* AMDGPU ioctl structures */
union drm_amdgpu_gem_create_u {
    struct {
        uint64_t bo_size;
        uint64_t alignment;
        uint64_t domains;
        uint64_t domain_flags;
    } in;
    struct {
        uint32_t handle;
        uint32_t _pad;
    } out;
};

union drm_amdgpu_gem_mmap_u {
    struct {
        uint32_t handle;
        uint32_t _pad;
    } in;
    struct {
        uint64_t addr_ptr;
    } out;
};

union drm_amdgpu_ctx_u {
    struct {
        uint32_t op;
        uint32_t flags;
        uint32_t ctx_id;
        uint32_t priority;
    } in;
    struct {
        uint64_t flags;
        uint32_t hangs;
        uint32_t reset_status;
    } out;
};

union drm_amdgpu_bo_list_u {
    struct {
        uint32_t operation;
        uint32_t list_handle;
        uint32_t bo_number;
        uint32_t bo_info_size;
        uint64_t bo_info_ptr;
    } in;
    struct {
        uint32_t list_handle;
        uint32_t _pad;
    } out;
};

struct drm_amdgpu_bo_list_entry_u {
    uint32_t bo_handle;
    uint32_t bo_priority;
};

union drm_amdgpu_cs_u {
    struct {
        uint32_t ctx_id;
        uint32_t bo_list_handle;
        uint32_t num_chunks;
        uint32_t flags;
        uint64_t chunks;
    } in;
    struct {
        uint64_t handle;
    } out;
};

struct drm_amdgpu_cs_chunk_u {
    uint32_t chunk_id;
    uint32_t length_dw;
    uint64_t chunk_data;
};

struct drm_amdgpu_cs_chunk_ib_u {
    uint32_t _pad;
    uint32_t flags;
    uint64_t va_start;
    uint32_t ib_bytes;
    uint32_t ip_type;
    uint32_t ip_instance;
    uint32_t ring;
};

struct drm_amdgpu_cs_chunk_syncobj_u {
    uint32_t handle;
    uint32_t flags;
    uint64_t point;
};

struct drm_amdgpu_info_u {
    uint64_t return_pointer;
    uint32_t return_size;
    uint32_t query;
    union {
        struct {
            uint32_t type;
            uint32_t ip_instance;
        } query_hw_ip;
        struct {
            uint32_t dword_offset;
            uint32_t count;
            uint32_t instance;
            uint32_t flags;
        } read_mmr_reg;
        struct {
            uint32_t type;
        } sensor_info;
        struct {
            uint32_t type;
            uint32_t offset;
        } vbios_info;
        uint32_t raw[4];
    };
};

struct drm_amdgpu_gem_metadata_u {
    uint32_t handle;
    uint32_t op;
    struct {
        uint64_t flags;
        uint64_t tiling_info;
        uint32_t data_size_bytes;
        uint32_t data[64];
    } data;
};

union drm_amdgpu_gem_wait_idle_u {
    struct {
        uint32_t handle;
        uint32_t flags;
        uint64_t timeout;
    } in;
    struct {
        uint32_t status;
        uint32_t domain;
    } out;
};

struct drm_amdgpu_gem_va_u {
    uint32_t handle;
    uint32_t _pad;
    uint32_t operation;
    uint32_t flags;
    uint64_t va_address;
    uint64_t offset_in_bo;
    uint64_t map_size;
};

union drm_amdgpu_wait_cs_u {
    struct {
        uint64_t handle;
        uint64_t timeout;
        uint32_t ip_type;
        uint32_t ip_instance;
        uint32_t ring;
        uint32_t ctx_id;
    } in;
    struct {
        uint64_t status;
    } out;
};

struct drm_amdgpu_gem_op_u {
    uint32_t handle;
    uint32_t op;
    uint64_t value;
};

struct drm_amdgpu_userq_stub_u {
    uint64_t data[4];
};

#define DRM_IOCTL_AMDGPU_GEM_CREATE _IOWR('d', 0x40, union drm_amdgpu_gem_create_u)
#define DRM_IOCTL_AMDGPU_GEM_MMAP _IOWR('d', 0x41, union drm_amdgpu_gem_mmap_u)
#define DRM_IOCTL_AMDGPU_CTX _IOWR('d', 0x42, union drm_amdgpu_ctx_u)
#define DRM_IOCTL_AMDGPU_BO_LIST _IOWR('d', 0x43, union drm_amdgpu_bo_list_u)
#define DRM_IOCTL_AMDGPU_CS _IOWR('d', 0x44, union drm_amdgpu_cs_u)
#define DRM_IOCTL_AMDGPU_INFO _IOW('d', 0x45, struct drm_amdgpu_info_u)
#define DRM_IOCTL_AMDGPU_GEM_METADATA _IOWR('d', 0x46, struct drm_amdgpu_gem_metadata_u)
#define DRM_IOCTL_AMDGPU_GEM_WAIT_IDLE _IOWR('d', 0x47, union drm_amdgpu_gem_wait_idle_u)
#define DRM_IOCTL_AMDGPU_GEM_VA _IOW('d', 0x48, struct drm_amdgpu_gem_va_u)
#define DRM_IOCTL_AMDGPU_WAIT_CS _IOWR('d', 0x49, union drm_amdgpu_wait_cs_u)
#define DRM_IOCTL_AMDGPU_GEM_OP _IOWR('d', 0x50, struct drm_amdgpu_gem_op_u)
#define DRM_IOCTL_AMDGPU_USERQ _IOWR('d', 0x56, struct drm_amdgpu_userq_stub_u)
#define DRM_IOCTL_AMDGPU_USERQ_SIGNAL _IOWR('d', 0x57, struct drm_amdgpu_userq_stub_u)
#define DRM_IOCTL_AMDGPU_USERQ_WAIT _IOWR('d', 0x58, struct drm_amdgpu_userq_stub_u)

enum {
    AMDGPU_GEM_DOMAIN_CPU = 0x1,
    AMDGPU_GEM_DOMAIN_GTT = 0x2,
    AMDGPU_GEM_DOMAIN_VRAM = 0x4,
    AMDGPU_GEM_CREATE_CPU_ACCESS_REQUIRED = 1 << 0,
    AMDGPU_GEM_CREATE_NO_CPU_ACCESS = 1 << 1,
    AMDGPU_VA_OP_MAP = 1,
    AMDGPU_VA_OP_UNMAP = 2,
    AMDGPU_VM_PAGE_READABLE = 1 << 1,
    AMDGPU_VM_PAGE_WRITEABLE = 1 << 2,
    AMDGPU_VM_PAGE_EXECUTABLE = 1 << 3,
    AMDGPU_CTX_OP_ALLOC_CTX = 1,
    AMDGPU_CTX_OP_FREE_CTX = 2,
    AMDGPU_CTX_OP_QUERY_STATE = 3,
    AMDGPU_CTX_OP_QUERY_STATE2 = 4,
    AMDGPU_CTX_OP_GET_STABLE_PSTATE = 5,
    AMDGPU_CTX_OP_SET_STABLE_PSTATE = 6,
    AMDGPU_BO_LIST_OP_CREATE = 0,
    AMDGPU_BO_LIST_OP_DESTROY = 1,
    AMDGPU_BO_LIST_OP_UPDATE = 2,
    AMDGPU_HW_IP_GFX = 0,
    AMDGPU_HW_IP_COMPUTE = 1,
    AMDGPU_HW_IP_DMA = 2,
    AMDGPU_CHUNK_ID_IB = 0x01,
    AMDGPU_CHUNK_ID_SYNCOBJ_IN = 0x04,
    AMDGPU_CHUNK_ID_SYNCOBJ_OUT = 0x05,
    AMDGPU_CHUNK_ID_SYNCOBJ_TIMELINE_WAIT = 0x08,
    AMDGPU_CHUNK_ID_SYNCOBJ_TIMELINE_SIGNAL = 0x09,
    AMDGPU_INFO_HW_IP_INFO = 0x02,
    AMDGPU_INFO_VRAM_GTT = 0x14,
    AMDGPU_INFO_READ_MMR_REG = 0x15,
    AMDGPU_INFO_DEV_INFO = 0x16,
    AMDGPU_INFO_MEMORY = 0x19,
    AMDGPU_INFO_VBIOS = 0x1b,
    AMDGPU_INFO_SENSOR = 0x1d,
    AMDGPU_INFO_VRAM_LOST_COUNTER = 0x1f,
    AMDGPU_INFO_MAX_IBS = 0x22,
};

static uint32_t rd32(const uint8_t *p, size_t off) {
    return (uint32_t)p[off] | ((uint32_t)p[off + 1] << 8) | ((uint32_t)p[off + 2] << 16) |
           ((uint32_t)p[off + 3] << 24);
}

static uint64_t rd64(const uint8_t *p, size_t off) {
    return (uint64_t)rd32(p, off) | ((uint64_t)rd32(p, off + 4) << 32);
}

static int amd_info(int fd, uint32_t query, uint32_t a0, uint32_t a1, void *out, uint32_t out_sz) {
    struct drm_amdgpu_info_u req;
    memset(&req, 0, sizeof(req));
    req.return_pointer = (uint64_t)(uintptr_t)out;
    req.return_size = out_sz;
    req.query = query;
    req.raw[0] = a0;
    req.raw[1] = a1;
    return ioctl(fd, DRM_IOCTL_AMDGPU_INFO, &req);
}

static uint32_t amd_bo_create(int fd, uint64_t size, uint64_t domains, uint64_t flags) {
    union drm_amdgpu_gem_create_u req;
    memset(&req, 0, sizeof(req));
    req.in.bo_size = size;
    req.in.alignment = 4096;
    req.in.domains = domains;
    req.in.domain_flags = flags;
    CHECK(ioctl(fd, DRM_IOCTL_AMDGPU_GEM_CREATE, &req) == 0, "GEM_CREATE");
    CHECK(req.out.handle != 0, "GEM_CREATE handle != 0");
    return req.out.handle;
}

static void *amd_bo_mmap(int fd, uint32_t handle, uint64_t size) {
    union drm_amdgpu_gem_mmap_u req;
    memset(&req, 0, sizeof(req));
    req.in.handle = handle;
    CHECK(ioctl(fd, DRM_IOCTL_AMDGPU_GEM_MMAP, &req) == 0, "GEM_MMAP");
    void *p = mmap(NULL, (size_t)size, PROT_READ | PROT_WRITE, MAP_SHARED, fd,
                   (off_t)req.out.addr_ptr);
    CHECK(p != MAP_FAILED, "mmap BO");
    return p;
}

static void amd_va_map(int fd, uint32_t handle, uint64_t va, uint64_t size) {
    struct drm_amdgpu_gem_va_u req;
    memset(&req, 0, sizeof(req));
    req.handle = handle;
    req.operation = AMDGPU_VA_OP_MAP;
    req.flags = AMDGPU_VM_PAGE_READABLE | AMDGPU_VM_PAGE_WRITEABLE | AMDGPU_VM_PAGE_EXECUTABLE;
    req.va_address = va;
    req.offset_in_bo = 0;
    req.map_size = size;
    CHECK(ioctl(fd, DRM_IOCTL_AMDGPU_GEM_VA, &req) == 0, "GEM_VA MAP");
}

static uint32_t amd_ctx_alloc(int fd) {
    union drm_amdgpu_ctx_u req;
    memset(&req, 0, sizeof(req));
    req.in.op = AMDGPU_CTX_OP_ALLOC_CTX;
    CHECK(ioctl(fd, DRM_IOCTL_AMDGPU_CTX, &req) == 0, "CTX ALLOC");
    return (uint32_t)(req.out.flags & 0xffffffffULL);
}

static uint64_t amd_ctx_query2(int fd, uint32_t ctx_id) {
    union drm_amdgpu_ctx_u req;
    memset(&req, 0, sizeof(req));
    req.in.op = AMDGPU_CTX_OP_QUERY_STATE2;
    req.in.ctx_id = ctx_id;
    CHECK(ioctl(fd, DRM_IOCTL_AMDGPU_CTX, &req) == 0, "CTX QUERY2");
    return req.out.flags;
}

static int amd_cs_submit(int fd, uint32_t ctx_id, uint32_t bo_list, uint32_t ip, uint32_t ring,
                         uint64_t ib_va, uint32_t ib_bytes, uint32_t out_syncobj,
                         uint64_t *out_handle) {
    struct drm_amdgpu_cs_chunk_ib_u ib;
    memset(&ib, 0, sizeof(ib));
    ib.va_start = ib_va;
    ib.ib_bytes = ib_bytes;
    ib.ip_type = ip;
    ib.ring = ring;

    struct drm_amdgpu_cs_chunk_u chunks[2];
    uint64_t ptrs[2];
    uint32_t n = 0;

    chunks[n].chunk_id = AMDGPU_CHUNK_ID_IB;
    chunks[n].length_dw = sizeof(ib) / 4;
    chunks[n].chunk_data = (uint64_t)(uintptr_t)&ib;
    ptrs[n] = (uint64_t)(uintptr_t)&chunks[n];
    n++;

    if (out_syncobj != 0) {
        chunks[n].chunk_id = AMDGPU_CHUNK_ID_SYNCOBJ_OUT;
        chunks[n].length_dw = 1;
        chunks[n].chunk_data = (uint64_t)(uintptr_t)&out_syncobj;
        ptrs[n] = (uint64_t)(uintptr_t)&chunks[n];
        n++;
    }

    union drm_amdgpu_cs_u cs;
    memset(&cs, 0, sizeof(cs));
    cs.in.ctx_id = ctx_id;
    cs.in.bo_list_handle = bo_list;
    cs.in.num_chunks = n;
    cs.in.chunks = (uint64_t)(uintptr_t)ptrs;
    int rc = ioctl(fd, DRM_IOCTL_AMDGPU_CS, &cs);
    if (rc == 0 && out_handle != NULL) {
        *out_handle = cs.out.handle;
    }
    return rc;
}

static uint64_t amd_wait_cs(int fd, uint64_t handle, uint32_t ip, uint32_t ring, uint64_t timeout) {
    union drm_amdgpu_wait_cs_u w;
    memset(&w, 0, sizeof(w));
    w.in.handle = handle;
    w.in.timeout = timeout;
    w.in.ip_type = ip;
    w.in.ring = ring;
    CHECK(ioctl(fd, DRM_IOCTL_AMDGPU_WAIT_CS, &w) == 0, "WAIT_CS");
    return w.out.status;
}

static uint32_t pm4_hdr(uint8_t op, uint32_t body_dw, int compute) {
    return (3U << 30) | (((body_dw - 1U) & 0x3fffU) << 16) | ((uint32_t)op << 8) |
           (compute ? 2U : 0U);
}

static uint32_t emit_pm4_write32(uint32_t *ib, int compute, uint64_t dst_va, uint32_t val) {
    ib[0] = pm4_hdr(0x37U, 4U, compute);
    ib[1] = (5U << 8) | (1U << 16);
    ib[2] = (uint32_t)(dst_va & 0xffffffffULL);
    ib[3] = (uint32_t)(dst_va >> 32);
    ib[4] = val;
    return 20U;
}

static uint32_t emit_pm4_wait_hang(uint32_t *ib, int compute, uint64_t va) {
    ib[0] = pm4_hdr(0x3cU, 6U, compute);
    ib[1] = (1U << 4) | 3U; /* memory space, EQ */
    ib[2] = (uint32_t)(va & 0xffffffffULL);
    ib[3] = (uint32_t)(va >> 32);
    ib[4] = 0xdeadbeefU;
    ib[5] = 0xffffffffU;
    ib[6] = 10U;
    return 28U;
}

static int find_amdgpu_node(int is_card, uint32_t want_dev_id, char *out_path, size_t cap) {
    int base = is_card ? 0 : 128;
    for (int m = base; m < base + 8; m++) {
        char path[64];
        snprintf(path, sizeof(path), is_card ? "/dev/dri/card%d" : "/dev/dri/renderD%d", m);
        int fd = open(path, O_RDWR);
        if (fd < 0) {
            continue;
        }
        char name[32] = { 0 };
        struct drm_version_u ver;
        memset(&ver, 0, sizeof(ver));
        ver.name = name;
        ver.name_len = sizeof(name) - 1;
        if (ioctl(fd, DRM_IOCTL_VERSION, &ver) == 0 && strcmp(name, "amdgpu") == 0) {
            uint8_t devinfo[440] = { 0 };
            if (amd_info(fd, AMDGPU_INFO_DEV_INFO, 0, 0, devinfo, sizeof(devinfo)) == 0 &&
                rd32(devinfo, 0) == want_dev_id) {
                snprintf(out_path, cap, "%s", path);
                return fd;
            }
        }
        close(fd);
    }
    return -1;
}

static void test_rdna2(int fd, int card_fd) {
    printf("  [1] RDNA2 Raphael (1002:164e): VERSION, INFO, MMR, USERQ...\n");
    char name[32] = { 0 }, desc[64] = { 0 };
    struct drm_version_u ver;
    memset(&ver, 0, sizeof(ver));
    ver.name = name;
    ver.name_len = sizeof(name) - 1;
    ver.desc = desc;
    ver.desc_len = sizeof(desc) - 1;
    CHECK(ioctl(fd, DRM_IOCTL_VERSION, &ver) == 0, "DRM_IOCTL_VERSION");
    CHECK(strcmp(name, "amdgpu") == 0 && ver.version_major == 3 && ver.version_minor == 64,
          "amdgpu 3.64.0 version");

    uint8_t devinfo[440] = { 0 };
    CHECK(amd_info(fd, AMDGPU_INFO_DEV_INFO, 0, 0, devinfo, sizeof(devinfo)) == 0, "DEV_INFO");
    CHECK(rd32(devinfo, 0) == 0x164eU && rd32(devinfo, 16) == 149U, "Raphael dev_id + family");

    uint8_t ipinfo[40] = { 0 };
    CHECK(amd_info(fd, AMDGPU_INFO_HW_IP_INFO, AMDGPU_HW_IP_GFX, 0, ipinfo, sizeof(ipinfo)) == 0,
          "HW_IP_INFO GFX");
    CHECK(rd32(ipinfo, 0) == 10U && rd32(ipinfo, 24) != 0U, "GFX IP v10 available");
    CHECK(amd_info(fd, AMDGPU_INFO_HW_IP_INFO, AMDGPU_HW_IP_COMPUTE, 0, ipinfo, sizeof(ipinfo)) ==
              0,
          "HW_IP_INFO COMPUTE");
    CHECK(amd_info(fd, AMDGPU_INFO_HW_IP_INFO, AMDGPU_HW_IP_DMA, 0, ipinfo, sizeof(ipinfo)) == 0,
          "HW_IP_INFO DMA");

    uint8_t meminfo[96] = { 0 };
    CHECK(amd_info(fd, AMDGPU_INFO_MEMORY, 0, 0, meminfo, sizeof(meminfo)) == 0, "INFO_MEMORY");
    CHECK(rd64(meminfo, 0) == (512ULL << 20), "Raphael 512 MiB VRAM");

    uint8_t vg[24] = { 0 };
    CHECK(amd_info(fd, AMDGPU_INFO_VRAM_GTT, 0, 0, vg, sizeof(vg)) == 0, "INFO_VRAM_GTT");
    CHECK(rd64(vg, 8) == (256ULL << 20), "Raphael 256 MiB visible VRAM");

    uint32_t vb_sz = 0, mmr = 0, sclk = 0, max_ibs = 0;
    CHECK(amd_info(fd, AMDGPU_INFO_VBIOS, 1, 0, &vb_sz, sizeof(vb_sz)) == 0 && vb_sz >= 64,
          "INFO_VBIOS size");
    CHECK(amd_info(fd, AMDGPU_INFO_READ_MMR_REG, 0x263eU, 1, &mmr, sizeof(mmr)) == 0,
          "READ_MMR_REG GRBM_STATUS");
    CHECK(amd_info(fd, AMDGPU_INFO_READ_MMR_REG, 0xdeadU, 1, &mmr, sizeof(mmr)) < 0 &&
              errno == EINVAL,
          "READ_MMR_REG unallowed -> EINVAL");
    CHECK(amd_info(fd, AMDGPU_INFO_SENSOR, 1, 0, &sclk, sizeof(sclk)) == 0 && sclk > 0,
          "INFO_SENSOR SCLK");
    CHECK(amd_info(fd, AMDGPU_INFO_MAX_IBS, 0, 0, &max_ibs, sizeof(max_ibs)) == 0 && max_ibs >= 1,
          "INFO_MAX_IBS");

    struct drm_amdgpu_userq_stub_u uq;
    memset(&uq, 0, sizeof(uq));
    CHECK(ioctl(fd, DRM_IOCTL_AMDGPU_USERQ, &uq) < 0 && errno == EOPNOTSUPP, "USERQ EOPNOTSUPP");
    CHECK(ioctl(fd, DRM_IOCTL_AMDGPU_USERQ_SIGNAL, &uq) < 0 && errno == EOPNOTSUPP,
          "USERQ_SIGNAL EOPNOTSUPP");
    CHECK(ioctl(fd, DRM_IOCTL_AMDGPU_USERQ_WAIT, &uq) < 0 && errno == EOPNOTSUPP,
          "USERQ_WAIT EOPNOTSUPP");

    printf("  [2] RDNA2 BOs, GPUVM, GFX + Compute + SDMA5 CS, BO_LIST, GEM_OP, METADATA...\n");
    uint32_t ib_bo = amd_bo_create(fd, 4096, AMDGPU_GEM_DOMAIN_GTT, 0);
    uint32_t dst_bo =
        amd_bo_create(fd, 4096, AMDGPU_GEM_DOMAIN_VRAM, AMDGPU_GEM_CREATE_CPU_ACCESS_REQUIRED);
    uint32_t src_bo = amd_bo_create(fd, 4096, AMDGPU_GEM_DOMAIN_GTT, 0);
    uint32_t *ib_ptr = (uint32_t *)amd_bo_mmap(fd, ib_bo, 4096);
    uint32_t *dst_ptr = (uint32_t *)amd_bo_mmap(fd, dst_bo, 4096);
    uint32_t *src_ptr = (uint32_t *)amd_bo_mmap(fd, src_bo, 4096);
    memset(dst_ptr, 0, 4096);
    src_ptr[0] = 0xfeedfaceU;
    src_ptr[1] = 0xcafebabeU;

    /* GEM_OP GET_GEM_CREATE_INFO + GEM_METADATA SET/GET */
    uint8_t op_info[32] = { 0 };
    struct drm_amdgpu_gem_op_u gop = {
        .handle = dst_bo,
        .op = 0,
        .value = (uint64_t)(uintptr_t)op_info,
    };
    CHECK(ioctl(fd, DRM_IOCTL_AMDGPU_GEM_OP, &gop) == 0 && rd64(op_info, 0) == 4096,
          "GEM_OP GET_GEM_CREATE_INFO");

    struct drm_amdgpu_gem_metadata_u meta;
    memset(&meta, 0, sizeof(meta));
    meta.handle = dst_bo;
    meta.op = 1; /* SET */
    meta.data.tiling_info = 0x123456789abcdef0ULL;
    CHECK(ioctl(fd, DRM_IOCTL_AMDGPU_GEM_METADATA, &meta) == 0, "GEM_METADATA SET");
    meta.op = 0; /* GET */
    meta.data.tiling_info = 0;
    CHECK(ioctl(fd, DRM_IOCTL_AMDGPU_GEM_METADATA, &meta) == 0 &&
              meta.data.tiling_info == 0x123456789abcdef0ULL,
          "GEM_METADATA GET");

    const uint64_t IB_VA = 0x100000ULL;
    const uint64_t DST_VA = 0x200000ULL;
    const uint64_t SRC_VA = 0x300000ULL;
    amd_va_map(fd, ib_bo, IB_VA, 4096);
    amd_va_map(fd, dst_bo, DST_VA, 4096);
    amd_va_map(fd, src_bo, SRC_VA, 4096);

    struct drm_amdgpu_bo_list_entry_u ents[3] = {
        { ib_bo, 0 },
        { dst_bo, 0 },
        { src_bo, 0 },
    };
    union drm_amdgpu_bo_list_u bl;
    memset(&bl, 0, sizeof(bl));
    bl.in.operation = AMDGPU_BO_LIST_OP_CREATE;
    bl.in.bo_number = 3;
    bl.in.bo_info_size = sizeof(ents[0]);
    bl.in.bo_info_ptr = (uint64_t)(uintptr_t)ents;
    CHECK(ioctl(fd, DRM_IOCTL_AMDGPU_BO_LIST, &bl) == 0 && bl.out.list_handle != 0,
          "BO_LIST CREATE");
    uint32_t bl_id = bl.out.list_handle;

    uint32_t ctx = amd_ctx_alloc(fd);
    uint64_t h = 0;

    /* GFX ring write */
    uint32_t bytes = emit_pm4_write32(ib_ptr, 0, DST_VA, 0x11223344U);
    CHECK(amd_cs_submit(fd, ctx, bl_id, AMDGPU_HW_IP_GFX, 0, IB_VA, bytes, 0, &h) == 0,
          "CS GFX");
    CHECK(amd_wait_cs(fd, h, AMDGPU_HW_IP_GFX, 0, 2000000000ULL) == 0, "WAIT_CS GFX");
    CHECK(dst_ptr[0] == 0x11223344U, "GFX PM4 WRITE_DATA observed in VRAM BO");

    /* Compute ring write */
    bytes = emit_pm4_write32(ib_ptr, 1, DST_VA + 4, 0x55667788U);
    CHECK(amd_cs_submit(fd, ctx, bl_id, AMDGPU_HW_IP_COMPUTE, 0, IB_VA, bytes, 0, &h) == 0,
          "CS COMPUTE");
    CHECK(amd_wait_cs(fd, h, AMDGPU_HW_IP_COMPUTE, 0, 2000000000ULL) == 0, "WAIT_CS COMPUTE");
    CHECK(dst_ptr[1] == 0x55667788U, "COMPUTE PM4 WRITE_DATA observed");

    /* SDMA5 ring write + linear copy + const fill */
    uint32_t k = 0;
    ib_ptr[k++] = 2U; /* SDMA5 WRITE */
    ib_ptr[k++] = (uint32_t)((DST_VA + 8) & 0xffffffffULL);
    ib_ptr[k++] = (uint32_t)((DST_VA + 8) >> 32);
    ib_ptr[k++] = 0U; /* count - 1 = 0 -> 1 dword */
    ib_ptr[k++] = 0x99aabbccU;
    ib_ptr[k++] = 1U; /* SDMA5 COPY */
    ib_ptr[k++] = 7U; /* bytes - 1 = 7 -> 8 bytes */
    ib_ptr[k++] = 0U;
    ib_ptr[k++] = (uint32_t)(SRC_VA & 0xffffffffULL);
    ib_ptr[k++] = (uint32_t)(SRC_VA >> 32);
    ib_ptr[k++] = (uint32_t)((DST_VA + 16) & 0xffffffffULL);
    ib_ptr[k++] = (uint32_t)((DST_VA + 16) >> 32);
    ib_ptr[k++] = 11U; /* SDMA5 CONST_FILL */
    ib_ptr[k++] = (uint32_t)((DST_VA + 32) & 0xffffffffULL);
    ib_ptr[k++] = (uint32_t)((DST_VA + 32) >> 32);
    ib_ptr[k++] = 0x77778888U;
    ib_ptr[k++] = 7U; /* 8 bytes */
    CHECK(amd_cs_submit(fd, ctx, bl_id, AMDGPU_HW_IP_DMA, 0, IB_VA, k * 4U, 0, &h) == 0,
          "CS SDMA5");
    CHECK(amd_wait_cs(fd, h, AMDGPU_HW_IP_DMA, 0, 2000000000ULL) == 0, "WAIT_CS SDMA5");
    CHECK(dst_ptr[2] == 0x99aabbccU && dst_ptr[4] == 0xfeedfaceU && dst_ptr[5] == 0xcafebabeU &&
              dst_ptr[8] == 0x77778888U && dst_ptr[9] == 0x77778888U,
          "SDMA5 write+copy+const_fill verified");

    /* GEM_WAIT_IDLE */
    union drm_amdgpu_gem_wait_idle_u wid;
    memset(&wid, 0, sizeof(wid));
    wid.in.handle = dst_bo;
    wid.in.timeout = 2000000000ULL;
    CHECK(ioctl(fd, DRM_IOCTL_AMDGPU_GEM_WAIT_IDLE, &wid) == 0 && wid.out.status == 0,
          "GEM_WAIT_IDLE");

    printf("  [3] RDNA2 amdsync: syncobj/sync_file/poll/kqueue/merge/timeline/object-FD...\n");
    struct drm_syncobj_create_u sc1 = { 0, 0 }, sc2 = { 0, 0 }, sc_empty = { 0, 0 },
                                sc_tl = { 0, 0 }, sc_tl2 = { 0, 0 };
    CHECK(ioctl(fd, DRM_IOCTL_SYNCOBJ_CREATE, &sc1) == 0, "SYNCOBJ_CREATE 1");
    CHECK(ioctl(fd, DRM_IOCTL_SYNCOBJ_CREATE, &sc2) == 0, "SYNCOBJ_CREATE 2");
    CHECK(ioctl(fd, DRM_IOCTL_SYNCOBJ_CREATE, &sc_empty) == 0, "SYNCOBJ_CREATE empty");
    CHECK(ioctl(fd, DRM_IOCTL_SYNCOBJ_CREATE, &sc_tl) == 0, "SYNCOBJ_CREATE timeline");
    CHECK(ioctl(fd, DRM_IOCTL_SYNCOBJ_CREATE, &sc_tl2) == 0, "SYNCOBJ_CREATE timeline 2");

    /* Negative validation checks from amdsync.c */
    struct drm_syncobj_handle_u sh = { .handle = sc_empty.handle, .flags = 1, .fd = -1 };
    CHECK(ioctl(fd, DRM_IOCTL_SYNCOBJ_HANDLE_TO_FD, &sh) < 0 && errno == EINVAL,
          "empty syncobj export -> EINVAL");
    sh.flags = 2;
    CHECK(ioctl(fd, DRM_IOCTL_SYNCOBJ_HANDLE_TO_FD, &sh) < 0 && errno == EINVAL,
          "unknown syncobj export flag -> EINVAL");

    /* Submit two jobs signaling sc1 and sc2 -> export sync_file FDs -> poll, kqueue, merge! */
    bytes = emit_pm4_write32(ib_ptr, 0, DST_VA + 64, 0xaaaa1111U);
    CHECK(amd_cs_submit(fd, ctx, bl_id, AMDGPU_HW_IP_GFX, 0, IB_VA, bytes, sc1.handle, &h) == 0,
          "CS sync1");
    bytes = emit_pm4_write32(ib_ptr, 0, DST_VA + 68, 0xbbbb2222U);
    CHECK(amd_cs_submit(fd, ctx, bl_id, AMDGPU_HW_IP_GFX, 0, IB_VA, bytes, sc2.handle, &h) == 0,
          "CS sync2");

    struct drm_syncobj_handle_u exp1 = { .handle = sc1.handle, .flags = 1, .fd = -1 };
    struct drm_syncobj_handle_u exp2 = { .handle = sc2.handle, .flags = 1, .fd = -1 };
    CHECK(ioctl(fd, DRM_IOCTL_SYNCOBJ_HANDLE_TO_FD, &exp1) == 0 && exp1.fd >= 0,
          "HANDLE_TO_FD sync_file 1");
    CHECK(ioctl(fd, DRM_IOCTL_SYNCOBJ_HANDLE_TO_FD, &exp2) == 0 && exp2.fd >= 0,
          "HANDLE_TO_FD sync_file 2");

    struct pollfd pfd = { .fd = exp1.fd, .events = POLLIN, .revents = 0 };
    CHECK(poll(&pfd, 1, 2000) == 1 && (pfd.revents & POLLIN) != 0, "poll(sync_file) POLLIN");

    int kq = kqueue();
    CHECK(kq >= 0, "kqueue");
    struct kevent kev, out_ev;
    EV_SET(&kev, exp1.fd, EVFILT_READ, EV_ADD | EV_ONESHOT, 0, 0, NULL);
    struct timespec ts = { .tv_sec = 2, .tv_nsec = 0 };
    CHECK(kevent(kq, &kev, 1, &out_ev, 1, &ts) == 1, "kqueue EVFILT_READ on sync_file");
    close(kq);

    struct sync_merge_data_u mg;
    memset(&mg, 0, sizeof(mg));
    snprintf(mg.name, sizeof(mg.name), "g5_merge");
    mg.fd2 = exp2.fd;
    CHECK(ioctl(exp1.fd, SYNC_IOC_MERGE, &mg) == 0 && mg.fence >= 0, "SYNC_IOC_MERGE");

    struct sync_file_info_u fi;
    memset(&fi, 0, sizeof(fi));
    CHECK(ioctl(mg.fence, SYNC_IOC_FILE_INFO, &fi) == 0 && fi.num_fences == 2 && fi.status == 1,
          "SYNC_IOC_FILE_INFO merged num_fences=2 status=1");

    /* Import sync_file back into a newly allocated syncobj handle (handle=0) */
    struct drm_syncobj_handle_u imp = { .handle = 0, .flags = 1, .fd = mg.fence };
    CHECK(ioctl(fd, DRM_IOCTL_SYNCOBJ_FD_TO_HANDLE, &imp) == 0 && imp.handle != 0,
          "FD_TO_HANDLE sync_file -> new syncobj");
    uint32_t wh = imp.handle;
    struct drm_syncobj_wait_u sw = {
        .handles = (uint64_t)(uintptr_t)&wh,
        .timeout_nsec = 2000000000LL,
        .count_handles = 1,
        .flags = 1,
    };
    CHECK(ioctl(fd, DRM_IOCTL_SYNCOBJ_WAIT, &sw) == 0, "SYNCOBJ_WAIT imported merged fence");
    close(exp1.fd);
    close(exp2.fd);
    close(mg.fence);

    /* Object FD sharing (flags=0): export on fd, import on fd2, signal on fd -> wait on fd2 */
    struct drm_syncobj_handle_u obj_exp = { .handle = sc_empty.handle, .flags = 0, .fd = -1 };
    CHECK(ioctl(fd, DRM_IOCTL_SYNCOBJ_HANDLE_TO_FD, &obj_exp) == 0 && obj_exp.fd >= 0,
          "HANDLE_TO_FD object FD");
    char rpath[64];
    int fd2 = find_amdgpu_node(0, 0x164eU, rpath, sizeof(rpath));
    CHECK(fd2 >= 0, "open second RDNA2 FD");
    struct drm_syncobj_handle_u obj_imp = { .handle = 0, .flags = 0, .fd = obj_exp.fd };
    CHECK(ioctl(fd2, DRM_IOCTL_SYNCOBJ_FD_TO_HANDLE, &obj_imp) == 0 && obj_imp.handle != 0,
          "FD_TO_HANDLE object FD on fd2");
    uint32_t sig_h = sc_empty.handle;
    struct drm_syncobj_array_u sarr = { .handles = (uint64_t)(uintptr_t)&sig_h, .count_handles = 1 };
    CHECK(ioctl(fd, DRM_IOCTL_SYNCOBJ_SIGNAL, &sarr) == 0, "SYNCOBJ_SIGNAL on fd1");
    uint32_t wait_h2 = obj_imp.handle;
    struct drm_syncobj_wait_u sw2 = {
        .handles = (uint64_t)(uintptr_t)&wait_h2,
        .timeout_nsec = 2000000000LL,
        .count_handles = 1,
        .flags = 1,
    };
    CHECK(ioctl(fd2, DRM_IOCTL_SYNCOBJ_WAIT, &sw2) == 0, "SYNCOBJ_WAIT on fd2 observed signal");
    close(obj_exp.fd);

    /* Timeline syncobj: signal pt 2 -> CS wait pt 2 & signal pt 5 -> wait pt 5 -> query == 5 -> transfer */
    uint32_t tl_h = sc_tl.handle;
    uint64_t tl_pt2 = 2ULL;
    struct drm_syncobj_timeline_array_u tsig = {
        .handles = (uint64_t)(uintptr_t)&tl_h,
        .points = (uint64_t)(uintptr_t)&tl_pt2,
        .count_handles = 1,
    };
    CHECK(ioctl(fd, DRM_IOCTL_SYNCOBJ_TIMELINE_SIGNAL, &tsig) == 0, "TIMELINE_SIGNAL pt 2");

    struct drm_amdgpu_cs_chunk_ib_u tib = {
        .va_start = IB_VA,
        .ib_bytes = emit_pm4_write32(ib_ptr, 0, DST_VA + 72, 0xcccc3333U),
        .ip_type = AMDGPU_HW_IP_GFX,
    };
    struct drm_amdgpu_cs_chunk_syncobj_u twait_ent = { .handle = sc_tl.handle, .point = 2ULL };
    struct drm_amdgpu_cs_chunk_syncobj_u tsig_ent = { .handle = sc_tl.handle, .point = 5ULL };
    struct drm_amdgpu_cs_chunk_u tchunks[3] = {
        { AMDGPU_CHUNK_ID_IB, sizeof(tib) / 4, (uint64_t)(uintptr_t)&tib },
        { AMDGPU_CHUNK_ID_SYNCOBJ_TIMELINE_WAIT, sizeof(twait_ent) / 4,
          (uint64_t)(uintptr_t)&twait_ent },
        { AMDGPU_CHUNK_ID_SYNCOBJ_TIMELINE_SIGNAL, sizeof(tsig_ent) / 4,
          (uint64_t)(uintptr_t)&tsig_ent },
    };
    uint64_t tptrs[3] = { (uint64_t)(uintptr_t)&tchunks[0], (uint64_t)(uintptr_t)&tchunks[1],
                          (uint64_t)(uintptr_t)&tchunks[2] };
    union drm_amdgpu_cs_u tcs;
    memset(&tcs, 0, sizeof(tcs));
    tcs.in.ctx_id = ctx;
    tcs.in.num_chunks = 3;
    tcs.in.chunks = (uint64_t)(uintptr_t)tptrs;
    CHECK(ioctl(fd, DRM_IOCTL_AMDGPU_CS, &tcs) == 0, "CS timeline wait(2)+signal(5)");

    uint64_t tl_pt5 = 5ULL;
    struct drm_syncobj_timeline_wait_u tw = {
        .handles = (uint64_t)(uintptr_t)&tl_h,
        .points = (uint64_t)(uintptr_t)&tl_pt5,
        .timeout_nsec = INT64_MAX,
        .count_handles = 1,
        .flags = 1,
    };
    CHECK(ioctl(fd, DRM_IOCTL_SYNCOBJ_TIMELINE_WAIT, &tw) == 0, "SYNCOBJ_TIMELINE_WAIT pt 5");

    uint64_t qpt = 0ULL;
    struct drm_syncobj_timeline_array_u tq = {
        .handles = (uint64_t)(uintptr_t)&tl_h,
        .points = (uint64_t)(uintptr_t)&qpt,
        .count_handles = 1,
    };
    CHECK(ioctl(fd, DRM_IOCTL_SYNCOBJ_QUERY, &tq) == 0 && qpt == 5ULL, "SYNCOBJ_QUERY == 5");

    struct drm_syncobj_transfer_u tx = {
        .src_handle = sc_tl.handle,
        .dst_handle = sc_tl2.handle,
        .src_point = 5ULL,
        .dst_point = 9ULL,
    };
    CHECK(ioctl(fd, DRM_IOCTL_SYNCOBJ_TRANSFER, &tx) == 0, "SYNCOBJ_TRANSFER 5->9");
    uint32_t tl2_h = sc_tl2.handle;
    uint64_t qpt2 = 0ULL;
    struct drm_syncobj_timeline_array_u tq2 = {
        .handles = (uint64_t)(uintptr_t)&tl2_h,
        .points = (uint64_t)(uintptr_t)&qpt2,
        .count_handles = 1,
    };
    CHECK(ioctl(fd, DRM_IOCTL_SYNCOBJ_QUERY, &tq2) == 0 && qpt2 == 9ULL,
          "SYNCOBJ_TRANSFER target query == 9");

    printf("  [4] RDNA2 2-process GPUVM isolation & PRIME dma-buf sharing...\n");
    uint32_t ib2 = amd_bo_create(fd2, 4096, AMDGPU_GEM_DOMAIN_GTT, 0);
    uint32_t dst2 = amd_bo_create(fd2, 4096, AMDGPU_GEM_DOMAIN_GTT, 0);
    uint32_t *ib2_ptr = (uint32_t *)amd_bo_mmap(fd2, ib2, 4096);
    uint32_t *dst2_ptr = (uint32_t *)amd_bo_mmap(fd2, dst2, 4096);
    dst2_ptr[0] = 0;
    amd_va_map(fd2, ib2, IB_VA, 4096);
    amd_va_map(fd2, dst2, DST_VA, 4096); /* Same GPU VA as fd1! */
    uint32_t ctx2 = amd_ctx_alloc(fd2);
    bytes = emit_pm4_write32(ib2_ptr, 0, DST_VA, 0x22222222U);
    CHECK(amd_cs_submit(fd2, ctx2, 0, AMDGPU_HW_IP_GFX, 0, IB_VA, bytes, 0, &h) == 0,
          "CS fd2 isolated VA");
    CHECK(amd_wait_cs(fd2, h, AMDGPU_HW_IP_GFX, 0, 2000000000ULL) == 0, "WAIT_CS fd2");
    CHECK(dst2_ptr[0] == 0x22222222U && dst_ptr[0] == 0x11223344U,
          "2-FD GPUVM isolation preserved");

    /* PRIME export dst_bo from fd1 -> import on fd2 -> write from fd2 -> observe on fd1 */
    struct drm_prime_handle_u ph = { .handle = dst_bo, .flags = 0, .fd = -1 };
    CHECK(ioctl(fd, DRM_IOCTL_PRIME_HANDLE_TO_FD, &ph) == 0 && ph.fd >= 0, "PRIME_HANDLE_TO_FD");
    struct drm_prime_handle_u pi = { .handle = 0, .flags = 0, .fd = ph.fd };
    CHECK(ioctl(fd2, DRM_IOCTL_PRIME_FD_TO_HANDLE, &pi) == 0 && pi.handle != 0,
          "PRIME_FD_TO_HANDLE");
    amd_va_map(fd2, pi.handle, 0x400000ULL, 4096);
    bytes = emit_pm4_write32(ib2_ptr, 0, 0x400000ULL + 128, 0x51525354U);
    CHECK(amd_cs_submit(fd2, ctx2, 0, AMDGPU_HW_IP_GFX, 0, IB_VA, bytes, 0, &h) == 0,
          "CS fd2 on PRIME BO");
    CHECK(amd_wait_cs(fd2, h, AMDGPU_HW_IP_GFX, 0, 2000000000ULL) == 0, "WAIT_CS PRIME");
    CHECK(dst_ptr[32] == 0x51525354U, "PRIME shared BO write visible on exporter FD");
    close(ph.fd);
    munmap(ib2_ptr, 4096);
    munmap(dst2_ptr, 4096);
    close(fd2);

    printf("  [5] RDNA2 KMS atomic commit on card node...\n");
    if (card_fd >= 0) {
        struct drm_mode_create_dumb_u dumb;
        memset(&dumb, 0, sizeof(dumb));
        dumb.width = 1920;
        dumb.height = 1080;
        dumb.bpp = 32;
        CHECK(ioctl(card_fd, DRM_IOCTL_MODE_CREATE_DUMB, &dumb) == 0 && dumb.handle != 0,
              "KMS CREATE_DUMB");

        struct drm_mode_fb_cmd2_u fb2;
        memset(&fb2, 0, sizeof(fb2));
        fb2.width = 1920;
        fb2.height = 1080;
        fb2.pixel_format = 0x34325258U; /* XR24 */
        fb2.handles[0] = dumb.handle;
        fb2.pitches[0] = dumb.pitch;
        CHECK(ioctl(card_fd, DRM_IOCTL_MODE_ADDFB2, &fb2) == 0 && fb2.fb_id != 0, "KMS ADDFB2");

        struct drm_mode_atomic_u atm;
        memset(&atm, 0, sizeof(atm));
        atm.flags = 1; /* TEST_ONLY */
        atm.crtc_id = 1;
        atm.fb_id = fb2.fb_id;
        atm.src_w = 1920;
        atm.src_h = 1080;
        atm.crtc_w = 1920;
        atm.crtc_h = 1080;
        atm.in_fence_fd = -1;
        atm.out_fence_fd = -1;
        CHECK(ioctl(card_fd, DRM_IOCTL_MODE_ATOMIC, &atm) == 0, "KMS atomic TEST_ONLY");
        atm.flags = 2; /* ALLOW_MODESET */
        atm.out_fence_fd = -1;
        CHECK(ioctl(card_fd, DRM_IOCTL_MODE_ATOMIC, &atm) == 0 && atm.out_fence_fd >= 0,
              "KMS atomic commit + out_fence_fd");
        close(atm.out_fence_fd);
        CHECK(ioctl(card_fd, DRM_IOCTL_MODE_RMFB, &fb2.fb_id) == 0, "KMS RMFB");
    }

    printf("  [6] RDNA2 ring hang recovery (GFX + Compute + SDMA5)...\n");
    uint32_t c_guilty = amd_ctx_alloc(fd);
    uint32_t c_behind = amd_ctx_alloc(fd);
    uint32_t c_idle = amd_ctx_alloc(fd);
    uint32_t hang_ib = amd_bo_create(fd, 4096, AMDGPU_GEM_DOMAIN_GTT, 0);
    uint32_t *hang_ptr = (uint32_t *)amd_bo_mmap(fd, hang_ib, 4096);
    amd_va_map(fd, hang_ib, 0x500000ULL, 4096);
    dst_ptr[64] = 0; /* never equals 0xdeadbeef */
    uint32_t hbytes = emit_pm4_wait_hang(hang_ptr, 0, DST_VA + 256);
    uint64_t h_g = 0, h_b = 0;
    CHECK(amd_cs_submit(fd, c_guilty, 0, AMDGPU_HW_IP_GFX, 0, 0x500000ULL, hbytes, 0, &h_g) == 0,
          "CS guilty GFX hang");
    bytes = emit_pm4_write32(ib_ptr, 0, DST_VA + 260, 0x12341234U);
    CHECK(amd_cs_submit(fd, c_behind, 0, AMDGPU_HW_IP_GFX, 0, IB_VA, bytes, 0, &h_b) == 0,
          "CS behind GFX hang");
    CHECK(amd_wait_cs(fd, h_g, AMDGPU_HW_IP_GFX, 0, 10000000000ULL) == 0, "WAIT_CS guilty woke");
    CHECK(amd_wait_cs(fd, h_b, AMDGPU_HW_IP_GFX, 0, 10000000000ULL) == 0, "WAIT_CS behind woke");
    CHECK((amd_ctx_query2(fd, c_guilty) & 5ULL) == 5ULL, "guilty ctx flags RESET|GUILTY");
    CHECK((amd_ctx_query2(fd, c_behind) & 5ULL) == 1ULL, "behind ctx flags RESET only");
    CHECK(amd_cs_submit(fd, c_guilty, 0, AMDGPU_HW_IP_GFX, 0, IB_VA, bytes, 0, &h) < 0 &&
              errno == ECANCELED,
          "guilty ctx banned -> ECANCELED");
    CHECK(amd_cs_submit(fd, c_behind, 0, AMDGPU_HW_IP_GFX, 0, IB_VA, bytes, 0, &h) < 0 &&
              errno == ECANCELED,
          "behind ctx banned -> ECANCELED");
    bytes = emit_pm4_write32(ib_ptr, 0, DST_VA + 264, 0x0600d001U);
    CHECK(amd_cs_submit(fd, c_idle, 0, AMDGPU_HW_IP_GFX, 0, IB_VA, bytes, 0, &h) == 0,
          "idle ctx survives GFX ring reset");
    CHECK(amd_wait_cs(fd, h, AMDGPU_HW_IP_GFX, 0, 2000000000ULL) == 0 && dst_ptr[66] == 0x0600d001U,
          "idle ctx GFX write after ring reset");

    /* Compute hang + SDMA5 hang */
    uint32_t c_comp_hang = amd_ctx_alloc(fd);
    hbytes = emit_pm4_wait_hang(hang_ptr, 1, DST_VA + 256);
    CHECK(amd_cs_submit(fd, c_comp_hang, 0, AMDGPU_HW_IP_COMPUTE, 0, 0x500000ULL, hbytes, 0, &h_g) ==
              0,
          "CS guilty compute hang");
    CHECK(amd_wait_cs(fd, h_g, AMDGPU_HW_IP_COMPUTE, 0, 10000000000ULL) == 0,
          "WAIT_CS compute hang recovered");
    CHECK((amd_ctx_query2(fd, c_comp_hang) & 5ULL) == 5ULL, "compute guilty flags");

    uint32_t c_dma_hang = amd_ctx_alloc(fd);
    hang_ptr[0] = 8U | (3U << 28); /* SDMA5 POLL_REGMEM, EQ */
    hang_ptr[1] = (uint32_t)((DST_VA + 256) & 0xffffffffULL);
    hang_ptr[2] = (uint32_t)((DST_VA + 256) >> 32);
    hang_ptr[3] = 0xdeadbeefU;
    hang_ptr[4] = 0xffffffffU;
    hang_ptr[5] = 10U;
    CHECK(amd_cs_submit(fd, c_dma_hang, 0, AMDGPU_HW_IP_DMA, 0, 0x500000ULL, 24, 0, &h_g) == 0,
          "CS guilty SDMA5 hang");
    CHECK(amd_wait_cs(fd, h_g, AMDGPU_HW_IP_DMA, 0, 10000000000ULL) == 0,
          "WAIT_CS SDMA5 hang recovered");
    CHECK((amd_ctx_query2(fd, c_dma_hang) & 5ULL) == 5ULL, "SDMA5 guilty flags");

    printf("  [7] RDNA2 full chip reset (Mode-2 APU) via dev.drmn.0.chip_reset=1...\n");
    uint64_t rcnt0 = 0, rcnt1 = 0;
    size_t rlen = sizeof(rcnt0);
    CHECK(sysctlbyname("dev.drmn.0.resets", &rcnt0, &rlen, NULL, 0) == 0,
          "read dev.drmn.0.resets before");
    uint32_t vlost0 = 0, vlost1 = 0;
    CHECK(amd_info(fd, AMDGPU_INFO_VRAM_LOST_COUNTER, 0, 0, &vlost0, sizeof(vlost0)) == 0,
          "VRAM_LOST before reset");
    int32_t one = 1;
    CHECK(sysctlbyname("dev.drmn.0.chip_reset", NULL, NULL, &one, sizeof(one)) == 0,
          "sysctl dev.drmn.0.chip_reset=1");
    rlen = sizeof(rcnt1);
    CHECK(sysctlbyname("dev.drmn.0.resets", &rcnt1, &rlen, NULL, 0) == 0 && rcnt1 > rcnt0,
          "dev.drmn.0.resets incremented after Mode-2 chip reset");
    CHECK(amd_info(fd, AMDGPU_INFO_VRAM_LOST_COUNTER, 0, 0, &vlost1, sizeof(vlost1)) == 0 &&
              vlost1 == vlost0,
          "Raphael APU Mode-2 reset preserves VRAM (vram_lost unchanged)");
    CHECK((amd_ctx_query2(fd, c_idle) & 1ULL) != 0ULL, "old ctx reports RESET");
    uint32_t c_post = amd_ctx_alloc(fd);
    bytes = emit_pm4_write32(ib_ptr, 0, DST_VA + 268, 0x0600d002U);
    CHECK(amd_cs_submit(fd, c_post, 0, AMDGPU_HW_IP_GFX, 0, IB_VA, bytes, 0, &h) == 0,
          "CS post chip-reset");
    CHECK(amd_wait_cs(fd, h, AMDGPU_HW_IP_GFX, 0, 2000000000ULL) == 0 && dst_ptr[67] == 0x0600d002U,
          "post chip-reset GFX write");

    munmap(hang_ptr, 4096);
    munmap(ib_ptr, 4096);
    munmap(dst_ptr, 4096);
    munmap(src_ptr, 4096);
}

static void test_southern_islands(int fd) {
    printf("  [8] Southern Islands Tahiti XT / FirePro D700 (1002:6798): INFO, Far VRAM EPERM...\n");
    uint8_t devinfo[440] = { 0 };
    CHECK(amd_info(fd, AMDGPU_INFO_DEV_INFO, 0, 0, devinfo, sizeof(devinfo)) == 0, "SI DEV_INFO");
    CHECK(rd32(devinfo, 0) == 0x6798U && rd32(devinfo, 16) == 110U, "Tahiti XT dev_id + SI family");

    uint8_t meminfo[96] = { 0 };
    CHECK(amd_info(fd, AMDGPU_INFO_MEMORY, 0, 0, meminfo, sizeof(meminfo)) == 0, "SI INFO_MEMORY");
    CHECK(rd64(meminfo, 0) == (6144ULL << 20), "FirePro D700 6 GiB VRAM");

    /* Far VRAM NO_CPU_ACCESS must reject GEM_MMAP with EPERM! */
    uint32_t far_bo =
        amd_bo_create(fd, 65536, AMDGPU_GEM_DOMAIN_VRAM, AMDGPU_GEM_CREATE_NO_CPU_ACCESS);
    union drm_amdgpu_gem_mmap_u fm;
    memset(&fm, 0, sizeof(fm));
    fm.in.handle = far_bo;
    CHECK(ioctl(fd, DRM_IOCTL_AMDGPU_GEM_MMAP, &fm) < 0 && errno == EPERM,
          "SI Far VRAM NO_CPU_ACCESS -> GEM_MMAP EPERM");

    printf("  [9] SI 2-level GPUVM + GFX + Compute + SI-DMA 1.0 (rings 0 & 1)...\n");
    uint32_t ib_bo = amd_bo_create(fd, 4096, AMDGPU_GEM_DOMAIN_GTT, 0);
    uint32_t dst_bo =
        amd_bo_create(fd, 4096, AMDGPU_GEM_DOMAIN_VRAM, AMDGPU_GEM_CREATE_CPU_ACCESS_REQUIRED);
    uint32_t *ib_ptr = (uint32_t *)amd_bo_mmap(fd, ib_bo, 4096);
    uint32_t *dst_ptr = (uint32_t *)amd_bo_mmap(fd, dst_bo, 4096);
    memset(dst_ptr, 0, 4096);
    const uint64_t IB_VA = 0x100000ULL;
    const uint64_t DST_VA = 0x200000ULL;
    amd_va_map(fd, ib_bo, IB_VA, 4096);
    amd_va_map(fd, dst_bo, DST_VA, 4096);
    uint32_t ctx = amd_ctx_alloc(fd);
    uint64_t h = 0;

    /* SI GFX PM4 write */
    uint32_t bytes = emit_pm4_write32(ib_ptr, 0, DST_VA, 0x51000001U);
    CHECK(amd_cs_submit(fd, ctx, 0, AMDGPU_HW_IP_GFX, 0, IB_VA, bytes, 0, &h) == 0, "SI CS GFX");
    CHECK(amd_wait_cs(fd, h, AMDGPU_HW_IP_GFX, 0, INT64_MAX) == 0 && dst_ptr[0] == 0x51000001U,
          "SI GFX write verified");

    /* SI Compute PM4 write */
    bytes = emit_pm4_write32(ib_ptr, 1, DST_VA + 4, 0x51000002U);
    CHECK(amd_cs_submit(fd, ctx, 0, AMDGPU_HW_IP_COMPUTE, 0, IB_VA, bytes, 0, &h) == 0,
          "SI CS COMPUTE");
    CHECK(amd_wait_cs(fd, h, AMDGPU_HW_IP_COMPUTE, 0, INT64_MAX) == 0 && dst_ptr[1] == 0x51000002U,
          "SI COMPUTE write verified");

    /* SI-DMA 1.0 ring 0 and ring 1 writes (op=2 in bits 31:28, count=1 in bits 19:0) */
    ib_ptr[0] = (2U << 28) | 1U;
    ib_ptr[1] = (uint32_t)((DST_VA + 8) & 0xffffffffULL);
    ib_ptr[2] = (uint32_t)(((DST_VA + 8) >> 32) & 0xffU);
    ib_ptr[3] = 0x51000003U;
    CHECK(amd_cs_submit(fd, ctx, 0, AMDGPU_HW_IP_DMA, 0, IB_VA, 16, 0, &h) == 0, "SI CS DMA0");
    CHECK(amd_wait_cs(fd, h, AMDGPU_HW_IP_DMA, 0, INT64_MAX) == 0 && dst_ptr[2] == 0x51000003U,
          "SI-DMA0 write verified");

    ib_ptr[0] = (2U << 28) | 1U;
    ib_ptr[1] = (uint32_t)((DST_VA + 12) & 0xffffffffULL);
    ib_ptr[2] = (uint32_t)(((DST_VA + 12) >> 32) & 0xffU);
    ib_ptr[3] = 0x51000004U;
    CHECK(amd_cs_submit(fd, ctx, 0, AMDGPU_HW_IP_DMA, 1, IB_VA, 16, 0, &h) == 0, "SI CS DMA1");
    CHECK(amd_wait_cs(fd, h, AMDGPU_HW_IP_DMA, 1, INT64_MAX) == 0 && dst_ptr[3] == 0x51000004U,
          "SI-DMA1 write verified");

    printf("  [10] SI Mac Pro 6,1 D700 plimit thermal clamp & SI hang -> full chip reset...\n");
    int32_t one = 1, zero = 0;
    uint32_t sclk_hi = 0, sclk_lo = 0, sclk_restored = 0;
    CHECK(amd_info(fd, AMDGPU_INFO_SENSOR, 1, 0, &sclk_hi, sizeof(sclk_hi)) == 0 && sclk_hi == 850,
          "SI D700 nominal SCLK == 850 MHz");
    CHECK(sysctlbyname("dev.drmn.1.plimit", NULL, NULL, &one, sizeof(one)) == 0,
          "set dev.drmn.1.plimit=1");
    CHECK(amd_info(fd, AMDGPU_INFO_SENSOR, 1, 0, &sclk_lo, sizeof(sclk_lo)) == 0 && sclk_lo == 300,
          "SI D700 plimit SCLK == 300 MHz");
    CHECK(sysctlbyname("dev.drmn.1.plimit", NULL, NULL, &zero, sizeof(zero)) == 0,
          "set dev.drmn.1.plimit=0");
    CHECK(amd_info(fd, AMDGPU_INFO_SENSOR, 1, 0, &sclk_restored, sizeof(sclk_restored)) == 0 &&
              sclk_restored == 850,
          "SI D700 restored SCLK == 850 MHz");

    /* SI-DMA poll stall triggers full PCI-config chip reset (no per-ring reset on SI) */
    uint64_t si_r0 = 0, si_r1 = 0;
    size_t si_rlen = sizeof(si_r0);
    CHECK(sysctlbyname("dev.drmn.1.resets", &si_r0, &si_rlen, NULL, 0) == 0,
          "read dev.drmn.1.resets before");
    uint32_t c_sihang = amd_ctx_alloc(fd);
    ib_ptr[0] = (8U << 28);
    ib_ptr[1] = (uint32_t)((DST_VA + 256) & 0xffffffffULL);
    ib_ptr[2] = (uint32_t)(((DST_VA + 256) >> 32) & 0xffU);
    ib_ptr[3] = 0xdeadbeefU;
    ib_ptr[4] = 0xffffffffU;
    CHECK(amd_cs_submit(fd, c_sihang, 0, AMDGPU_HW_IP_DMA, 0, IB_VA, 20, 0, &h) == 0,
          "SI CS DMA hang");
    CHECK(amd_wait_cs(fd, h, AMDGPU_HW_IP_DMA, 0, 10000000000ULL) == 0,
          "SI WAIT_CS woke after chip reset");
    si_rlen = sizeof(si_r1);
    CHECK(sysctlbyname("dev.drmn.1.resets", &si_r1, &si_rlen, NULL, 0) == 0 && si_r1 > si_r0,
          "SI full chip reset incremented dev.drmn.1.resets");
    CHECK((amd_ctx_query2(fd, c_sihang) & 5ULL) == 5ULL, "SI hang ctx flags RESET|GUILTY");
    CHECK(amd_cs_submit(fd, c_sihang, 0, AMDGPU_HW_IP_GFX, 0, IB_VA, bytes, 0, &h) < 0 &&
              errno == ECANCELED,
          "SI guilty ctx banned -> ECANCELED");

    uint32_t c_ok = amd_ctx_alloc(fd);
    bytes = emit_pm4_write32(ib_ptr, 0, DST_VA + 16, 0x5100d00dU);
    CHECK(amd_cs_submit(fd, c_ok, 0, AMDGPU_HW_IP_GFX, 0, IB_VA, bytes, 0, &h) == 0,
          "SI CS post-reset");
    CHECK(amd_wait_cs(fd, h, AMDGPU_HW_IP_GFX, 0, INT64_MAX) == 0 && dst_ptr[4] == 0x5100d00dU,
          "SI post-reset write verified");

    munmap(ib_ptr, 4096);
    munmap(dst_ptr, 4096);
}

int main(void) {
    char r0_path[64] = { 0 }, c0_path[64] = { 0 }, r1_path[64] = { 0 };
    int r0 = find_amdgpu_node(0, 0x164eU, r0_path, sizeof(r0_path));
    int c0 = find_amdgpu_node(1, 0x164eU, c0_path, sizeof(c0_path));
    int r1 = find_amdgpu_node(0, 0x6798U, r1_path, sizeof(r1_path));
    CHECK(r0 >= 0, "locate RDNA2 Raphael render node");
    CHECK(c0 >= 0, "locate RDNA2 Raphael card node");
    CHECK(r1 >= 0, "locate Southern Islands FirePro D700 render node");
    printf("Discovered RDNA2=%s (%s) SI=%s\n", r0_path, c0_path, r1_path);

    test_rdna2(r0, c0);
    test_southern_islands(r1);

    close(r0);
    close(c0);
    close(r1);
    printf("=== TRACK_G5_RADEON_FULL_OK ===\n");
    return 0;
}
