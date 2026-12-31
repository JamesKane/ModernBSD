/* SPDX-License-Identifier: BSD-2-Clause */
/* Copyright (c) 2026, James R Kane */
/*
 * ModernBSD Track G4 In-Guest Arm Mali-G720 CSF ("panthor") Userland Test Suite.
 * Ported directly from AbyssBSD-v2's pt_job.c + extended with full Panthor 1.6
 * UAPI verification (DEV_QUERY, LATEST_FLUSH_ID mmap, VM_BIND sync/async,
 * timeline syncobjs, tiler heap create/OOM/destroy, basic [TARGET]+=5,
 * MMU fault isolation, 50 ms idle autosuspend & register preservation,
 * hang 1 & hang 2 firmware recovery via dev.panthor.0.test_hang, 5 s watchdog
 * limit with 4-at-once held_back, and 10 ms turn scheduler share fairness).
 */

#include <errno.h>
#include <fcntl.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioccom.h>
#include <sys/ioctl.h>
#include <sys/mman.h>
#include <sys/sysctl.h>
#include <time.h>
#include <unistd.h>

/* ---------------- Standard DRM + Panthor 1.6 UAPI Structs (MIT) ---------------- */

struct drm_version_u {
    int32_t version_major;
    int32_t version_minor;
    int32_t version_patchlevel;
    uint64_t name_len;
    uint64_t name_ptr;
    uint64_t date_len;
    uint64_t date_ptr;
    uint64_t desc_len;
    uint64_t desc_ptr;
};

struct drm_syncobj_create_u {
    uint32_t handle;
    uint32_t flags;
};

struct drm_syncobj_destroy_u {
    uint32_t handle;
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

struct panthor_obj_array_u {
    uint32_t stride;
    uint32_t count;
    uint64_t array;
};

#define PT_OBJ_ARRAY(cnt, ptr)                                                                     \
    ((struct panthor_obj_array_u){ .stride = (uint32_t)sizeof((ptr)[0]),                           \
                                   .count = (uint32_t)(cnt),                                       \
                                   .array = (uint64_t)(uintptr_t)(ptr) })

struct panthor_sync_op_u {
    uint32_t flags;
    uint32_t handle;
    uint64_t timeline_value;
};

struct panthor_dev_query_u {
    uint32_t type;
    uint32_t size;
    uint64_t pointer;
};

struct panthor_gpu_info_u {
    uint32_t gpu_id;
    uint32_t gpu_rev;
    uint32_t csf_id;
    uint32_t l2_features;
    uint32_t tiler_features;
    uint32_t mem_features;
    uint32_t mmu_features;
    uint32_t thread_features;
    uint32_t max_threads;
    uint32_t thread_max_workgroup_size;
    uint32_t thread_max_barrier_size;
    uint32_t coherency_features;
    uint32_t texture_features[4];
    uint32_t as_present;
    uint32_t pad0;
    uint64_t shader_present;
    uint64_t l2_present;
    uint64_t tiler_present;
    uint32_t core_features;
    uint32_t pad1;
    uint64_t gpu_features;
};

struct panthor_csif_info_u {
    uint32_t csg_slot_count;
    uint32_t cs_slot_count;
    uint32_t cs_reg_count;
    uint32_t scoreboard_slot_count;
    uint32_t unpreserved_cs_reg_count;
    uint32_t pad;
};

struct panthor_timestamp_info_u {
    uint64_t timestamp_frequency;
    uint64_t current_timestamp;
    uint64_t timestamp_offset;
    uint32_t flags;
    uint32_t latency;
    uint64_t cycle_count;
    uint64_t tv_sec;
    uint64_t tv_nsec;
};

struct panthor_vm_create_u {
    uint32_t flags;
    uint32_t id;
    uint64_t user_va_range;
};

struct panthor_vm_destroy_u {
    uint32_t id;
    uint32_t pad;
};

struct panthor_vm_bind_op_u {
    uint32_t flags;
    uint32_t bo_handle;
    uint64_t bo_offset;
    uint64_t va;
    uint64_t size;
    struct panthor_obj_array_u syncs;
};

struct panthor_vm_bind_u {
    uint32_t vm_id;
    uint32_t flags;
    struct panthor_obj_array_u ops;
};

struct panthor_vm_get_state_u {
    uint32_t vm_id;
    uint32_t state;
};

struct panthor_bo_create_u {
    uint64_t size;
    uint32_t flags;
    uint32_t exclusive_vm_id;
    uint32_t handle;
    uint32_t pad;
};

struct panthor_bo_mmap_offset_u {
    uint32_t handle;
    uint32_t pad;
    uint64_t offset;
};

struct panthor_queue_create_u {
    uint8_t priority;
    uint8_t pad[3];
    uint32_t ringbuf_size;
};

struct panthor_group_create_u {
    struct panthor_obj_array_u queues;
    uint8_t max_compute_cores;
    uint8_t max_fragment_cores;
    uint8_t max_tiler_cores;
    uint8_t priority;
    uint32_t pad;
    uint64_t compute_core_mask;
    uint64_t fragment_core_mask;
    uint64_t tiler_core_mask;
    uint32_t vm_id;
    uint32_t group_handle;
};

struct panthor_group_destroy_u {
    uint32_t group_handle;
    uint32_t pad;
};

struct panthor_queue_submit_u {
    uint32_t queue_index;
    uint32_t stream_size;
    uint64_t stream_addr;
    uint32_t latest_flush;
    uint32_t pad;
    struct panthor_obj_array_u syncs;
};

struct panthor_group_submit_u {
    uint32_t group_handle;
    uint32_t pad;
    struct panthor_obj_array_u queue_submits;
};

struct panthor_group_get_state_u {
    uint32_t group_handle;
    uint32_t state;
    uint32_t fatal_queues;
    uint32_t pad;
};

struct panthor_tiler_heap_create_u {
    uint32_t vm_id;
    uint32_t initial_chunk_count;
    uint32_t chunk_size;
    uint32_t max_chunks;
    uint32_t target_in_flight;
    uint32_t handle;
    uint64_t tiler_heap_ctx_gpu_va;
    uint64_t first_heap_chunk_gpu_va;
};

struct panthor_tiler_heap_destroy_u {
    uint32_t handle;
    uint32_t pad;
};

struct panthor_set_user_mmio_u {
    uint64_t offset;
};

#define DRM_IOC_VERSION _IOWR('d', 0x00, struct drm_version_u)
#define DRM_IOC_SYNCOBJ_CREATE _IOWR('d', 0xbf, struct drm_syncobj_create_u)
#define DRM_IOC_SYNCOBJ_DESTROY _IOWR('d', 0xc0, struct drm_syncobj_destroy_u)
#define DRM_IOC_SYNCOBJ_WAIT _IOWR('d', 0xc3, struct drm_syncobj_wait_u)
#define DRM_IOC_SYNCOBJ_QUERY _IOWR('d', 0xc8, struct drm_syncobj_timeline_array_u)
#define DRM_IOC_SYNCOBJ_TIMELINE_WAIT _IOWR('d', 0xca, struct drm_syncobj_timeline_wait_u)

#define PT_IOC_DEV_QUERY _IOWR('d', 0x40, struct panthor_dev_query_u)
#define PT_IOC_VM_CREATE _IOWR('d', 0x41, struct panthor_vm_create_u)
#define PT_IOC_VM_DESTROY _IOW('d', 0x42, struct panthor_vm_destroy_u)
#define PT_IOC_VM_BIND _IOWR('d', 0x43, struct panthor_vm_bind_u)
#define PT_IOC_VM_GET_STATE _IOWR('d', 0x44, struct panthor_vm_get_state_u)
#define PT_IOC_BO_CREATE _IOWR('d', 0x45, struct panthor_bo_create_u)
#define PT_IOC_BO_MMAP_OFFSET _IOWR('d', 0x46, struct panthor_bo_mmap_offset_u)
#define PT_IOC_GROUP_CREATE _IOWR('d', 0x47, struct panthor_group_create_u)
#define PT_IOC_GROUP_DESTROY _IOW('d', 0x48, struct panthor_group_destroy_u)
#define PT_IOC_GROUP_SUBMIT _IOW('d', 0x49, struct panthor_group_submit_u)
#define PT_IOC_GROUP_GET_STATE _IOWR('d', 0x4a, struct panthor_group_get_state_u)
#define PT_IOC_TILER_HEAP_CREATE _IOWR('d', 0x4b, struct panthor_tiler_heap_create_u)
#define PT_IOC_TILER_HEAP_DESTROY _IOW('d', 0x4c, struct panthor_tiler_heap_destroy_u)
#define PT_IOC_SET_USER_MMIO_OFFSET _IOW('d', 0x4e, struct panthor_set_user_mmio_u)

#define STREAM_VA 0x1000000ULL
#define TARGET_VA 0x2000000ULL
#define USER_MMIO_64 (1ULL << 56)
#define USER_MMIO_32 (1ULL << 43)

static int g_fd = -1;

static int x(unsigned long req, void *arg, const char *what) {
    if (ioctl(g_fd, req, arg) != 0) {
        fprintf(stderr, "FAIL: %s: %s (errno=%d)\n", what, strerror(errno), errno);
        return -1;
    }
    return 0;
}

static uint64_t mov48(int r, uint64_t imm) {
    return (1ULL << 56) | ((uint64_t)r << 48) | (imm & 0xffffffffffffULL);
}

static uint64_t now_us(void) {
    struct timespec t;
    clock_gettime(CLOCK_MONOTONIC, &t);
    return (uint64_t)t.tv_sec * 1000000ULL + (uint64_t)t.tv_nsec / 1000ULL;
}

static int bo_map(uint32_t vm, uint64_t va, uint32_t *out_h, volatile uint64_t **out_cpu) {
    struct panthor_bo_create_u c = { .size = 4096 };
    if (x(PT_IOC_BO_CREATE, &c, "BO_CREATE")) {
        return -1;
    }
    struct panthor_bo_mmap_offset_u m = { .handle = c.handle };
    if (x(PT_IOC_BO_MMAP_OFFSET, &m, "BO_MMAP_OFFSET")) {
        return -1;
    }
    void *p = mmap(NULL, 4096, PROT_READ | PROT_WRITE, MAP_SHARED, g_fd, (off_t)m.offset);
    if (p == MAP_FAILED) {
        fprintf(stderr, "FAIL: mmap BO: %s\n", strerror(errno));
        return -1;
    }
    struct panthor_vm_bind_op_u op = {
        .flags = 0U | (1U << 2) /* MAP | UNCACHED */,
        .bo_handle = c.handle,
        .va = va,
        .size = 4096,
    };
    struct panthor_vm_bind_u b = {
        .vm_id = vm,
        .ops = PT_OBJ_ARRAY(1, &op),
    };
    if (x(PT_IOC_VM_BIND, &b, "VM_BIND")) {
        return -1;
    }
    *out_h = c.handle;
    *out_cpu = (volatile uint64_t *)p;
    return 0;
}

static int submit_sync(uint32_t group, uint64_t va, uint32_t size, uint32_t syncobj,
                       bool timeline, uint64_t pt) {
    struct panthor_sync_op_u sop = {
        .flags = (1U << 31) | (timeline ? 1U : 0U),
        .handle = syncobj,
        .timeline_value = pt,
    };
    struct panthor_queue_submit_u qs = {
        .queue_index = 0,
        .stream_size = size,
        .stream_addr = va,
        .latest_flush = 1,
        .syncs = PT_OBJ_ARRAY(1, &sop),
    };
    struct panthor_group_submit_u gs = {
        .group_handle = group,
        .queue_submits = PT_OBJ_ARRAY(1, &qs),
    };
    return ioctl(g_fd, PT_IOC_GROUP_SUBMIT, &gs) == 0 ? 0 : -errno;
}

static int wait1(uint32_t syncobj, int64_t ns) {
    struct timespec now;
    clock_gettime(CLOCK_MONOTONIC, &now);
    struct drm_syncobj_wait_u w = {
        .handles = (uint64_t)(uintptr_t)&syncobj,
        .timeout_nsec = (int64_t)now.tv_sec * 1000000000LL + now.tv_nsec + ns,
        .count_handles = 1,
    };
    return ioctl(g_fd, DRM_IOC_SYNCOBJ_WAIT, &w) == 0 ? 0 : -errno;
}

static int group_new_at(uint32_t vm, const struct panthor_gpu_info_u *gi, uint8_t prio,
                        uint32_t *out_h) {
    struct panthor_queue_create_u qc = { .priority = 1, .ringbuf_size = 4096 };
    struct panthor_group_create_u gc = {
        .queues = PT_OBJ_ARRAY(1, &qc),
        .max_compute_cores = (uint8_t)__builtin_popcountll(gi->shader_present),
        .max_fragment_cores = (uint8_t)__builtin_popcountll(gi->shader_present),
        .max_tiler_cores = 1,
        .priority = prio,
        .compute_core_mask = gi->shader_present,
        .fragment_core_mask = gi->shader_present,
        .tiler_core_mask = gi->tiler_present,
        .vm_id = vm,
    };
    if (x(PT_IOC_GROUP_CREATE, &gc, "GROUP_CREATE")) {
        return -1;
    }
    *out_h = gc.group_handle;
    return 0;
}

static uint32_t state_of(uint32_t group, uint32_t *out_fatal) {
    struct panthor_group_get_state_u st = { .group_handle = group };
    if (x(PT_IOC_GROUP_GET_STATE, &st, "GROUP_GET_STATE")) {
        return ~0U;
    }
    if (out_fatal != NULL) {
        *out_fatal = st.fatal_queues;
    }
    return st.state;
}

static long get_resets(void) {
    char s[32] = "";
    size_t n = sizeof(s) - 1;
    return sysctlbyname("dev.panthor.0.resets", s, &n, NULL, 0) == 0 ? atol(s) : -1;
}

static int test_queries_and_mmio(struct panthor_gpu_info_u *gi) {
    char name[32] = "";
    struct drm_version_u ver = { .name_len = sizeof(name) - 1, .name_ptr = (uint64_t)(uintptr_t)name };
    if (x(DRM_IOC_VERSION, &ver, "DRM_VERSION")) {
        return 1;
    }
    if (strcmp(name, "panthor") != 0 || ver.version_major != 1 || ver.version_minor < 6) {
        fprintf(stderr, "FAIL: unexpected version %s %d.%d\n", name, ver.version_major,
                ver.version_minor);
        return 1;
    }

    struct panthor_dev_query_u q = { .type = 0, .size = sizeof(*gi), .pointer = (uint64_t)(uintptr_t)gi };
    if (x(PT_IOC_DEV_QUERY, &q, "DEV_QUERY GPU_INFO")) {
        return 1;
    }
    struct panthor_csif_info_u ci = {};
    q = (struct panthor_dev_query_u){ .type = 1, .size = sizeof(ci), .pointer = (uint64_t)(uintptr_t)&ci };
    if (x(PT_IOC_DEV_QUERY, &q, "DEV_QUERY CSIF_INFO")) {
        return 1;
    }
    struct panthor_timestamp_info_u ti = {};
    q = (struct panthor_dev_query_u){ .type = 2, .size = sizeof(ti), .pointer = (uint64_t)(uintptr_t)&ti };
    if (x(PT_IOC_DEV_QUERY, &q, "DEV_QUERY TIMESTAMP_INFO")) {
        return 1;
    }
    uint32_t prios = 0;
    q = (struct panthor_dev_query_u){ .type = 3, .size = sizeof(prios), .pointer = (uint64_t)(uintptr_t)&prios };
    if (x(PT_IOC_DEV_QUERY, &q, "DEV_QUERY PRIORITIES")) {
        return 1;
    }
    if (gi->gpu_id != 0xc8700008U || gi->shader_present != 0x550555ULL || ci.csg_slot_count != 8U ||
        ci.cs_reg_count != 128U || ti.timestamp_frequency == 0ULL || (prios & 0xfU) != 0xfU) {
        fprintf(stderr, "FAIL: bad dev_query values gpu=%#x csg=%u regs=%u prios=%#x\n", gi->gpu_id,
                ci.csg_slot_count, ci.cs_reg_count, prios);
        return 1;
    }

    /* Map LATEST_FLUSH_ID page at 64-bit and 32-bit offsets */
    uint32_t *fl64 = mmap(NULL, 4096, PROT_READ, MAP_SHARED, g_fd, (off_t)USER_MMIO_64);
    if (fl64 == MAP_FAILED || fl64[0] != 1U) {
        fprintf(stderr, "FAIL: LATEST_FLUSH_ID 64-bit mmap\n");
        return 1;
    }
    munmap(fl64, 4096);
    struct panthor_set_user_mmio_u sm = { .offset = USER_MMIO_32 };
    if (x(PT_IOC_SET_USER_MMIO_OFFSET, &sm, "SET_USER_MMIO_OFFSET")) {
        return 1;
    }
    uint32_t *fl32 = mmap(NULL, 4096, PROT_READ, MAP_SHARED, g_fd, (off_t)USER_MMIO_32);
    if (fl32 == MAP_FAILED || fl32[0] != 1U) {
        fprintf(stderr, "FAIL: LATEST_FLUSH_ID 32-bit mmap\n");
        return 1;
    }
    munmap(fl32, 4096);

    printf("G4_QUERY_MMIO gpu_id=%#x shaders=%#llx csg=%ux%u regs=%u flush_id=1 OK\n", gi->gpu_id,
           (unsigned long long)gi->shader_present, ci.csg_slot_count, ci.cs_slot_count,
           ci.cs_reg_count);
    return 0;
}

static int test_basic_timeline_and_fault(uint32_t vm, const struct panthor_gpu_info_u *gi,
                                         volatile uint64_t *stream, volatile uint64_t *target) {
    uint32_t g = 0;
    if (group_new_at(vm, gi, 1, &g)) {
        return 1;
    }

    /* 1. Basic [TARGET_VA] += 5 with binary syncobj + timeline syncobj point 7 */
    target[0] = 0;
    stream[0] = mov48(0, TARGET_VA);
    stream[1] = mov48(2, 5);
    stream[2] = (0x33ULL << 56) | (0ULL << 40) | (2ULL << 32) | 1ULL;
    __sync_synchronize();

    struct drm_syncobj_create_u sc = {};
    if (x(DRM_IOC_SYNCOBJ_CREATE, &sc, "SYNCOBJ_CREATE")) {
        return 1;
    }
    if (submit_sync(g, STREAM_VA, 24, sc.handle, false, 0) != 0 ||
        wait1(sc.handle, 2000000000LL) != 0 || target[0] != 5) {
        fprintf(stderr, "FAIL: basic job target=%llu\n", (unsigned long long)target[0]);
        return 1;
    }

    /* Timeline syncobj point 7 */
    struct drm_syncobj_create_u tsc = {};
    if (x(DRM_IOC_SYNCOBJ_CREATE, &tsc, "SYNCOBJ_CREATE timeline")) {
        return 1;
    }
    if (submit_sync(g, STREAM_VA, 24, tsc.handle, true, 7) != 0) {
        fprintf(stderr, "FAIL: timeline submit\n");
        return 1;
    }
    struct timespec now;
    clock_gettime(CLOCK_MONOTONIC, &now);
    uint64_t pt = 7;
    struct drm_syncobj_timeline_wait_u tw = {
        .handles = (uint64_t)(uintptr_t)&tsc.handle,
        .points = (uint64_t)(uintptr_t)&pt,
        .timeout_nsec = (int64_t)now.tv_sec * 1000000000LL + now.tv_nsec + 2000000000LL,
        .count_handles = 1,
    };
    if (x(DRM_IOC_SYNCOBJ_TIMELINE_WAIT, &tw, "TIMELINE_WAIT") || target[0] != 10) {
        fprintf(stderr, "FAIL: timeline wait target=%llu\n", (unsigned long long)target[0]);
        return 1;
    }
    uint64_t qpt = 0;
    struct drm_syncobj_timeline_array_u qa = {
        .handles = (uint64_t)(uintptr_t)&tsc.handle,
        .points = (uint64_t)(uintptr_t)&qpt,
        .count_handles = 1,
    };
    if (x(DRM_IOC_SYNCOBJ_QUERY, &qa, "SYNCOBJ_QUERY") || qpt < 7) {
        fprintf(stderr, "FAIL: timeline query qpt=%llu\n", (unsigned long long)qpt);
        return 1;
    }

    /* 2. Tiler heap create + simulated CS_TILER_OOM growth + destroy */
    struct panthor_tiler_heap_create_u hc = {
        .vm_id = vm,
        .initial_chunk_count = 1,
        .chunk_size = 0x20000,
        .max_chunks = 4,
        .target_in_flight = 4,
    };
    if (x(PT_IOC_TILER_HEAP_CREATE, &hc, "TILER_HEAP_CREATE") ||
        hc.tiler_heap_ctx_gpu_va == 0 || hc.first_heap_chunk_gpu_va == 0) {
        return 1;
    }
    stream[8] = mov48(0, hc.tiler_heap_ctx_gpu_va);
    stream[9] = (0x3eULL << 56); /* simulator hook: trigger CS_TILER_OOM */
    __sync_synchronize();
    struct drm_syncobj_create_u osc = { 0 };
    if (x(DRM_IOC_SYNCOBJ_CREATE, &osc, "SYNCOBJ_CREATE oom") ||
        submit_sync(g, STREAM_VA + 64, 16, osc.handle, false, 0) != 0 ||
        wait1(osc.handle, 2000000000LL) != 0) {
        fprintf(stderr, "FAIL: tiler heap OOM growth job\n");
        return 1;
    }
    struct panthor_tiler_heap_destroy_u hd = { .handle = hc.handle };
    if (x(PT_IOC_TILER_HEAP_DESTROY, &hd, "TILER_HEAP_DESTROY")) {
        return 1;
    }

    /* 3. MMU Fault: stream at unmapped VA 0x7000000 -> STATE_FATAL_FAULT, waiter unblocked */
    struct drm_syncobj_create_u fsc = {};
    if (x(DRM_IOC_SYNCOBJ_CREATE, &fsc, "SYNCOBJ_CREATE fault")) {
        return 1;
    }
    if (submit_sync(g, 0x7000000ULL, 8, fsc.handle, false, 0) != 0 ||
        wait1(fsc.handle, 2000000000LL) != 0) {
        fprintf(stderr, "FAIL: fault job waiter hung\n");
        return 1;
    }
    uint32_t fatal = 0;
    uint32_t st = state_of(g, &fatal);
    if ((st & 2U) == 0U || fatal == 0U) {
        fprintf(stderr, "FAIL: fault expected STATE_FATAL_FAULT, got st=%#x fatal=%#x\n", st, fatal);
        return 1;
    }

    struct panthor_group_destroy_u gd = { .group_handle = g };
    if (x(PT_IOC_GROUP_DESTROY, &gd, "GROUP_DESTROY")) {
        return 1;
    }
    printf("G4_BASIC_FAULT_HEAP target=%llu timeline_pt=%llu fault_st=%#x heap=OK\n",
           (unsigned long long)target[0], (unsigned long long)qpt, st);
    return 0;
}

static int test_idle_power_down(uint32_t vm, const struct panthor_gpu_info_u *gi,
                                volatile uint64_t *stream, volatile uint64_t *target) {
    uint32_t g = 0;
    if (group_new_at(vm, gi, 1, &g)) {
        return 1;
    }
    target[0] = 0;
    stream[0] = mov48(0, TARGET_VA);
    stream[1] = mov48(2, 5);
    stream[2] = (0x33ULL << 56) | (0ULL << 40) | (2ULL << 32) | 1ULL;
    stream[8] = stream[2]; /* relies on registers r0,r2 saved across suspend/power-off! */
    __sync_synchronize();

    for (int r = 0; r < 3; r++) {
        struct drm_syncobj_create_u sc = {};
        if (x(DRM_IOC_SYNCOBJ_CREATE, &sc, "SYNCOBJ_CREATE idle")) {
            return 1;
        }
        int sr = (r == 0) ? submit_sync(g, STREAM_VA, 24, sc.handle, false, 0)
                          : submit_sync(g, STREAM_VA + 64, 8, sc.handle, false, 0);
        if (sr != 0 || wait1(sc.handle, 2000000000LL) != 0 ||
            target[0] != 5ULL * (uint64_t)(r + 1)) {
            fprintf(stderr, "FAIL: idle round %d target=%llu\n", r, (unsigned long long)target[0]);
            return 1;
        }
        struct drm_syncobj_destroy_u sd = { .handle = sc.handle };
        (void)ioctl(g_fd, DRM_IOC_SYNCOBJ_DESTROY, &sd);
        usleep(90000); /* 90 ms > 50 ms autosuspend delay */
    }
    char pstr[128] = "";
    size_t plen = sizeof(pstr) - 1;
    (void)sysctlbyname("dev.panthor.0.power", pstr, &plen, NULL, 0);
    if (strstr(pstr, "switched off 0 times") != NULL) {
        fprintf(stderr, "FAIL: GPU never autosuspended (%s)\n", pstr);
        return 1;
    }
    struct panthor_group_destroy_u gd = { .group_handle = g };
    if (x(PT_IOC_GROUP_DESTROY, &gd, "GROUP_DESTROY idle")) {
        return 1;
    }
    printf("G4_IDLE_POWER target=%llu power=\"%s\" OK\n", (unsigned long long)target[0], pstr);
    return 0;
}

static int test_hang_recovery(uint32_t vm, const struct panthor_gpu_info_u *gi,
                              volatile uint64_t *stream, volatile uint64_t *target, int kind) {
    uint32_t kept = 0, hung = 0, after = 0;
    target[0] = 0;
    stream[0] = mov48(0, TARGET_VA);
    stream[1] = mov48(2, 5);
    stream[2] = (0x33ULL << 56) | (0ULL << 40) | (2ULL << 32) | 1ULL;
    stream[8] = stream[2];
    stream[16] = (0x16ULL << 56) | (6ULL << 28) | 0xffffULL; /* BRANCH always to self */
    __sync_synchronize();

    struct drm_syncobj_create_u sc = {};
    if (group_new_at(vm, gi, 1, &kept) || x(DRM_IOC_SYNCOBJ_CREATE, &sc, "sc kept") ||
        submit_sync(kept, STREAM_VA, 24, sc.handle, false, 0) != 0 ||
        wait1(sc.handle, 2000000000LL) != 0) {
        return 1;
    }
    /* Let kept suspend via 90 ms idle power-off */
    usleep(90000);

    struct drm_syncobj_create_u hsc = {};
    if (group_new_at(vm, gi, 1, &hung) || x(DRM_IOC_SYNCOBJ_CREATE, &hsc, "sc hung") ||
        submit_sync(hung, STREAM_VA + 128, 8, hsc.handle, false, 0) != 0) {
        return 1;
    }
    if (wait1(hsc.handle, 100000000LL) == 0) {
        fprintf(stderr, "FAIL: endless job ended prematurely\n");
        return 1;
    }

    long r_before = get_resets();
    uint64_t t0 = now_us();
    if (sysctlbyname("dev.panthor.0.test_hang", NULL, NULL, &kind, sizeof(kind)) != 0) {
        fprintf(stderr, "FAIL: sysctl test_hang=%d: %s\n", kind, strerror(errno));
        return 1;
    }
    if (wait1(hsc.handle, 15000000000LL) != 0) {
        fprintf(stderr, "FAIL: hang %d did not release hung job\n", kind);
        return 1;
    }
    uint64_t dt = now_us() - t0;
    uint32_t st = state_of(hung, NULL);
    if (st != 5U) { /* STATE_TIMEDOUT | STATE_INNOCENT */
        fprintf(stderr, "FAIL: hang %d expected state 5, got %#x\n", kind, st);
        return 1;
    }
    /* Suspended group must resume with intact registers! */
    if (submit_sync(kept, STREAM_VA + 64, 8, sc.handle, false, 0) != 0 ||
        wait1(sc.handle, 2000000000LL) != 0 || target[0] != 10) {
        fprintf(stderr, "FAIL: hang %d suspended group target=%llu\n", kind,
                (unsigned long long)target[0]);
        return 1;
    }
    if (group_new_at(vm, gi, 1, &after) ||
        submit_sync(after, STREAM_VA, 24, sc.handle, false, 0) != 0 ||
        wait1(sc.handle, 2000000000LL) != 0 || target[0] != 15) {
        fprintf(stderr, "FAIL: hang %d new group target=%llu\n", kind,
                (unsigned long long)target[0]);
        return 1;
    }
    long r_after = get_resets();
    if (r_after <= r_before) {
        fprintf(stderr, "FAIL: hang %d reset count did not increment\n", kind);
        return 1;
    }

    uint32_t all[3] = { kept, hung, after };
    for (int i = 0; i < 3; i++) {
        struct panthor_group_destroy_u gd = { .group_handle = all[i] };
        (void)x(PT_IOC_GROUP_DESTROY, &gd, "GROUP_DESTROY hang");
    }
    printf("G4_HANG_%d recovery_us=%llu hung_state=%#x target=%llu resets=%ld->%ld OK\n", kind,
           (unsigned long long)dt, st, (unsigned long long)target[0], r_before, r_after);
    return 0;
}

static int test_limit_watchdog(uint32_t vm, const struct panthor_gpu_info_u *gi,
                               volatile uint64_t *stream, volatile uint64_t *target) {
    enum { N = 3 };
    uint32_t busy = 0, stuck[N] = { 0 }, first[N] = { 0 }, behind[N] = { 0 };
    uint64_t ended[N] = { 0 }, jobs = 0;
    long before = get_resets();

    target[0] = 0;
    stream[0] = mov48(0, TARGET_VA);
    stream[1] = mov48(2, 5);
    stream[2] = (0x33ULL << 56) | (0ULL << 40) | (2ULL << 32) | 1ULL;
    stream[16] = (0x16ULL << 56) | (6ULL << 28) | 0xffffULL;
    __sync_synchronize();

    if (group_new_at(vm, gi, 1, &busy)) {
        return 1;
    }
    uint64_t start = now_us();
    for (int k = 0; k < N; k++) {
        struct drm_syncobj_create_u a = {}, b = {};
        if (group_new_at(vm, gi, 1, &stuck[k]) || x(DRM_IOC_SYNCOBJ_CREATE, &a, "sc a") ||
            x(DRM_IOC_SYNCOBJ_CREATE, &b, "sc b") ||
            submit_sync(stuck[k], STREAM_VA + 128, 8, a.handle, false, 0) != 0 ||
            submit_sync(stuck[k], STREAM_VA, 24, b.handle, false, 0) != 0) {
            return 1;
        }
        first[k] = a.handle;
        behind[k] = b.handle;
    }

    int left = N;
    struct drm_syncobj_create_u bsc = {};
    if (x(DRM_IOC_SYNCOBJ_CREATE, &bsc, "sc busy")) {
        return 1;
    }
    while (left > 0 && (now_us() - start) < 12000000ULL) {
        if (submit_sync(busy, STREAM_VA, 24, bsc.handle, false, 0) != 0 ||
            wait1(bsc.handle, 2000000000LL) != 0) {
            fprintf(stderr, "FAIL: busy group failed during limit test\n");
            return 1;
        }
        jobs++;
        for (int k = 0; k < N; k++) {
            if (ended[k] == 0 && wait1(first[k], 0) == 0) {
                ended[k] = now_us() - start;
                left--;
            }
        }
        usleep(20000);
    }

    int bad = 0;
    for (int k = 0; k < N; k++) {
        uint32_t st = state_of(stuck[k], NULL);
        int wb = wait1(behind[k], 0);
        if (ended[k] < 4500000ULL || wb != 0 || st != 1U) {
            fprintf(stderr, "FAIL: limit stuck[%d] ended=%llu ms behind=%d st=%#x\n", k,
                    (unsigned long long)(ended[k] / 1000ULL), wb, st);
            bad++;
        }
        struct panthor_group_destroy_u gd = { .group_handle = stuck[k] };
        (void)x(PT_IOC_GROUP_DESTROY, &gd, "GROUP_DESTROY stuck");
    }
    long after = get_resets();
    if (target[0] != 5ULL * jobs || state_of(busy, NULL) != 0U || after != before) {
        fprintf(stderr, "FAIL: busy target=%llu expected=%llu resets=%ld->%ld\n",
                (unsigned long long)target[0], (unsigned long long)(5ULL * jobs), before, after);
        bad++;
    }
    struct panthor_group_destroy_u gd = { .group_handle = busy };
    (void)x(PT_IOC_GROUP_DESTROY, &gd, "GROUP_DESTROY busy");
    if (bad == 0) {
        printf("G4_LIMIT_WATCHDOG stuck=%d busy_jobs=%llu resets=%ld->%ld OK\n", N,
               (unsigned long long)jobs, before, after);
    }
    return bad;
}

static int test_share_turns(uint32_t vm, const struct panthor_gpu_info_u *gi,
                            volatile uint64_t *stream, volatile uint64_t *target) {
    enum { MED = 8, LOW = 2, TOT = MED + LOW };
    uint32_t grp[TOT] = { 0 }, so[TOT] = { 0 };
    long before = get_resets();

    for (int k = 0; k < TOT; k++) {
        volatile uint64_t *p = stream + 32 + 8 * k;
        target[8 * k] = 0;
        p[0] = mov48(0, TARGET_VA + 64ULL * (uint64_t)k);
        p[1] = mov48(2, 1);
        p[2] = (0x33ULL << 56) | (0ULL << 40) | (2ULL << 32) | 1ULL;
        p[3] = (0x16ULL << 56) | (6ULL << 28) | 0xfffeULL; /* loop back to SYNC_ADD64 */
    }
    __sync_synchronize();

    for (int k = 0; k < TOT; k++) {
        struct drm_syncobj_create_u sc = {};
        if (group_new_at(vm, gi, (k < MED) ? 1 : 0, &grp[k]) ||
            x(DRM_IOC_SYNCOBJ_CREATE, &sc, "sc share")) {
            return 1;
        }
        so[k] = sc.handle;
    }
    for (int k = 0; k < TOT; k++) {
        if (submit_sync(grp[k], STREAM_VA + 256ULL + 64ULL * (uint64_t)k, 32, so[k], false, 0) !=
            0) {
            return 1;
        }
    }
    usleep(1200000); /* 1.2 s of 10 ms turns + 100 ms starvation boosts */

    uint64_t least = ~0ULL, most = 0, low_min = ~0ULL;
    int bad = 0;
    for (int k = 0; k < TOT; k++) {
        uint64_t v = target[8 * k];
        if (v == 0 || state_of(grp[k], NULL) != 0U) {
            fprintf(stderr, "FAIL: share group %d count=%llu st=%#x\n", k, (unsigned long long)v,
                    state_of(grp[k], NULL));
            bad++;
        }
        if (k < MED) {
            if (v < least) {
                least = v;
            }
            if (v > most) {
                most = v;
            }
        } else if (v < low_min) {
            low_min = v;
        }
    }
    for (int k = 0; k < TOT; k++) {
        struct panthor_group_destroy_u gd = { .group_handle = grp[k] };
        (void)x(PT_IOC_GROUP_DESTROY, &gd, "GROUP_DESTROY share");
    }
    long after = get_resets();
    if (least * 2 < most || low_min == 0 || after != before) {
        fprintf(stderr, "FAIL: share balance least=%llu most=%llu low_min=%llu resets=%ld->%ld\n",
                (unsigned long long)least, (unsigned long long)most, (unsigned long long)low_min,
                before, after);
        bad++;
    }
    if (bad == 0) {
        printf("G4_SHARE_TURNS med=%d low=%d med_range=%llu..%llu low_min=%llu resets=%ld->%ld OK\n",
               MED, LOW, (unsigned long long)least, (unsigned long long)most,
               (unsigned long long)low_min, before, after);
    }
    return bad;
}

int main(int argc, char **argv) {
    bool quick_only = (argc >= 2 && strcmp(argv[1], "--quick") == 0);
    g_fd = open("/dev/dri/renderD128", O_RDWR | O_CLOEXEC);
    if (g_fd < 0) {
        fprintf(stderr, "FAIL: open /dev/dri/renderD128: %s\n", strerror(errno));
        return 1;
    }

    struct panthor_gpu_info_u gi = {};
    if (test_queries_and_mmio(&gi) != 0) {
        return 1;
    }
    struct panthor_vm_create_u vc = {};
    if (x(PT_IOC_VM_CREATE, &vc, "VM_CREATE") || vc.id == 0) {
        return 1;
    }
    uint32_t sh = 0, th = 0;
    volatile uint64_t *stream = NULL, *target = NULL;
    if (bo_map(vc.id, STREAM_VA, &sh, &stream) || bo_map(vc.id, TARGET_VA, &th, &target)) {
        return 1;
    }

    int failures = 0;
    failures += test_basic_timeline_and_fault(vc.id, &gi, stream, target);
    if (!quick_only) {
        failures += test_idle_power_down(vc.id, &gi, stream, target);
        failures += test_hang_recovery(vc.id, &gi, stream, target, 1);
        failures += test_hang_recovery(vc.id, &gi, stream, target, 2);
        failures += test_limit_watchdog(vc.id, &gi, stream, target);
        failures += test_share_turns(vc.id, &gi, stream, target);
    }

    struct panthor_vm_destroy_u vd = { .id = vc.id };
    (void)x(PT_IOC_VM_DESTROY, &vd, "VM_DESTROY");
    close(g_fd);
    if (failures == 0) {
        printf("=== TRACK_G4_PANTHOR_%s_OK ===\n", quick_only ? "QUICK" : "FULL");
    }
    return failures != 0;
}
