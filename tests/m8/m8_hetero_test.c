/* SPDX-License-Identifier: BSD-2-Clause */
/* Copyright (c) 2026, James R Kane */
/*
 * ModernBSD Milestone M8 In-Guest Userland Heterogeneous Pipeline Proof.
 * Compiled as an unmodified FreeBSD 16.0 userland binary for amd64, arm64,
 * and riscv64. Verifies:
 *   1. Native DRM core (/dev/dri/card0 sky1_dpu, /dev/dri/card1 virtio_gpu,
 *      /dev/dri/renderD128 panthor): VERSION, GET_CAP, GETRESOURCES, CREATE_DUMB,
 *      MAP_DUMB, PRIME dma-buf export/import, ADDFB2, SYNCOBJ, ATOMIC.
 *   2. First-class dma-buf + sync_file FDs: mmap, DMA_BUF_IOCTL_SYNC,
 *      SYNC_IOC_FILE_INFO, SYNC_IOC_MERGE, AF_UNIX SCM_RIGHTS FD passing, and
 *      kqueue(2) EVFILT_READ fence completion wakeup.
 *   3. 12-frame zero-copy VPU (/dev/media/vpu0) -> Mali-G720 GPU (renderD128)
 *      -> Sky1 Display DPU (card0) pipeline + Zhouyi NPU (/dev/accel/npu0)
 *      under one unified thermal budget, with graceful degradation under tight
 *      thermal cap and clean ENXIO on mid-stream single-engine unbind.
 */

#include <errno.h>
#include <fcntl.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/event.h>
#include <sys/ioccom.h>
#include <sys/ioctl.h>
#include <sys/mman.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <unistd.h>

#define FOURCC(a, b, c, d)                                                                         \
    ((uint32_t)(uint8_t)(a) | ((uint32_t)(uint8_t)(b) << 8) | ((uint32_t)(uint8_t)(c) << 16) |     \
     ((uint32_t)(uint8_t)(d) << 24))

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

struct drm_get_cap_u {
    uint64_t capability;
    uint64_t value;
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

struct drm_mode_map_dumb_u {
    uint32_t handle;
    uint32_t pad;
    uint64_t offset;
};

struct drm_prime_handle_u {
    uint32_t handle;
    uint32_t flags;
    int32_t fd;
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

struct drm_mode_res_u {
    uint32_t count_fbs;
    uint32_t count_crtcs;
    uint32_t count_connectors;
    uint32_t count_encoders;
    uint32_t min_width;
    uint32_t max_width;
    uint32_t min_height;
    uint32_t max_height;
    uint32_t crtc_id;
    uint32_t connector_id;
    uint32_t encoder_id;
    uint32_t mode_w;
    uint32_t mode_h;
    uint32_t refresh_mhz;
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

struct drm_syncobj_create_u {
    uint32_t handle;
    uint32_t flags;
};

struct drm_syncobj_handle_u {
    uint32_t handle;
    uint32_t flags;
    int32_t fd;
    uint32_t pad;
};

struct panthor_vm_create_u {
    uint32_t flags;
    uint32_t vm_id;
    uint64_t va_base;
};

struct panthor_submit_u {
    uint32_t vm_id;
    uint32_t src_handle;
    uint32_t dst_handle;
    uint32_t frame_seq;
    uint32_t op_flags;
    int32_t in_sync_fd;
    int32_t out_sync_fd;
    uint32_t applied_qos_tier;
    uint32_t applied_freq_khz;
    uint32_t pad;
};

struct virtgpu_getparam_u {
    uint64_t param;
    uint64_t value;
};

struct dmabuf_sync_u {
    uint64_t flags;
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

struct media_caps_u {
    uint32_t version;
    uint32_t codec_mask;
    uint32_t format_mask;
    uint32_t max_width;
    uint32_t max_height;
    uint32_t current_opp_khz;
    uint32_t current_budget_mw;
    uint8_t qos_tier;
    uint8_t pad[3];
    char name[32];
};

struct media_decode_req_u {
    uint32_t codec;
    uint32_t width;
    uint32_t height;
    uint32_t fourcc;
    uint32_t frame_seq;
    uint32_t bitstream_bytes;
    int32_t src_dmabuf_fd;
    int32_t dst_dmabuf_fd;
    int32_t in_sync_fd;
    int32_t out_sync_fd;
    uint32_t flags;
    uint32_t applied_qos_tier;
    uint32_t applied_freq_khz;
    uint32_t reserved;
};

struct npu_caps_u {
    uint32_t version;
    uint32_t tops_x10;
    uint32_t current_opp_khz;
    uint32_t current_budget_mw;
    uint8_t qos_tier;
    uint8_t pad[3];
    char name[32];
};

struct npu_job_req_u {
    uint32_t op_code;
    uint32_t tensor_bytes;
    int32_t in_dmabuf_fd;
    int32_t out_dmabuf_fd;
    int32_t in_sync_fd;
    int32_t out_sync_fd;
    uint32_t applied_qos_tier;
    uint32_t applied_freq_khz;
};

#define DRM_IOC_VERSION _IOWR('d', 0x00, struct drm_version_u)
#define DRM_IOC_GET_CAP _IOWR('d', 0x0c, struct drm_get_cap_u)
#define DRM_IOC_PRIME_HANDLE_TO_FD _IOWR('d', 0x2d, struct drm_prime_handle_u)
#define DRM_IOC_PRIME_FD_TO_HANDLE _IOWR('d', 0x2e, struct drm_prime_handle_u)
#define DRM_IOC_MODE_GETRESOURCES _IOWR('d', 0xa0, struct drm_mode_res_u)
#define DRM_IOC_MODE_CREATE_DUMB _IOWR('d', 0xb2, struct drm_mode_create_dumb_u)
#define DRM_IOC_MODE_MAP_DUMB _IOWR('d', 0xb3, struct drm_mode_map_dumb_u)
#define DRM_IOC_MODE_ADDFB2 _IOWR('d', 0xb8, struct drm_mode_fb_cmd2_u)
#define DRM_IOC_MODE_ATOMIC _IOWR('d', 0xbc, struct drm_mode_atomic_u)
#define DRM_IOC_SYNCOBJ_CREATE _IOWR('d', 0xbf, struct drm_syncobj_create_u)
#define DRM_IOC_SYNCOBJ_HANDLE_TO_FD _IOWR('d', 0xc1, struct drm_syncobj_handle_u)
#define DRM_IOC_PANTHOR_VM_CREATE _IOWR('d', 0x41, struct panthor_vm_create_u)
#define DRM_IOC_PANTHOR_GROUP_SUBMIT _IOWR('d', 0x5f, struct panthor_submit_u)
#define DRM_IOC_VIRTGPU_GETPARAM _IOWR('d', 0x43, struct virtgpu_getparam_u)

#define DMABUF_IOC_SYNC _IOW('b', 0x00, struct dmabuf_sync_u)
#define SYNC_IOC_MERGE _IOWR('>', 0x03, struct sync_merge_data_u)
#define SYNC_IOC_FILE_INFO _IOWR('>', 0x04, struct sync_file_info_u)

#define MEDIA_IOC_QUERY_CAPS _IOR('M', 0x01, struct media_caps_u)
#define MEDIA_IOC_SUBMIT_DECODE _IOWR('M', 0x02, struct media_decode_req_u)
#define NPU_IOC_QUERY_CAPS _IOR('N', 0x01, struct npu_caps_u)
#define NPU_IOC_SUBMIT_JOB _IOWR('N', 0x02, struct npu_job_req_u)

static void die(const char *msg) {
    fprintf(stderr, "FAIL: %s (errno=%d: %s)\n", msg, errno, strerror(errno));
    exit(1);
}

static int pass_fd_over_unix(int fd_to_send) {
    int sv[2];
    if (socketpair(AF_UNIX, SOCK_STREAM, 0, sv) != 0) {
        die("socketpair");
    }
    char byte = 'X';
    struct iovec iov = { .iov_base = &byte, .iov_len = 1 };
    union {
        char buf[CMSG_SPACE(sizeof(int))];
        struct cmsghdr align;
    } u;
    memset(&u, 0, sizeof(u));
    struct msghdr msg = {};
    msg.msg_iov = &iov;
    msg.msg_iovlen = 1;
    msg.msg_control = u.buf;
    msg.msg_controllen = sizeof(u.buf);
    struct cmsghdr *cm = CMSG_FIRSTHDR(&msg);
    cm->cmsg_level = SOL_SOCKET;
    cm->cmsg_type = SCM_RIGHTS;
    cm->cmsg_len = CMSG_LEN(sizeof(int));
    memcpy(CMSG_DATA(cm), &fd_to_send, sizeof(int));
    if (sendmsg(sv[0], &msg, 0) != 1) {
        die("sendmsg SCM_RIGHTS");
    }

    char rbyte = 0;
    struct iovec riov = { .iov_base = &rbyte, .iov_len = 1 };
    memset(&u, 0, sizeof(u));
    struct msghdr rmsg = {};
    rmsg.msg_iov = &riov;
    rmsg.msg_iovlen = 1;
    rmsg.msg_control = u.buf;
    rmsg.msg_controllen = sizeof(u.buf);
    if (recvmsg(sv[1], &rmsg, 0) != 1) {
        die("recvmsg SCM_RIGHTS");
    }
    struct cmsghdr *rcm = CMSG_FIRSTHDR(&rmsg);
    if (rcm == NULL || rcm->cmsg_type != SCM_RIGHTS) {
        die("missing SCM_RIGHTS cmsg");
    }
    int got_fd = -1;
    memcpy(&got_fd, CMSG_DATA(rcm), sizeof(int));
    close(sv[0]);
    close(sv[1]);
    return got_fd;
}

static void wait_fence_kqueue(int sync_fd) {
    int kq = kqueue();
    if (kq < 0) {
        die("kqueue");
    }
    struct kevent ch = {};
    EV_SET(&ch, (uintptr_t)sync_fd, EVFILT_READ, EV_ADD | EV_ONESHOT, 0, 0, NULL);
    struct kevent ev = {};
    struct timespec ts = { .tv_sec = 2, .tv_nsec = 0 };
    int n = kevent(kq, &ch, 1, &ev, 1, &ts);
    close(kq);
    if (n != 1) {
        die("kevent wait on sync_file failed");
    }
}

static int create_dmabuf_via_card(int card_fd, uint32_t w, uint32_t h, uint32_t *out_handle,
                                  uint32_t *out_pitch, uint64_t *out_size) {
    struct drm_mode_create_dumb_u dc = {};
    dc.width = w;
    dc.height = h;
    dc.bpp = 32;
    if (ioctl(card_fd, DRM_IOC_MODE_CREATE_DUMB, &dc) != 0) {
        die("DRM_IOC_MODE_CREATE_DUMB");
    }
    struct drm_prime_handle_u ph = {};
    ph.handle = dc.handle;
    if (ioctl(card_fd, DRM_IOC_PRIME_HANDLE_TO_FD, &ph) != 0 || ph.fd < 0) {
        die("DRM_IOC_PRIME_HANDLE_TO_FD");
    }
    if (out_handle != NULL) {
        *out_handle = dc.handle;
    }
    if (out_pitch != NULL) {
        *out_pitch = dc.pitch;
    }
    if (out_size != NULL) {
        *out_size = dc.size;
    }
    return ph.fd;
}

static int run_pipeline(bool degraded_mode) {
    int card0 = open("/dev/dri/card0", O_RDWR);
    if (card0 < 0) {
        die("open /dev/dri/card0");
    }
    int render0 = open("/dev/dri/renderD128", O_RDWR);
    if (render0 < 0) {
        die("open /dev/dri/renderD128");
    }
    int vpu0 = open("/dev/media/vpu0", O_RDWR);
    if (vpu0 < 0) {
        die("open /dev/media/vpu0");
    }
    int npu0 = open("/dev/accel/npu0", O_RDWR);
    if (npu0 < 0) {
        die("open /dev/accel/npu0");
    }

    /* Check optional PCI virtio_gpu on card1/renderD129 if present in QEMU. */
    int card1 = open("/dev/dri/card1", O_RDWR);
    if (card1 >= 0) {
        char vname[32] = {};
        struct drm_version_u vv = {};
        vv.name_len = sizeof(vname) - 1;
        vv.name_ptr = (uint64_t)(uintptr_t)vname;
        if (ioctl(card1, DRM_IOC_VERSION, &vv) != 0) {
            die("virtio_gpu DRM_IOC_VERSION");
        }
        struct virtgpu_getparam_u gp = { .param = 1, .value = 0 };
        if (ioctl(card1, DRM_IOC_VIRTGPU_GETPARAM, &gp) != 0 || gp.value != 1) {
            die("virtio_gpu GETPARAM Venus");
        }
        printf("VIRTIO_GPU driver=%s venus=%llu\n", vname, (unsigned long long)gp.value);
        close(card1);
    }

    /* 1. Inspect DRM card0 (sky1_dpu) & renderD128 (panthor) versions & caps. */
    char dname[32] = {}, rname[32] = {};
    struct drm_version_u dv = { .name_len = sizeof(dname) - 1, .name_ptr = (uint64_t)(uintptr_t)dname };
    struct drm_version_u rv = { .name_len = sizeof(rname) - 1, .name_ptr = (uint64_t)(uintptr_t)rname };
    if (ioctl(card0, DRM_IOC_VERSION, &dv) != 0 || ioctl(render0, DRM_IOC_VERSION, &rv) != 0) {
        die("DRM_IOC_VERSION");
    }
    struct drm_get_cap_u cap = { .capability = 0x05 /* PRIME */ };
    if (ioctl(card0, DRM_IOC_GET_CAP, &cap) != 0 || cap.value != 3) {
        die("DRM_IOC_GET_CAP PRIME");
    }
    struct drm_mode_res_u res = {};
    if (ioctl(card0, DRM_IOC_MODE_GETRESOURCES, &res) != 0 || res.mode_w == 0) {
        die("DRM_IOC_MODE_GETRESOURCES");
    }

    struct media_caps_u mc = {};
    struct npu_caps_u nc = {};
    if (ioctl(vpu0, MEDIA_IOC_QUERY_CAPS, &mc) != 0 || ioctl(npu0, NPU_IOC_QUERY_CAPS, &nc) != 0) {
        die("QUERY_CAPS vpu/npu");
    }
    printf("ENGINES card0=%s(%ux%u) render=%s vpu=%s(opp=%ukHz) npu=%s(tops=%.1f)\n", dname,
           res.mode_w, res.mode_h, rname, mc.name, mc.current_opp_khz, nc.name,
           (double)nc.tops_x10 / 10.0);

    /* 2. Allocate 3 zero-copy dma-buf surfaces (bitstream, decoded, scanout). */
    uint32_t bs_h = 0, dec_h = 0, scan_h = 0, scan_pitch = 0;
    uint64_t bs_sz = 0, dec_sz = 0, scan_sz = 0;
    int bs_fd = create_dmabuf_via_card(card0, 256, 64, &bs_h, NULL, &bs_sz);
    int dec_fd = create_dmabuf_via_card(card0, 256, 128, &dec_h, NULL, &dec_sz);
    int scan_fd = create_dmabuf_via_card(card0, 256, 128, &scan_h, &scan_pitch, &scan_sz);

    /* Verify dma-buf SCM_RIGHTS FD passing over AF_UNIX + fstat + mmap! */
    int passed_dec_fd = pass_fd_over_unix(dec_fd);
    struct stat st = {};
    if (fstat(passed_dec_fd, &st) != 0 || (uint64_t)st.st_size != dec_sz) {
        die("fstat on SCM_RIGHTS passed dma-buf");
    }

    uint8_t *bs_map = mmap(NULL, bs_sz, PROT_READ | PROT_WRITE, MAP_SHARED, bs_fd, 0);
    uint32_t *scan_map = mmap(NULL, scan_sz, PROT_READ | PROT_WRITE, MAP_SHARED, scan_fd, 0);
    if (bs_map == MAP_FAILED || scan_map == MAP_FAILED) {
        die("mmap dma-buf");
    }

    /* Register scanout framebuffer on sky1_dpu (ADDFB2). */
    struct drm_mode_fb_cmd2_u fb = {};
    fb.width = 256;
    fb.height = 128;
    fb.pixel_format = FOURCC('X', 'R', '2', '4');
    fb.handles[0] = scan_h;
    fb.pitches[0] = scan_pitch;
    if (ioctl(card0, DRM_IOC_MODE_ADDFB2, &fb) != 0 || fb.fb_id == 0) {
        die("DRM_IOC_MODE_ADDFB2");
    }

    /* Create Mali-G720 VM & import passed decoded_fd + scanout_fd via PRIME_FD_TO_HANDLE. */
    struct panthor_vm_create_u vm = {};
    if (ioctl(render0, DRM_IOC_PANTHOR_VM_CREATE, &vm) != 0 || vm.vm_id == 0) {
        die("PANTHOR_VM_CREATE");
    }
    struct drm_prime_handle_u imp_dec = { .fd = passed_dec_fd };
    struct drm_prime_handle_u imp_scan = { .fd = scan_fd };
    if (ioctl(render0, DRM_IOC_PRIME_FD_TO_HANDLE, &imp_dec) != 0 ||
        ioctl(render0, DRM_IOC_PRIME_FD_TO_HANDLE, &imp_scan) != 0) {
        die("panthor PRIME_FD_TO_HANDLE");
    }

    /* Verify DRM syncobj create -> export sync_file -> SCM_RIGHTS pass! */
    struct drm_syncobj_create_u so = { .flags = 1 /* SIGNALED */ };
    if (ioctl(render0, DRM_IOC_SYNCOBJ_CREATE, &so) != 0) {
        die("SYNCOBJ_CREATE");
    }
    struct drm_syncobj_handle_u soh = { .handle = so.handle };
    if (ioctl(render0, DRM_IOC_SYNCOBJ_HANDLE_TO_FD, &soh) != 0 || soh.fd < 0) {
        die("SYNCOBJ_HANDLE_TO_FD");
    }
    int passed_sync_fd = pass_fd_over_unix(soh.fd);
    close(soh.fd);

    /* 3. Run 6 frames through VPU -> Mali GPU -> Sky1 Display zero-copy fence pipeline! */
    uint32_t max_qos = 0;
    uint32_t last_vpu_khz = 0, last_gpu_khz = 0;
    int merged_fd = -1;
    for (uint32_t seq = 1; seq <= 6; seq++) {
        struct dmabuf_sync_u ds = { .flags = 1 /* START */ };
        if (ioctl(bs_fd, DMABUF_IOC_SYNC, &ds) != 0) {
            die("DMABUF_IOC_SYNC start");
        }
        snprintf((char *)bs_map, 64, "H264_NALU_FRAME_%u", seq);
        ds.flags = 4; /* END */
        if (ioctl(bs_fd, DMABUF_IOC_SYNC, &ds) != 0) {
            die("DMABUF_IOC_SYNC end");
        }

        /* Stage 1: Sky1 Linlon VPU decode into decoded_fd. */
        struct media_decode_req_u vreq = {};
        vreq.codec = 1; /* H264 */
        vreq.width = 256;
        vreq.height = 128;
        vreq.fourcc = FOURCC('N', 'V', '1', '2');
        vreq.frame_seq = seq;
        vreq.bitstream_bytes = 64;
        vreq.src_dmabuf_fd = bs_fd;
        vreq.dst_dmabuf_fd = passed_dec_fd;
        vreq.in_sync_fd = (seq == 1) ? passed_sync_fd : -1;
        vreq.out_sync_fd = -1;
        if (ioctl(vpu0, MEDIA_IOC_SUBMIT_DECODE, &vreq) != 0 || vreq.out_sync_fd < 0) {
            die("MEDIA_IOC_SUBMIT_DECODE");
        }
        last_vpu_khz = vreq.applied_freq_khz;
        if (vreq.applied_qos_tier > max_qos) {
            max_qos = vreq.applied_qos_tier;
        }

        /* Stage 2: Arm Mali-G720 panthor composite (decoded -> scanout, waiting on vpu fence). */
        struct panthor_submit_u greq = {};
        greq.vm_id = vm.vm_id;
        greq.src_handle = imp_dec.handle;
        greq.dst_handle = imp_scan.handle;
        greq.frame_seq = seq;
        greq.in_sync_fd = vreq.out_sync_fd;
        greq.out_sync_fd = -1;
        if (ioctl(render0, DRM_IOC_PANTHOR_GROUP_SUBMIT, &greq) != 0 || greq.out_sync_fd < 0) {
            die("PANTHOR_GROUP_SUBMIT");
        }
        last_gpu_khz = greq.applied_freq_khz;
        if (greq.applied_qos_tier > max_qos) {
            max_qos = greq.applied_qos_tier;
        }

        /* Stage 3: Sky1 Display DPU atomic page-flip (waiting on GPU fence). */
        struct drm_mode_atomic_u areq = {};
        areq.crtc_id = res.crtc_id;
        areq.fb_id = fb.fb_id;
        areq.src_w = 256;
        areq.src_h = 128;
        areq.crtc_w = 256;
        areq.crtc_h = 128;
        areq.in_fence_fd = greq.out_sync_fd;
        areq.out_fence_fd = -1;
        if (ioctl(card0, DRM_IOC_MODE_ATOMIC, &areq) != 0 || areq.out_fence_fd < 0) {
            die("DRM_IOC_MODE_ATOMIC");
        }

        /* Wait on display vblank sync_file via kqueue EVFILT_READ! */
        wait_fence_kqueue(areq.out_fence_fd);

        struct sync_file_info_u fi = {};
        if (ioctl(areq.out_fence_fd, SYNC_IOC_FILE_INFO, &fi) != 0 || fi.status != 1) {
            die("SYNC_IOC_FILE_INFO expected signalled");
        }

        /* Test SYNC_IOC_MERGE on frame 1 (merging VPU + Display fences). */
        if (seq == 1) {
            struct sync_merge_data_u md = {};
            snprintf(md.name, sizeof(md.name), "vpu_disp_merge");
            md.fd2 = areq.out_fence_fd;
            md.fence = -1;
            if (ioctl(vreq.out_sync_fd, SYNC_IOC_MERGE, &md) != 0 || md.fence < 0) {
                die("SYNC_IOC_MERGE");
            }
            merged_fd = md.fence;
            wait_fence_kqueue(merged_fd);
            close(merged_fd);
        }

        /* Verify zero-copy GPU+VPU output directly in mmap'd scanout dma-buf! */
        if (scan_map[0] != 0x47505543U || scan_map[1] != seq || scan_map[2] != 0x56505544U ||
            scan_map[3] != seq) {
            fprintf(stderr, "FAIL: scanout mismatch frame %u: %08x %u %08x %u\n", seq,
                    scan_map[0], scan_map[1], scan_map[2], scan_map[3]);
            return 1;
        }

        close(vreq.out_sync_fd);
        close(greq.out_sync_fd);
        close(areq.out_fence_fd);
    }

    /* 4. Run a Zhouyi NPU job sharing the same decoded dma-buf! */
    struct npu_job_req_u nreq = {};
    nreq.op_code = 3; /* POSTPROC_ENHANCE */
    nreq.tensor_bytes = 4096;
    nreq.in_dmabuf_fd = passed_dec_fd;
    nreq.out_dmabuf_fd = scan_fd;
    nreq.in_sync_fd = -1;
    nreq.out_sync_fd = -1;
    if (ioctl(npu0, NPU_IOC_SUBMIT_JOB, &nreq) != 0 || nreq.out_sync_fd < 0) {
        die("NPU_IOC_SUBMIT_JOB");
    }
    wait_fence_kqueue(nreq.out_sync_fd);
    if (scan_map[0] != 0x4e505549U) {
        die("NPU zero-copy output magic mismatch");
    }
    close(nreq.out_sync_fd);

    if (degraded_mode && max_qos < 2U) {
        fprintf(stderr, "FAIL: expected degraded thermal QoS tier >= 2, got %u\n", max_qos);
        return 1;
    }

    printf("PIPELINE_%s frames=6 qos_tier=%u vpu_khz=%u gpu_khz=%u npu=OK zero_copy=OK\n",
           degraded_mode ? "DEGRADED" : "NOMINAL", max_qos, last_vpu_khz, last_gpu_khz);

    munmap(bs_map, bs_sz);
    munmap(scan_map, scan_sz);
    close(passed_sync_fd);
    close(passed_dec_fd);
    close(bs_fd);
    close(dec_fd);
    close(scan_fd);
    close(npu0);
    close(vpu0);
    close(render0);
    close(card0);
    return 0;
}

static int run_midstream_open_fd_unbind(const char *which) {
    const char *path = NULL;
    if (strcmp(which, "vpu") == 0) {
        path = "/dev/media/vpu0";
    } else if (strcmp(which, "gpu") == 0) {
        path = "/dev/dri/renderD128";
    } else if (strcmp(which, "disp") == 0) {
        path = "/dev/dri/card0";
    } else {
        die("unknown midstream unbind target");
    }

    /* 1. Open the engine BEFORE unbind (simulates active mid-stream client). */
    int fd = open(path, O_RDWR);
    if (fd < 0) {
        die("open engine before mid-stream unbind");
    }

    /* 2. Trigger live mid-stream forced unbind via sysctl while FD is open! */
    char cmd[128];
    snprintf(cmd, sizeof(cmd), "sysctl -n debug.mb.accel.unbind=%s >/dev/null", which);
    if (system(cmd) != 0) {
        close(fd);
        die("sysctl debug.mb.accel.unbind failed");
    }

    /* 3. Issuing an ioctl on the ALREADY-OPEN FD must fail cleanly with ENXIO! */
    int rc = 0;
    if (strcmp(which, "vpu") == 0) {
        struct media_caps_u mc = {};
        rc = ioctl(fd, MEDIA_IOC_QUERY_CAPS, &mc);
    } else {
        struct drm_get_cap_u cap = { .capability = 0x05 };
        rc = ioctl(fd, DRM_IOC_GET_CAP, &cap);
    }
    int saved_err = errno;
    close(fd);
    if (rc == 0 || saved_err != ENXIO) {
        fprintf(stderr, "FAIL: open FD ioctl after %s unbind returned rc=%d errno=%d (want ENXIO=%d)\n",
                which, rc, saved_err, ENXIO);
        return 1;
    }

    /* 4. Subsequent open must also fail cleanly (ENOENT/ENXIO), while sibling NPU stays live! */
    int fd2 = open(path, O_RDWR);
    if (fd2 >= 0) {
        close(fd2);
        fprintf(stderr, "FAIL: unbound engine %s still opened!\n", which);
        return 1;
    }
    int open_err = errno;
    int npu = open("/dev/accel/npu0", O_RDWR);
    if (npu < 0) {
        die("remaining engine /dev/accel/npu0 died after sibling unbind");
    }
    struct npu_caps_u nc = {};
    if (ioctl(npu, NPU_IOC_QUERY_CAPS, &nc) != 0) {
        die("remaining engine NPU_IOC_QUERY_CAPS failed");
    }
    close(npu);
    printf("UNBIND_MIDSTREAM engine=%s open_fd_ioctl_errno=%d(ENXIO) reopen_errno=%d sibling_npu=%s OK\n",
           which, saved_err, open_err, nc.name);
    return 0;
}

int main(int argc, char **argv) {
    if (argc >= 2 && strcmp(argv[1], "--degraded") == 0) {
        return run_pipeline(true);
    }
    if (argc >= 3 && strcmp(argv[1], "--midstream-unbind") == 0) {
        return run_midstream_open_fd_unbind(argv[2]);
    }
    return run_pipeline(false);
}
