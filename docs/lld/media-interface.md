# LLD: Hardware Video Codec & NPU Interface (`media-interface`)

*Milestone: M8 (Heterogeneous proof). Triggers: **I** (shared userspace ABI for video codecs and NPUs across Sky1, Qualcomm, and RISC-V boards).*

## 1. Purpose

Define ModernBSD's clean, BSD-2-Clause, zero-copy userspace interface for hardware video codecs (`/dev/media/vpuN`) and neural processing units (`/dev/accel/npuN`), sharing `mb_buffer_t` (`dma-buf`) and `mb_fence_t` (`sync_file`) natively with DRM GPUs and Display chains under one unified L3 thermal budget.

## 2. Design Rationale (FreeBSD Media Survey)

FreeBSD has no built-in kernel V4L2/NPU subsystem (`webcamd` runs in userspace over `cuse(4)` with copies). Rather than porting Linux's monolithic V4L2/VB2 stack or adding LinuxKPI shims, ModernBSD exposes a minimal, explicit, capability-checked ioctl contract over `dma-buf` + `sync_file` that FFmpeg/GStreamer/VAAPI/ONNX backends can target directly with **zero CPU buffer copies** and full Capsicum confinement.

## 3. Userspace ABI & C23 Types

Device nodes in `devfs`:
- `/dev/media/vpu0` — Hardware video codec engine (Sky1 Linlon VPU, future Iris/SpacemiT VPU).
- `/dev/accel/npu0` — Hardware neural accelerator (Sky1 Zhouyi NPU, future Hexagon CDSP).

```c
enum mb_media_codec : uint32_t {
    MB_CODEC_H264 = 1,
    MB_CODEC_HEVC = 2,
    MB_CODEC_AV1  = 3,
    MB_CODEC_VP9  = 4,
};

enum mb_media_qos_tier : uint8_t {
    MB_QOS_NOMINAL = 0,          /* full budget, full frame rate */
    MB_QOS_PACED = 1,            /* moderate thermal cap, paced frame cadence */
    MB_QOS_DEGRADED = 2,         /* tight thermal cap, reduced tier / low OPP */
    MB_QOS_EMERGENCY_CLAMP = 3,  /* critical thermal clamp, minimum OPP */
};

typedef struct {
    uint32_t version;            /* MB_MEDIA_ABI_VERSION = 1 */
    uint32_t codec_mask;         /* bitmask of enum mb_media_codec */
    uint32_t format_mask;        /* supported pixel FourCC bitmask */
    uint32_t max_width;
    uint32_t max_height;
    uint32_t current_opp_khz;
    uint32_t current_budget_mw;
    uint8_t qos_tier;            /* enum mb_media_qos_tier */
    uint8_t pad[3];
    char name[32];               /* e.g. "sky1-linlon-vpu" */
} mb_media_caps_t;

typedef struct {
    uint32_t codec;              /* enum mb_media_codec */
    uint32_t width;
    uint32_t height;
    uint32_t fourcc;             /* output pixel format (NV12 / XRGB8888) */
    uint32_t frame_seq;          /* caller sequence number */
    uint32_t bitstream_bytes;    /* encoded slice length in src_dmabuf_fd */
    int32_t src_dmabuf_fd;       /* encoded bitstream dma-buf FD (>= 0) */
    int32_t dst_dmabuf_fd;       /* decoded surface dma-buf FD (>= 0) */
    int32_t in_sync_fd;          /* optional input sync_file FD (-1 if none) */
    int32_t out_sync_fd;         /* [out] newly installed completion sync_file FD */
    uint32_t flags;
    uint32_t applied_qos_tier;   /* [out] thermal QoS tier applied to this frame */
    uint32_t applied_freq_khz;   /* [out] VPU OPP frequency applied */
    uint32_t reserved;
} mb_media_decode_req_t;

typedef struct {
    uint32_t version;
    uint32_t tops_x10;           /* peak TOPS * 10 (e.g. 288 = 28.8 TOPS) */
    uint32_t current_opp_khz;
    uint32_t current_budget_mw;
    uint8_t qos_tier;
    uint8_t pad[3];
    char name[32];               /* e.g. "sky1-zhouyi-npu" */
} mb_npu_caps_t;

typedef struct {
    uint32_t op_code;            /* 1=CONV2D, 2=MATMUL, 3=POSTPROC_ENHANCE */
    uint32_t tensor_bytes;
    int32_t in_dmabuf_fd;
    int32_t out_dmabuf_fd;
    int32_t in_sync_fd;
    int32_t out_sync_fd;         /* [out] completion sync_file FD */
    uint32_t applied_qos_tier;   /* [out] */
    uint32_t applied_freq_khz;   /* [out] */
} mb_npu_job_req_t;
```

Ioctl encodings (FreeBSD `<sys/ioccom.h>`):
- `MB_MEDIA_IOC_QUERY_CAPS` (`_IOR('M', 1, mb_media_caps_t)`)
- `MB_MEDIA_IOC_SUBMIT_DECODE` (`_IOWR('M', 2, mb_media_decode_req_t)`)
- `MB_ACCEL_IOC_QUERY_CAPS` (`_IOR('N', 1, mb_npu_caps_t)`)
- `MB_ACCEL_IOC_SUBMIT_JOB` (`_IOWR('N', 2, mb_npu_job_req_t)`)

## 4. Zero-Copy Multi-Engine Pipeline Under One Thermal Budget

1. Userland allocates `bitstream_buf`, `decoded_buf`, and `scanout_buf` once (exported as `dma-buf` FDs).
2. **Stage 1 (VPU):** `MB_MEDIA_IOC_SUBMIT_DECODE(bitstream_fd -> decoded_fd)` acquires `vpu-linlon` power island, reports VPU demand to the unified `soc-package` thermal group, validates job parameters via `lib/accel`, executes zero-copy decode into `decoded_buf`, and returns `vpu_fence_fd`.
3. **Stage 2 (GPU):** `DRM_IOCTL_PANTHOR_GROUP_SUBMIT(decoded_fd -> scanout_fd, in_sync=vpu_fence_fd)` acquires `gpu-mali` island, reports GPU demand to the same `soc-package` thermal group, locks both buffers via `mb_ww_mutex_t`, waits for `vpu_fence_fd`, composites into `scanout_buf` with **zero CPU copy**, and returns `gpu_fence_fd`.
4. **Stage 3 (Display):** `DRM_IOCTL_MODE_ATOMIC(fb=scanout_fb, in_fence=gpu_fence_fd)` acquires `display-dpu` island, validates atomic commit via `mb_kms_atomic_check()`, waits for `gpu_fence_fd`, latches `scanout_buf` directly, and returns `disp_fence_fd` (watchable via `kqueue`).
5. **Thermal Budget Coupling:** All engines (`cpu-perf`, `cpu-eff`, `gpu-mali`, `npu-zhouyi`, `vpu-linlon`) share one `soc-package` thermal group (`allocated_mw <= group_budget_mw`). When `group_budget_mw` drops, `mb_hetero_eval_qos()` degrades QoS tier smoothly (`NOMINAL -> PACED -> DEGRADED`) across VPU, GPU, and NPU without frame errors or deadlocks.
6. **Mid-Stream Unbind:** Ending any single engine's `mb_lease_t` mid-stream closes its gate (`MB_ENXIO`), fails all in-flight fences cleanly, releases its power hold, empties its lease ledger (`ledger_rem == 0`), and leaves the other engines running cleanly.

## 5. Verification Plan

- Host ASan/UBSan unit tests (`tests/test_lib.c`) + 50,000 `fuzz_m8` libFuzzer runs on `mb_media_job_validate()` and `mb_hetero_eval_qos()`.
- `check/` concurrency model `hetero_midstream_unbind` (Model 28) catching planted fence-leak bug.
- `./mb heterotest` across `amd64`, `arm64`, and `riscv64`: runs live 12-frame VPU → GPU → Display zero-copy pipeline + NPU job, asserts `cpu_copy_bytes == 0`, tightens thermal budget mid-stream and verifies graceful degradation + `allocated_mw <= budget_mw`, performs live mid-stream unbind of VPU, GPU, and Display (`ledger_rem == 0`, clean `ENXIO` propagation), and verifies clean shutdown + `fsck_ffs`.

## 6. Non-Goals

- Video encoder (`VPU_ENCODE`) and camera ISP pipelines (future extensions on the same `/dev/media/*` ABI).
