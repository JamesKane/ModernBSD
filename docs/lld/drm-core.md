# LLD: Native DRM Core & Firmware Framebuffer (`drm-core`)

*Milestone: Track G1 (prerequisite for M8). Triggers: **I** (shared display/GPU interface).*

## 1. Purpose

Provide a native ISO C23 Direct Rendering Manager (DRM) core in Layer 5 (`services/accel/`) and a UEFI GOP firmware framebuffer driver in Layer 4 (`drivers/src/fwfb.c`), speaking FreeBSD's unmodified `/dev/dri` userland contract (`libdrm`, Mesa, Wayland/Xorg compositors) with zero LinuxKPI, zero `drm-kmod`, and zero raw-boundary escapes (Charter D11, D14).

## 2. C23 Types & Tagged States

```c
enum mb_drm_dev_kind : uint8_t {
    MB_DRM_DEV_FWFB = 0,       /* UEFI GOP simpledrm hand-over driver */
    MB_DRM_DEV_VIRTIO_GPU = 1, /* PCI virtio-gpu (2D + 3D/Venus) */
    MB_DRM_DEV_DISPLAY = 2,    /* Native KMS display chain (e.g. Sky1 DPU) */
    MB_DRM_DEV_RENDER = 3,     /* Render-only GPU (e.g. Mali-G720 panthor) */
};

enum mb_drm_conn_status : uint8_t {
    MB_DRM_CONN_CONNECTED = 1,
    MB_DRM_CONN_DISCONNECTED = 2,
    MB_DRM_CONN_UNKNOWN = 3,
};

enum mb_drm_plane_type : uint8_t {
    MB_DRM_PLANE_OVERLAY = 0,
    MB_DRM_PLANE_PRIMARY = 1,
    MB_DRM_PLANE_CURSOR = 2,
};
```

- Every DRM device registers under a `mb_lease_t` with `mb_drm_device_t` exposing `cardN` (primary KMS/display + render) and optionally `renderD<128+N>` (render-only node).
- Atomic modesetting state (`mb_kms_atomic_req_t`, `mb_kms_plane_state_t`, `mb_kms_crtc_state_t`) is validated by the pure C23 `lib/accel` function `mb_kms_atomic_check()` before any driver commit callback runs.

## 3. Public Interface & Layering

- **L2 (`lib/include/lib/accel.h`):** Pixel format FourCC helpers (`XRGB8888`, `ARGB8888`, `NV12`, `P010`), EDID 1.3/1.4 parser, DP link training calculator, and pure KMS atomic commit validator.
- **L5 (`services/include/services/accel.h`):** `mb_drm_register_device()`, `mb_drm_unregister_device()`, per-client GEM handle tables (`mb_drm_file_t`), framebuffer registry (`ADDFB2`/`RMFB`), atomic commit dispatch, and `vt(4)` master hand-over (`mb_drm_vt_yield()` / `mb_drm_vt_reclaim()`).
- **L6 (`contract/syscall/src/sys_vfs.c`, `sys_sysctl.c`):**
  - FreeBSD `<sys/ioccom.h>` ioctl dispatch (`'d'` group) with DRM struct versioning: shorter caller structs are zero-extended on copy-in; longer structs are safely bounded on copy-out.
  - Discovery sysctls: `hw.dri.count`, `hw.dri.<N>.name`, `hw.dri.<N>.busid`, `dev.drm.<N>.*`.
  - `/dev/dri/cardN` and `/dev/dri/renderD<128+N>` nodes in `devfs` plus `devd` attach/detach notifications.

## 4. Ownership, Lifetimes, & Lock Ordering

- Global DRM registry lock: `MB_RANK_ACCEL = 24` (strictly below `MB_RANK_BUFFER = 30`, `MB_RANK_POWER = 38`, `MB_RANK_FENCE = 39`).
- Each DRM device's lifecycle is governed by its `mb_lease_t`: unbinding closes the lease gate (all ioctls return `MB_ENXIO`), revokes `/dev/dri/*` publication, fails pending page-flip fences, and drains clients cleanly.
- Seamless firmware hand-over: `fwfb` exposes UEFI GOP scan-out immediately at boot as `simpledrm`. When a native display driver (e.g., `sky1_dpu`) becomes ready, it calls `mb_drm_handover_fwfb()` to adopt the active mode and retire `simpledrm` without console flicker.

## 5. Failure Handling

- Invalid modes, mismatched pixel formats, out-of-bounds crop rectangles, or overflowed pitch/height are rejected in `mb_kms_atomic_check()` with `MB_EINVAL` prior to hardware commit.
- Hardware commit failures roll back the pending atomic state without corrupting the active scan-out framebuffer and fail any requested `out_fence_fd`.

## 6. Verification Plan

- Host ASan/UBSan tests in `tests/test_lib.c` for EDID parsing, FourCC checked math, and `mb_kms_atomic_check()`.
- `fuzz_m8` libFuzzer coverage of EDID and KMS atomic request validation.
- In-guest `/dev/dri/card0` verification via `./mb heterotest` (`DRM_IOCTL_VERSION`, `GET_CAP`, `MODE_GETRESOURCES`, `CREATE_DUMB`, `ADDFB2`, `ATOMIC`).

## 7. Non-Goals

- Legacy pre-atomic DRI1/UMS ioctls and LinuxKPI compatibility shims.
