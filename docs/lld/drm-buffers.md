# LLD: Engine Buffers, Fences, `dma-buf`, `sync_file`, & `virtio-gpu` (`drm-buffers`)

*Milestone: Track G2 (prerequisite for M8). Triggers: **I** (cross-engine sharing interface), **C** (fence signalling & multi-buffer wound/wait concurrency).*

## 1. Purpose

Unify zero-copy buffer sharing (`mb_buffer_t` / `dma-buf`), completion synchronization (`mb_fence_t` / `sync_file` / DRM syncobjs), deadlock-free multi-buffer locking (`mb_ww_mutex_t`), and the QEMU PCI `virtio-gpu` driver across all heterogeneous engines (CPU, GPU, Display, VPU, NPU).

## 2. C23 Types, Capabilities, & Tagged States

```c
enum mb_buf_backing : uint8_t {
    MB_BUF_SYSTEM = 0,       /* pageable system RAM via mb_vm_object_t */
    MB_BUF_CONTIGUOUS = 1,   /* physically contiguous DMA scan-out buffer */
    MB_BUF_DEVICE_LOCAL = 2, /* discrete VRAM (evictable to SYSTEM) */
    MB_BUF_IMPORTED = 3,     /* cross-device dma-buf attachment */
};

enum mb_fence_state : uint8_t {
    MB_FENCE_PENDING = 0,
    MB_FENCE_SIGNALLED = 1,
    MB_FENCE_FAILED = 2,
};
```

- **Compile-time fence-signalling rule (`mb_fence_signal_ctx_t`):** Code between publishing a fence and completing it runs with `mb_fence_signal_ctx_t`, annotated `MB_EXCLUDES(g_sleepable_cap)`. Attempting to call a `MB_REQUIRES(sleepable)` lock or waiting allocation inside a fence-signalling path is a **compile error** (verified by `tests/probes/probe_neg_sleep_in_fence.c`).
- **Single-use completer (`mb_fence_completer_t`):** `[[nodiscard]]` affine handle with `MB_CLEANUP(mb_fence_completer_cleanup)`. Calling `mb_fence_signal()` or `mb_fence_fail()` consumes and zeros the handle. Abandoning an unconsumed handle automatically fails the fence with `MB_ECANCELED`, preventing downstream compositor/engine hangs.
- **Wound/Wait Mutex (`mb_ww_mutex_t`):** Uses monotonically ordered acquisition tickets (`mb_ww_ctx_t`) so two threads locking overlapping buffer sets in opposite orders cleanly resolve contention (`MB_EDEADLK` wound-and-retry) with zero deadlocks.

## 3. First-Class Descriptors (`dma-buf` & `sync_file`)

Added directly to `enum mb_file_kind` (`MB_FILE_DMABUF`, `MB_FILE_SYNC_FILE`) in `services/vfs/`:
- **`MB_FILE_DMABUF`:** Wraps a retained `mb_buffer_t *`. Supports `mmap(2)` (mapping the buffer's `mb_vm_object_t` directly with zero copy), `fstat(2)`, `DMA_BUF_IOCTL_SYNC` (cache coherency handoff), `SCM_RIGHTS` FD passing over UNIX sockets, and Capsicum rights checks.
- **`MB_FILE_SYNC_FILE`:** Wraps a retained `mb_fence_t *`. Supports `poll(2)`/`select(2)`/`kqueue(2)` (`EVFILT_READ` becomes ready immediately when `state != MB_FENCE_PENDING`), `SYNC_IOC_MERGE`, `SYNC_IOC_FILE_INFO`, and `SCM_RIGHTS` FD passing.

## 4. `virtio-gpu` PCI Driver (`drivers/src/virtio_gpu.c`)

- Zero-raw PCI driver (`0x1af4:0x1050`) bound under `mb_lease_t` with IOMMU `mb_memview_t`.
- Exposes `/dev/dri/cardN` and `/dev/dri/renderDN` with driver name `"virtio_gpu"`, reporting 2D + 3D/Venus capabilities, `DRM_IOCTL_VIRTGPU_GETPARAM`, resource creation, and fence-backed submission.

## 5. Lock Ordering

- `MB_RANK_WW_MUTEX = 13` < `MB_RANK_ACCEL = 24` < `MB_RANK_BUFFER = 30` < `MB_RANK_POWER = 38` < `MB_RANK_FENCE = 39`.
- `mb_fence_t`'s internal lock (`MB_RANK_FENCE`) never acquires `MB_RANK_BUFFER` or `MB_RANK_ACCEL`, and never sleeps.

## 6. Verification Plan

- Negative compiler probe `tests/probes/probe_neg_sleep_in_fence.c`.
- Host ASan/UBSan tests for `mb_fence_core_t` and `mb_ww_mutex_t`.
- `check/` concurrency models `fence_abandon_nofreeze` (Model 25) and `ww_mutex_deadlock_free` (Model 26), each with planted bugs caught.
- In-guest `PRIME_HANDLE_TO_FD`, `mmap`, `SCM_RIGHTS` FD transfer, `SYNC_IOC_MERGE`, and `kqueue` fence wakeup in `./mb heterotest`.

## 7. Non-Goals

- Discrete GPU VRAM eviction/TTM paging (deferred to G5 Radeon).
