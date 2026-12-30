# LLD: Sky1 Display Chain & Component Aggregation (`display-chain`)

*Milestone: Track G3 (prerequisite for M8). Triggers: **I** (multi-device display aggregation), **C** (component hot-detach teardown races).*

## 1. Purpose

Model and drive the CIX Sky1 multi-block display pipeline (Linlon DPU + DisplayPort TX + USB-C PHY + Panel + Backlight) as a single machine-graph component aggregate with seamless firmware framebuffer hand-over, fence-synchronized atomic scan-out, power island management (`display-dpu`), and safe mid-stream teardown if any single component detaches.

## 2. Component Aggregation State Machine

```c
enum mb_comp_agg_state : uint8_t {
    MB_COMP_WAITING = 0,   /* one or more required members not yet attached */
    MB_COMP_BOUND = 1,     /* all required members attached; DRM card published */
    MB_COMP_TEARING = 2,   /* member detached; draining & unbinding aggregate */
    MB_COMP_UNBOUND = 3,   /* aggregate torn down; safe for member free */
};
```

- Pure C23 `mb_comp_agg_t` in `lib/accel` tracks named required slots (`sky1-dpu`, `sky1-dptx`, `sky1-phy`, `sky1-panel`, `sky1-backlight`).
- The aggregate DRM node (`/dev/dri/card0` driver `"sky1_dpu"`) publishes ONLY when `attached_mask == required_mask`.
- If any single component triggers detach (e.g., USB-C DP cable unplug or forced `disp` unbind), the aggregate transitions `BOUND -> TEARING -> UNBOUND` via its `mb_lease_t` 10-step ending **before** the detaching component frees its state.

## 3. Zero-Copy Scan-Out & Fence Pipeline

- Atomic page-flip accepts a `dma-buf`-backed framebuffer (`mb_buffer_t`) plus an explicit `in_fence` (from Mali GPU or VPU) and produces a `vblank_out_fence` (`sync_file`).
- The DPU holds `display-dpu` power island across active scan-out, validates the commit via `mb_kms_atomic_check()`, waits for `in_fence` completion (propagating failure immediately if `in_fence` failed due to upstream engine unbind), latches the `mb_buffer_t` physical/IOVA address with **zero CPU copy**, records a buffer handoff, and signals `vblank_out_fence` in `mb_fence_signal_ctx_t`.
- On active scan-out, DPU adopts the UEFI GOP framebuffer seamlessly via `mb_drm_handover_fwfb()`.

## 4. Failure & Mid-Stream Unbind

- Forced unbind of the display chain (or any member component) closes the display lease gate, fails all queued page-flip fences with `MB_ENXIO`, releases the `display-dpu` power hold (allowing break-even power-down), drops all pinned scan-out buffer references, and asserts `ledger_rem == 0`.
- Upstream producers (VPU, Mali GPU) observe `MB_ENXIO` cleanly without panicking or leaking `dma-buf` references.

## 5. Verification Plan

- Host ASan/UBSan tests in `tests/test_lib.c` for `mb_comp_agg_t` bind/partial/detach/rebind lifecycles.
- `check/` concurrency model `display_comp_teardown` (Model 27) verifying atomic commit vs concurrent member detach.
- In-guest Sky1 DPU atomic page-flip with GPU `in_fence`, `out_fence` `kqueue` wakeup, and live mid-stream unbind via `./mb heterotest`.

## 6. Non-Goals

- HDCP content protection and MST multi-stream hub daisy-chaining (deferred).
