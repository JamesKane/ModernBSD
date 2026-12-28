# 17 The desktop

*Carried from KaneBSD's accepted beside-the-kernel desktop design. Lives in a separate repository alongside Otorongo; this document records what the desktop expects from the ModernBSD kernel.*

**Purpose.** One coherent desktop spanning FreeBSD and optional Darwin applications: Snow Leopard-era interaction principles with an original visual identity, zero freedesktop.org desktop stack (no Wayland, X11, D-Bus, GTK, or Qt), while the kernel itself continues to run unmodified FreeBSD X11/Wayland packages for users who install them.

## Structure

```text
  native shell & apps                    optional Mac applications
  menu bar · dock · spatial files        Foundation · CoreText · Metal/GL
         │                                       │
  ┌──────┴────────────── the kits ───────────────┴──────┐
  │ AppKit (ObjC via Otorongo) · CoreGraphics · text    │
  └──────┬───────────────────────────────────────┬──────┘
   FreeBSD ELF64                           Darwin Mach-O
         │    custom window protocol over        │
 ════════╪══ UNIX socket + dma-buf + sync_file ══╪═════════
         └────────────► window server ◄──────────┘
                         │           │
                 unpatched Mesa   /dev/input
                  & libdrm
 ──────────────────────────────────────────────────────────
  ModernBSD kernel:  /dev/dri   /dev/input   inotify/kqueue
```

- **AppKit in Objective-C (`Otorongo`):** one shared AppKit source (MIT `libobjc2` on FreeBSD) so macOS apps can subclass AppKit classes natively without ABI fragility.
- **Unpatched Mesa & libdrm:** Vulkan (`VK_EXT_external_memory_dma_buf`) and OpenGL (GBM) export shared buffers to the window server with zero copies and explicit `sync_file` ordering; shared memory fallback works on QEMU and UEFI firmware framebuffers.
- **Spatial folders & browsers:** one folder = one persistent window tracked by volume + inode + birth time in a per-user database (no `.DS_Store`), updated live via `inotify`; separate multi-tab browser windows.

## What the ModernBSD kernel must provide

| Kernel feature | Design | Roadmap milestone |
|---|---|---|
| Atomic DRM display commits, planes, `dma-buf`, `sync_file` | [09](09-accelerators.md) | G1–G2 |
| `inotify` (watch per open folder with linked renames) | [11](11-storage.md) | M4 (designed with `kqueue`) |
| `/dev/input` (virtio keyboard/pointer, then USB HID & controllers) | [08](08-drivers.md) | H1–H2 |
| `/dev/dsp` & low-latency sound | [08](08-drivers.md) | H3 |
| Cross-contract descriptor passing over UNIX sockets | [16](16-darwin-contract.md) | X1 |
| Real-time priority (`rtprio`) for the compositor frame thread | [05](05-execution.md) | M4 / G1 |

## Kernel guarantee unchanged

The kernel never hard-codes this desktop. Packaged Wayland compositors and Xorg from FreeBSD ports continue to run over `/dev/dri` and `/dev/input` and serve as differential tests of the graphics contract.
