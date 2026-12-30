# Track K Bring-Up Report: Native C23 Kernel Modules (`module-linking`)

*Completed 2026-12-30 across `amd64`, `arm64`, and `riscv64`.*

## Summary

Track K1 implements ModernBSD's native C23 loadable kernel module (`.ko`) infrastructure as specified in [`docs/design/15-modules.md`](../design/15-modules.md) and [`docs/lld/module-linking.md`](../lld/module-linking.md), preparing the kernel for upcoming large loadable GPU drivers (`radeon.ko`, `msm.ko`, `nvidia.ko`, `i915.ko`) and filesystems while keeping zero raw-boundary escapes and zero `ckpi`/foreign code.

## Implemented Components

- **L0/L1/L2 Foundations:**
  - `foundation/include/mb/sync.h`: `MB_RANK_KLD = 24`.
  - `arch/include/arch/mmu.h`, `arch/src/mmu_ops.c`: `arch_icache_sync()` (coherency barrier on `amd64`, D-cache `dc cvau` + broadcast `ic ialluis` on `arm64`, local `fence.i` + SBI RFNC FID 0 `remote_fence_i` across all harts on `riscv64`).
  - `arch/include/arch/boot_info.h`, `arch/src/boot_info.c`: parses up to 16 `loader.efi`-preloaded ELF64 `ET_DYN` modules (`MODINFO_NAME/TYPE/ADDR/SIZE`, `MODINFOMD_ELFHDR/DYNAMIC/SHDR`).
  - `lib/include/lib/kld.h`, `lib/src/kld.c`: zero-raw, host-testable, fuzz-hardened ELF64 `ET_DYN` parser (file & preloaded), strict W^X segment planner, `PT_DYNAMIC`/`.dynsym`/`.dynstr` validator, exported symbol lookup, and 3-ISA relocation engine (`amd64`, `arm64`, `riscv64`).
- **L3 Core Memory & Kernel Linker:**
  - `core/mem/kspace.c`: `mb_kmap_protect()` (RW → RO/RX with `arch_icache_sync` + cross-CPU TLB shootdown), `mb_kmap_va_to_ptr()`, and arbitrary-size batched `mb_kmap_end()` so large GPU `.ko` modules (> 256 KiB) free 100% of backing frames cleanly.
  - `core/include/core/kld.h`, `core/kld/kld.c`: `mb_module_desc_t`, `MB_MODULE_DEFINE`, `MB_MODULE_EXPORT`, `mb_ksym_t`/`MB_EXPORT_SYMBOL`, strict build-time `MB_MODULE_ABI_HASH` verification before relocating or executing any module code, cross-module symbol resolution & reverse-dependency `dep_refs` enforcement, W^X segment locking, and unified 10-step lease-based unloading (`mb_lease_end`, refusing to unmap text/data unless `ledger_rem == 0`).
- **L4/L5 Dynamic Subsystem Registries & KLD Bridge:**
  - `drivers/src/pci.c`: `mb_pci_register_driver()` / `mb_pci_unregister_driver()` attaching child leases under the module's lease for unclaimed PCI devices (ready for loadable PCI GPU drivers).
  - `services/vfs/vnode.c`: dynamic VFS filesystem registry (`mb_vfs_register_fs`, `mb_vfs_unregister_fs`, `mb_vfs_mount_dynamic`) with lease-gated vnode operations and safe `g_dead_vops` + deferred `mb_mount_t` reclamation for open FDs across forced `kldunload -f`.
  - `services/vfs/devfs.c`: dynamic lease-gated character device registry (`mb_devfs_register_cdev`, `mb_devfs_unregister_cdev`, `mb_devfs_cdev_ioctl`) bound to `MB_GRANT_PUB` revokers.
  - `services/kld/kld_svc.c`: connects `core/kld` to VFS `.ko` loading over `kern.module_path`, dynamic FS/PCI subsystem hooks, and `devctl` events.
- **L6 FreeBSD Contract:**
  - `contract/syscall/src/sys_ipc.c`: full `kldload(2)`, `kldunload(2)`, `kldunloadf(2)`, `kldfind(2)`, `kldnext(2)`, `kldstat(2)`, `kldfirstmod(2)`, `kldsym(2)`, `modfind(2)`, `modnext(2)`, `modfnext(2)`, `modstat(2)`.
  - `contract/syscall/src/sys_vfs.c`: dynamic `nmount(2)` fallback + dynamic cdev `ioctl(2)` copyin/copyout.
  - `contract/syscall/src/sys_sysctl.c`: RW `kern.module_path` (default `/boot/kernel;/boot/modules`), `kern.mb.foreign_modules` (`""`), and `kern.mb.modules.{loaded,preloaded,total_loads,total_unloads,abi_rejections,last_unload_ledger_rem,abi_hash}`.
- **L7 Build System, Symbol Exports, & Reference C23 `.ko` Modules:**
  - `cmake/ModernModule.cmake`: `mb_generate_module_abi_header()` (deterministic 64-bit SHA-256 fingerprint over public module headers + `MB_ISA`) and `mb_c_kmodule()` enforcing strict C23 flags, layer isolation, `image/module.ld` 3-segment W^X layout, and `cmake/CheckModule.cmake` post-link verification; `tools/mb/check.c` enforces a zero raw-boundary ceiling on `modules/`.
  - `image/src/ksymtab.c` & `image/kernel.ld`: curated `.mb_ksymtab` exporting vetted L0/L3/L4/L5 APIs (including DMA, power islands, fences, buffers, wound/wait locks, PCI, DRM, VFS, devfs).
  - Reference modules: `mb_preload_drv.ko`, `mb_sample_drv.ko`, `mb_dep_drv.ko`, `mb_sample_fs.ko` (`mbfs`), and `mb_bad_abi.ko`.

## Verification Results (All 3 ISAs: `amd64`, `arm64`, `riscv64`)

| Suite | Result |
|---|---|
| `./mb check` | PASS — zero raw-boundary lines in `lib/`, `core/kld/`, `drivers/`, `services/`, non-ABI `contract/`, and `modules/`; `arch/src/mmu_ops.c` exact count (27) verified |
| `./mb test` | PASS — `abi --check`, 4 positive × 3 ISAs + 9 negative compiler probes, 8/8 host ASan/UBSan suites (`UBSAN_OPTIONS=halt_on_error=1`), **32 `check/` kernel concurrency models catching 36/36 planted bugs** (added Model 31 `kld-load-unload-race` and Model 32 `kld-fs-mount-unload`) |
| `fuzz_k` (`libFuzzer` + ASan/UBSan) | PASS — 50,000 runs over ELF64 `ET_DYN` file/preloaded parser, dynamic table validator, and 3-ISA relocator (0 crashes, 0 UB, 0 leaks) |
| `./mb modtest` (`amd64`, `arm64`, `riscv64`) | PASS on all 3 ISAs — stock `loader.efi` preloaded `mb_preload_drv.ko` via `/boot/loader.conf`, verified via stock `kldstat -v` & `/dev/mb_preload0` and cleanly unloaded; `mb_bad_abi.ko` strictly rejected with `ENOEXEC`; `mb_sample_drv.ko` + `kldsym` + dependent `mb_dep_drv.ko` cross-module call & `EBUSY` dep protection; driver unload under 4-thread active `/dev/mb_kmod0` load (`ENXIO`, `ledger_rem == 0`, clean reload); `mb_sample_fs.ko` (`mbfs`) mounted via `nmount`, `EBUSY` on normal unload while mounted, forced `kldunload -f` under 4-thread active file I/O (`ENXIO`, `ledger_rem == 0`), reload + R/W + clean `umount` + clean `kldunload`; stock `kldload(8)`/`kldstat(8)`/`kldunload(8)` CLI; `kern.mb.foreign_modules == ""`; clean `halt -p` |
| Regressions (`./mb build`, `./mb boot`, `./mb heterotest`, `./mb avtest`) | PASS across all 3 ISAs |
