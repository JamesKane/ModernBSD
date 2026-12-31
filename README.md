# ModernBSD

A FreeBSD-compatible kernel in standard modern C23, BSD-2-Clause, for 64-bit UEFI machines. FreeBSD's userland gets what a stock FreeBSD kernel gives it. The inside is redesigned around a new architecture: explicit state types, compiler-enforced locking and execution contexts, power-gated hardware access, unified device lifetimes, and first-class heterogeneous compute — written cleanly in ISO C23 without experimental language runtimes.

**Warning:**
This code has only run on QEMU.  Drivers are suspect until they have been verified as run and stress-tested.

**Status: M8 (Heterogeneous proof), Track G1–G4, Track H (Input, USB HID, & Sound), & Track K (Native C23 Modules) complete (2026-12-30).** Across `amd64`, `arm64`, and `riscv64` in QEMU on 4 CPUs with real PCIe hardware emulation, ModernBSD boots unmodified stock FreeBSD 16.0-CURRENT disk images (swapping only `/boot/kernel/kernel`) from PCIe NVMe (`nda0`) through hardware IOMMUs (**Intel VT-d**, **AMD-Vi**, **ARM SMMUv3**), evaluates live UEFI ACPI DSDT/SSDT bytecode (`lib/aml`), runs the CPU-class & thermal-aware scheduler (`lib/sched`), powers down idle hardware islands via ordered recipes with break-even timers, step-`k` reverse rollback, `reboot(2)` quiescing, and Sky1 SCMI v2.0 firmware peer (`lib/power` + `core/power/`), enforces a unified integer-PID multi-engine thermal budget (`allocated_mw <= group_budget_mw` across CPU perf/eff, GPU, NPU, VPU) driving unmodified stock FreeBSD `powerd(8)`, runs a native C23 zero-copy heterogeneous graphics/media stack (Charter D14: zero LinuxKPI, zero `drm-kmod`, zero raw-boundary escapes) featuring UEFI GOP `simpledrm` hand-over, PCI `virtio_gpu` (2D+Venus), Sky1 5-component Display Chain (`sky1_dpu`), Arm Mali-G720 CSF (`panthor`), Sky1 Linlon VPU (`/dev/media/vpu0`), and Zhouyi NPU (`/dev/accel/npu0`) over first-class `dma-buf` and `sync_file` FDs (`mmap`, `SCM_RIGHTS`, `kqueue`, `SYNC_IOC_MERGE`) with compile-time non-sleeping `mb_fence_signal_ctx_t` enforcement, provides native `/dev/input/eventN` (`virtio-input` + multi-device USB HID keyboards/mice/touchpads/gamepads under xHCI) and `/dev/dsp*` + `/dev/mixer*` + `/dev/sndstat` OSS audio with integer `vchan` mixing over `virtio-sound`, Intel HD Audio (`hdac`), and USB Audio Class (`uaudio`), and dynamically loads/unloads native zero-raw C23 ELF64 `.ko` kernel modules (preloaded by stock `loader.efi` or loaded via `kldload(8)`/`kldunload(8)`/`kldstat(8)` with strict build-time ABI fingerprinting, W^X + 3-ISA I-cache sync, cross-module symbol linking, and lease-based unload under load). `./mb modtest` passes 50,000 `fuzz_k` runs and full driver + filesystem load/unload verification across all 3 ISAs ([`docs/bringup/track-k-modules.md`](docs/bringup/track-k-modules.md)); `./mb avtest` passes 50,000 `fuzz_h` runs and full live input/HID/audio verification across all 3 ISAs ([`docs/bringup/track-h-input-sound.md`](docs/bringup/track-h-input-sound.md)); `./mb heterotest` passes 50,000 `fuzz_m8` runs and full VPU → Mali GPU → Display DPU + NPU zero-copy (`cpu_copy_bytes == 0`), graceful thermal QoS degradation, and live open-FD mid-stream unbind verification across all 3 ISAs ([`docs/bringup/m8-heterogeneous-proof.md`](docs/bringup/m8-heterogeneous-proof.md)); `./mb powertest` passes all power/thermal/`powerd(8)` gates ([`docs/bringup/m7-power-proof.md`](docs/bringup/m7-power-proof.md)); `./mb bench --enforce` passes 21/21 interleaved Charter D12 checks vs. stock FreeBSD GENERIC across all 3 ISAs ([`docs/benchmarks/m7-d12.md`](docs/benchmarks/m7-d12.md)); `./mb metalimg` builds flashable UEFI GPT images for physical boards; and the C23 stateless model checker (`check/`) verifies 32 kernel concurrency models (36/36 planted bugs caught). Next is **M9 (RISC-V metal)** or **Track G5–G8 (loadable GPU drivers)**.

## Read in this order

1. [Charter](docs/charter.md): mission, the userland guarantee, supported machines, what is removed, licence, decisions
2. [Architecture](docs/architecture.md): the layer cake, the rules between layers, and three walk-throughs
3. [Roadmap](docs/roadmap.md): milestones, parallel tracks, and which low-level designs come before code
4. High-level designs, one for each part of the cake:

| Layer | Design |
|---|---|
| Foundation | [01 C23 discipline and static safety](docs/design/01-c23.md) |
| L1 | [02 Ports and boot](docs/design/02-arch-boot.md) |
| L2 | [03 Machine graph](docs/design/03-machine-graph.md) |
| L3 | [04 Power](docs/design/04-power.md) |
| L3 | [05 Execution](docs/design/05-execution.md) |
| L3 | [06 Memory](docs/design/06-memory.md) |
| L3 | [07 Leases and lifetimes](docs/design/07-lifetimes.md) |
| L4 | [08 Drivers](docs/design/08-drivers.md) |
| L4–L5 | [09 GPU, NPU, display and media](docs/design/09-accelerators.md) |
| L5 | [10 Processes and security](docs/design/10-process-security.md) |
| L5 | [11 Files and storage](docs/design/11-storage.md) |
| L5 | [12 Networking](docs/design/12-network.md) |
| L6 | [13 FreeBSD contract](docs/design/13-contract.md) |
| Across | [14 Verification](docs/design/14-verification.md) |
| L4 | [15 Kernel modules and foreign C code](docs/design/15-modules.md) |

## Build

Requires Clang 23 (`clang`, `ld.lld`, `llvm-ar`, `llvm-ranlib`, `llvm-nm`), CMake 3.29 or later, and Ninja. To boot and run the oracle, also QEMU for `amd64`, `arm64`, and `riscv64`, EDK2 firmware in `/usr/share/edk2`, and `../freebsd-src` at the revision pinned in `.freebsd-revision`.

```sh
./mb check                        # verify SPDX, layer includes, .S rules, raw-boundary.tsv
./mb abi [--check]                # import verbatim FreeBSD ABI headers & generate C23 files
./mb dump <file>                  # decode a ModernBSD structured crash dump (charter D8)
./mb probe                        # run C23 positive & negative compiler probes (3 ISAs)
./mb build [isa...]               # build the kernel for amd64, arm64, riscv64
./mb boot [isa...]                # build and boot ModernBSD in QEMU via stock loader.efi
./mb oracle [script] [isa...]     # run script on stock FreeBSD GENERIC oracle in QEMU
./mb compare [script] [isa...]    # run script on ModernBSD vs stock FreeBSD oracle and diff transcripts
./mb interactive [isa...]         # run automated interactive typed /rescue/sh TTY session on ModernBSD
./mb disktest [isa...]            # run libFuzzer, forced unbind, UFS2/msdosfs fsck_ffs round-trip & power-cut tests
./mb multiuser [isa...]           # boot stock FreeBSD image to login:, run tools & M4/pipe tests vs oracle, verify fsck_ffs
./mb nettest [isa...]             # run fuzz_net (50k), dhclient/pkg/fetch/ping/ping6/tcpdump/tests vs oracle, forced unbind & impaired dual-VM TCP
./mb metaltest [isa...]           # run fuzz_m6 (50k), NVMe + e1000e + xHCI ukbd0/da0 + SDHCI + VT-d/AMD-Vi/SMMUv3 + ACPI AML + forced unbind
./mb powertest [isa...]           # run fuzz_m7 (50k), power islands, break-even, rollback, thermal budget, emergency trip & stock powerd(8)
./mb heterotest [isa...]          # run fuzz_m8 (50k), VPU->Mali->Display zero-copy dma-buf+sync_file, thermal QoS & mid-stream unbind
./mb avtest [isa...]              # run fuzz_h (50k), /dev/input (virtio+USB HID) & /dev/dsp+mixer (virtio+HDA+USB audio) + unbind
./mb modtest [isa...]             # run fuzz_k (50k), native C23 .ko ELF64 linker, loader.efi preload, driver+FS load/unload under load
./mb bench [--enforce] [isa...]   # run interleaved ModernBSD vs stock FreeBSD GENERIC benchmarks -> docs/benchmarks/m7-d12.md
./mb metalimg [isa...]            # build flashable UEFI GPT images (build/<isa>/metal/modernbsd-<isa>-metal.img)
./mb measure [--local] [isa...]   # trace stock FreeBSD contract with DTrace in QEMU
./mb test                         # run checks, abi --check, probes, host ASan/UBSan & negative checks
./mb help                         # list all commands
```

## Sources

| Source | Use |
|---|---|
| `../freebsd-src` (`main`, `4ae5cb639ea4`, 16.0-CURRENT) | The contract, ABI headers, algorithms, and BSD-licensed code to port. Never written to |
| `../KaneBSD` | The architectural blueprint this project re-implements in standard C23 |
| `../freebsd-bugs` | Faults found in FreeBSD along the way |
| `../AbyssBSD-v2` | Permissive reference for the native DRM core and native GPU/display drivers |
| `../chinese-wall/specs` | Clean-room hardware facts for target boards where no permissive source exists |

## Licence

BSD-2-Clause for the project and its new code ([LICENSE](LICENSE)). Files derived from other work keep their authors' copyright lines and licence.
