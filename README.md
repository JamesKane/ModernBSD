# ModernBSD

A FreeBSD-compatible kernel in standard modern C23, BSD-2-Clause, for 64-bit UEFI machines. FreeBSD's userland gets what a stock FreeBSD kernel gives it. The inside is redesigned around a new architecture: explicit state types, compiler-enforced locking and execution contexts, power-gated hardware access, unified device lifetimes, and first-class heterogeneous compute — written cleanly in ISO C23 without experimental language runtimes.

**Status: M6 (First metal) complete (2026-12-28).** Across `amd64`, `arm64`, and `riscv64` in QEMU on 4 CPUs with real PCIe hardware emulation, unmodified stock FreeBSD 16.0-CURRENT disk images (swapping only `/boot/kernel/kernel`) boot from PCIe NVMe (`nda0`) through real hardware IOMMUs (**Intel VT-d**, **AMD-Vi**, and **ARM SMMUv3** 4-level I/O page tables), evaluate live UEFI ACPI DSDT/SSDT bytecode via the native C23 AML interpreter (`lib/aml`, Charter D7), run the CPU-class & thermal-aware scheduler (`lib/sched`), configure Intel `e1000e` (`em0`) via stock `dhclient` + IPv6 SLAAC + `pkg(7)`, accept live USB 3.0 HID keyboard input (`xhci0` + `ukbd0`), read/write USB BOT/SCSI (`da0`) and SDHCI (`mmcsd0`) media, and cleanly survive forced `nvme1`/`xhci0` unbind (`ledger_rem=0`) — all with zero raw-boundary lines in `lib/`, `machine/`, `drivers/`, `services/`, and `contract/syscall/`. Zero-raw L4 drivers also cover Intel `igb`/`igc`, Realtek `rge` (`RTL8125`/`8126`), DW-I²C, GPIO, UARTs, and a minimal SCMI v2.0 mailbox peer. `./mb metaltest` passes 50,000 `libFuzzer` runs on `fuzz_m6` and full hardware verification across all 3 ISAs; `./mb bench` records interleaved ModernBSD vs. stock FreeBSD GENERIC baselines in [`docs/benchmarks/m6-baseline.md`](docs/benchmarks/m6-baseline.md) (Charter D12); `./mb metalimg` builds flashable UEFI GPT images for physical boards ([`docs/bringup/m6-first-metal.md`](docs/bringup/m6-first-metal.md)); and the C23 stateless model checker (`check/`) verifies 21 kernel concurrency models (24/24 planted bugs caught). Next is **M7 (Power proof)**.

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
./mb bench [isa...]               # run interleaved ModernBSD vs stock FreeBSD GENERIC benchmarks -> docs/benchmarks/m6-baseline.md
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
