# ModernBSD

A FreeBSD-compatible kernel in standard modern C23, BSD-2-Clause, for 64-bit UEFI machines. FreeBSD's userland gets what a stock FreeBSD kernel gives it. The inside is redesigned around KaneBSD's architecture: explicit state types, compiler-enforced locking and execution contexts, power-gated hardware access, unified device lifetimes, and first-class heterogeneous compute — written cleanly in ISO C23 without experimental language runtimes.

**Status: M3 (Disks and files) complete (2026-12-27).** Across `amd64`, `arm64`, and `riscv64` in QEMU on 4 CPUs, FreeBSD's unmodified `loader.efi` boots ModernBSD directly from a GPT + UFS2 root filesystem (`vfs.root.mountfrom="ufs:..."`) over zero-raw PCIe ECAM + Virtio 1.0 modern PCI (`virtio-blk` with MSI-X + INTx fallback and `FLUSH` barriers, `virtio-rng`), managed by L3 leases (`mb_gate_t`, ledger, 10-step ending), L3 DMA (`mb_dma_map_t`, bounce buffers, quarantine), GEOM (`DISK`/`PART`/`LABEL`/`MD`, `kern.geom.confxml`), L3 unified page cache & epoch-reclaimed name cache, FreeBSD 16 UFS2 (CRC32C check-hashes, exact fragment accounting, ordered crash-consistent writes, SU+J inspection), and `msdosfs`. `./mb compare` (`shell.sh`, `diff_calls.sh`) and `./mb interactive` pass on all 3 ISAs; `./mb disktest` verifies 50,000 `libFuzzer` parser runs, 4-CPU forced disk unbind emptying the lease ledger, bidirectional UFS2 + SU+J + `msdosfs` round-trips passing stock `fsck_ffs -f -n`, and random QEMU power-cut survival on all 3 ISAs. The C23 stateless model checker (`check/`) verifies 12 kernel concurrency models (15/15 planted bugs caught), while `lib/`, `machine/`, `drivers/`, `services/`, and `contract/syscall/` contain zero raw-boundary lines. Next is **M4 (Multi-user)**.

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
