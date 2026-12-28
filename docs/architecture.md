# Architecture

*Draft of 2026-12-27.*

## The cake

```text
                    unmodified FreeBSD userland
 ═══════════════════════════════════════════════════════════════════════
 L6  CONTRACT     syscalls · sysctl · devfs & ioctl · kqueue ·
                  shared page · routing messages · kld calls         [13]
 ───────────────────────────────────────────────────────────────────────
 L5  SERVICES     process &      files &      network      graphics,
                  security       storage                   compute, media
                  [10]           [11]         [12]         [09]
 ───────────────────────────────────────────────────────────────────────
 L4  DRIVERS      bus · storage · net · GPU · NPU · display · codec
                  firmware peers      (zero raw-boundary code)   [08,09]
                  ┄ ckpi: foreign C modules from source (none yet) ┄ [15]
 ───────────────────────────────────────────────────────────────────────
 L3  CORE         POWER            EXECUTION           MEMORY
                  islands          CPU classes         frames
                  performance      engine queues       address spaces
                  thermal budget   contexts            DMA and coherence
                  [04]             [05]                [06]
                  ┄ leases: who may reach a device, and how it ends ┄ [07]
 ───────────────────────────────────────────────────────────────────────
 L2  MACHINE      one typed graph of blocks, islands, buses, IRQs    [03]
                  built from ACPI | devicetree, plus corrections
 ───────────────────────────────────────────────────────────────────────
 L1  ARCH         x86-64      |      ARM64      |      RV64          [02]
 ═══════════════════════════════════════════════════════════════════════
 L0  FIRMWARE     UEFI · loader.efi · ACPI/AML · PSCI/TF-A · SBI · SCMI
     & SILICON    CPU clusters · GPU · NPU · DSP · VPU · display · DMA

 FOUNDATION (used by every layer): C23 primitives, sync, spans, arena [01]
 VERIFICATION (tests every layer): stock FreeBSD as the oracle        [14]
```

Numbers in brackets are the [high-level design documents](../README.md).

## Components

```mermaid
flowchart TB
  user["FreeBSD userland"]
  subgraph L6["L6 Contract"]
    sys["Syscall decode"]
    proj["sysctl and devfs projections"]
  end
  subgraph L5["L5 Services"]
    proc["Process and security"]
    vfs["Files and storage"]
    net["Network"]
    accel["Graphics, compute, media"]
  end
  subgraph L4["L4 Drivers"]
    drv["Device drivers"]
    peer["Firmware peers"]
    ckpi["ckpi and foreign modules"]
  end
  subgraph L3["L3 Core"]
    pow["Power"]
    exec["Execution"]
    mem["Memory"]
  end
  subgraph L2["L2 Machine"]
    graph1["Machine graph"]
  end
  subgraph L1["L1 Arch"]
    arch["x86-64, ARM64, RV64"]
  end
  fw["Firmware and silicon"]

  user --> sys
  user --> proj
  sys --> proc & vfs & net & accel
  proj -. "reads state" .-> pow & exec & mem & graph1
  proc --> exec & mem
  vfs --> mem & drv
  net --> drv
  accel --> exec & mem & drv
  drv --> pow & exec & mem
  drv --> peer
  vfs -. "registered ops tables" .-> ckpi
  ckpi --> exec & mem
  pow -- "actuator ops table" --> peer
  exec <-- "energy and capacity" --> pow
  pow & exec & mem --> graph1
  graph1 --> arch
  arch --> fw
  peer --> fw
```

## Rules between layers

1. **Calls go down.** A layer may call anything below it. An upward call happens only through an operations table (`const struct *_ops`) defined by the lower layer. Power, for example, defines `struct mb_actuator_ops`, and the SCMI peer in L4 implements and registers it.
2. **The build enforces it.** Each box is one CMake module declared with `mb_c_module` (`cmake/ModernModule.cmake`). A module's include path contains ONLY the public `include/` directories of its declared lower-layer dependencies. Including a header from an upper layer or an undeclared sibling fails to compile, and `./mb check` verifies that no relative `../` include escapes module boundaries.
3. **Raw operations live in L1, `foundation`, named files of L3, and L6's ABI edge.** In C23, the raw boundary consists of inline assembly, `volatile` MMIO casts, raw integer-to-pointer casts (`uintptr_t` ↔ `void *`), unguarded `void *` reinterpretation, and compiler-internal builtins. L2, L4, L5, and non-ABI L6 have a raw-boundary ceiling of **zero**, tracked line-for-line in `raw-boundary.tsv` and checked on every build. The only L4 exception is `ckpi`, which is not built unless a foreign C module is explicitly accepted ([15](design/15-modules.md)).
4. **Assembly lives only in L1 (`arch/<isa>/*.S`).** Every `.S` file states in its header comment why C23 cannot express it (entry points, trap vectors, context switch, fault-fixup user copy).
5. **Only L6 knows FreeBSD's formats.** Core and service structures never carry fields that exist only for `sysctl` or `ioctl`. L6 renders `kinfo_proc`, `xvnode`, `dev.*`, and routing messages from real internal state.
6. **Only L2 knows firmware's description language.** No driver or service includes an ACPI or devicetree header.
7. **Board names appear only in L2.** Drivers see capabilities, register blocks, edges, and typed quirk flags.

## Five ideas that shape everything

**Everything that computes is an engine.** A CPU cluster, a Mali GPU, and a Zhouyi NPU have different queues but share four graph edges: a power island, a performance domain, a memory view, and a thermal group. One vocabulary lets one policy divide a heat budget across all of them. ([05](design/05-execution.md))

**Power is a precondition, not a callback.** FreeBSD has separate frameworks for clocks, regulators, and resets, and drivers invoke them by hand. Nothing stops a driver from touching an unpowered register. Here, register block accessors require a `mb_live_regs_t` capability handle obtained from `mb_island_with_power` / `mb_island_hold`, verified by Clang `-Wthread-safety` capability analysis so touching registers without power fails to compile. ([04](design/04-power.md))

**Every ending is designed.** A driver instance holds one lease, and every resource reaching the device (registers, IRQs, timers, work items, DMA mappings, `/dev` nodes) is recorded in its ledger. Detach, unplug, a hung device, and descriptor revocation all execute one ten-step ending sequence, written once. ([07](design/07-lifetimes.md))

**The machine is a graph, resolved before drivers start.** FreeBSD attaches a device tree in hand-tuned passes (`BUS_PASS_*`). Here ACPI or devicetree is parsed into flat tables, corrected by board data, cycle-checked, and frozen before drivers run. Drivers start concurrently as their input edges become ready. ([03](design/03-machine-graph.md))

**FreeBSD compatibility is a projection.** `devinfo` shows a single-parent tree (`nvme0`), and `sysctl` exposes thousands of fields. Internally there is no such tree and no display-only state; L6 projects FreeBSD's ABI cleanly from real state. ([13](design/13-contract.md))

## Walk-throughs

### A program reads a file from an NVMe disk

1. L6 decodes `read(2)`: validates Capsicum rights on the file descriptor, wraps the user buffer into a checked `mb_user_span_t`, or returns the exact FreeBSD `errno_t`.
2. L5 resolves the vnode and checks the page cache. On a miss, the filesystem maps file offsets to disk blocks and allocates a `mb_bio_t` request.
3. The request traverses the storage graph (partition → disk) to the NVMe driver in L4.
4. The driver acquires power on its controller's island (`mb_island_hold` or `MB_WITH_POWER`), receiving a live `mb_live_regs_t` capability token. Only through that token can it touch registers.
5. L3 memory maps the request pages into the controller's device view (through the IOMMU if present), yielding a `mb_dma_map_t` with typed direction. The driver writes the submission queue entry and rings the doorbell.
6. The interrupt handler (running with `mb_irq_ctx_t` and a borrowed live handle) completes the request. Pages become valid, the thread wakes, and L6 copies out through the single checked `arch_copyout` routine.
7. After the queue is idle past the break-even delay, the last power hold drops and the island powers down.

### The SoC gets hot

1. A thermal sensor crosses its passive trip point.
2. L3 Power recomputes the thermal group's wattage budget and divides it across CPU clusters, GPU, and NPU by active demand and policy weight.
3. Each performance domain receives a new ceiling; CPU placement immediately observes reduced cluster capacity.
4. On a critical trip, the thermal path initiates emergency shutdown directly without waiting on drivers.

### Booting

UEFI starts `loader.efi` → loader reads `/boot/loader.conf`, loads `/boot/kernel/kernel` and preloaded modules, exits boot services, and jumps to L1 with FreeBSD's metadata pointer → L1 sets up stacks, per-CPU state, and early console → `boot_info_parse` validates metadata once → L3 brings up early frames, page tables, and direct map → L2 parses ACPI/DT into the machine graph and applies corrections → L1/L3 start interrupt controllers, timers, scheduler, and power (inheriting firmware-enabled islands) → secondary CPUs boot → L4 drivers start concurrently as graph inputs appear → L5 mounts root → L6 starts `init` as PID 1.

## Source layout

```text
ModernBSD/
├── foundation/   L0: C23 discipline macros, strong types, spans, sync, intrusive lists, log
├── arch/         L1: amd64, arm64, riscv64 assembly and ISA-specific C23 behind arch/ headers
├── machine/      L2: machine graph, ACPI tables/AML, devicetree, board corrections
├── core/         L3: power, exec, mem, lease
├── drivers/      L4: bus, block, net, gpu, npu, media, display, peer, ...
├── services/     L5: process, security, vfs, fs-*, geom, net, accel
├── contract/     L6: abi (verbatim FreeBSD headers + static_asserts), syscall, sysctl, devfs, kld
├── ckpi/         L4: foreign C module adapter (empty until a foreign module is accepted)
├── lib/          shared pure C23 libraries compiled for both kernel and host tests/fuzzers
├── image/        links one kernel ELF per ISA (amd64, arm64, riscv64) plus loadable modules
├── configs/      reference kernel configuration: GENERIC minus published omissions
├── tests/        compiler probes, host unit tests (ASan/UBSan), fuzzers, oracle & call tests
├── check/        C23 stateless model checker for concurrent kernel state machines
├── tools/        ./mb front-door CLI, ABI/syscall generators, oracle harness
├── cmake/        Clang 23 + LLD cross-toolchain, module rules, and build checks
└── docs/         charter, architecture, roadmap, HLDs, LLDs, measured contract lists
```
