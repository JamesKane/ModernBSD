# 02 Ports and boot

**Purpose.** Hold everything that depends on the ISA or on how the machine starts behind one clean L1 interface (`arch/include/arch/*.h`), so no layer above L1 contains `#ifdef __x86_64__`, `#ifdef __aarch64__`, or `#ifdef __riscv`.

## What it replaces

FreeBSD has a directory per port (`sys/amd64`, `sys/arm64`, `sys/riscv`, plus `sys/x86`), each duplicating `locore`, `machdep`, `pmap`, trap glue, and boot bookkeeping. Here L1 holds only true ISA specifics. Page-table *policy* lives in [06](06-memory.md), interrupt *routing* in [03](03-machine-graph.md), and CPU *placement* in [05](05-execution.md).

## What L1 provides

| Interface (`arch/include/arch/`) | Contents |
|---|---|
| `boot.h` | Receive control from `loader.efi`, establish early stack and per-CPU pointer, jump to `kernel_main` |
| `trap.h` | Exception/interrupt vectors, saved `mb_trapframe_t`, decode of hardware faults into one ISA-neutral `mb_fault_t` tagged union |
| `syscall.h` | Fast syscall entry into L6, return to userland, signal trampoline setup |
| `context.h` | Thread context switch; runtime-sized FPU/vector save and restore |
| `cpu.h` | Secondary CPU startup/shutdown, idle instructions, per-CPU accessor (`arch_percpu()`) |
| `mmu.h` | Per-ISA page-table geometry (levels, PTE encoding, leaf sizes, TLB invalidation); the walker policy in L3 calls this interface |
| `uaccess.h` | `arch_copyin`, `arch_copyout`, atomic user fetch/store with exception fixup table |
| `intc.h` | Interrupt controller hardware drivers: x2APIC/MSI, GICv3/ITS, PLIC/AIA/SBI |
| `timer.h` | Hardware timer and monotonic counter per ISA |
| `firmware.h` | UEFI runtime services, PSCI, SBI calls |
| `features.h` | Per-CPU feature set parsed once at boot into a typed bitmask |

### What is assembly vs C23

| Code | Form |
|---|---|
| Entry, trap vectors, secondary CPU trampoline, context switch, user-copy fixup routines | `arch/<isa>/*.S` — must be exact symbols/instruction sequences. Every `.S` file opens with a header comment explaining why it cannot be C23 |
| System register reads/writes, barriers, interrupt masking, `cpuid`, cache maintenance | `static inline` C23 functions with `__asm__` in `arch/<isa>/include/arch_isa.h` (counted in `raw-boundary.tsv`) |
| Trap frames, per-CPU layouts shared with assembly | C23 headers with `static_assert` checking every assembly-visible `offsetof` |
| Everything else (fault decode, feature parsing, controller logic, PTE helpers) | Standard C23 in `arch/<isa>/*.c` |

## Boot

### The handoff

The kernel is an ELF64 image at `/boot/kernel/kernel`, booted by FreeBSD's unmodified `loader.efi` (charter D2). The loader reads `/boot/loader.conf`, loads the kernel and preloaded modules, exits UEFI boot services, and jumps to L1 passing FreeBSD's boot metadata list. We parse:

| Record | Gives |
|---|---|
| Kernel and preloaded modules | Addresses, names, types, ELF headers, symbol tables |
| Environment | `loader.conf` tunables (`name=value`) |
| Boot flags (`howto`) | Single-user, verbose, askroot, etc. |
| EFI memory map | Usable RAM and firmware-reserved ranges |
| EFI framebuffer | Early console pixels |
| Devicetree blob | FDT on devicetree boards |
| Firmware handle | EFI system table → ACPI RSDP |
| Kernel end | Start of free physical memory |

All metadata records are validated and parsed once at the edge into one typed `mb_boot_info_t`. Nothing after stage 2 reads raw loader metadata. Record layouts come verbatim from FreeBSD's imported headers ([13](13-contract.md)).

### What `loader.efi` accepts

Verified against the reference revision's `loader.efi` under EDK2 in QEMU on all three ISAs:

| Requirement | Notes |
|---|---|
| ELF64 for the target ISA, program headers within first 4 KiB | Standard `kernel.ld` placement |
| `ET_EXEC` (fixed link address) | `ET_DYN` is treated as a module and refused before a kernel |
| Non-empty `PT_DYNAMIC` segment | Linked against a tiny `empty.so` with `--as-needed` so `ld.lld` emits `PT_DYNAMIC` |
| `--hash-style=sysv` | `loader.efi` looks up symbols (`kernphys`, etc.) through `DT_HASH` |
| Entry address outside page 0 | Linked at `KERNBASE` |
| Separate R, RX, RW `PT_LOAD` segments | Strict W^X from boot |
| `kernphys` exported on amd64 | Lets loader keep the kernel at its chosen 2 MiB-aligned physical address |

| | amd64 | arm64 | riscv64 |
|---|---|---|---|
| Linked at (`KERNBASE`) | `0xffffffff80200000` | `0xffff000000000000` | `0xffffffc000000000` |
| Loaded at | Any 2 MiB boundary | Any 2 MiB boundary | Any 2 MiB boundary |
| Entered at | Linked virtual address | Physical load address | Physical load address |
| Metadata pointer | `4(%rsp)` (32-bit offset from `KERNBASE`) | `x0` (linked address) | `a0` (linked address) |
| Early paging in `start.S` | Loader maps kernel | `start.S` builds bootstrap TTBR1 tables before jumping high | `start.S` builds bootstrap Sv39/Sv48/Sv57 tables before jumping high |

The entry code always masks interrupts and switches immediately to its own statically allocated boot stack.

### Boot stages

Each boot stage takes the previous stage's typed handoff struct and returns the next, enforcing initialization order by data dependency:

1. **L1 entry:** boot stack, per-CPU pointer, early serial/framebuffer console.
2. **Parse `mb_boot_info_t`:** malformed records fail boot loudly with diagnostics.
3. **L3 early memory:** frame allocator over EFI map, kernel page tables (W^X), direct map ([06](06-memory.md)).
4. **L2 machine graph:** parse ACPI fixed tables or FDT, apply board corrections, resolve & freeze ([03](03-machine-graph.md)).
5. **Interrupts and time:** initialize controller and timer named by the graph.
6. **L3 core:** zone allocator, scheduler/threads, power subsystem (inheriting firmware-enabled islands).
7. **Secondary CPUs:** bring up APs via ACPI MADT (x86-64), PSCI (ARM64), or SBI HSM (RV64).
8. **L4 drivers:** start concurrently as graph dependencies become ready.
9. **L5 root mount:** mount root per `vfs.root.mountfrom` or preloaded root archive.
10. **L6 userland:** launch `/sbin/init` (or `init_path`) as PID 1.

### Tunables

Loader environment variables (`hw.*`, `kern.*`, `vfs.*`, `debug.*`) are contract and exposed via `kenv(1)`. Each kernel tunable is declared once with its type, bounds, and optional `sysctl` binding, and parsed during boot.

## The three ports

| | x86-64 | ARM64 | RV64 |
|---|---|---|---|
| Baseline (D10) | Ivy Bridge | ARMv8.2 | RV64GC (RVA22 detected at runtime) |
| Privilege | Ring 0 | EL1, or EL2 with VHE when entered at EL2 | S-mode |
| Description | ACPI | ACPI or devicetree | Devicetree |
| Interrupts | x2APIC, MSI/MSI-X | GICv3, ITS | PLIC or AIA |
| CPU start | ACPI MADT | PSCI | SBI HSM |
| Timer | TSC deadline (HPET fallback) | Architected Generic Timer | SBI timer or Sstc |
| IOMMU | VT-d, AMD-Vi | SMMUv3 | RISC-V IOMMU (optional) |
| Page sizes | 4 KiB, 2 MiB, 1 GiB | 4 KiB, 2 MiB, 1 GiB | 4 KiB, 2 MiB, 1 GiB |

### ISA quirks surfaced cleanly to upper layers

- **Asymmetric harts** (SpacemiT K3): CPU features are per-CPU, never global; L3 scheduler places threads by feature compatibility ([05](05-execution.md)).
- **Non-coherent DMA without IOMMU** (VisionFive 2): coherence is a property of each device's memory view ([06](06-memory.md)).
- **EL2 VHE on ARM64:** staying at EL2 when firmware enters there preserves the path for `bhyve` (D9).
