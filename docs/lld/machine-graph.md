# LLD: `machine-graph`

*Accepted (2026-12-27). M1. High-level design: [03 Machine graph](../design/03-machine-graph.md).*

**Purpose.** Parse ACPI fixed tables or a Flattened Devicetree (FDT) into one flat, cycle-checked, immutable graph of blocks and edges before hardware controllers or drivers start. Layer 2 (`machine/`) has a **zero** raw-boundary ceiling and compiles identically on the host for unit tests and fuzzing.

## Firmware memory reader

Because L2 sits below L3 memory, callers pass a checked byte-reader interface:

```c
typedef struct {
    void *MB_NULLABLE ctx;
    bool (*MB_NONNULL read_bytes)(void *MB_NULLABLE ctx, mb_paddr_t pa, size_t len,
                                  mb_span_t *MB_NONNULL out);
} mb_fw_reader_t;
```

In the kernel, `read_bytes` maps through the direct map (with bounds checks against RAM runs). On the host, it slices in-memory test images and fuzzer inputs.

## Flat table representation (`machine/include/machine/graph.h`)

All tables are caller/arena-backed flat arrays indexed by 16-bit IDs (caps: 4,096 blocks, 16,384 edges, 8,192 register ranges):

- `mb_block_t`: `id`, `kind` (tagged union: `CPU`, `INTC`, `TIMER`, `UART`, `CLOCK`, `PCI_HOST`, `PEER`, `BUS`, `UNKNOWN`), `first_range`, `range_count`, `first_edge`, `edge_count`, `disabled`, `name`.
- `mb_edge_t`: `kind` (`BUS`, `INTERRUPT`, `MSI`, `STARTED_BY`), `to_block`, `index`, `irq_spec` (`number`, `trigger`).
- `mb_reg_range_t`: `is_io_port`, `base`, `size`.
- `mb_cpu_desc_t`: `hw_id` (APIC ID / MPIDR / hart ID), `can_start`, `firmware_id`, `is_boot_cpu`.

## Parsers

### Devicetree (`machine/src/fdt.c`)
- Validates FDT magic (`0xd00dfeed`), version (`>= 16`, `last_comp_version <= 17`), total size (`<= 2 MiB`), bounds of struct/strings/memrsv blocks, and max depth (`<= 32`).
- Exposes allocation-free `mb_fdt_reserved_memory(mb_span_t dtb, callback)` for `kernel-memory` Step 1 (before direct map exists): yields memreserve block + `/reserved-memory` nodes with `no-map` flag.
- Parses `/cpus`, `compatible`, `status`, `reg` + parent `ranges` translation (with checked arithmetic), `interrupt-parent` / `interrupts` / `interrupts-extended`, `timebase-frequency`, and `/chosen/stdout-path` (resolving `/aliases`). Synthesizes `SBI` peer and `SBI` timer nodes on RV64.

### ACPI (`machine/src/acpi.c`)
- Locates RSDP (revision ≥ 2 required for XSDT; checksum validated) via `acpi.rsdp` or EFI system table.
- Validates checksums and lengths (`<= 1 MiB`) of `XSDT` and each child table:
  - `MADT`: CPUs (Local APIC / x2APIC / GICC), I/O APICs + ISO overrides, 8259 dual-PIC flag, GICv3 distributor/redistributors/ITS.
  - `FADT`: PSCI `smc`/`hvc` flag on ARM64; PM timer port on amd64.
  - `GTDT`: ARM generic timer IRQ lines (EL1/EL2 physical & virtual).
  - `HPET`, `MCFG`, `SPCR` (UART base/type).
- Console UART priority: `hw.uart.console` tunable → `SPCR` → `0x3f8` on amd64.

## Corrections, resolution & start order (`machine/src/resolve.c`)

1. **Corrections:** declarative table keyed by machine identity (FDT root `compatible` or ACPI OEM ID) edits the parsed description before resolution. Board names never appear outside `corrections.c`.
2. **Resolve:** turns phandles / ACPI GSI numbers into direct `mb_block_id_t` edges, detects dangling references and dependency cycles (marking broken blocks `MB_START_WRONG`, excluding self-edges on interrupt controllers and disabled blocks), logs overlapping MMIO ranges, deduplicates CPUs, and computes a deterministic topological `start_order[]`.
3. **Platform bridge (`core/exec/platform.c`):** walks `start_order[]` to bring up L1's interrupt controller, counter, timer, and serial console in exact dependency order.

## Verification

- Host unit tests (`tests/test_machine.c`) under ASan/UBSan test synthetic ACPI (`RSDP`+`XSDT`+`MADT`+`FADT`+`GTDT`+`SPCR`+`HPET`) and FDT blobs (matching QEMU `q35`, ARM64 `virt`, RV64 `virt`), cycle detection, dangling references, overlapping ranges, board corrections, and malformed/truncated inputs.
- Kernel boot self-test verifies the live machine graph built from QEMU's real firmware tables on all 3 ISAs finds all 4 CPUs, the interrupt controller, timer, and console.
