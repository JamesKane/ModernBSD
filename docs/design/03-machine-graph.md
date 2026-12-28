# 03 Machine graph

**Purpose.** Describe the entire machine as one typed, cycle-checked graph built once from firmware descriptions before any driver starts. No layer outside L2 ever reads ACPI or devicetree.

## What it replaces

FreeBSD's `newbus` discovers dependencies dynamically via recursive probe/attach and hand-tuned `BUS_PASS_*` numbers. On modern SoCs a single block has a bus parent, interrupt controller, power island, multiple clocks, resets, an IOMMU stream ID, and a thermal group — and drivers duplicate `acpi_*` and `ofw_bus_*` attachment glue.

Here all dependencies are explicit typed edges resolved into flat tables before drivers start.

## The graph

The graph lives in compact, arena-allocated flat arrays indexed by small strongly typed IDs (`mb_block_id_t`, `mb_island_id_t`, `mb_edge_idx_t`), making it trivially inspectable, serializable, and host-testable in `lib/`:

```c
/* [lib] sketch */
enum mb_edge_tag : uint8_t {
    MB_EDGE_BUS = 0,
    MB_EDGE_INTERRUPT,
    MB_EDGE_ISLAND,
    MB_EDGE_PERFORMANCE,
    MB_EDGE_THERMAL,
    MB_EDGE_IOMMU,
    MB_EDGE_MEMORY_VIEW,
    MB_EDGE_LINK,           /* PHY, panel, codec, companion */
};

typedef struct {
    enum mb_edge_tag tag;
    union {
        struct { mb_block_id_t parent; mb_bus_addr_t addr; } bus;
        struct { mb_block_id_t intc; mb_irq_spec_t spec; } interrupt;
        struct { mb_island_id_t island; } island;
        struct { mb_perf_id_t domain; } performance;
        struct { mb_thermal_id_t group; } thermal;
        struct { mb_block_id_t unit; uint32_t stream_id; } iommu;
        struct { mb_memview_id_t view; } memory_view;
        struct { mb_block_id_t target; enum mb_link_role role; } link;
    };
} mb_edge_t;

typedef struct {
    mb_block_id_t id;
    mb_block_kind_t kind;          /* .nvme, .uart(ns16550), .gpu(mali_csf), ... */
    mb_range_slice_t reg_ranges;   /* slice into flat register range table */
    mb_edge_slice_t edges;         /* slice into flat edge table */
    mb_quirk_flags_t quirks;
} mb_block_t;
```

| Node kind | Role |
|---|---|
| Block | Register-bearing hardware block or enumerated bus function |
| Island | Powerable unit: firmware domain, rails, clocks, resets ([04](04-power.md)) |
| Performance domain | Blocks sharing operating points (frequency/voltage) |
| Thermal group | Heat producers, sensors, and cooling actuators sharing one heat budget |
| Engine | Compute block: CPU cluster, GPU, NPU, VPU, DSP ([05](05-execution.md)) |
| Peer | Firmware communication channel: SCMI, PSCI, SBI, EC, ACPI methods |

## Construction pipeline

```text
 ACPI tables + AML ──┐
                     ├─► parse ─► raw description ─► corrections ─► resolve ─► frozen graph
 devicetree blob ────┘                                  ▲              │
                                              table keyed by       reject cycles,
                                              machine identity     dangling edges
```

1. **Parse:** Pure C23 `lib/` parsers turn ACPI fixed tables + namespace or FDT blobs (`mb_span_t`) into an intermediate description with zero raw-boundary escapes. Fuzzed continuously on the host under ASan/UBSan ([14](14-verification.md)).
2. **Correct:** A declarative table of corrections keyed by SMBIOS strings, ACPI OEM IDs, or FDT root `compatible` edits the description. Board names appear **only** here.
3. **Resolve:** References become verified edges. Dangling references and dependency cycles are diagnosed together and prevent affected blocks from starting. Overlapping MMIO ranges are logged (real hardware has them).
4. **Freeze:** Static boot tables become read-only. Dynamic buses (PCIe, USB, USB4) attach child blocks under their bridge's lease ([07](07-lifetimes.md)) using the same resolution checks without mutating static boot tables.

### ACPI and AML

Charter D7 proposes a native C23 ACPI table parser and AML bytecode interpreter in L2:

- Compiles on the host to run differentially against ACPICA on captured board tables.
- Hardware side effects (MMIO, I/O ports, PCI config, EC, SMBus) go strictly through a narrow typed `mb_aml_ops_t` operations table supplied by L2.
- Runtime power methods (`_PS0`, `_ON`, `_DSM`) are exposed via a firmware **peer**, identical to SCMI or RPMh.

### Corrections

Firmware bugs are treated as expected input, never scattered across driver `if (board == ...)` hacks:

```c
/* [lib] sketch */
enum mb_correction_tag : uint8_t {
    MB_CORR_SET_COHERENCE = 0,
    MB_CORR_ADD_EDGE,
    MB_CORR_REMOVE_BLOCK,
    MB_CORR_REPLACE_IRQ,
    MB_CORR_SET_QUIRK,
};
```

Every correction entry records the board, the defect, and the board-notebook entry proving it.

## Starting drivers

Each driver registers a static match table (`mb_driver_match_t`) and ops table. The graph orchestrator starts a driver as soon as every provider edge of its block is ready:

- Independent subgraphs start concurrently.
- A failed provider marks dependent blocks `BLOCKED_BY(provider)` by name — nothing hangs on probe timeouts.
- No `BUS_PASS_*` tuning and no deferred-probe polling loops.

## What userland sees

`devinfo(8)`, `dev.*` and `hw.bus.*` `sysctl` trees, canonical FreeBSD names (`nvme0`, `pci0`), and `devd` events are projected in L6 from the graph's `MB_EDGE_BUS` edges ([13](13-contract.md)). Deterministic unit-number assignment ensures `nvme0` matches stock FreeBSD regardless of concurrent attach order. User-specified `hint.<dev>.<unit>.disabled` tunables translate into graph corrections.
