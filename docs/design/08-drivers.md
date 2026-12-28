# 08 Drivers

**Purpose.** Define the L4 driver model, compile-time safe register blocks, bus enumeration, and how FreeBSD's driver knowledge is ported cleanly into zero-raw C23.

## What it replaces

FreeBSD's `newbus` drivers call `bus_alloc_resource`, `bus_space`, `bus_dma`, `clk_*`, `regulator_*`, `ofw_*`, and `acpi_*` directly, with unrestricted pointer access to the entire kernel. ModernBSD restricts every driver to the resources declared on its machine-graph block and granted through its lease.

## The shape of a driver

```c
/* [kernel] sketch */
static const mb_match_t nvme_matches[] = {
    MB_MATCH_PCI_CLASS(0x01, 0x08, 0x02),
};

static mb_errno_t nvme_make(mb_lease_t *_Nonnull lease,
                            const mb_driver_inputs_t *_Nonnull inputs,
                            mb_sleepable_t *_Nonnull ctx,
                            void *_Nullable *_Nonnull out_state)
    MB_REQUIRES(ctx);

static mb_errno_t nvme_start(mb_live_drv_t *_Nonnull live,
                             mb_sleepable_t *_Nonnull ctx)
    MB_REQUIRES(ctx);

static void nvme_stop(mb_live_drv_t *_Nonnull live,
                      enum mb_end_cause cause,
                      mb_sleepable_t *_Nonnull ctx)
    MB_REQUIRES(ctx);

const mb_driver_ops_t mb_drv_nvme = {
    .name = "nvme",
    .matches = MB_SPAN_OF(nvme_matches),
    .make = nvme_make,
    .start = nvme_start,
    .stop = nvme_stop,
};
```

| A driver may | A driver may not |
|---|---|
| Use registers, IRQs, timers, and DMA views granted by its lease | Name raw physical addresses, I/O ports, or IRQ numbers |
| Touch registers through a live powered handle (`mb_live_regs_t`) | Use `volatile`, inline assembly, or raw MMIO pointers |
| Implement an L5 service ops table (disk, netif, engine, cdev, sensor) | Call upward into L5 internals or read L2 ACPI/FDT headers |
| Read typed properties and quirk flags from `inputs` | Branch on board names |
| Live in L4 with **zero** entries in `raw-boundary.tsv` | Contain raw-boundary escapes |

## Typed register blocks

Hardware register layouts are declared as typed `constexpr` descriptors, checked once against the lease's granted BAR/MMIO range at `mb_lease_grant_regs` time:

```c
/* [kernel] sketch */
constexpr mb_reg_ro64_t NVME_REG_CAP    = { .offset = 0x00 };
constexpr mb_reg_rw32_t NVME_REG_CC     = { .offset = 0x14 };
constexpr mb_reg_ro32_t NVME_REG_CSTS   = { .offset = 0x1c };

static inline mb_reg_wo32_t nvme_reg_doorbell(uint32_t q, uint32_t stride) {
    return (mb_reg_wo32_t){ .offset = 0x1000U + q * stride };
}
```

- **Read/write direction is type-checked:** `mb_reg_write32` accepts `mb_reg_rw32_t` or `mb_reg_wo32_t`, never `mb_reg_ro32_t` (enforced by C23 `_Generic` wrappers in `foundation/`).
- **Power is capability-checked:** every `mb_reg_read*` / `mb_reg_write*` requires `mb_live_regs_t *_Nonnull live MB_REQUIRES(live)`.
- **Zero `volatile` in L4:** the single `volatile` primitive sits in `foundation/include/mb/mmio.h`.

## Buses

| Bus | Enumeration | Notes |
|---|---|---|
| PCI / PCIe | Bus driver at runtime | Bridges, MSI/MSI-X, hot-plug; `pciconf(8)` and `/dev/pci` are contract |
| USB | xHCI host driver | Hubs, HID, mass storage; `usbconfig` / `libusb` interface is contract |
| Platform blocks | Static machine graph | Parsed from ACPI or FDT in L2 |
| I²C, SPI, GPIO, MDIO, SDIO | Graph or bus driver | Uniform typed transfer value (`mb_bus_xfer_t`) |
| virtio | PCI or MMIO platform | First drivers written (QEMU across all three ISAs) |
| USB4 | Connection manager | Dynamic PCIe and DisplayPort tunnels |

Enumerated child blocks attach under the bus driver's lease ledger and follow the exact same driver lifecycle and ten-step ending.

## Service interfaces and protocol libraries

Drivers expose hardware to L5 via service ops tables (`mb_disk_ops_t`, `mb_netif_ops_t`, `mb_engine_ops_t`, `mb_cdev_ops_t`, `mb_actuator_ops_t`). Reusable protocol libraries (SCSI/ATA command sets, MII/PHY management, SD/eMMC protocol, EDID, DisplayPort link training) live as pure C23 `lib/` modules tested on the host, without carrying `newbus` attach/lifetime baggage.

## Porting FreeBSD drivers

FreeBSD's BSD-licensed drivers remain the primary source for hardware sequences and errata:

- Register offsets and bitmasks → `constexpr` typed register descriptors and flag wrappers.
- Reset sequences, delays, hardware workarounds → preserved faithfully with original author notices and `IMPORTS.tsv` provenance.
- `bus_alloc_resource`, `clk_*`, `regulator_*`, `BUS_PASS_*` → deleted (handled by L2 graph & L3 power/lease).
- `detach` teardown soup → reduced to `stop`.
- `dev.<name>.<unit>.*` sysctls → declarative property tables rendered by L6.

## Testing drivers

1. **Host register-world tests:** driver state machines run against a mocked register ops table on the host under ASan/UBSan.
2. **QEMU differential tests:** disks/packets exchanged with stock FreeBSD.
3. **Teardown under load:** forced unbind must complete with an empty lease ledger.
4. **Fault injection:** allocation failure at every step of `make`/`start` and silent-hardware timeout tests.
