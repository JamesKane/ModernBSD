# LLD: Zero-Raw USB xHCI Host Stack (`usb`)

*Status: Accepted (2026-12-28). Milestone: M6 (First metal).*

## 1. Purpose and Scope

Implement a zero-raw L4 USB 3.x xHCI host controller driver and class drivers (`drivers/include/drivers/usb.h`, `drivers/src/xhci.c`) operating strictly through L3 leases, `mb_live_regs_t`, and L3 DMA/IOMMU views:

- **xHCI 1.1 Host Controller (`xhci0`)**: PCI class `0x0c/0x03/0x30` (works on QEMU `qemu-xhci`, X870E AMD/ASMedia xHCI, and Orange Pi 6 Plus Sky1 xHCI).
- **Hub Class**: Root hub port discovery + external USB 2.0/3.0 hub port power/reset/enumeration.
- **USB HID Boot Keyboard (`ukbd0`)**: Sets boot protocol + idle, polls interrupt IN endpoint on a lease-owned worker thread, decodes USB HID Usage Page 0x07 keycodes (with Shift/Ctrl modifiers) into ASCII/control bytes, feeds them directly into the active console TTY (`mb_tty_input_char`) AND exposes `/dev/ukbd0`.
- **USB Mass Storage BOT/SCSI (`da0`)**: Bulk-Only Transport (`CBW`/`CSW`) executing `INQUIRY`, `TEST UNIT READY`, `READ CAPACITY(10)`, `READ(10)`, `WRITE(10)`, and `SYNCHRONIZE CACHE(10)`, attaching each LUN as `da0` (`mb_block_dev_t` -> L5 GEOM).

## 2. Data Structures & Ring Discipline

- **DCBAA**: 4 KiB coherent DMA page (`dev_ctx_pa[0..max_slots]`), slot 0 pointing to Scratchpad Buffer Array if `MaxScratchpadBufs > 0`.
- **Command Ring**: 64-entry coherent TRB ring with software producer cycle state (`ccs`).
- **Event Ring + ERST**: 1-segment ERST + 256-entry Event Ring with consumer cycle state (`ecs`), updating `ERDP` (with `EHB` clear) after draining.
- **Per-Slot Device Context & Transfer Rings**:
  - Output Device Context (4 KiB coherent DMA) + Input Context (4 KiB coherent DMA).
  - Endpoint 0 (Control) + Interrupt IN / Bulk IN / Bulk OUT 64-entry TRB rings.
- **Synchronization**: `MB_RANK_XHCI = 35` protects controller rings and waiter slots; blocking command/transfer submissions use `mb_wait_sleep` with timeout + MSI-X/INTx wakeup + safety poll tick so silent hardware never hangs.

## 3. Enumeration Flow

1. `HCRST` reset (wait `CNR == 0`), configure `CONFIG.MaxSlotsEn`, `DCBAAP`, `CRCR`, `ERSTSZ`/`ERSTBA`/`ERDP`, `IMAN.IE`, `USBCMD.RS | INTE`.
2. Scan root-hub `PORTSC[1..max_ports]`; for every `CCS == 1` port, perform USB2 `PR` reset (or accept USB3 `PED == 1` U0 link).
3. For each enabled port: `Enable Slot` -> `Address Device` (EP0) -> `GET_DESCRIPTOR(Device)` -> `GET_DESCRIPTOR(Configuration)` -> parse interfaces & endpoints (`bInterfaceClass = 0x03` HID keyboard, `0x08` Mass Storage BOT, `0x09` Hub) -> `SET_CONFIGURATION` -> `Configure Endpoint`.
4. Spawn lease-tracked worker for HID keyboard interrupt IN transfers; register `mb_block_dev_t` (`da<N>`) for Mass Storage LUNs.

## 4. Ten-Step Lease Teardown

- `mb_xhci_force_unbind(unit, &ledger_rem)` executes the L3 10-step ending:
  - Stops controller (`USBCMD.RS = 0`), halts HID worker thread, detaches `da<N>` from GEOM, frees all transfer/command/event/DCBAA DMA rings, releases IRQ and MMIO grants, leaving `ledger_rem == 0`.

## 5. Verification Plan

- `check/` concurrency model (`model_xhci_trb_unbind` with planted bug missing gate/stop synchronization between transfer completion and unbind).
- `tests/fuzz_m6.c`: fuzzes USB device/configuration/HID/CSW descriptor parsers.
- Live QEMU verification across `amd64`, `arm64`, and `riscv64`:
  - `-device qemu-xhci -device usb-kbd -device usb-storage,drive=usb0`
  - Verify `ukbd0` attaches and receives real keystrokes injected via QEMU monitor / HID path.
  - Verify `da0` attaches via GEOM and passes block read/write/verify + clean forced unbind (`ledger_rem == 0`).

## 6. Explicit Non-Goals

- Isochronous USB audio/video streams (deferred to Track H3).
- USB4 PCIe/DP tunnel connection manager (deferred to M10/Track G).
