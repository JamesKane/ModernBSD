# ModernBSD Layer Directories

This repository organizes kernel code by strict architectural layer (`docs/architecture.md`):

- `foundation/` (L0): C23 discipline macros, strong types, spans, sync, MMIO primitive
- `arch/` (L1): `amd64`, `arm64`, `riscv64` assembly and ISA C23
- `machine/` (L2): machine graph, ACPI/AML, devicetree, board corrections (M1+)
- `core/` (L3): power, execution, memory, leases (M1+)
- `drivers/` (L4): zero-raw device drivers and firmware peers (M3+)
- `services/` (L5): process, security, VFS, filesystems, GEOM, network, accel (M2+)
- `contract/` (L6): FreeBSD ABI headers, syscall, sysctl, devfs, kld (M0 Step 5+)
- `lib/`: pure C23 host-testable and fuzzable libraries shared with kernel (M1+)
- `check/`: C23 stateless model checker for concurrent algorithms (M1+)
