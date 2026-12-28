# LLD: Native C23 ACPI AML Interpreter (`aml`)

*Status: Accepted (2026-12-28). Milestone: M6 (First metal). Charter D7: Settled.*

## 1. Purpose and Scope

Implement a zero-raw, pure ISO C23 ACPI table extension parser and AML bytecode interpreter in `lib/` (`lib/include/lib/aml.h`, `lib/src/aml.c`) integrated into L2 (`machine/src/acpi.c`), with zero ACPICA OS-layer baggage.

- Parses `DSDT` and `SSDT` definition blocks into an explicit, flat, cycle-free namespace table (`mb_aml_ns_t`).
- Evaluates ACPI control methods and static objects needed by real UEFI machines (X870E, Orange Pi 6 Plus, QEMU `q35` and ARM64 `virt`): `_HID`, `_CID`, `_UID`, `_ADR`, `_STA`, `_CRS`, `_PRT`, `_OSC`, `_PS0`, `_PS3`, `_ON`, `_OFF`, `_DSM`, `_BBN`, `_SEG`, `_S5`.
- Hardware side effects (`SystemMemory`, `SystemIO`, `PCI_Config`) pass strictly through an explicit typed `mb_aml_ops_t` vtable supplied by L2 or host tests (never raw pointers or inline assembly).
- Extends `machine/src/acpi.c` to parse M6 fixed tables: `DMAR` (Intel VT-d), `IVRS` (AMD-Vi), `IORT` (ARM SMMUv3 + ITS), `PPTT` (CPU topology/classes), and `DSDT`/`SSDT` pointers from `FADT`.

## 2. C23 Types and Tagged State

```c
enum mb_aml_obj_tag : uint8_t {
    MB_AML_UNINIT = 0,
    MB_AML_INT,
    MB_AML_STR,
    MB_AML_BUF,
    MB_AML_PKG,
    MB_AML_DEVICE,
    MB_AML_PROCESSOR,
    MB_AML_THERMAL,
    MB_AML_POWER_RES,
    MB_AML_OPREGION,
    MB_AML_FIELD,
    MB_AML_METHOD,
    MB_AML_MUTEX,
};

enum mb_aml_region_space : uint8_t {
    MB_AML_SPACE_MEMORY = 0x00,
    MB_AML_SPACE_IO = 0x01,
    MB_AML_SPACE_PCI_CFG = 0x02,
    MB_AML_SPACE_EC = 0x03,
    MB_AML_SPACE_SMBUS = 0x04,
};
```

- Every AML object uses a fixed-width `enum : uint8_t` tag checked by `-Wswitch-enum`.
- Namespace nodes live in a bounded flat pool (`MB_AML_MAX_NODES = 1024`) with parent index (`uint16_t`) and 4-byte `NameSeg` — zero recursive heap graphs, trivial to reset or dump.
- Execution enforces strict step (`MB_AML_MAX_STEPS = 65536`) and call-depth (`MB_AML_MAX_DEPTH = 16`) budgets so malformed or hostile firmware bytecode can never hang or overflow the kernel stack.

## 3. Public Interface

- `mb_aml_init(mb_aml_state_t *st, const mb_aml_ops_t *ops)`
- `mb_aml_load_table(mb_aml_state_t *st, mb_span_t aml_bytes)` (parses `DefBlockHeader` + `TermList`, skipping unknown opcodes safely via `PkgLength`)
- `mb_aml_eval(mb_aml_state_t *st, const char *path, const mb_aml_val_t *args, size_t nargs, mb_aml_val_t *out)`
- `mb_aml_find_devices(const mb_aml_state_t *st, const char *hid, uint16_t *out_nodes, size_t max_out)`
- `mb_aml_decode_crs(mb_span_t crs_buf, mb_aml_res_t *out, size_t max_out)` (decodes ACPI Small/Large resource descriptors: IRQ, Extended Interrupt, Memory32Fixed, QWordAddressSpace, IO)

## 4. Ownership, Concurrency, and Lock Order

- Initial `DSDT`/`SSDT` loading runs single-threaded during L2 machine-graph build before drivers attach.
- Runtime method evaluation (`_PS0`, `_PS3`, `_ON`, `_OFF`, `_DSM`, `_STA`) is serialized under `MB_RANK_AML` (rank 37, below `MB_RANK_ZONE = 40`).
- Zero raw-boundary lines in `lib/src/aml.c` and `machine/src/acpi.c`.

## 5. Failure Handling

- Truncated `PkgLength`, invalid `NameString`, out-of-range buffer/package indices, divide-by-zero, or exceeded step/depth budgets immediately abort the failing evaluation with `MB_EINVAL`/`MB_EOVERFLOW`/`MB_ETIMEDOUT` without corrupting namespace state.
- Unknown vendor opcodes inside a sized `PkgLength` skip cleanly to the end of their package and log a single diagnostic counter.

## 6. Verification Plan

- Host ASan/UBSan unit tests in `tests/test_lib.c` covering AML encoding/decoding, control flow (`If`/`Else`/`While`/`Method`/`Return`), arithmetic/logic, `OperationRegion`/`Field` callbacks, `_CRS` decoding, and `_HID`/`_STA` device discovery.
- `tests/fuzz_m6.c`: 50,000 `libFuzzer` + ASan/UBSan runs feeding arbitrary bytes into `mb_aml_load_table`, `mb_aml_eval`, and `mb_aml_decode_crs`.
- Live QEMU `q35` (`amd64`) and `virt` (`arm64`) UEFI boot loading real firmware `DSDT`/`SSDT` tables and projecting evaluated namespace counts and device `_HID`/`_STA` results via `hw.acpi.*` sysctls.

## 7. Explicit Non-Goals

- ACPICA C library linking (rejected by D7).
- Full ACPI Embedded Controller GPE event loop or battery/AC hot-plug (deferred to M7 power islands).
