# LLD: `kernel-layout`

*Accepted (2026-12-27). M1. High-level designs: [02 Ports and boot](../design/02-arch-boot.md), [06 Memory](../design/06-memory.md).*

**Purpose.** Fix the exact virtual address map, per-CPU register conventions, 32 KiB guard+stack slots, trap frames, context-switch ABI, secondary CPU startup handoff, and crash-dump format shared across assembly, C23, the page-table walker, and the host dump reader.

## Virtual address map

Constants live in `arch/include/arch/address_map.h`. `mb_direct_map_phys_base` is computed at boot as the lowest RAM address rounded down to 1 GiB so RV64 Sv39's 128 GiB direct-map window is never wasted on low holes.

| Region | amd64 (4-level) | arm64 (4-level, 48-bit) | riscv64 (Sv39) |
|---|---|---|---|
| User | `0` .. `0x0000_7fff_ffff_ffff` | `0` .. `0x0000_ffff_ffff_ffff` | `0` .. `0x0000_003f_ffff_ffff` |
| **Direct map** | `0xffff_8000_0000_0000` (64 TiB) | `0xffff_8000_0000_0000` (64 TiB) | `0xffff_ffd0_0000_0000` (128 GiB) |
| **Frame records** | `0xffff_e000_0000_0000` (1 TiB) | `0xffff_e000_0000_0000` (1 TiB) | `0xffff_ffc8_0000_0000` (4 GiB) |
| **Dynamic** | `0xffff_f000_0000_0000` (1 TiB) | `0xffff_f000_0000_0000` (1 TiB) | `0xffff_ffc1_0000_0000` (16 GiB) |
| **Image** | `0xffff_ffff_8000_0000` (2 GiB) | `0xffff_0000_0000_0000` (1 GiB) | `0xffff_ffc0_0000_0000` (1 GiB) |

- **Strict W^X:** No kernel page is both writable and executable by any virtual alias. The direct-map alias of `.rodata` and `.text` is mapped read-only.
- **Direct map covers RAM only:** Devices are never in the direct map (required on ARM64 to avoid mismatched Normal/Device aliases). FDT `no-map` reservations are excluded.
- **Dynamic region:** holds kernel stacks, per-CPU areas, device MMIO mappings, and >64 KiB kernel allocations. Slot 0 is reserved for the early console after the page-table switch.

## Page-table layout interface (`arch/include/arch/mmu.h`)

L1 supplies pure C23 per-ISA layout descriptors (`mb_mmu_layout_amd64`, `mb_mmu_layout_arm64`, `mb_mmu_layout_riscv64`), all three compiled and host-tested on every build. Levels count from leaf (`0` = 4 KiB) up (`1` = 2 MiB, `2` = 1 GiB, `top_level` = `3` on amd64/arm64, `2` on riscv64).

```c
enum mb_prot : uint8_t { MB_PROT_RO = 0, MB_PROT_RW, MB_PROT_RX };
enum mb_memtype : uint8_t { MB_MEM_NORMAL = 0, MB_MEM_WC, MB_MEM_DEVICE };

typedef struct {
    uint8_t top_level;
    bool allow_1g_leaf;
    bool has_svpbmt;
    uint64_t (*MB_NONNULL make_table)(mb_paddr_t pa);
    uint64_t (*MB_NONNULL make_leaf)(mb_paddr_t pa, uint8_t level, enum mb_prot prot,
                                     enum mb_memtype type, bool user, bool global);
    bool (*MB_NONNULL decode)(uint64_t pte, uint8_t level, mb_pte_decoded_t *MB_NONNULL out);
} mb_mmu_layout_t;
```

- **Final table switch:** `void arch_table_switch(uint64_t root_pa)` in assembly. On ARM64, runs from an identity-mapped start page, transitions `TTBR1_EL1` through an empty table + `tlbi vmalle1` (break-before-make), then drops `TTBR0_EL1`.
- **Start table for secondary CPUs:** shares the kernel-half root of the final table and maps only the secondary startup page 1:1 in the user half.

## Per-CPU registers & `mb_percpu_t`

| ISA | Per-CPU area register | Current thread fast read |
|---|---|---|
| amd64 | `%gs` (`MSR_GS_BASE`; `KERNEL_GS_BASE` in user mode) | `%gs:8` (1 instruction) |
| arm64 | `TPIDR_EL1` | `SP_EL0` (1 instruction; saved/restored across user traps) |
| riscv64 | `tp` (`sscratch` while in user mode; `0` in kernel) | `8(tp)` (1 instruction) |

`mb_percpu_t` (`arch/include/arch/percpu.h`, offsets verified by `static_assert` and shared with `.S` via `#define` constants):
- `0`: `self` (`mb_percpu_t *`)
- `8`: `thread` (`void *`)
- `16`: `cpu_id` (`uint32_t`, dense 0..N-1)
- `20`: `hw_id_low` (`uint32_t`)
- `24`: `scratch[2]` (`uint64_t[2]`)
- `40`: `port_ptr` (`uint64_t *`, e.g. `&tss.rsp0` on amd64)
- `48`: `kernel_stack_top` (`uint64_t`)
- `56`: `emergency_stack_top` (`uint64_t`)
- `64`: `on_emergency_stack` (`uint64_t`)

## 32 KiB stack slots & overflow detection

Every kernel stack occupies a 32 KiB-aligned 32 KiB slot:
- Lower 16 KiB (`bit 14 == 0`): unmapped guard page range.
- Upper 16 KiB (`bit 14 == 1`): live stack growing down from `slot_base + 32768 - 16`.
- **ARM64 & RV64:** trap entry checks bit 14 of `sp` before saving registers; if clear, switches immediately to `emergency_stack_top` and reports `MB_TRAP_STACK_OVERFLOW`.
- **amd64:** stack overflow faults into IST1 double-fault emergency stack and reports `MB_TRAP_DOUBLE_FAULT` / stack overflow.

## Traps, context switch, and crash dumps

- **Traps:** assembly saves `mb_trapframe_t` (matching FreeBSD register order) with interrupts masked and calls `arch_trap_enter(mb_trapframe_t *tf)`. `arch_trap_decode` converts hardware cause into an ISA-neutral `mb_trap_t` tagged union (`PAGE_FAULT`, `IRQ`, `BREAKPOINT`, `ILLEGAL`, `STACK_OVERFLOW`, `DOUBLE_FAULT`, `NMI`, `SYSCALL`, `UNKNOWN`). Faults inside `.fixups` redirect `pc` to the fixup target without panicking.
- **Context switch (`arch/<isa>/switch.S`):**
  ```c
  void *MB_NULLABLE arch_context_switch(uint64_t *MB_NONNULL save_sp, uint64_t new_sp,
                                        void *MB_NULLABLE prev);
  uint64_t arch_thread_prepare(uint64_t stack_top,
                               void (*MB_NONNULL entry)(void *MB_NULLABLE left, uint64_t arg),
                               uint64_t arg);
  ```
  Saves callee-saved GPRs only (`rbx/rbp/r12-r15`, `x19-x30`, `ra/s0-s11`).
- **Crash dumps (charter D8):** Fixed header (`MB_DUMP_MAGIC = "MBDMP001"`), ISA tag, build ID, panic string, trap frame, per-CPU state, thread summary, and kernel log ring written into a reserved static/physical buffer (`MB_DUMP_ADDR=0x... SIZE=...` printed on panic so `./mb dump` or QMP `pmemsave` extracts and formats it).
