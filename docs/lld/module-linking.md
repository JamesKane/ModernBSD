# LLD: Native C23 Kernel Module Linking (`module-linking`)

*Track K1 — Accepted before coding (2026-12-30).*
Triggers: **I** (shared interface for all loadable drivers, filesystems, GEOM classes, and future GPU `.ko` modules), **C** (concurrent `kldload`/`kldunload`, cross-module dependency graphs, open-FD/active-mount teardown races).

## 1. Goals and Non-Goals

### Goals
- Load and unload standard **ELF64 `ET_DYN` (`.ko`)** native C23 kernel modules on `amd64`, `arm64`, and `riscv64` via:
  1. Stock FreeBSD `loader.efi` preloading (`/boot/loader.conf`: `<name>_load="YES"`), and
  2. Runtime FreeBSD syscalls (`kldload(2)`, `kldunload(2)`, `kldunloadf(2)`, `kldfind(2)`, `kldnext(2)`, `kldstat(2)`, `kldfirstmod(2)`, `kldsym(2)`, `modfind(2)`, `modnext(2)`, `modfnext(2)`, `modstat(2)`).
- Enforce a strict **build-time 64-bit interface fingerprint (`MB_MODULE_ABI_HASH`)** computed over the public module interface headers and target ISA; refuse mismatched `.ko` binaries with `MB_ENOEXEC` before executing any module code.
- Enforce **strict W^X** across all 3 ISAs: map `RW` during segment copy and relocation, synchronize instruction caches (`arch_icache_sync` on `arm64`/`riscv64`), and lock segments down to `RO` / `RX` / `RW` with guard pages before calling module attach callbacks.
- Enforce **zero raw-boundary escapes** in loadable L4/L5 `.ko` modules, identical C23 compiler discipline (`-std=c23 -ffreestanding -mgeneral-regs-only -Wthread-safety -Wnullability-completeness -Wswitch-enum -Wframe-larger-than=2048`), and post-link verification (`cmake/CheckModule.cmake`).
- Enforce **lease-based unloading**: every loaded module owns an `mb_lease_t`; every registered device, character node, PCI driver binding, DRM/media/input/sound instance, or filesystem registration is tracked in the module's lease/ledger. Unload validates reverse dependencies, closes gates, drains active users, empties the ledger (`ledger_rem == 0`), and only then unmaps and frees the `.ko`'s text/data pages.
- Provide a clean `mb_c_kmodule()` CMake helper so upcoming large GPU drivers (`radeon.ko`, `msm.ko`, `nvidia.ko`, `i915.ko`) and filesystems compile as native `.ko` modules with minimal boilerplate.

### Explicit Non-Goals
- Loading stock FreeBSD `.ko` binaries or FreeBSD's legacy in-kernel KPI (explicitly out of contract per `docs/design/15-modules.md`).
- Building `ckpi` or accepting any foreign/CDDL module (per `docs/design/15-modules.md`, `ckpi` does not exist unless a charter decision explicitly approves one).
- Support for `ET_REL` object modules (FreeBSD `loader.efi` supports `ET_DYN` uniformly across `amd64`, `arm64`, and `riscv64`, and `ET_DYN` with `-fPIC -Bsymbolic -z now` avoids all ±128 MiB / ±2 GiB PC-relative distance limits between `MB_IMAGE_BASE` and `MB_DYNAMIC_BASE` with zero veneers).
- Lazy PLT binding at runtime (all bindings are resolved eagerly at load time with `-z now`; unresolved symbols refuse load immediately).

---

## 2. Architecture & Layer Placement

| Layer | Component | Raw lines | Responsibility |
|---|---|---|---|
| **L0** | `foundation/include/mb/sync.h` | 0 | `MB_RANK_KLD = 24` lock rank |
| **L1** | `arch/include/arch/mmu.h`, `arch/src/mmu_ops.c` | tracked in `raw-boundary.tsv` | `arch_icache_sync(va, len)` (no-op `amd64`, `dc cvau` + `ic ialluis` `arm64`, `fence.i` + SBI `remote_fence_i` `riscv64`) |
| **L1** | `arch/include/arch/boot_info.h`, `arch/src/boot_info.c` | existing | Capture up to 16 preloaded `ET_DYN` modules from `loader.efi` (`MODINFO_NAME/TYPE/ADDR/SIZE`, `MODINFOMD_ELFHDR/DYNAMIC/SHDR`) |
| **L2** | `lib/include/lib/kld.h`, `lib/src/kld.c` | **0** | Pure bounds-checked ELF64 `ET_DYN` parser, segment planner, `.dynamic`/`.dynsym`/`.dynstr` validator, 3-ISA relocator, and state-machine helpers (host-testable + fuzzable) |
| **L3** | `core/mem/kspace.c`, `core/include/core/mem.h` | existing (1) | `mb_kmap_protect(va, pages, prot)`, `mb_kmap_va_to_ptr(va)`, arbitrary-size batched `mb_kmap_end` |
| **L3** | `core/include/core/kld.h`, `core/kld/kld.c` | **0** | Module registry, `mb_module_desc_t` & `mb_ksym_t` linker table, ABI-hash check, dependency resolution, W^X mapping, lease-based unload, subsystem ops hooks, preloaded module attachment |
| **L4** | `drivers/include/drivers/pci.h`, `drivers/src/pci.c` | **0** | Dynamic PCI driver registry (`mb_pci_register_driver` / `mb_pci_unregister_driver`) for loadable PCI/GPU drivers |
| **L5** | `services/vfs/vnode.c`, `services/vfs/devfs.c`, `services/kld/kld_svc.c` | **0** | Dynamic VFS filesystem registry (`mb_vfs_register_fs`), lease-gated dynamic cdev registry (`mb_devfs_register_cdev`), VFS `.ko` file reader over `kern.module_path`, and subsystem attach/detach hooks |
| **L6** | `contract/syscall/src/sys_ipc.c`, `sys_vfs.c`, `sys_sysctl.c` | **0** | Full `kld*`/`mod*` syscalls, dynamic `nmount(2)` dispatch, `kern.module_path` & `kern.mb.modules.*` / `kern.mb.foreign_modules` sysctls |
| **L7** | `image/kernel.ld`, `image/module.ld`, `image/src/ksymtab.c`, `modules/*` | **0** | Curated `.mb_ksymtab` kernel exports, 3-segment W^X module linker script, native C23 `.ko` modules |

---

## 3. ELF64 `.ko` Binary Format & Relocations

Each `.ko` is compiled with `-fPIC` (without `-fvisibility=hidden` or `-fdirect-access-external-data`) and linked via `ld.lld -shared -Bsymbolic -z now --hash-style=sysv -z max-page-size=0x1000 --allow-shlib-undefined -T image/module.ld`:

- **Segment 0 (`PT_LOAD`, `PF_R`):** `FILEHDR PHDRS`, `.hash`, `.dynsym`, `.dynstr`, `.rela.dyn`, `.rela.plt`, `.rodata` → mapped `MB_PROT_RO`.
- **Segment 1 (`PT_LOAD`, `PF_R|PF_X`, 4 KiB aligned):** `.text`, `.plt` → mapped `MB_PROT_RX` after `arch_icache_sync`.
- **Segment 2 (`PT_LOAD`, `PF_R|PF_W`, 4 KiB aligned):** `.mb_module`, `.data.rel.ro`, `.dynamic`, `.got`, `.got.plt`, `.data`, `.bss` → mapped `MB_PROT_RW`.
- **`PT_DYNAMIC`:** exposes `DT_HASH`, `DT_SYMTAB`, `DT_STRTAB`, `DT_STRSZ`, `DT_RELA`, `DT_RELASZ`, `DT_RELAENT`, `DT_JMPREL`, `DT_PLTRELSZ`, `DT_PLTREL`.

### Supported ELF64 Relocations (`DT_RELA` and `DT_JMPREL`)

| ISA | Relocation | Code | Formula |
|---|---|---|---|
| `amd64` (`EM_X86_64 = 62`) | `R_X86_64_NONE` | 0 | no-op |
| | `R_X86_64_64` | 1 | `*(u64 *)P = S + A` |
| | `R_X86_64_GLOB_DAT` | 6 | `*(u64 *)P = S` |
| | `R_X86_64_JUMP_SLOT` | 7 | `*(u64 *)P = S` |
| | `R_X86_64_RELATIVE` | 8 | `*(u64 *)P = B + A` |
| `arm64` (`EM_AARCH64 = 183`) | `R_AARCH64_NONE` | 0 | no-op |
| | `R_AARCH64_ABS64` | 257 | `*(u64 *)P = S + A` |
| | `R_AARCH64_GLOB_DAT` | 1025 | `*(u64 *)P = S + A` |
| | `R_AARCH64_JUMP_SLOT` | 1026 | `*(u64 *)P = S + A` |
| | `R_AARCH64_RELATIVE` | 1027 | `*(u64 *)P = B + A` |
| `riscv64` (`EM_RISCV = 243`) | `R_RISCV_NONE` | 0 | no-op |
| | `R_RISCV_64` | 2 | `*(u64 *)P = S + A` |
| | `R_RISCV_RELATIVE` | 3 | `*(u64 *)P = B + A` |
| | `R_RISCV_JUMP_SLOT` | 5 | `*(u64 *)P = S` |

Any unknown relocation type, out-of-bounds `r_offset`, misaligned write beyond `image_size`, or unresolved undefined symbol (`STN_UNDEF` with `STB_GLOBAL`, non-weak) immediately aborts load with `MB_ENOEXEC` (or `MB_ENOENT` for unresolved symbol) before any module code runs.

---

## 4. C23 Types, Tagged States, & Manifest

```c
constexpr uint32_t MB_MODULE_MAGIC = 0x4d424b4du; /* "MBKM" */
constexpr uint32_t MB_MODULE_DESC_VERSION = 1U;
constexpr size_t MB_MODULE_MAX_DEPS = 8U;
constexpr size_t MB_MODULE_NAME_MAX = 48U;

enum mb_module_kind : uint8_t {
    MB_MOD_MISC = 0,
    MB_MOD_DRIVER = 1,
    MB_MOD_FS = 2,
    MB_MOD_GEOM = 3,
    MB_MOD_PROTO = 4,
    MB_MOD_MAC = 5,
};

enum mb_kld_state : uint8_t {
    MB_KLD_EMPTY = 0,
    MB_KLD_LOADING = 1,
    MB_KLD_LIVE = 2,
    MB_KLD_UNLOADING = 3,
    MB_KLD_UNLOADED = 4,
};

typedef struct mb_module_ops {
    mb_errno_t (*MB_NONNULL attach)(mb_lease_t *MB_NONNULL lease, void *MB_NULLABLE *MB_NONNULL out_priv);
    mb_errno_t (*MB_NULLABLE quiesce)(mb_lease_t *MB_NONNULL lease, void *MB_NULLABLE priv, bool force);
    void (*MB_NONNULL detach)(mb_lease_t *MB_NONNULL lease, void *MB_NULLABLE priv);
} mb_module_ops_t;

typedef struct mb_module_desc {
    uint32_t magic;                  /* MB_MODULE_MAGIC */
    uint32_t desc_version;           /* MB_MODULE_DESC_VERSION */
    uint64_t abi_hash;               /* MB_MODULE_ABI_HASH (build-time fingerprint) */
    uint32_t mod_version;            /* module semantic version */
    enum mb_module_kind kind;        /* MB_MOD_* */
    uint8_t flags;                   /* reserved, must be 0 */
    uint16_t dep_count;              /* 0..MB_MODULE_MAX_DEPS */
    const char *MB_NONNULL name;     /* canonical module name (e.g. "mb_sample_drv") */
    const char *MB_NULLABLE deps[MB_MODULE_MAX_DEPS];
    const mb_module_ops_t *MB_NULLABLE ops;       /* generic/driver/misc lifecycle ops */
    const void *MB_NULLABLE subsys_ops;           /* kind-specific typed ops table (e.g. mb_fs_ops_t) */
} mb_module_desc_t;
```

Every `.ko` exports one `const mb_module_desc_t mb_module_desc` placed in `.mb_module` via `MB_MODULE_DEFINE(...)`.

### Build-Time Interface Hash (`MB_MODULE_ABI_HASH`)
CMake generates `build/<isa>/generated/mb_module_abi.h` during configure by hashing (`SHA256`, truncated to 64 bits) the target ISA name (`MB_ISA`) plus the exact contents of the public module interface headers (`foundation/include/mb/{types,sync,mmio,list,ring,log,mem}.h`, `core/include/core/{kld,lease,mem,exec,power,accel,iommu}.h`, `drivers/include/drivers/{pci,accel,block,net,input,sound}.h`, `services/include/services/{vfs,geom}.h`). Any change to a public kernel struct or signature changes `MB_MODULE_ABI_HASH` deterministically across both kernel and `.ko` builds.

---

## 5. Locking, Lifetimes, & Unload Protocol

### Lock Ordering
- `g_kld_op_lock` (`mb_sleeplock_t`): serializes `kldload`, `kldunload`, and preloaded attachment so load/unload/dependency checks never race against one another.
- `g_kld_lock` (`mb_spinlock_t`, rank `MB_RANK_KLD = 24`): guards the module slot table (`g_kld_files[]`) for fast read queries (`kldstat`, `kldfind`, `kldnext`, `kldsym`, `modfind`, `modstat`). **Never held** across `mb_kmap_*`, `mb_lease_end`, VFS I/O, or module callbacks.
- Dynamic cdev I/O (`devfs.c`): looks up the cdev node under `g_devfs_lock`, captures its `mb_lease_t *`, drops `g_devfs_lock`, and executes `mb_lease_enter(lease)` → `ops->read/write/ioctl/poll(...)` → `mb_lease_leave(lease)`.
- Dynamic VFS filesystem (`vnode.c`): mounts hold a reference on the registered `mb_fs_reg_t` (checked under `g_fs_reg_lock`). Unload checks `active_mounts == 0` unless `force`; with `force`, it force-unmounts every active mount of that filesystem while holding `g_kld_op_lock` before unregistering and running `mb_lease_end`.

### Load Sequence
1. Acquire `g_kld_op_lock`.
2. Check if a module with the requested name is already built-in or `MB_KLD_LIVE` → return `MB_EEXIST`.
3. Parse ELF64 header, `PT_LOAD` segments, `PT_DYNAMIC`, `.dynsym`, `.dynstr`, `.rela.dyn`, `.rela.plt` via `lib/kld`.
4. Allocate contiguous W^X-capable kernel virtual space (`mb_kmap_memory(total_pages, MB_PROT_RW, &va)`).
5. Copy segment data (from VFS file buffer or preloaded memory image) and zero `.bss`.
6. Resolve `mb_module_desc` symbol inside the mapped image, apply relocations to `.mb_module`/`.data.rel.ro`? Better: resolve all symbols against kernel `.mb_ksymtab` + live modules' exported `.dynsym` (auto-loading declared dependencies if needed — wait: check `abi_hash` BEFORE applying relocations or calling any code! Because `abi_hash` is a plain `uint64_t` field inside `mb_module_desc` at a fixed offset, we read `magic`, `desc_version`, and `abi_hash` directly from the unrelocated `mb_module_desc` struct bytes BEFORE even relocating, rejecting ABI mismatches immediately!).
7. Apply all relocations (`DT_RELA` and `DT_JMPREL`) via `lib/kld` against `mb_ksymtab` + already-loaded `MB_KLD_LIVE` modules.
8. Read relocated `mb_module_desc_t`: verify `name` is valid, verify `deps[]` are all `MB_KLD_LIVE` (or built-in) and no duplicate module name exists, validate required ops pointers (`ops->attach != nullptr && ops->detach != nullptr`, or for `MB_MOD_FS`, `subsys_ops != nullptr` with non-null `mount`).
9. Lock down page protections per `PT_LOAD` segment (`MB_PROT_RO` for RO, `MB_PROT_RX` + `arch_icache_sync` for RX, `MB_PROT_RW` for RW).
10. Create module `mb_lease_t` (`mb_lease_create`), mark it live, and invoke subsystem attach + `desc->ops->attach(lease, &priv)`.
11. On attach failure: run `mb_lease_end(lease, MB_END_DETACH)`, unmap & free module memory, release slot, return error.
12. On success: increment `dep_refs` on each dependency, transition slot to `MB_KLD_LIVE`, release `g_kld_op_lock`, emit `devctl` notification.

### Unload Sequence (Lease-Based)
1. Acquire `g_kld_op_lock`.
2. Lookup `fileid`: if `fileid == 1` (built-in kernel), return `MB_EBUSY`. If not `MB_KLD_LIVE`, return `MB_ENOENT`.
3. If `mod->dep_refs > 0` (another loaded module depends on it), return `MB_EBUSY`.
4. Call subsystem `quiesce` (e.g., `MB_MOD_FS` checks active mounts: returns `MB_EBUSY` if mounted and `!force`; if `force`, force-unmounts all active mounts of that fstype and purges namecache) and `desc->ops->quiesce(lease, priv, force)` if non-null. If quiesce returns error and `!force`, abort cleanly and remain `MB_KLD_LIVE`.
5. Transition slot to `MB_KLD_UNLOADING` under `g_kld_lock` (new `kldsym` lookups and new dependents are blocked).
6. Run subsystem `detach` (unregisters VFS fstype / PCI driver / cdev pubs) and `mb_lease_end(mod->lease, MB_END_DETACH)`:
   - Closes `mb_gate_t` (new callers immediately get `MB_ENXIO`),
   - Runs `desc->ops->detach` via lease `stop`,
   - Drains all in-flight gate holders (`mb_gate_wait_empty`),
   - Revokes all devfs/pub grants, IRQs, MMIO regions, DMA mappings, and child leases,
   - Verifies `mb_lease_ledger_count(mod->lease) == 0`.
7. Decrement `dep_refs` on each dependency.
8. Unmap and free all backing frames via `mb_kmap_end(mod->base_va, mod->total_pages, true)` (with cross-CPU TLB shootdown).
9. Transition slot to `MB_KLD_EMPTY`, release `g_kld_op_lock`, emit `devctl` notification.

---

## 6. Verification Plan

1. **Host ASan/UBSan unit tests (`tests/test_lib.c`):**
   - Synthetic ELF64 `ET_DYN` parsing, segment alignment/bounds checks, `amd64`/`arm64`/`riscv64` relocation math, malformed/overflowing/truncated ELF rejection, unresolved symbol handling, and `mb_kld_state_t` transition tests.
2. **Stateless `check/` concurrency models (`tests/test_models.c`):**
   - **Model 31 (`kld-load-unload-race`):** Concurrent open-FD cdev I/O + dependent module load vs `kldunload` with 2 planted bugs (freeing text before gate drains; unloading while dependent is live).
   - **Model 32 (`kld-fs-mount-unload`):** Concurrent `mount` + active vnode read vs `kldunload` (normal & force) with 1 planted bug (unregistering FS vops while reader holds active mount).
3. **Fuzzer (`tests/fuzz_k.c`):**
   - 50,000 `libFuzzer` + ASan/UBSan iterations over `mb_kld_parse_elf`, `mb_kld_parse_preloaded`, and `mb_kld_apply_relocs` across `EM_X86_64`, `EM_AARCH64`, and `EM_RISCV`.
4. **Live 3-ISA QEMU exit test (`./mb modtest` on `amd64`, `arm64`, `riscv64`):**
   - Preloaded `mb_preload_drv.ko` via `loader.efi` (`/boot/loader.conf` `mb_preload_drv_load="YES"`), verified via stock `kldstat(8)` and `/dev/mb_preload0`, then unloaded via `kldunload`.
   - Strict ABI-hash mismatch rejection (`kldload mb_bad_abi` → `ENOEXEC`).
   - Dynamic `kldload mb_sample_drv` + `kldload mb_dep_drv` (cross-module symbol resolution `mb_sample_drv_ping`, `kldsym`, reverse-dependency `EBUSY` protection).
   - **Driver unload under active 4-thread I/O load** on `/dev/mb_kmod0` → clean `ENXIO`, `ledger_rem == 0`, clean reload.
   - **Filesystem (`mbfs`) load & unload under active 4-thread file I/O load** via `mount -t mbfs mbfs /mnt/mbfs`, normal `kldunload` → `EBUSY`, forced `kldunload -f` under load → clean drain & unmount, then reload + clean `umount` + `kldunload`.
   - Zero raw-boundary violations (`./mb check`) and full build/boot/regression pass across all 3 ISAs.
