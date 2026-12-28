# LLD: `foundation`

*M0 Step 6. High-level designs: [01 C23 discipline](../design/01-c23.md) and [05 Execution](../design/05-execution.md).*

**Purpose.** Establish the L0 C23 primitives that every upper kernel layer and `lib/` module is written against: error handling, strong address and flag types, synchronization primitives, execution context tokens, intrusive containers, bounded stack logging, zero-padded ABI copyout helpers, and power-gated MMIO.

## Module and layering

`foundation` is **Layer 0** (`foundation/CMakeLists.txt`). Every kernel module and host test may include `<mb/*.h>`. `foundation` never includes headers from L1 (`arch/`) or above.

Four minimal platform hooks cross down from `foundation` to the embedding environment (implemented by `arch/` in the kernel and by test stubs in `tests/`):

```c
uint64_t mb_platform_irq_save(void);
void mb_platform_irq_restore(uint64_t saved);
void mb_platform_cpu_relax(void);
void mb_platform_log_write(const char *MB_NONNULL buf, size_t len);
[[noreturn]] void mb_platform_panic(const char *MB_NONNULL msg);
```

## Components

### 1. C23 discipline & types (`<mb/c23.h>`, `<mb/types.h>`, `<mb_errno.h>`)
- **`mb_errno_t`:** Strong struct wrapper (`typedef struct { int32_t code; } mb_errno_t;`) with `MB_OK` and every positive FreeBSD error code generated into `foundation/generated/mb_errno.h` from `sys/errno.h`. Negative kernel-internal return codes (`ERESTART`, `EJUSTRETURN`) are excluded and belong to M2's syscall result type.
- **Address spaces:** Distinct structs `mb_paddr_t`, `mb_kvaddr_t`, `mb_uvaddr_t`, `mb_baddr_t` with checked addition (`<stdckdint.h>`).
- **Slices:** `mb_span_t` and `mb_mut_span_t` (`ptr` + `len`, `_Nullable` annotated).
- **Context tokens:** `mb_sleepable_t`, `mb_irq_ctx_t`, `mb_spin_ctx_t`, `mb_epoch_ctx_t`, `mb_fence_signal_ctx_t` carrying Clang `MB_CAPABILITY(...)`.
- **Flags:** `MB_DEFINE_FLAGS32(name)` generates a distinct struct wrapper with type-safe `or`/`and`/`has` helpers so unrelated flag words cannot mix.

### 2. Synchronization & lifetimes (`<mb/sync.h>`)
- **`mb_spinlock_t` (`MB_CAPABILITY("spinlock")`):** Test-and-test-and-set atomic spinlock over `<stdatomic.h>`.
  - Saves and masks local interrupts (`mb_platform_irq_save`) before acquiring and restores them (`mb_platform_irq_restore`) on release.
  - Explicit `mb_spin_lock` (`MB_ACQUIRE`), `mb_spin_trylock` (`MB_TRY_ACQUIRE(true, ...)`), `mb_spin_unlock` (`MB_RELEASE`) paired with `MB_GUARDED_BY(lock)` fields.
  - Optional scoped cleanup guard (`MB_SPIN_GUARD(name, &lock)`) via `MB_CLEANUP` for multi-return functions.
  - Lock-rank tracking (WITNESS-style) attaches in M1 (`threads`) once per-CPU state exists, without changing the call-site API.
- **`mb_refcount_t`:** 32-bit saturating atomic reference count modeled on FreeBSD `refcount(9)`:
  - Saturation threshold `0x80000000U` prevents wrap-to-zero use-after-free (leaks safely in release, panics in debug).
  - `mb_ref_acquire_unless_zero` uses a CAS loop for weak lookup tables.
  - `mb_ref_release` uses `memory_order_release` on decrement and `atomic_thread_fence(memory_order_acquire)` on the `1 -> 0` transition before returning `true` so the destructor observes all prior writes.
- **`mb_late_t`:** Explicit once-initialized boot global guard (`UNINIT -> READY`). Double-init returns `MB_EBUSY`; reading before init panics immediately.

### 3. Containers (`<mb/list.h>`, `<mb/ring.h>`)
- **`mb_list_t`:** Intrusive circular doubly-linked list (`MB_CONTAINER_OF`, safe/unsafe iteration macros, zero heap allocation).
- **`mb_ring_t`:** Fixed-capacity byte/slot ring buffer over caller-owned memory (zero heap allocation).

### 4. Bounded stack logging (`<mb/log.h>`)
- `mb_snprintf`, `mb_vsnprintf`, `mb_logf` (`__attribute__((format(printf, ...)))`).
- Formats into a 160-byte stack buffer and writes atomically in one call to `mb_platform_log_write` so lines from concurrent CPUs do not interleave. Lines exceeding 159 bytes truncate cleanly with `...`.
- Control characters in untrusted `mb_span_t` values are sanitized to `.`.

### 5. Memory & zero-padded ABI copyout (`<mb/mem.h>`)
- Freestanding `memcpy`, `memmove`, `memset`, `memcmp`, `strlen`, `strnlen`, `strncmp`.
- `mb_abi_zero(ptr, len)`: explicitly zeroes an outgoing ABI struct buffer before field-by-field population so uninitialized struct padding never leaks kernel memory to userland. Verified by boot-time and host tests over `0xAA`-poisoned buffers.

### 6. Power-gated MMIO (`<mb/mmio.h>`)
- Single audited `volatile` header (`raw-boundary.tsv` = 4 lines).
- Every `mb_reg_read{32,64}` / `mb_reg_write{32,64}` requires `const mb_live_regs_t *MB_NONNULL live MB_REQUIRES(live)` and checks register direction (`ro`/`wo`/`rw`) via C23 `_Generic`.

## Settled decisions (owner, 2026-12-27)

- Explicit `mb_spin_lock` / `mb_spin_unlock` + `MB_GUARDED_BY(lock)` + optional `MB_CLEANUP` scoped guard (`MB_SPIN_GUARD`).
- Strong struct wrapper `mb_errno_t` generated from `sys/errno.h` (positive errnos only).

## Verification

- **Host (ASan + UBSan):** `tests/test_foundation.c` exercises 4-thread spinlock contention, multithreaded refcount + saturation + `acquire_unless_zero`, `mb_late_t`, intrusive lists, ring buffers, formatter edge cases/truncation, and `0xAA`-poisoned ABI padding zeroing.
- **In-kernel boot self-test (3 ISAs in QEMU):** runs on every `./mb boot`, verifying `mb_logf`, `mb_spinlock_t` IRQ mask/restore, `mb_refcount_t`, `mb_late_t`, `mb_list_t`, `mb_ring_t`, `mb_syscall_lookup`, and `0xAA` ABI padding zeroing.
