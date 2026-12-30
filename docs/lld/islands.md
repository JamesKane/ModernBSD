# LLD: Power Islands (`islands`)

*Accepted on 2026-12-30.* M7 (Power proof). High-level designs: [04 Power](../design/04-power.md), [07 Leases and lifetimes](../design/07-lifetimes.md).

**Purpose.** Define the C23 power-island state machine, ordered power-up/down recipes, shared step reference counting, dependency chains, compiler-checked power holds (`mb_live_regs_t`), break-even idle timers, failure rollback, and system-wide shutdown/sleep sequencing — shared cleanly between host tests/model-checker (`lib/power`) and the L3 kernel (`core/power/islands.c`), with L4 firmware peer registration (SCMI v2.0 for Orange Pi 6 Plus / Sky1, ACPI/AML, PSCI/SBI).

---

## 1. C23 Types, Tagged States, and Capability Annotations

### Pure State Machine (`lib/include/lib/power.h`, zero raw-boundary lines)

```c
enum mb_island_state : uint8_t {
    MB_ISLAND_OFF = 0,           /* Unpowered; no register access permitted */
    MB_ISLAND_POWERING_UP = 1,   /* Running recipe steps 0..N-1 */
    MB_ISLAND_ON = 2,            /* Powered; holds >= 1 */
    MB_ISLAND_IDLE_WAIT = 3,     /* Powered; holds == 0, break-even timer armed */
    MB_ISLAND_POWERING_DOWN = 4, /* Quiescing IRQs/MMIO & running recipe N-1..0 */
    MB_ISLAND_FAILED = 5,        /* Step k failed & rolled back; holds rejected */
};

enum mb_power_step_tag : uint8_t {
    MB_PSTEP_DOMAIN = 0,         /* Firmware peer power domain ID (SCMI/PSCI/ACPI) */
    MB_PSTEP_RAIL = 1,           /* Regulator ID + microvolt range [min_uv, max_uv] */
    MB_PSTEP_CLOCK = 2,          /* Clock ID + optional target rate Hz */
    MB_PSTEP_RESET = 3,          /* Reset line ID (deassert on up, assert on down) */
    MB_PSTEP_REG_UPDATE = 4,     /* Gated register offset + mask + on_val/off_val */
    MB_PSTEP_SETTLE_US = 5,      /* Minimum settle delay in microseconds */
    MB_PSTEP_ACPI_METHOD = 6,    /* Peer ACPI method token (_PS0/_PS3, _ON/_OFF) */
};

typedef struct {
    enum mb_power_step_tag tag;
    uint16_t shared_key;         /* 0 = private; >0 = index in shared-step ref table */
    uint32_t id;                 /* domain / rail / clock / reset / reg offset / acpi id */
    uint64_t arg0;               /* rate_hz / min_uv / mask / delay_us */
    uint64_t arg1;               /* max_uv / on_val */
    uint64_t arg2;               /* off_val */
} mb_power_step_t;
```

### Compile-Time Power Capability Enforcement

Register accessors in `foundation/include/mb/mmio.h` already require `const mb_live_regs_t *MB_NONNULL live MB_REQUIRES(live)` where `mb_live_regs_t` carries `MB_CAPABILITY("power")`. L3 Power provides both scoped and long-lived acquisition:

```c
typedef struct {
    uint16_t island_id;
    bool active;
    const mb_live_regs_t *MB_NULLABLE regs;
} mb_power_hold_t;

[[nodiscard]] mb_errno_t mb_island_hold(uint16_t island_id, mb_sleepable_t *MB_NONNULL ctx,
                                        mb_power_hold_t *MB_NONNULL out_hold) MB_REQUIRES(ctx);
void mb_island_release(mb_power_hold_t *MB_NONNULL hold);
```

- Calling `mb_island_hold` from an IRQ handler or under a spinlock fails to compile because `mb_sleepable_t` is required (`MB_REQUIRES(ctx)`).
- `MB_WITH_POWER(lease, sleepable, live)` acquires a hold on the lease's island, validates the island is `MB_ISLAND_ON`, acquires the `mb_live_regs_t` capability token for the block, and automatically releases both on scope exit.
- Always-on islands have `step_count == 0` and `always_on = true`; hold/release is an atomic increment/decrement with zero peer latency.

---

## 2. Public Header Interface & Module Dependencies

- **`lib/include/lib/power.h`** (`lib_core`, Layer 0/lib, zero raw-boundary lines):
  - `mb_island_mgr_t`: flat fixed-capacity island table (`MB_MAX_ISLANDS = 32`), shared-step refcount table (`MB_MAX_SHARED_STEPS = 64`), and peer operations table (`mb_power_step_ops_t`).
  - `mb_island_mgr_init`, `mb_island_register`, `mb_island_begin_hold`, `mb_island_finish_up`, `mb_island_begin_release`, `mb_island_tick_idle`, `mb_island_run_power_down`, `mb_island_reset_failed`, `mb_island_stats`.
  - Pure SCMI v2.0 response bounds checker (`mb_scmi_validate_reply`, `mb_scmi_decode_*`).
- **`core/include/core/power.h`** (`core`, Layer 3, zero raw-boundary lines):
  - `mb_power_peer_ops_t`: L4 firmware peer registration table (implemented by L4 SCMI v2.0 mailbox peer in `drivers/src/platform_bus.c` and optional ACPI peer).
  - `mb_power_init(const mb_graph_t *g)`: initializes islands from the machine graph (including Sky1 Orange Pi 6 Plus island topology and QEMU/generic device islands), inheriting firmware-powered boot islands.
  - `mb_power_register_peer(const mb_power_peer_ops_t *ops, void *ctx)`.
  - `mb_island_bind_lease(uint16_t island_id, mb_lease_t *lease)` / `mb_island_hold` / `mb_island_release` / `mb_island_hold_lease`.
  - `mb_power_tick(uint64_t now_us)`: drives break-even timers and transitions expired `MB_ISLAND_IDLE_WAIT` islands to `MB_ISLAND_OFF`.
  - `mb_power_system_shutdown(mb_sleepable_t *ctx)`: powers down all non-critical islands in reverse dependency order before firmware shutdown/reboot.

---

## 3. Ownership, Lifetimes, and Lock-Rank Ordering

- **Lock rank:** `MB_RANK_POWER = 15` (above `LEASE = 12`, below `PLATFORM = 35`, `TIMERS = 70`, `RUNQ = 80`).
- **Two-phase transitions (never hold spinlock across firmware RPC or settle delays):**
  1. Lock `mgr->lock`, inspect state:
     - If `ON`: increment `hold_count`, unlock, return `MB_OK`.
     - If `IDLE_WAIT`: cancel break-even deadline, transition back to `ON`, increment `hold_count`, unlock, return `MB_OK` (zero hardware transition!).
     - If `OFF`: transition to `POWERING_UP`, increment `hold_count`, unlock, acquire parent island holds recursively, execute steps `0..step_count-1` outside the spinlock.
     - If `POWERING_UP` or `POWERING_DOWN`: wait on `island->waiters` (`mb_wait_sleep`) until transition finishes, then re-evaluate.
     - If `FAILED`: unlock and return `island->failed_err`.
  2. Shared steps (`shared_key > 0`): increment `shared_refs[shared_key]` under `mgr->lock`; only the `0 -> 1` edge invokes the firmware peer `step_up`, and only the `1 -> 0` edge invokes `step_down`.
  3. On `mb_island_release`: lock `mgr->lock`, decrement `hold_count`. When `hold_count == 0` and `!always_on`:
     - If `breakeven_us > 0`: enter `IDLE_WAIT` and set `idle_deadline_us = now_us + breakeven_us`.
     - If `breakeven_us == 0`: enter `POWERING_DOWN` immediately.
  4. When break-even timer expires (`now_us >= idle_deadline_us`): under `mgr->lock`, re-check `state == IDLE_WAIT && hold_count == 0`. Transition to `POWERING_DOWN`, unlock, invoke lease pre-powerdown quiesce callback (mask/drain IRQs and unmap user MMIO), run steps `step_count-1..0`, release parent holds, then under `mgr->lock` transition to `OFF` and wake any concurrent `hold` waiters (who will immediately power the island back up cleanly).

---

## 4. Failure Paths and Rollback Behaviour

- If step `k` fails with `err` during `POWERING_UP`:
  1. Run `step_down` in reverse order for steps `k-1 .. 0` (respecting shared-step refcounts).
  2. Release any parent island holds acquired for this power-up.
  3. Under `mgr->lock`: set `state = MB_ISLAND_FAILED`, `failed_step = k`, `failed_err = err`, `hold_count = 0`, wake all waiters (who observe `FAILED` and receive `err`).
- Malformed or timed-out SCMI firmware replies are rejected at the edge (`MB_EPROTO` / `MB_ETIMEDOUT`) and trigger the exact same rollback path.
- `mb_island_reset_failed(island_id)` allows explicit recovery (e.g., after controller reset or admin retry), transitioning `FAILED -> OFF`.

---

## 5. Verification Plan

- **Host ASan/UBSan tests (`tests/test_lib.c`):** multi-step recipes, parent/child dependency chains, shared clock/rail refcounting across two islands, break-even cancellation on rapid re-hold, break-even expiry to `OFF`, mid-recipe step-`k` rollback verifying exact reverse undo order and zero leaked shared refs, SCMI reply bounds checks.
- **Stateless model checker (`check/` in `tests/test_models.c`):**
  - `power-island-breakeven-race`: concurrent `hold` vs `release` vs break-even timer firing; planted bug fails to re-check `hold_count == 0` before transitioning `IDLE_WAIT -> POWERING_DOWN` (causing power-down while held!).
  - `power-island-rollback`: concurrent `hold` waiters during failing `POWERING_UP`; planted bug wakes waiters before rollback finishes or forgets to decrement shared step refs.
- **Fuzzer (`tests/fuzz_m7.c`):** 50,000 `libFuzzer` runs on SCMI reply decoder + random island hold/release/tick/fault-injection sequences.
- **Live 3-ISA QEMU verification (`./mb powertest`):** verifies idle islands power off after break-even timer, resume cleanly on demand, survive injected step failure rollback, and report accurate telemetry via `hw.mb.power.*`.

---

## 6. Explicit Non-Goals

- Suspend-to-RAM (S3) wakeup resume across external UEFI firmware (M7 covers full runtime island power-gating and orderly system shutdown/power-off; full S3 resume comes with board-specific ACPI FACS in M10).
- Dynamic recipe rewriting at runtime (recipes are immutable once built from the frozen machine graph).
