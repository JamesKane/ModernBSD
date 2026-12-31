# LLD: Qualcomm SC8280XP Firmware & Power Services (`qualcomm-services`)

*Accepted on 2026-12-31.* Milestone: M10 (Remaining boards — Radxa Dragon Q8B / Qualcomm SC8280XP).
High-level designs: [03 Machine graph](../design/03-machine-graph.md), [04 Power](../design/04-power.md), [07 Lifetimes](../design/07-lifetimes.md).
Clean-room hardware reference: `../chinese-wall/specs/qcom-sc8280xp/` (01–04).

**Purpose.** Define ModernBSD's clean-room, zero-raw Layer 2/4 Qualcomm SC8280XP platform services stack for the Radxa Dragon Q8B (Snapdragon 8cx Gen 3, `soc_id = 449`):
1. **Command DB (`0x80860000`)** — immutable firmware resource directory mapping 8-byte ASCII names (`cx.lvl`, `mx.lvl`, `gfx.lvl`, `SH0`, ...) to 20-bit RPMh hardware addresses and auxiliary corner/clock tables.
2. **RPMh Apps RSC (`0x18220000`, DRV 2)** — active-only TCS (`AMC`) hardware voter for ARC power rails, VRM regulators, and BCM bus clocks, exposed as an L3 `mb_power_peer_ops_t` (`"qcom-rpmh"`).
3. **TrustZone SCM SMC64 & PAS** — ARM SMCCC 64-bit SiP firmware conduit (`0x4200xxxx` / `0xC200xxxx`) with interrupted-call retry (`x0 == 1`) and Peripheral Authentication Service lifecycle (`ADSP=1`, `GPU_ZAP=13`, `NSP0=18`).
4. **TCSR Hardware Mutex (`0x01f40000`) & SMEM v12 (`0x80900000`)** — hardware spinlock 3 (`0x01f43000`), `$TOC` / `SIII` / `$PRT` dual-heap partition parser/allocator, item `137` (`socinfo`), and GLINK native ring items `478`–`480`.
5. **IPCC (`0x00408000`) & GLINK SMEM Native Transport** — bidirectional packetized virtual channel codec (`VERSION`, `OPEN`, `OPEN_ACK`, `TX_DATA`, `RX_DONE`, `CLOSE`) for `"IPCRTR"` (QRTR) and `"PMIC_RTR_ADSP_APPS"` (USB-C PD / DP Altmode).
6. **EPSS CPU DVFS (`0x18591000` Silver / `0x18592000` Gold) & TSENS v2 (`tsens0`–`tsens3`, 46 sensors)** — direct hardware frequency scaling and thermal monitoring bypassing Windows ACPI `_SB.PEP0` (`QCOM0617`).

---

## 1. Architecture & Layer Placement

| Layer | Module | Raw Lines | Responsibility |
|---|---|---|---|
| **L1 (`arch/`)** | `arch/src/platform_hw.c` | Counted in `raw-boundary.tsv` | `arch_smc_call6()` ARM64 SMCCC `x0..x6` conduit (stubbed to `-4` / `NOT_SUPPORTED` on `amd64`/`riscv64` and non-EL3 QEMU) |
| **L2 (`lib/`)** | `lib/include/lib/qcom.h`, `lib/src/qcom.c` | **0** | Pure, zero-heap parsers, encoders, validators, and state machines for Command DB, RPMh TCS AMC + VRM collision detection, SCM SMC64 FNID/arginfo, SMEM v12 `$TOC`/`$PRT`/`socinfo`, GLINK packet & ring framing, EPSS 40-entry LUT parser, and TSENS v2 12-bit signed deci-Celsius decoder |
| **L2 (`machine/`)** | `machine/src/{acpi,fdt,corrections}.c` | **0** | Detects Radxa Dragon Q8B / SC8280XP via ACPI OEM `"QCOM"` / `_HID QCOM0617` or FDT `qcom,sc8280xp` / `radxa,dragon-q8b`; injects Silver (4× cap=680) + Gold (4× cap=1024) asymmetric CPU capacities and SC8280XP hardware blocks (RPMh RSC, Command DB, SMEM, TCSR, IPCC, EPSS0/1, TSENS0–3, GENI UART) |
| **L3 (`core/`)** | `core/power/{islands,thermal}.c`, `core/exec/sysctl.c` | **0** | Consumes L4 `"qcom-rpmh"` `mb_power_peer_ops_t` for domain/perf/sensor operations and hosts dynamic lease-backed `hw.qcom.*` sysctls |
| **L4 (`drivers/`)** | `drivers/include/drivers/qcom.h`, `drivers/src/qcom.c` | **0** | Zero-raw Qualcomm Services orchestrator under a dedicated lease; binds real MMIO/SMEM windows when present on SC8280XP metal or deterministic clean-room simulated SC8280XP Command DB/SMEM/EPSS/TSENS/RPMh backing in QEMU; registers `"qcom-rpmh"` power peer and `hw.qcom.*` sysctls |

---

## 2. C23 Types and Tagged States (`lib/include/lib/qcom.h`)

```c
enum mb_qcom_cmd_db_slave : uint8_t {
    MB_QCOM_SLV_INVALID = 0,
    MB_QCOM_SLV_ARC = 3, /* Power domain rails (cx.lvl, mx.lvl, gfx.lvl, ...) */
    MB_QCOM_SLV_VRM = 4, /* PMIC voltage regulators (4 contiguous 4-byte addrs) */
    MB_QCOM_SLV_BCM = 5, /* Bus clock managers (MC0, SH0, MM0, ...) */
};

enum mb_qcom_rpmh_tcs_state : uint8_t {
    MB_QCOM_TCS_IDLE = 0,
    MB_QCOM_TCS_ARMED = 1,
    MB_QCOM_TCS_INFLIGHT = 2,
    MB_QCOM_TCS_TIMED_OUT = 3,
};

enum mb_qcom_pas_state : uint8_t {
    MB_QCOM_PAS_OFF = 0,
    MB_QCOM_PAS_INIT_IMAGE = 1,
    MB_QCOM_PAS_MEM_READY = 2,
    MB_QCOM_PAS_RUNNING = 3,
    MB_QCOM_PAS_FAILED = 4,
};

enum mb_qcom_glink_ch_state : uint8_t {
    MB_QCOM_GLINK_CLOSED = 0,
    MB_QCOM_GLINK_LOCAL_OPEN = 1,
    MB_QCOM_GLINK_OPEN = 2,
    MB_QCOM_GLINK_CLOSING = 3,
};
```

### Key Data Structures

- **Command DB (`mb_qcom_cmd_db_entry_t`):** `name[9]` (NUL-terminated copy of 8-byte ASCII key), `slave_id` (`enum mb_qcom_cmd_db_slave`), `addr` (20-bit RPMh hardware address), `aux_len` (`<= 32`), `aux[32]`.
  - `mb_qcom_cmd_db_validate(mb_span_t blob)` checks `version == 1`, `magic == 0x0C0330DB`, and bounds on every slave header (`header_offset`, `data_offset`, `cnt`).
  - `mb_qcom_cmd_db_lookup(mb_span_t blob, const char *name, mb_qcom_cmd_db_entry_t *out)` resolves any 1–8 char name cleanly without heap allocation.
  - `mb_qcom_arc_vlvl_to_hlvl(const mb_qcom_cmd_db_entry_t *entry, uint16_t req_vlvl, uint32_t *out_hlvl)` maps requested corner (`vlvl`) to hardware level index `hlvl` (`0..15`), strictly skipping `RETENTION` (`vlvl == 16`) for operational requests (`req_vlvl > 16`) and returning `hlvl = 0` for `req_vlvl == 0` (off).
- **RPMh Active TCS (`mb_qcom_rpmh_ctrl_t`):** tracks `TCS 0` and `TCS 1` (`MB_QCOM_RPMH_ACTIVE_TCS = 2`), up to 16 commands per TCS.
  - **Resource Collision Invariant (Hardware Mandate):** `mb_qcom_rpmh_addr_conflicts(addr_a, addr_b)` returns `true` if `addr_a == addr_b` OR both are VRM (`(addr >> 16) == 4`) and share `(addr & 0xffff0U)`. A new AMC transfer MUST NOT be armed onto TCS `m` if the peer active TCS currently has an in-flight command colliding on any target address; caller receives `MB_EBUSY` and serializes until completion.
  - **AMC Control Sequence:** clear `TRIGGER` (bit 24) with readback sync -> clear `ENABLE` (bit 16) with readback sync -> set `ENABLE` (bit 16) with readback sync -> set `ENABLE | TRIGGER` (`0x01010000`).
- **SCM SMC64 (`mb_qcom_scm_req_t`):**
  - `mb_qcom_scm_fnid(bool atomic, uint8_t svc, uint8_t cmd)` produces `((atomic ? 1U : 0U) << 31) | (1U << 30) | (2U << 24) | (svc << 8) | cmd`.
  - `mb_qcom_scm_arginfo(uint8_t nargs, const uint8_t types[])` encodes bits `[3:0]` = `nargs` (`<= 10`) and 2-bit types in `[5+2i : 4+2i]`.
  - `mb_qcom_scm_status_to_errno(int32_t scm_rc)` maps `0 -> MB_OK`, `-2 -> MB_EINVAL`, `-3 -> MB_EFAULT`, `-4 -> MB_ENOTSUP`, `-5 -> MB_ENOMEM`, `-12 -> MB_EBUSY`, `1 -> MB_EAGAIN` (interrupted: re-issue with `x0 = 1, x6 = returned x6`).
- **SMEM v12 (`mb_qcom_smem_info_t`, `mb_qcom_socinfo_t`):**
  - Validates global header (`initialized == 1`, `(version[7] >> 16) == 12`) and `$TOC` at `smem_size - 4096` (`magic == "$TOC"`, `version == 1`), plus trailing `SIII` descriptor.
  - Walks private `$PRT` (`magic == "$PRT"`) uncached heap (upward from `+0x20` to `offset_free_uncached`, checking `canary == 0xA5A5`) and cached heap (downward from `size` to `offset_free_cached`), enforcing strict bounds so malformed/corrupted firmware memory never overruns.
  - Decodes item `137` (`socinfo`, `id == 449` for SC8280XP).
- **GLINK Native SMEM (`mb_qcom_glink_hdr_t`, `mb_qcom_glink_ring_t`):**
  - 16-byte command header (`cmd`, `param1`, `param2`, `param3`, `param4`) aligned to 8-byte boundaries in a power-of-2 ring buffer (`16384` bytes).
  - Pure push/pop helpers advance `head`/`tail` modulo `ring_size` with wrap-around splitting and strict free/used byte checks.
- **EPSS CPU DVFS (`mb_qcom_epss_lut_t`):**
  - Parses up to 40 pairs `(freq_word, volt_word)` stopping when `i > 0 && freq_word[i] == freq_word[i-1]`.
  - Applies the SC8280XP hardware rule: when `LUT_SRC` (bit 30) is `0`, `freq_khz = 300000` regardless of `L_VAL`; when `LUT_SRC` is `1`, `freq_khz = (word & 0xff) * 19200`.
- **TSENS v2 (`mb_qcom_tsens_sample_t`):**
  - Checks `TM_SN_STATUS` bit 21 (`VALID`); sign-extends bits `[11:0]` from 12-bit two's complement deci-Celsius and multiplies by `100` to produce `temp_mc` (millidegrees Celsius). Rejects out-of-range readings (`< -40000` or `> 150000 m°C`) as `MB_ERANGE`.

---

## 3. Ownership, Lifetimes, and Lock-Rank Ordering

- All SC8280XP MMIO windows (Command DB, Apps RSC DRV 2, TCSR Mutex, SMEM, IPCC, EPSS0/1, TSENS0–3) are granted under a single child lease (`"qcom-services"`) beneath `"platform-bus"`.
- Lock ranks (`foundation/include/mb/sync.h`):
  - `MB_RANK_QCOM = 35` (peer to `MB_RANK_PLATFORM`, `MB_RANK_SPACEMIT`; strictly below `MB_RANK_POWER = 38`? Wait: `mb_power_register_peer` callbacks are invoked FROM `core/power/islands.c` while `g_power_lock` (`MB_RANK_POWER = 38`) or outside `g_therm_lock` (`MB_RANK_THERMAL = 29`) is held! Therefore **`MB_RANK_QCOM` MUST BE `39` (strictly greater than `MB_RANK_POWER = 38` and `MB_RANK_THERMAL = 29`, and below `MB_RANK_ZONE = 40`)**, OR peer callbacks acquire `g_qcom.lock` at rank `39` so `g_power_lock (38) -> g_qcom.lock (39)` NEVER violates WITNESS lock-rank ordering!).
  - Let's verify that! `MB_RANK_THERMAL = 29 < MB_RANK_POWER = 38 < MB_RANK_QCOM = 39 < MB_RANK_ZONE = 40`.
  - TCSR hardware mutex 3 (`0x01f43000`) is acquired only inside `g_qcom.lock` with a bounded retry loop (never spinning infinitely if a coprocessor hangs) and released with a write barrier before unlocking `g_qcom.lock`.
- Lease teardown: unregisters dynamic `hw.qcom.*` sysctls, marks services inactive, and settles all MMIO grants cleanly (`ledger_rem == 0`).

---

## 4. Failure Handling

- **Command DB corrupt / bad magic / truncated:** `mb_qcom_cmd_db_validate()` returns `MB_EINVAL`; driver refuses to issue RPMh votes to unverified addresses and leaves the software/fallback peer intact.
- **RPMh TCS timeout or busy:** If an AMC transfer does not assert `RSC_DRV_IRQ_STATUS` within bounded poll/wait, TCS enters `MB_QCOM_TCS_TIMED_OUT`, `mb_qcom_rpmh_complete()` releases the slot cleanly, and the power island transitions to `MB_ISLAND_FAILED` via L3 rollback (never hanging the caller).
- **SCM busy (`-12`) or interrupted (`1`):** Interrupted calls re-issue with returned `x6`; busy calls retry with bounded backoff; unsupported calls (`-4`) return `MB_ENOTSUP` cleanly. PAS boot (`INIT_IMAGE -> MEM_SETUP -> AUTH_AND_RESET`) never depends on `PAS_IS_SUPPORTED` (per Dragon Q8B empirical hardware erratum) and calls `PAS_SHUTDOWN` on partial failure.
- **SMEM corruption (`canary != 0xA5A5` or offset overflow):** Walker aborts immediately with `MB_EPROTO` instead of looping or reading out of bounds.
- **TSENS invalid / stuck reading:** After 3 retries with `VALID == 0`, returns `MB_EAGAIN`; L3 thermal fail-safe treats repeated sensor faults conservatively.

---

## 5. Verification Plan

1. **Host ASan/UBSan tests (`tests/test_lib.c`, `tests/test_machine.c`):**
   - Synthetic Dragon Q8B Command DB (`cx.lvl`, `mx.lvl`, `gfx.lvl`, `SH0`, VRM regulator) lookup, ARC `vlvl -> hlvl` corner resolution (verifying `RETENTION=16` is skipped and `gfx.lvl` has no retention level), RPMh TCS AMC collision detection across VRM 4-address groups, SCM SMC64 FNID/arginfo/status, SMEM v12 `$TOC`/`$PRT` dual-heap allocation + lookup + `socinfo=449`, GLINK ring wrap-around packet codec, EPSS 21-step Silver/Gold LUT parsing (including `SRC=0 -> 300 MHz`), and TSENS v2 negative/positive/invalid readings.
   - Dragon Q8B ACPI (`QCOM`) & FDT (`radxa,dragon-q8b` / `qcom,sc8280xp`) machine-graph correction tests verifying asymmetric 4× Silver + 4× Gold clusters and SC8280XP blocks.
2. **Stateless concurrency model (`check/` in `tests/test_models.c`):**
   - `qcom-rpmh-tcs`: two threads concurrently voting on colliding VRM addresses (`0x40010` and `0x40014`) + IRQ completion handler across TCS 0/1; planted bug checks exact address equality instead of VRM 16-byte group masking (`addr & 0xffff0`), allowing two simultaneous in-flight writes to the same PMIC regulator!
3. **Fuzzer (`tests/fuzz_m10.c`, 50,000 runs under ASan/UBSan):**
   - Fuzzes Command DB parser, SMEM v12 `$TOC`/`$PRT` walker, GLINK ring decoder, EPSS LUT parser, TSENS decoder, and SC8280XP FDT/ACPI graphs.
4. **Live 3-ISA QEMU end-to-end (`./mb m10test`):**
   - Exercises live `hw.qcom.*` dynamic sysctls and `hw.qcom.selftest` verifying Command DB lookup, RPMh active TCS ARC/VRM/BCM transactions + collision rejection, SMEM v12 `soc_id=449`, GLINK `"IPCRTR"` + `"PMIC_RTR_ADSP_APPS"` loopback frame round-trip, EPSS Silver/Gold OPP selection, and TSENS v2 temperature readings.

---

## 6. Explicit Non-Goals

- Adreno 690 GPU / GMU / MDSS display driver (Track G6, `docs/lld/adreno.md`).
- AudioReach SoundWire / WCD9385 codec DSP routing (requires live ADSP firmware blob `qcadsp8280.mbn` loaded from userland).
- Legacy RPM (pre-RPMh SMD/MPM) SoCs.
