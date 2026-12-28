# 04 Power

**Purpose.** Own everything that powers hardware on or off, sets its speed, and keeps it within its thermal envelope. This is the subsystem where ModernBSD departs most freely from FreeBSD.

## What it replaces

FreeBSD splits clocks (`sys/dev/clk`), regulators (`sys/dev/regulator`), resets (`sys/dev/hwreset`), CPU frequency (`cpufreq(4)`), and ACPI power states into separate frameworks. Drivers sequence them manually in attach and usually leave hardware powered until detach, with no unified idle power-down and no cross-engine thermal budgeting.

Because userland expects very little here beyond CPU frequency, thermal sensors, battery/AC, and system sleep, the internal design is clean-slate.

## Three concepts

| Concept | Question answered | Example |
|---|---|---|
| **Island** | May this block's registers be touched? | GPU domain + clocks + rails + reset sequence |
| **Performance domain** | How fast does it run? | CPU cluster or GPU OPP table |
| **Thermal group** | How much combined heat may these produce? | Mac Pro 6,1: 1 CPU + 2 GPUs sharing 1 heatsink and 1 fan |

## Islands

An island is a dependency list, an ordered power-up/down recipe (derived from the machine graph), an authority mode, and a `mb_island_state_t` guarded by the island's mutex. Drivers never see the recipe.

```c
/* [kernel] sketch */
enum mb_power_step_tag : uint8_t {
    MB_PSTEP_DOMAIN = 0,     /* firmware peer domain ID */
    MB_PSTEP_RAIL,           /* regulator microvolt range */
    MB_PSTEP_CLOCK,          /* clock ID + optional Hz */
    MB_PSTEP_RESET,          /* assert / deassert / pulse */
    MB_PSTEP_REG_UPDATE,     /* gated register bit update */
    MB_PSTEP_SETTLE_US,      /* delay in microseconds */
    MB_PSTEP_ACPI_METHOD,    /* peer ACPI method (_PS0, _ON, ...) */
};
```

Shared steps (e.g. one clock feeding two islands) are reference-counted at the step level.

### Access requires power — enforced at compile time

Register accessors in `foundation/` / L3 require a `mb_live_regs_t` handle that carries Clang's `MB_CAPABILITY("power")` token. A driver obtains it only by holding power on its lease's island:

```c
/* [kernel] sketch: scoped power acquisition */
MB_WITH_POWER(lease, sleepable, live) {
    /* Inside this block, 'live' holds the power capability. */
    mb_reg_write32(live, NVME_REG_DOORBELL(q), tail);
}

/* Or for a busy period spanning asynchronous work: */
mb_power_hold_t hold = {};
mb_errno_t err = mb_island_hold(lease, sleepable, &hold);
if (err != MB_OK) {
    return err;
}
/* ... submit work; IRQ handler receives borrowed live handle ... */
mb_island_release(&hold);   /* zeros hold; starts idle break-even timer */
```

- **Zero register access without a live handle:** Calling `mb_reg_read*` / `mb_reg_write*` without holding `live`'s power capability triggers `-Wthread-safety -Werror`.
- **Amortized cost:** Holds are taken per *busy period*, not per register write.
- **Interrupt handlers:** Before an island powers down, its interrupt lines are masked and drained; a running handler receives a borrowed `mb_live_regs_t` proving the block is powered.
- **Always-on blocks:** Their island has an empty recipe; the API is identical and the runtime cost is zero.
- **User MMIO mappings:** Unmapped on all CPUs before step 1 of power-down and refaulted on next touch ([07](07-lifetimes.md)).
- **Rollback on failure:** If step *k* fails during power-up, steps *k-1*..0 undo in reverse, the island enters `MB_ISLAND_FAILED(k, err)`, and all waiters receive `err`.
- **Context safety:** `mb_island_hold` requires `mb_sleepable_t *_Nonnull ctx MB_REQUIRES(ctx)`; calling it from an interrupt handler or under a spinlock fails to compile.

## Performance domains

Each performance domain holds an operating-point (OPP) table and an active ceiling:

- **Inputs:** demand from all engines in the domain ([05](05-execution.md)), thermal group ceiling, and user limits.
- **Output:** selected OPP applied through a registered `mb_actuator_ops_t` peer (SCMI, CPPC, SBI, or kernel-driven clock/rail sequencing).
- **Feedback:** CPU cluster capacity updates immediately so the scheduler avoids placing heavy threads on thermally throttled cores.

## Thermal groups

1. Sensors are polled on an adaptive cadence that tightens near trip points (or driven by hardware thermal interrupts).
2. A deterministic controller converts temperature into a group power budget.
3. The budget splits across CPU clusters, GPUs, NPUs, and VPUs by current demand and policy weight.
4. Fans and active cooling devices are actuators of the thermal group, not independent policies.
5. Critical trip triggers emergency shutdown directly from the thermal path without waiting on drivers.

## Firmware peers

Firmware channels (SCMI mailbox, ACPI methods, PSCI, SBI, RPMh, EC) are L4 peer drivers implementing `const struct mb_actuator_ops` / `mb_peer_ops` defined by L3 Power. Every firmware response is bounds-checked at the edge; timeouts or malformed replies transition affected islands cleanly to `MB_ISLAND_FAILED`.

## System sleep and shutdown

Suspend, resume, reboot, and power-off run the same graph machinery globally: quiesce leases in reverse dependency order, power down every island, then invoke the firmware sleep/reset peer. `reboot(2)`, `shutdown(8)`, `acpiconf(8)`, and `hw.acpi.*` behave as on stock FreeBSD.

## What userland sees

- `dev.cpu.N.freq`, `freq_levels`, `cx_*`, and `powerd(8)` project CPU performance domains (user requests act as policy bounds).
- `hw.acpi.*`, `/dev/acpi` ioctls, `hw.acpi.thermal.*`, `dev.cpu.N.temperature`, battery/AC state, and `devd` events project thermal groups and peers.
- ModernBSD-specific island/budget telemetry lives under a dedicated `sysctl` subtree (`kern.mb.*` / `hw.mb.*`) so it never collides with FreeBSD names.
