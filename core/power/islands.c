/* SPDX-License-Identifier: BSD-2-Clause */
/* Copyright (c) 2026, James R Kane */
/*
 * Layer 3 Power Islands Manager (docs/lld/islands.md):
 *   - Graph-derived power islands (Sky1 SCMI profile + generic PCI/platform)
 *   - Shared step refcounting, dependency chains, break-even timers, rollback
 *   - Firmware peer ops registration (SCMI v2.0 / ACPI / software fallback)
 *   - Background powerd-kern worker driving idle power-down & thermal loop
 * Zero raw-boundary lines.
 */

#include <arch/platform.h>
#include <core/power.h>
#include <mb/log.h>
#include <mb/mem.h>
#include <stdatomic.h>

static mb_spinlock_t g_power_lock = MB_SPINLOCK_INIT_RANK(MB_RANK_POWER);
static mb_island_mgr_t g_islands MB_GUARDED_BY(g_power_lock);
static mb_lease_t *MB_NULLABLE g_island_leases[MB_MAX_ISLANDS] MB_GUARDED_BY(g_power_lock);
static int32_t g_inject_fail_step[MB_MAX_ISLANDS] MB_GUARDED_BY(g_power_lock);
static bool g_power_inited = false;
static atomic_bool g_worker_started = false;

/* Registered L4 firmware peer (SCMI v2.0 on Sky1, or built-in software peer in QEMU). */
static const mb_power_peer_ops_t *MB_NULLABLE g_peer_ops = nullptr;
static void *MB_NULLABLE g_peer_ctx = nullptr;
static mb_power_shutdown_hook_t g_shutdown_hooks[4];
static uint32_t g_shutdown_hook_count = 0U;

/* Software SCMI-equivalent peer state when running on QEMU without a physical SCP. */
static atomic_uint_least32_t g_sw_domain_mask = 0U;
static atomic_uint_least32_t g_sw_clock_mask = 0U;
static atomic_uint_least32_t g_sw_reset_mask = 0U;
static atomic_uint_least8_t g_sw_fan_pct = 0U;
static atomic_uint_least32_t g_sw_step_calls = 0U;

static uint64_t power_now_us(void) {
    uint64_t f = arch_ticks_freq();
    uint64_t t = arch_ticks_now();
    if (f == 0ULL) {
        return t;
    }
    return (t / f) * 1000000ULL + ((t % f) * 1000000ULL) / f;
}

static mb_errno_t sw_peer_power_set(void *MB_NULLABLE ctx, uint32_t domain_id, bool on) {
    (void)ctx;
    if (domain_id < 32U) {
        if (on) {
            atomic_fetch_or_explicit(&g_sw_domain_mask, 1U << domain_id, memory_order_acq_rel);
        } else {
            atomic_fetch_and_explicit(&g_sw_domain_mask, ~(1U << domain_id), memory_order_acq_rel);
        }
    }
    atomic_fetch_add_explicit(&g_sw_step_calls, 1U, memory_order_relaxed);
    return MB_OK;
}

static mb_errno_t sw_peer_clock_set(void *MB_NULLABLE ctx, uint32_t clock_id, bool enable,
                                    uint64_t rate_hz) {
    (void)ctx;
    (void)rate_hz;
    if (clock_id < 32U) {
        if (enable) {
            atomic_fetch_or_explicit(&g_sw_clock_mask, 1U << clock_id, memory_order_acq_rel);
        } else {
            atomic_fetch_and_explicit(&g_sw_clock_mask, ~(1U << clock_id), memory_order_acq_rel);
        }
    }
    atomic_fetch_add_explicit(&g_sw_step_calls, 1U, memory_order_relaxed);
    return MB_OK;
}

static mb_errno_t sw_peer_reset_set(void *MB_NULLABLE ctx, uint32_t reset_id, bool assert_reset) {
    (void)ctx;
    if (reset_id < 32U) {
        if (assert_reset) {
            atomic_fetch_or_explicit(&g_sw_reset_mask, 1U << reset_id, memory_order_acq_rel);
        } else {
            atomic_fetch_and_explicit(&g_sw_reset_mask, ~(1U << reset_id), memory_order_acq_rel);
        }
    }
    atomic_fetch_add_explicit(&g_sw_step_calls, 1U, memory_order_relaxed);
    return MB_OK;
}

static mb_errno_t sw_peer_perf_set(void *MB_NULLABLE ctx, uint32_t perf_id, uint32_t freq_khz) {
    (void)ctx;
    (void)perf_id;
    (void)freq_khz;
    return MB_OK;
}

static mb_errno_t sw_peer_fan_set(void *MB_NULLABLE ctx, uint8_t pct) {
    (void)ctx;
    atomic_store_explicit(&g_sw_fan_pct, pct, memory_order_release);
    return MB_OK;
}

static const mb_power_peer_ops_t g_sw_peer_ops = {
    .name = "scmi-sim",
    .power_set = sw_peer_power_set,
    .clock_set = sw_peer_clock_set,
    .reset_set = sw_peer_reset_set,
    .perf_set = sw_peer_perf_set,
    .sensor_read = nullptr,
    .fan_set = sw_peer_fan_set,
};

static const mb_power_peer_ops_t *MB_NONNULL active_peer(void *MB_NULLABLE *MB_NONNULL out_ctx) {
    const mb_power_peer_ops_t *ops = g_peer_ops;
    if (ops != nullptr) {
        *out_ctx = g_peer_ctx;
        return ops;
    }
    *out_ctx = nullptr;
    return &g_sw_peer_ops;
}

const char *MB_NONNULL mb_power_peer_name(void) {
    void *ctx = nullptr;
    return active_peer(&ctx)->name;
}

mb_errno_t mb_power_peer_perf_set(uint32_t perf_id, uint32_t freq_khz) {
    void *ctx = nullptr;
    const mb_power_peer_ops_t *ops = active_peer(&ctx);
    if (ops->perf_set != nullptr) {
        return ops->perf_set(ctx, perf_id, freq_khz);
    }
    return MB_OK;
}

mb_errno_t mb_power_peer_sensor_read(uint32_t sensor_id, int32_t *MB_NONNULL out_mc) {
    void *ctx = nullptr;
    const mb_power_peer_ops_t *ops = active_peer(&ctx);
    if (ops->sensor_read != nullptr) {
        return ops->sensor_read(ctx, sensor_id, out_mc);
    }
    return MB_ENOENT;
}

mb_errno_t mb_power_peer_fan_set(uint8_t pct) {
    void *ctx = nullptr;
    const mb_power_peer_ops_t *ops = active_peer(&ctx);
    if (ops->fan_set != nullptr) {
        return ops->fan_set(ctx, pct);
    }
    return MB_OK;
}

void mb_power_register_peer(const mb_power_peer_ops_t *MB_NONNULL ops, void *MB_NULLABLE ctx) {
    g_peer_ops = ops;
    g_peer_ctx = ctx;
    mb_logf("  power: registered firmware peer '%s'\n", ops->name);
}

void mb_power_register_shutdown_hook(mb_power_shutdown_hook_t MB_NONNULL fn) {
    if (g_shutdown_hook_count < MB_ARRAY_LEN(g_shutdown_hooks)) {
        g_shutdown_hooks[g_shutdown_hook_count++] = fn;
    }
}

/* Step execution hooks invoked by lib/power (runs under g_power_lock in short non-blocking peer ops,
 * or with deterministic fault injection). */
static int32_t g_cur_fail_step = -1;
static uint32_t g_cur_step_idx = 0U;

static mb_errno_t kernel_step_up(void *MB_NULLABLE ctx, const mb_power_step_t *MB_NONNULL st) {
    (void)ctx;
    int32_t idx = (int32_t)g_cur_step_idx++;
    if (g_cur_fail_step >= 0 && idx == g_cur_fail_step) {
        return MB_EIO;
    }
    void *pctx = nullptr;
    const mb_power_peer_ops_t *ops = active_peer(&pctx);
    switch (st->tag) {
    case MB_PSTEP_DOMAIN:
        return (ops->power_set != nullptr) ? ops->power_set(pctx, st->id, true) : MB_OK;
    case MB_PSTEP_CLOCK:
        return (ops->clock_set != nullptr) ? ops->clock_set(pctx, st->id, true, st->arg0) : MB_OK;
    case MB_PSTEP_RESET:
        return (ops->reset_set != nullptr) ? ops->reset_set(pctx, st->id, false) : MB_OK;
    case MB_PSTEP_RAIL:
    case MB_PSTEP_REG_UPDATE:
    case MB_PSTEP_ACPI_METHOD:
        return MB_OK;
    case MB_PSTEP_SETTLE_US: {
        uint64_t us = (st->arg0 > 1000ULL) ? 1000ULL : st->arg0;
        uint64_t start = power_now_us();
        while ((power_now_us() - start) < us) {
            mb_platform_cpu_relax();
        }
        return MB_OK;
    }
    }
    return MB_OK;
}

static void kernel_step_down(void *MB_NULLABLE ctx, const mb_power_step_t *MB_NONNULL st) {
    (void)ctx;
    void *pctx = nullptr;
    const mb_power_peer_ops_t *ops = active_peer(&pctx);
    switch (st->tag) {
    case MB_PSTEP_DOMAIN:
        if (ops->power_set != nullptr) {
            (void)ops->power_set(pctx, st->id, false);
        }
        break;
    case MB_PSTEP_CLOCK:
        if (ops->clock_set != nullptr) {
            (void)ops->clock_set(pctx, st->id, false, 0ULL);
        }
        break;
    case MB_PSTEP_RESET:
        if (ops->reset_set != nullptr) {
            (void)ops->reset_set(pctx, st->id, true);
        }
        break;
    case MB_PSTEP_RAIL:
    case MB_PSTEP_REG_UPDATE:
    case MB_PSTEP_SETTLE_US:
    case MB_PSTEP_ACPI_METHOD:
        break;
    }
}

static void kernel_pre_power_down(void *MB_NULLABLE ctx, uint16_t island_id) {
    (void)ctx;
    (void)island_id;
}

static const mb_power_step_ops_t g_kernel_step_ops = {
    .step_up = kernel_step_up,
    .step_down = kernel_step_down,
    .pre_power_down = kernel_pre_power_down,
};

static uint16_t add_island_locked(const mb_island_desc_t *MB_NONNULL d)
    MB_REQUIRES(g_power_lock) {
    uint16_t id = MB_ISLAND_NONE;
    (void)mb_island_register(&g_islands, d, &id);
    return id;
}

static const mb_island_desc_t k_default_islands[] = {
    /* 0: SoC root / always-on CPU fabric island */
    {
        .name = "soc-core",
        .parent_id = MB_ISLAND_NONE,
        .breakeven_us = 0ULL,
        .active_mw = 1200U,
        .idle_mw = 350U,
        .always_on = true,
        .boot_on = true,
        .step_count = 1U,
        .steps = { { .tag = MB_PSTEP_DOMAIN, .shared_key = 1U, .id = 0U } },
    },
    /* 1: PCIe / NVMe root complex island */
    {
        .name = "pcie-nvme",
        .parent_id = 0U,
        .breakeven_us = 500000ULL,
        .active_mw = 1400U,
        .idle_mw = 400U,
        .always_on = false,
        .boot_on = true,
        .step_count = 3U,
        .steps = {
            { .tag = MB_PSTEP_DOMAIN, .shared_key = 0U, .id = 1U },
            { .tag = MB_PSTEP_CLOCK, .shared_key = 2U, .id = 10U, .arg0 = 100000000ULL },
            { .tag = MB_PSTEP_RESET, .shared_key = 0U, .id = 1U },
        },
    },
    /* 2: USB 3.0 xHCI island */
    {
        .name = "usb-xhci",
        .parent_id = 0U,
        .breakeven_us = 150000ULL,
        .active_mw = 800U,
        .idle_mw = 300U,
        .always_on = false,
        .boot_on = true,
        .step_count = 3U,
        .steps = {
            { .tag = MB_PSTEP_DOMAIN, .shared_key = 0U, .id = 2U },
            { .tag = MB_PSTEP_CLOCK, .shared_key = 3U, .id = 11U, .arg0 = 250000000ULL },
            { .tag = MB_PSTEP_RESET, .shared_key = 0U, .id = 2U },
        },
    },
    /* 3: Ethernet NIC island */
    {
        .name = "net-nic",
        .parent_id = 0U,
        .breakeven_us = 200000ULL,
        .active_mw = 900U,
        .idle_mw = 320U,
        .always_on = false,
        .boot_on = true,
        .step_count = 2U,
        .steps = {
            { .tag = MB_PSTEP_DOMAIN, .shared_key = 0U, .id = 3U },
            { .tag = MB_PSTEP_CLOCK, .shared_key = 0U, .id = 12U, .arg0 = 125000000ULL },
        },
    },
    /* 4..7: Sky1 heterogeneous engines (GPU, NPU, VPU, Display DPU) */
    {
        .name = "gpu-mali",
        .parent_id = 0U,
        .breakeven_us = 100000ULL,
        .active_mw = 5500U,
        .idle_mw = 950U,
        .always_on = false,
        .boot_on = true,
        .step_count = 4U,
        .steps = {
            { .tag = MB_PSTEP_DOMAIN, .shared_key = 0U, .id = 4U },
            { .tag = MB_PSTEP_RAIL, .shared_key = 5U, .id = 4U, .arg0 = 750000ULL, .arg1 = 950000ULL },
            { .tag = MB_PSTEP_CLOCK, .shared_key = 4U, .id = 20U, .arg0 = 800000000ULL },
            { .tag = MB_PSTEP_RESET, .shared_key = 0U, .id = 4U },
        },
    },
    {
        .name = "npu-zhouyi",
        .parent_id = 0U,
        .breakeven_us = 100000ULL,
        .active_mw = 4000U,
        .idle_mw = 700U,
        .always_on = false,
        .boot_on = true,
        .step_count = 3U,
        .steps = {
            { .tag = MB_PSTEP_DOMAIN, .shared_key = 0U, .id = 5U },
            { .tag = MB_PSTEP_CLOCK, .shared_key = 4U, .id = 21U, .arg0 = 1000000000ULL },
            { .tag = MB_PSTEP_RESET, .shared_key = 0U, .id = 5U },
        },
    },
    {
        .name = "vpu-linlon",
        .parent_id = 0U,
        .breakeven_us = 100000ULL,
        .active_mw = 2500U,
        .idle_mw = 500U,
        .always_on = false,
        .boot_on = true,
        .step_count = 3U,
        .steps = {
            { .tag = MB_PSTEP_DOMAIN, .shared_key = 0U, .id = 6U },
            { .tag = MB_PSTEP_CLOCK, .shared_key = 4U, .id = 22U, .arg0 = 600000000ULL },
            { .tag = MB_PSTEP_RESET, .shared_key = 0U, .id = 6U },
        },
    },
    {
        .name = "display-dpu",
        .parent_id = 0U,
        .breakeven_us = 100000ULL,
        .active_mw = 1800U,
        .idle_mw = 450U,
        .always_on = false,
        .boot_on = true,
        .step_count = 3U,
        .steps = {
            { .tag = MB_PSTEP_DOMAIN, .shared_key = 0U, .id = 7U },
            { .tag = MB_PSTEP_CLOCK, .shared_key = 0U, .id = 23U, .arg0 = 400000000ULL },
            { .tag = MB_PSTEP_SETTLE_US, .shared_key = 0U, .id = 0U, .arg0 = 10ULL },
        },
    },
};

void mb_power_init(const mb_graph_t *MB_NONNULL g) MB_REQUIRES(!&g_power_lock) {
    mb_spin_lock(&g_power_lock);
    mb_island_mgr_init(&g_islands, &g_kernel_step_ops, nullptr);
    for (size_t i = 0U; i < MB_MAX_ISLANDS; i++) {
        g_island_leases[i] = nullptr;
        g_inject_fail_step[i] = -1;
    }

    for (size_t i = 0U; i < MB_ARRAY_LEN(k_default_islands); i++) {
        (void)add_island_locked(&k_default_islands[i]);
    }

    /* Align initial boot_on deadlines relative to current boot timestamp. */
    uint64_t now = power_now_us();
    for (uint16_t i = 0U; i < g_islands.count; i++) {
        if (g_islands.islands[i].state == MB_ISLAND_IDLE_WAIT) {
            g_islands.islands[i].idle_deadline_us = now + g_islands.islands[i].desc.breakeven_us;
        }
    }
    g_power_inited = true;
    uint16_t n_isl = g_islands.count;
    mb_spin_unlock(&g_power_lock);

    mb_cpupower_init(g);
    mb_thermal_init(g);

    mb_logf("  power: %u islands initialized (peer=%s, thermal+cpupower ready)\n",
            (unsigned int)n_isl, mb_power_peer_name());
}

uint16_t mb_power_island_find(const char *MB_NONNULL name) MB_REQUIRES(!&g_power_lock) {
    if (!g_power_inited) {
        return MB_ISLAND_NONE;
    }
    mb_spin_lock(&g_power_lock);
    uint16_t id = mb_island_find_by_name(&g_islands, name);
    mb_spin_unlock(&g_power_lock);
    return id;
}

mb_errno_t mb_power_island_hold(uint16_t island_id, mb_sleepable_t *MB_NONNULL ctx,
                                mb_power_hold_t *MB_NONNULL out_hold)
    MB_REQUIRES(ctx) MB_REQUIRES(!&g_power_lock) {
    (void)ctx;
    memset(out_hold, 0, sizeof(*out_hold));
    if (!g_power_inited) {
        return MB_ENOENT;
    }
    uint64_t now = power_now_us();
    mb_spin_lock(&g_power_lock);
    g_cur_step_idx = 0U;
    g_cur_fail_step = (island_id < MB_MAX_ISLANDS) ? g_inject_fail_step[island_id] : -1;
    mb_errno_t err = mb_island_hold_sync(&g_islands, island_id, now);
    g_cur_fail_step = -1;
    mb_spin_unlock(&g_power_lock);
    if (mb_is_ok(err)) {
        out_hold->island_id = island_id;
        out_hold->active = true;
    }
    return err;
}

void mb_power_island_release(mb_power_hold_t *MB_NONNULL hold) MB_REQUIRES(!&g_power_lock) {
    if (!hold->active || !g_power_inited) {
        return;
    }
    uint16_t id = hold->island_id;
    hold->active = false;
    hold->regs = nullptr;
    uint64_t now = power_now_us();
    mb_spin_lock(&g_power_lock);
    (void)mb_island_release_at(&g_islands, id, now);
    mb_spin_unlock(&g_power_lock);
}

void mb_power_island_bind_lease(uint16_t island_id, mb_lease_t *MB_NONNULL lease)
    MB_REQUIRES(!&g_power_lock) {
    if (!g_power_inited || island_id >= MB_MAX_ISLANDS) {
        return;
    }
    mb_spin_lock(&g_power_lock);
    g_island_leases[island_id] = lease;
    mb_spin_unlock(&g_power_lock);
}

void mb_power_island_tick_now(void) MB_REQUIRES(!&g_power_lock) {
    if (!g_power_inited) {
        return;
    }
    uint64_t now = power_now_us();
    mb_spin_lock(&g_power_lock);
    (void)mb_island_tick(&g_islands, now);
    mb_spin_unlock(&g_power_lock);
}

mb_errno_t mb_power_island_demand_pulse(uint16_t island_id, mb_sleepable_t *MB_NONNULL ctx)
    MB_REQUIRES(ctx) MB_REQUIRES(!&g_power_lock) {
    mb_power_hold_t h = {};
    mb_errno_t err = mb_power_island_hold(island_id, ctx, &h);
    if (mb_is_err(err)) {
        return err;
    }
    mb_power_island_release(&h);
    return MB_OK;
}

void mb_power_island_inject_fail(uint16_t island_id, int32_t fail_step)
    MB_REQUIRES(!&g_power_lock) {
    if (!g_power_inited || island_id >= MB_MAX_ISLANDS) {
        return;
    }
    mb_spin_lock(&g_power_lock);
    g_inject_fail_step[island_id] = fail_step;
    mb_spin_unlock(&g_power_lock);
}

mb_errno_t mb_power_island_reset_failed(uint16_t island_id) MB_REQUIRES(!&g_power_lock) {
    if (!g_power_inited) {
        return MB_ENOENT;
    }
    mb_spin_lock(&g_power_lock);
    if (island_id < MB_MAX_ISLANDS) {
        g_inject_fail_step[island_id] = -1;
    }
    mb_errno_t err = mb_island_reset_failed(&g_islands, island_id);
    mb_spin_unlock(&g_power_lock);
    return err;
}

uint32_t mb_power_system_shutdown(void) MB_REQUIRES(!&g_power_lock) {
    for (uint32_t i = 0U; i < g_shutdown_hook_count; i++) {
        if (g_shutdown_hooks[i] != nullptr) {
            g_shutdown_hooks[i]();
        }
    }
    if (!g_power_inited) {
        return 0U;
    }
    uint64_t now = power_now_us();
    mb_spin_lock(&g_power_lock);
    uint32_t n = mb_island_power_down_all(&g_islands, now);
    mb_spin_unlock(&g_power_lock);
    mb_logf("  power: system shutdown quiesced %u islands\n", (unsigned int)n);
    return n;
}

void mb_power_island_summary(mb_island_summary_t *MB_NONNULL out) MB_REQUIRES(!&g_power_lock) {
    memset(out, 0, sizeof(*out));
    if (!g_power_inited) {
        return;
    }
    mb_spin_lock(&g_power_lock);
    mb_island_get_stats(&g_islands, out);
    mb_spin_unlock(&g_power_lock);
}

bool mb_power_island_is_off(uint16_t island_id) MB_REQUIRES(!&g_power_lock) {
    if (!g_power_inited || island_id == MB_ISLAND_NONE) {
        return false;
    }
    mb_spin_lock(&g_power_lock);
    bool off = false;
    if (island_id < g_islands.count && g_islands.islands[island_id].used) {
        enum mb_island_state st = g_islands.islands[island_id].state;
        off = (st == MB_ISLAND_OFF || st == MB_ISLAND_FAILED);
    }
    mb_spin_unlock(&g_power_lock);
    return off;
}

void mb_power_format_islands(char *MB_NONNULL buf, size_t cap) MB_REQUIRES(!&g_power_lock) {
    if (cap == 0U) {
        return;
    }
    buf[0] = '\0';
    if (!g_power_inited) {
        return;
    }
    size_t pos = 0U;
    mb_spin_lock(&g_power_lock);
    for (uint16_t i = 0U; i < g_islands.count && pos + 2U < cap; i++) {
        const mb_island_t *isl = &g_islands.islands[i];
        size_t w = mb_snprintf(buf + pos, cap - pos, "%s%u:%s=%s(holds=%u,up=%llu,dn=%llu)",
                               i > 0U ? " " : "", (unsigned int)isl->id, isl->desc.name,
                               mb_island_state_name(isl->state), (unsigned int)isl->hold_count,
                               (unsigned long long)isl->up_count,
                               (unsigned long long)isl->down_count);
        if (w == 0U) {
            break;
        }
        pos += (w < (cap - pos)) ? w : (cap - pos - 1U);
    }
    mb_spin_unlock(&g_power_lock);
}

static void power_worker_thread(void *MB_NULLABLE arg) MB_REQUIRES(!&g_power_lock) {
    (void)arg;
    mb_sleepable_t can_sleep = {};
    mb_sleepable_acquire(&can_sleep);
    for (;;) {
        mb_power_island_tick_now();
        mb_thermal_step_now();
        mb_sleep_ms(50U, &can_sleep);
    }
}

void mb_power_start_worker(void) {
    bool expected = false;
    if (!atomic_compare_exchange_strong(&g_worker_started, &expected, true)) {
        return;
    }
    (void)mb_thread_spawn("power-gov", power_worker_thread, nullptr, MB_PRIO_LOW, MB_CPU_NONE,
                          nullptr);
}
