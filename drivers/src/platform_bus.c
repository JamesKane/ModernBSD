/* SPDX-License-Identifier: BSD-2-Clause */
/* Copyright (c) 2026, James R Kane */
/*
 * Layer 4 Zero-Raw Platform Bus Drivers: DesignWare APB I2C, PL061/DW-APB GPIO,
 * UART inventory, MMIO SDHCI binding, and minimal SCMI v2.0 mailbox peer.
 * Zero raw-boundary lines.
 */

#include <arch/platform.h>
#include <core/lease.h>
#include <core/power.h>
#include <drivers/asmc.h>
#include <drivers/b650e.h>
#include <drivers/jh7110.h>
#include <drivers/platform.h>
#include <drivers/qcom.h>
#include <drivers/sdhci.h>
#include <drivers/spacemit.h>
#include <lib/power.h>
#include <mb/log.h>
#include <mb/mem.h>
#include <mb/mmio.h>
#include <stdatomic.h>

constexpr size_t PLAT_MAX_I2C = 8U;
constexpr size_t PLAT_MAX_GPIO = 8U;

typedef struct {
    bool active;
    mb_live_regs_t regs;
    mb_spinlock_t lock;
} plat_i2c_t;

typedef struct {
    bool active;
    bool is_pl061;
    mb_live_regs_t regs;
    mb_spinlock_t lock;
} plat_gpio_t;

typedef struct {
    bool active;
    mb_live_regs_t shmem;
    mb_live_regs_t doorbell;
    bool has_doorbell;
    mb_spinlock_t lock;
    uint16_t token;
    char vendor[16];
} plat_scmi_t;

static const mb_lease_ops_t g_plat_lease_ops = {
    .name = "platform-bus",
};

static mb_lease_t *MB_NULLABLE g_plat_lease = nullptr;
static plat_i2c_t g_i2c[PLAT_MAX_I2C];
static plat_gpio_t g_gpio[PLAT_MAX_GPIO];
static plat_scmi_t g_scmi;
static uint32_t g_i2c_count = 0U;
static uint32_t g_gpio_count = 0U;
static uint32_t g_uart_count = 0U;

/* ---------------- SCMI v2.0 Shared-Memory Mailbox Peer ---------------- */

static mb_errno_t scmi_call(uint8_t proto_id, uint8_t msg_id, const uint32_t *MB_NULLABLE req,
                            size_t req_words, uint32_t *MB_NULLABLE resp, size_t max_resp_words,
                            size_t *MB_NULLABLE out_words) {
    if (!g_scmi.active) {
        return MB_ENOENT;
    }
    mb_spin_lock(&g_scmi.lock);

    /* Wait for channel free (shmem + 0x04 bit 0 == 1). */
    bool free_ok = false;
    mb_live_regs_acquire(&g_scmi.shmem);
    for (uint32_t i = 0U; i < 100000U; i++) {
        uint32_t ch_st = mb_reg_read32(&g_scmi.shmem, ((mb_reg_ro32_t){ .offset = 0x04U }));
        if ((ch_st & 1U) != 0U) {
            free_ok = true;
            break;
        }
        mb_platform_cpu_relax();
    }
    if (!free_ok) {
        mb_live_regs_release(&g_scmi.shmem);
        mb_spin_unlock(&g_scmi.lock);
        return MB_EBUSY;
    }

    uint16_t tok = (uint16_t)(++g_scmi.token & 0x3ffU);
    uint32_t hdr = (uint32_t)msg_id | ((uint32_t)proto_id << 10) | ((uint32_t)tok << 18);
    mb_reg_write32(&g_scmi.shmem, ((mb_reg_rw32_t){ .offset = 0x04U }), 0U); /* claim channel */
    mb_reg_write32(&g_scmi.shmem, ((mb_reg_rw32_t){ .offset = 0x10U }), 0U); /* flags = poll */
    mb_reg_write32(&g_scmi.shmem, ((mb_reg_rw32_t){ .offset = 0x14U }),
                   (uint32_t)(4U + req_words * 4U));
    mb_reg_write32(&g_scmi.shmem, ((mb_reg_rw32_t){ .offset = 0x18U }), hdr);
    for (size_t i = 0U; i < req_words; i++) {
        mb_reg_write32(&g_scmi.shmem,
                       ((mb_reg_rw32_t){ .offset = (uint32_t)(0x1cU + i * 4U) }), req[i]);
    }
    atomic_thread_fence(memory_order_seq_cst);
    mb_live_regs_release(&g_scmi.shmem);

    if (g_scmi.has_doorbell) {
        mb_live_regs_acquire(&g_scmi.doorbell);
        mb_reg_write32(&g_scmi.doorbell, ((mb_reg_rw32_t){ .offset = 0x00U }), 1U);
        mb_live_regs_release(&g_scmi.doorbell);
    }

    mb_live_regs_acquire(&g_scmi.shmem);
    bool done = false;
    for (uint32_t i = 0U; i < 200000U; i++) {
        uint32_t ch_st = mb_reg_read32(&g_scmi.shmem, ((mb_reg_ro32_t){ .offset = 0x04U }));
        if ((ch_st & 1U) != 0U) {
            done = true;
            break;
        }
        mb_platform_cpu_relax();
    }
    if (!done) {
        mb_live_regs_release(&g_scmi.shmem);
        mb_spin_unlock(&g_scmi.lock);
        return MB_ETIMEDOUT;
    }

    uint32_t rlen = mb_reg_read32(&g_scmi.shmem, ((mb_reg_ro32_t){ .offset = 0x14U }));
    uint32_t raw_words[10] = {};
    size_t read_words = (rlen >= 8U && rlen <= 40U) ? (size_t)(rlen / 4U) : 2U;
    if (read_words > 10U) {
        read_words = 10U;
    }
    for (size_t i = 0U; i < read_words; i++) {
        raw_words[i] = mb_reg_read32(&g_scmi.shmem,
                                     ((mb_reg_ro32_t){ .offset = (uint32_t)(0x18U + i * 4U) }));
    }
    mb_live_regs_release(&g_scmi.shmem);
    mb_spin_unlock(&g_scmi.lock);

    mb_scmi_reply_t rep = {};
    mb_errno_t verr = mb_scmi_validate_reply(raw_words, read_words, hdr, rlen, &rep);
    if (mb_is_err(verr)) {
        return verr;
    }
    size_t copy_words = (rep.payload_words < max_resp_words) ? rep.payload_words : max_resp_words;
    if (resp != nullptr) {
        for (size_t i = 0U; i < copy_words; i++) {
            resp[i] = rep.payload[i];
        }
    }
    if (out_words != nullptr) {
        *out_words = copy_words;
    }
    return MB_OK;
}

mb_errno_t mb_scmi_power_set(uint32_t domain_id, uint32_t state) {
    uint32_t req[3] = { 0U, domain_id, state };
    return scmi_call(MB_SCMI_PROTO_POWER, 0x04U /* STATE_SET */, req, 3U, nullptr, 0U, nullptr);
}

mb_errno_t mb_scmi_clock_rate_get(uint32_t clock_id, uint64_t *MB_NONNULL out_hz) {
    uint32_t req[1] = { clock_id };
    uint32_t resp[2] = {};
    size_t nw = 0U;
    mb_errno_t err = scmi_call(MB_SCMI_PROTO_CLOCK, 0x06U /* RATE_GET */, req, 1U, resp, 2U, &nw);
    if (mb_is_ok(err)) {
        *out_hz = (uint64_t)resp[0] | ((uint64_t)resp[1] << 32);
    }
    return err;
}

mb_errno_t mb_scmi_perf_level_set(uint32_t domain_id, uint32_t level) {
    uint32_t req[2] = { domain_id, level };
    return scmi_call(MB_SCMI_PROTO_PERF, 0x07U /* LEVEL_SET */, req, 2U, nullptr, 0U, nullptr);
}

static mb_errno_t scmi_peer_power_set(void *MB_NULLABLE ctx, uint32_t domain_id, bool on) {
    (void)ctx;
    /* SCMI Power State: bit 30 = 0 (ON), bit 30 = 1 (OFF). */
    return mb_scmi_power_set(domain_id, on ? 0U : (1U << 30));
}

static mb_errno_t scmi_peer_clock_set(void *MB_NULLABLE ctx, uint32_t clock_id, bool enable,
                                      uint64_t rate_hz) {
    (void)ctx;
    uint32_t cfg[2] = { clock_id, enable ? 1U : 0U };
    mb_errno_t err = scmi_call(MB_SCMI_PROTO_CLOCK, 0x07U /* CONFIG_SET */, cfg, 2U, nullptr, 0U,
                               nullptr);
    if (mb_is_ok(err) && enable && rate_hz > 0ULL) {
        uint32_t rreq[4] = { 0U, clock_id, (uint32_t)(rate_hz & 0xffffffffULL),
                             (uint32_t)(rate_hz >> 32) };
        (void)scmi_call(MB_SCMI_PROTO_CLOCK, 0x05U /* RATE_SET */, rreq, 4U, nullptr, 0U, nullptr);
    }
    return err;
}

static mb_errno_t scmi_peer_reset_set(void *MB_NULLABLE ctx, uint32_t reset_id, bool assert_reset) {
    (void)ctx;
    uint32_t req[3] = { reset_id, assert_reset ? 2U : 0U, 0U };
    return scmi_call(MB_SCMI_PROTO_RESET, 0x04U /* RESET */, req, 3U, nullptr, 0U, nullptr);
}

static mb_errno_t scmi_peer_perf_set(void *MB_NULLABLE ctx, uint32_t perf_id, uint32_t freq_khz) {
    (void)ctx;
    return mb_scmi_perf_level_set(perf_id, freq_khz);
}

static mb_errno_t scmi_peer_sensor_read(void *MB_NULLABLE ctx, uint32_t sensor_id,
                                        int32_t *MB_NONNULL out_mc) {
    (void)ctx;
    uint32_t req[2] = { sensor_id, 0U };
    uint32_t resp[2] = {};
    size_t nw = 0U;
    mb_errno_t err = scmi_call(MB_SCMI_PROTO_SENSOR, 0x06U /* READING_GET */, req, 2U, resp, 2U,
                               &nw);
    if (mb_is_err(err) || nw < 2U) {
        return mb_is_err(err) ? err : MB_EPROTO;
    }
    int64_t v = (int64_t)((uint64_t)resp[0] | ((uint64_t)resp[1] << 32));
    if (v < -40000LL || v > 150000LL) {
        return MB_ERANGE;
    }
    *out_mc = (int32_t)v;
    return MB_OK;
}

static const mb_power_peer_ops_t g_scmi_power_peer_ops = {
    .name = "scmi-v2",
    .power_set = scmi_peer_power_set,
    .clock_set = scmi_peer_clock_set,
    .reset_set = scmi_peer_reset_set,
    .perf_set = scmi_peer_perf_set,
    .sensor_read = scmi_peer_sensor_read,
    .fan_set = nullptr,
};

/* ---------------- DesignWare APB I2C Master ---------------- */

mb_errno_t mb_i2c_xfer(uint32_t bus, uint16_t addr7, const uint8_t *MB_NULLABLE tx, size_t tx_len,
                       uint8_t *MB_NULLABLE rx, size_t rx_len) {
    if (bus >= g_i2c_count || !g_i2c[bus].active) {
        return MB_ENOENT;
    }
    plat_i2c_t *ic = &g_i2c[bus];
    mb_spin_lock(&ic->lock);
    mb_live_regs_acquire(&ic->regs);

    mb_reg_write32(&ic->regs, ((mb_reg_rw32_t){ .offset = 0x6cU /* IC_ENABLE */ }), 0U);
    mb_reg_write32(&ic->regs, ((mb_reg_rw32_t){ .offset = 0x00U /* IC_CON */ }), 0x0065U);
    mb_reg_write32(&ic->regs, ((mb_reg_rw32_t){ .offset = 0x04U /* IC_TAR */ }), addr7 & 0x7fU);
    mb_reg_write32(&ic->regs, ((mb_reg_rw32_t){ .offset = 0x6cU /* IC_ENABLE */ }), 1U);

    for (size_t i = 0U; i < tx_len; i++) {
        uint32_t cmd = (uint32_t)tx[i];
        if (i + 1U == tx_len && rx_len == 0U) {
            cmd |= (1U << 9); /* STOP */
        }
        mb_reg_write32(&ic->regs, ((mb_reg_rw32_t){ .offset = 0x10U /* IC_DATA_CMD */ }), cmd);
    }
    for (size_t i = 0U; i < rx_len; i++) {
        uint32_t cmd = (1U << 8); /* READ */
        if (i + 1U == rx_len) {
            cmd |= (1U << 9); /* STOP */
        }
        mb_reg_write32(&ic->regs, ((mb_reg_rw32_t){ .offset = 0x10U }), cmd);
        bool got = false;
        for (uint32_t spins = 0U; spins < 50000U; spins++) {
            uint32_t st = mb_reg_read32(&ic->regs, ((mb_reg_ro32_t){ .offset = 0x70U }));
            if ((st & (1U << 3) /* RFNE */) != 0U) {
                rx[i] = (uint8_t)mb_reg_read32(&ic->regs, ((mb_reg_ro32_t){ .offset = 0x10U }));
                got = true;
                break;
            }
            mb_platform_cpu_relax();
        }
        if (!got) {
            mb_live_regs_release(&ic->regs);
            mb_spin_unlock(&ic->lock);
            return MB_ETIMEDOUT;
        }
    }

    mb_live_regs_release(&ic->regs);
    mb_spin_unlock(&ic->lock);
    return MB_OK;
}

/* ---------------- Generic MMIO GPIO (PL061 / DW-APB) ---------------- */

mb_errno_t mb_gpio_set_dir(uint32_t bank, uint8_t pin, bool is_output) {
    if (bank >= g_gpio_count || !g_gpio[bank].active || pin >= 32U) {
        return MB_ENOENT;
    }
    plat_gpio_t *gp = &g_gpio[bank];
    uint32_t off = gp->is_pl061 ? 0x400U : 0x04U; /* PL061 GPIODIR / DW SWPORTA_DDR */
    mb_spin_lock(&gp->lock);
    mb_live_regs_acquire(&gp->regs);
    uint32_t v = mb_reg_read32(&gp->regs, ((mb_reg_ro32_t){ .offset = off }));
    if (is_output) {
        v |= (1U << pin);
    } else {
        v &= ~(1U << pin);
    }
    mb_reg_write32(&gp->regs, ((mb_reg_rw32_t){ .offset = off }), v);
    mb_live_regs_release(&gp->regs);
    mb_spin_unlock(&gp->lock);
    return MB_OK;
}

mb_errno_t mb_gpio_write(uint32_t bank, uint8_t pin, bool high) {
    if (bank >= g_gpio_count || !g_gpio[bank].active || pin >= 32U) {
        return MB_ENOENT;
    }
    plat_gpio_t *gp = &g_gpio[bank];
    uint32_t off = gp->is_pl061 ? 0x3fcU : 0x00U; /* PL061 DATA / DW SWPORTA_DR */
    mb_spin_lock(&gp->lock);
    mb_live_regs_acquire(&gp->regs);
    uint32_t v = mb_reg_read32(&gp->regs, ((mb_reg_ro32_t){ .offset = off }));
    if (high) {
        v |= (1U << pin);
    } else {
        v &= ~(1U << pin);
    }
    mb_reg_write32(&gp->regs, ((mb_reg_rw32_t){ .offset = off }), v);
    mb_live_regs_release(&gp->regs);
    mb_spin_unlock(&gp->lock);
    return MB_OK;
}

mb_errno_t mb_gpio_read(uint32_t bank, uint8_t pin, bool *MB_NONNULL out_high) {
    if (bank >= g_gpio_count || !g_gpio[bank].active || pin >= 32U) {
        return MB_ENOENT;
    }
    plat_gpio_t *gp = &g_gpio[bank];
    uint32_t off = gp->is_pl061 ? 0x3fcU : 0x50U; /* PL061 DATA / DW EXT_PORTA */
    mb_spin_lock(&gp->lock);
    mb_live_regs_acquire(&gp->regs);
    uint32_t v = mb_reg_read32(&gp->regs, ((mb_reg_ro32_t){ .offset = off }));
    mb_live_regs_release(&gp->regs);
    mb_spin_unlock(&gp->lock);
    *out_high = (v & (1U << pin)) != 0U;
    return MB_OK;
}

/* ---------------- Graph Discovery & Initialization ---------------- */

void mb_platform_bus_init(const mb_graph_t *MB_NONNULL g) {
    if (mb_is_err(mb_lease_create("platform-bus", nullptr, &g_plat_lease_ops, &g_plat_lease))) {
        return;
    }
    mb_lease_mark_live(g_plat_lease);

    /* Pass 1: attach SoC clock/reset controllers (SpacemiT K1/K3 APMU) before peripherals. */
    for (uint16_t i = 0U; i < g->block_count; i++) {
        const mb_block_t *b = &g->blocks[i];
        if (b->state != MB_START_OK) {
            continue;
        }
        if (b->kind == MB_BLK_CLOCK && (b->sub_model == 1U || b->sub_model == 2U)) {
            (void)mb_spacemit_apmu_attach(g, b, g_plat_lease);
        }
    }

    uint8_t sdh_idx = 0U;
    for (uint16_t i = 0U; i < g->block_count; i++) {
        const mb_block_t *b = &g->blocks[i];
        if (b->state != MB_START_OK) {
            continue;
        }
        const mb_reg_range_t *r0 = mb_graph_block_range(g, b, 0U);
        if (b->kind == MB_BLK_UART) {
            g_uart_count++;
        } else if (b->kind == MB_BLK_I2C && r0 != nullptr && g_i2c_count < PLAT_MAX_I2C) {
            plat_i2c_t *ic = &g_i2c[g_i2c_count];
            mb_spin_init_rank(&ic->lock, MB_RANK_PLATFORM);
            if (mb_is_ok(mb_lease_grant_regs(g_plat_lease, b->name, (mb_paddr_t){ r0->base },
                                             r0->size < 4096ULL ? 4096U : (size_t)r0->size,
                                             MB_MEM_DEVICE, &ic->regs))) {
                ic->active = true;
                g_i2c_count++;
            }
        } else if (b->kind == MB_BLK_GPIO && r0 != nullptr && g_gpio_count < PLAT_MAX_GPIO) {
            plat_gpio_t *gp = &g_gpio[g_gpio_count];
            mb_spin_init_rank(&gp->lock, MB_RANK_PLATFORM);
            gp->is_pl061 = (strncmp(b->name, "pl061", 5U) == 0);
            if (mb_is_ok(mb_lease_grant_regs(g_plat_lease, b->name, (mb_paddr_t){ r0->base },
                                             r0->size < 4096ULL ? 4096U : (size_t)r0->size,
                                             MB_MEM_DEVICE, &gp->regs))) {
                gp->active = true;
                g_gpio_count++;
            }
        } else if (b->kind == MB_BLK_SDHCI && r0 != nullptr) {
            uint32_t quirks = 0U;
            if (b->sub_model == 1U) {
                (void)mb_spacemit_apmu_enable_sdh(sdh_idx);
                quirks = MB_SDHCI_QUIRK_BROKEN_PRESET | MB_SDHCI_QUIRK_BROKEN_TIMEOUT;
            }
            sdh_idx++;
            (void)mb_sdhci_attach_mmio_quirks((mb_paddr_t){ r0->base },
                                              r0->size < 4096ULL ? 4096U : (size_t)r0->size,
                                              g_plat_lease, quirks);
        } else if (b->kind == MB_BLK_NIC && r0 != nullptr) {
            (void)mb_spacemit_nic_attach(g, b, g_plat_lease);
        } else if (b->kind == MB_BLK_PEER && b->sub_model == MB_PEER_SCMI && r0 != nullptr &&
                   !g_scmi.active) {
            mb_spin_init_rank(&g_scmi.lock, MB_RANK_PLATFORM);
            if (mb_is_ok(mb_lease_grant_regs(g_plat_lease, "scmi-shmem", (mb_paddr_t){ r0->base },
                                             r0->size < 4096ULL ? 4096U : (size_t)r0->size,
                                             MB_MEM_DEVICE, &g_scmi.shmem))) {
                const mb_reg_range_t *r1 = mb_graph_block_range(g, b, 1U);
                if (r1 != nullptr &&
                    mb_is_ok(mb_lease_grant_regs(g_plat_lease, "scmi-db", (mb_paddr_t){ r1->base },
                                                 r1->size < 4096ULL ? 4096U : (size_t)r1->size,
                                                 MB_MEM_DEVICE, &g_scmi.doorbell))) {
                    g_scmi.has_doorbell = true;
                }
                g_scmi.active = true;
                uint32_t vwords[4] = {};
                size_t nw = 0U;
                if (mb_is_ok(scmi_call(0x10U /* BASE */, 0x03U /* DISCOVER_VENDOR */, nullptr, 0U,
                                       vwords, 4U, &nw))) {
                    memcpy(g_scmi.vendor, vwords, sizeof(g_scmi.vendor) - 1U);
                    g_scmi.vendor[sizeof(g_scmi.vendor) - 1U] = '\0';
                }
                mb_power_register_peer(&g_scmi_power_peer_ops, &g_scmi);
                mb_logf("  platform: SCMI v2.0 peer ready (vendor=%s)\n",
                        g_scmi.vendor[0] != '\0' ? g_scmi.vendor : "generic");
            }
        }
    }

    if (g_i2c_count > 0U || g_gpio_count > 0U || g_uart_count > 0U) {
        mb_logf("  platform-bus: uart=%u i2c=%u gpio=%u scmi=%s\n", (unsigned int)g_uart_count,
                (unsigned int)g_i2c_count, (unsigned int)g_gpio_count,
                g_scmi.active ? "ready" : "none");
    }

    /* M10/M11 platform services: Qualcomm SC8280XP, VisionFive 2 JH7110, Apple SMC, B650E. */
    (void)mb_qcom_services_init(g, g_plat_lease);
    (void)mb_jh7110_init(g, g_plat_lease);
    (void)mb_asmc_init(g, g_plat_lease);
    (void)mb_b650e_init(g, g_plat_lease);
}

void mb_platform_bus_stats(mb_platform_stats_t *MB_NONNULL out) {
    memset(out, 0, sizeof(*out));
    out->i2c_count = g_i2c_count;
    out->gpio_count = g_gpio_count;
    out->uart_count = g_uart_count;
    out->scmi_ready = g_scmi.active;
    memcpy(out->scmi_vendor, g_scmi.vendor, sizeof(out->scmi_vendor));
}
