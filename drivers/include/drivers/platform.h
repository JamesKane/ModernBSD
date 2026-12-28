/* SPDX-License-Identifier: BSD-2-Clause */
/* Copyright (c) 2026, James R Kane */
/*
 * Layer 4 Zero-Raw Platform Peripheral Drivers:
 *   - DesignWare APB I2C master (snps,designware-i2c / Sky1 / x86)
 *   - MMIO GPIO controllers (ARM PL061 / DW-APB GPIO)
 *   - UART inventory (NS16550 / DW-APB / PL011)
 *   - Minimal SCMI v2.0 shared-memory mailbox peer (Orange Pi 6 Plus / Sky1)
 */

#ifndef MB_DRIVERS_PLATFORM_H
#define MB_DRIVERS_PLATFORM_H

#include <machine/graph.h>
#include <mb/types.h>

typedef struct {
    uint32_t i2c_count;
    uint32_t gpio_count;
    uint32_t uart_count;
    bool scmi_ready;
    char scmi_vendor[16];
} mb_platform_stats_t;

void mb_platform_bus_init(const mb_graph_t *MB_NONNULL g);
void mb_platform_bus_stats(mb_platform_stats_t *MB_NONNULL out);

/* DW-I2C master transfer (write then optional repeated-start read). */
[[nodiscard]] mb_errno_t mb_i2c_xfer(uint32_t bus, uint16_t addr7,
                                     const uint8_t *MB_NULLABLE tx, size_t tx_len,
                                     uint8_t *MB_NULLABLE rx, size_t rx_len);

/* Generic MMIO GPIO pin control. */
[[nodiscard]] mb_errno_t mb_gpio_set_dir(uint32_t bank, uint8_t pin, bool is_output);
[[nodiscard]] mb_errno_t mb_gpio_write(uint32_t bank, uint8_t pin, bool high);
[[nodiscard]] mb_errno_t mb_gpio_read(uint32_t bank, uint8_t pin, bool *MB_NONNULL out_high);

/* SCMI v2.0 mailbox peer calls (power, clock, performance domains). */
[[nodiscard]] mb_errno_t mb_scmi_power_set(uint32_t domain_id, uint32_t state);
[[nodiscard]] mb_errno_t mb_scmi_clock_rate_get(uint32_t clock_id, uint64_t *MB_NONNULL out_hz);
[[nodiscard]] mb_errno_t mb_scmi_perf_level_set(uint32_t domain_id, uint32_t level);

#endif /* MB_DRIVERS_PLATFORM_H */
