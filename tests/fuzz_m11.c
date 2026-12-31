/* SPDX-License-Identifier: BSD-2-Clause */
/* Copyright (c) 2026, James R Kane */
/*
 * libFuzzer + ASan/UBSan harness for M11 Development Machine edge decoders:
 * NVIDIA Blackwell/Ada BOOT_42 & BAR validator, ITE IT8689E/IT87952E Super I/O
 * pinmux/sensors/curves, Realtek Killer E3000/8125/8126/8127 XID decoder,
 * separate-test-disk protection policy, and B650E machine-graph corrections.
 */

#include <lib/m11_dev.h>
#include <lib/radeon.h>
#include <machine/graph.h>
#include <stddef.h>
#include <stdint.h>
#include <string.h>

static uint32_t u32_at(const uint8_t *p, size_t len, size_t off) {
    if (off + 4U > len) {
        return 0U;
    }
    return (uint32_t)p[off] | ((uint32_t)p[off + 1U] << 8) | ((uint32_t)p[off + 2U] << 16) |
           ((uint32_t)p[off + 3U] << 24);
}

void mb_platform_log_write(const char *MB_NONNULL buf, size_t len) {
    (void)buf;
    (void)len;
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (size < 8U) {
        return 0;
    }

    /* 1. NVIDIA Blackwell/Ada PCI, BOOT_42, BAR validator, and FSP readiness */
    uint16_t vid = (uint16_t)((uint32_t)data[0] | ((uint32_t)data[1] << 8));
    uint16_t did = (uint16_t)((uint32_t)data[2] | ((uint32_t)data[3] << 8));
    enum mb_nv_part np = MB_NV_PART_UNKNOWN;
    if (mb_nv_match_pci(vid, did, &np)) {
        (void)mb_nv_part_name(np);
    }
    mb_nv_chip_info_t chip = {};
    if (mb_is_ok(mb_nv_decode_boot42(u32_at(data, size, 4U), &chip))) {
        uint64_t pa[6] = {};
        uint64_t sz[6] = {};
        bool is_io[6] = {};
        for (size_t i = 0U; i < 6U; i++) {
            pa[i] = (uint64_t)u32_at(data, size, (i * 4U) % size) << 12;
            sz[i] = (uint64_t)u32_at(data, size, ((i + 3U) * 4U) % size) << 12;
            is_io[i] = (data[i % size] & 1U) != 0U;
        }
        (void)mb_nv_validate_bars(&chip, pa, sz, is_io);
    }
    (void)mb_nv_fsp_boot_complete(u32_at(data, size, 4U));

    /* 2. Realtek Killer E3000 / 8125 / 8126 / 8127 + Granite Ridge Radeon match */
    (void)mb_rge_is_supported_pci(vid, did);
    enum mb_rge_chip rc = mb_rge_decode_xid(did, u32_at(data, size, 0U), u32_at(data, size, 4U));
    (void)mb_rge_chip_name(rc);
    (void)mb_radeon_match_pci(vid, did, nullptr);

    /* 3. ITE IT8689E & IT87952E Super I/O state machine */
    uint16_t sio_port = (data[0] & 1U) ? MB_IT87_PORT_SEC : MB_IT87_PORT_PRI;
    uint16_t chip_id = (data[1] & 1U) ? MB_IT87_CHIP_87952E : MB_IT87_CHIP_8689E;
    uint8_t key[4] = {};
    mb_it87_entry_key(sio_port, key);
    mb_it87_state_t st = {};
    if (mb_is_ok(mb_it87_init_from_probe(sio_port, chip_id, data[2], (data[3] & 1U) != 0U,
                                         (uint16_t)((uint32_t)data[4] | ((uint32_t)data[5] << 8)),
                                         data[6], (data[7] & 1U) != 0U, &st))) {
        /* Hard invariant: IT87952E must NEVER return true for should_send_exit! */
        if (st.kind == MB_IT87_87952E && mb_it87_should_send_exit(&st)) {
            __builtin_trap();
        }
        uint8_t f3 = 0U;
        if (mb_it87_smbus_enter(&st, &f3)) {
            (void)mb_it87_smbus_leave(&st, &f3);
        }
        mb_it87_pinmux_regs_t pm = {
            .r25 = data[0],
            .r26 = data[1],
            .r27 = data[2],
            .r28 = data[3],
            .r29 = data[4],
            .r2c = data[5],
            .rf6 = data[6],
            .ec_0b = data[7],
            .ec_0c = data[size - 1U],
            .ec_13 = data[size - 2U],
            .ec_14 = data[size - 3U],
        };
        mb_it87_apply_pinmux(&st, &pm);
        for (uint8_t inp = 0U; inp < 13U; inp++) {
            (void)mb_it87_decode_voltage_mv(&st, inp, data[inp % size]);
        }
        for (uint8_t ti = 1U; ti <= 6U; ti++) {
            (void)mb_it87_decode_temp_mc(data[ti % size]);
            (void)mb_it87_temp_source(&st, ti, data[0], data[1], data[2], data[3]);
        }
    }
    uint32_t rpm = 0U;
    (void)mb_it87_decode_fan_rpm((uint16_t)((uint32_t)data[0] | ((uint32_t)data[1] << 8)), &rpm);
    (void)mb_it87_validate_auto_curve((int8_t)data[2], (int8_t)data[3], (int8_t)data[4],
                                      (uint8_t)(data[5] & 3U));

    /* 4. Separate-test-disk protection policy & RO latch */
    char root_spec[32] = {};
    size_t copy_n = size < (sizeof(root_spec) - 1U) ? size : (sizeof(root_spec) - 1U);
    memcpy(root_spec, data, copy_n);
    root_spec[copy_n] = '\0';
    char root_disk[32] = {};
    mb_dev_extract_root_disk(root_spec, root_disk, sizeof(root_disk));
    (void)mb_dev_disk_is_protected((data[0] & 1U) != 0U, "nda0", root_disk);
    (void)mb_dev_disk_is_protected((data[0] & 1U) != 0U, "ada0", root_disk);
    (void)mb_dev_disk_is_protected((data[0] & 1U) != 0U, "da0", root_disk);

    mb_dev_ro_latch_t l = {};
    mb_dev_ro_latch_init(&l, (data[0] & 1U) != 0U);
    if ((data[1] & 1U) != 0U) {
        mb_dev_ro_latch_protect(&l);
        bool child_ro = false;
        mb_dev_ro_latch_retaste(&l, &child_ro);
        if (!child_ro || mb_is_ok(mb_dev_ro_latch_try_write(&l))) {
            __builtin_trap();
        }
    }

    return 0;
}
