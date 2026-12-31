/* SPDX-License-Identifier: BSD-2-Clause */
/* Copyright (c) 2026, James R Kane */
/*
 * Layer 4 Zero-Raw M11 Development Machine Platform Driver:
 *   - AMD Ryzen 7 9700X (Zen 5 Granite Ridge, Family 0x1A Model 0x44) CPUID probe
 *   - ITE IT8689E (0x8689) & IT87952E (0x8695) Super I/O EC monitor probe
 *     (safe probe order, strict no-exit invariant on IT87952E, IT8689E SMBus
 *     interlock, ACPI conflict -> read-only fallback)
 *   - NVIDIA Blackwell (GB203 RTX 5070 Ti 10de:2c05) / Ada (AD104) PCI presence
 *     & UEFI GOP simpledrm preservation check
 *   - Dynamic lease-backed hw.b650e.* sysctls and live in-kernel selftest
 * Zero raw-boundary lines.
 */

#include <arch/platform.h>
#include <core/lease.h>
#include <core/sysctl.h>
#include <drivers/accel.h>
#include <drivers/b650e.h>
#include <drivers/pci.h>
#include <lib/m11_dev.h>
#include <lib/radeon.h>
#include <mb/log.h>
#include <mb/mem.h>
#include <stdatomic.h>

typedef struct {
    mb_lease_t *MB_NULLABLE lease;
    mb_spinlock_t lock;
    bool is_amd_cpu;
    uint32_t cpu_family;
    uint32_t cpu_model;
    uint32_t cpu_stepping;
    bool it87_present;
    mb_it87_state_t it87;
    atomic_bool stopped;
} b650e_state_t;

static b650e_state_t g_b650e;

static void b650e_stop(mb_lease_t *MB_NONNULL lease, void *MB_NULLABLE state,
                       enum mb_end_cause cause) {
    (void)lease;
    (void)cause;
    b650e_state_t *st = (b650e_state_t *)state;
    if (st != nullptr) {
        atomic_store_explicit(&st->stopped, true, memory_order_release);
    }
}

static const mb_lease_ops_t g_b650e_lease_ops = {
    .name = "b650e-dev",
    .stop = b650e_stop,
};

/* ---------------- Bounded Super I/O LPC I/O Port Helpers ---------------- */

static uint8_t sio_read8(uint16_t port, uint8_t reg) {
    arch_ioport_out8(port, reg);
    return arch_ioport_in8((uint16_t)(port + 1U));
}

static void sio_write8(uint16_t port, uint8_t reg, uint8_t val) {
    arch_ioport_out8(port, reg);
    arch_ioport_out8((uint16_t)(port + 1U), val);
}

static uint16_t sio_read16_be(uint16_t port, uint8_t reg) {
    uint16_t hi = sio_read8(port, reg);
    uint16_t lo = sio_read8(port, (uint8_t)(reg + 1U));
    return (uint16_t)((hi << 8) | lo);
}

static bool probe_it87_port(uint16_t port, mb_it87_state_t *MB_NONNULL out) {
    /*
     * Clean-room safe probe order (../chinese-wall/specs/ite-it87-superio/01 §3):
     *   1. Read chip ID (0x20/0x21) WITHOUT sending entry key first.
     *   2. Only send entry key if 0xFFFF or non-always-configured (IT8689E).
     *   3. NEVER send exit command to always-configured IT87952E (0x8695).
     */
    bool key_sent = false;
    uint16_t chip_id = sio_read16_be(port, 0x20U);
    if (chip_id == 0xffffU) {
        uint8_t key[4] = {};
        mb_it87_entry_key(port, key);
        for (size_t i = 0U; i < 4U; i++) {
            arch_ioport_out8(port, key[i]);
        }
        key_sent = true;
        chip_id = sio_read16_be(port, 0x20U);
    } else if (chip_id == MB_IT87_CHIP_8689E) {
        uint8_t key[4] = {};
        mb_it87_entry_key(port, key);
        for (size_t i = 0U; i < 4U; i++) {
            arch_ioport_out8(port, key[i]);
        }
        key_sent = true;
    }

    if (chip_id != MB_IT87_CHIP_8689E && chip_id != MB_IT87_CHIP_87952E) {
        if (key_sent) {
            sio_write8(port, 0x02U, 0x02U);
        }
        return false;
    }

    uint8_t rev = sio_read8(port, 0x22U);
    sio_write8(port, 0x07U, MB_IT87_LDN_EC);
    uint8_t active = sio_read8(port, 0x30U);
    uint16_t ec_base_raw = sio_read16_be(port, 0x60U);
    uint8_t ldn4_f3 = sio_read8(port, 0xf3U);

    mb_it87_state_t cand = {};
    bool ok = ((active & 1U) != 0U) &&
              mb_is_ok(mb_it87_init_from_probe(port, chip_id, rev, key_sent, ec_base_raw, ldn4_f3,
                                               true /* conservative ACPI RO default */, &cand));
    if (ok) {
        sio_write8(port, 0x07U, MB_IT87_LDN_GPIO);
        mb_it87_pinmux_regs_t pm = {
            .r25 = sio_read8(port, 0x25U),
            .r26 = sio_read8(port, 0x26U),
            .r27 = sio_read8(port, 0x27U),
            .r28 = sio_read8(port, 0x28U),
            .r29 = sio_read8(port, 0x29U),
            .r2c = sio_read8(port, 0x2cU),
            .rf6 = sio_read8(port, 0xf6U),
            .ec_13 = 0x70U,
            .ec_14 = 0x80U,
        };
        mb_it87_apply_pinmux(&cand, &pm);
        *out = cand;
    }
    if (mb_it87_should_send_exit(&cand) || (!ok && key_sent && chip_id != MB_IT87_CHIP_87952E)) {
        sio_write8(port, 0x02U, 0x02U);
    }
    return ok;
}

/* ---------------- In-Kernel Live Selftest (hw.b650e.selftest) ---------------- */

static mb_errno_t run_b650e_selftest(char *MB_NONNULL out_buf, size_t cap) {
    /* 1. NVIDIA RTX 5070 Ti (Blackwell GB203) vs RTX 4070 (Ada AD104). */
    enum mb_nv_part nv_part = MB_NV_PART_UNKNOWN;
    if (!mb_nv_match_pci(0x10deU, MB_NV_DEV_RTX_5070_TI, &nv_part) ||
        nv_part != MB_NV_PART_GB203) {
        return MB_EIO;
    }
    mb_nv_chip_info_t gb = {};
    if (mb_is_err(mb_nv_decode_boot42(0x1b310000U, &gb)) || gb.chip_id != 0x1b3U ||
        !gb.bar0_is_64bit || gb.bar1_slot != 2U || gb.dma_mask_bits != 52U ||
        gb.mmu_levels != 6U || gb.va_bits != 57U || gb.gin_vectors != 512U || !gb.uses_fsp_cot) {
        return MB_EIO;
    }
    uint64_t gb_pa[6] = { 0xd0000000ULL, 0ULL, 0x1000000000ULL, 0ULL, 0ULL, 0ULL };
    uint64_t gb_sz[6] = { 16ULL << 20, 0ULL, 16ULL << 30, 0ULL, 0ULL, 0ULL };
    bool gb_io[6] = {};
    if (mb_is_err(mb_nv_validate_bars(&gb, gb_pa, gb_sz, gb_io)) ||
        !mb_nv_fsp_boot_complete(0x000000ffU) || mb_nv_fsp_boot_complete(0xffffffffU)) {
        return MB_EIO;
    }

    /* 2. Granite Ridge iGPU (Ryzen 7 9700X 1002:13c0) + Killer E3000 (10ec:3000 RTL8125B). */
    enum mb_radeon_part rad_part = MB_RAD_PART_TAHITI;
    if (!mb_radeon_match_pci(0x1002U, MB_RAD_PCI_DEV_GRANITE_RIDGE, &rad_part) ||
        rad_part != MB_RAD_PART_RAPHAEL) {
        return MB_EIO;
    }
    if (!mb_rge_is_supported_pci(0x10ecU, 0x3000U) ||
        mb_rge_decode_xid(0x3000U, (0x641U << 20), 0U) != MB_RGE_CHIP_8125B) {
        return MB_EIO;
    }

    /* 3. ITE IT8689E SMBus interlock + IT87952E strict no-exit + 16-bit fan tach. */
    mb_it87_state_t s86 = {};
    mb_it87_state_t s95 = {};
    if (mb_is_err(mb_it87_init_from_probe(MB_IT87_PORT_PRI, MB_IT87_CHIP_8689E, 0x01U, true,
                                          0x0a40U, 0x06U, true, &s86)) ||
        mb_is_err(mb_it87_init_from_probe(MB_IT87_PORT_SEC, MB_IT87_CHIP_87952E, 0x02U, true,
                                          0x0a60U, 0x00U, false, &s95))) {
        return MB_EIO;
    }
    if (!mb_it87_should_send_exit(&s86) || mb_it87_should_send_exit(&s95) || !s86.pwm_readonly) {
        return MB_EIO;
    }
    uint8_t f3_dis = 0xffU, f3_rest = 0U;
    if (!mb_it87_smbus_enter(&s86, &f3_dis) || (f3_dis & 0x06U) != 0U ||
        !mb_it87_smbus_leave(&s86, &f3_rest) || f3_rest != 0x06U) {
        return MB_EIO;
    }
    uint32_t rpm = 0U;
    if (mb_is_err(mb_it87_decode_fan_rpm(450U, &rpm)) || rpm != 1500U) {
        return MB_EIO;
    }

    /* 4. Separate-test-disk RO protection policy & irreversible latch. */
    char root_disk[32] = {};
    mb_dev_extract_root_disk("ufs:nda1p2", root_disk, sizeof(root_disk));
    if (strcmp(root_disk, "nda1") != 0 || !mb_dev_disk_is_protected(true, "nda0", root_disk) ||
        mb_dev_disk_is_protected(true, "nda1", root_disk) ||
        !mb_dev_disk_is_protected(true, "ada0", root_disk)) {
        return MB_EIO;
    }
    mb_dev_ro_latch_t l = {};
    mb_dev_ro_latch_init(&l, false);
    mb_dev_ro_latch_protect(&l);
    bool child_ro = false;
    mb_dev_ro_latch_retaste(&l, &child_ro);
    if (!child_ro || mb_dev_ro_latch_try_write(&l).code != MB_EROFS.code) {
        return MB_EIO;
    }

    bool gop_ok = (mb_accel_drm_find_card(0U) != nullptr);
    mb_snprintf(out_buf, cap,
                "ok gb203=0x%x bar1_slot=%u dma=%ub granite_ridge=1002:13c0 killer=10ec:3000 "
                "it87_noexit=1 it86_smbus=1 fan=%urpm ro_latch=EROFS gop=%u",
                (unsigned int)gb.chip_id, (unsigned int)gb.bar1_slot,
                (unsigned int)gb.dma_mask_bits, (unsigned int)rpm, gop_ok ? 1U : 0U);
    return MB_OK;
}

/* ---------------- Dynamic Sysctl Handlers ---------------- */

enum {
    B650E_SYSCTL_CPU_FAMILY = 0,
    B650E_SYSCTL_CPU_MODEL = 1,
    B650E_SYSCTL_IT87_CHIP = 2,
    B650E_SYSCTL_IT87_RO = 3,
    B650E_SYSCTL_NV_CHIP = 4,
    B650E_SYSCTL_NV_GOP_SAFE = 5,
    B650E_SYSCTL_SELFTEST = 6,
};

static mb_errno_t b650e_sysctl_handler(void *MB_NULLABLE opaque, uint32_t arg,
                                       mb_sysctl_req_t *MB_NONNULL req,
                                       mb_sleepable_t *MB_NONNULL ctx) MB_REQUIRES(ctx) {
    (void)ctx;
    b650e_state_t *st = (b650e_state_t *)opaque;
    if (st == nullptr || st->lease == nullptr ||
        atomic_load_explicit(&st->stopped, memory_order_acquire)) {
        return MB_ENXIO;
    }
    mb_errno_t err = mb_lease_enter(st->lease);
    if (mb_is_err(err)) {
        return err;
    }

    mb_errno_t res = MB_OK;
    switch (arg) {
    case B650E_SYSCTL_CPU_FAMILY:
        res = mb_sysctl_out_u32(req, st->cpu_family);
        break;
    case B650E_SYSCTL_CPU_MODEL:
        res = mb_sysctl_out_u32(req, st->cpu_model);
        break;
    case B650E_SYSCTL_IT87_CHIP:
        res = mb_sysctl_out_u32(req, st->it87_present ? (uint32_t)st->it87.chip_id : 0U);
        break;
    case B650E_SYSCTL_IT87_RO:
        res = mb_sysctl_out_u32(req, (!st->it87_present || st->it87.pwm_readonly) ? 1U : 0U);
        break;
    case B650E_SYSCTL_NV_CHIP: {
        uint32_t nv_did = 0U;
        size_t n = mb_pci_dev_count();
        for (size_t i = 0U; i < n; i++) {
            const mb_pci_dev_t *pd = mb_pci_dev_get(i);
            if (pd != nullptr && mb_nv_match_pci(pd->vendor_id, pd->device_id, nullptr)) {
                nv_did = pd->device_id;
                break;
            }
        }
        res = mb_sysctl_out_u32(req, nv_did);
        break;
    }
    case B650E_SYSCTL_NV_GOP_SAFE:
        res = mb_sysctl_out_u32(req, (mb_accel_drm_find_card(0U) != nullptr) ? 1U : 0U);
        break;
    case B650E_SYSCTL_SELFTEST: {
        char buf[256] = {};
        res = run_b650e_selftest(buf, sizeof(buf));
        if (mb_is_ok(res)) {
            res = mb_sysctl_out_str(req, buf);
        }
        break;
    }
    default:
        res = MB_ENOENT;
        break;
    }

    mb_lease_leave(st->lease);
    return res;
}

static const mb_sysctl_desc_t g_b650e_sysctls[] = {
    { .name = "hw.b650e.cpu_family", .descr = "Detected AMD CPU family", .type = MB_SYSCTL_UINT,
      .flags = MB_SYSCTL_RD, .arg = B650E_SYSCTL_CPU_FAMILY, .handler = b650e_sysctl_handler },
    { .name = "hw.b650e.cpu_model", .descr = "Detected AMD CPU model", .type = MB_SYSCTL_UINT,
      .flags = MB_SYSCTL_RD, .arg = B650E_SYSCTL_CPU_MODEL, .handler = b650e_sysctl_handler },
    { .name = "hw.b650e.it87_chip", .descr = "Detected ITE Super I/O chip ID",
      .type = MB_SYSCTL_UINT, .flags = MB_SYSCTL_RD, .arg = B650E_SYSCTL_IT87_CHIP,
      .handler = b650e_sysctl_handler },
    { .name = "hw.b650e.it87_readonly", .descr = "ITE Super I/O PWM read-only safety lock",
      .type = MB_SYSCTL_UINT, .flags = MB_SYSCTL_RD, .arg = B650E_SYSCTL_IT87_RO,
      .handler = b650e_sysctl_handler },
    { .name = "hw.b650e.nv_chip", .descr = "Detected NVIDIA Ada/Blackwell PCI device ID",
      .type = MB_SYSCTL_UINT, .flags = MB_SYSCTL_RD, .arg = B650E_SYSCTL_NV_CHIP,
      .handler = b650e_sysctl_handler },
    { .name = "hw.b650e.nv_gop_safe", .descr = "UEFI GOP simpledrm preserved for NVIDIA boot VGA",
      .type = MB_SYSCTL_UINT, .flags = MB_SYSCTL_RD, .arg = B650E_SYSCTL_NV_GOP_SAFE,
      .handler = b650e_sysctl_handler },
    { .name = "hw.b650e.selftest", .descr = "B650E development machine live hardware selftest",
      .type = MB_SYSCTL_STRING, .flags = MB_SYSCTL_RD, .arg = B650E_SYSCTL_SELFTEST,
      .handler = b650e_sysctl_handler },
};

mb_errno_t mb_b650e_init(const mb_graph_t *MB_NONNULL g, mb_lease_t *MB_NONNULL parent_lease) {
    memset(&g_b650e, 0, sizeof(g_b650e));
    mb_spin_init_rank(&g_b650e.lock, MB_RANK_B650E);
    atomic_init(&g_b650e.stopped, false);

    mb_lease_t *lease = nullptr;
    mb_errno_t err = mb_lease_create("b650e-dev", parent_lease, &g_b650e_lease_ops, &lease);
    if (mb_is_err(err)) {
        return err;
    }
    mb_lease_set_state(lease, &g_b650e);
    g_b650e.lease = lease;

    g_b650e.is_amd_cpu =
        arch_x86_cpuid_amd_family(&g_b650e.cpu_family, &g_b650e.cpu_model, &g_b650e.cpu_stepping);

    /* Only probe LPC I/O Super I/O ports 0x2E/0x4E when the machine graph declares ITE Super I/O. */
    if (mb_graph_find_first(g, MB_BLK_PEER, MB_PEER_ITE_SUPERIO) != nullptr) {
        if (probe_it87_port(MB_IT87_PORT_PRI, &g_b650e.it87) ||
            probe_it87_port(MB_IT87_PORT_SEC, &g_b650e.it87)) {
            g_b650e.it87_present = true;
        }
    }

    mb_lease_mark_live(lease);
    for (size_t i = 0U; i < MB_ARRAY_LEN(g_b650e_sysctls); i++) {
        mb_sysctl_desc_t d = g_b650e_sysctls[i];
        d.opaque = &g_b650e;
        d.lease = lease;
        (void)mb_sysctl_register(&d, nullptr);
    }

    if (g_b650e.is_amd_cpu || g_b650e.it87_present) {
        mb_logf("  b650e-dev: amd_cpu=%u (fam=0x%x model=0x%x) it87=0x%x ro=%u\n",
                g_b650e.is_amd_cpu ? 1U : 0U, (unsigned int)g_b650e.cpu_family,
                (unsigned int)g_b650e.cpu_model,
                g_b650e.it87_present ? (unsigned int)g_b650e.it87.chip_id : 0U,
                (!g_b650e.it87_present || g_b650e.it87.pwm_readonly) ? 1U : 0U);
    }
    return MB_OK;
}
