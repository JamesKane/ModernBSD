/* SPDX-License-Identifier: BSD-2-Clause */
/* Copyright (c) 2026, James R Kane */
/*
 * Layer 2 Pure Zero-Raw Milestone M11 Development Machine Support Engine:
 *   1. NVIDIA Blackwell (GB203 RTX 5070 Ti 10de:2c05) & Ada (AD104 RTX 4070)
 *      clean-room PCI/BOOT_42/BAR layout & FSP readiness validator (Charter D15,
 *      from ../chinese-wall/specs/nvidia-nova; preserves UEFI GOP until G7)
 *   2. ITE IT8689E (0x8689) & IT87952E (0x8695) Super I/O EC sensor & fan
 *      monitor state machine (from ../chinese-wall/specs/ite-it87-superio)
 *   3. Realtek Killer E3000 (10ec:3000) / RTL8125 / RTL8126 / RTL8127 chip-ID
 *      (XID) decoder (from ../chinese-wall/specs/realtek-rtl8125-delta)
 *   4. Separate-test-disk internal host disk read-only latch & policy state
 *      machine (protects host NVMe/SATA drives on B650E development desktop)
 *
 * Zero dynamic allocation, zero floating-point, zero raw-boundary escapes.
 */

#ifndef MB_LIB_M11_DEV_H
#define MB_LIB_M11_DEV_H

#include <mb/types.h>
#include <stdatomic.h>
#include <stddef.h>
#include <stdint.h>

/* =========================================================================
 * 1. NVIDIA Blackwell (GB203 RTX 5070 Ti) & Ada (AD104 RTX 4070) Probe
 * ========================================================================= */

constexpr uint16_t MB_NV_PCI_VENDOR = 0x10deU;
constexpr uint16_t MB_NV_DEV_RTX_5070_TI = 0x2c05U; /* Blackwell GB203 (B650E) */
constexpr uint16_t MB_NV_DEV_RTX_5080 = 0x2c02U;    /* Blackwell GB203 */
constexpr uint16_t MB_NV_DEV_RTX_5090 = 0x2b85U;    /* Blackwell GB202 */
constexpr uint16_t MB_NV_DEV_RTX_4070 = 0x2786U;    /* Ada AD104 (X870E) */
constexpr uint16_t MB_NV_DEV_RTX_4070_TI = 0x2782U; /* Ada AD104 */

constexpr uint8_t MB_NV_ARCH_ADA = 0x19U;
constexpr uint8_t MB_NV_ARCH_BLACKWELL_GB20X = 0x1bU;

constexpr uint32_t MB_NV_REG_PMC_BOOT_42 = 0x00000a00U;
constexpr uint32_t MB_NV_REG_THERM_I2CS_SCRATCH = 0x00ad00bcU; /* GB203 FSP ready == 0xff */
constexpr uint32_t MB_NV_REG_ADA_PRAMIN_WIN = 0x00001700U;
constexpr uint32_t MB_NV_REG_GB20X_PRAMIN_WIN = 0x0010fd40U;
constexpr uint32_t MB_NV_REG_ADA_SYSMEMBAR_LO = 0x00100c10U;
constexpr uint32_t MB_NV_REG_ADA_SYSMEMBAR_HI = 0x00100c40U;
constexpr uint32_t MB_NV_REG_GB20X_SYSMEMBAR_LO = 0x008a1d58U;
constexpr uint32_t MB_NV_REG_GB20X_SYSMEMBAR_HI = 0x008a1d5cU;
constexpr uint32_t MB_NV_REG_ADA_CFG_MIRROR = 0x00088000U;
constexpr uint32_t MB_NV_REG_GB20X_CFG_MIRROR = 0x00092000U;

enum mb_nv_part : uint8_t {
    MB_NV_PART_UNKNOWN = 0,
    MB_NV_PART_AD104 = 1,
    MB_NV_PART_GB203 = 2,
    MB_NV_PART_GB202 = 3,
};

typedef struct {
    enum mb_nv_part part;
    uint8_t arch;
    uint8_t impl;
    uint16_t chip_id; /* (arch << 4) | impl: 0x194=AD104, 0x1b3=GB203 */
    uint8_t rev_major;
    uint8_t rev_minor;
    bool bar0_is_64bit;
    uint8_t bar1_slot; /* 1 on Ada, 2 on Blackwell GB20x */
    uint8_t dma_mask_bits; /* 47 on Ada, 52 on Blackwell */
    uint8_t mmu_levels;    /* 5 (MMU v2 49-bit VA) vs 6 (MMU v3 57-bit VA) */
    uint8_t va_bits;       /* 49 vs 57 */
    uint16_t gin_vectors;  /* 256 (8 LEAF) vs 512 (16 LEAF) */
    uint32_t cfg_mirror_off;
    uint32_t pramin_win_off;
    uint32_t sysmembar_lo_off;
    uint32_t sysmembar_hi_off;
    bool uses_fsp_cot; /* true on Blackwell (FSP COT + GSP-FMC), false on Ada (FWSEC+SEC2) */
} mb_nv_chip_info_t;

bool mb_nv_match_pci(uint16_t vendor, uint16_t device, enum mb_nv_part *MB_NULLABLE out_part);
const char *MB_NONNULL mb_nv_part_name(enum mb_nv_part part);
[[nodiscard]] mb_errno_t mb_nv_decode_boot42(uint32_t boot42, mb_nv_chip_info_t *MB_NONNULL out);
[[nodiscard]] mb_errno_t mb_nv_validate_bars(const mb_nv_chip_info_t *MB_NONNULL chip,
                                             const uint64_t bar_pa[MB_NONNULL static 6],
                                             const uint64_t bar_size[MB_NONNULL static 6],
                                             const bool bar_is_io[MB_NONNULL static 6]);
bool mb_nv_fsp_boot_complete(uint32_t therm_i2cs_scratch);

/* =========================================================================
 * 2. ITE IT8689E (0x8689) & IT87952E (0x8695) Super I/O EC Hardware Monitor
 * ========================================================================= */

constexpr uint16_t MB_IT87_PORT_PRI = 0x2eU;
constexpr uint16_t MB_IT87_PORT_SEC = 0x4eU;
constexpr uint16_t MB_IT87_CHIP_8689E = 0x8689U;
constexpr uint16_t MB_IT87_CHIP_87952E = 0x8695U;
constexpr uint8_t MB_IT87_EC_VENDOR_ID = 0x90U;
constexpr uint8_t MB_IT87_LDN_EC = 0x04U;
constexpr uint8_t MB_IT87_LDN_GPIO = 0x07U;
constexpr uint8_t MB_IT87_SMBUS_INTERLOCK_MASK = 0x06U;

enum mb_it87_chip_kind : uint8_t {
    MB_IT87_NONE = 0,
    MB_IT87_8689E = 1,
    MB_IT87_87952E = 2,
};

enum mb_it87_temp_src : uint8_t {
    MB_IT87_TSRC_DISABLED = 0,
    MB_IT87_TSRC_DIODE = 1,
    MB_IT87_TSRC_THERMISTOR = 2,
    MB_IT87_TSRC_AMD_SBTSI = 3,
    MB_IT87_TSRC_INTEL_PECI = 4,
};

typedef struct {
    enum mb_it87_chip_kind kind;
    uint16_t chip_id;
    uint8_t revision;
    uint16_t sio_port;      /* 0x2E or 0x4E */
    uint16_t ec_base;       /* 8-byte aligned EC I/O base (access via +5/+6) */
    bool always_in_cfg;     /* true for IT87952E: NEVER send exit command! */
    bool entry_key_sent;    /* true iff entry key was issued during probe */
    bool has_smbus_interlock;
    uint8_t smbus_saved_f3;
    bool smbus_suspended;   /* true while inside EC burst critical section */
    bool acpi_conflict;     /* ACPI OperationRegion overlaps EC ports -> RO */
    bool pwm_readonly;      /* true if acpi_conflict or reg 0x14 polarity check failed */
    uint8_t fan_mask;       /* bit n => fan n+1 present (bits 0..5) */
    uint8_t pwm_mask;       /* bit n => PWM n+1 present (bits 0..5) */
    bool in3_internal;      /* IT87952E LDN 7 reg 0x2C bit 0 */
    bool beeper_present;    /* LDN 7 reg 0xF6 bits 5:0 != 0 */
    uint32_t adc_step_uv;   /* 12000 uV (8689E) or 10900 uV (87952E) */
    /* Planted-bug toggles for check/ model verification only (always false in kernel). */
    bool bug_allow_exit_87952e;
    bool bug_skip_smbus_interlock;
} mb_it87_state_t;

typedef struct {
    uint8_t r25;
    uint8_t r26;
    uint8_t r27;
    uint8_t r28;
    uint8_t r29;
    uint8_t r2c;
    uint8_t rf6;
    uint8_t ec_0b;
    uint8_t ec_0c;
    uint8_t ec_13;
    uint8_t ec_14;
} mb_it87_pinmux_regs_t;

void mb_it87_entry_key(uint16_t sio_port, uint8_t out_key[MB_NONNULL static 4]);
[[nodiscard]] mb_errno_t mb_it87_init_from_probe(uint16_t sio_port, uint16_t chip_id, uint8_t rev,
                                                 bool entry_key_sent, uint16_t ec_base_raw,
                                                 uint8_t ldn4_f3, bool acpi_overlap,
                                                 mb_it87_state_t *MB_NONNULL out);
/* Strictly enforces hardware invariant: NEVER send exit to IT87952E! */
bool mb_it87_should_send_exit(const mb_it87_state_t *MB_NONNULL st);
/* SMBus interlock around EC access bursts on IT8689E. */
bool mb_it87_smbus_enter(mb_it87_state_t *MB_NONNULL st, uint8_t *MB_NONNULL out_f3_write);
bool mb_it87_smbus_leave(mb_it87_state_t *MB_NONNULL st, uint8_t *MB_NONNULL out_f3_restore);
void mb_it87_apply_pinmux(mb_it87_state_t *MB_NONNULL st,
                          const mb_it87_pinmux_regs_t *MB_NONNULL regs);
uint32_t mb_it87_decode_voltage_mv(const mb_it87_state_t *MB_NONNULL st, uint8_t input_idx,
                                   uint8_t raw_val);
int32_t mb_it87_decode_temp_mc(uint8_t raw_val);
enum mb_it87_temp_src mb_it87_temp_source(const mb_it87_state_t *MB_NONNULL st, uint8_t temp_idx,
                                          uint8_t ec_51, uint8_t ec_55, uint8_t ec_0a,
                                          uint8_t ec_77);
/* 16-bit fan tach RPM = 1,350,000 / (count * 2); 0xFFFF -> 0; 0x0000 -> ERANGE. */
[[nodiscard]] mb_errno_t mb_it87_decode_fan_rpm(uint16_t raw_count, uint32_t *MB_NONNULL out_rpm);
[[nodiscard]] mb_errno_t mb_it87_validate_auto_curve(int8_t off_c, int8_t start_c, int8_t full_c,
                                                     uint8_t temp_src_field);

/* =========================================================================
 * 3. Realtek Killer E3000 (10ec:3000) / RTL8125 / RTL8126 / RTL8127 XID
 * ========================================================================= */

enum mb_rge_chip : uint8_t {
    MB_RGE_CHIP_UNKNOWN = 0,
    MB_RGE_CHIP_8168 = 1,
    MB_RGE_CHIP_8125A = 2,
    MB_RGE_CHIP_8125B = 3, /* Killer E3000 (10ec:3000) on ASRock B650E Taichi Lite */
    MB_RGE_CHIP_8125D_R1 = 4,
    MB_RGE_CHIP_8125D_R2 = 5,
    MB_RGE_CHIP_8125BP = 6,
    MB_RGE_CHIP_8125CP = 7,
    MB_RGE_CHIP_8126A = 8,
    MB_RGE_CHIP_8127A = 9,
    MB_RGE_CHIP_9151AS = 10,
};

bool mb_rge_is_supported_pci(uint16_t vendor, uint16_t device);
enum mb_rge_chip mb_rge_decode_xid(uint16_t device_id, uint32_t txcfg, uint32_t ext_reg_60b0);
const char *MB_NONNULL mb_rge_chip_name(enum mb_rge_chip chip);

/* =========================================================================
 * 4. Separate-Test-Disk Internal Host Protection Policy & Latch
 * ========================================================================= */

/*
 * Returns true if `disk_name` is an internal host disk (nda* / ada*) that must
 * be irreversibly write-protected when `protect_internal` is active and the
 * active root device lives on a different disk (`root_disk_name`, e.g. "da0"
 * or "nda1").
 */
bool mb_dev_disk_is_protected(bool protect_internal, const char *MB_NONNULL disk_name,
                              const char *MB_NULLABLE root_disk_name);
/* Extracts base disk name from a root specification like "ufs:da0p2" -> "da0". */
void mb_dev_extract_root_disk(const char *MB_NULLABLE root_from, char *MB_NONNULL out_disk,
                              size_t out_cap);

/*
 * Irreversible per-disk read-only protection latch (model-checked in check/).
 * Once latched, writes are unconditionally rejected with MB_EROFS and re-taste
 * preserves the read-only flag on all child partitions.
 */
typedef struct {
    atomic_bool read_only;
    atomic_bool protect_latched;
    atomic_uint_least64_t blocked_writes;
    atomic_uint_least64_t completed_writes;
    /* Planted-bug toggle for check/ Model 54 only (always false in kernel). */
    bool bug_drop_ro_on_retaste;
} mb_dev_ro_latch_t;

void mb_dev_ro_latch_init(mb_dev_ro_latch_t *MB_NONNULL l, bool initial_ro);
void mb_dev_ro_latch_protect(mb_dev_ro_latch_t *MB_NONNULL l);
void mb_dev_ro_latch_retaste(mb_dev_ro_latch_t *MB_NONNULL l, bool *MB_NONNULL out_child_ro);
[[nodiscard]] mb_errno_t mb_dev_ro_latch_try_write(mb_dev_ro_latch_t *MB_NONNULL l);

#endif /* MB_LIB_M11_DEV_H */
