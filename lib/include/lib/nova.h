/* SPDX-License-Identifier: BSD-2-Clause */
/* Copyright (c) 2026, James R Kane */
/*
 * Layer 2 Pure C23 NVIDIA Ada Lovelace (AD104, RTX 4070) & Blackwell
 * (GB203, RTX 5070 Ti) Clean-Room Hardware Engine (docs/lld/nvidia.md,
 * Track G7, Charter D15).
 *
 * Derived strictly from ../chinese-wall/specs/nvidia-nova (01-04).
 * Zero raw-boundary lines, zero heap, zero floating-point.
 */

#ifndef MB_LIB_NOVA_H
#define MB_LIB_NOVA_H

#include <mb/types.h>

/* ---------------- PCI, Architecture & Chipset IDs ---------------- */

constexpr uint16_t MB_NOVA_PCI_VENDOR = 0x10deU;
constexpr uint16_t MB_NOVA_PCI_DEV_RTX4070 = 0x2786U;
constexpr uint16_t MB_NOVA_PCI_DEV_RTX5070TI = 0x2c05U;

enum mb_nova_arch : uint8_t {
    MB_NOVA_ARCH_UNKNOWN = 0x00,
    MB_NOVA_ARCH_TURING = 0x16,
    MB_NOVA_ARCH_AMPERE = 0x17,
    MB_NOVA_ARCH_HOPPER = 0x18,
    MB_NOVA_ARCH_ADA = 0x19,
    MB_NOVA_ARCH_BLACKWELL_GB10X = 0x1a,
    MB_NOVA_ARCH_BLACKWELL_GB20X = 0x1b,
};

enum mb_nova_chipid : uint16_t {
    MB_NOVA_CHIP_UNKNOWN = 0x000,
    MB_NOVA_CHIP_TU102 = 0x162,
    MB_NOVA_CHIP_TU104 = 0x164,
    MB_NOVA_CHIP_TU106 = 0x166,
    MB_NOVA_CHIP_TU117 = 0x167,
    MB_NOVA_CHIP_TU116 = 0x168,
    MB_NOVA_CHIP_GA100 = 0x170,
    MB_NOVA_CHIP_GA102 = 0x172,
    MB_NOVA_CHIP_GA103 = 0x173,
    MB_NOVA_CHIP_GA104 = 0x174,
    MB_NOVA_CHIP_GA106 = 0x176,
    MB_NOVA_CHIP_GA107 = 0x177,
    MB_NOVA_CHIP_GH100 = 0x180,
    MB_NOVA_CHIP_AD102 = 0x192,
    MB_NOVA_CHIP_AD103 = 0x193,
    MB_NOVA_CHIP_AD104 = 0x194, /* RTX 4070 */
    MB_NOVA_CHIP_AD106 = 0x196,
    MB_NOVA_CHIP_AD107 = 0x197,
    MB_NOVA_CHIP_GB100 = 0x1a0,
    MB_NOVA_CHIP_GB102 = 0x1a2,
    MB_NOVA_CHIP_GB202 = 0x1b2,
    MB_NOVA_CHIP_GB203 = 0x1b3, /* RTX 5070 Ti */
    MB_NOVA_CHIP_GB205 = 0x1b5,
    MB_NOVA_CHIP_GB206 = 0x1b6,
    MB_NOVA_CHIP_GB207 = 0x1b7,
};

enum mb_nova_boot_state : uint8_t {
    MB_NOVA_BOOT_UNINIT = 0,
    MB_NOVA_BOOT_GFW_READY = 1,
    MB_NOVA_BOOT_SYSMEMBAR = 2,
    MB_NOVA_BOOT_WPR2_LOCKED = 3,
    MB_NOVA_BOOT_GSP_ACTIVE = 4,
    MB_NOVA_BOOT_ONLINE = 5,
    MB_NOVA_BOOT_UNLOADED = 6,
    MB_NOVA_BOOT_FAULT = 7,
};

enum mb_nova_mmu_ver : uint8_t {
    MB_NOVA_MMU_V2 = 2, /* AD104: 5-level, 49-bit VA */
    MB_NOVA_MMU_V3 = 3, /* GB203: 6-level, 57-bit VA */
};

enum mb_nova_irq_mode : uint8_t {
    MB_NOVA_IRQ_MSI = 0,
    MB_NOVA_IRQ_MSIX = 1,
};

/* ---------------- Hardware Constants & Register Offsets ---------------- */

constexpr uint32_t MB_NV_PMC_BOOT_0 = 0x00000000U;
constexpr uint32_t MB_NV_PMC_BOOT_42 = 0x00000a00U;
constexpr uint32_t MB_NV_PBUS_SW_SCRATCH_0E = 0x00001438U;
constexpr uint32_t MB_NV_PBUS_BAR0_WINDOW = 0x00001700U;
constexpr uint32_t MB_NV_XAL_EP_BAR0_WINDOW = 0x0010fd40U;
constexpr uint32_t MB_NV_PRAMIN_BASE = 0x00700000U;
constexpr uint32_t MB_NV_PRAMIN_SIZE = 0x00100000U; /* 1 MiB */
constexpr uint32_t MB_NV_PROM_BASE = 0x00300000U;
constexpr uint32_t MB_NV_XVE_CYA_2 = 0x00088704U;
constexpr uint32_t MB_NV_CFG_MIRROR_ADA = 0x00088000U;
constexpr uint32_t MB_NV_CFG_MIRROR_GB20X = 0x00092000U;

constexpr uint32_t MB_NV_PFB_NISO_FLUSH_LO = 0x00100c10U;
constexpr uint32_t MB_NV_PFB_NISO_FLUSH_HI = 0x00100c40U;
constexpr uint32_t MB_NV_PFB_FBHUB0_FLUSH_LO = 0x008a1d58U;
constexpr uint32_t MB_NV_PFB_FBHUB0_FLUSH_HI = 0x008a1d5cU;
constexpr uint32_t MB_NV_USABLE_FB_SIZE_IN_MB = 0x001183a4U;
constexpr uint32_t MB_NV_PFB_WPR2_ADDR_LO = 0x001fa824U;
constexpr uint32_t MB_NV_PFB_WPR2_ADDR_HI = 0x001fa828U;
constexpr uint32_t MB_NV_THERM_I2CS_SCRATCH_GB20X = 0x00ad00bcU;
constexpr uint32_t MB_NV_GSP_PFALCON_BASE = 0x00110000U;
constexpr uint32_t MB_NV_SEC2_PFALCON_BASE = 0x00840000U;
constexpr uint32_t MB_NV_FSP_PFALCON_BASE = 0x008f2000U;
constexpr uint32_t MB_NV_GIN_BASE = 0x00b81000U;
constexpr uint32_t MB_NV_TLB_FLUSH_PDB_LO = 0x00b830a0U;
constexpr uint32_t MB_NV_TLB_FLUSH_PDB_HI = 0x00b830a4U;
constexpr uint32_t MB_NV_TLB_FLUSH_CTRL = 0x00b830b0U;

/* GIN fixed vectors */
constexpr uint32_t MB_NOVA_GIN_VEC_DOORBELL = 129U; /* LEAF[4] bit 1, subtree 2 */
constexpr uint32_t MB_NOVA_GIN_VEC_GSP = 155U;      /* LEAF[4] bit 27, subtree 2 */
constexpr uint32_t MB_NOVA_GIN_SUBTREE_GSP = 2U;

/* GSP & FSP protocol constants */
constexpr uint64_t MB_NOVA_WPR_META_MAGIC = 0xdc3aae21371a60b3ULL;
constexpr uint32_t MB_NOVA_RPC_SIG_VPRC = 0x43505256U; /* "VPRC" */
constexpr uint32_t MB_NOVA_RPC_HDR_VER = 0x03000000U;
constexpr uint32_t MB_NOVA_TLV_MAGIC = 0x5746564eU;    /* "NVFW" */
constexpr uint32_t MB_NOVA_MCTP_SINGLE = 0xc0000001U;
constexpr uint32_t MB_NOVA_NVDM_PRC = 0x1310de7eU;
constexpr uint32_t MB_NOVA_NVDM_COT = 0x1410de7eU;
constexpr uint32_t MB_NOVA_NVDM_FSP_RESP = 0x1510de7eU;
constexpr uint16_t MB_NOVA_COT_PAYLOAD_SIZE = 860U;
constexpr size_t MB_NOVA_COT_PACKET_SIZE = 868U;
constexpr size_t MB_NOVA_GSP_PAGE_SIZE = 4096U;
constexpr size_t MB_NOVA_GSP_RING_SLOTS = 63U;
constexpr size_t MB_NOVA_GSP_MEM_PAGES = 129U;
constexpr size_t MB_NOVA_GSP_ELEM_MAX = 65536U;
constexpr size_t MB_NOVA_GSP_HDR_BYTES = 80U; /* 48 transport + 32 rpc */
constexpr size_t MB_NOVA_GSP_MAX_CMD_BYTES = MB_NOVA_GSP_ELEM_MAX - MB_NOVA_GSP_HDR_BYTES;

/* GSP RPC function & event codes (570.144) */
constexpr uint32_t MB_NOVA_RPC_FN_UNLOADING_GUEST_DRIVER = 47U;
constexpr uint32_t MB_NOVA_RPC_FN_GET_GSP_STATIC_INFO = 65U;
constexpr uint32_t MB_NOVA_RPC_FN_CONTINUATION_RECORD = 71U;
constexpr uint32_t MB_NOVA_RPC_FN_GSP_SET_SYSTEM_INFO = 72U;
constexpr uint32_t MB_NOVA_RPC_FN_SET_REGISTRY = 73U;
constexpr uint32_t MB_NOVA_RPC_EV_GSP_INIT_DONE = 4097U;
constexpr uint32_t MB_NOVA_RPC_EV_GSP_RUN_CPU_SEQUENCER = 4098U;

/* FWSEC DMEMMAPPER commands */
constexpr uint32_t MB_NOVA_FWSEC_CMD_FRTS = 0x15U;
constexpr uint32_t MB_NOVA_FWSEC_CMD_SB = 0x19U;

/* CPU Sequencer opcodes (AD104) */
constexpr uint32_t MB_NOVA_SEQ_OP_REG_WRITE = 0U;
constexpr uint32_t MB_NOVA_SEQ_OP_REG_MODIFY = 1U;
constexpr uint32_t MB_NOVA_SEQ_OP_REG_POLL = 2U;
constexpr uint32_t MB_NOVA_SEQ_OP_DELAY_US = 3U;
constexpr uint32_t MB_NOVA_SEQ_OP_REG_STORE = 4U;
constexpr uint32_t MB_NOVA_SEQ_OP_CORE_RESET = 5U;
constexpr uint32_t MB_NOVA_SEQ_OP_CORE_START = 6U;
constexpr uint32_t MB_NOVA_SEQ_OP_CORE_WAIT_HALT = 7U;
constexpr uint32_t MB_NOVA_SEQ_OP_CORE_RESUME = 8U;

/* ---------------- DRM `nova-drm` UAPI (v0.0.0) ---------------- */

constexpr uint8_t MB_DRM_NR_NOVA_INFO = 0x40U;
constexpr uint8_t MB_DRM_NR_NOVA_GEM_CREATE = 0x41U;
constexpr uint8_t MB_DRM_NR_NOVA_GEM_INFO = 0x42U;
constexpr uint32_t MB_DRM_NOVA_INFO_GPU = 0x00U;
constexpr size_t MB_DRM_NOVA_INFO_GPU_SIZE = 168U; /* 0xa8 bytes */

/* ---------------- Core Data Structures ---------------- */

typedef struct {
    enum mb_nova_arch arch;
    enum mb_nova_chipid chipid;
    uint8_t major_rev;
    uint8_t minor_rev;
    uint8_t dma_bits;
    uint8_t bar1_slot;
    uint32_t cfg_mirror_base;
    uint32_t pramin_win_reg;
    uint8_t gin_leaves;
    uint8_t gin_subtrees;
    uint32_t gin_subtree_mask;
    enum mb_nova_mmu_ver mmu_ver;
    bool uses_fsp;
    bool bar0_is_64bit;
} mb_nova_chip_info_t;

typedef struct {
    uint64_t fb_size;
    uint64_t vga_start;
    uint64_t vga_size;
    uint64_t frts_start;
    uint64_t frts_size;
    uint64_t boot_start;
    uint64_t boot_size;
    uint64_t fw_image_start;
    uint64_t fw_image_size;
    uint64_t wpr2_heap_start;
    uint64_t wpr2_heap_size;
    uint64_t wpr2_start;
    uint64_t wpr2_end;
    uint64_t non_wpr_heap_start;
    uint64_t non_wpr_heap_size;
    uint32_t pmu_reserved_size;
    bool offsets_computed; /* true on AD104, false (sizes only) on GB203 */
} mb_nova_fb_layout_t;

typedef struct {
    uint32_t rom_start_off;
    uint32_t pci_at_size;
    uint32_t fwsec_off;
    uint32_t fwsec_size;
    uint32_t pmu_table_off;
    uint32_t ucode_desc_off;
    uint8_t desc_version;
    uint32_t pkc_data_offset;
    uint32_t interface_offset;
    uint32_t imem_load_size;
    uint32_t dmem_load_size;
    uint16_t engine_id_mask;
    uint8_t ucode_id;
    uint8_t sig_count;
    uint32_t dmap_off;
    uint32_t frts_cmd_off;
} mb_nova_vbios_info_t;

typedef struct {
    bool has_vers;
    bool has_blob;
    bool has_file;
    bool has_size;
    bool has_sign;
    bool has_hash;
    bool has_pkey;
    char vers[32];
    char file[64];
    uint32_t ext_size;
    uint32_t blob_off;
    uint32_t blob_len;
    uint32_t sign_off;
    uint32_t sign_len;
    uint32_t hash_off;
    uint32_t pkey_off;
    uint32_t pkey_len;
    uint32_t code_off;
    uint32_t code_size;
    uint32_t data_off;
    uint32_t data_size;
    uint32_t manifest_off;
    uint32_t app_version;
    uint32_t patch_loc;
    uint32_t fuse_ver;
    uint16_t engine_id_mask;
    uint8_t ucode_id;
    uint32_t num_sigs;
    uint32_t block_count;
} mb_nova_tlv_info_t;

typedef struct {
    uint32_t ops_executed;
    uint32_t reg_writes;
    uint32_t reg_modifies;
    uint32_t reg_polls;
    uint32_t delays_us;
    bool core_reset_seen;
    bool core_start_seen;
    bool core_resume_seen;
} mb_nova_seq_report_t;

/* Compact in-memory VRAM buddy + BAR1 MMU v2/v3 simulator state */
constexpr size_t MB_NOVA_SIM_VRAM_PAGES = 128U;
constexpr size_t MB_NOVA_SIM_MAP_SLOTS = 64U;

typedef struct {
    bool valid;
    uint64_t va;
    uint64_t pa;
    uint64_t pte_encoded;
    bool writable;
} mb_nova_mmu_mapping_t;

typedef struct {
    mb_nova_chip_info_t chip;
    enum mb_nova_boot_state boot_state;
    enum mb_nova_irq_mode irq_mode;
    mb_nova_fb_layout_t fb;

    /* GFW / FSP / sysmembar / WPR2 */
    uint64_t sysmembar_pa;
    uint32_t wpr2_lo_reg;
    uint32_t wpr2_hi_reg;
    bool fsp_cot_acked;
    bool gsp_lockdown_released;
    bool gsp_riscv_active;
    bool gsp_riscv_halted;
    bool gsp_suspended_mbx;
    uint32_t bootloader_app_ver;
    uint32_t rpc_sent;
    uint32_t rpc_recvd;
    uint32_t rpc_seq;

    /* GIN Interrupt Tree */
    uint32_t gin_leaf[16];
    uint32_t gin_leaf_en[16];
    uint32_t gin_top_en;
    uint32_t gin_doorbell_count;
    uint32_t gin_gsp_irqs;
    uint32_t gin_rearms;
    bool gin_vec155_disabled_on_fault;
    uint32_t falcon_irqstat;
    uint32_t falcon_irqmask;
    uint32_t falcon_irqdest;

    /* PRAMIN + MMU v2/v3 + TLB + VRAM Buddy + BAR1 VMM */
    uint64_t pramin_win_base;
    uint32_t pramin_flushes;
    uint32_t tlb_flushes;
    uint64_t bar1_pde_base;
    uint64_t bar1_size;
    uint64_t usable_vram_start;
    uint64_t usable_vram_bytes;
    uint8_t vram_page_used[MB_NOVA_SIM_VRAM_PAGES];
    uint32_t vram_pages_allocated;
    uint32_t bar1_next_vfn;
    mb_nova_mmu_mapping_t bar1_maps[MB_NOVA_SIM_MAP_SLOTS];

    /* Static info returned by GET_GSP_STATIC_INFO (exposed via DRM_IOCTL_NOVA_INFO) */
    char gpu_name[64];
    char gpu_short_name[64];
    uint8_t gpu_gid[16];
} mb_nova_sim_t;

/* ---------------- Layer 2 Pure Functions ---------------- */

/* Identification, BARs, sysmembar, WPR2 layout */
[[nodiscard]] bool mb_nova_match_pci(uint16_t vendor_id, uint16_t device_id, uint32_t class_code,
                                     enum mb_nova_chipid *MB_NULLABLE out_hint);
[[nodiscard]] mb_errno_t mb_nova_identify(uint32_t pmc_boot0, uint32_t pmc_boot42,
                                          mb_nova_chip_info_t *MB_NONNULL out);
[[nodiscard]] uint8_t mb_nova_bar1_slot(bool bar0_is_64bit);
[[nodiscard]] mb_errno_t mb_nova_encode_sysmembar(enum mb_nova_arch arch, uint64_t pa,
                                                  uint32_t *MB_NONNULL out_hi,
                                                  uint32_t *MB_NONNULL out_lo);
[[nodiscard]] uint64_t mb_nova_decode_sysmembar(enum mb_nova_arch arch, uint32_t hi, uint32_t lo);
[[nodiscard]] uint64_t mb_nova_calc_wpr2_heap_size(enum mb_nova_arch arch, uint64_t fb_size,
                                                   bool vgpu_enabled);
[[nodiscard]] mb_errno_t mb_nova_calc_fb_layout(const mb_nova_chip_info_t *MB_NONNULL chip,
                                                uint64_t fb_size, uint64_t fw_image_size,
                                                uint64_t bootloader_size, bool display_disabled,
                                                uint32_t vga_ws_reg,
                                                mb_nova_fb_layout_t *MB_NONNULL out);
[[nodiscard]] bool mb_nova_check_wpr2_bounds(uint32_t lo_reg, uint32_t hi_reg,
                                             uint64_t expected_frts_start,
                                             uint64_t expected_frts_end);

/* VBIOS, FWSEC DMEMMAPPER, Fuse Version, TLV, Radix-3, FSP EMEM/MCTP */
[[nodiscard]] uint32_t mb_nova_fuse_version_from_mask(uint16_t fuse_bitmask);
[[nodiscard]] mb_errno_t mb_nova_parse_vbios_fwsec(const uint8_t *MB_NONNULL rom, size_t rom_len,
                                                   mb_nova_vbios_info_t *MB_NONNULL out);
[[nodiscard]] mb_errno_t mb_nova_patch_fwsec_dmap(uint8_t *MB_NONNULL rom, size_t rom_len,
                                                  const mb_nova_vbios_info_t *MB_NONNULL vb,
                                                  uint32_t cmd, uint64_t frts_addr,
                                                  uint64_t frts_size);
[[nodiscard]] mb_errno_t mb_nova_parse_tlv(const uint8_t *MB_NONNULL buf, size_t len,
                                           mb_nova_tlv_info_t *MB_NONNULL out);
[[nodiscard]] mb_errno_t mb_nova_build_radix3_counts(size_t image_bytes,
                                                     uint32_t *MB_NONNULL out_data_pages,
                                                     uint32_t *MB_NONNULL out_l2_pages,
                                                     uint32_t *MB_NONNULL out_l1_pages);
[[nodiscard]] mb_errno_t mb_nova_build_fsp_cot_v2(uint64_t fmc_dma, uint64_t frts_vidmem_off,
                                                  uint32_t frts_size,
                                                  const uint8_t hash384[MB_NONNULL 48],
                                                  const uint8_t pkey[MB_NONNULL 384],
                                                  const uint8_t sig[MB_NONNULL 384],
                                                  uint64_t boot_params_dma,
                                                  uint8_t out_pkt[MB_NONNULL MB_NOVA_COT_PACKET_SIZE]);
[[nodiscard]] mb_errno_t mb_nova_parse_fsp_response(const uint8_t *MB_NONNULL pkt, size_t len,
                                                    uint8_t expected_nvdm_type,
                                                    uint32_t *MB_NONNULL out_error_code);
[[nodiscard]] mb_errno_t mb_nova_build_fsp_prc_vgpu(uint8_t out_pkt[MB_NONNULL 12]);
[[nodiscard]] mb_errno_t mb_nova_parse_fsp_prc_vgpu(const uint8_t *MB_NONNULL pkt, size_t len,
                                                    bool *MB_NONNULL out_enabled);

/* GSP 129-page Circular Queue, XOR Checksum, RPC & CPU Sequencer */
[[nodiscard]] uint32_t mb_nova_gsp_checksum(const uint8_t *MB_NONNULL data, size_t len);
[[nodiscard]] uint32_t mb_nova_gsp_writable_slots(uint32_t cpu_write_ptr, uint32_t gsp_read_ptr);
[[nodiscard]] uint32_t mb_nova_gsp_readable_slots(uint32_t cpu_read_ptr, uint32_t gsp_write_ptr);
[[nodiscard]] mb_errno_t mb_nova_gsp_pack_msg(uint32_t seq_num, uint32_t rpc_fn,
                                              const uint8_t *MB_NULLABLE payload,
                                              size_t payload_len, uint8_t *MB_NONNULL out_buf,
                                              size_t out_cap, size_t *MB_NONNULL out_total,
                                              uint32_t *MB_NONNULL out_elem_count);
[[nodiscard]] mb_errno_t mb_nova_gsp_verify_msg(const uint8_t *MB_NONNULL msg, size_t msg_len,
                                                uint32_t *MB_NONNULL out_fn,
                                                uint32_t *MB_NONNULL out_rpc_len);
[[nodiscard]] mb_errno_t mb_nova_exec_cpu_sequencer(const uint8_t *MB_NONNULL buf, size_t len,
                                                    uint32_t cmd_count,
                                                    mb_nova_seq_report_t *MB_NONNULL out);

/* MMU v2 (AD104) & MMU v3 (GB203) Descriptors & PRAMIN Window */
[[nodiscard]] uint64_t mb_nova_mmu_v2_pde(uint64_t child_vram_pa, bool valid);
[[nodiscard]] uint64_t mb_nova_mmu_v2_pte(uint64_t vram_pa, bool writable, bool valid);
[[nodiscard]] uint64_t mb_nova_mmu_v3_pde(uint64_t child_vram_pa, bool valid);
[[nodiscard]] uint64_t mb_nova_mmu_v3_pte(uint64_t phys_pa, bool sysmem_coherent, bool writable,
                                          bool valid);
[[nodiscard]] uint32_t mb_nova_pramin_window_val(enum mb_nova_arch arch, uint64_t vram_base);
[[nodiscard]] mb_errno_t mb_nova_validate_utf8_name(const uint8_t *MB_NONNULL buf, size_t cap);

/* Register-Faithful Dual-Generation Simulator (AD104 & GB203) */
void mb_nova_sim_init(mb_nova_sim_t *MB_NONNULL sim, enum mb_nova_chipid chipid);
[[nodiscard]] mb_errno_t mb_nova_sim_boot(mb_nova_sim_t *MB_NONNULL sim);
[[nodiscard]] mb_errno_t mb_nova_sim_unload(mb_nova_sim_t *MB_NONNULL sim);
[[nodiscard]] mb_errno_t mb_nova_sim_doorbell_selftest(mb_nova_sim_t *MB_NONNULL sim);
[[nodiscard]] mb_errno_t mb_nova_sim_gsp_isr(mb_nova_sim_t *MB_NONNULL sim, bool persistent_fault);
[[nodiscard]] mb_errno_t mb_nova_sim_pramin_touch(mb_nova_sim_t *MB_NONNULL sim,
                                                  uint64_t vram_addr, size_t len);
[[nodiscard]] mb_errno_t mb_nova_sim_bar1_map_vram(mb_nova_sim_t *MB_NONNULL sim,
                                                   uint32_t num_pages, bool writable,
                                                   uint64_t *MB_NONNULL out_va,
                                                   uint64_t *MB_NONNULL out_pa);
[[nodiscard]] mb_errno_t mb_nova_sim_bar1_unmap(mb_nova_sim_t *MB_NONNULL sim, uint64_t va,
                                                uint32_t num_pages);

#endif /* MB_LIB_NOVA_H */
