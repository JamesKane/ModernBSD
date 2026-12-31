/* SPDX-License-Identifier: BSD-2-Clause */
/* Copyright (c) 2026, James R Kane */
/*
 * Layer 2 Pure Zero-Raw Radeon RDNA2 (Raphael, Navi 22) & Southern Islands
 * (Tahiti XT / FirePro D700) Hardware Engine (docs/lld/radeon.md).
 *
 * Zero dynamic allocation, zero floating-point, zero raw-boundary escapes.
 * Covers:
 *   - PCI ID & part classification, amdgpu 3.64 UAPI struct encoders (DeviceInfo,
 *     HwIpInfo, memory_info, vram_gtt, firmware, MMR_ALLOW lists)
 *   - IP Discovery 10 KiB binary table parser & synthetic table builder
 *   - ACPI VFCT two-pass bus-matching extractor & AtomBIOS VBIOS parser
 *   - RDNA2 4-level 48-bit GPUVM (8 MiB fragments + 2 MiB large PDEs)
 *   - Southern Islands 2-level 256 GiB GPUVM (8 MiB fragments)
 *   - Near/Far coalescing VRAM allocator with Reach placement rules
 *   - PM4 (RDNA2 + SI) & SDMA 5.2 & SI DMA 1.0 packet builders + IH 5.2.1 decoder
 *   - Southern Islands PowerPlay DPM policy (D700 thermal & Mac Pro plimit)
 *   - Register-faithful RDNA2 + Southern Islands hardware simulator
 */

#ifndef MB_LIB_RADEON_H
#define MB_LIB_RADEON_H

#include <mb/types.h>
#include <stddef.h>
#include <stdint.h>

/* ---------------- PCI Vendor/Device IDs & Parts ---------------- */

constexpr uint16_t MB_RAD_PCI_VENDOR_AMD = 0x1002U;
constexpr uint16_t MB_RAD_PCI_DEV_RAPHAEL = 0x164eU;       /* Radeon 610M (RDNA2 APU, X870E) */
constexpr uint16_t MB_RAD_PCI_DEV_GRANITE_RIDGE = 0x13c0U; /* Radeon 610M (RDNA2 APU, B650E 9700X) */
constexpr uint16_t MB_RAD_PCI_DEV_NAVI22 = 0x73dfU;        /* RX 6700/6750 XT (RDNA2 dGPU, Z690) */
constexpr uint16_t MB_RAD_PCI_DEV_TAHITI = 0x6798U;        /* FirePro D700 / HD 7970 (SI GCN 1.0) */

enum mb_radeon_part : uint8_t {
    MB_RAD_PART_RAPHAEL = 0,
    MB_RAD_PART_NAVI22 = 1,
    MB_RAD_PART_TAHITI = 2,
};

bool mb_radeon_match_pci(uint16_t vendor, uint16_t device,
                         enum mb_radeon_part *MB_NULLABLE out_part);
const char *MB_NONNULL mb_radeon_part_name(enum mb_radeon_part part);
bool mb_radeon_is_rdna2(enum mb_radeon_part part);

/* ---------------- amdgpu 3.64 UAPI Constants & Struct Encoders ---------------- */

constexpr uint8_t MB_AMDGPU_CMD_GEM_CREATE = 0x00U;
constexpr uint8_t MB_AMDGPU_CMD_GEM_MMAP = 0x01U;
constexpr uint8_t MB_AMDGPU_CMD_CTX = 0x02U;
constexpr uint8_t MB_AMDGPU_CMD_BO_LIST = 0x03U;
constexpr uint8_t MB_AMDGPU_CMD_CS = 0x04U;
constexpr uint8_t MB_AMDGPU_CMD_INFO = 0x05U;
constexpr uint8_t MB_AMDGPU_CMD_GEM_METADATA = 0x06U;
constexpr uint8_t MB_AMDGPU_CMD_GEM_WAIT_IDLE = 0x07U;
constexpr uint8_t MB_AMDGPU_CMD_GEM_VA = 0x08U;
constexpr uint8_t MB_AMDGPU_CMD_WAIT_CS = 0x09U;
constexpr uint8_t MB_AMDGPU_CMD_GEM_OP = 0x10U;
constexpr uint8_t MB_AMDGPU_CMD_GEM_USERPTR = 0x11U;
constexpr uint8_t MB_AMDGPU_CMD_WAIT_FENCES = 0x12U;
constexpr uint8_t MB_AMDGPU_CMD_VM = 0x13U;
constexpr uint8_t MB_AMDGPU_CMD_FENCE_TO_HANDLE = 0x14U;
constexpr uint8_t MB_AMDGPU_CMD_USERQ = 0x16U;
constexpr uint8_t MB_AMDGPU_CMD_USERQ_SIGNAL = 0x17U;
constexpr uint8_t MB_AMDGPU_CMD_USERQ_WAIT = 0x18U;

constexpr uint64_t MB_AMDGPU_DOMAIN_CPU = 0x1ULL;
constexpr uint64_t MB_AMDGPU_DOMAIN_GTT = 0x2ULL;
constexpr uint64_t MB_AMDGPU_DOMAIN_VRAM = 0x4ULL;

constexpr uint64_t MB_AMDGPU_GEM_CPU_ACCESS_REQUIRED = 1ULL << 0;
constexpr uint64_t MB_AMDGPU_GEM_NO_CPU_ACCESS = 1ULL << 1;
constexpr uint64_t MB_AMDGPU_GEM_CPU_GTT_USWC = 1ULL << 2;
constexpr uint64_t MB_AMDGPU_GEM_VM_ALWAYS_VALID = 1ULL << 6;

constexpr uint32_t MB_AMDGPU_IP_GFX = 0U;
constexpr uint32_t MB_AMDGPU_IP_COMPUTE = 1U;
constexpr uint32_t MB_AMDGPU_IP_DMA = 2U;

constexpr uint32_t MB_AMDGPU_CTX_OP_ALLOC = 1U;
constexpr uint32_t MB_AMDGPU_CTX_OP_FREE = 2U;
constexpr uint32_t MB_AMDGPU_CTX_OP_QUERY = 3U;
constexpr uint32_t MB_AMDGPU_CTX_OP_QUERY2 = 4U;
constexpr uint32_t MB_AMDGPU_CTX_OP_GET_STABLE_PSTATE = 5U;
constexpr uint32_t MB_AMDGPU_CTX_OP_SET_STABLE_PSTATE = 6U;

constexpr uint64_t MB_AMDGPU_CTX_STATE_RESET = 1ULL << 0;
constexpr uint64_t MB_AMDGPU_CTX_STATE_VRAM_LOST = 1ULL << 1;
constexpr uint64_t MB_AMDGPU_CTX_STATE_GUILTY = 1ULL << 2;

constexpr uint32_t MB_AMDGPU_BO_LIST_CREATE = 0U;
constexpr uint32_t MB_AMDGPU_BO_LIST_DESTROY = 1U;
constexpr uint32_t MB_AMDGPU_BO_LIST_UPDATE = 2U;

constexpr uint32_t MB_AMDGPU_CHUNK_IB = 0x01U;
constexpr uint32_t MB_AMDGPU_CHUNK_FENCE = 0x02U;
constexpr uint32_t MB_AMDGPU_CHUNK_DEPENDENCIES = 0x03U;
constexpr uint32_t MB_AMDGPU_CHUNK_SYNCOBJ_IN = 0x04U;
constexpr uint32_t MB_AMDGPU_CHUNK_SYNCOBJ_OUT = 0x05U;
constexpr uint32_t MB_AMDGPU_CHUNK_BO_HANDLES = 0x06U;
constexpr uint32_t MB_AMDGPU_CHUNK_SCHED_DEPS = 0x07U;
constexpr uint32_t MB_AMDGPU_CHUNK_SYNCOBJ_TIMELINE_WAIT = 0x08U;
constexpr uint32_t MB_AMDGPU_CHUNK_SYNCOBJ_TIMELINE_SIGNAL = 0x09U;

constexpr uint32_t MB_AMDGPU_VA_MAP = 1U;
constexpr uint32_t MB_AMDGPU_VA_UNMAP = 2U;
constexpr uint32_t MB_AMDGPU_VA_CLEAR = 3U;
constexpr uint32_t MB_AMDGPU_VA_REPLACE = 4U;

constexpr uint32_t MB_AMDGPU_INFO_ACCEL_WORKING = 0x00U;
constexpr uint32_t MB_AMDGPU_INFO_CRTC_FROM_ID = 0x01U;
constexpr uint32_t MB_AMDGPU_INFO_HW_IP_INFO = 0x02U;
constexpr uint32_t MB_AMDGPU_INFO_HW_IP_COUNT = 0x03U;
constexpr uint32_t MB_AMDGPU_INFO_TIMESTAMP = 0x05U;
constexpr uint32_t MB_AMDGPU_INFO_FW_VERSION = 0x0eU;
constexpr uint32_t MB_AMDGPU_INFO_NUM_BYTES_MOVED = 0x0fU;
constexpr uint32_t MB_AMDGPU_INFO_VRAM_USAGE = 0x10U;
constexpr uint32_t MB_AMDGPU_INFO_GTT_USAGE = 0x11U;
constexpr uint32_t MB_AMDGPU_INFO_GDS_CONFIG = 0x13U;
constexpr uint32_t MB_AMDGPU_INFO_VRAM_GTT = 0x14U;
constexpr uint32_t MB_AMDGPU_INFO_READ_MMR_REG = 0x15U;
constexpr uint32_t MB_AMDGPU_INFO_DEV_INFO = 0x16U;
constexpr uint32_t MB_AMDGPU_INFO_VIS_VRAM_USAGE = 0x17U;
constexpr uint32_t MB_AMDGPU_INFO_NUM_EVICTIONS = 0x18U;
constexpr uint32_t MB_AMDGPU_INFO_MEMORY = 0x19U;
constexpr uint32_t MB_AMDGPU_INFO_VBIOS = 0x1bU;
constexpr uint32_t MB_AMDGPU_INFO_SENSOR = 0x1dU;
constexpr uint32_t MB_AMDGPU_INFO_NUM_VRAM_CPU_PAGE_FAULTS = 0x1eU;
constexpr uint32_t MB_AMDGPU_INFO_VRAM_LOST_COUNTER = 0x1fU;
constexpr uint32_t MB_AMDGPU_INFO_MAX_IBS = 0x22U;

constexpr size_t MB_RAD_DEVICE_INFO_SIZE = 440U;
constexpr size_t MB_RAD_HW_IP_INFO_SIZE = 40U;
constexpr size_t MB_RAD_MEMORY_INFO_SIZE = 96U;
constexpr size_t MB_RAD_VRAM_GTT_SIZE = 24U;

typedef struct {
    uint32_t device_id;
    uint32_t chip_rev;
    uint32_t external_rev;
    uint32_t pci_rev;
    uint32_t family;
    uint32_t num_shader_engines;
    uint32_t num_shader_arrays_per_engine;
    uint32_t gpu_counter_freq;
    uint64_t max_engine_clock;
    uint64_t max_memory_clock;
    uint32_t cu_active_number;
    uint32_t cu_bitmap[4][4];
    uint32_t enabled_rb_pipes_mask;
    uint32_t num_rb_pipes;
    uint32_t num_hw_gfx_contexts;
    uint32_t pcie_gen;
    uint64_t ids_flags;
    uint64_t virtual_address_offset;
    uint64_t virtual_address_max;
    uint32_t virtual_address_alignment;
    uint32_t pte_fragment_size;
    uint32_t gart_page_size;
    uint32_t ce_ram_size;
    uint32_t vram_type;
    uint32_t vram_bit_width;
    uint32_t wave_front_size;
    uint32_t num_shader_visible_vgprs;
    uint32_t num_cu_per_sh;
    uint32_t num_tcc_blocks;
    uint32_t gs_vgt_table_depth;
    uint32_t gs_prim_buffer_depth;
    uint32_t max_gs_waves_per_vgt;
    uint32_t pcie_num_lanes;
    uint64_t high_va_offset;
    uint64_t high_va_max;
    uint32_t pa_sc_tile_steering_override;
    uint32_t tcc_disabled_mask;
    uint64_t min_engine_clock;
    uint64_t min_memory_clock;
} mb_radeon_device_info_t;

typedef struct {
    uint32_t version_major;
    uint32_t version_minor;
    uint64_t capabilities;
    uint32_t ib_start_alignment;
    uint32_t ib_size_alignment;
    uint32_t available_rings;
    uint32_t ip_discovery_version;
} mb_radeon_hw_ip_t;

typedef struct {
    uint64_t total;
    uint64_t usable;
    uint64_t usage;
    uint64_t max_allocation;
} mb_radeon_heap_t;

void mb_radeon_default_device_info(enum mb_radeon_part part,
                                   mb_radeon_device_info_t *MB_NONNULL out);
void mb_radeon_encode_device_info(const mb_radeon_device_info_t *MB_NONNULL info,
                                  uint8_t out[MB_NONNULL static MB_RAD_DEVICE_INFO_SIZE]);
void mb_radeon_encode_hw_ip(const mb_radeon_hw_ip_t *MB_NONNULL ip,
                            uint8_t out[MB_NONNULL static MB_RAD_HW_IP_INFO_SIZE]);
void mb_radeon_encode_memory_info(const mb_radeon_heap_t *MB_NONNULL vram,
                                  const mb_radeon_heap_t *MB_NONNULL visible,
                                  const mb_radeon_heap_t *MB_NONNULL gtt,
                                  uint8_t out[MB_NONNULL static MB_RAD_MEMORY_INFO_SIZE]);
void mb_radeon_encode_vram_gtt(uint64_t vram, uint64_t visible, uint64_t gtt,
                               uint8_t out[MB_NONNULL static MB_RAD_VRAM_GTT_SIZE]);
bool mb_radeon_hw_ip_for_part(enum mb_radeon_part part, uint32_t ip_type,
                              mb_radeon_hw_ip_t *MB_NONNULL out);
bool mb_radeon_mmr_allowed(enum mb_radeon_part part, uint32_t reg_dword,
                           uint32_t *MB_NULLABLE out_kept_value);

/* ---------------- IP Discovery Binary Table Parser ---------------- */

constexpr uint32_t MB_RAD_DISC_SIG = 0x28211407U;
constexpr size_t MB_RAD_DISC_REGION_SIZE = 10U * 1024U;
constexpr size_t MB_RAD_DISC_MAX_IPS = 32U;
constexpr size_t MB_RAD_DISC_MAX_HARVEST = 16U;

constexpr uint16_t MB_RAD_HW_MP1 = 1U;
constexpr uint16_t MB_RAD_HW_THM = 3U;
constexpr uint16_t MB_RAD_HW_GC = 11U;
constexpr uint16_t MB_RAD_HW_MMHUB = 34U;
constexpr uint16_t MB_RAD_HW_OSSSYS = 40U;
constexpr uint16_t MB_RAD_HW_HDP = 41U;
constexpr uint16_t MB_RAD_HW_SDMA0 = 42U;
constexpr uint16_t MB_RAD_HW_SDMA1 = 43U;
constexpr uint16_t MB_RAD_HW_NBIF = 108U;
constexpr uint16_t MB_RAD_HW_MP0 = 255U;
constexpr uint16_t MB_RAD_HW_DMU = 271U;

typedef struct {
    uint16_t hw_id;
    uint8_t instance;
    uint8_t major;
    uint8_t minor;
    uint8_t revision;
    uint8_t base_count;
    uint64_t bases[5];
} mb_radeon_ip_block_t;

typedef struct {
    uint16_t hw_id;
    uint8_t instance;
} mb_radeon_harvest_t;

typedef struct {
    bool present;
    uint32_t shader_engines;
    uint32_t wgp0_per_sa;
    uint32_t wgp1_per_sa;
    uint32_t rbs_per_se;
    uint32_t l2_channels;
    uint32_t wave_size;
    uint32_t shader_arrays_per_se;
} mb_radeon_gc_info_t;

typedef struct {
    uint16_t ver_major;
    uint16_t ver_minor;
    uint16_t die_count;
    size_t ip_count;
    mb_radeon_ip_block_t ips[MB_RAD_DISC_MAX_IPS];
    size_t harvest_count;
    mb_radeon_harvest_t harvest[MB_RAD_DISC_MAX_HARVEST];
    mb_radeon_gc_info_t gc;
} mb_radeon_discovery_t;

[[nodiscard]] mb_errno_t mb_radeon_discovery_parse(const uint8_t *MB_NONNULL data, size_t len,
                                                   mb_radeon_discovery_t *MB_NONNULL out);
size_t mb_radeon_discovery_build_synth(enum mb_radeon_part part, uint8_t *MB_NONNULL out,
                                       size_t cap);
const mb_radeon_ip_block_t *MB_NULLABLE mb_radeon_discovery_find(
    const mb_radeon_discovery_t *MB_NONNULL disc, uint16_t hw_id, uint8_t instance);

/* ---------------- ACPI VFCT & AtomBIOS VBIOS Parser ---------------- */

typedef struct {
    uint16_t vendor;
    uint16_t device;
    uint32_t bus;
    uint32_t dev;
    uint32_t func;
} mb_radeon_pci_bdf_t;

typedef struct {
    size_t image_off;
    size_t image_len;
    bool exact_bus_match;
} mb_radeon_vfct_match_t;

typedef struct {
    size_t cmd_list_off;
    size_t data_list_off;
    uint16_t cmd_count;
    uint16_t data_count;
    bool has_boot_clocks;
    uint32_t boot_engine_10khz;
    uint32_t boot_memory_10khz;
    size_t firmware_info_off;
    uint8_t firmware_info_major;
    uint8_t firmware_info_minor;
} mb_radeon_vbios_t;

[[nodiscard]] mb_errno_t mb_radeon_vfct_find(const uint8_t *MB_NONNULL vfct, size_t len,
                                             mb_radeon_pci_bdf_t target,
                                             mb_radeon_vfct_match_t *MB_NONNULL out);
[[nodiscard]] mb_errno_t mb_radeon_vbios_parse(const uint8_t *MB_NONNULL rom, size_t len,
                                               mb_radeon_vbios_t *MB_NONNULL out);
bool mb_radeon_vbios_patch_mem_module(uint8_t *MB_NONNULL rom, size_t len, uint8_t module_id);
size_t mb_radeon_vbios_build_synth(enum mb_radeon_part part, uint8_t *MB_NONNULL out, size_t cap);

/* ---------------- GPU Virtual Memory: RDNA2 4-Level & SI 2-Level ---------------- */

constexpr uint64_t MB_RAD_PAGE = 4096ULL;
constexpr uint64_t MB_RAD_PTE_VALID = 1ULL << 0;
constexpr uint64_t MB_RAD_PTE_SYSTEM = 1ULL << 1;
constexpr uint64_t MB_RAD_PTE_SNOOPED = 1ULL << 2;
constexpr uint64_t MB_RAD_PTE_EXECUTABLE = 1ULL << 4;
constexpr uint64_t MB_RAD_PTE_READABLE = 1ULL << 5;
constexpr uint64_t MB_RAD_PTE_WRITEABLE = 1ULL << 6;
constexpr uint64_t MB_RAD_PTE_FRAG_SHIFT = 7ULL;
constexpr uint64_t MB_RAD_PTE_MTYPE_SHIFT = 48ULL;
constexpr uint64_t MB_RAD_PTE_PRT = 1ULL << 51;
constexpr uint64_t MB_RAD_PDE_IS_PTE = 1ULL << 54;
constexpr uint64_t MB_RAD_PTE_ADDR_MASK = 0x0000fffffffff000ULL;
constexpr uint32_t MB_RAD_LARGEST_FRAG = 11U; /* 8 MiB runs (1<<11 pages) */

enum mb_radeon_mtype : uint8_t {
    MB_RAD_MTYPE_NC = 0,
    MB_RAD_MTYPE_WC = 1,
    MB_RAD_MTYPE_CC = 2,
    MB_RAD_MTYPE_UC = 3,
};

typedef struct {
    bool readable;
    bool writeable;
    bool executable;
    bool system;
    bool snooped;
    enum mb_radeon_mtype mtype;
} mb_radeon_vm_flags_t;

typedef struct {
    void *MB_NULLABLE ctx;
    bool (*MB_NONNULL alloc_table)(void *MB_NULLABLE ctx, size_t bytes, uint64_t *MB_NONNULL out_addr);
    uint64_t (*MB_NONNULL read_desc)(void *MB_NULLABLE ctx, uint64_t table_addr, size_t idx);
    void (*MB_NONNULL write_desc)(void *MB_NULLABLE ctx, uint64_t table_addr, size_t idx,
                                  uint64_t desc);
} mb_radeon_tables_t;

uint64_t mb_radeon_vm4_make_pte(uint64_t addr, mb_radeon_vm_flags_t flags, uint32_t frag);
uint64_t mb_radeon_vm4_make_pde(uint64_t table_addr, bool system);
[[nodiscard]] mb_errno_t mb_radeon_vm4_map_pages(const mb_radeon_tables_t *MB_NONNULL tbl,
                                                 uint64_t root_addr, uint64_t va,
                                                 const uint64_t *MB_NONNULL addrs, size_t page_count,
                                                 mb_radeon_vm_flags_t flags, bool allow_large_pde,
                                                 bool tables_in_system);
[[nodiscard]] mb_errno_t mb_radeon_vm4_unmap(const mb_radeon_tables_t *MB_NONNULL tbl,
                                             uint64_t root_addr, uint64_t va, uint64_t bytes);
bool mb_radeon_vm4_walk(const mb_radeon_tables_t *MB_NONNULL tbl, uint64_t root_addr, uint64_t va,
                        uint64_t *MB_NONNULL out_addr, uint64_t *MB_NULLABLE out_pte);

/* Southern Islands 2-level GPUVM (256 GiB, 512 KiB directory + 8 KiB page tables). */
constexpr uint64_t MB_RAD_SI_VM_SPACE_PAGES = 1ULL << 26; /* 256 GiB */
constexpr uint64_t MB_RAD_SI_DIR_BYTES = (MB_RAD_SI_VM_SPACE_PAGES >> 10) * 8ULL;
constexpr uint64_t MB_RAD_SI_TBL_BYTES = 1024ULL * 8ULL;

uint64_t mb_radeon_vm2_make_pte(uint64_t addr, mb_radeon_vm_flags_t flags, uint32_t frag);
uint64_t mb_radeon_vm2_make_pde(uint64_t table_addr);
[[nodiscard]] mb_errno_t mb_radeon_vm2_map_pages(const mb_radeon_tables_t *MB_NONNULL tbl,
                                                 uint64_t dir_addr, uint64_t va,
                                                 const uint64_t *MB_NONNULL addrs, size_t page_count,
                                                 mb_radeon_vm_flags_t flags);
[[nodiscard]] mb_errno_t mb_radeon_vm2_unmap(const mb_radeon_tables_t *MB_NONNULL tbl,
                                             uint64_t dir_addr, uint64_t va, uint64_t bytes);
bool mb_radeon_vm2_walk(const mb_radeon_tables_t *MB_NONNULL tbl, uint64_t dir_addr, uint64_t va,
                        uint64_t *MB_NONNULL out_addr, uint64_t *MB_NULLABLE out_pte);

/* ---------------- Near/Far Contiguous VRAM Allocator ---------------- */

constexpr size_t MB_RAD_VRAM_MAX_RUNS = 64U;

enum mb_radeon_reach : uint8_t {
    MB_RAD_REACH_NEVER = 0,
    MB_RAD_REACH_NEEDED = 1,
    MB_RAD_REACH_UNSAID_MOVABLE = 2,
    MB_RAD_REACH_UNSAID_SHARED = 3,
};

typedef struct {
    uint64_t first_page;
    uint64_t pages;
} mb_radeon_vram_run_t;

typedef struct {
    mb_radeon_vram_run_t free_runs[MB_RAD_VRAM_MAX_RUNS];
    size_t run_count;
    uint64_t total_bytes;
    uint64_t used_bytes;
} mb_radeon_vram_pool_t;

typedef struct {
    mb_radeon_vram_pool_t near_pool;
    mb_radeon_vram_pool_t far_pool;
} mb_radeon_vram_t;

typedef struct {
    uint64_t offset;
    uint64_t bytes;
    bool is_far;
} mb_radeon_vram_alloc_t;

void mb_radeon_vram_init(mb_radeon_vram_t *MB_NONNULL v, uint64_t near_start, uint64_t near_end,
                         uint64_t far_start, uint64_t far_end);
bool mb_radeon_vram_take(mb_radeon_vram_t *MB_NONNULL v, uint64_t bytes, uint64_t align,
                         enum mb_radeon_reach reach, mb_radeon_vram_alloc_t *MB_NONNULL out);
void mb_radeon_vram_give(mb_radeon_vram_t *MB_NONNULL v, const mb_radeon_vram_alloc_t *MB_NONNULL a);

/* ---------------- PM4 / SDMA5 / SI-DMA Packet Builders & IH 5.2.1 Decoder ---------------- */

constexpr uint8_t MB_RAD_PM4_NOP = 0x10U;
constexpr uint8_t MB_RAD_PM4_CONTEXT_CONTROL = 0x28U;
constexpr uint8_t MB_RAD_PM4_WRITE_DATA = 0x37U;
constexpr uint8_t MB_RAD_PM4_WAIT_REG_MEM = 0x3cU;
constexpr uint8_t MB_RAD_PM4_INDIRECT_BUFFER = 0x3fU;
constexpr uint8_t MB_RAD_PM4_PFP_SYNC_ME = 0x42U;
constexpr uint8_t MB_RAD_PM4_SURFACE_SYNC = 0x43U;
constexpr uint8_t MB_RAD_PM4_EVENT_WRITE_EOP = 0x47U;
constexpr uint8_t MB_RAD_PM4_RELEASE_MEM = 0x49U;
constexpr uint8_t MB_RAD_PM4_ACQUIRE_MEM = 0x58U;
constexpr uint8_t MB_RAD_PM4_SWITCH_BUFFER = 0x8bU;
constexpr uint32_t MB_RAD_PM4_FILLER = 0x80000000U;

constexpr uint32_t MB_RAD_SDMA5_OP_NOP = 0U;
constexpr uint32_t MB_RAD_SDMA5_OP_COPY = 1U;
constexpr uint32_t MB_RAD_SDMA5_OP_WRITE = 2U;
constexpr uint32_t MB_RAD_SDMA5_OP_INDIRECT = 4U;
constexpr uint32_t MB_RAD_SDMA5_OP_FENCE = 5U;
constexpr uint32_t MB_RAD_SDMA5_OP_TRAP = 6U;
constexpr uint32_t MB_RAD_SDMA5_OP_POLL_REGMEM = 8U;
constexpr uint32_t MB_RAD_SDMA5_OP_CONST_FILL = 11U;

constexpr uint32_t MB_RAD_SIDMA_OP_WRITE = 2U;
constexpr uint32_t MB_RAD_SIDMA_OP_COPY = 3U;
constexpr uint32_t MB_RAD_SIDMA_OP_NOP = 15U;

static inline uint32_t mb_rad_pm4_hdr(uint8_t op, uint32_t body_dw, bool compute) {
    return (3U << 30) | (((body_dw > 0U ? body_dw - 1U : 0U) & 0x3fffU) << 16) |
           ((uint32_t)op << 8) | (compute ? 2U : 0U);
}

size_t mb_radeon_pm4_write_data32(uint32_t *MB_NONNULL out, size_t cap, bool compute,
                                  uint64_t dst_va, uint32_t val);
size_t mb_radeon_pm4_wait_mem_eq(uint32_t *MB_NONNULL out, size_t cap, bool compute, uint64_t va,
                                 uint32_t ref, uint32_t mask, uint32_t interval);
size_t mb_radeon_sdma5_write32(uint32_t *MB_NONNULL out, size_t cap, uint64_t dst_va, uint32_t val);
size_t mb_radeon_sdma5_copy(uint32_t *MB_NONNULL out, size_t cap, uint64_t src_va, uint64_t dst_va,
                            uint32_t bytes);
size_t mb_radeon_sidma_write32(uint32_t *MB_NONNULL out, size_t cap, uint64_t dst_va, uint32_t val);

typedef struct {
    uint8_t client_id;
    uint8_t src_id;
    uint8_t ring_id;
    uint8_t vmid;
    uint64_t timestamp;
    uint32_t src_data[4];
} mb_radeon_ih_entry_t;

void mb_radeon_ih_decode(const uint32_t raw[MB_NONNULL static 8],
                         mb_radeon_ih_entry_t *MB_NONNULL out);
void mb_radeon_ih_encode(const mb_radeon_ih_entry_t *MB_NONNULL ev,
                         uint32_t raw[MB_NONNULL static 8]);

/* ---------------- Southern Islands PowerPlay DPM Policy ---------------- */

constexpr uint16_t MB_RAD_SI_CLASS_UI_MASK = 0x0007U;
constexpr uint16_t MB_RAD_SI_CLASS_UI_BATTERY = 0x0001U;
constexpr uint16_t MB_RAD_SI_CLASS_UI_PERFORMANCE = 0x0002U;
constexpr uint16_t MB_RAD_SI_CLASS_THERMAL = 0x0010U;
constexpr uint16_t MB_RAD_SI_CLASS_ACPI = 0x0020U;
constexpr uint32_t MB_RAD_SI_SHORTEST_BLANK_US = 450U;
constexpr int32_t MB_RAD_SI_HOT_MC = 120000;
constexpr int32_t MB_RAD_SI_COOL_MC = 90000;
constexpr size_t MB_RAD_SI_MAX_STATES = 6U;
constexpr size_t MB_RAD_SI_MAX_LEVELS = 4U;

typedef struct {
    uint32_t engine_10khz;
    uint32_t memory_10khz;
    uint16_t vddc_mv;
    uint16_t vddci_mv;
} mb_radeon_si_level_t;

typedef struct {
    uint16_t class_flags;
    bool single_display_only;
    uint8_t level_count;
    mb_radeon_si_level_t levels[MB_RAD_SI_MAX_LEVELS];
} mb_radeon_si_state_t;

typedef struct {
    uint8_t state_count;
    mb_radeon_si_state_t states[MB_RAD_SI_MAX_STATES];
    uint8_t core_step_count;
    uint16_t core_steps_mv[16];
} mb_radeon_si_pp_t;

typedef struct {
    bool displays_known;
    uint32_t display_count;
    uint32_t blank_us;
    uint32_t dispclk_10khz;
    bool platform_limit;
    int32_t temp_mc;
    bool prev_gpu_too_hot;
} mb_radeon_si_env_t;

typedef struct {
    uint8_t state_idx;
    uint8_t level_count;
    mb_radeon_si_level_t levels[MB_RAD_SI_MAX_LEVELS];
    bool low_only;
    bool mem_switching_off;
    bool gpu_too_hot;
} mb_radeon_si_plan_t;

void mb_radeon_si_d700_default_pp(mb_radeon_si_pp_t *MB_NONNULL out);
[[nodiscard]] mb_errno_t mb_radeon_si_dpm_plan(const mb_radeon_si_pp_t *MB_NONNULL pp,
                                               const mb_radeon_si_env_t *MB_NONNULL env,
                                               mb_radeon_si_plan_t *MB_NONNULL out);

/* ---------------- Register-Faithful RDNA2 + SI Hardware Simulator ---------------- */

constexpr size_t MB_RAD_SIM_MAX_RINGS = 11U; /* 0=GFX, 1=DMA0, 2..9=COMP0..7, 10=DMA1 */

typedef struct {
    void *MB_NULLABLE ctx;
    bool (*MB_NONNULL read_mem)(void *MB_NULLABLE ctx, uint64_t addr, bool is_system,
                                void *MB_NONNULL dst, size_t len);
    bool (*MB_NONNULL write_mem)(void *MB_NULLABLE ctx, uint64_t addr, bool is_system,
                                 const void *MB_NONNULL src, size_t len);
} mb_radeon_sim_mem_t;

typedef struct {
    enum mb_radeon_part part;
    bool is_rdna2;
    mb_radeon_sim_mem_t mem;
    mb_radeon_tables_t vm_tbl;
    uint64_t timestamp_ticks;
    uint64_t ih_count;
    uint32_t vram_lost_count;
    uint32_t ring_resets;
    uint32_t chip_resets;
    uint32_t vblank_count;
    /* SI DPM / thermal state */
    mb_radeon_si_pp_t si_pp;
    mb_radeon_si_plan_t si_plan;
    bool si_plimit;
    int32_t temp_mc;
} mb_radeon_sim_t;

enum mb_radeon_exec_status : uint8_t {
    MB_RAD_EXEC_DONE = 0,
    MB_RAD_EXEC_STALLED = 1, /* WAIT_REG_MEM / POLL_REGMEM condition never met (hang!) */
    MB_RAD_EXEC_FAULT = 2,   /* Unmapped VA or permission fault */
};

void mb_radeon_sim_init(mb_radeon_sim_t *MB_NONNULL sim, enum mb_radeon_part part,
                        mb_radeon_sim_mem_t mem, mb_radeon_tables_t vm_tbl);
enum mb_radeon_exec_status mb_radeon_sim_exec_ib(mb_radeon_sim_t *MB_NONNULL sim,
                                                 uint64_t vm_root_addr, uint32_t ip_type,
                                                 uint64_t ib_va, uint32_t ib_bytes,
                                                 uint32_t max_steps,
                                                 uint64_t *MB_NULLABLE out_fault_va);

#endif /* MB_LIB_RADEON_H */
