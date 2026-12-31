/* SPDX-License-Identifier: BSD-2-Clause */
/* Copyright (c) 2026, James R Kane */
/*
 * Layer 2 Machine Graph: flat, cycle-checked, immutable hardware description
 * parsed from ACPI tables or Flattened Devicetree (FDT). Zero raw-boundary lines.
 */

#ifndef MB_MACHINE_GRAPH_H
#define MB_MACHINE_GRAPH_H

#include <mb/types.h>

constexpr uint16_t MB_BLOCK_NONE = 0xffffU;
constexpr size_t MB_GRAPH_MAX_BLOCKS = 256U;
constexpr size_t MB_GRAPH_MAX_EDGES = 1024U;
constexpr size_t MB_GRAPH_MAX_RANGES = 512U;
constexpr size_t MB_GRAPH_MAX_CPUS = MB_MAX_CPUS;
constexpr size_t MB_GRAPH_MAX_ISOS = 32U;

/* Checked firmware byte-reader supplied by kernel direct-map or host test harness. */
typedef struct {
    void *MB_NULLABLE ctx;
    bool (*MB_NONNULL read_bytes)(void *MB_NULLABLE ctx, mb_paddr_t pa, size_t len,
                                  mb_span_t *MB_NONNULL out);
} mb_fw_reader_t;

enum mb_block_kind : uint8_t {
    MB_BLK_UNKNOWN = 0,
    MB_BLK_CPU,
    MB_BLK_INTC,
    MB_BLK_TIMER,
    MB_BLK_UART,
    MB_BLK_CLOCK,
    MB_BLK_PCI_HOST,
    MB_BLK_PEER,
    MB_BLK_BUS,
    MB_BLK_IOMMU,
    MB_BLK_I2C,
    MB_BLK_GPIO,
    MB_BLK_SDHCI,
    MB_BLK_GPU,
    MB_BLK_RESET,
    MB_BLK_POWER,
    MB_BLK_NIC,
    MB_BLK_USB,
    MB_BLK_CACHE,
    MB_BLK_SENSOR,
};

enum mb_iommu_model : uint8_t {
    MB_IOMMU_MODEL_NONE = 0,
    MB_IOMMU_MODEL_VTD = 1,
    MB_IOMMU_MODEL_AMDVI = 2,
    MB_IOMMU_MODEL_SMMUV3 = 3,
    MB_IOMMU_MODEL_RISCV = 4,
};

enum mb_intc_model : uint8_t {
    MB_INTC_NONE = 0,
    MB_INTC_LAPIC,
    MB_INTC_IOAPIC,
    MB_INTC_GICV3_DIST,
    MB_INTC_GICV3_REDIST,
    MB_INTC_GICV3_ITS,
    MB_INTC_PLIC,
    MB_INTC_RISCV_INTC,
    MB_INTC_APLIC,
    MB_INTC_IMSIC,
};

enum mb_uart_model : uint8_t {
    MB_UART_NONE = 0,
    MB_UART_16550_IO,
    MB_UART_16550_MMIO,
    MB_UART_PL011,
    MB_UART_SBI,
    MB_UART_DW_APB,
    MB_UART_XSCALE_MMIO,
    MB_UART_QCOM_GENI,
};

enum mb_nic_model : uint8_t {
    MB_NIC_NONE = 0,
    MB_NIC_SPACEMIT_EMAC = 1,
    MB_NIC_SNPS_DWMAC = 2,
    MB_NIC_JH7110_DWMAC = 3,
};

enum mb_timer_model : uint8_t {
    MB_TIMER_NONE = 0,
    MB_TIMER_LAPIC,
    MB_TIMER_HPET,
    MB_TIMER_PMTIMER,
    MB_TIMER_ARM_GENERIC,
    MB_TIMER_RISCV_SBI,
};

enum mb_peer_model : uint8_t {
    MB_PEER_NONE = 0,
    MB_PEER_SIPI,
    MB_PEER_PSCI_SMC,
    MB_PEER_PSCI_HVC,
    MB_PEER_SBI,
    MB_PEER_SCMI,
    MB_PEER_QCOM_RPMH,
    MB_PEER_JH7110_PMU,
    MB_PEER_APPLE_SMC,
    MB_PEER_ITE_SUPERIO,
};

enum mb_block_state : uint8_t {
    MB_START_OK = 0,
    MB_START_DISABLED = 1,
    MB_START_WRONG = 2,
};

enum mb_edge_kind : uint8_t {
    MB_EDGE_BUS = 0,
    MB_EDGE_INTERRUPT,
    MB_EDGE_MSI,
    MB_EDGE_STARTED_BY,
};

enum mb_irq_trigger : uint8_t {
    MB_IRQ_LEVEL_HIGH = 0,
    MB_IRQ_LEVEL_LOW,
    MB_IRQ_EDGE_RISING,
    MB_IRQ_EDGE_FALLING,
};

typedef struct {
    uint32_t number;
    enum mb_irq_trigger trigger;
    bool valid;
} mb_irq_spec_t;

typedef struct {
    uint64_t base;
    uint64_t size;
    uint8_t reg_shift;
    bool is_io_port;
} mb_reg_range_t;

typedef struct {
    enum mb_edge_kind kind;
    uint16_t from_block;
    uint16_t to_block;
    uint32_t target_phandle;
    uint32_t index;
    mb_irq_spec_t irq;
    bool resolved;
} mb_edge_t;

typedef struct {
    uint64_t hw_id;
    uint32_t acpi_uid;
    uint16_t cluster_id;
    uint16_t capacity; /* 0 = default 1024; 1..1024 normalized compute capacity */
    uint64_t isa_features;
    uint32_t cbo_block_size;
    bool can_start;
    bool is_boot_cpu;
} mb_cpu_desc_t;

typedef struct {
    uint8_t source_irq;
    uint32_t gsi;
    enum mb_irq_trigger trigger;
} mb_irq_iso_t;

typedef struct {
    uint16_t id;
    enum mb_block_kind kind;
    enum mb_block_state state;
    uint8_t sub_model;
    uint32_t phandle;
    uint16_t first_range;
    uint16_t range_count;
    uint16_t first_edge;
    uint16_t edge_count;
    uint32_t gsi_base;
    uint64_t freq_hz;
    uint64_t dma_max_addr; /* 0 = full 64-bit reach */
    uint64_t dma_offset;
    uint32_t irq_nums[4];
    uint8_t irq_count;
    bool dma_noncoherent;
    bool has_reset_iso;
    char name[32];
    char compat[48];
} mb_block_t;

typedef struct {
    char machine_id[64];
    bool from_acpi;
    bool has_legacy_8259;
    bool bus_dma_noncoherent;
    uint32_t cbo_block_size;
    uint64_t boot_hw_cpu_id;
    uint16_t block_count;
    uint16_t edge_count;
    uint16_t range_count;
    uint16_t cpu_count;
    uint16_t iso_count;
    uint16_t start_count;
    uint16_t console_block;
    uint16_t overlap_count;
    uint16_t dangling_count;
    uint16_t cycle_count;
    uint64_t dsdt_pa;
    uint32_t dsdt_len;
    uint32_t aml_nodes;
    uint16_t aml_tables;
    uint16_t aml_devices;
    mb_block_t blocks[MB_GRAPH_MAX_BLOCKS];
    mb_edge_t edges[MB_GRAPH_MAX_EDGES];
    mb_reg_range_t ranges[MB_GRAPH_MAX_RANGES];
    mb_cpu_desc_t cpus[MB_GRAPH_MAX_CPUS];
    mb_irq_iso_t isos[MB_GRAPH_MAX_ISOS];
    uint16_t start_order[MB_GRAPH_MAX_BLOCKS];
} mb_graph_t;

typedef void (*mb_fdt_rsv_cb_t)(uint64_t base, uint64_t size, bool no_map, void *MB_NULLABLE ctx);

/* Allocation-free FDT reserved-memory walker for early kernel-memory boot. */
[[nodiscard]] mb_errno_t mb_fdt_reserved_memory(mb_span_t dtb, mb_fdt_rsv_cb_t MB_NONNULL cb,
                                                void *MB_NULLABLE ctx);

/* Locate ACPI 2.0 RSDP and/or FDT table from EFI System Table configuration array. */
[[nodiscard]] mb_errno_t mb_efi_find_tables(const mb_fw_reader_t *MB_NONNULL rd,
                                            mb_paddr_t efi_systab, mb_paddr_t *MB_NONNULL out_rsdp,
                                            mb_paddr_t *MB_NONNULL out_dtb);

/* Parse a Flattened Devicetree blob into a flat machine graph. */
[[nodiscard]] mb_errno_t mb_graph_from_fdt(mb_span_t dtb, uint64_t boot_hw_cpu,
                                           mb_graph_t *MB_NONNULL out);

/* Parse ACPI 2.0+ fixed tables starting at RSDP into a flat machine graph. */
[[nodiscard]] mb_errno_t mb_graph_from_acpi(const mb_fw_reader_t *MB_NONNULL rd,
                                            mb_paddr_t rsdp_pa, uint64_t boot_hw_cpu,
                                            const char *MB_NULLABLE uart_hint,
                                            mb_graph_t *MB_NONNULL out);

/* Apply declarative board corrections keyed by machine identity. */
void mb_graph_apply_corrections(mb_graph_t *MB_NONNULL g);

/* Resolve phandle/GSI edges, detect cycles/dangling/overlaps, compute start_order[]. */
void mb_graph_resolve(mb_graph_t *MB_NONNULL g);

/* Graph construction helpers shared by parsers and tests. */
void mb_graph_init(mb_graph_t *MB_NONNULL g);
uint16_t mb_graph_add_block(mb_graph_t *MB_NONNULL g, enum mb_block_kind kind, uint8_t sub_model,
                            const char *MB_NONNULL name, const char *MB_NULLABLE compat);
bool mb_graph_add_range(mb_graph_t *MB_NONNULL g, uint16_t blk_id, mb_reg_range_t range);
bool mb_graph_add_edge(mb_graph_t *MB_NONNULL g, mb_edge_t edge);
bool mb_graph_add_cpu(mb_graph_t *MB_NONNULL g, mb_cpu_desc_t cpu);

/* Query helpers. */
const mb_block_t *MB_NULLABLE mb_graph_find_first(const mb_graph_t *MB_NONNULL g,
                                                  enum mb_block_kind kind, uint8_t sub_model);
const mb_reg_range_t *MB_NULLABLE mb_graph_block_range(const mb_graph_t *MB_NONNULL g,
                                                       const mb_block_t *MB_NONNULL blk,
                                                       size_t idx);
void mb_graph_dump(const mb_graph_t *MB_NONNULL g);

#endif /* MB_MACHINE_GRAPH_H */
