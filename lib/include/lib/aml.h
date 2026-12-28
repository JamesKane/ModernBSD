/* SPDX-License-Identifier: BSD-2-Clause */
/* Copyright (c) 2026, James R Kane */
/*
 * Layer 2 Pure ISO C23 Native ACPI AML Bytecode Interpreter & Namespace Evaluator
 * (docs/lld/aml.md, Charter D7). Zero raw-boundary lines; runs identically on
 * host (with ASan/UBSan/libFuzzer) and in kernel across amd64, arm64, riscv64.
 */

#ifndef MB_LIB_AML_H
#define MB_LIB_AML_H

#include <mb/types.h>

constexpr size_t MB_AML_MAX_NODES = 1024U;
constexpr size_t MB_AML_MAX_STR = 64U;
constexpr size_t MB_AML_MAX_BUF = 256U;
constexpr size_t MB_AML_MAX_PKG = 16U;
constexpr size_t MB_AML_MAX_DEPTH = 16U;
constexpr uint32_t MB_AML_MAX_STEPS = 65536U;
constexpr uint16_t MB_AML_NODE_NONE = 0xffffU;

enum mb_aml_obj_tag : uint8_t {
    MB_AML_UNINIT = 0,
    MB_AML_INT,
    MB_AML_STR,
    MB_AML_BUF,
    MB_AML_PKG,
    MB_AML_DEVICE,
    MB_AML_PROCESSOR,
    MB_AML_THERMAL,
    MB_AML_POWER_RES,
    MB_AML_OPREGION,
    MB_AML_FIELD,
    MB_AML_METHOD,
    MB_AML_MUTEX,
};

enum mb_aml_region_space : uint8_t {
    MB_AML_SPACE_MEMORY = 0x00U,
    MB_AML_SPACE_IO = 0x01U,
    MB_AML_SPACE_PCI_CFG = 0x02U,
    MB_AML_SPACE_EC = 0x03U,
    MB_AML_SPACE_SMBUS = 0x04U,
};

enum mb_aml_res_kind : uint8_t {
    MB_AML_RES_NONE = 0,
    MB_AML_RES_IRQ,
    MB_AML_RES_MEM,
    MB_AML_RES_IO,
};

typedef struct {
    enum mb_aml_res_kind kind;
    uint64_t base;
    uint64_t length;
    uint32_t irq;
    bool edge_triggered;
    bool active_low;
} mb_aml_res_t;

typedef struct {
    enum mb_aml_obj_tag tag;
    uint64_t intval;
    size_t len;
    uint8_t bytes[MB_AML_MAX_BUF];
    uint64_t pkg_ints[MB_AML_MAX_PKG];
    uint16_t pkg_count;
} mb_aml_val_t;

/* Narrow typed hardware side-effect vtable supplied by L2 or host tests. */
typedef struct {
    void *MB_NULLABLE ctx;
    bool (*MB_NULLABLE read_region)(void *MB_NULLABLE ctx, enum mb_aml_region_space space,
                                    uint64_t addr, uint8_t bit_width, uint64_t *MB_NONNULL out);
    bool (*MB_NULLABLE write_region)(void *MB_NULLABLE ctx, enum mb_aml_region_space space,
                                     uint64_t addr, uint8_t bit_width, uint64_t val);
} mb_aml_ops_t;

typedef struct {
    char name[4]; /* 4-byte ACPI NameSeg */
    uint16_t parent;
    enum mb_aml_obj_tag tag;
    uint8_t method_flags; /* bits 0..2: arg count */
    uint8_t field_bit_width;
    uint8_t region_space;
    uint16_t field_region_node;
    uint32_t field_bit_offset;
    uint64_t intval;
    uint64_t region_offset;
    uint64_t region_length;
    /* Method bytecode slice (points into retained DSDT/SSDT table span). */
    const uint8_t *MB_NULLABLE code;
    size_t code_len;
    /* Small inline buffer/string payload for static Name() objects. */
    uint16_t data_len;
    uint8_t data[MB_AML_MAX_BUF];
} mb_aml_node_t;

typedef struct {
    mb_aml_val_t locals[8];
    mb_aml_val_t args[7];
    uint16_t scope;
    uint32_t *MB_NULLABLE steps;
    uint32_t depth;
    bool returned;
    bool broken;
    mb_aml_val_t ret_val;
} mb_aml_frame_t;

typedef struct {
    mb_aml_ops_t ops;
    uint16_t node_count;
    uint16_t tables_loaded;
    uint32_t skipped_opcodes;
    uint32_t eval_count;
    mb_aml_node_t nodes[MB_AML_MAX_NODES];
    mb_aml_frame_t frames[MB_AML_MAX_DEPTH];
} mb_aml_state_t;

void mb_aml_init(mb_aml_state_t *MB_NONNULL st, const mb_aml_ops_t *MB_NULLABLE ops);

/* Parse an ACPI DSDT or SSDT table (including 36-byte SDT header) into the namespace. */
[[nodiscard]] mb_errno_t mb_aml_load_table(mb_aml_state_t *MB_NONNULL st, mb_span_t table_bytes);

/* Parse raw AML TermList bytes (without 36-byte SDT header) into a parent scope. */
[[nodiscard]] mb_errno_t mb_aml_load_termlist(mb_aml_state_t *MB_NONNULL st, uint16_t scope,
                                              mb_span_t code);

/* Resolve an ACPI path (e.g. "\\_SB_.PCI0._STA" or "_S5_") to a node index. */
uint16_t mb_aml_lookup(const mb_aml_state_t *MB_NONNULL st, uint16_t scope,
                       const char *MB_NONNULL path);

/* Evaluate a named object or control method with up to 7 arguments. */
[[nodiscard]] mb_errno_t mb_aml_eval(mb_aml_state_t *MB_NONNULL st, uint16_t scope,
                                     const char *MB_NONNULL path,
                                     const mb_aml_val_t *MB_NULLABLE args, size_t nargs,
                                     mb_aml_val_t *MB_NONNULL out);

/* Decode a compressed ACPI EISA ID integer (e.g. 0x080AD041 -> "PNP0A08") into out[8]. */
void mb_aml_decode_eisa_id(uint32_t id, char out[MB_NONNULL static 8]);

/* Find all MB_AML_DEVICE nodes matching a _HID string (e.g. "PNP0A08" or "CIXH1000"). */
size_t mb_aml_find_devices(mb_aml_state_t *MB_NONNULL st, const char *MB_NONNULL hid,
                           uint16_t *MB_NONNULL out_nodes, size_t max_out);

/* Decode ACPI _CRS resource buffer (IRQ, Extended IRQ, Memory32Fixed, QWordAddr, IO). */
size_t mb_aml_decode_crs(mb_span_t crs_buf, mb_aml_res_t *MB_NONNULL out, size_t max_out);

#endif /* MB_LIB_AML_H */
