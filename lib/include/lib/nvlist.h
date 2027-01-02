/* SPDX-License-Identifier: BSD-2-Clause */
/* Copyright (c) 2026, James R Kane */
/*
 * Layer 2 pure C23 bounds-checked XDR nvlist parser and bounded encoder
 * for ZFS-Lite vdev labels, MOS configs, and /dev/zfs control plane
 * (docs/lld/zfs-read.md). Zero raw-boundary lines, zero heap allocation.
 *
 * Wire format follows Sun/OpenZFS XDR nvlist encoding and FreeBSD's
 * BSD-2-Clause stand/libsa/zfs/nvlist.{h,c} (Copyright 2020 Toomas Soome).
 */

#ifndef MB_LIB_NVLIST_H
#define MB_LIB_NVLIST_H

#include <mb/types.h>

enum mb_nvl_type : uint32_t {
    MB_NVL_UNKNOWN = 0U,
    MB_NVL_BOOLEAN = 1U,
    MB_NVL_BYTE = 2U,
    MB_NVL_INT16 = 3U,
    MB_NVL_UINT16 = 4U,
    MB_NVL_INT32 = 5U,
    MB_NVL_UINT32 = 6U,
    MB_NVL_INT64 = 7U,
    MB_NVL_UINT64 = 8U,
    MB_NVL_STRING = 9U,
    MB_NVL_BYTE_ARRAY = 10U,
    MB_NVL_INT16_ARRAY = 11U,
    MB_NVL_UINT16_ARRAY = 12U,
    MB_NVL_INT32_ARRAY = 13U,
    MB_NVL_UINT32_ARRAY = 14U,
    MB_NVL_INT64_ARRAY = 15U,
    MB_NVL_UINT64_ARRAY = 16U,
    MB_NVL_STRING_ARRAY = 17U,
    MB_NVL_HRTIME = 18U,
    MB_NVL_NVLIST = 19U,
    MB_NVL_NVLIST_ARRAY = 20U,
    MB_NVL_BOOLEAN_VALUE = 21U,
    MB_NVL_INT8 = 22U,
    MB_NVL_UINT8 = 23U,
    MB_NVL_BOOLEAN_ARRAY = 24U,
    MB_NVL_INT8_ARRAY = 25U,
    MB_NVL_UINT8_ARRAY = 26U,
};

constexpr uint8_t MB_NVL_ENCODE_NATIVE = 0U;
constexpr uint8_t MB_NVL_ENCODE_XDR = 1U;
constexpr uint32_t MB_NVL_VERSION = 0U;
constexpr uint32_t MB_NVL_UNIQUE_NAME = 1U;
constexpr uint32_t MB_NVL_MAX_DEPTH = 16U;

/* View over a validated XDR or Native nvlist body. */
typedef struct {
    mb_span_t body;
    size_t first_pair_off;
    uint32_t version;
    uint32_t nvflag;
    uint8_t encoding; /* MB_NVL_ENCODE_XDR or MB_NVL_ENCODE_NATIVE */
} mb_nvl_view_t;

/* Parsed view of one nvpair inside a validated mb_nvl_view_t. */
typedef struct {
    const char *MB_NONNULL name;
    size_t name_len;
    enum mb_nvl_type type;
    uint32_t nelem;
    uint8_t encoding;
    mb_span_t value_raw; /* raw payload bytes (for nested nvlist/array: child pair stream) */
    size_t next_off;     /* byte offset of next nvpair inside parent view->body */
} mb_nvpair_view_t;

/* Open a packed XDR or Native (LP64 LE) nvlist (with 4-byte nvs_header_t) and validate recursively. */
[[nodiscard]] mb_errno_t mb_nvl_open(mb_span_t packed, mb_nvl_view_t *MB_NONNULL out_view);

/* Open a nested XDR nvlist body (no 4-byte nvs_header_t) and validate recursively. */
[[nodiscard]] mb_errno_t mb_nvl_open_body(mb_span_t body, uint32_t depth,
                                          mb_nvl_view_t *MB_NONNULL out_view,
                                          size_t *MB_NULLABLE out_consumed);

/* Open a nested Native (LP64 LE) nvlist pair stream and validate recursively. */
[[nodiscard]] mb_errno_t mb_nvl_open_native_pairs(mb_span_t pairs, uint32_t depth,
                                                  mb_nvl_view_t *MB_NONNULL out_view,
                                                  size_t *MB_NULLABLE out_consumed);

/* Iterate over pairs in a validated view: start with *cursor = 0. */
[[nodiscard]] bool mb_nvl_next(const mb_nvl_view_t *MB_NONNULL view, size_t *MB_NONNULL cursor,
                               mb_nvpair_view_t *MB_NONNULL out_pair);

/* Find first pair matching exact NUL-terminated name. */
[[nodiscard]] mb_errno_t mb_nvl_find(const mb_nvl_view_t *MB_NONNULL view,
                                     const char *MB_NONNULL name,
                                     mb_nvpair_view_t *MB_NONNULL out_pair);

/* Typed scalar/compound lookups on a validated view (works for both XDR and Native). */
[[nodiscard]] mb_errno_t mb_nvl_get_u64(const mb_nvl_view_t *MB_NONNULL view,
                                        const char *MB_NONNULL name, uint64_t *MB_NONNULL out);
[[nodiscard]] mb_errno_t mb_nvl_get_i64(const mb_nvl_view_t *MB_NONNULL view,
                                        const char *MB_NONNULL name, int64_t *MB_NONNULL out);
[[nodiscard]] mb_errno_t mb_nvl_get_u32(const mb_nvl_view_t *MB_NONNULL view,
                                        const char *MB_NONNULL name, uint32_t *MB_NONNULL out);
[[nodiscard]] mb_errno_t mb_nvl_get_i32(const mb_nvl_view_t *MB_NONNULL view,
                                        const char *MB_NONNULL name, int32_t *MB_NONNULL out);
[[nodiscard]] mb_errno_t mb_nvl_get_bool_val(const mb_nvl_view_t *MB_NONNULL view,
                                             const char *MB_NONNULL name, bool *MB_NONNULL out);
[[nodiscard]] mb_errno_t mb_nvl_get_string(const mb_nvl_view_t *MB_NONNULL view,
                                           const char *MB_NONNULL name,
                                           const char *MB_NULLABLE *MB_NONNULL out_ptr,
                                           size_t *MB_NONNULL out_len);
[[nodiscard]] mb_errno_t mb_nvl_copy_string(const mb_nvl_view_t *MB_NONNULL view,
                                            const char *MB_NONNULL name, char *MB_NONNULL dst,
                                            size_t dst_cap);
[[nodiscard]] mb_errno_t mb_nvl_get_bytes(const mb_nvl_view_t *MB_NONNULL view,
                                          const char *MB_NONNULL name, mb_span_t *MB_NONNULL out);
[[nodiscard]] mb_errno_t mb_nvl_get_nvlist(const mb_nvl_view_t *MB_NONNULL view,
                                           const char *MB_NONNULL name,
                                           mb_nvl_view_t *MB_NONNULL out);

/* Extract element `index` from a DATA_TYPE_NVLIST_ARRAY pair. */
[[nodiscard]] mb_errno_t mb_nvl_array_elem(const mb_nvpair_view_t *MB_NONNULL pair, uint32_t index,
                                           mb_nvl_view_t *MB_NONNULL out);

/* Extract element `index` from a DATA_TYPE_UINT64_ARRAY pair. */
[[nodiscard]] mb_errno_t mb_nvl_u64_array_elem(const mb_nvpair_view_t *MB_NONNULL pair,
                                               uint32_t index, uint64_t *MB_NONNULL out);

/* ---------------- Bounded XDR & Native nvlist Encoder ---------------- */

typedef struct {
    uint8_t *MB_NONNULL buf;
    size_t cap;
    size_t len;
    uint8_t encoding;
    bool failed;
} mb_nvl_enc_t;

void mb_nvl_enc_init(mb_nvl_enc_t *MB_NONNULL enc, mb_mut_span_t dst, bool with_outer_header,
                     uint32_t nvflag);
void mb_nvl_enc_init_native(mb_nvl_enc_t *MB_NONNULL enc, mb_mut_span_t dst,
                            bool with_outer_header, uint32_t nvflag);
void mb_nvl_enc_add_bool(mb_nvl_enc_t *MB_NONNULL enc, const char *MB_NONNULL name);
void mb_nvl_enc_add_bool_val(mb_nvl_enc_t *MB_NONNULL enc, const char *MB_NONNULL name, bool val);
void mb_nvl_enc_add_i32(mb_nvl_enc_t *MB_NONNULL enc, const char *MB_NONNULL name, int32_t val);
void mb_nvl_enc_add_u32(mb_nvl_enc_t *MB_NONNULL enc, const char *MB_NONNULL name, uint32_t val);
void mb_nvl_enc_add_i64(mb_nvl_enc_t *MB_NONNULL enc, const char *MB_NONNULL name, int64_t val);
void mb_nvl_enc_add_u64(mb_nvl_enc_t *MB_NONNULL enc, const char *MB_NONNULL name, uint64_t val);
void mb_nvl_enc_add_u64_array(mb_nvl_enc_t *MB_NONNULL enc, const char *MB_NONNULL name,
                              const uint64_t *MB_NONNULL vals, uint32_t count);
void mb_nvl_enc_add_string(mb_nvl_enc_t *MB_NONNULL enc, const char *MB_NONNULL name,
                           const char *MB_NONNULL val);
void mb_nvl_enc_add_bytes(mb_nvl_enc_t *MB_NONNULL enc, const char *MB_NONNULL name,
                          mb_span_t bytes);
/* Add a pre-encoded nested nvlist body (encoded with with_outer_header=false). */
void mb_nvl_enc_add_nvlist_body(mb_nvl_enc_t *MB_NONNULL enc, const char *MB_NONNULL name,
                                mb_span_t nested_body);
/* Add an array of pre-encoded nested nvlist bodies. */
void mb_nvl_enc_add_nvlist_array(mb_nvl_enc_t *MB_NONNULL enc, const char *MB_NONNULL name,
                                 const mb_span_t *MB_NONNULL bodies, uint32_t count);
/* Streaming nested nvlist / nvlist-array helpers for Native (LP64 LE) encoder (zero temp bufs). */
void mb_nvl_enc_native_begin_sub(mb_nvl_enc_t *MB_NONNULL enc, const char *MB_NONNULL name);
void mb_nvl_enc_native_begin_array(mb_nvl_enc_t *MB_NONNULL enc, const char *MB_NONNULL name,
                                   uint32_t count);
void mb_nvl_enc_native_end_sub(mb_nvl_enc_t *MB_NONNULL enc);
[[nodiscard]] mb_errno_t mb_nvl_enc_finish(mb_nvl_enc_t *MB_NONNULL enc,
                                           size_t *MB_NONNULL out_len);

#endif /* MB_LIB_NVLIST_H */
