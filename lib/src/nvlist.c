/* SPDX-License-Identifier: BSD-2-Clause */
/* Copyright (c) 2026, James R Kane */
/*
 * Pure C23 bounds-checked XDR and Native (LP64 LE) nvlist parser and bounded
 * encoder for ZFS-Lite vdev labels, MOS configs, and /dev/zfs control plane
 * (docs/lld/zfs-read.md, docs/lld/zfs-control.md). Zero raw-boundary lines,
 * zero heap allocation.
 */

#include <lib/nvlist.h>
#include <mb/mem.h>

static uint32_t rd32be(const uint8_t *MB_NONNULL p) {
    return ((uint32_t)p[0] << 24) | ((uint32_t)p[1] << 16) | ((uint32_t)p[2] << 8) | (uint32_t)p[3];
}

static uint64_t rd64be(const uint8_t *MB_NONNULL p) {
    return ((uint64_t)rd32be(p) << 32) | (uint64_t)rd32be(p + 4U);
}

static uint32_t rd32le(const uint8_t *MB_NONNULL p) {
    return (uint32_t)p[0] | ((uint32_t)p[1] << 8) | ((uint32_t)p[2] << 16) | ((uint32_t)p[3] << 24);
}

static uint64_t rd64le(const uint8_t *MB_NONNULL p) {
    return (uint64_t)rd32le(p) | ((uint64_t)rd32le(p + 4U) << 32);
}

static void wr32be(uint8_t *MB_NONNULL p, uint32_t v) {
    p[0] = (uint8_t)((v >> 24) & 0xffU);
    p[1] = (uint8_t)((v >> 16) & 0xffU);
    p[2] = (uint8_t)((v >> 8) & 0xffU);
    p[3] = (uint8_t)(v & 0xffU);
}

static void wr64be(uint8_t *MB_NONNULL p, uint64_t v) {
    wr32be(p, (uint32_t)(v >> 32));
    wr32be(p + 4U, (uint32_t)(v & 0xffffffffULL));
}

static void wr32le(uint8_t *MB_NONNULL p, uint32_t v) {
    p[0] = (uint8_t)(v & 0xffU);
    p[1] = (uint8_t)((v >> 8) & 0xffU);
    p[2] = (uint8_t)((v >> 16) & 0xffU);
    p[3] = (uint8_t)((v >> 24) & 0xffU);
}

static void wr64le(uint8_t *MB_NONNULL p, uint64_t v) {
    wr32le(p, (uint32_t)(v & 0xffffffffULL));
    wr32le(p + 4U, (uint32_t)(v >> 32));
}

static bool align4_checked(size_t n, size_t *MB_NONNULL out) {
    size_t tmp = 0U;
    if (ckd_add(&tmp, n, (size_t)3U)) {
        return false;
    }
    *out = tmp & ~(size_t)3U;
    return true;
}

static bool align8_checked(size_t n, size_t *MB_NONNULL out) {
    size_t tmp = 0U;
    if (ckd_add(&tmp, n, (size_t)7U)) {
        return false;
    }
    *out = tmp & ~(size_t)7U;
    return true;
}

/* ---------------- XDR Validation ---------------- */

static bool validate_xdr_string(mb_span_t s, size_t *MB_NONNULL off) {
    if (*off > s.len || s.len - *off < 4U) {
        return false;
    }
    uint32_t slen = rd32be(s.ptr + *off);
    *off += 4U;
    size_t padded = 0U;
    if (!align4_checked((size_t)slen, &padded) || padded > s.len - *off) {
        return false;
    }
    *off += padded;
    return true;
}

static bool validate_xdr_payload(mb_span_t payload, enum mb_nvl_type type, uint32_t nelem,
                                 uint32_t depth, size_t *MB_NONNULL consumed) {
    size_t off = 0U;
    switch (type) {
    case MB_NVL_BOOLEAN:
        if (nelem != 0U) {
            return false;
        }
        *consumed = 0U;
        return true;

    case MB_NVL_BYTE:
    case MB_NVL_INT8:
    case MB_NVL_UINT8:
    case MB_NVL_INT16:
    case MB_NVL_UINT16:
    case MB_NVL_INT32:
    case MB_NVL_UINT32:
    case MB_NVL_BOOLEAN_VALUE:
        if (nelem != 1U || payload.len < 4U) {
            return false;
        }
        *consumed = 4U;
        return true;

    case MB_NVL_INT64:
    case MB_NVL_UINT64:
    case MB_NVL_HRTIME:
        if (nelem != 1U || payload.len < 8U) {
            return false;
        }
        *consumed = 8U;
        return true;

    case MB_NVL_STRING:
    case MB_NVL_BYTE_ARRAY:
        if (!validate_xdr_string(payload, &off)) {
            return false;
        }
        *consumed = off;
        return true;

    case MB_NVL_STRING_ARRAY:
        for (uint32_t i = 0U; i < nelem; i++) {
            if (!validate_xdr_string(payload, &off)) {
                return false;
            }
        }
        *consumed = off;
        return true;

    case MB_NVL_BOOLEAN_ARRAY:
    case MB_NVL_INT8_ARRAY:
    case MB_NVL_UINT8_ARRAY:
    case MB_NVL_INT16_ARRAY:
    case MB_NVL_UINT16_ARRAY:
    case MB_NVL_INT32_ARRAY:
    case MB_NVL_UINT32_ARRAY: {
        if (payload.len < 4U) {
            return false;
        }
        uint32_t arr_n = rd32be(payload.ptr);
        if (arr_n != nelem) {
            return false;
        }
        size_t bytes = 0U;
        if (ckd_mul(&bytes, (size_t)arr_n, (size_t)4U) || bytes > payload.len - 4U) {
            return false;
        }
        *consumed = 4U + bytes;
        return true;
    }

    case MB_NVL_INT64_ARRAY:
    case MB_NVL_UINT64_ARRAY: {
        if (payload.len < 4U) {
            return false;
        }
        uint32_t arr_n = rd32be(payload.ptr);
        if (arr_n != nelem) {
            return false;
        }
        size_t bytes = 0U;
        if (ckd_mul(&bytes, (size_t)arr_n, (size_t)8U) || bytes > payload.len - 4U) {
            return false;
        }
        *consumed = 4U + bytes;
        return true;
    }

    case MB_NVL_NVLIST:
    case MB_NVL_NVLIST_ARRAY: {
        if (type == MB_NVL_NVLIST && nelem != 1U) {
            return false;
        }
        if (depth >= MB_NVL_MAX_DEPTH) {
            return false;
        }
        for (uint32_t i = 0U; i < nelem; i++) {
            mb_span_t sub = { .ptr = payload.ptr + off, .len = payload.len - off };
            mb_nvl_view_t sub_view = {};
            size_t sub_used = 0U;
            if (mb_is_err(mb_nvl_open_body(sub, depth + 1U, &sub_view, &sub_used))) {
                return false;
            }
            off += sub_used;
        }
        *consumed = off;
        return true;
    }

    case MB_NVL_UNKNOWN:
    default:
        return false;
    }
}

mb_errno_t mb_nvl_open_body(mb_span_t body, uint32_t depth, mb_nvl_view_t *MB_NONNULL out_view,
                            size_t *MB_NULLABLE out_consumed) {
    memset(out_view, 0, sizeof(*out_view));
    if (body.ptr == nullptr || body.len < 16U || depth > MB_NVL_MAX_DEPTH) {
        return MB_EINVAL;
    }

    uint32_t ver = rd32be(body.ptr);
    uint32_t nvflag = rd32be(body.ptr + 4U);
    if (ver != MB_NVL_VERSION) {
        return MB_EINVAL;
    }

    size_t off = 8U;
    for (;;) {
        if (body.len - off < 8U) {
            return MB_EINVAL;
        }
        uint32_t enc_sz = rd32be(body.ptr + off);
        uint32_t dec_sz = rd32be(body.ptr + off + 4U);
        if (enc_sz == 0U && dec_sz == 0U) {
            off += 8U;
            break;
        }
        if (enc_sz < 20U || dec_sz == 0U || (enc_sz & 3U) != 0U || enc_sz > body.len - off) {
            return MB_EINVAL;
        }

        mb_span_t pair_span = { .ptr = body.ptr + off, .len = (size_t)enc_sz };
        size_t poff = 8U;
        if (!validate_xdr_string(pair_span, &poff)) {
            return MB_EINVAL;
        }
        if (pair_span.len - poff < 8U) {
            return MB_EINVAL;
        }
        uint32_t raw_type = rd32be(pair_span.ptr + poff);
        uint32_t nelem = rd32be(pair_span.ptr + poff + 4U);
        poff += 8U;

        if (raw_type == 0U || raw_type > (uint32_t)MB_NVL_UINT8_ARRAY) {
            return MB_EINVAL;
        }
        mb_span_t payload = { .ptr = pair_span.ptr + poff, .len = pair_span.len - poff };
        size_t payload_used = 0U;
        if (!validate_xdr_payload(payload, (enum mb_nvl_type)raw_type, nelem, depth,
                                  &payload_used)) {
            return MB_EINVAL;
        }
        if (poff + payload_used != pair_span.len) {
            return MB_EINVAL;
        }

        off += (size_t)enc_sz;
    }

    out_view->body.ptr = body.ptr;
    out_view->body.len = off;
    out_view->first_pair_off = 8U;
    out_view->version = ver;
    out_view->nvflag = nvflag;
    out_view->encoding = MB_NVL_ENCODE_XDR;
    if (out_consumed != nullptr) {
        *out_consumed = off;
    }
    return MB_OK;
}

/* ---------------- Native (LP64 LE) Validation ---------------- */

constexpr size_t NVL_NATIVE_NVLIST_T_SIZE = 24U;

static bool validate_native_pair_vlen(enum mb_nvl_type type, uint32_t nelem, size_t vlen) {
    size_t need = 0U;
    switch (type) {
    case MB_NVL_BOOLEAN:
        return nelem == 0U;
    case MB_NVL_BYTE:
    case MB_NVL_INT8:
    case MB_NVL_UINT8:
        return nelem == 1U && vlen >= 1U;
    case MB_NVL_INT16:
    case MB_NVL_UINT16:
        return nelem == 1U && vlen >= 2U;
    case MB_NVL_INT32:
    case MB_NVL_UINT32:
    case MB_NVL_BOOLEAN_VALUE:
        return nelem == 1U && vlen >= 4U;
    case MB_NVL_INT64:
    case MB_NVL_UINT64:
    case MB_NVL_HRTIME:
        return nelem == 1U && vlen >= 8U;
    case MB_NVL_STRING:
        return nelem == 1U && vlen >= 1U;
    case MB_NVL_BYTE_ARRAY:
    case MB_NVL_INT8_ARRAY:
    case MB_NVL_UINT8_ARRAY:
        return (size_t)nelem <= vlen;
    case MB_NVL_INT16_ARRAY:
    case MB_NVL_UINT16_ARRAY:
        return !ckd_mul(&need, (size_t)nelem, (size_t)2U) && need <= vlen;
    case MB_NVL_INT32_ARRAY:
    case MB_NVL_UINT32_ARRAY:
    case MB_NVL_BOOLEAN_ARRAY:
        return !ckd_mul(&need, (size_t)nelem, (size_t)4U) && need <= vlen;
    case MB_NVL_INT64_ARRAY:
    case MB_NVL_UINT64_ARRAY:
        return !ckd_mul(&need, (size_t)nelem, (size_t)8U) && need <= vlen;
    case MB_NVL_STRING_ARRAY:
        return !ckd_mul(&need, (size_t)nelem, (size_t)8U) && need <= vlen;
    case MB_NVL_NVLIST:
        return nelem == 1U && vlen >= NVL_NATIVE_NVLIST_T_SIZE;
    case MB_NVL_NVLIST_ARRAY:
        return !ckd_mul(&need, (size_t)nelem, (size_t)(8U + NVL_NATIVE_NVLIST_T_SIZE)) &&
               need <= vlen;
    case MB_NVL_UNKNOWN:
    default:
        return false;
    }
}

mb_errno_t mb_nvl_open_native_pairs(mb_span_t pairs, uint32_t depth,
                                    mb_nvl_view_t *MB_NONNULL out_view,
                                    size_t *MB_NULLABLE out_consumed) {
    memset(out_view, 0, sizeof(*out_view));
    if (pairs.ptr == nullptr || pairs.len < 4U || depth > MB_NVL_MAX_DEPTH) {
        return MB_EINVAL;
    }

    size_t off = 0U;
    for (;;) {
        if (pairs.len - off < 4U) {
            return MB_EINVAL;
        }
        uint32_t nvp_size = rd32le(pairs.ptr + off);
        if (nvp_size == 0U) {
            off += 4U;
            break;
        }
        if (nvp_size < 16U || (nvp_size & 7U) != 0U || (size_t)nvp_size > pairs.len - off) {
            return MB_EINVAL;
        }
        uint32_t name_sz = rd32le(pairs.ptr + off + 4U);
        uint32_t nelem = rd32le(pairs.ptr + off + 8U);
        uint32_t raw_type = rd32le(pairs.ptr + off + 12U);
        size_t name_aligned = 0U;
        if (name_sz == 0U || !align8_checked((size_t)name_sz, &name_aligned) ||
            16U + name_aligned > (size_t)nvp_size) {
            return MB_EINVAL;
        }
        if (pairs.ptr[off + 16U + (size_t)name_sz - 1U] != '\0') {
            return MB_EINVAL;
        }
        if (raw_type == 0U || raw_type > (uint32_t)MB_NVL_UINT8_ARRAY) {
            return MB_EINVAL;
        }
        size_t vlen = (size_t)nvp_size - (16U + name_aligned);
        if (!validate_native_pair_vlen((enum mb_nvl_type)raw_type, nelem, vlen)) {
            return MB_EINVAL;
        }
        if (raw_type == (uint32_t)MB_NVL_STRING) {
            /* Must contain at least one NUL terminator inside vlen. */
            const uint8_t *vp = pairs.ptr + off + 16U + name_aligned;
            bool has_nul = false;
            for (size_t k = 0U; k < vlen; k++) {
                if (vp[k] == '\0') {
                    has_nul = true;
                    break;
                }
            }
            if (!has_nul) {
                return MB_EINVAL;
            }
        }
        off += (size_t)nvp_size;

        if (raw_type == (uint32_t)MB_NVL_NVLIST || raw_type == (uint32_t)MB_NVL_NVLIST_ARRAY) {
            if (depth >= MB_NVL_MAX_DEPTH) {
                return MB_EINVAL;
            }
            for (uint32_t i = 0U; i < nelem; i++) {
                mb_span_t sub = { .ptr = pairs.ptr + off, .len = pairs.len - off };
                mb_nvl_view_t sub_v = {};
                size_t sub_used = 0U;
                mb_errno_t err = mb_nvl_open_native_pairs(sub, depth + 1U, &sub_v, &sub_used);
                if (mb_is_err(err)) {
                    return err;
                }
                off += sub_used;
            }
        }
    }

    out_view->body.ptr = pairs.ptr;
    out_view->body.len = off;
    out_view->first_pair_off = 0U;
    out_view->version = MB_NVL_VERSION;
    out_view->nvflag = MB_NVL_UNIQUE_NAME;
    out_view->encoding = MB_NVL_ENCODE_NATIVE;
    if (out_consumed != nullptr) {
        *out_consumed = off;
    }
    return MB_OK;
}

mb_errno_t mb_nvl_open(mb_span_t packed, mb_nvl_view_t *MB_NONNULL out_view) {
    memset(out_view, 0, sizeof(*out_view));
    if (packed.ptr == nullptr || packed.len < 16U) {
        return MB_EINVAL;
    }
    uint8_t encoding = packed.ptr[0];
    if (encoding == MB_NVL_ENCODE_XDR) {
        if (packed.len < 20U) {
            return MB_EINVAL;
        }
        mb_span_t body = { .ptr = packed.ptr + 4U, .len = packed.len - 4U };
        return mb_nvl_open_body(body, 0U, out_view, nullptr);
    }
    if (encoding == MB_NVL_ENCODE_NATIVE) {
        if (packed.ptr[1] != 1U) {
            return MB_ENOTSUP; /* Only little-endian LP64 native supported */
        }
        uint32_t ver = rd32le(packed.ptr + 4U);
        uint32_t nvflag = rd32le(packed.ptr + 8U);
        if (ver != MB_NVL_VERSION) {
            return MB_EINVAL;
        }
        mb_span_t pairs = { .ptr = packed.ptr + 12U, .len = packed.len - 12U };
        mb_nvl_view_t inner = {};
        size_t used = 0U;
        mb_errno_t err = mb_nvl_open_native_pairs(pairs, 0U, &inner, &used);
        if (mb_is_err(err)) {
            return err;
        }
        out_view->body.ptr = packed.ptr + 4U;
        out_view->body.len = 8U + used;
        out_view->first_pair_off = 8U;
        out_view->version = ver;
        out_view->nvflag = nvflag;
        out_view->encoding = MB_NVL_ENCODE_NATIVE;
        return MB_OK;
    }
    return MB_ENOTSUP;
}

/* ---------------- Iteration & Typed Lookups ---------------- */

bool mb_nvl_next(const mb_nvl_view_t *MB_NONNULL view, size_t *MB_NONNULL cursor,
                 mb_nvpair_view_t *MB_NONNULL out_pair) {
    if (view->body.ptr == nullptr) {
        return false;
    }
    size_t off = (*cursor < view->first_pair_off) ? view->first_pair_off : *cursor;

    if (view->encoding == MB_NVL_ENCODE_NATIVE) {
        if (off > view->body.len || view->body.len - off < 4U) {
            return false;
        }
        uint32_t nvp_size = rd32le(view->body.ptr + off);
        if (nvp_size == 0U || nvp_size < 16U || (size_t)nvp_size > view->body.len - off) {
            return false;
        }
        const uint8_t *p = view->body.ptr + off;
        uint32_t name_sz = rd32le(p + 4U);
        uint32_t nelem = rd32le(p + 8U);
        uint32_t raw_type = rd32le(p + 12U);
        size_t name_aligned = 0U;
        if (name_sz == 0U || !align8_checked((size_t)name_sz, &name_aligned) ||
            16U + name_aligned > (size_t)nvp_size) {
            return false;
        }
        out_pair->name = (const char *)(p + 16U);
        out_pair->name_len = (size_t)name_sz;
        out_pair->type = (enum mb_nvl_type)raw_type;
        out_pair->nelem = nelem;
        out_pair->encoding = MB_NVL_ENCODE_NATIVE;

        size_t after_pair = off + (size_t)nvp_size;
        if (raw_type == (uint32_t)MB_NVL_NVLIST || raw_type == (uint32_t)MB_NVL_NVLIST_ARRAY) {
            size_t child_off = after_pair;
            for (uint32_t i = 0U; i < nelem; i++) {
                mb_span_t sub = { .ptr = view->body.ptr + child_off,
                                  .len = view->body.len - child_off };
                mb_nvl_view_t sub_v = {};
                size_t sub_used = 0U;
                if (mb_is_err(mb_nvl_open_native_pairs(sub, 0U, &sub_v, &sub_used))) {
                    return false;
                }
                child_off += sub_used;
            }
            out_pair->value_raw.ptr = view->body.ptr + after_pair;
            out_pair->value_raw.len = child_off - after_pair;
            out_pair->next_off = child_off;
        } else {
            out_pair->value_raw.ptr = p + 16U + name_aligned;
            out_pair->value_raw.len = (size_t)nvp_size - (16U + name_aligned);
            out_pair->next_off = after_pair;
        }
        *cursor = out_pair->next_off;
        return true;
    }

    /* XDR path */
    if (view->body.len < 16U || off > view->body.len || view->body.len - off < 8U) {
        return false;
    }
    uint32_t enc_sz = rd32be(view->body.ptr + off);
    uint32_t dec_sz = rd32be(view->body.ptr + off + 4U);
    if (enc_sz == 0U && dec_sz == 0U) {
        return false;
    }
    if (enc_sz < 20U || enc_sz > view->body.len - off) {
        return false;
    }

    const uint8_t *p = view->body.ptr + off;
    uint32_t name_len = rd32be(p + 8U);
    size_t name_padded = 0U;
    if (!align4_checked((size_t)name_len, &name_padded) || 12U + name_padded + 8U > enc_sz) {
        return false;
    }

    size_t meta_off = 12U + name_padded;
    uint32_t raw_type = rd32be(p + meta_off);
    uint32_t nelem = rd32be(p + meta_off + 4U);
    size_t val_off = meta_off + 8U;

    out_pair->name = (const char *)(p + 12U);
    out_pair->name_len = (size_t)name_len;
    out_pair->type = (enum mb_nvl_type)raw_type;
    out_pair->nelem = nelem;
    out_pair->encoding = MB_NVL_ENCODE_XDR;
    out_pair->value_raw.ptr = p + val_off;
    out_pair->value_raw.len = (size_t)enc_sz - val_off;
    out_pair->next_off = off + (size_t)enc_sz;
    *cursor = out_pair->next_off;
    return true;
}

mb_errno_t mb_nvl_find(const mb_nvl_view_t *MB_NONNULL view, const char *MB_NONNULL name,
                       mb_nvpair_view_t *MB_NONNULL out_pair) {
    size_t target_len = strlen(name);
    size_t cursor = view->first_pair_off;
    mb_nvpair_view_t pair = {};
    while (mb_nvl_next(view, &cursor, &pair)) {
        size_t eff_len = pair.name_len;
        while (eff_len > 0U && pair.name[eff_len - 1U] == '\0') {
            eff_len--;
        }
        if (eff_len == target_len && memcmp(pair.name, name, target_len) == 0) {
            *out_pair = pair;
            return MB_OK;
        }
    }
    return MB_ENOENT;
}

mb_errno_t mb_nvl_get_u64(const mb_nvl_view_t *MB_NONNULL view, const char *MB_NONNULL name,
                          uint64_t *MB_NONNULL out) {
    mb_nvpair_view_t pair = {};
    mb_errno_t err = mb_nvl_find(view, name, &pair);
    if (mb_is_err(err)) {
        return err;
    }
    if ((pair.type != MB_NVL_UINT64 && pair.type != MB_NVL_HRTIME) || pair.value_raw.ptr == nullptr ||
        pair.value_raw.len < 8U) {
        return MB_EINVAL;
    }
    *out = (view->encoding == MB_NVL_ENCODE_NATIVE) ? rd64le(pair.value_raw.ptr)
                                                    : rd64be(pair.value_raw.ptr);
    return MB_OK;
}

mb_errno_t mb_nvl_get_i64(const mb_nvl_view_t *MB_NONNULL view, const char *MB_NONNULL name,
                          int64_t *MB_NONNULL out) {
    mb_nvpair_view_t pair = {};
    mb_errno_t err = mb_nvl_find(view, name, &pair);
    if (mb_is_err(err)) {
        return err;
    }
    if (pair.type != MB_NVL_INT64 || pair.value_raw.ptr == nullptr || pair.value_raw.len < 8U) {
        return MB_EINVAL;
    }
    *out = (int64_t)((view->encoding == MB_NVL_ENCODE_NATIVE) ? rd64le(pair.value_raw.ptr)
                                                              : rd64be(pair.value_raw.ptr));
    return MB_OK;
}

mb_errno_t mb_nvl_get_u32(const mb_nvl_view_t *MB_NONNULL view, const char *MB_NONNULL name,
                          uint32_t *MB_NONNULL out) {
    mb_nvpair_view_t pair = {};
    mb_errno_t err = mb_nvl_find(view, name, &pair);
    if (mb_is_err(err)) {
        return err;
    }
    if (pair.type != MB_NVL_UINT32 || pair.value_raw.ptr == nullptr || pair.value_raw.len < 4U) {
        return MB_EINVAL;
    }
    *out = (view->encoding == MB_NVL_ENCODE_NATIVE) ? rd32le(pair.value_raw.ptr)
                                                    : rd32be(pair.value_raw.ptr);
    return MB_OK;
}

mb_errno_t mb_nvl_get_i32(const mb_nvl_view_t *MB_NONNULL view, const char *MB_NONNULL name,
                          int32_t *MB_NONNULL out) {
    mb_nvpair_view_t pair = {};
    mb_errno_t err = mb_nvl_find(view, name, &pair);
    if (mb_is_err(err)) {
        return err;
    }
    if (pair.type != MB_NVL_INT32 || pair.value_raw.ptr == nullptr || pair.value_raw.len < 4U) {
        return MB_EINVAL;
    }
    *out = (int32_t)((view->encoding == MB_NVL_ENCODE_NATIVE) ? rd32le(pair.value_raw.ptr)
                                                              : rd32be(pair.value_raw.ptr));
    return MB_OK;
}

mb_errno_t mb_nvl_get_bool_val(const mb_nvl_view_t *MB_NONNULL view, const char *MB_NONNULL name,
                               bool *MB_NONNULL out) {
    mb_nvpair_view_t pair = {};
    mb_errno_t err = mb_nvl_find(view, name, &pair);
    if (mb_is_err(err)) {
        return err;
    }
    if (pair.type == MB_NVL_BOOLEAN) {
        *out = true;
        return MB_OK;
    }
    if (pair.type != MB_NVL_BOOLEAN_VALUE || pair.value_raw.ptr == nullptr ||
        pair.value_raw.len < 4U) {
        return MB_EINVAL;
    }
    uint32_t v = (view->encoding == MB_NVL_ENCODE_NATIVE) ? rd32le(pair.value_raw.ptr)
                                                          : rd32be(pair.value_raw.ptr);
    *out = v != 0U;
    return MB_OK;
}

mb_errno_t mb_nvl_get_string(const mb_nvl_view_t *MB_NONNULL view, const char *MB_NONNULL name,
                             const char *MB_NULLABLE *MB_NONNULL out_ptr,
                             size_t *MB_NONNULL out_len) {
    *out_ptr = nullptr;
    *out_len = 0U;
    mb_nvpair_view_t pair = {};
    mb_errno_t err = mb_nvl_find(view, name, &pair);
    if (mb_is_err(err)) {
        return err;
    }
    if (pair.type != MB_NVL_STRING || pair.value_raw.ptr == nullptr) {
        return MB_EINVAL;
    }
    if (view->encoding == MB_NVL_ENCODE_NATIVE) {
        const char *s = (const char *)pair.value_raw.ptr;
        size_t eff = strnlen(s, pair.value_raw.len);
        *out_ptr = s;
        *out_len = eff;
        return MB_OK;
    }
    if (pair.value_raw.len < 4U) {
        return MB_EINVAL;
    }
    uint32_t slen = rd32be(pair.value_raw.ptr);
    if (slen > pair.value_raw.len - 4U) {
        return MB_EINVAL;
    }
    const char *s = (const char *)(pair.value_raw.ptr + 4U);
    size_t eff = (size_t)slen;
    while (eff > 0U && s[eff - 1U] == '\0') {
        eff--;
    }
    *out_ptr = s;
    *out_len = eff;
    return MB_OK;
}

mb_errno_t mb_nvl_copy_string(const mb_nvl_view_t *MB_NONNULL view, const char *MB_NONNULL name,
                              char *MB_NONNULL dst, size_t dst_cap) {
    if (dst_cap == 0U) {
        return MB_EINVAL;
    }
    const char *s = nullptr;
    size_t slen = 0U;
    mb_errno_t err = mb_nvl_get_string(view, name, &s, &slen);
    if (mb_is_err(err) || s == nullptr) {
        return mb_is_err(err) ? err : MB_EINVAL;
    }
    if (slen + 1U > dst_cap) {
        return MB_ENAMETOOLONG;
    }
    if (slen > 0U) {
        memcpy(dst, s, slen);
    }
    dst[slen] = '\0';
    return MB_OK;
}

mb_errno_t mb_nvl_get_bytes(const mb_nvl_view_t *MB_NONNULL view, const char *MB_NONNULL name,
                            mb_span_t *MB_NONNULL out) {
    out->ptr = nullptr;
    out->len = 0U;
    mb_nvpair_view_t pair = {};
    mb_errno_t err = mb_nvl_find(view, name, &pair);
    if (mb_is_err(err)) {
        return err;
    }
    if (pair.type != MB_NVL_BYTE_ARRAY || pair.value_raw.ptr == nullptr) {
        return MB_EINVAL;
    }
    if (view->encoding == MB_NVL_ENCODE_NATIVE) {
        if ((size_t)pair.nelem > pair.value_raw.len) {
            return MB_EINVAL;
        }
        out->ptr = pair.value_raw.ptr;
        out->len = (size_t)pair.nelem;
        return MB_OK;
    }
    if (pair.value_raw.len < 4U) {
        return MB_EINVAL;
    }
    uint32_t blen = rd32be(pair.value_raw.ptr);
    if (blen > pair.value_raw.len - 4U) {
        return MB_EINVAL;
    }
    out->ptr = pair.value_raw.ptr + 4U;
    out->len = (size_t)blen;
    return MB_OK;
}

mb_errno_t mb_nvl_get_nvlist(const mb_nvl_view_t *MB_NONNULL view, const char *MB_NONNULL name,
                             mb_nvl_view_t *MB_NONNULL out) {
    mb_nvpair_view_t pair = {};
    mb_errno_t err = mb_nvl_find(view, name, &pair);
    if (mb_is_err(err)) {
        return err;
    }
    if (pair.type != MB_NVL_NVLIST) {
        return MB_EINVAL;
    }
    if (view->encoding == MB_NVL_ENCODE_NATIVE) {
        return mb_nvl_open_native_pairs(pair.value_raw, 0U, out, nullptr);
    }
    return mb_nvl_open_body(pair.value_raw, 0U, out, nullptr);
}

mb_errno_t mb_nvl_array_elem(const mb_nvpair_view_t *MB_NONNULL pair, uint32_t index,
                             mb_nvl_view_t *MB_NONNULL out) {
    if (pair->type != MB_NVL_NVLIST_ARRAY || index >= pair->nelem ||
        pair->value_raw.ptr == nullptr) {
        return MB_EINVAL;
    }
    size_t off = 0U;
    for (uint32_t i = 0U; i <= index; i++) {
        mb_span_t sub = { .ptr = pair->value_raw.ptr + off, .len = pair->value_raw.len - off };
        size_t used = 0U;
        mb_nvl_view_t view = {};
        mb_errno_t err = (pair->encoding == MB_NVL_ENCODE_NATIVE)
                             ? mb_nvl_open_native_pairs(sub, 0U, &view, &used)
                             : mb_nvl_open_body(sub, 0U, &view, &used);
        if (mb_is_err(err)) {
            return err;
        }
        if (i == index) {
            *out = view;
            return MB_OK;
        }
        off += used;
    }
    return MB_ENOENT;
}

mb_errno_t mb_nvl_u64_array_elem(const mb_nvpair_view_t *MB_NONNULL pair, uint32_t index,
                                 uint64_t *MB_NONNULL out) {
    if (pair->type != MB_NVL_UINT64_ARRAY || index >= pair->nelem ||
        pair->value_raw.ptr == nullptr) {
        return MB_EINVAL;
    }
    if (pair->encoding == MB_NVL_ENCODE_NATIVE) {
        if (((size_t)index + 1U) * 8U > pair->value_raw.len) {
            return MB_EINVAL;
        }
        *out = rd64le(pair->value_raw.ptr + (size_t)index * 8U);
        return MB_OK;
    }
    if (pair->value_raw.len < 4U) {
        return MB_EINVAL;
    }
    uint32_t arr_n = rd32be(pair->value_raw.ptr);
    if (index >= arr_n || 4U + ((size_t)index + 1U) * 8U > pair->value_raw.len) {
        return MB_EINVAL;
    }
    *out = rd64be(pair->value_raw.ptr + 4U + (size_t)index * 8U);
    return MB_OK;
}

/* ---------------- Bounded XDR & Native nvlist Encoder ---------------- */

static void enc_put_bytes(mb_nvl_enc_t *MB_NONNULL enc, const uint8_t *MB_NONNULL src, size_t n) {
    if (enc->failed || n > enc->cap - enc->len) {
        enc->failed = true;
        return;
    }
    if (n > 0U) {
        memcpy(enc->buf + enc->len, src, n);
        enc->len += n;
    }
}

static void enc_put_zeros(mb_nvl_enc_t *MB_NONNULL enc, size_t n) {
    if (enc->failed || n > enc->cap - enc->len) {
        enc->failed = true;
        return;
    }
    if (n > 0U) {
        memset(enc->buf + enc->len, 0, n);
        enc->len += n;
    }
}

static void enc_put_u32be(mb_nvl_enc_t *MB_NONNULL enc, uint32_t v) {
    uint8_t tmp[4];
    wr32be(tmp, v);
    enc_put_bytes(enc, tmp, 4U);
}

static void enc_put_u64be(mb_nvl_enc_t *MB_NONNULL enc, uint64_t v) {
    uint8_t tmp[8];
    wr64be(tmp, v);
    enc_put_bytes(enc, tmp, 8U);
}

static void enc_put_u32le(mb_nvl_enc_t *MB_NONNULL enc, uint32_t v) {
    uint8_t tmp[4];
    wr32le(tmp, v);
    enc_put_bytes(enc, tmp, 4U);
}

static void enc_put_u64le(mb_nvl_enc_t *MB_NONNULL enc, uint64_t v) {
    uint8_t tmp[8];
    wr64le(tmp, v);
    enc_put_bytes(enc, tmp, 8U);
}

static void enc_put_xdr_string(mb_nvl_enc_t *MB_NONNULL enc, const uint8_t *MB_NONNULL data,
                               size_t len) {
    if (len > UINT32_MAX) {
        enc->failed = true;
        return;
    }
    enc_put_u32be(enc, (uint32_t)len);
    enc_put_bytes(enc, data, len);
    size_t pad = (4U - (len & 3U)) & 3U;
    enc_put_zeros(enc, pad);
}

void mb_nvl_enc_init(mb_nvl_enc_t *MB_NONNULL enc, mb_mut_span_t dst, bool with_outer_header,
                     uint32_t nvflag) {
    enc->buf = dst.ptr;
    enc->cap = dst.len;
    enc->len = 0U;
    enc->encoding = MB_NVL_ENCODE_XDR;
    enc->failed = (dst.ptr == nullptr);
    if (enc->failed) {
        return;
    }
    if (with_outer_header) {
        uint8_t hdr[4] = { MB_NVL_ENCODE_XDR, 1U, 0U, 0U };
        enc_put_bytes(enc, hdr, 4U);
    }
    enc_put_u32be(enc, MB_NVL_VERSION);
    enc_put_u32be(enc, nvflag);
}

void mb_nvl_enc_init_native(mb_nvl_enc_t *MB_NONNULL enc, mb_mut_span_t dst,
                            bool with_outer_header, uint32_t nvflag) {
    enc->buf = dst.ptr;
    enc->cap = dst.len;
    enc->len = 0U;
    enc->encoding = MB_NVL_ENCODE_NATIVE;
    enc->failed = (dst.ptr == nullptr);
    if (enc->failed) {
        return;
    }
    if (with_outer_header) {
        uint8_t hdr[4] = { MB_NVL_ENCODE_NATIVE, 1U, 0U, 0U };
        enc_put_bytes(enc, hdr, 4U);
        enc_put_u32le(enc, MB_NVL_VERSION);
        enc_put_u32le(enc, nvflag);
    }
}

static size_t enc_begin_pair(mb_nvl_enc_t *MB_NONNULL enc, const char *MB_NONNULL name,
                             enum mb_nvl_type type, uint32_t nelem) {
    size_t start = enc->len;
    if (enc->encoding == MB_NVL_ENCODE_NATIVE) {
        size_t nlen = strlen(name) + 1U;
        size_t name_aligned = 0U;
        if (nlen > UINT32_MAX || !align8_checked(nlen, &name_aligned)) {
            enc->failed = true;
            return start;
        }
        enc_put_u32le(enc, 0U); /* placeholder nvp_size */
        enc_put_u32le(enc, (uint32_t)nlen);
        enc_put_u32le(enc, nelem);
        enc_put_u32le(enc, (uint32_t)type);
        enc_put_bytes(enc, (const uint8_t *)name, nlen);
        enc_put_zeros(enc, name_aligned - nlen);
        return start;
    }
    enc_put_u32be(enc, 0U); /* placeholder encoded_size */
    enc_put_u32be(enc, 0U); /* placeholder decoded_size */
    size_t nlen = strlen(name);
    enc_put_xdr_string(enc, (const uint8_t *)name, nlen);
    enc_put_u32be(enc, (uint32_t)type);
    enc_put_u32be(enc, nelem);
    return start;
}

static void enc_end_pair(mb_nvl_enc_t *MB_NONNULL enc, size_t start, size_t dec_hint) {
    if (enc->failed || enc->len < start) {
        enc->failed = true;
        return;
    }
    if (enc->encoding == MB_NVL_ENCODE_NATIVE) {
        size_t raw_sz = enc->len - start;
        size_t aligned_sz = 0U;
        if (!align8_checked(raw_sz, &aligned_sz) || aligned_sz > UINT32_MAX) {
            enc->failed = true;
            return;
        }
        enc_put_zeros(enc, aligned_sz - raw_sz);
        if (!enc->failed) {
            wr32le(enc->buf + start, (uint32_t)aligned_sz);
        }
        return;
    }
    size_t enc_sz = enc->len - start;
    if (enc_sz > UINT32_MAX || dec_hint > UINT32_MAX) {
        enc->failed = true;
        return;
    }
    wr32be(enc->buf + start, (uint32_t)enc_sz);
    wr32be(enc->buf + start + 4U, (uint32_t)(dec_hint > 0U ? dec_hint : enc_sz));
}

static size_t xdr_decoded_size(const char *MB_NONNULL name, size_t val_raw_size) {
    size_t hdr = 16U + strlen(name) + 1U;
    size_t hdr_a = (hdr + 7U) & ~7U;
    size_t val_a = (val_raw_size + 7U) & ~7U;
    return hdr_a + val_a;
}

void mb_nvl_enc_add_bool(mb_nvl_enc_t *MB_NONNULL enc, const char *MB_NONNULL name) {
    size_t start = enc_begin_pair(enc, name, MB_NVL_BOOLEAN, 0U);
    enc_end_pair(enc, start, xdr_decoded_size(name, 0U));
}

void mb_nvl_enc_add_bool_val(mb_nvl_enc_t *MB_NONNULL enc, const char *MB_NONNULL name, bool val) {
    size_t start = enc_begin_pair(enc, name, MB_NVL_BOOLEAN_VALUE, 1U);
    uint32_t v = val ? 1U : 0U;
    if (enc->encoding == MB_NVL_ENCODE_NATIVE) {
        enc_put_u32le(enc, v);
    } else {
        enc_put_u32be(enc, v);
    }
    enc_end_pair(enc, start, xdr_decoded_size(name, 4U));
}

void mb_nvl_enc_add_i32(mb_nvl_enc_t *MB_NONNULL enc, const char *MB_NONNULL name, int32_t val) {
    size_t start = enc_begin_pair(enc, name, MB_NVL_INT32, 1U);
    if (enc->encoding == MB_NVL_ENCODE_NATIVE) {
        enc_put_u32le(enc, (uint32_t)val);
    } else {
        enc_put_u32be(enc, (uint32_t)val);
    }
    enc_end_pair(enc, start, xdr_decoded_size(name, 4U));
}

void mb_nvl_enc_add_u32(mb_nvl_enc_t *MB_NONNULL enc, const char *MB_NONNULL name, uint32_t val) {
    size_t start = enc_begin_pair(enc, name, MB_NVL_UINT32, 1U);
    if (enc->encoding == MB_NVL_ENCODE_NATIVE) {
        enc_put_u32le(enc, val);
    } else {
        enc_put_u32be(enc, val);
    }
    enc_end_pair(enc, start, xdr_decoded_size(name, 4U));
}

void mb_nvl_enc_add_i64(mb_nvl_enc_t *MB_NONNULL enc, const char *MB_NONNULL name, int64_t val) {
    size_t start = enc_begin_pair(enc, name, MB_NVL_INT64, 1U);
    if (enc->encoding == MB_NVL_ENCODE_NATIVE) {
        enc_put_u64le(enc, (uint64_t)val);
    } else {
        enc_put_u64be(enc, (uint64_t)val);
    }
    enc_end_pair(enc, start, xdr_decoded_size(name, 8U));
}

void mb_nvl_enc_add_u64(mb_nvl_enc_t *MB_NONNULL enc, const char *MB_NONNULL name, uint64_t val) {
    size_t start = enc_begin_pair(enc, name, MB_NVL_UINT64, 1U);
    if (enc->encoding == MB_NVL_ENCODE_NATIVE) {
        enc_put_u64le(enc, val);
    } else {
        enc_put_u64be(enc, val);
    }
    enc_end_pair(enc, start, xdr_decoded_size(name, 8U));
}

void mb_nvl_enc_add_u64_array(mb_nvl_enc_t *MB_NONNULL enc, const char *MB_NONNULL name,
                              const uint64_t *MB_NONNULL vals, uint32_t count) {
    size_t start = enc_begin_pair(enc, name, MB_NVL_UINT64_ARRAY, count);
    if (enc->encoding == MB_NVL_ENCODE_NATIVE) {
        for (uint32_t i = 0U; i < count; i++) {
            enc_put_u64le(enc, vals[i]);
        }
    } else {
        enc_put_u32be(enc, count);
        for (uint32_t i = 0U; i < count; i++) {
            enc_put_u64be(enc, vals[i]);
        }
    }
    enc_end_pair(enc, start, xdr_decoded_size(name, (size_t)count * 8U));
}

void mb_nvl_enc_add_string(mb_nvl_enc_t *MB_NONNULL enc, const char *MB_NONNULL name,
                           const char *MB_NONNULL val) {
    size_t start = enc_begin_pair(enc, name, MB_NVL_STRING, 1U);
    size_t vlen = strlen(val);
    if (enc->encoding == MB_NVL_ENCODE_NATIVE) {
        enc_put_bytes(enc, (const uint8_t *)val, vlen + 1U);
    } else {
        enc_put_xdr_string(enc, (const uint8_t *)val, vlen);
    }
    enc_end_pair(enc, start, xdr_decoded_size(name, vlen + 1U));
}

void mb_nvl_enc_add_bytes(mb_nvl_enc_t *MB_NONNULL enc, const char *MB_NONNULL name,
                          mb_span_t bytes) {
    if (bytes.len > UINT32_MAX || (bytes.len > 0U && bytes.ptr == nullptr)) {
        enc->failed = true;
        return;
    }
    size_t start = enc_begin_pair(enc, name, MB_NVL_BYTE_ARRAY, (uint32_t)bytes.len);
    static const uint8_t k_empty[1] = { 0U };
    if (enc->encoding == MB_NVL_ENCODE_NATIVE) {
        if (bytes.len > 0U) {
            enc_put_bytes(enc, bytes.ptr != nullptr ? bytes.ptr : k_empty, bytes.len);
        }
    } else {
        enc_put_xdr_string(enc, bytes.ptr != nullptr ? bytes.ptr : k_empty, bytes.len);
    }
    enc_end_pair(enc, start, xdr_decoded_size(name, bytes.len));
}

static void enc_put_native_nvlist_hdr(mb_nvl_enc_t *MB_NONNULL enc) {
    enc_put_u32le(enc, MB_NVL_VERSION);
    enc_put_u32le(enc, MB_NVL_UNIQUE_NAME);
    enc_put_zeros(enc, 16U); /* nvl_priv (8) + nvl_flag (4) + nvl_pad (4) */
}

void mb_nvl_enc_native_begin_sub(mb_nvl_enc_t *MB_NONNULL enc, const char *MB_NONNULL name) {
    if (enc->encoding != MB_NVL_ENCODE_NATIVE) {
        enc->failed = true;
        return;
    }
    size_t start = enc_begin_pair(enc, name, MB_NVL_NVLIST, 1U);
    enc_put_native_nvlist_hdr(enc);
    enc_end_pair(enc, start, 0U);
}

void mb_nvl_enc_native_begin_array(mb_nvl_enc_t *MB_NONNULL enc, const char *MB_NONNULL name,
                                   uint32_t count) {
    if (enc->encoding != MB_NVL_ENCODE_NATIVE) {
        enc->failed = true;
        return;
    }
    size_t start = enc_begin_pair(enc, name, MB_NVL_NVLIST_ARRAY, count);
    enc_put_zeros(enc, (size_t)count * 8U); /* pointer array */
    for (uint32_t i = 0U; i < count; i++) {
        enc_put_native_nvlist_hdr(enc);
    }
    enc_end_pair(enc, start, 0U);
}

void mb_nvl_enc_native_end_sub(mb_nvl_enc_t *MB_NONNULL enc) {
    if (enc->encoding != MB_NVL_ENCODE_NATIVE) {
        enc->failed = true;
        return;
    }
    enc_put_u32le(enc, 0U);
}

void mb_nvl_enc_add_nvlist_body(mb_nvl_enc_t *MB_NONNULL enc, const char *MB_NONNULL name,
                                mb_span_t nested_body) {
    if (enc->encoding == MB_NVL_ENCODE_NATIVE) {
        if (nested_body.ptr == nullptr || nested_body.len < 4U) {
            enc->failed = true;
            return;
        }
        mb_nvl_enc_native_begin_sub(enc, name);
        enc_put_bytes(enc, nested_body.ptr, nested_body.len);
        return;
    }
    if (nested_body.ptr == nullptr || nested_body.len < 16U) {
        enc->failed = true;
        return;
    }
    size_t start = enc_begin_pair(enc, name, MB_NVL_NVLIST, 1U);
    enc_put_bytes(enc, nested_body.ptr, nested_body.len);
    enc_end_pair(enc, start, xdr_decoded_size(name, 24U));
}

void mb_nvl_enc_add_nvlist_array(mb_nvl_enc_t *MB_NONNULL enc, const char *MB_NONNULL name,
                                 const mb_span_t *MB_NONNULL bodies, uint32_t count) {
    if (enc->encoding == MB_NVL_ENCODE_NATIVE) {
        mb_nvl_enc_native_begin_array(enc, name, count);
        for (uint32_t i = 0U; i < count; i++) {
            if (bodies[i].ptr == nullptr || bodies[i].len < 4U) {
                enc->failed = true;
                return;
            }
            enc_put_bytes(enc, bodies[i].ptr, bodies[i].len);
        }
        return;
    }
    size_t start = enc_begin_pair(enc, name, MB_NVL_NVLIST_ARRAY, count);
    for (uint32_t i = 0U; i < count; i++) {
        if (bodies[i].ptr == nullptr || bodies[i].len < 16U) {
            enc->failed = true;
            return;
        }
        enc_put_bytes(enc, bodies[i].ptr, bodies[i].len);
    }
    enc_end_pair(enc, start, xdr_decoded_size(name, (size_t)count * 32U));
}

mb_errno_t mb_nvl_enc_finish(mb_nvl_enc_t *MB_NONNULL enc, size_t *MB_NONNULL out_len) {
    if (enc->encoding == MB_NVL_ENCODE_NATIVE) {
        enc_put_u32le(enc, 0U);
    } else {
        enc_put_u32be(enc, 0U);
        enc_put_u32be(enc, 0U);
    }
    if (enc->failed) {
        *out_len = 0U;
        return MB_ENOSPC;
    }
    *out_len = enc->len;
    return MB_OK;
}
