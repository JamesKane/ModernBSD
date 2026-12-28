/* SPDX-License-Identifier: BSD-2-Clause */
/* Copyright (c) 2026, James R Kane */
/*
 * Layer 2 Pure ISO C23 Native ACPI AML Bytecode Interpreter & Namespace Evaluator
 * (docs/lld/aml.md, Charter D7). Zero raw-boundary lines.
 */

#include <lib/aml.h>
#include <mb/mem.h>

typedef struct {
    const uint8_t *MB_NONNULL ptr;
    size_t len;
    size_t pos;
} aml_cur_t;

typedef mb_aml_frame_t aml_frame_t;

static inline uint16_t aml_le16(const uint8_t *MB_NONNULL p) {
    return (uint16_t)((uint16_t)p[0] | (uint16_t)((uint16_t)p[1] << 8));
}

static const char *MB_NULLABLE aml_find_dot(const char *MB_NONNULL s) {
    while (*s != '\0') {
        if (*s == '.') {
            return s;
        }
        s++;
    }
    return nullptr;
}

static inline uint32_t aml_le32(const uint8_t *MB_NONNULL p) {
    return (uint32_t)p[0] | ((uint32_t)p[1] << 8) | ((uint32_t)p[2] << 16) |
           ((uint32_t)p[3] << 24);
}

static inline uint64_t aml_le64(const uint8_t *MB_NONNULL p) {
    return (uint64_t)aml_le32(p) | ((uint64_t)aml_le32(p + 4U) << 32);
}

static bool aml_is_lead_name(uint8_t c) {
    return (c >= 'A' && c <= 'Z') || c == '_';
}

static bool aml_is_name_char(uint8_t c) {
    return aml_is_lead_name(c) || (c >= '0' && c <= '9');
}

/* Parse ACPI PkgLength; returns total package end offset relative to pkg_start. */
static bool aml_read_pkglen(aml_cur_t *MB_NONNULL c, size_t *MB_NONNULL out_end) {
    if (c->pos >= c->len) {
        return false;
    }
    size_t start = c->pos;
    uint8_t lead = c->ptr[c->pos++];
    uint8_t extra = (uint8_t)(lead >> 6);
    if (c->pos + extra > c->len) {
        return false;
    }
    size_t plen = 0U;
    if (extra == 0U) {
        plen = (size_t)(lead & 0x3fU);
    } else {
        plen = (size_t)(lead & 0x0fU);
        for (uint8_t i = 0U; i < extra; i++) {
            plen |= (size_t)c->ptr[c->pos++] << (4U + 8U * (size_t)i);
        }
    }
    if (plen < (c->pos - start) || start + plen > c->len) {
        return false;
    }
    *out_end = start + plen;
    return true;
}

/* Parse ACPI NameString into normalized path buffer (max 64 bytes). */
static bool aml_read_namestring(aml_cur_t *MB_NONNULL c, char out[MB_NONNULL static 64]) {
    size_t o = 0U;
    if (c->pos >= c->len) {
        return false;
    }
    if (c->ptr[c->pos] == '\\') {
        out[o++] = '\\';
        c->pos++;
    } else {
        while (c->pos < c->len && c->ptr[c->pos] == '^') {
            if (o + 1U >= 64U) {
                return false;
            }
            out[o++] = '^';
            c->pos++;
        }
    }
    if (c->pos >= c->len) {
        out[o] = '\0';
        return o > 0U;
    }
    uint8_t b = c->ptr[c->pos];
    size_t nsegs = 0U;
    if (b == 0x00U) {
        c->pos++;
        out[o] = '\0';
        return true;
    }
    if (b == 0x2eU) {
        c->pos++;
        nsegs = 2U;
    } else if (b == 0x2fU) {
        c->pos++;
        if (c->pos >= c->len) {
            return false;
        }
        nsegs = c->ptr[c->pos++];
        if (nsegs == 0U || nsegs > 12U) {
            return false;
        }
    } else if (aml_is_lead_name(b)) {
        nsegs = 1U;
    } else {
        return false;
    }
    for (size_t s = 0U; s < nsegs; s++) {
        if (c->pos + 4U > c->len) {
            return false;
        }
        if (s > 0U) {
            if (o + 1U >= 64U) {
                return false;
            }
            out[o++] = '.';
        }
        for (size_t k = 0U; k < 4U; k++) {
            uint8_t ch = c->ptr[c->pos++];
            if (!aml_is_name_char(ch) || o + 1U >= 64U) {
                return false;
            }
            out[o++] = (char)ch;
        }
    }
    out[o] = '\0';
    return true;
}

static uint16_t aml_find_child(const mb_aml_state_t *MB_NONNULL st, uint16_t parent,
                               const char seg[MB_NONNULL static 4]) {
    for (uint16_t i = 1U; i < st->node_count; i++) {
        if (st->nodes[i].parent == parent && memcmp(st->nodes[i].name, seg, 4U) == 0) {
            return i;
        }
    }
    return MB_AML_NODE_NONE;
}

static uint16_t aml_get_or_add_child(mb_aml_state_t *MB_NONNULL st, uint16_t parent,
                                     const char seg[MB_NONNULL static 4]) {
    uint16_t existing = aml_find_child(st, parent, seg);
    if (existing != MB_AML_NODE_NONE) {
        return existing;
    }
    if (st->node_count >= MB_AML_MAX_NODES) {
        return MB_AML_NODE_NONE;
    }
    uint16_t idx = st->node_count++;
    memset(&st->nodes[idx], 0, sizeof(st->nodes[idx]));
    memcpy(st->nodes[idx].name, seg, 4U);
    st->nodes[idx].parent = parent;
    st->nodes[idx].tag = MB_AML_UNINIT;
    return idx;
}

static bool aml_parse_seg(const char *MB_NONNULL s, size_t len, char out[MB_NONNULL static 4]) {
    if (len == 0U || len > 4U) {
        return false;
    }
    for (size_t i = 0U; i < 4U; i++) {
        out[i] = (i < len) ? s[i] : '_';
    }
    return true;
}

static uint16_t aml_resolve_path(mb_aml_state_t *MB_NONNULL st, uint16_t scope,
                                 const char *MB_NONNULL path, bool create) {
    if (st->node_count == 0U || path[0] == '\0') {
        return 0U;
    }
    uint16_t cur = (scope < st->node_count) ? scope : 0U;
    const char *p = path;
    bool rooted = false;
    if (*p == '\\') {
        cur = 0U;
        rooted = true;
        p++;
    } else {
        while (*p == '^') {
            if (cur != 0U && st->nodes[cur].parent != MB_AML_NODE_NONE) {
                cur = st->nodes[cur].parent;
            }
            rooted = true;
            p++;
        }
    }
    if (*p == '\0') {
        return cur;
    }

    /* Count segments. */
    bool single_seg = (aml_find_dot(p) == nullptr);
    if (!create && !rooted && single_seg) {
        char seg[4];
        size_t slen = strlen(p);
        if (!aml_parse_seg(p, slen, seg)) {
            return MB_AML_NODE_NONE;
        }
        uint16_t walk = cur;
        for (;;) {
            uint16_t f = aml_find_child(st, walk, seg);
            if (f != MB_AML_NODE_NONE) {
                return f;
            }
            if (walk == 0U || st->nodes[walk].parent == MB_AML_NODE_NONE) {
                return MB_AML_NODE_NONE;
            }
            walk = st->nodes[walk].parent;
        }
    }

    while (*p != '\0') {
        const char *dot = aml_find_dot(p);
        size_t slen = (dot != nullptr) ? (size_t)(dot - p) : strlen(p);
        char seg[4];
        if (!aml_parse_seg(p, slen, seg)) {
            return MB_AML_NODE_NONE;
        }
        uint16_t next = create ? aml_get_or_add_child(st, cur, seg) : aml_find_child(st, cur, seg);
        if (next == MB_AML_NODE_NONE) {
            return MB_AML_NODE_NONE;
        }
        cur = next;
        p = (dot != nullptr) ? (dot + 1) : (p + slen);
    }
    return cur;
}

void mb_aml_init(mb_aml_state_t *MB_NONNULL st, const mb_aml_ops_t *MB_NULLABLE ops) {
    memset(st, 0, sizeof(*st));
    if (ops != nullptr) {
        st->ops = *ops;
    }
    /* Node 0 is root "\". */
    memcpy(st->nodes[0].name, "\\___", 4U);
    st->nodes[0].parent = MB_AML_NODE_NONE;
    st->nodes[0].tag = MB_AML_DEVICE;
    st->node_count = 1U;

    /* Pre-populate standard ACPI root scopes (_SB_, _GPE, _PR_, _SI_, _TZ_). */
    static const char *const k_predef[] = { "_SB_", "_GPE", "_PR_", "_SI_", "_TZ_" };
    for (size_t i = 0U; i < MB_ARRAY_LEN(k_predef); i++) {
        uint16_t n = aml_get_or_add_child(st, 0U, k_predef[i]);
        if (n != MB_AML_NODE_NONE) {
            st->nodes[n].tag = MB_AML_DEVICE;
        }
    }
}

uint16_t mb_aml_lookup(const mb_aml_state_t *MB_NONNULL st, uint16_t scope,
                       const char *MB_NONNULL path) {
    /* Const-safe lookup via non-creating resolution. */
    mb_aml_state_t *mut = (mb_aml_state_t *)(uintptr_t)st;
    return aml_resolve_path(mut, scope, path, false);
}

static bool aml_eval_term(mb_aml_state_t *MB_NONNULL st, aml_cur_t *MB_NONNULL c,
                          aml_frame_t *MB_NONNULL fr, mb_aml_val_t *MB_NULLABLE out);
static bool aml_exec_termlist(mb_aml_state_t *MB_NONNULL st, aml_cur_t *MB_NONNULL c,
                              aml_frame_t *MB_NONNULL fr);

static bool aml_read_node_value(mb_aml_state_t *MB_NONNULL st, uint16_t nid,
                                aml_frame_t *MB_NONNULL fr, mb_aml_val_t *MB_NONNULL out) {
    memset(out, 0, sizeof(*out));
    if (nid >= st->node_count) {
        return false;
    }
    const mb_aml_node_t *nd = &st->nodes[nid];
    switch (nd->tag) {
    case MB_AML_INT:
        out->tag = MB_AML_INT;
        out->intval = nd->intval;
        return true;
    case MB_AML_STR:
        out->tag = MB_AML_STR;
        out->len = (nd->data_len < MB_AML_MAX_BUF) ? nd->data_len : (MB_AML_MAX_BUF - 1U);
        if (out->len > 0U) {
            memcpy(out->bytes, nd->data, out->len);
        }
        out->bytes[out->len] = 0U;
        return true;
    case MB_AML_BUF:
        out->tag = MB_AML_BUF;
        out->len = (nd->data_len <= MB_AML_MAX_BUF) ? nd->data_len : MB_AML_MAX_BUF;
        if (out->len > 0U) {
            memcpy(out->bytes, nd->data, out->len);
        }
        return true;
    case MB_AML_PKG: {
        out->tag = MB_AML_PKG;
        out->pkg_count = (uint16_t)nd->intval;
        if (out->pkg_count > MB_AML_MAX_PKG) {
            out->pkg_count = MB_AML_MAX_PKG;
        }
        size_t nbytes = (size_t)out->pkg_count * sizeof(uint64_t);
        if (nbytes > nd->data_len) {
            out->pkg_count = (uint16_t)(nd->data_len / sizeof(uint64_t));
            nbytes = (size_t)out->pkg_count * sizeof(uint64_t);
        }
        if (nbytes > 0U) {
            memcpy(out->pkg_ints, nd->data, nbytes);
        }
        return true;
    }
    case MB_AML_FIELD: {
        uint16_t rn = nd->field_region_node;
        if (rn >= st->node_count || st->nodes[rn].tag != MB_AML_OPREGION) {
            out->tag = MB_AML_INT;
            out->intval = 0ULL;
            return true;
        }
        const mb_aml_node_t *reg = &st->nodes[rn];
        uint64_t byte_off = (uint64_t)(nd->field_bit_offset / 8U);
        uint8_t bit_shift = (uint8_t)(nd->field_bit_offset % 8U);
        uint8_t width = (nd->field_bit_width == 0U) ? 8U : nd->field_bit_width;
        uint8_t access_bits = (width <= 8U) ? 8U : ((width <= 16U) ? 16U : ((width <= 32U) ? 32U : 64U));
        uint64_t raw = 0ULL;
        if (st->ops.read_region != nullptr) {
            (void)st->ops.read_region(st->ops.ctx, (enum mb_aml_region_space)reg->region_space,
                                      reg->region_offset + byte_off, access_bits, &raw);
        }
        raw >>= bit_shift;
        if (width < 64U) {
            raw &= (1ULL << width) - 1ULL;
        }
        out->tag = MB_AML_INT;
        out->intval = raw;
        return true;
    }
    case MB_AML_METHOD: {
        if (nd->code == nullptr || fr->depth + 1U >= MB_AML_MAX_DEPTH) {
            return false;
        }
        aml_frame_t *child = &st->frames[fr->depth + 1U];
        memset(child, 0, sizeof(*child));
        child->scope = nid;
        child->steps = fr->steps;
        child->depth = fr->depth + 1U;
        aml_cur_t mc = { .ptr = nd->code, .len = nd->code_len, .pos = 0U };
        (void)aml_exec_termlist(st, &mc, child);
        if (child->returned) {
            *out = child->ret_val;
        } else {
            out->tag = MB_AML_INT;
            out->intval = 0ULL;
        }
        return true;
    }
    case MB_AML_UNINIT:
    case MB_AML_DEVICE:
    case MB_AML_PROCESSOR:
    case MB_AML_THERMAL:
    case MB_AML_POWER_RES:
    case MB_AML_OPREGION:
    case MB_AML_MUTEX:
        out->tag = nd->tag;
        out->intval = nd->intval;
        return true;
    }
    return false;
}

static bool aml_store_target(mb_aml_state_t *MB_NONNULL st, aml_cur_t *MB_NONNULL c,
                             aml_frame_t *MB_NONNULL fr, const mb_aml_val_t *MB_NONNULL val) {
    if (c->pos >= c->len) {
        return false;
    }
    uint8_t op = c->ptr[c->pos];
    if (op == 0x00U) {
        c->pos++;
        return true; /* NullName target (discard) */
    }
    if (op >= 0x60U && op <= 0x67U) {
        c->pos++;
        fr->locals[op - 0x60U] = *val;
        return true;
    }
    if (op >= 0x68U && op <= 0x6eU) {
        c->pos++;
        fr->args[op - 0x68U] = *val;
        return true;
    }
    if (op == 0x5bU && c->pos + 1U < c->len && c->ptr[c->pos + 1U] == 0x31U) {
        c->pos += 2U; /* DebugObj */
        return true;
    }
    char path[64];
    if (!aml_read_namestring(c, path)) {
        return false;
    }
    uint16_t nid = aml_resolve_path(st, fr->scope, path, false);
    if (nid == MB_AML_NODE_NONE) {
        return true;
    }
    mb_aml_node_t *nd = &st->nodes[nid];
    if (nd->tag == MB_AML_FIELD) {
        uint16_t rn = nd->field_region_node;
        if (rn < st->node_count && st->nodes[rn].tag == MB_AML_OPREGION &&
            st->ops.write_region != nullptr) {
            const mb_aml_node_t *reg = &st->nodes[rn];
            uint64_t byte_off = (uint64_t)(nd->field_bit_offset / 8U);
            uint8_t width = (nd->field_bit_width == 0U) ? 8U : nd->field_bit_width;
            uint8_t access_bits =
                (width <= 8U) ? 8U : ((width <= 16U) ? 16U : ((width <= 32U) ? 32U : 64U));
            (void)st->ops.write_region(st->ops.ctx, (enum mb_aml_region_space)reg->region_space,
                                       reg->region_offset + byte_off, access_bits, val->intval);
        }
        return true;
    }
    nd->tag = val->tag;
    nd->intval = val->intval;
    if (val->tag == MB_AML_STR || val->tag == MB_AML_BUF) {
        size_t cl = (val->len <= MB_AML_MAX_BUF) ? val->len : MB_AML_MAX_BUF;
        nd->data_len = (uint16_t)cl;
        if (cl > 0U) {
            memcpy(nd->data, val->bytes, cl);
        }
    } else if (val->tag == MB_AML_PKG) {
        uint16_t cnt = (val->pkg_count <= MB_AML_MAX_PKG) ? val->pkg_count : MB_AML_MAX_PKG;
        nd->intval = cnt;
        size_t nb = (size_t)cnt * sizeof(uint64_t);
        nd->data_len = (uint16_t)nb;
        if (nb > 0U) {
            memcpy(nd->data, val->pkg_ints, nb);
        }
    }
    return true;
}

static bool aml_parse_fields(mb_aml_state_t *MB_NONNULL st, uint16_t scope, uint16_t region_node,
                             aml_cur_t *MB_NONNULL fc) {
    uint32_t bit_off = 0U;
    while (fc->pos < fc->len) {
        uint8_t b = fc->ptr[fc->pos];
        if (b == 0x00U) {
            /* ReservedField: 0x00 PkgLength (bits) */
            fc->pos++;
            size_t dummy_start = fc->pos;
            if (fc->pos >= fc->len) {
                return false;
            }
            uint8_t lead = fc->ptr[fc->pos++];
            uint8_t extra = (uint8_t)(lead >> 6);
            if (fc->pos + extra > fc->len) {
                return false;
            }
            uint32_t bits = (extra == 0U) ? (uint32_t)(lead & 0x3fU) : (uint32_t)(lead & 0x0fU);
            for (uint8_t i = 0U; i < extra; i++) {
                bits |= (uint32_t)fc->ptr[fc->pos++] << (4U + 8U * (uint32_t)i);
            }
            (void)dummy_start;
            bit_off += bits;
        } else if (b == 0x01U) {
            /* AccessField: 0x01 AccessType AccessAttrib */
            if (fc->pos + 3U > fc->len) {
                return false;
            }
            fc->pos += 3U;
        } else if (b == 0x02U) {
            /* ConnectField (skip remaining if unsupported) */
            return true;
        } else if (b == 0x03U) {
            /* ExtendedAccessField */
            if (fc->pos + 4U > fc->len) {
                return false;
            }
            fc->pos += 4U;
        } else if (aml_is_lead_name(b)) {
            if (fc->pos + 4U >= fc->len) {
                return false;
            }
            char seg[4];
            memcpy(seg, fc->ptr + fc->pos, 4U);
            fc->pos += 4U;
            uint8_t lead = fc->ptr[fc->pos++];
            uint8_t extra = (uint8_t)(lead >> 6);
            if (fc->pos + extra > fc->len) {
                return false;
            }
            uint32_t bits = (extra == 0U) ? (uint32_t)(lead & 0x3fU) : (uint32_t)(lead & 0x0fU);
            for (uint8_t i = 0U; i < extra; i++) {
                bits |= (uint32_t)fc->ptr[fc->pos++] << (4U + 8U * (uint32_t)i);
            }
            uint16_t fn = aml_get_or_add_child(st, scope, seg);
            if (fn != MB_AML_NODE_NONE) {
                st->nodes[fn].tag = MB_AML_FIELD;
                st->nodes[fn].field_region_node = region_node;
                st->nodes[fn].field_bit_offset = bit_off;
                st->nodes[fn].field_bit_width = (bits > 64U) ? 64U : (uint8_t)bits;
            }
            bit_off += bits;
        } else {
            return false;
        }
    }
    return true;
}

static bool aml_eval_term(mb_aml_state_t *MB_NONNULL st, aml_cur_t *MB_NONNULL c,
                          aml_frame_t *MB_NONNULL fr, mb_aml_val_t *MB_NULLABLE out) {
    if (c->pos >= c->len || *fr->steps >= MB_AML_MAX_STEPS) {
        return false;
    }
    (*fr->steps)++;

    mb_aml_val_t tmp = {};
    mb_aml_val_t *dst = (out != nullptr) ? out : &tmp;
    memset(dst, 0, sizeof(*dst));

    uint8_t op = c->ptr[c->pos++];
    switch (op) {
    case 0x00U: /* ZeroOp */
        dst->tag = MB_AML_INT;
        dst->intval = 0ULL;
        return true;
    case 0x01U: /* OneOp */
        dst->tag = MB_AML_INT;
        dst->intval = 1ULL;
        return true;
    case 0xffU: /* OnesOp */
        dst->tag = MB_AML_INT;
        dst->intval = UINT64_MAX;
        return true;
    case 0x0aU: /* BytePrefix */
        if (c->pos + 1U > c->len) {
            return false;
        }
        dst->tag = MB_AML_INT;
        dst->intval = c->ptr[c->pos++];
        return true;
    case 0x0bU: /* WordPrefix */
        if (c->pos + 2U > c->len) {
            return false;
        }
        dst->tag = MB_AML_INT;
        dst->intval = aml_le16(c->ptr + c->pos);
        c->pos += 2U;
        return true;
    case 0x0cU: /* DWordPrefix */
        if (c->pos + 4U > c->len) {
            return false;
        }
        dst->tag = MB_AML_INT;
        dst->intval = aml_le32(c->ptr + c->pos);
        c->pos += 4U;
        return true;
    case 0x0eU: /* QWordPrefix */
        if (c->pos + 8U > c->len) {
            return false;
        }
        dst->tag = MB_AML_INT;
        dst->intval = aml_le64(c->ptr + c->pos);
        c->pos += 8U;
        return true;
    case 0x0dU: { /* StringPrefix */
        size_t s = c->pos;
        while (c->pos < c->len && c->ptr[c->pos] != 0U) {
            c->pos++;
        }
        if (c->pos >= c->len) {
            return false;
        }
        size_t slen = c->pos - s;
        c->pos++; /* consume NUL */
        dst->tag = MB_AML_STR;
        dst->len = (slen < MB_AML_MAX_BUF) ? slen : (MB_AML_MAX_BUF - 1U);
        if (dst->len > 0U) {
            memcpy(dst->bytes, c->ptr + s, dst->len);
        }
        dst->bytes[dst->len] = 0U;
        return true;
    }
    case 0x11U: { /* DefBuffer */
        size_t end = 0U;
        if (!aml_read_pkglen(c, &end)) {
            return false;
        }
        aml_cur_t bc = { .ptr = c->ptr, .len = end, .pos = c->pos };
        mb_aml_val_t szv = {};
        if (!aml_eval_term(st, &bc, fr, &szv)) {
            c->pos = end;
            return false;
        }
        size_t blen = (size_t)szv.intval;
        if (blen > MB_AML_MAX_BUF) {
            blen = MB_AML_MAX_BUF;
        }
        dst->tag = MB_AML_BUF;
        dst->len = blen;
        size_t avail = (bc.pos < end) ? (end - bc.pos) : 0U;
        size_t cp = (avail < blen) ? avail : blen;
        if (cp > 0U) {
            memcpy(dst->bytes, bc.ptr + bc.pos, cp);
        }
        c->pos = end;
        return true;
    }
    case 0x12U: /* DefPackage */
    case 0x13U: { /* DefVarPackage */
        size_t end = 0U;
        if (!aml_read_pkglen(c, &end)) {
            return false;
        }
        aml_cur_t pc = { .ptr = c->ptr, .len = end, .pos = c->pos };
        uint64_t nelem = 0U;
        if (op == 0x12U) {
            if (pc.pos >= pc.len) {
                c->pos = end;
                return false;
            }
            nelem = pc.ptr[pc.pos++];
        } else {
            mb_aml_val_t nv = {};
            if (!aml_eval_term(st, &pc, fr, &nv)) {
                c->pos = end;
                return false;
            }
            nelem = nv.intval;
        }
        dst->tag = MB_AML_PKG;
        uint16_t cnt = 0U;
        while (pc.pos < pc.len && (uint64_t)cnt < nelem && cnt < MB_AML_MAX_PKG) {
            mb_aml_val_t ev = {};
            if (!aml_eval_term(st, &pc, fr, &ev)) {
                break;
            }
            dst->pkg_ints[cnt++] = ev.intval;
        }
        dst->pkg_count = cnt;
        c->pos = end;
        return true;
    }
    case 0x08U: { /* DefName */
        char path[64];
        if (!aml_read_namestring(c, path)) {
            return false;
        }
        mb_aml_val_t v = {};
        if (!aml_eval_term(st, c, fr, &v)) {
            return false;
        }
        uint16_t nid = aml_resolve_path(st, fr->scope, path, true);
        if (nid != MB_AML_NODE_NONE) {
            mb_aml_node_t *nd = &st->nodes[nid];
            nd->tag = v.tag;
            nd->intval = v.intval;
            if (v.tag == MB_AML_STR || v.tag == MB_AML_BUF) {
                size_t cl = (v.len <= MB_AML_MAX_BUF) ? v.len : MB_AML_MAX_BUF;
                nd->data_len = (uint16_t)cl;
                if (cl > 0U) {
                    memcpy(nd->data, v.bytes, cl);
                }
            } else if (v.tag == MB_AML_PKG) {
                uint16_t cnt = (v.pkg_count <= MB_AML_MAX_PKG) ? v.pkg_count : MB_AML_MAX_PKG;
                nd->intval = cnt;
                size_t nb = (size_t)cnt * sizeof(uint64_t);
                nd->data_len = (uint16_t)nb;
                if (nb > 0U) {
                    memcpy(nd->data, v.pkg_ints, nb);
                }
            }
        }
        return true;
    }
    case 0x10U: { /* DefScope */
        size_t end = 0U;
        if (!aml_read_pkglen(c, &end)) {
            return false;
        }
        aml_cur_t sc = { .ptr = c->ptr, .len = end, .pos = c->pos };
        char path[64];
        if (!aml_read_namestring(&sc, path)) {
            c->pos = end;
            return false;
        }
        uint16_t sid = aml_resolve_path(st, fr->scope, path, true);
        if (sid != MB_AML_NODE_NONE && fr->depth + 1U < MB_AML_MAX_DEPTH) {
            uint16_t old_scope = fr->scope;
            fr->scope = sid;
            fr->depth++;
            (void)aml_exec_termlist(st, &sc, fr);
            fr->depth--;
            fr->scope = old_scope;
        }
        c->pos = end;
        return true;
    }
    case 0x14U: { /* DefMethod */
        size_t end = 0U;
        if (!aml_read_pkglen(c, &end)) {
            return false;
        }
        aml_cur_t mc = { .ptr = c->ptr, .len = end, .pos = c->pos };
        char path[64];
        if (!aml_read_namestring(&mc, path) || mc.pos >= mc.len) {
            c->pos = end;
            return false;
        }
        uint8_t flags = mc.ptr[mc.pos++];
        uint16_t mid = aml_resolve_path(st, fr->scope, path, true);
        if (mid != MB_AML_NODE_NONE) {
            st->nodes[mid].tag = MB_AML_METHOD;
            st->nodes[mid].method_flags = flags;
            st->nodes[mid].code = mc.ptr + mc.pos;
            st->nodes[mid].code_len = end - mc.pos;
        }
        c->pos = end;
        return true;
    }
    case 0x70U: { /* StoreOp */
        mb_aml_val_t v = {};
        if (!aml_eval_term(st, c, fr, &v)) {
            return false;
        }
        if (!aml_store_target(st, c, fr, &v)) {
            return false;
        }
        *dst = v;
        return true;
    }
    case 0x72U: /* Add */
    case 0x74U: /* Subtract */
    case 0x77U: /* Multiply */
    case 0x79U: /* ShiftLeft */
    case 0x7aU: /* ShiftRight */
    case 0x7bU: /* And */
    case 0x7dU: /* Or */
    case 0x7fU: /* Xor */ {
        mb_aml_val_t a = {}, b = {};
        if (!aml_eval_term(st, c, fr, &a) || !aml_eval_term(st, c, fr, &b)) {
            return false;
        }
        uint64_t r = 0ULL;
        switch (op) {
        case 0x72U:
            r = a.intval + b.intval;
            break;
        case 0x74U:
            r = a.intval - b.intval;
            break;
        case 0x77U:
            r = a.intval * b.intval;
            break;
        case 0x79U:
            r = (b.intval < 64ULL) ? (a.intval << b.intval) : 0ULL;
            break;
        case 0x7aU:
            r = (b.intval < 64ULL) ? (a.intval >> b.intval) : 0ULL;
            break;
        case 0x7bU:
            r = a.intval & b.intval;
            break;
        case 0x7dU:
            r = a.intval | b.intval;
            break;
        case 0x7fU:
            r = a.intval ^ b.intval;
            break;
        default:
            break;
        }
        dst->tag = MB_AML_INT;
        dst->intval = r;
        return aml_store_target(st, c, fr, dst);
    }
    case 0x80U: { /* Not */
        mb_aml_val_t a = {};
        if (!aml_eval_term(st, c, fr, &a)) {
            return false;
        }
        dst->tag = MB_AML_INT;
        dst->intval = ~a.intval;
        return aml_store_target(st, c, fr, dst);
    }
    case 0x75U: /* Increment */
    case 0x76U: /* Decrement */ {
        size_t save = c->pos;
        mb_aml_val_t a = {};
        if (!aml_eval_term(st, c, fr, &a)) {
            return false;
        }
        a.tag = MB_AML_INT;
        a.intval = (op == 0x75U) ? (a.intval + 1ULL) : (a.intval - 1ULL);
        c->pos = save;
        if (!aml_store_target(st, c, fr, &a)) {
            return false;
        }
        *dst = a;
        return true;
    }
    case 0x90U: /* LAnd */
    case 0x91U: /* LOr */
    case 0x93U: /* LEqual */
    case 0x94U: /* LGreater */
    case 0x95U: /* LLess */ {
        mb_aml_val_t a = {}, b = {};
        if (!aml_eval_term(st, c, fr, &a) || !aml_eval_term(st, c, fr, &b)) {
            return false;
        }
        bool cond = false;
        if (op == 0x90U) {
            cond = (a.intval != 0ULL) && (b.intval != 0ULL);
        } else if (op == 0x91U) {
            cond = (a.intval != 0ULL) || (b.intval != 0ULL);
        } else if (op == 0x93U) {
            cond = (a.tag == MB_AML_STR && b.tag == MB_AML_STR)
                       ? (a.len == b.len && memcmp(a.bytes, b.bytes, a.len) == 0)
                       : (a.intval == b.intval);
        } else if (op == 0x94U) {
            cond = (a.intval > b.intval);
        } else {
            cond = (a.intval < b.intval);
        }
        dst->tag = MB_AML_INT;
        dst->intval = cond ? UINT64_MAX : 0ULL;
        return true;
    }
    case 0x92U: { /* LNot */
        mb_aml_val_t a = {};
        if (!aml_eval_term(st, c, fr, &a)) {
            return false;
        }
        dst->tag = MB_AML_INT;
        dst->intval = (a.intval == 0ULL) ? UINT64_MAX : 0ULL;
        return true;
    }
    case 0xa0U: { /* DefIfElse */
        size_t end = 0U;
        if (!aml_read_pkglen(c, &end)) {
            return false;
        }
        aml_cur_t ic = { .ptr = c->ptr, .len = end, .pos = c->pos };
        mb_aml_val_t pred = {};
        bool ok = aml_eval_term(st, &ic, fr, &pred);
        c->pos = end;
        bool has_else = (c->pos < c->len && c->ptr[c->pos] == 0xa1U);
        size_t else_start = 0U, else_end = 0U;
        if (has_else) {
            c->pos++;
            if (!aml_read_pkglen(c, &else_end)) {
                return false;
            }
            else_start = c->pos;
            c->pos = else_end;
        }
        if (!ok) {
            return false;
        }
        if (pred.intval != 0ULL) {
            (void)aml_exec_termlist(st, &ic, fr);
        } else if (has_else) {
            aml_cur_t ec = { .ptr = c->ptr, .len = else_end, .pos = else_start };
            (void)aml_exec_termlist(st, &ec, fr);
        }
        return true;
    }
    case 0xa1U: { /* Stray Else */
        size_t end = 0U;
        if (!aml_read_pkglen(c, &end)) {
            return false;
        }
        c->pos = end;
        return true;
    }
    case 0xa2U: { /* DefWhile */
        size_t end = 0U;
        if (!aml_read_pkglen(c, &end)) {
            return false;
        }
        size_t body_start = c->pos;
        c->pos = end;
        while (*fr->steps < MB_AML_MAX_STEPS && !fr->returned && !fr->broken) {
            aml_cur_t wc = { .ptr = c->ptr, .len = end, .pos = body_start };
            mb_aml_val_t pred = {};
            if (!aml_eval_term(st, &wc, fr, &pred) || pred.intval == 0ULL) {
                break;
            }
            (void)aml_exec_termlist(st, &wc, fr);
        }
        fr->broken = false;
        return true;
    }
    case 0xa3U: /* NoopOp */
        return true;
    case 0xa4U: { /* ReturnOp */
        mb_aml_val_t rv = {};
        if (!aml_eval_term(st, c, fr, &rv)) {
            return false;
        }
        fr->returned = true;
        fr->ret_val = rv;
        *dst = rv;
        return true;
    }
    case 0xa5U: /* BreakOp */
        fr->broken = true;
        return true;
    case 0x60U ... 0x67U: /* Local0..Local7 */
        *dst = fr->locals[op - 0x60U];
        return true;
    case 0x68U ... 0x6eU: /* Arg0..Arg6 */
        *dst = fr->args[op - 0x68U];
        return true;
    case 0x5bU: { /* ExtOpPrefix */
        if (c->pos >= c->len) {
            return false;
        }
        uint8_t ext = c->ptr[c->pos++];
        switch (ext) {
        case 0x01U: { /* DefMutex: NameString SyncFlags */
            char path[64];
            if (!aml_read_namestring(c, path) || c->pos >= c->len) {
                return false;
            }
            c->pos++; /* sync flags */
            uint16_t mid = aml_resolve_path(st, fr->scope, path, true);
            if (mid != MB_AML_NODE_NONE) {
                st->nodes[mid].tag = MB_AML_MUTEX;
            }
            return true;
        }
        case 0x21U: /* StallOp */
        case 0x22U: /* SleepOp */ {
            mb_aml_val_t v = {};
            return aml_eval_term(st, c, fr, &v);
        }
        case 0x23U: { /* AcquireOp */
            char path[64];
            if (!aml_read_namestring(c, path) || c->pos + 2U > c->len) {
                return false;
            }
            c->pos += 2U;
            dst->tag = MB_AML_INT;
            dst->intval = 0ULL; /* 0 = acquired */
            return true;
        }
        case 0x27U: { /* ReleaseOp */
            char path[64];
            return aml_read_namestring(c, path);
        }
        case 0x30U: /* RevisionOp */
            dst->tag = MB_AML_INT;
            dst->intval = 2ULL;
            return true;
        case 0x80U: { /* DefOpRegion: NameString RegionSpace RegionOffset RegionLen */
            char path[64];
            if (!aml_read_namestring(c, path) || c->pos >= c->len) {
                return false;
            }
            uint8_t space = c->ptr[c->pos++];
            mb_aml_val_t roff = {}, rlen = {};
            if (!aml_eval_term(st, c, fr, &roff) || !aml_eval_term(st, c, fr, &rlen)) {
                return false;
            }
            uint16_t rid = aml_resolve_path(st, fr->scope, path, true);
            if (rid != MB_AML_NODE_NONE) {
                st->nodes[rid].tag = MB_AML_OPREGION;
                st->nodes[rid].region_space = space;
                st->nodes[rid].region_offset = roff.intval;
                st->nodes[rid].region_length = rlen.intval;
            }
            return true;
        }
        case 0x81U: { /* DefField */
            size_t end = 0U;
            if (!aml_read_pkglen(c, &end)) {
                return false;
            }
            aml_cur_t fc = { .ptr = c->ptr, .len = end, .pos = c->pos };
            char rpath[64];
            if (!aml_read_namestring(&fc, rpath) || fc.pos >= fc.len) {
                c->pos = end;
                return false;
            }
            fc.pos++; /* FieldFlags */
            uint16_t rnode = aml_resolve_path(st, fr->scope, rpath, false);
            if (rnode != MB_AML_NODE_NONE) {
                (void)aml_parse_fields(st, fr->scope, rnode, &fc);
            }
            c->pos = end;
            return true;
        }
        case 0x82U: /* DefDevice */
        case 0x83U: /* DefProcessor */
        case 0x84U: /* DefPowerRes */
        case 0x85U: /* DefThermalZone */ {
            size_t end = 0U;
            if (!aml_read_pkglen(c, &end)) {
                return false;
            }
            aml_cur_t dc = { .ptr = c->ptr, .len = end, .pos = c->pos };
            char path[64];
            if (!aml_read_namestring(&dc, path)) {
                c->pos = end;
                return false;
            }
            if (ext == 0x83U) {
                if (dc.pos + 6U > dc.len) {
                    c->pos = end;
                    return false;
                }
                dc.pos += 6U; /* ProcID + PblkAddr + PblkLen */
            } else if (ext == 0x84U) {
                if (dc.pos + 3U > dc.len) {
                    c->pos = end;
                    return false;
                }
                dc.pos += 3U; /* SystemLevel + ResourceOrder */
            }
            uint16_t did = aml_resolve_path(st, fr->scope, path, true);
            if (did != MB_AML_NODE_NONE && fr->depth + 1U < MB_AML_MAX_DEPTH) {
                st->nodes[did].tag = (ext == 0x82U)
                                         ? MB_AML_DEVICE
                                         : ((ext == 0x83U)
                                                ? MB_AML_PROCESSOR
                                                : ((ext == 0x84U) ? MB_AML_POWER_RES
                                                                  : MB_AML_THERMAL));
                uint16_t old_scope = fr->scope;
                fr->scope = did;
                fr->depth++;
                (void)aml_exec_termlist(st, &dc, fr);
                fr->depth--;
                fr->scope = old_scope;
            }
            c->pos = end;
            return true;
        }
        default:
            /* Skip unknown ExtOp with PkgLength when applicable, else fail cleanly. */
            st->skipped_opcodes++;
            if (ext == 0x86U || ext == 0x87U) {
                size_t end = 0U;
                if (aml_read_pkglen(c, &end)) {
                    c->pos = end;
                    return true;
                }
            }
            return false;
        }
    }
    default: {
        /* Possibly a NameString reference or method invocation. */
        if (op == '\\' || op == '^' || op == 0x2eU || op == 0x2fU || aml_is_lead_name(op)) {
            c->pos--;
            char path[64];
            if (!aml_read_namestring(c, path)) {
                return false;
            }
            uint16_t nid = aml_resolve_path(st, fr->scope, path, false);
            if (nid == MB_AML_NODE_NONE) {
                dst->tag = MB_AML_INT;
                dst->intval = 0ULL;
                return true;
            }
            if (st->nodes[nid].tag == MB_AML_METHOD) {
                uint8_t argc = st->nodes[nid].method_flags & 0x07U;
                if (fr->depth + 1U >= MB_AML_MAX_DEPTH) {
                    return false;
                }
                aml_frame_t *child = &st->frames[fr->depth + 1U];
                memset(child, 0, sizeof(*child));
                child->scope = nid;
                child->steps = fr->steps;
                child->depth = fr->depth + 1U;
                for (uint8_t a = 0U; a < argc && a < 7U; a++) {
                    if (!aml_eval_term(st, c, fr, &child->args[a])) {
                        return false;
                    }
                }
                if (st->nodes[nid].code != nullptr) {
                    aml_cur_t mc = { .ptr = st->nodes[nid].code,
                                     .len = st->nodes[nid].code_len,
                                     .pos = 0U };
                    (void)aml_exec_termlist(st, &mc, child);
                }
                if (child->returned) {
                    *dst = child->ret_val;
                } else {
                    dst->tag = MB_AML_INT;
                    dst->intval = 0ULL;
                }
                return true;
            }
            return aml_read_node_value(st, nid, fr, dst);
        }
        st->skipped_opcodes++;
        return false;
    }
    }
}

static bool aml_exec_termlist(mb_aml_state_t *MB_NONNULL st, aml_cur_t *MB_NONNULL c,
                              aml_frame_t *MB_NONNULL fr) {
    while (c->pos < c->len && !fr->returned && !fr->broken && *fr->steps < MB_AML_MAX_STEPS) {
        size_t before = c->pos;
        if (!aml_eval_term(st, c, fr, nullptr)) {
            /* Graceful skip on unknown vendor opcode in top-level/device scan. */
            if (c->pos == before) {
                c->pos++;
            }
            return false;
        }
        if (c->pos <= before) {
            return false;
        }
    }
    return true;
}

mb_errno_t mb_aml_load_termlist(mb_aml_state_t *MB_NONNULL st, uint16_t scope, mb_span_t code) {
    if (st->node_count == 0U || scope >= st->node_count) {
        return MB_EINVAL;
    }
    uint32_t steps = 0U;
    aml_frame_t *fr = &st->frames[0];
    memset(fr, 0, sizeof(*fr));
    fr->scope = scope;
    fr->steps = &steps;
    fr->depth = 0U;
    aml_cur_t c = { .ptr = (const uint8_t *)code.ptr, .len = code.len, .pos = 0U };
    (void)aml_exec_termlist(st, &c, fr);
    st->tables_loaded++;
    return MB_OK;
}

mb_errno_t mb_aml_load_table(mb_aml_state_t *MB_NONNULL st, mb_span_t table_bytes) {
    if (table_bytes.len < 36U || table_bytes.ptr == nullptr) {
        return MB_EINVAL;
    }
    const uint8_t *b = (const uint8_t *)table_bytes.ptr;
    if (memcmp(b, "DSDT", 4U) != 0 && memcmp(b, "SSDT", 4U) != 0) {
        return MB_EINVAL;
    }
    uint32_t tlen = aml_le32(b + 4U);
    if (tlen < 36U || (size_t)tlen > table_bytes.len) {
        return MB_EINVAL;
    }
    uint8_t sum = 0U;
    for (uint32_t i = 0U; i < tlen; i++) {
        sum = (uint8_t)(sum + b[i]);
    }
    if (sum != 0U) {
        return MB_EINVAL;
    }
    return mb_aml_load_termlist(st, 0U, (mb_span_t){ b + 36U, (size_t)tlen - 36U });
}

mb_errno_t mb_aml_eval(mb_aml_state_t *MB_NONNULL st, uint16_t scope, const char *MB_NONNULL path,
                       const mb_aml_val_t *MB_NULLABLE args, size_t nargs,
                       mb_aml_val_t *MB_NONNULL out) {
    memset(out, 0, sizeof(*out));
    uint16_t nid = aml_resolve_path(st, scope, path, false);
    if (nid == MB_AML_NODE_NONE) {
        return MB_ENOENT;
    }
    uint32_t steps = 0U;
    aml_frame_t *fr = &st->frames[0];
    memset(fr, 0, sizeof(*fr));
    fr->scope = nid;
    fr->steps = &steps;
    fr->depth = 0U;
    if (args != nullptr) {
        size_t na = (nargs < 7U) ? nargs : 7U;
        for (size_t i = 0U; i < na; i++) {
            fr->args[i] = args[i];
        }
    }
    st->eval_count++;
    if (st->nodes[nid].tag == MB_AML_METHOD) {
        if (st->nodes[nid].code == nullptr) {
            return MB_EINVAL;
        }
        aml_cur_t mc = { .ptr = st->nodes[nid].code, .len = st->nodes[nid].code_len, .pos = 0U };
        (void)aml_exec_termlist(st, &mc, fr);
        if (steps >= MB_AML_MAX_STEPS) {
            return MB_ETIMEDOUT;
        }
        if (fr->returned) {
            *out = fr->ret_val;
        } else {
            out->tag = MB_AML_INT;
            out->intval = 0ULL;
        }
        return MB_OK;
    }
    if (!aml_read_node_value(st, nid, fr, out)) {
        return MB_EINVAL;
    }
    return MB_OK;
}

void mb_aml_decode_eisa_id(uint32_t id, char out[MB_NONNULL static 8]) {
    static const char k_hex[] = "0123456789ABCDEF";
    /* Big-endian 16-bit vendor in low 16 bits, big-endian 16-bit product in high 16 bits. */
    uint16_t vend = (uint16_t)(((id & 0xffU) << 8) | ((id >> 8) & 0xffU));
    uint16_t prod = (uint16_t)(((id >> 16) & 0xffU) << 8 | ((id >> 24) & 0xffU));
    out[0] = (char)(0x40U + ((vend >> 10) & 0x1fU));
    out[1] = (char)(0x40U + ((vend >> 5) & 0x1fU));
    out[2] = (char)(0x40U + (vend & 0x1fU));
    out[3] = k_hex[(prod >> 12) & 0xfU];
    out[4] = k_hex[(prod >> 8) & 0xfU];
    out[5] = k_hex[(prod >> 4) & 0xfU];
    out[6] = k_hex[prod & 0xfU];
    out[7] = '\0';
}

size_t mb_aml_find_devices(mb_aml_state_t *MB_NONNULL st, const char *MB_NONNULL hid,
                           uint16_t *MB_NONNULL out_nodes, size_t max_out) {
    size_t found = 0U;
    for (uint16_t i = 1U; i < st->node_count && found < max_out; i++) {
        if (st->nodes[i].tag != MB_AML_DEVICE) {
            continue;
        }
        mb_aml_val_t v = {};
        if (mb_is_err(mb_aml_eval(st, i, "_HID", nullptr, 0U, &v))) {
            continue;
        }
        char decoded[8] = {};
        const char *cand = nullptr;
        if (v.tag == MB_AML_STR) {
            cand = (const char *)v.bytes;
        } else if (v.tag == MB_AML_INT) {
            mb_aml_decode_eisa_id((uint32_t)v.intval, decoded);
            cand = decoded;
        }
        if (cand != nullptr && strcmp(cand, hid) == 0) {
            out_nodes[found++] = i;
        }
    }
    return found;
}

size_t mb_aml_decode_crs(mb_span_t crs_buf, mb_aml_res_t *MB_NONNULL out, size_t max_out) {
    if (crs_buf.ptr == nullptr || crs_buf.len == 0U || max_out == 0U) {
        return 0U;
    }
    const uint8_t *b = (const uint8_t *)crs_buf.ptr;
    size_t pos = 0U;
    size_t n = 0U;

    while (pos < crs_buf.len && n < max_out) {
        uint8_t tag = b[pos++];
        if ((tag & 0x80U) == 0U) {
            /* Small resource descriptor. */
            uint8_t name = (uint8_t)((tag >> 3) & 0x0fU);
            uint8_t len = (uint8_t)(tag & 0x07U);
            if (name == 0x0fU) {
                break; /* EndTag */
            }
            if (pos + len > crs_buf.len) {
                break;
            }
            if (name == 0x04U && len >= 2U) {
                /* IRQ descriptor */
                uint16_t mask = aml_le16(b + pos);
                for (uint32_t bit = 0U; bit < 16U && n < max_out; bit++) {
                    if ((mask & (1U << bit)) != 0U) {
                        out[n++] = (mb_aml_res_t){
                            .kind = MB_AML_RES_IRQ,
                            .irq = bit,
                            .edge_triggered = (len >= 3U) ? ((b[pos + 2U] & 0x01U) != 0U) : true,
                        };
                    }
                }
            } else if (name == 0x08U && len >= 7U) {
                /* I/O Port descriptor */
                out[n++] = (mb_aml_res_t){
                    .kind = MB_AML_RES_IO,
                    .base = aml_le16(b + pos + 1U),
                    .length = b[pos + 6U],
                };
            } else if (name == 0x09U && len >= 3U) {
                /* Fixed Location I/O Port */
                out[n++] = (mb_aml_res_t){
                    .kind = MB_AML_RES_IO,
                    .base = aml_le16(b + pos),
                    .length = b[pos + 2U],
                };
            }
            pos += len;
        } else {
            /* Large resource descriptor. */
            if (pos + 2U > crs_buf.len) {
                break;
            }
            uint16_t len = aml_le16(b + pos);
            pos += 2U;
            if (pos + len > crs_buf.len) {
                break;
            }
            if (tag == 0x86U && len >= 9U) {
                /* 32-Bit Fixed Memory Range */
                out[n++] = (mb_aml_res_t){
                    .kind = MB_AML_RES_MEM,
                    .base = aml_le32(b + pos + 1U),
                    .length = aml_le32(b + pos + 5U),
                };
            } else if (tag == 0x89U && len >= 6U) {
                /* Extended Interrupt Descriptor */
                uint8_t flags = b[pos];
                uint8_t cnt = b[pos + 1U];
                for (uint8_t i = 0U; i < cnt && (size_t)(2U + (i + 1U) * 4U) <= len && n < max_out;
                     i++) {
                    out[n++] = (mb_aml_res_t){
                        .kind = MB_AML_RES_IRQ,
                        .irq = aml_le32(b + pos + 2U + (size_t)i * 4U),
                        .edge_triggered = (flags & 0x02U) != 0U,
                        .active_low = (flags & 0x04U) != 0U,
                    };
                }
            } else if (tag == 0x8aU && len >= 43U) {
                /* QWord Address Space Descriptor */
                uint8_t rtype = b[pos];
                uint64_t rmin = aml_le64(b + pos + 11U);
                uint64_t rlen = aml_le64(b + pos + 35U);
                if (rtype == 0U || rtype == 1U) {
                    out[n++] = (mb_aml_res_t){
                        .kind = (rtype == 0U) ? MB_AML_RES_MEM : MB_AML_RES_IO,
                        .base = rmin,
                        .length = rlen,
                    };
                }
            }
            pos += len;
        }
    }
    return n;
}
