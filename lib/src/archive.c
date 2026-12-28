/* SPDX-License-Identifier: BSD-2-Clause */
/* Copyright (c) 2026, James R Kane */
/*
 * Pure C23 POSIX ustar / PAX / GNU-longname tar reader.
 * Zero raw-boundary lines, bounds-checked against archive span.
 */

#include <lib/archive.h>
#include <mb/mem.h>

static bool is_zero_block(const uint8_t *MB_NONNULL blk) {
    for (size_t i = 0U; i < 512U; i++) {
        if (blk[i] != 0U) {
            return false;
        }
    }
    return true;
}

static bool parse_octal(const uint8_t *MB_NONNULL p, size_t len, uint64_t *MB_NONNULL out) {
    size_t i = 0U;
    while (i < len && (p[i] == ' ' || p[i] == '\0')) {
        i++;
    }
    uint64_t v = 0ULL;
    while (i < len && p[i] != ' ' && p[i] != '\0') {
        if (p[i] < '0' || p[i] > '7') {
            return false;
        }
        if (v > (UINT64_MAX >> 3)) {
            return false;
        }
        v = (v << 3) | (uint64_t)(p[i] - '0');
        i++;
    }
    *out = v;
    return true;
}

static bool verify_checksum(const uint8_t *MB_NONNULL blk) {
    uint64_t stored = 0ULL;
    if (!parse_octal(blk + 148U, 8U, &stored)) {
        return false;
    }
    uint64_t sum = 0ULL;
    for (size_t i = 0U; i < 512U; i++) {
        sum += (i >= 148U && i < 156U) ? (uint64_t)' ' : (uint64_t)blk[i];
    }
    return sum == stored;
}

static void copy_trimmed(char *MB_NONNULL dst, size_t cap, const uint8_t *MB_NONNULL src,
                         size_t max_src) {
    size_t n = 0U;
    while (n < max_src && src[n] != 0U) {
        n++;
    }
    if (n >= cap) {
        n = cap - 1U;
    }
    if (n > 0U) {
        memcpy(dst, src, n);
    }
    dst[n] = '\0';
}

static void strip_leading_dots(char *MB_NONNULL path) {
    size_t pos = 0U;
    while (path[pos] == '.' && path[pos + 1U] == '/') {
        pos += 2U;
    }
    while (path[pos] == '/') {
        pos++;
    }
    if (pos > 0U) {
        size_t rem = strlen(path + pos);
        memmove(path, path + pos, rem + 1U);
    }
    size_t len = strlen(path);
    while (len > 0U && path[len - 1U] == '/') {
        path[--len] = '\0';
    }
}

static void parse_pax_records(const uint8_t *MB_NONNULL data, size_t len,
                              char *MB_NONNULL pax_path, size_t path_cap,
                              char *MB_NONNULL pax_link, size_t link_cap,
                              bool *MB_NONNULL has_path, bool *MB_NONNULL has_link) {
    size_t pos = 0U;
    while (pos < len) {
        size_t rec_len = 0U;
        size_t p = pos;
        while (p < len && data[p] >= '0' && data[p] <= '9') {
            rec_len = rec_len * 10U + (size_t)(data[p] - '0');
            p++;
        }
        if (rec_len == 0U || p >= len || data[p] != ' ' || pos + rec_len > len) {
            break;
        }
        p++; /* skip space */
        size_t rec_end = pos + rec_len;
        if (rec_end > p && data[rec_end - 1U] == '\n') {
            rec_end--;
        }
        size_t kv_len = rec_end - p;
        const char *kv = (const char *)(data + p);
        if (kv_len > 5U && strncmp(kv, "path=", 5U) == 0) {
            copy_trimmed(pax_path, path_cap, (const uint8_t *)(kv + 5U), kv_len - 5U);
            *has_path = true;
        } else if (kv_len > 9U && strncmp(kv, "linkpath=", 9U) == 0) {
            copy_trimmed(pax_link, link_cap, (const uint8_t *)(kv + 9U), kv_len - 9U);
            *has_link = true;
        }
        pos += rec_len;
    }
}

mb_errno_t mb_tar_walk(mb_span_t archive, mb_tar_cb_t MB_NONNULL cb, void *MB_NULLABLE ctx) {
    if (archive.ptr == nullptr || archive.len < 512U) {
        return MB_EINVAL;
    }
    const uint8_t *base = (const uint8_t *)archive.ptr;
    size_t pos = 0U;

    char next_path[256] = {};
    char next_link[256] = {};
    bool have_next_path = false;
    bool have_next_link = false;

    while (pos + 512U <= archive.len) {
        const uint8_t *hdr = base + pos;
        pos += 512U;
        if (is_zero_block(hdr)) {
            break;
        }
        if (!verify_checksum(hdr)) {
            return MB_EINVAL;
        }

        uint64_t mode = 0ULL, uid = 0ULL, gid = 0ULL, size = 0ULL, mtime = 0ULL;
        if (!parse_octal(hdr + 100U, 8U, &mode) || !parse_octal(hdr + 108U, 8U, &uid) ||
            !parse_octal(hdr + 116U, 8U, &gid) || !parse_octal(hdr + 124U, 12U, &size) ||
            !parse_octal(hdr + 136U, 12U, &mtime)) {
            return MB_EINVAL;
        }

        uint64_t padded = 0ULL;
        if (ckd_add(&padded, size, 511ULL)) {
            return MB_EINVAL;
        }
        padded &= ~511ULL;
        if (padded > archive.len - pos) {
            return MB_EINVAL;
        }

        const uint8_t *payload = base + pos;
        pos += (size_t)padded;

        uint8_t tf = hdr[156];
        if (tf == 'x') {
            parse_pax_records(payload, (size_t)size, next_path, sizeof(next_path), next_link,
                              sizeof(next_link), &have_next_path, &have_next_link);
            continue;
        }
        if (tf == 'g') {
            continue; /* global PAX header */
        }
        if (tf == 'L') {
            copy_trimmed(next_path, sizeof(next_path), payload, (size_t)size);
            have_next_path = true;
            continue;
        }
        if (tf == 'K') {
            copy_trimmed(next_link, sizeof(next_link), payload, (size_t)size);
            have_next_link = true;
            continue;
        }

        mb_tar_entry_t ent = {};
        ent.mode = (uint32_t)(mode & 07777U);
        ent.uid = (uint32_t)uid;
        ent.gid = (uint32_t)gid;
        ent.size = size;
        ent.mtime = mtime;
        ent.data = (mb_span_t){ .ptr = payload, .len = (size_t)size };

        if (have_next_path) {
            copy_trimmed(ent.path, sizeof(ent.path), (const uint8_t *)next_path, sizeof(next_path));
            have_next_path = false;
        } else {
            char pfx[160] = {};
            char nm[104] = {};
            copy_trimmed(pfx, sizeof(pfx), hdr + 345U, 155U);
            copy_trimmed(nm, sizeof(nm), hdr + 0U, 100U);
            if (pfx[0] != '\0') {
                size_t pl = strlen(pfx);
                size_t nl = strlen(nm);
                if (pl + 1U + nl < sizeof(ent.path)) {
                    memcpy(ent.path, pfx, pl);
                    ent.path[pl] = '/';
                    memcpy(ent.path + pl + 1U, nm, nl + 1U);
                } else {
                    copy_trimmed(ent.path, sizeof(ent.path), (const uint8_t *)nm, nl);
                }
            } else {
                copy_trimmed(ent.path, sizeof(ent.path), (const uint8_t *)nm, strlen(nm));
            }
        }

        if (have_next_link) {
            copy_trimmed(ent.linkname, sizeof(ent.linkname), (const uint8_t *)next_link,
                         sizeof(next_link));
            have_next_link = false;
        } else {
            copy_trimmed(ent.linkname, sizeof(ent.linkname), hdr + 157U, 100U);
        }

        strip_leading_dots(ent.path);
        if (tf == '1') {
            strip_leading_dots(ent.linkname);
        }

        if (tf == '0' || tf == '\0') {
            ent.kind = MB_TAR_FILE;
        } else if (tf == '5') {
            ent.kind = MB_TAR_DIR;
        } else if (tf == '1') {
            ent.kind = MB_TAR_HARDLINK;
        } else if (tf == '2') {
            ent.kind = MB_TAR_SYMLINK;
        } else {
            ent.kind = MB_TAR_OTHER;
        }

        if (ent.path[0] == '\0') {
            continue;
        }
        mb_errno_t err = cb(&ent, ctx);
        if (mb_is_err(err)) {
            return err;
        }
    }
    return MB_OK;
}
