/* SPDX-License-Identifier: BSD-2-Clause */
/* Copyright (c) 2026, James R Kane */
/*
 * `./mb abi [--check]`:
 *   - Parses contract/abi/headers.txt
 *   - Copies byte-identical FreeBSD header closure into contract/abi/freebsd/
 *     with licence verification and updates IMPORTS.tsv
 *   - Emits umbrella headers contract/abi/include/<Mod>/abi.h
 *   - Evaluates FreeBSD target layouts (sizeof/alignof/offsetof) via clang and emits
 *     contract/abi/generated/layout-<Mod>.c static_assert files
 *   - Verifies measured ioctl coverage against docs/contract/<isa>/ioctl*.txt
 *   - Generates foundation/generated/mb_errno.h from sys/errno.h
 *   - Parses sys/kern/syscalls.master, validates against sys/sys/syscall.h, and
 *     generates contract/abi/generated/syscalls.{h,c} (D4 cutoff = FreeBSD 14)
 */

#include "mb.h"

#include <ctype.h>
#include <dirent.h>
#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

static constexpr int k_oldest_compat = 14;

typedef struct {
    char **items;
    size_t len;
    size_t cap;
} strvec_t;

static void sv_push(strvec_t *v, const char *s) {
    if (v->len == v->cap) {
        size_t next = v->cap == 0 ? 32 : v->cap * 2;
        char **p = realloc(v->items, next * sizeof(*p));
        if (p == nullptr) {
            exit(1);
        }
        v->items = p;
        v->cap = next;
    }
    v->items[v->len++] = strdup(s);
}

static bool sv_contains(const strvec_t *v, const char *s) {
    for (size_t i = 0; i < v->len; i++) {
        if (strcmp(v->items[i], s) == 0) {
            return true;
        }
    }
    return false;
}

static void sv_push_unique(strvec_t *v, const char *s) {
    if (!sv_contains(v, s)) {
        sv_push(v, s);
    }
}

static int cmp_cstr(const void *a, const void *b) {
    return strcmp(*(const char *const *)a, *(const char *const *)b);
}

static void sv_sort_unique(strvec_t *v) {
    if (v->len < 2) {
        return;
    }
    qsort(v->items, v->len, sizeof(v->items[0]), cmp_cstr);
    size_t o = 1;
    for (size_t i = 1; i < v->len; i++) {
        if (strcmp(v->items[i], v->items[o - 1]) == 0) {
            free(v->items[i]);
        } else {
            v->items[o++] = v->items[i];
        }
    }
    v->len = o;
}

static void sv_free(strvec_t *v) {
    for (size_t i = 0; i < v->len; i++) {
        free(v->items[i]);
    }
    free(v->items);
    *v = (strvec_t){};
}

typedef struct {
    char *data;
    size_t len;
    size_t cap;
} strbuf_t;

static void sb_append_n(strbuf_t *b, const char *s, size_t n) {
    if (b->len + n + 1 > b->cap) {
        size_t next = b->cap == 0 ? 4096 : b->cap * 2;
        while (next < b->len + n + 1) {
            next *= 2;
        }
        char *p = realloc(b->data, next);
        if (p == nullptr) {
            exit(1);
        }
        b->data = p;
        b->cap = next;
    }
    memcpy(b->data + b->len, s, n);
    b->len += n;
    b->data[b->len] = '\0';
}

static void sb_append(strbuf_t *b, const char *s) {
    sb_append_n(b, s, strlen(s));
}

static void sb_free(strbuf_t *b) {
    free(b->data);
    *b = (strbuf_t){};
}

typedef struct {
    char name[64];
    char errno_header[128];
    strvec_t defines;
    strvec_t headers;
} abi_mod_t;

typedef struct {
    abi_mod_t mods[8];
    size_t n_mods;
    uint32_t unnamed[64];
    size_t n_unnamed;
} abi_spec_t;

static bool parse_headers_txt(const char *path, abi_spec_t *spec) {
    *spec = (abi_spec_t){};
    char *text = nullptr;
    if (!read_file_all(path, &text, nullptr)) {
        fprintf(stderr, "error: cannot read %s\n", path);
        return false;
    }
    char *p = text;
    int lineno = 0;
    while (*p != '\0') {
        lineno++;
        char *nl = strchr(p, '\n');
        if (nl != nullptr) {
            *nl = '\0';
        }
        char *hash = strchr(p, '#');
        if (hash != nullptr) {
            *hash = '\0';
        }
        char *tok1 = strtok(p, " \t\r");
        if (tok1 != nullptr) {
            char *tok2 = strtok(nullptr, " \t\r");
            if (strcmp(tok1, "module") == 0 && tok2 != nullptr) {
                if (spec->n_mods >= 8) {
                    fprintf(stderr, "error: %s:%d: too many modules\n", path, lineno);
                    free(text);
                    return false;
                }
                snprintf(spec->mods[spec->n_mods++].name, 64, "%s", tok2);
            } else if (strcmp(tok1, "unnamed") == 0 && tok2 != nullptr && starts_with(tok2, "0x")) {
                if (spec->n_unnamed < 64) {
                    spec->unnamed[spec->n_unnamed++] = (uint32_t)strtoul(tok2, nullptr, 16);
                }
            } else if (spec->n_mods == 0) {
                fprintf(stderr, "error: %s:%d: directive before module\n", path, lineno);
                free(text);
                return false;
            } else {
                abi_mod_t *m = &spec->mods[spec->n_mods - 1];
                if (strcmp(tok1, "define") == 0 && tok2 != nullptr) {
                    sv_push(&m->defines, tok2);
                } else if (strcmp(tok1, "errno") == 0 && tok2 != nullptr) {
                    snprintf(m->errno_header, sizeof(m->errno_header), "%s", tok2);
                } else if (ends_with(tok1, ".h") && tok2 == nullptr) {
                    sv_push_unique(&m->headers, tok1);
                } else {
                    fprintf(stderr, "error: %s:%d: unknown directive '%s'\n", path, lineno, tok1);
                    free(text);
                    return false;
                }
            }
        }
        if (nl == nullptr) {
            break;
        }
        p = nl + 1;
    }
    free(text);
    return spec->n_mods > 0;
}

static void free_spec(abi_spec_t *spec) {
    for (size_t i = 0; i < spec->n_mods; i++) {
        sv_free(&spec->mods[i].defines);
        sv_free(&spec->mods[i].headers);
    }
}

static void build_umbrella(const abi_mod_t *m, strbuf_t *out) {
    sb_append(out,
              "/* SPDX-License-Identifier: BSD-2-Clause */\n"
              "/* Generated by `./mb abi` from contract/abi/headers.txt. Do not edit. */\n"
              "#pragma once\n"
              "#ifndef __FreeBSD__\n"
              "#define __FreeBSD__ 16\n"
              "#endif\n\n");
    for (size_t i = 0; i < m->defines.len; i++) {
        sb_append(out, "#define ");
        sb_append(out, m->defines.items[i]);
        sb_append(out, "\n");
    }
    for (size_t i = 0; i < m->headers.len; i++) {
        sb_append(out, "#include <");
        sb_append(out, m->headers.items[i]);
        sb_append(out, ">\n");
    }
}

static const char *detect_licence(const char *text, char *spdx_buf, size_t spdx_sz) {
    /* First check explicit SPDX-License-Identifier header tag if present. */
    const char *spdx = strstr(text, "SPDX-License-Identifier:");
    if (spdx != nullptr && (size_t)(spdx - text) < 4096U) {
        spdx += strlen("SPDX-License-Identifier:");
        while (*spdx == ' ' || *spdx == '\t') {
            spdx++;
        }
        size_t k = 0;
        while (spdx[k] != '\0' && spdx[k] != '\n' && spdx[k] != '\r' && spdx[k] != '*' &&
               k + 1 < spdx_sz) {
            spdx_buf[k] = spdx[k];
            k++;
        }
        while (k > 0 && (spdx_buf[k - 1] == ' ' || spdx_buf[k - 1] == '\t' ||
                         spdx_buf[k - 1] == '/')) {
            k--;
        }
        spdx_buf[k] = '\0';
        char spdx_lo[128] = {};
        for (size_t i = 0; i < k && i + 1 < sizeof(spdx_lo); i++) {
            spdx_lo[i] = (char)tolower((unsigned char)spdx_buf[i]);
        }
        if (strstr(spdx_lo, "gpl") != nullptr || strstr(spdx_lo, "cddl") != nullptr) {
            return nullptr;
        }
        return spdx_buf;
    }

    /* Normalize the licence header (up to 4 KiB) to lowercase single-spaced text. */
    size_t n = strlen(text);
    if (n > 4096U) {
        n = 4096U;
    }
    char *lower = malloc(n + 1);
    if (lower == nullptr) {
        exit(1);
    }
    size_t j = 0;
    bool prev_sp = true;
    for (size_t i = 0; i < n; i++) {
        char c = text[i];
        if (c == '*' || c == '/' || isspace((unsigned char)c)) {
            if (!prev_sp) {
                lower[j++] = ' ';
                prev_sp = true;
            }
        } else {
            lower[j++] = (char)tolower((unsigned char)c);
            prev_sp = false;
        }
    }
    lower[j] = '\0';

    if (strstr(lower, "general public license") != nullptr || strstr(lower, "gpl-") != nullptr ||
        strstr(lower, "common development and distribution") != nullptr ||
        strstr(lower, "cddl") != nullptr) {
        free(lower);
        return nullptr;
    }

    const char *res = nullptr;
    if (strstr(lower, "redistribution and use in source and binary forms") != nullptr) {
        if (strstr(lower, "all advertising materials mentioning") != nullptr) {
            res = "BSD-4-Clause (by text)";
        } else if (strstr(lower, "endorse or promote products") != nullptr) {
            res = "BSD-3-Clause (by text)";
        } else {
            res = "BSD-2-Clause (by text)";
        }
    } else if (strstr(lower, "permission to use, copy, modify") != nullptr ||
               strstr(lower, "permission is hereby granted") != nullptr) {
        res = "Permissive (by text)";
    } else if (strstr(lower, "public domain") != nullptr) {
        res = "Public-Domain";
    } else if (strstr(lower, "license") != nullptr || strstr(lower, "licence") != nullptr) {
        res = nullptr;
    } else {
        res = "FreeBSD-COPYRIGHT";
    }
    free(lower);
    return res;
}

typedef struct {
    char name[96];
    uint64_t value;
} kv_u64_t;

typedef struct {
    kv_u64_t *items;
    size_t len;
    size_t cap;
} kv_vec_t;

static void kv_push(kv_vec_t *v, const char *name, uint64_t val) {
    if (v->len == v->cap) {
        size_t next = v->cap == 0 ? 64 : v->cap * 2;
        kv_u64_t *p = realloc(v->items, next * sizeof(*p));
        if (p == nullptr) {
            exit(1);
        }
        v->items = p;
        v->cap = next;
    }
    snprintf(v->items[v->len].name, sizeof(v->items[v->len].name), "%s", name);
    v->items[v->len].value = val;
    v->len++;
}

static bool eval_c_exprs(const char *clang_flags, const char *work_dir, const char *include_file,
                         const strvec_t *names, const strvec_t *exprs, kv_vec_t *out) {
    if (names->len == 0) {
        return true;
    }
    strbuf_t src = {};
    sb_append(&src, "#include \"");
    sb_append(&src, include_file);
    sb_append(&src, "\"\n");
    for (size_t i = 0; i < names->len; i++) {
        char line[1024];
        snprintf(line, sizeof(line),
                 "void mb_ev_%zu(void) { __asm__ volatile(\"#MB_EV %s %%c0\" :: \"i\"((unsigned long)(%s))); }\n",
                 i, names->items[i], exprs->items[i]);
        sb_append(&src, line);
    }
    char cpath[PATH_MAX];
    snprintf(cpath, sizeof(cpath), "%s/eval.c", work_dir);
    bool ok = write_file_all(cpath, src.data, src.len);
    sb_free(&src);
    if (!ok) {
        return false;
    }

    char cmd[PATH_MAX * 2 + 1024];
    snprintf(cmd, sizeof(cmd), "clang %s -Wno-everything -x c -S -o - '%s'", clang_flags, cpath);
    char *asm_out = nullptr;
    if (!capture_sh(cmd, &asm_out, nullptr)) {
        fprintf(stderr, "error: clang failed evaluating expressions in %s\n", cpath);
        return false;
    }

    char *p = asm_out;
    while (*p != '\0') {
        char *nl = strchr(p, '\n');
        if (nl != nullptr) {
            *nl = '\0';
        }
        char *tag = strstr(p, "MB_EV ");
        if (tag != nullptr) {
            tag += strlen("MB_EV ");
            char *sp = strchr(tag, ' ');
            if (sp != nullptr) {
                *sp = '\0';
                const char *val_s = sp + 1;
                uint64_t val = 0;
                if (val_s[0] == '-') {
                    val = (uint64_t)strtoll(val_s, nullptr, 10);
                } else {
                    val = strtoull(val_s, nullptr, 10);
                }
                kv_push(out, tag, val);
            }
        }
        if (nl == nullptr) {
            break;
        }
        p = nl + 1;
    }
    free(asm_out);
    return out->len == names->len;
}

typedef struct {
    char type_name[128];
    strvec_t fields;
} rec_info_t;

typedef struct {
    rec_info_t *items;
    size_t len;
    size_t cap;
} rec_vec_t;

static void rec_vec_free(rec_vec_t *rv) {
    for (size_t i = 0; i < rv->len; i++) {
        sv_free(&rv->items[i].fields);
    }
    free(rv->items);
    *rv = (rec_vec_t){};
}

static bool is_valid_ident(const char *s) {
    if (s[0] == '\0' || (!isalpha((unsigned char)s[0]) && s[0] != '_')) {
        return false;
    }
    for (size_t i = 1; s[i] != '\0'; i++) {
        if (!isalnum((unsigned char)s[i]) && s[i] != '_') {
            return false;
        }
    }
    return true;
}

static void parse_record_layouts(const char *dump, const char *preproc, rec_vec_t *out) {
    /*
     * Parse Clang's -fdump-record-layouts-complete strictly to collect struct/union
     * names and non-bitfield field names; actual sizes/alignments/offsets are computed
     * via eval_c_exprs (avoiding Clang's __packed layout-dump quirk).
     */
    char *copy = strdup(dump);
    char *p = copy;
    rec_info_t *cur = nullptr;

    while (*p != '\0') {
        char *nl = strchr(p, '\n');
        if (nl != nullptr) {
            *nl = '\0';
        }
        if (starts_with(p, "         0 | struct ") || starts_with(p, "         0 | union ")) {
            const char *tname = p + 13; /* "struct foo" or "union bar" */
            if (strstr(tname, "anonymous") == nullptr && strstr(tname, "unnamed") == nullptr &&
                strstr(tname, "__va_list") == nullptr && strchr(tname, '(') == nullptr) {
                /* Verify tag appears in preprocessed headers (skip compiler builtins). */
                const char *bare = strchr(tname, ' ');
                if (bare != nullptr) {
                    bare++;
                }
                if (bare != nullptr && is_valid_ident(bare) && strstr(preproc, bare) != nullptr) {
                    /* Deduplicate type names. */
                    bool dup = false;
                    for (size_t i = 0; i < out->len; i++) {
                        if (strcmp(out->items[i].type_name, tname) == 0) {
                            dup = true;
                            break;
                        }
                    }
                    if (!dup) {
                        if (out->len == out->cap) {
                            size_t next = out->cap == 0 ? 64 : out->cap * 2;
                            rec_info_t *arr = realloc(out->items, next * sizeof(*arr));
                            if (arr == nullptr) {
                                exit(1);
                            }
                            out->items = arr;
                            out->cap = next;
                        }
                        cur = &out->items[out->len++];
                        *cur = (rec_info_t){};
                        /* Check if "struct X" / "union X" or typedef-only "X". */
                        if (strstr(preproc, tname) != nullptr) {
                            snprintf(cur->type_name, sizeof(cur->type_name), "%s", tname);
                        } else {
                            snprintf(cur->type_name, sizeof(cur->type_name), "%s", bare);
                        }
                    } else {
                        cur = nullptr;
                    }
                } else {
                    cur = nullptr;
                }
            } else {
                cur = nullptr;
            }
        } else if (cur != nullptr && strstr(p, "sizeof=") != nullptr) {
            cur = nullptr;
        } else if (cur != nullptr && strchr(p, '|') != nullptr) {
            /* Direct field line: "<offset> |   <type> <fieldname>" (skip bitfields ':' before '|' and nested fields). */
            const char *bar = strchr(p, '|');
            bool has_colon_before_bar = false;
            for (const char *c = p; c < bar; c++) {
                if (*c == ':') {
                    has_colon_before_bar = true;
                    break;
                }
            }
            if (bar != nullptr && !has_colon_before_bar && bar[1] == ' ' && bar[2] == ' ' &&
                bar[3] == ' ' && bar[4] != ' ' && strstr(bar, "(anonymous") == nullptr &&
                strstr(bar, "(unnamed") == nullptr) {
                /* Clang prints "<type> <fieldname>", with array sizes inside <type> (e.g. "char[128] name"). */
                char fbuf[256];
                snprintf(fbuf, sizeof(fbuf), "%s", bar + 4);
                size_t fl = strlen(fbuf);
                while (fl > 0 && isspace((unsigned char)fbuf[fl - 1])) {
                    fbuf[--fl] = '\0';
                }
                const char *sp = strrchr(fbuf, ' ');
                const char *last = (sp != nullptr) ? sp + 1 : fbuf;
                if (sp != nullptr && is_valid_ident(last) && strcmp(last, "int") != 0 &&
                    strcmp(last, "char") != 0 && strcmp(last, "long") != 0 &&
                    strcmp(last, "short") != 0 && strcmp(last, "void") != 0 &&
                    strcmp(last, "struct") != 0 && strcmp(last, "union") != 0) {
                    sv_push_unique(&cur->fields, last);
                }
            }
        }
        if (nl == nullptr) {
            break;
        }
        p = nl + 1;
    }
    free(copy);
}

typedef struct {
    int number;
    char audit[64];
    char name[96];
    char symbol[128];
    int compat_ver;
    bool cap_enabled;
    bool no_std;
} syscall_ent_t;

static bool parse_and_generate_syscalls(const char *freebsd_src, strbuf_t *out_h, strbuf_t *out_c) {
    char master_path[PATH_MAX];
    char hdr_path[PATH_MAX];
    snprintf(master_path, sizeof(master_path), "%s/sys/kern/syscalls.master", freebsd_src);
    snprintf(hdr_path, sizeof(hdr_path), "%s/sys/sys/syscall.h", freebsd_src);

    char *master = nullptr;
    char *syshdr = nullptr;
    if (!read_file_all(master_path, &master, nullptr) ||
        !read_file_all(hdr_path, &syshdr, nullptr)) {
        fprintf(stderr, "error: cannot read syscalls.master or sys/syscall.h\n");
        free(master);
        free(syshdr);
        return false;
    }

    size_t cap = 1024;
    size_t len = 0;
    syscall_ent_t *ents = calloc(cap, sizeof(*ents));
    if (ents == nullptr) {
        exit(1);
    }

    int max_num = 0;
    bool in_entry = false;
    int cur_num = 0;
    char cur_audit[64] = "";
    char cur_flags[256] = "";
    char cur_body[2048] = "";

    char *p = master;
    while (*p != '\0') {
        char *nl = strchr(p, '\n');
        if (nl != nullptr) {
            *nl = '\0';
        }
        if (in_entry) {
            const char *trim = p;
            while (*trim == ' ' || *trim == '\t') {
                trim++;
            }
            if (trim[0] == '}') {
                in_entry = false;
                if (strstr(cur_flags, "SYSMUX") == nullptr) {
                    /* Extract function name before '(' in cur_body. */
                    char *lp = strchr(cur_body, '(');
                    if (lp != nullptr) {
                        *lp = '\0';
                        char *end = lp;
                        while (end > cur_body &&
                               (isspace((unsigned char)end[-1]) || end[-1] == '*')) {
                            end--;
                        }
                        char *start = end;
                        while (start > cur_body &&
                               (isalnum((unsigned char)start[-1]) || start[-1] == '_')) {
                            start--;
                        }
                        if (end > start) {
                            if (len == cap) {
                                cap *= 2;
                                ents = realloc(ents, cap * sizeof(*ents));
                                if (ents == nullptr) {
                                    exit(1);
                                }
                            }
                            syscall_ent_t *e = &ents[len++];
                            *e = (syscall_ent_t){ .number = cur_num };
                            snprintf(e->audit, sizeof(e->audit), "%s", cur_audit);
                            size_t nlen = (size_t)(end - start);
                            if (nlen >= sizeof(e->name)) {
                                nlen = sizeof(e->name) - 1;
                            }
                            memcpy(e->name, start, nlen);
                            e->name[nlen] = '\0';
                            e->cap_enabled = strstr(cur_flags, "CAPENABLED") != nullptr;
                            e->no_std = strstr(cur_flags, "NOSTD") != nullptr;

                            const char *cf = strstr(cur_flags, "COMPAT");
                            if (cf != nullptr) {
                                if (isdigit((unsigned char)cf[6])) {
                                    e->compat_ver = atoi(cf + 6);
                                } else {
                                    e->compat_ver = 1; /* pre-FreeBSD / old COMPAT */
                                }
                            }
                            if (e->compat_ver > 0) {
                                if (e->compat_ver == 1 && !isdigit((unsigned char)cf[6])) {
                                    snprintf(e->symbol, sizeof(e->symbol), "o%s", e->name);
                                } else {
                                    snprintf(e->symbol, sizeof(e->symbol), "freebsd%d_%s",
                                             e->compat_ver, e->name);
                                }
                            } else {
                                snprintf(e->symbol, sizeof(e->symbol), "%s", e->name);
                            }
                            if (e->number > max_num) {
                                max_num = e->number;
                            }
                        }
                    }
                }
            } else {
                size_t cur_l = strlen(cur_body);
                snprintf(cur_body + cur_l, sizeof(cur_body) - cur_l, " %s", p);
            }
        } else if (isdigit((unsigned char)p[0])) {
            char line_copy[1024];
            snprintf(line_copy, sizeof(line_copy), "%s", p);
            char *t0 = strtok(line_copy, " \t\r");
            char *t1 = strtok(nullptr, " \t\r");
            char *t2 = strtok(nullptr, " \t\r");
            char *last = t2;
            char *next = nullptr;
            while ((next = strtok(nullptr, " \t\r")) != nullptr) {
                last = next;
            }
            if (t0 != nullptr && t1 != nullptr && t2 != nullptr && last != nullptr &&
                strcmp(last, "{") == 0) {
                in_entry = true;
                cur_num = atoi(t0);
                snprintf(cur_audit, sizeof(cur_audit), "%s", t1);
                snprintf(cur_flags, sizeof(cur_flags), "%s", t2);
                cur_body[0] = '\0';
            }
        }
        if (nl == nullptr) {
            break;
        }
        p = nl + 1;
    }

    /* Cross-check every SYS_<sym> in sys/syscall.h against parsed syscalls.master. */
    int mismatches = 0;
    char *hp = syshdr;
    while (*hp != '\0') {
        char *nl = strchr(hp, '\n');
        if (nl != nullptr) {
            *nl = '\0';
        }
        if (starts_with(hp, "#define\tSYS_") || starts_with(hp, "#define SYS_")) {
            char lbuf[256];
            snprintf(lbuf, sizeof(lbuf), "%s", hp);
            char *w0 = strtok(lbuf, " \t\r");
            char *w1 = strtok(nullptr, " \t\r");
            char *w2 = strtok(nullptr, " \t\r");
            (void)w0;
            if (w1 != nullptr && w2 != nullptr && starts_with(w1, "SYS_") &&
                isdigit((unsigned char)w2[0]) && strcmp(w1, "SYS_MAXSYSCALL") != 0 &&
                strcmp(w1, "SYS_syscall") != 0 && strcmp(w1, "SYS___syscall") != 0) {
                const char *sym = w1 + 4;
                int num = atoi(w2);
                bool matched = false;
                for (size_t i = 0; i < len; i++) {
                    if (strcmp(ents[i].symbol, sym) == 0 && ents[i].number == num) {
                        matched = true;
                        break;
                    }
                }
                if (!matched) {
                    fprintf(stderr, "error: sys/syscall.h SYS_%s=%d missing from syscalls.master\n",
                            sym, num);
                    mismatches++;
                }
            }
        }
        if (nl == nullptr) {
            break;
        }
        hp = nl + 1;
    }
    if (mismatches > 0) {
        free(ents);
        free(master);
        free(syshdr);
        return false;
    }

    sb_append(out_h,
              "/* SPDX-License-Identifier: BSD-2-Clause */\n"
              "/* Generated by `./mb abi` from FreeBSD sys/kern/syscalls.master. Do not edit. */\n"
              "#ifndef MB_ABI_GENERATED_SYSCALLS_H\n"
              "#define MB_ABI_GENERATED_SYSCALLS_H\n\n"
              "#include <mb/types.h>\n\n"
              "typedef struct {\n"
              "    uint16_t number;\n"
              "    uint8_t compat_release; /* 0 = current, >=14 = supported compat (D4) */\n"
              "    bool cap_enabled;\n"
              "    bool omitted_by_d4;\n"
              "    const char *MB_NONNULL symbol;\n"
              "    const char *MB_NONNULL audit_event;\n"
              "} mb_syscall_desc_t;\n\n");
    char buf[256];
    snprintf(buf, sizeof(buf), "constexpr size_t MB_SYSCALL_MAX = %dU;\n", max_num + 1);
    sb_append(out_h, buf);
    snprintf(buf, sizeof(buf), "constexpr size_t MB_SYSCALL_COUNT = %zuU;\n\n", len);
    sb_append(out_h, buf);
    sb_append(out_h,
              "extern const mb_syscall_desc_t mb_syscall_table[];\n"
              "const mb_syscall_desc_t *MB_NULLABLE mb_syscall_lookup(uint16_t number);\n\n"
              "#endif /* MB_ABI_GENERATED_SYSCALLS_H */\n");

    sb_append(out_c,
              "/* SPDX-License-Identifier: BSD-2-Clause */\n"
              "/* Generated by `./mb abi` from FreeBSD sys/kern/syscalls.master. Do not edit. */\n"
              "#include \"syscalls.h\"\n\n"
              "const mb_syscall_desc_t mb_syscall_table[] = {\n");
    for (size_t i = 0; i < len; i++) {
        bool omitted = (ents[i].compat_ver > 0 && ents[i].compat_ver < k_oldest_compat);
        snprintf(buf, sizeof(buf),
                 "    { .number = %dU, .compat_release = %dU, .cap_enabled = %s, "
                 ".omitted_by_d4 = %s, .symbol = \"%s\", .audit_event = \"%s\" },\n",
                 ents[i].number, ents[i].compat_ver, ents[i].cap_enabled ? "true" : "false",
                 omitted ? "true" : "false", ents[i].symbol, ents[i].audit);
        sb_append(out_c, buf);
    }
    sb_append(out_c,
              "};\n\n"
              "static_assert(MB_ARRAY_LEN(mb_syscall_table) == MB_SYSCALL_COUNT);\n\n"
              "const mb_syscall_desc_t *MB_NULLABLE mb_syscall_lookup(uint16_t number) {\n"
              "    size_t lo = 0;\n"
              "    size_t hi = MB_SYSCALL_COUNT;\n"
              "    while (lo < hi) {\n"
              "        size_t mid = lo + (hi - lo) / 2U;\n"
              "        if (mb_syscall_table[mid].number == number) {\n"
              "            return &mb_syscall_table[mid];\n"
              "        }\n"
              "        if (mb_syscall_table[mid].number < number) {\n"
              "            lo = mid + 1U;\n"
              "        } else {\n"
              "            hi = mid;\n"
              "        }\n"
              "    }\n"
              "    return nullptr;\n"
              "}\n");

    free(ents);
    free(master);
    free(syshdr);
    return true;
}

typedef struct {
    char path[PATH_MAX];
    char *data;
    size_t len;
} gen_file_t;

typedef struct {
    gen_file_t *items;
    size_t len;
    size_t cap;
} gen_map_t;

static void gm_put(gen_map_t *m, const char *path, const void *data, size_t len) {
    for (size_t i = 0; i < m->len; i++) {
        if (strcmp(m->items[i].path, path) == 0) {
            free(m->items[i].data);
            m->items[i].data = malloc(len + 1);
            memcpy(m->items[i].data, data, len);
            m->items[i].data[len] = '\0';
            m->items[i].len = len;
            return;
        }
    }
    if (m->len == m->cap) {
        size_t next = m->cap == 0 ? 64 : m->cap * 2;
        m->items = realloc(m->items, next * sizeof(*m->items));
        if (m->items == nullptr) {
            exit(1);
        }
        m->cap = next;
    }
    gen_file_t *f = &m->items[m->len++];
    snprintf(f->path, sizeof(f->path), "%s", path);
    f->data = malloc(len + 1);
    memcpy(f->data, data, len);
    f->data[len] = '\0';
    f->len = len;
}

static void gm_free(gen_map_t *m) {
    for (size_t i = 0; i < m->len; i++) {
        free(m->items[i].data);
    }
    free(m->items);
    *m = (gen_map_t){};
}

static bool write_parent_and_file(const char *path, const void *data, size_t len) {
    char dir[PATH_MAX];
    snprintf(dir, sizeof(dir), "%s", path);
    char *slash = strrchr(dir, '/');
    if (slash != nullptr) {
        *slash = '\0';
        if (!mkdir_p(dir)) {
            return false;
        }
    }
    return write_file_all(path, data, len);
}

static void collect_existing_files(const char *root, strvec_t *out) {
    DIR *d = opendir(root);
    if (d == nullptr) {
        return;
    }
    struct dirent *ent = nullptr;
    while ((ent = readdir(d)) != nullptr) {
        if (strcmp(ent->d_name, ".") == 0 || strcmp(ent->d_name, "..") == 0) {
            continue;
        }
        char p[PATH_MAX];
        snprintf(p, sizeof(p), "%s/%s", root, ent->d_name);
        struct stat st;
        if (lstat(p, &st) != 0) {
            continue;
        }
        if (S_ISDIR(st.st_mode)) {
            collect_existing_files(p, out);
        } else if (S_ISREG(st.st_mode)) {
            sv_push(out, p);
        }
    }
    closedir(d);
}

int cmd_abi(int argc, char **argv) {
    bool check_only = false;
    if (argc == 1 && strcmp(argv[0], "--check") == 0) {
        check_only = true;
    } else if (argc != 0) {
        fprintf(stderr, "usage: ./mb abi [--check]\n");
        return 1;
    }

    char rev[64];
    if (!freebsd_check_source(rev, sizeof(rev))) {
        return 1;
    }
    char src_real[PATH_MAX];
    if (realpath("../freebsd-src", src_real) == nullptr) {
        fprintf(stderr, "error: cannot resolve ../freebsd-src\n");
        return 1;
    }
    char res_inc[PATH_MAX];
    if (!get_clang_resource_include(res_inc, sizeof(res_inc))) {
        return 1;
    }

    abi_spec_t spec = {};
    if (!parse_headers_txt("contract/abi/headers.txt", &spec)) {
        return 1;
    }

    gen_map_t out_files = {};
    strvec_t imported_headers = {};
    sv_push(&imported_headers, "COPYRIGHT");

    kv_vec_t errno_ref = {};
    bool have_errno = false;
    uint32_t found_ioctls[2048];
    size_t n_found_ioctls = 0;

    static const char *const k_machines[3] = { "amd64", "arm64", "riscv" };
    static const char *const k_isa_guards[3] = { "defined(__x86_64__)", "defined(__aarch64__)",
                                                 "defined(__riscv)" };

    for (size_t mi = 0; mi < spec.n_mods; mi++) {
        const abi_mod_t *mod = &spec.mods[mi];
        strbuf_t umb = {};
        build_umbrella(mod, &umb);
        char umb_rel[PATH_MAX];
        snprintf(umb_rel, sizeof(umb_rel), "contract/abi/include/%s/abi.h", mod->name);
        gm_put(&out_files, umb_rel, umb.data, umb.len);

        strbuf_t layout_c = {};
        sb_append(&layout_c,
                  "/* SPDX-License-Identifier: BSD-2-Clause */\n"
                  "/* Generated by `./mb abi`: FreeBSD ABI layout assertions. Do not edit. */\n"
                  "#include <stddef.h>\n"
                  "#include <");
        sb_append(&layout_c, mod->name);
        sb_append(&layout_c, "/abi.h>\n\n");

        for (int isa = 0; isa < 3; isa++) {
            char work[PATH_MAX];
            snprintf(work, sizeof(work), "build/%s/abi-work/%s", k_all_isas[isa], mod->name);
            char rm_cmd[PATH_MAX + 32];
            snprintf(rm_cmd, sizeof(rm_cmd), "rm -rf '%s'", work);
            run_sh(rm_cmd);
            if (!mkdir_p(work)) {
                return 1;
            }
            char ln_cmd[PATH_MAX * 3];
            snprintf(ln_cmd, sizeof(ln_cmd),
                     "ln -s '%s/sys/%s/include' '%s/machine' && ln -s '%s/sys/x86/include' '%s/x86'",
                     src_real, k_machines[isa], work, src_real, work);
            if (run_sh(ln_cmd) != 0) {
                return 1;
            }
            char umb_work[PATH_MAX];
            snprintf(umb_work, sizeof(umb_work), "%s/abi.h", work);
            if (!write_file_all(umb_work, umb.data, umb.len)) {
                return 1;
            }

            const char *rv_flags = (isa == 2) ? "-march=rv64gc -mabi=lp64d" : "";
            char fb_flags[PATH_MAX * 3];
            snprintf(fb_flags, sizeof(fb_flags),
                     "-target %s %s -std=c23 -nostdlibinc -isystem '%s' -I '%s' -I '%s/sys' -I '%s/include'",
                     k_freebsd_triples[isa], rv_flags, res_inc, work, src_real, src_real);

            /* 1. Macro collision check */
            char chk_cmd[PATH_MAX * 4];
            snprintf(chk_cmd, sizeof(chk_cmd),
                     "clang %s -Werror=macro-redefined -Wno-everything -x c -fsyntax-only '%s'",
                     fb_flags, umb_work);
            if (run_sh(chk_cmd) != 0) {
                fprintf(stderr, "error: macro collision or syntax error in %s (%s)\n", mod->name,
                        k_all_isas[isa]);
                return 1;
            }

            /* 2. Header closure via -M */
            char dep_cmd[PATH_MAX * 4];
            snprintf(dep_cmd, sizeof(dep_cmd), "clang %s -Wno-everything -x c -M '%s'", fb_flags,
                     umb_work);
            char *deps = nullptr;
            if (!capture_sh(dep_cmd, &deps, nullptr)) {
                return 1;
            }
            char *dp = deps;
            char *colon = strchr(dp, ':');
            if (colon != nullptr) {
                dp = colon + 1;
            }
            for (char *tok = strtok(dp, " \t\r\n\\"); tok != nullptr;
                 tok = strtok(nullptr, " \t\r\n\\")) {
                if (strcmp(tok, umb_work) == 0) {
                    continue;
                }
                char resolved[PATH_MAX];
                if (realpath(tok, resolved) == nullptr) {
                    continue;
                }
                if (strstr(resolved, "/lib/clang/") != nullptr) {
                    continue;
                }
                size_t srclen = strlen(src_real);
                if (strncmp(resolved, src_real, srclen) != 0 || resolved[srclen] != '/') {
                    fprintf(stderr, "error: %s (%s) included non-FreeBSD header: %s\n", mod->name,
                            k_all_isas[isa], resolved);
                    free(deps);
                    return 1;
                }
                sv_push_unique(&imported_headers, resolved + srclen + 1);
            }
            free(deps);

            /* 3. Preprocess with -dD for errno and ioctl macros */
            char pp_cmd[PATH_MAX * 4];
            snprintf(pp_cmd, sizeof(pp_cmd), "clang %s -Wno-everything -x c -E -dD '%s'", fb_flags,
                     umb_work);
            char *preproc = nullptr;
            if (!capture_sh(pp_cmd, &preproc, nullptr)) {
                return 1;
            }

            strvec_t ev_names = {};
            strvec_t ev_exprs = {};
            strvec_t errno_names = {};
            strvec_t ioctl_names = {};

            char *pp_copy = strdup(preproc);
            char cur_file[PATH_MAX] = "";
            char *pl = pp_copy;
            while (*pl != '\0') {
                char *nl = strchr(pl, '\n');
                if (nl != nullptr) {
                    *nl = '\0';
                }
                if (pl[0] == '#' && pl[1] == ' ' && isdigit((unsigned char)pl[2])) {
                    char *q1 = strchr(pl, '"');
                    char *q2 = q1 != nullptr ? strchr(q1 + 1, '"') : nullptr;
                    if (q1 != nullptr && q2 != nullptr) {
                        size_t fl = (size_t)(q2 - (q1 + 1));
                        if (fl >= sizeof(cur_file)) {
                            fl = sizeof(cur_file) - 1;
                        }
                        memcpy(cur_file, q1 + 1, fl);
                        cur_file[fl] = '\0';
                    }
                } else if (starts_with(pl, "#define ")) {
                    const char *mstart = pl + 8;
                    const char *mend = mstart;
                    while (isalnum((unsigned char)*mend) || *mend == '_') {
                        mend++;
                    }
                    if (*mend != '(' && mend > mstart) { /* object-like macro only */
                        char mname[128];
                        size_t ml = (size_t)(mend - mstart);
                        if (ml < sizeof(mname)) {
                            memcpy(mname, mstart, ml);
                            mname[ml] = '\0';
                            const char *body = mend;
                            while (*body == ' ' || *body == '\t') {
                                body++;
                            }
                            if (mod->errno_header[0] != '\0' && ends_with(cur_file, mod->errno_header) &&
                                mname[0] == 'E' && isupper((unsigned char)mname[1]) &&
                                strcmp(mname, "ELAST") != 0 && body[0] != '\0') {
                                if (!sv_contains(&errno_names, mname)) {
                                    sv_push(&errno_names, mname);
                                    sv_push(&ev_names, mname);
                                    sv_push(&ev_exprs, mname);
                                }
                            } else if (strstr(body, "_IO(") != nullptr ||
                                       strstr(body, "_IOR(") != nullptr ||
                                       strstr(body, "_IOW(") != nullptr ||
                                       strstr(body, "_IOWR(") != nullptr ||
                                       strstr(body, "_IOWN(") != nullptr ||
                                       strstr(body, "_IOWRN(") != nullptr) {
                                /* Skip macros referencing kernel-only or undefined types. */
                                if (!sv_contains(&ioctl_names, mname) &&
                                    strstr(mname, "COMPAT") == nullptr) {
                                    sv_push(&ioctl_names, mname);
                                }
                            }
                        }
                    }
                }
                if (nl == nullptr) {
                    break;
                }
                pl = nl + 1;
            }
            free(pp_copy);

            /* Evaluate errno macros */
            if (errno_names.len > 0) {
                kv_vec_t e_vals = {};
                if (!eval_c_exprs(fb_flags, work, "abi.h", &ev_names, &ev_exprs, &e_vals)) {
                    fprintf(stderr, "error: failed evaluating errno macros (%s)\n", k_all_isas[isa]);
                    return 1;
                }
                if (!have_errno) {
                    for (size_t i = 0; i < e_vals.len; i++) {
                        if ((int64_t)e_vals.items[i].value > 0) {
                            kv_push(&errno_ref, e_vals.items[i].name, e_vals.items[i].value);
                        }
                    }
                    have_errno = true;
                } else {
                    size_t idx = 0;
                    for (size_t i = 0; i < e_vals.len; i++) {
                        if ((int64_t)e_vals.items[i].value > 0) {
                            if (idx >= errno_ref.len ||
                                strcmp(errno_ref.items[idx].name, e_vals.items[i].name) != 0 ||
                                errno_ref.items[idx].value != e_vals.items[i].value) {
                                fprintf(stderr, "error: errno mismatch on %s for %s\n",
                                        k_all_isas[isa], e_vals.items[i].name);
                                return 1;
                            }
                            idx++;
                        }
                    }
                }
                free(e_vals.items);
            }
            sv_free(&ev_names);
            sv_free(&ev_exprs);
            sv_free(&errno_names);

            /* Evaluate ioctl macros (filter out any whose struct type isn't in this umbrella). */
            if (ioctl_names.len > 0) {
                strvec_t good_io = {};
                /* Try evaluating in one batch; if a macro references an unincluded struct, skip it individually. */
                kv_vec_t io_vals = {};
                if (eval_c_exprs(fb_flags, work, "abi.h", &ioctl_names, &ioctl_names, &io_vals)) {
                    for (size_t i = 0; i < io_vals.len; i++) {
                        uint32_t v = (uint32_t)io_vals.items[i].value;
                        bool seen = false;
                        for (size_t k = 0; k < n_found_ioctls; k++) {
                            if (found_ioctls[k] == v) {
                                seen = true;
                                break;
                            }
                        }
                        if (!seen && n_found_ioctls < 2048) {
                            found_ioctls[n_found_ioctls++] = v;
                        }
                    }
                    free(io_vals.items);
                } else {
                    free(io_vals.items);
                    /* Fallback: probe ioctls individually to filter unincluded struct args cleanly. */
                    for (size_t i = 0; i < ioctl_names.len; i++) {
                        strvec_t one = {};
                        sv_push(&one, ioctl_names.items[i]);
                        kv_vec_t ov = {};
                        if (eval_c_exprs(fb_flags, work, "abi.h", &one, &one, &ov) && ov.len == 1) {
                            uint32_t v = (uint32_t)ov.items[0].value;
                            bool seen = false;
                            for (size_t k = 0; k < n_found_ioctls; k++) {
                                if (found_ioctls[k] == v) {
                                    seen = true;
                                    break;
                                }
                            }
                            if (!seen && n_found_ioctls < 2048) {
                                found_ioctls[n_found_ioctls++] = v;
                            }
                        }
                        free(ov.items);
                        sv_free(&one);
                    }
                }
                sv_free(&good_io);
            }
            sv_free(&ioctl_names);

            /* 4. Dump record names & evaluate exact FreeBSD sizeof/alignof/offsetof */
            char rl_cmd[PATH_MAX * 4];
            snprintf(rl_cmd, sizeof(rl_cmd),
                     "clang %s -Wno-everything -x c -fsyntax-only -Xclang -fdump-record-layouts-complete '%s'",
                     fb_flags, umb_work);
            char *rdump = nullptr;
            if (!capture_sh(rl_cmd, &rdump, nullptr)) {
                free(preproc);
                return 1;
            }
            rec_vec_t recs = {};
            parse_record_layouts(rdump, preproc, &recs);
            free(rdump);
            free(preproc);

            strvec_t q_names = {};
            strvec_t q_exprs = {};
            for (size_t r = 0; r < recs.len; r++) {
                char qn[64];
                char qe[256];
                snprintf(qn, sizeof(qn), "sz_%zu", r);
                snprintf(qe, sizeof(qe), "sizeof(%s)", recs.items[r].type_name);
                sv_push(&q_names, qn);
                sv_push(&q_exprs, qe);

                snprintf(qn, sizeof(qn), "al_%zu", r);
                snprintf(qe, sizeof(qe), "_Alignof(%s)", recs.items[r].type_name);
                sv_push(&q_names, qn);
                sv_push(&q_exprs, qe);

                for (size_t f = 0; f < recs.items[r].fields.len; f++) {
                    snprintf(qn, sizeof(qn), "of_%zu_%zu", r, f);
                    snprintf(qe, sizeof(qe), "__builtin_offsetof(%s, %s)",
                             recs.items[r].type_name, recs.items[r].fields.items[f]);
                    sv_push(&q_names, qn);
                    sv_push(&q_exprs, qe);
                }
            }

            kv_vec_t ans = {};
            if (!eval_c_exprs(fb_flags, work, "abi.h", &q_names, &q_exprs, &ans)) {
                fprintf(stderr, "error: failed evaluating layout sizes/offsets for %s (%s)\n",
                        mod->name, k_all_isas[isa]);
                return 1;
            }

            char hdr_guard[128];
            snprintf(hdr_guard, sizeof(hdr_guard), "%s %s\n", isa == 0 ? "#if" : "#elif",
                     k_isa_guards[isa]);
            sb_append(&layout_c, hdr_guard);

            size_t ai = 0;
            for (size_t r = 0; r < recs.len; r++) {
                uint64_t sz = ans.items[ai++].value;
                uint64_t al = ans.items[ai++].value;
                char assert_line[512];
                snprintf(assert_line, sizeof(assert_line),
                         "static_assert(sizeof(%s) == %lluU);\n"
                         "static_assert(alignof(%s) == %lluU);\n",
                         recs.items[r].type_name, (unsigned long long)sz, recs.items[r].type_name,
                         (unsigned long long)al);
                sb_append(&layout_c, assert_line);
                for (size_t f = 0; f < recs.items[r].fields.len; f++) {
                    uint64_t off = ans.items[ai++].value;
                    snprintf(assert_line, sizeof(assert_line),
                             "static_assert(offsetof(%s, %s) == %lluU);\n",
                             recs.items[r].type_name, recs.items[r].fields.items[f],
                             (unsigned long long)off);
                    sb_append(&layout_c, assert_line);
                }
            }

            free(ans.items);
            sv_free(&q_names);
            sv_free(&q_exprs);
            rec_vec_free(&recs);
        }

        sb_append(&layout_c, "#endif\n");
        char lay_rel[PATH_MAX];
        snprintf(lay_rel, sizeof(lay_rel), "contract/abi/generated/layout-%s.c", mod->name);
        gm_put(&out_files, lay_rel, layout_c.data, layout_c.len);
        sb_free(&layout_c);
        sb_free(&umb);
    }

    /* Check measured ioctl coverage against docs/contract/<isa>/ioctl*.txt */
    for (int isa = 0; isa < 3; isa++) {
        static const char *const k_iofiles[2] = { "ioctl.txt", "ioctl-failed.txt" };
        for (int fi = 0; fi < 2; fi++) {
            char p[PATH_MAX];
            snprintf(p, sizeof(p), "docs/contract/%s/%s", k_all_isas[isa], k_iofiles[fi]);
            char *txt = nullptr;
            if (!read_file_all(p, &txt, nullptr)) {
                continue;
            }
            char *l = txt;
            while (*l != '\0') {
                char *nl = strchr(l, '\n');
                if (nl != nullptr) {
                    *nl = '\0';
                }
                if (starts_with(l, "0x")) {
                    uint32_t v = (uint32_t)strtoul(l, nullptr, 16);
                    bool known = false;
                    for (size_t k = 0; k < n_found_ioctls; k++) {
                        if (found_ioctls[k] == v) {
                            known = true;
                            break;
                        }
                    }
                    for (size_t k = 0; k < spec.n_unnamed; k++) {
                        if (spec.unnamed[k] == v) {
                            known = true;
                            break;
                        }
                    }
                    if (!known) {
                        fprintf(stderr,
                                "error: measured ioctl 0x%08x (%s) has no definition in curated headers and is not listed `unnamed`\n",
                                v, p);
                        free(txt);
                        return 1;
                    }
                }
                if (nl == nullptr) {
                    break;
                }
                l = nl + 1;
            }
            free(txt);
        }
    }

    /* Emit foundation/generated/mb_errno.h */
    if (!have_errno) {
        fprintf(stderr, "error: no errno header found in contract/abi/headers.txt\n");
        return 1;
    }
    strbuf_t errno_h = {};
    sb_append(&errno_h,
              "/* SPDX-License-Identifier: BSD-2-Clause */\n"
              "/* Generated by `./mb abi` from FreeBSD sys/errno.h. Do not edit. */\n"
              "#ifndef MB_FOUNDATION_GENERATED_ERRNO_H\n"
              "#define MB_FOUNDATION_GENERATED_ERRNO_H\n\n"
              "#include <mb/c23.h>\n\n"
              "typedef struct {\n"
              "    int32_t code;\n"
              "} mb_errno_t;\n\n"
              "constexpr mb_errno_t MB_OK = { .code = 0 };\n");
    for (size_t i = 0; i < errno_ref.len; i++) {
        char line[256];
        snprintf(line, sizeof(line), "constexpr mb_errno_t MB_%s = { .code = %llu };\n",
                 errno_ref.items[i].name, (unsigned long long)errno_ref.items[i].value);
        sb_append(&errno_h, line);
    }
    sb_append(&errno_h,
              "\nstatic inline bool mb_is_ok(mb_errno_t err) { return err.code == 0; }\n"
              "static inline bool mb_is_err(mb_errno_t err) { return err.code != 0; }\n\n"
              "static inline const char *MB_NONNULL mb_errno_name(mb_errno_t err) {\n"
              "    switch (err.code) {\n"
              "    case 0: return \"OK\";\n");
    /* Emit unique case labels (skipping aliases like EWOULDBLOCK == EAGAIN). */
    for (size_t i = 0; i < errno_ref.len; i++) {
        bool dup = false;
        for (size_t j = 0; j < i; j++) {
            if (errno_ref.items[j].value == errno_ref.items[i].value) {
                dup = true;
                break;
            }
        }
        if (dup) {
            continue;
        }
        char line[256];
        snprintf(line, sizeof(line), "    case %llu: return \"%s\";\n",
                 (unsigned long long)errno_ref.items[i].value, errno_ref.items[i].name);
        sb_append(&errno_h, line);
    }
    sb_append(&errno_h,
              "    default: return \"EUNKNOWN\";\n"
              "    }\n"
              "}\n\n"
              "#endif /* MB_FOUNDATION_GENERATED_ERRNO_H */\n");
    gm_put(&out_files, "foundation/generated/mb_errno.h", errno_h.data, errno_h.len);
    sb_free(&errno_h);
    free(errno_ref.items);

    /* Emit contract/abi/generated/syscalls.{h,c} */
    strbuf_t sc_h = {};
    strbuf_t sc_c = {};
    if (!parse_and_generate_syscalls(src_real, &sc_h, &sc_c)) {
        return 1;
    }
    gm_put(&out_files, "contract/abi/generated/syscalls.h", sc_h.data, sc_h.len);
    gm_put(&out_files, "contract/abi/generated/syscalls.c", sc_c.data, sc_c.len);
    sb_free(&sc_h);
    sb_free(&sc_c);

    /* Copy byte-identical FreeBSD headers & build IMPORTS.tsv */
    sv_sort_unique(&imported_headers);
    strbuf_t imports_tsv = {};
    sb_append(&imports_tsv, "path\tsource_repo\tsource_path\tcommit\tlicence\n");
    char *old_imp = nullptr;
    if (read_file_all("IMPORTS.tsv", &old_imp, nullptr)) {
        char *ip = old_imp;
        while (*ip != '\0') {
            char *nl = strchr(ip, '\n');
            if (nl != nullptr) {
                *nl = '\0';
            }
            if (ip[0] != '\0' && !starts_with(ip, "path\t") &&
                !starts_with(ip, "contract/abi/freebsd/")) {
                sb_append(&imports_tsv, ip);
                sb_append(&imports_tsv, "\n");
            }
            if (nl == nullptr) {
                break;
            }
            ip = nl + 1;
        }
        free(old_imp);
    }

    for (size_t i = 0; i < imported_headers.len; i++) {
        char sp[PATH_MAX];
        char dp[PATH_MAX];
        snprintf(sp, sizeof(sp), "%s/%s", src_real, imported_headers.items[i]);
        snprintf(dp, sizeof(dp), "contract/abi/freebsd/%s", imported_headers.items[i]);
        char *fdata = nullptr;
        size_t flen = 0;
        if (!read_file_all(sp, &fdata, &flen)) {
            fprintf(stderr, "error: cannot read FreeBSD header %s\n", sp);
            return 1;
        }
        char spdx_buf[128];
        const char *lic = detect_licence(fdata, spdx_buf, sizeof(spdx_buf));
        if (lic == nullptr) {
            fprintf(stderr, "error: %s has a forbidden or unrecognised licence\n",
                    imported_headers.items[i]);
            free(fdata);
            return 1;
        }
        gm_put(&out_files, dp, fdata, flen);
        char row[PATH_MAX * 2];
        snprintf(row, sizeof(row), "%s\tfreebsd-src\t%s\t%s\t%s\n", dp, imported_headers.items[i],
                 rev, lic);
        sb_append(&imports_tsv, row);
        free(fdata);
    }
    gm_put(&out_files, "IMPORTS.tsv", imports_tsv.data, imports_tsv.len);
    sb_free(&imports_tsv);
    sv_free(&imported_headers);
    free_spec(&spec);

    /* Gather existing files under generated/imported trees to detect stale files. */
    strvec_t existing = {};
    collect_existing_files("contract/abi/freebsd", &existing);
    collect_existing_files("contract/abi/include", &existing);
    collect_existing_files("contract/abi/generated", &existing);
    collect_existing_files("foundation/generated", &existing);

    if (check_only) {
        int drift = 0;
        for (size_t i = 0; i < out_files.len; i++) {
            char *cur = nullptr;
            size_t clen = 0;
            if (!read_file_all(out_files.items[i].path, &cur, &clen) ||
                clen != out_files.items[i].len ||
                memcmp(cur, out_files.items[i].data, clen) != 0) {
                fprintf(stderr, "abi drift: %s differs from generated output\n",
                        out_files.items[i].path);
                drift++;
            }
            free(cur);
        }
        for (size_t i = 0; i < existing.len; i++) {
            bool wanted = false;
            for (size_t j = 0; j < out_files.len; j++) {
                if (strcmp(existing.items[i], out_files.items[j].path) == 0) {
                    wanted = true;
                    break;
                }
            }
            if (!wanted) {
                fprintf(stderr, "abi drift: stale file %s\n", existing.items[i]);
                drift++;
            }
        }
        sv_free(&existing);
        size_t total = out_files.len;
        gm_free(&out_files);
        if (drift > 0) {
            fprintf(stderr, "abi --check failed (%d file(s) out of date; run ./mb abi)\n", drift);
            return 1;
        }
        printf("abi --check: OK (%zu files match FreeBSD %s)\n", total, rev);
        return 0;
    }

    /* Remove stale files and write updated files. */
    for (size_t i = 0; i < existing.len; i++) {
        bool wanted = false;
        for (size_t j = 0; j < out_files.len; j++) {
            if (strcmp(existing.items[i], out_files.items[j].path) == 0) {
                wanted = true;
                break;
            }
        }
        if (!wanted) {
            unlink(existing.items[i]);
        }
    }
    size_t total_bytes = 0;
    for (size_t i = 0; i < out_files.len; i++) {
        total_bytes += out_files.items[i].len;
        char *cur = nullptr;
        size_t clen = 0;
        bool same = read_file_all(out_files.items[i].path, &cur, &clen) &&
                    clen == out_files.items[i].len &&
                    memcmp(cur, out_files.items[i].data, clen) == 0;
        free(cur);
        if (!same) {
            if (!write_parent_and_file(out_files.items[i].path, out_files.items[i].data,
                                       out_files.items[i].len)) {
                fprintf(stderr, "error: failed writing %s\n", out_files.items[i].path);
                return 1;
            }
        }
    }
    printf("abi: generated %zu files (%zu KiB) from FreeBSD %.12s\n", out_files.len,
           total_bytes / 1024U, rev);
    sv_free(&existing);
    gm_free(&out_files);
    return 0;
}
