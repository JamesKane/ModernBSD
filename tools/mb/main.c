/* SPDX-License-Identifier: BSD-2-Clause */
/* Copyright (c) 2026, James R Kane */
/*
 * ModernBSD front-door CLI (`./mb`), written in standard hosted C23.
 * Commands:
 *   ./mb check                   Verify SPDX headers, layer rules, .S rules, raw-boundary.tsv
 *   ./mb probe                   Run positive & negative C23 compiler probes across all 3 ISAs
 *   ./mb build [isa...]          Run checks and build kernel for amd64, arm64, riscv64
 *   ./mb test                    Run checks, probes, and host C23 unit tests (ASan/UBSan)
 *   ./mb clean                   Remove build/
 *   ./mb help                    Show usage
 */

#define _POSIX_C_SOURCE 200809L

#include <ctype.h>
#include <dirent.h>
#include <errno.h>
#include <limits.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <unistd.h>

static const char *const k_all_isas[] = { "amd64", "arm64", "riscv64" };
static const char *const k_all_triples[] = {
    "x86_64-unknown-none-elf",
    "aarch64-unknown-none-elf",
    "riscv64-unknown-none-elf",
};

typedef struct {
    char path[PATH_MAX];
    int expected;
    int actual;
    bool seen;
} raw_entry_t;

typedef struct {
    raw_entry_t *items;
    size_t len;
    size_t cap;
} raw_table_t;

static int run_argv(char *const argv[], bool quiet) {
    pid_t pid = fork();
    if (pid < 0) {
        perror("fork");
        return 1;
    }
    if (pid == 0) {
        if (quiet) {
            if (freopen("/dev/null", "w", stdout) == nullptr ||
                freopen("/dev/null", "w", stderr) == nullptr) {
                _exit(127);
            }
        }
        execvp(argv[0], argv);
        perror(argv[0]);
        _exit(127);
    }
    int status = 0;
    if (waitpid(pid, &status, 0) < 0) {
        perror("waitpid");
        return 1;
    }
    if (WIFEXITED(status)) {
        return WEXITSTATUS(status);
    }
    return 1;
}

static bool starts_with(const char *s, const char *prefix) {
    return strncmp(s, prefix, strlen(prefix)) == 0;
}

static bool ends_with(const char *s, const char *suffix) {
    size_t slen = strlen(s);
    size_t suflen = strlen(suffix);
    return slen >= suflen && strcmp(s + slen - suflen, suffix) == 0;
}

static void raw_table_push(raw_table_t *t, const char *path, int expected) {
    if (t->len == t->cap) {
        size_t next = t->cap == 0 ? 16 : t->cap * 2;
        raw_entry_t *p = realloc(t->items, next * sizeof(*p));
        if (p == nullptr) {
            fprintf(stderr, "out of memory\n");
            exit(1);
        }
        t->items = p;
        t->cap = next;
    }
    raw_entry_t *e = &t->items[t->len++];
    snprintf(e->path, sizeof(e->path), "%s", path);
    e->expected = expected;
    e->actual = 0;
    e->seen = false;
}

static raw_entry_t *raw_table_find(raw_table_t *t, const char *path) {
    for (size_t i = 0; i < t->len; i++) {
        if (strcmp(t->items[i].path, path) == 0) {
            return &t->items[i];
        }
    }
    return nullptr;
}

static bool load_raw_table(const char *tsv_path, raw_table_t *t) {
    FILE *f = fopen(tsv_path, "r");
    if (f == nullptr) {
        fprintf(stderr, "error: cannot open %s: %s\n", tsv_path, strerror(errno));
        return false;
    }
    char line[PATH_MAX + 64];
    char prev[PATH_MAX] = "";
    int lineno = 0;
    while (fgets(line, sizeof(line), f) != nullptr) {
        lineno++;
        size_t n = strlen(line);
        while (n > 0 && (line[n - 1] == '\n' || line[n - 1] == '\r')) {
            line[--n] = '\0';
        }
        if (n == 0 || line[0] == '#') {
            continue;
        }
        char *tab = strchr(line, '\t');
        if (tab == nullptr) {
            fprintf(stderr, "error: %s:%d: expected tab-separated <path>\\t<count>\n", tsv_path,
                    lineno);
            fclose(f);
            return false;
        }
        *tab = '\0';
        if (prev[0] != '\0' && strcmp(prev, line) >= 0) {
            fprintf(stderr, "error: %s:%d: not strictly sorted (LC_ALL=C): '%s' after '%s'\n",
                    tsv_path, lineno, line, prev);
            fclose(f);
            return false;
        }
        snprintf(prev, sizeof(prev), "%s", line);
        char *end = nullptr;
        long val = strtol(tab + 1, &end, 10);
        if (end == tab + 1 || *end != '\0' || val < 0 || val > 100000) {
            fprintf(stderr, "error: %s:%d: invalid count '%s'\n", tsv_path, lineno, tab + 1);
            fclose(f);
            return false;
        }
        raw_table_push(t, line, (int)val);
    }
    fclose(f);
    return true;
}

static bool has_word(const char *line, const char *word) {
    size_t wlen = strlen(word);
    const char *p = line;
    while ((p = strstr(p, word)) != nullptr) {
        bool left_ok = (p == line) || (!isalnum((unsigned char)p[-1]) && p[-1] != '_');
        bool right_ok = (!isalnum((unsigned char)p[wlen]) && p[wlen] != '_');
        if (left_ok && right_ok) {
            return true;
        }
        p += wlen;
    }
    return false;
}

static bool is_zero_ceiling_path(const char *rel) {
    if (starts_with(rel, "machine/") || starts_with(rel, "drivers/") ||
        starts_with(rel, "services/")) {
        return true;
    }
    if (starts_with(rel, "contract/") && !starts_with(rel, "contract/abi/")) {
        return true;
    }
    return false;
}

static bool check_file(const char *rel, raw_table_t *raw_tbl, int *errors) {
    bool is_c = ends_with(rel, ".c") || ends_with(rel, ".h");
    bool is_asm = ends_with(rel, ".S");
    if (!is_c && !is_asm) {
        return true;
    }

    /* Assembly files are permitted only inside arch/<isa>/. */
    if (is_asm) {
        bool allowed_asm = starts_with(rel, "arch/amd64/") || starts_with(rel, "arch/arm64/") ||
                           starts_with(rel, "arch/riscv64/");
        if (!allowed_asm) {
            fprintf(stderr, "error: %s: assembly files may only live in arch/<isa>/\n", rel);
            (*errors)++;
        }
    }

    FILE *f = fopen(rel, "r");
    if (f == nullptr) {
        fprintf(stderr, "error: cannot read %s: %s\n", rel, strerror(errno));
        (*errors)++;
        return false;
    }

    bool has_spdx = false;
    bool has_why_asm = false;
    bool in_block_comment = false;
    bool saw_sound_recently = false;
    int raw_count = 0;
    int lineno = 0;
    char line[4096];

    while (fgets(line, sizeof(line), f) != nullptr) {
        lineno++;
        if (lineno <= 5 && strstr(line, "SPDX-License-Identifier:") != nullptr) {
            has_spdx = true;
        }
        if (is_asm && lineno <= 12 && strstr(line, "Why assembly:") != nullptr) {
            has_why_asm = true;
        }

        /* Track comments and "Sound:" justifications. */
        if (strstr(line, "Sound:") != nullptr) {
            saw_sound_recently = true;
        }

        /* Strip comments for code checks (simple single/multi-line C comment scanner). */
        char code[4096];
        size_t ci = 0;
        for (size_t i = 0; line[i] != '\0' && ci + 1 < sizeof(code); i++) {
            if (in_block_comment) {
                if (line[i] == '*' && line[i + 1] == '/') {
                    in_block_comment = false;
                    i++;
                }
                continue;
            }
            if (line[i] == '/' && line[i + 1] == '*') {
                in_block_comment = true;
                i++;
                continue;
            }
            if (line[i] == '/' && line[i + 1] == '/') {
                break;
            }
            code[ci++] = line[i];
        }
        code[ci] = '\0';

        if (is_c) {
            /* Refuse relative parent includes that could bypass CMake module layering. */
            const char *inc = strstr(code, "#include");
            if (inc != nullptr && strstr(inc, "../") != nullptr) {
                fprintf(stderr,
                        "error: %s:%d: relative parent #include bypasses module layering\n", rel,
                        lineno);
                (*errors)++;
            }

            /* Ignore macro definition line of MB_RAW_PTR_FROM_ADDR in c23.h itself. */
            bool is_macro_def = strcmp(rel, "foundation/include/mb/c23.h") == 0 &&
                                strstr(code, "#define MB_RAW_") != nullptr;

            if (!is_macro_def) {
                bool is_raw = (strstr(code, "MB_RAW_") != nullptr) || has_word(code, "volatile") ||
                              has_word(code, "__asm__") || has_word(code, "__asm") ||
                              (has_word(code, "asm") && strchr(code, '(') != nullptr);
                if (is_raw) {
                    raw_count++;
                    if (is_zero_ceiling_path(rel)) {
                        fprintf(stderr,
                                "error: %s:%d: raw primitive forbidden in zero-ceiling layer\n",
                                rel, lineno);
                        (*errors)++;
                    } else if (!saw_sound_recently) {
                        fprintf(stderr,
                                "error: %s:%d: raw primitive requires adjacent 'Sound:' comment\n",
                                rel, lineno);
                        (*errors)++;
                    }
                    saw_sound_recently = false;
                } else {
                    /* Reset sound justification if a non-blank code line passes without raw op. */
                    bool only_space = true;
                    for (size_t k = 0; code[k] != '\0'; k++) {
                        if (!isspace((unsigned char)code[k])) {
                            only_space = false;
                            break;
                        }
                    }
                    if (!only_space) {
                        saw_sound_recently = false;
                    }
                }
            }
        }
    }
    fclose(f);

    if (!has_spdx) {
        fprintf(stderr, "error: %s: missing SPDX-License-Identifier in top 5 lines\n", rel);
        (*errors)++;
    }
    if (is_asm && !has_why_asm) {
        fprintf(stderr, "error: %s: assembly file must explain 'Why assembly:' in top comment\n",
                rel);
        (*errors)++;
    }

    if (is_c) {
        raw_entry_t *entry = raw_table_find(raw_tbl, rel);
        if (entry != nullptr) {
            entry->seen = true;
            entry->actual = raw_count;
            if (raw_count != entry->expected) {
                fprintf(stderr,
                        "error: %s: raw-boundary.tsv expects %d raw line(s), found %d\n", rel,
                        entry->expected, raw_count);
                (*errors)++;
            }
        } else if (raw_count > 0 && !is_zero_ceiling_path(rel)) {
            fprintf(stderr,
                    "error: %s: has %d raw line(s) but no entry in raw-boundary.tsv\n", rel,
                    raw_count);
            (*errors)++;
        }
    }
    return true;
}

static void walk_dir(const char *dir_rel, raw_table_t *raw_tbl, int *errors) {
    DIR *d = opendir(dir_rel);
    if (d == nullptr) {
        return;
    }
    struct dirent *ent = nullptr;
    while ((ent = readdir(d)) != nullptr) {
        if (strcmp(ent->d_name, ".") == 0 || strcmp(ent->d_name, "..") == 0) {
            continue;
        }
        char child[PATH_MAX];
        snprintf(child, sizeof(child), "%s/%s", dir_rel, ent->d_name);
        struct stat st;
        if (lstat(child, &st) != 0) {
            continue;
        }
        if (S_ISDIR(st.st_mode)) {
            walk_dir(child, raw_tbl, errors);
        } else if (S_ISREG(st.st_mode)) {
            check_file(child, raw_tbl, errors);
        }
    }
    closedir(d);
}

static int cmd_check(void) {
    raw_table_t raw_tbl = {};
    if (!load_raw_table("raw-boundary.tsv", &raw_tbl)) {
        free(raw_tbl.items);
        return 1;
    }

    static const char *const k_kernel_dirs[] = {
        "foundation", "arch", "machine", "core", "drivers", "services", "contract", "lib", "image",
    };

    int errors = 0;
    for (size_t i = 0; i < sizeof(k_kernel_dirs) / sizeof(k_kernel_dirs[0]); i++) {
        walk_dir(k_kernel_dirs[i], &raw_tbl, &errors);
    }

    for (size_t i = 0; i < raw_tbl.len; i++) {
        if (!raw_tbl.items[i].seen) {
            fprintf(stderr, "error: raw-boundary.tsv lists missing file '%s'\n",
                    raw_tbl.items[i].path);
            errors++;
        }
    }

    free(raw_tbl.items);
    if (errors > 0) {
        fprintf(stderr, "check failed with %d error(s)\n", errors);
        return 1;
    }
    printf("check: OK (SPDX, layer includes, assembly rules, raw-boundary.tsv)\n");
    return 0;
}

static bool get_clang_resource_include(char *buf, size_t buf_sz) {
    FILE *p = popen("clang -print-resource-dir", "r");
    if (p == nullptr) {
        return false;
    }
    if (fgets(buf, (int)buf_sz, p) == nullptr) {
        pclose(p);
        return false;
    }
    pclose(p);
    size_t n = strlen(buf);
    while (n > 0 && (buf[n - 1] == '\n' || buf[n - 1] == '\r')) {
        buf[--n] = '\0';
    }
    if (n + strlen("/include") + 1 >= buf_sz) {
        return false;
    }
    strcat(buf, "/include");
    return true;
}

static int cmd_probe(void) {
    char res_inc[PATH_MAX];
    if (!get_clang_resource_include(res_inc, sizeof(res_inc))) {
        fprintf(stderr, "error: failed to locate clang resource include dir\n");
        return 1;
    }

    static const char *const k_pos_probes[] = {
        "tests/probes/probe_c23_features.c",
        "tests/probes/probe_capabilities.c",
        "tests/probes/probe_bounds_nullability.c",
        "tests/probes/probe_checked_math.c",
    };
    static const char *const k_neg_probes[] = {
        "tests/probes/probe_neg_lock_missing.c",
        "tests/probes/probe_neg_sleep_in_irq.c",
        "tests/probes/probe_neg_power_missing.c",
        "tests/probes/probe_neg_ro_write.c",
    };

    int failures = 0;
    for (size_t isa = 0; isa < 3; isa++) {
        for (size_t i = 0; i < sizeof(k_pos_probes) / sizeof(k_pos_probes[0]); i++) {
            char *argv[] = {
                "clang",
                "-std=c23",
                "-ffreestanding",
                "-nostdlibinc",
                "-isystem",
                res_inc,
                "-I",
                "foundation/include",
                "-target",
                (char *)k_all_triples[isa],
                "-Wall",
                "-Wextra",
                "-Werror",
                "-Wswitch-enum",
                "-Wthread-safety",
                "-Wthread-safety-negative",
                "-Wnullability-completeness",
                "-fstrict-flex-arrays=3",
                "-c",
                (char *)k_pos_probes[i],
                "-o",
                "/dev/null",
                nullptr,
            };
            if (run_argv(argv, false) != 0) {
                fprintf(stderr, "FAIL positive probe %s (%s)\n", k_pos_probes[i], k_all_isas[isa]);
                failures++;
            }
        }
    }

    for (size_t i = 0; i < sizeof(k_neg_probes) / sizeof(k_neg_probes[0]); i++) {
        char *argv[] = {
            "clang",
            "-std=c23",
            "-ffreestanding",
            "-nostdlibinc",
            "-isystem",
            res_inc,
            "-I",
            "foundation/include",
            "-target",
            (char *)k_all_triples[0],
            "-Wall",
            "-Wextra",
            "-Werror",
            "-Wswitch-enum",
            "-Wthread-safety",
            "-Wthread-safety-negative",
            "-Wnullability-completeness",
            "-fstrict-flex-arrays=3",
            "-c",
            (char *)k_neg_probes[i],
            "-o",
            "/dev/null",
            nullptr,
        };
        if (run_argv(argv, true) == 0) {
            fprintf(stderr, "FAIL negative probe %s unexpectedly compiled!\n", k_neg_probes[i]);
            failures++;
        }
    }

    if (failures > 0) {
        fprintf(stderr, "probe failed: %d failure(s)\n", failures);
        return 1;
    }
    printf("probe: OK (%zu positive x 3 ISAs, %zu negative rejected)\n",
           sizeof(k_pos_probes) / sizeof(k_pos_probes[0]),
           sizeof(k_neg_probes) / sizeof(k_neg_probes[0]));
    return 0;
}

static bool valid_isa(const char *s) {
    for (size_t i = 0; i < 3; i++) {
        if (strcmp(s, k_all_isas[i]) == 0) {
            return true;
        }
    }
    return false;
}

static int build_one_isa(const char *isa) {
    char *cfg[] = { "cmake", "--preset", (char *)isa, nullptr };
    if (run_argv(cfg, false) != 0) {
        return 1;
    }
    char *bld[] = { "cmake", "--build", "--preset", (char *)isa, nullptr };
    return run_argv(bld, false);
}

static int cmd_build(int argc, char **argv) {
    if (cmd_check() != 0) {
        return 1;
    }
    if (argc == 0) {
        for (size_t i = 0; i < 3; i++) {
            printf("==> building %s\n", k_all_isas[i]);
            if (build_one_isa(k_all_isas[i]) != 0) {
                return 1;
            }
        }
        return 0;
    }
    for (int i = 0; i < argc; i++) {
        if (!valid_isa(argv[i])) {
            fprintf(stderr, "error: unknown ISA '%s' (expected amd64, arm64, riscv64)\n", argv[i]);
            return 1;
        }
        printf("==> building %s\n", argv[i]);
        if (build_one_isa(argv[i]) != 0) {
            return 1;
        }
    }
    return 0;
}

static int cmd_test(void) {
    if (cmd_check() != 0) {
        return 1;
    }
    if (cmd_probe() != 0) {
        return 1;
    }
    char *cfg[] = { "cmake", "--preset", "host", nullptr };
    if (run_argv(cfg, false) != 0) {
        return 1;
    }
    char *bld[] = { "cmake", "--build", "--preset", "host", nullptr };
    if (run_argv(bld, false) != 0) {
        return 1;
    }
    char *tst[] = { "ctest", "--preset", "host", nullptr };
    return run_argv(tst, false);
}

static int cmd_clean(void) {
    char *rm[] = { "rm", "-rf", "build", nullptr };
    return run_argv(rm, false);
}

static void print_help(void) {
    printf("ModernBSD front-door tool (./mb)\n\n"
           "Commands:\n"
           "  ./mb check                 Verify SPDX headers, layer rules, .S rules, raw-boundary.tsv\n"
           "  ./mb probe                 Run C23 positive & negative compiler probes across 3 ISAs\n"
           "  ./mb build [isa...]        Check sources and build kernel (amd64, arm64, riscv64)\n"
           "  ./mb test                  Run checks, compiler probes, and host ASan/UBSan tests\n"
           "  ./mb clean                 Remove build directory\n"
           "  ./mb help                  Show this help\n");
}

int main(int argc, char **argv) {
    if (argc < 2 || strcmp(argv[1], "help") == 0 || strcmp(argv[1], "-h") == 0 ||
        strcmp(argv[1], "--help") == 0) {
        print_help();
        return 0;
    }
    if (strcmp(argv[1], "check") == 0) {
        return cmd_check();
    }
    if (strcmp(argv[1], "probe") == 0) {
        return cmd_probe();
    }
    if (strcmp(argv[1], "build") == 0) {
        return cmd_build(argc - 2, argv + 2);
    }
    if (strcmp(argv[1], "test") == 0) {
        return cmd_test();
    }
    if (strcmp(argv[1], "clean") == 0) {
        return cmd_clean();
    }
    fprintf(stderr, "error: unknown command '%s'\n", argv[1]);
    print_help();
    return 1;
}
