/* SPDX-License-Identifier: BSD-2-Clause */
/* Copyright (c) 2026, James R Kane */
/*
 * M0 Step 7 negative build-check verification suite:
 * Plants real architectural violations in an isolated scratch directory under
 * build/tmp/neg-checks/ and asserts that ModernModule.cmake, CheckLinked.cmake,
 * and ./mb check reject every single one.
 */

#define _XOPEN_SOURCE 700

#include <assert.h>
#include <limits.h>
#include <mb/dump_format.h>
#include <stdbool.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

static bool run_expect_fail(const char *cmd) {
    int rc = system(cmd);
    return rc != 0;
}

static bool run_expect_ok(const char *cmd) {
    int rc = system(cmd);
    return rc == 0;
}

static void write_text(const char *path, const char *text) {
    FILE *f = fopen(path, "wb");
    assert(f != nullptr);
    assert(fwrite(text, 1, strlen(text), f) == strlen(text));
    assert(fclose(f) == 0);
}

static void test_upward_layer_dep_rejected(const char *repo, const char *tmp) {
    char dir[PATH_MAX];
    snprintf(dir, sizeof(dir), "%s/upward-layer", tmp);
    char cmd[PATH_MAX * 3];
    snprintf(cmd, sizeof(cmd), "rm -rf '%s' && mkdir -p '%s/build'", dir, dir);
    assert(run_expect_ok(cmd));

    char a_c[PATH_MAX], b_c[PATH_MAX], cm[PATH_MAX];
    snprintf(a_c, sizeof(a_c), "%s/a.c", dir);
    snprintf(b_c, sizeof(b_c), "%s/b.c", dir);
    snprintf(cm, sizeof(cm), "%s/CMakeLists.txt", dir);
    write_text(a_c, "int a_fn(void) { return 1; }\n");
    write_text(b_c, "int b_fn(void) { return 2; }\n");

    char cm_text[1024];
    snprintf(cm_text, sizeof(cm_text),
             "cmake_minimum_required(VERSION 3.29)\n"
             "project(neg_layer LANGUAGES C)\n"
             "list(APPEND CMAKE_MODULE_PATH \"%s/cmake\")\n"
             "include(ModernModule)\n"
             "mb_c_module(mod_high LAYER 3 SOURCES a.c)\n"
             "mb_c_module(mod_low LAYER 1 SOURCES b.c DEPS mod_high)\n",
             repo);
    write_text(cm, cm_text);

    snprintf(cmd, sizeof(cmd),
             "cmake -S '%s' -B '%s/build' -G Ninja >/dev/null 2>&1", dir, dir);
    assert(run_expect_fail(cmd));
}

static void test_source_checks_reject_violations(const char *repo, const char *tmp) {
    char dir[PATH_MAX];
    snprintf(dir, sizeof(dir), "%s/src-checks", tmp);
    char cmd[PATH_MAX * 3];
    snprintf(cmd, sizeof(cmd), "rm -rf '%s' && mkdir -p '%s/drivers' '%s/foundation'", dir, dir,
             dir);
    assert(run_expect_ok(cmd));

    char raw_tsv[PATH_MAX];
    snprintf(raw_tsv, sizeof(raw_tsv), "%s/raw-boundary.tsv", dir);
    write_text(raw_tsv, "# test table\n");

    /* 1. Raw volatile primitive in zero-ceiling drivers/ must fail ./mb check */
    char drv_c[PATH_MAX];
    snprintf(drv_c, sizeof(drv_c), "%s/drivers/bad_drv.c", dir);
    write_text(drv_c,
               "/* SPDX-License-Identifier: BSD-2-Clause */\n"
               "/* Sound: illegal even with comment */\n"
               "volatile int bad_mmio;\n");
    snprintf(cmd, sizeof(cmd), "cd '%s' && '%s/build/tools/mb' check >/dev/null 2>&1", dir, repo);
    assert(run_expect_fail(cmd));
    unlink(drv_c);

    /* 2. Relative ../ include in kernel C file must fail ./mb check */
    char rel_c[PATH_MAX];
    snprintf(rel_c, sizeof(rel_c), "%s/drivers/bad_inc.c", dir);
    write_text(rel_c,
               "/* SPDX-License-Identifier: BSD-2-Clause */\n"
               "#include \"../core/secret.h\"\n");
    assert(run_expect_fail(cmd));
    unlink(rel_c);

    /* 3. Assembly file outside arch/<isa>/ must fail ./mb check */
    char bad_s[PATH_MAX];
    snprintf(bad_s, sizeof(bad_s), "%s/drivers/bad.S", dir);
    write_text(bad_s,
               "/* SPDX-License-Identifier: BSD-2-Clause */\n"
               "/* Why assembly: shouldn't be allowed here */\n"
               "nop\n");
    assert(run_expect_fail(cmd));
    unlink(bad_s);

    /* 4. Uncounted raw primitive in foundation/ without Sound: or raw-boundary.tsv must fail */
    char bad_f[PATH_MAX];
    snprintf(bad_f, sizeof(bad_f), "%s/foundation/uncounted.c", dir);
    write_text(bad_f,
               "/* SPDX-License-Identifier: BSD-2-Clause */\n"
               "volatile int x;\n");
    assert(run_expect_fail(cmd));
    unlink(bad_f);

    /* Clean directory should pass ./mb check */
    assert(run_expect_ok(cmd));
}

static void test_link_check_rejects_softfloat_and_libc(const char *repo, const char *tmp) {
    char dir[PATH_MAX];
    snprintf(dir, sizeof(dir), "%s/link-check", tmp);
    char cmd[PATH_MAX * 4];
    snprintf(cmd, sizeof(cmd), "rm -rf '%s' && mkdir -p '%s'", dir, dir);
    assert(run_expect_ok(cmd));

    char bad_c[PATH_MAX];
    snprintf(bad_c, sizeof(bad_c), "%s/bad_kern.c", dir);
    write_text(bad_c,
               "void _start(void) {}\n"
               "void kernel_main(void) {}\n"
               "void __adddf3(void) {}\n");
    snprintf(cmd, sizeof(cmd),
             "clang -target x86_64-unknown-none-elf -ffreestanding -c '%s' -o '%s/bad.o' && "
             "ld.lld -o '%s/bad.elf' '%s/bad.o' >/dev/null 2>&1",
             bad_c, dir, dir, dir);
    assert(run_expect_ok(cmd));

    snprintf(cmd, sizeof(cmd),
             "cmake -DNM=/usr/bin/llvm-nm -DREADELF=/usr/bin/llvm-readelf "
             "-DKERNEL='%s/bad.elf' -P '%s/cmake/CheckLinked.cmake' >/dev/null 2>&1",
             dir, repo);
    assert(run_expect_fail(cmd));
}

static void test_crash_dump_reader(const char *repo, const char *tmp) {
    char dir[PATH_MAX];
    snprintf(dir, sizeof(dir), "%s/dump-test", tmp);
    char cmd[PATH_MAX * 3];
    snprintf(cmd, sizeof(cmd), "rm -rf '%s' && mkdir -p '%s'", dir, dir);
    assert(run_expect_ok(cmd));

    char good_path[PATH_MAX], bad_path[PATH_MAX];
    snprintf(good_path, sizeof(good_path), "%s/good.dmp", dir);
    snprintf(bad_path, sizeof(bad_path), "%s/bad.dmp", dir);

    mb_dump_hdr_t hdr = {};
    memcpy(hdr.magic, MB_DUMP_MAGIC, 8U);
    hdr.version = MB_DUMP_VERSION;
    memcpy(hdr.isa, "amd64", 6U);
    hdr.panic_cpu = 2U;
    hdr.online_cpus = 4U;
    hdr.ticks = 12345678ULL;
    hdr.pc = 0xffffffff80201234ULL;
    hdr.sp = 0xfffff00000017ff0ULL;
    hdr.fp = 0xfffff00000017fd0ULL;
    memcpy(hdr.reason, "unit-test crash dump", 21U);
    hdr.bt_count = 2U;
    hdr.bt[0] = 0xffffffff80201234ULL;
    hdr.bt[1] = 0xffffffff80201000ULL;
    hdr.thread_count = 1U;
    hdr.threads[0].tid = 100001U;
    hdr.threads[0].cpu_id = 2U;
    hdr.threads[0].state = 2U;
    hdr.threads[0].priority = 128U;
    hdr.threads[0].base_priority = 128U;
    memcpy(hdr.threads[0].name, "worker0", 8U);
    const char *log = "ModernBSD test log tail\n";
    hdr.log_offset = (uint32_t)sizeof(hdr);
    hdr.log_len = (uint32_t)strlen(log);
    hdr.total_size = hdr.log_offset + hdr.log_len;

    FILE *f = fopen(good_path, "wb");
    assert(f != nullptr);
    assert(fwrite(&hdr, 1U, sizeof(hdr), f) == sizeof(hdr));
    assert(fwrite(log, 1U, strlen(log), f) == strlen(log));
    assert(fclose(f) == 0);

    snprintf(cmd, sizeof(cmd), "'%s/build/tools/mb' dump '%s' >/dev/null 2>&1", repo, good_path);
    assert(run_expect_ok(cmd));

    /* Corrupt magic must be rejected cleanly */
    hdr.magic[0] = 'X';
    f = fopen(bad_path, "wb");
    assert(f != nullptr);
    assert(fwrite(&hdr, 1U, sizeof(hdr), f) == sizeof(hdr));
    assert(fclose(f) == 0);
    snprintf(cmd, sizeof(cmd), "'%s/build/tools/mb' dump '%s' >/dev/null 2>&1", repo, bad_path);
    assert(run_expect_fail(cmd));
}

int main(void) {
    const char *repo = MB_REPO_ROOT;
    char tmp[PATH_MAX];
    snprintf(tmp, sizeof(tmp), "%s/build/tmp/neg-checks", repo);

    test_upward_layer_dep_rejected(repo, tmp);
    test_source_checks_reject_violations(repo, tmp);
    test_link_check_rejects_softfloat_and_libc(repo, tmp);
    test_crash_dump_reader(repo, tmp);

    printf("test_build_checks: ALL NEGATIVE VIOLATIONS REJECTED & DUMP READER OK\n");
    return 0;
}
