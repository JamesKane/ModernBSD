/* SPDX-License-Identifier: BSD-2-Clause */
/* Copyright (c) 2026, James R Kane */
/*
 * FreeBSD reference build resolver and from-source builder.
 * Resolution order (per owner decision A1):
 *   1. $MB_FREEBSD_DIR if set
 *   2. build/freebsd if already built locally
 *   3. ../KaneBSD/build/freebsd as read-only cache if matching .freebsd-revision
 *   4. Otherwise build from ../freebsd-src into build/freebsd
 */

#include "mb.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

static void target_pair(mb_isa_t isa, const char **machine, const char **arch) {
    switch (isa) {
    case ISA_AMD64:
        *machine = "amd64";
        *arch = "amd64";
        break;
    case ISA_ARM64:
        *machine = "arm64";
        *arch = "aarch64";
        break;
    case ISA_RISCV64:
        *machine = "riscv";
        *arch = "riscv64";
        break;
    }
}

bool freebsd_check_source(char *rev_out, size_t rev_sz) {
    char *rev = nullptr;
    if (!read_file_all(".freebsd-revision", &rev, nullptr)) {
        fprintf(stderr, "error: cannot read .freebsd-revision\n");
        return false;
    }
    size_t n = strlen(rev);
    while (n > 0 && (rev[n - 1] == '\n' || rev[n - 1] == '\r' || rev[n - 1] == ' ')) {
        rev[--n] = '\0';
    }
    snprintf(rev_out, rev_sz, "%s", rev);
    free(rev);

    char *head = nullptr;
    if (!capture_sh("git -C ../freebsd-src rev-parse HEAD", &head, nullptr)) {
        fprintf(stderr, "error: cannot query ../freebsd-src HEAD\n");
        return false;
    }
    size_t hn = strlen(head);
    while (hn > 0 && (head[hn - 1] == '\n' || head[hn - 1] == '\r')) {
        head[--hn] = '\0';
    }
    bool ok = strcmp(head, rev_out) == 0;
    if (!ok) {
        fprintf(stderr, "error: ../freebsd-src is at %s, expected %s (.freebsd-revision)\n", head,
                rev_out);
    }
    free(head);
    return ok;
}

static bool stamp_matches(const char *stamp_path, const char *rev) {
    char *buf = nullptr;
    if (!read_file_all(stamp_path, &buf, nullptr)) {
        return false;
    }
    bool ok = starts_with(buf, rev);
    free(buf);
    return ok;
}

static void fill_paths(mb_isa_t isa, const char *base, const char *rev, bool shared,
                       freebsd_paths_t *out) {
    const char *machine = nullptr;
    const char *arch = nullptr;
    target_pair(isa, &machine, &arch);

    char src_real[PATH_MAX];
    if (realpath("../freebsd-src", src_real) == nullptr) {
        snprintf(src_real, sizeof(src_real), "../freebsd-src");
    }

    *out = (freebsd_paths_t){ .is_shared_cache = shared };
    snprintf(out->revision, sizeof(out->revision), "%s", rev);
    snprintf(out->base_dir, sizeof(out->base_dir), "%s", base);
    snprintf(out->loader_dir, sizeof(out->loader_dir), "%s/loader/%s", base, isa_name(isa));
    snprintf(out->oracle_dir, sizeof(out->oracle_dir), "%s/oracle/%s", base, isa_name(isa));
    snprintf(out->host_tools_dir, sizeof(out->host_tools_dir), "%s/obj%s/%s.%s/tmp/legacy/bin",
             base, src_real, machine, arch);
}

bool freebsd_resolve_paths(mb_isa_t isa, freebsd_paths_t *out) {
    char rev[64];
    if (!freebsd_check_source(rev, sizeof(rev))) {
        return false;
    }

    const char *env_dir = getenv("MB_FREEBSD_DIR");
    if (env_dir != nullptr && env_dir[0] != '\0') {
        fill_paths(isa, env_dir, rev, true, out);
        return true;
    }

    /* Prefer local build/freebsd if already populated. */
    char local_stamp[PATH_MAX];
    snprintf(local_stamp, sizeof(local_stamp), "build/freebsd/loader/%s/made-from", isa_name(isa));
    if (stamp_matches(local_stamp, rev)) {
        fill_paths(isa, "build/freebsd", rev, false, out);
        return true;
    }

    /* Fall back to ../KaneBSD/build/freebsd read-only cache when revision matches. */
    char cache_stamp[PATH_MAX];
    snprintf(cache_stamp, sizeof(cache_stamp), "../KaneBSD/build/freebsd/loader/%s/made-from",
             isa_name(isa));
    if (stamp_matches(cache_stamp, rev)) {
        char cache_real[PATH_MAX];
        if (realpath("../KaneBSD/build/freebsd", cache_real) != nullptr) {
            fill_paths(isa, cache_real, rev, true, out);
            return true;
        }
    }

    fill_paths(isa, "build/freebsd", rev, false, out);
    return true;
}

static bool write_compiler_wrappers(const char *base) {
    char hostbin[PATH_MAX];
    char crossbin[PATH_MAX];
    snprintf(hostbin, sizeof(hostbin), "%s/hostbin", base);
    snprintf(crossbin, sizeof(crossbin), "%s/crossbin", base);
    if (!mkdir_p(hostbin) || !mkdir_p(crossbin)) {
        return false;
    }

    static const char k_host_clang[] =
        "#!/bin/sh\n"
        "case \" $* \" in\n"
        "*specspec.c*) exec /usr/bin/clang -include sys/stat.h \"$@\" -w ;;\n"
        "*) exec /usr/bin/clang \"$@\" -w ;;\n"
        "esac\n";
    static const char k_cross_cxx[] =
        "#!/bin/sh\n"
        "for arg; do\n"
        "  case \"$arg\" in\n"
        "  --sysroot=*) exec /usr/bin/clang++ -stdlib++-isystem \"${arg#--sysroot=}/usr/include/c++/v1\" \"$@\" ;;\n"
        "  esac\n"
        "done\n"
        "exec /usr/bin/clang++ \"$@\"\n";

    char p[PATH_MAX];
    snprintf(p, sizeof(p), "%s/clang", hostbin);
    if (!write_file_all(p, k_host_clang, strlen(k_host_clang)) || chmod(p, 0755) != 0) {
        return false;
    }
    snprintf(p, sizeof(p), "%s/clang++", crossbin);
    if (!write_file_all(p, k_cross_cxx, strlen(k_cross_cxx)) || chmod(p, 0755) != 0) {
        return false;
    }

    char cmd[PATH_MAX * 2];
    snprintf(cmd, sizeof(cmd),
             "ln -sf /usr/bin/clang++ '%s/clang++' && ln -sf /usr/bin/clang-cpp '%s/clang-cpp' && "
             "ln -sf /usr/bin/clang '%s/clang' && ln -sf /usr/bin/clang-cpp '%s/clang-cpp' && "
             "ln -sf /usr/bin/ld.lld '%s/ld.lld'",
             hostbin, hostbin, crossbin, crossbin, crossbin);
    return run_sh(cmd) == 0;
}

bool freebsd_ensure_loader(mb_isa_t isa, freebsd_paths_t *out) {
    if (!freebsd_resolve_paths(isa, out)) {
        return false;
    }
    char efi[PATH_MAX];
    snprintf(efi, sizeof(efi), "%s/loader.efi", out->loader_dir);
    if (file_exists(efi)) {
        return true;
    }

    /* Build loader.efi cleanly from ../freebsd-src into build/freebsd. */
    fill_paths(isa, "build/freebsd", out->revision, false, out);
    if (!mkdir_p("build/freebsd/obj") || !write_compiler_wrappers("build/freebsd")) {
        return false;
    }

    const char *machine = nullptr;
    const char *arch = nullptr;
    target_pair(isa, &machine, &arch);
    char cwd[PATH_MAX];
    if (getcwd(cwd, sizeof(cwd)) == nullptr) {
        return false;
    }
    long jobs = sysconf(_SC_NPROCESSORS_ONLN);
    if (jobs < 1) {
        jobs = 4;
    }

    printf("== %s: building FreeBSD loader.efi from ../freebsd-src (log: build/logs/loader-%s.log)\n",
           isa_name(isa), isa_name(isa));
    char cmd[4096];
    snprintf(cmd, sizeof(cmd),
             "cd ../freebsd-src && { "
             "env --default-signal=INT MAKEOBJDIRPREFIX='%s/build/freebsd/obj' "
             "PYTHONDONTWRITEBYTECODE=1 nice python3 tools/build/make.py "
             "--host-bindir='%s/build/freebsd/hostbin' --host-compiler-type=clang "
             "--cross-bindir='%s/build/freebsd/crossbin' TARGET=%s TARGET_ARCH=%s "
             "SRCCONF=/dev/null __MAKE_CONF=/dev/null WITHOUT_TOOLCHAIN=yes WITHOUT_LIB32=yes "
             "WITHOUT_MAN=yes WITHOUT_TESTS=yes WITHOUT_DEBUG_FILES=yes WITHOUT_WERROR=yes "
             "WITHOUT_DEPEND_CLEANUP=yes WITH_DISK_IMAGE_TOOLS_BOOTSTRAP=yes -j%ld kernel-toolchain && "
             "env --default-signal=INT MAKEOBJDIRPREFIX='%s/build/freebsd/obj' "
             "PYTHONDONTWRITEBYTECODE=1 nice python3 tools/build/make.py "
             "--host-bindir='%s/build/freebsd/hostbin' --host-compiler-type=clang "
             "--cross-bindir='%s/build/freebsd/crossbin' TARGET=%s TARGET_ARCH=%s "
             "SRCCONF=/dev/null __MAKE_CONF=/dev/null WITHOUT_TOOLCHAIN=yes WITHOUT_LIB32=yes "
             "WITHOUT_MAN=yes WITHOUT_TESTS=yes WITHOUT_DEBUG_FILES=yes WITHOUT_WERROR=yes "
             "WITHOUT_DEPEND_CLEANUP=yes WITH_DISK_IMAGE_TOOLS_BOOTSTRAP=yes "
             "buildenv BUILDENV_SHELL='make -C stand -j%ld MK_LOADER_USERBOOT=no obj all'; "
             "} > '%s/build/logs/loader-%s.log' 2>&1",
             cwd, cwd, cwd, machine, arch, jobs, cwd, cwd, cwd, machine, arch, jobs, cwd,
             isa_name(isa));
    if (run_sh(cmd) != 0) {
        fprintf(stderr, "error: FreeBSD loader build failed. See build/logs/loader-%s.log\n",
                isa_name(isa));
        return false;
    }

    char src_real[PATH_MAX];
    if (realpath("../freebsd-src", src_real) == nullptr) {
        return false;
    }
    char dst_def[PATH_MAX];
    char dst_lua[PATH_MAX];
    snprintf(dst_def, sizeof(dst_def), "%s/boot/defaults", out->loader_dir);
    snprintf(dst_lua, sizeof(dst_lua), "%s/boot/lua", out->loader_dir);
    if (!mkdir_p(dst_def) || !mkdir_p(dst_lua)) {
        return false;
    }

    char cp_cmd[4096];
    snprintf(cp_cmd, sizeof(cp_cmd),
             "cp '%s/build/freebsd/obj%s/%s.%s/stand/efi/loader_lua/loader_lua.efi' '%s/loader.efi' && "
             "cp ../freebsd-src/stand/defaults/loader.conf '%s/boot/defaults/loader.conf' && "
             "cp ../freebsd-src/stand/lua/*.lua '%s/boot/lua/'",
             cwd, src_real, machine, arch, out->loader_dir, out->loader_dir, out->loader_dir);
    if (run_sh(cp_cmd) != 0) {
        return false;
    }
    char stamp[PATH_MAX];
    snprintf(stamp, sizeof(stamp), "%s/made-from", out->loader_dir);
    return write_file_all(stamp, out->revision, strlen(out->revision));
}

bool freebsd_ensure_oracle(mb_isa_t isa, freebsd_paths_t *out) {
    if (!freebsd_resolve_paths(isa, out)) {
        return false;
    }
    char metalog[PATH_MAX];
    snprintf(metalog, sizeof(metalog), "%s/METALOG", out->oracle_dir);
    if (file_exists(metalog) && file_exists(out->host_tools_dir)) {
        /* host_tools_dir is a directory, check makefs inside it */
    }
    char makefs[PATH_MAX];
    snprintf(makefs, sizeof(makefs), "%s/makefs", out->host_tools_dir);
    if (file_exists(metalog) && file_exists(makefs)) {
        return true;
    }

    /* Build oracle from ../freebsd-src into build/freebsd. */
    fill_paths(isa, "build/freebsd", out->revision, false, out);
    if (!mkdir_p("build/freebsd/obj") || !mkdir_p(out->oracle_dir) ||
        !write_compiler_wrappers("build/freebsd")) {
        return false;
    }
    const char *machine = nullptr;
    const char *arch = nullptr;
    target_pair(isa, &machine, &arch);
    char cwd[PATH_MAX];
    if (getcwd(cwd, sizeof(cwd)) == nullptr) {
        return false;
    }
    long jobs = sysconf(_SC_NPROCESSORS_ONLN);
    if (jobs < 1) {
        jobs = 4;
    }
    printf("== %s: building stock FreeBSD GENERIC oracle from ../freebsd-src "
           "(log: build/logs/oracle-%s.log)\n",
           isa_name(isa), isa_name(isa));
    char cmd[4096];
    snprintf(cmd, sizeof(cmd),
             "cd ../freebsd-src && { "
             "MK=\"env --default-signal=INT MAKEOBJDIRPREFIX='%s/build/freebsd/obj' "
             "PYTHONDONTWRITEBYTECODE=1 nice python3 tools/build/make.py "
             "--host-bindir='%s/build/freebsd/hostbin' --host-compiler-type=clang "
             "--cross-bindir='%s/build/freebsd/crossbin' TARGET=%s TARGET_ARCH=%s "
             "SRCCONF=/dev/null __MAKE_CONF=/dev/null WITHOUT_TOOLCHAIN=yes WITHOUT_LIB32=yes "
             "WITHOUT_MAN=yes WITHOUT_TESTS=yes WITHOUT_DEBUG_FILES=yes WITHOUT_WERROR=yes "
             "WITHOUT_DEPEND_CLEANUP=yes WITH_DISK_IMAGE_TOOLS_BOOTSTRAP=yes\"; "
             "$MK -j%ld buildworld && $MK -j%ld buildkernel KERNCONF=GENERIC && "
             "mkdir -p '%s/%s/root' && "
             "$MK -j%ld installworld distribution installkernel KERNCONF=GENERIC "
             "DESTDIR='%s/%s/root' METALOG='%s/%s/METALOG'; "
             "} > '%s/build/logs/oracle-%s.log' 2>&1",
             cwd, cwd, cwd, machine, arch, jobs, jobs, cwd, out->oracle_dir, jobs, cwd,
             out->oracle_dir, cwd, out->oracle_dir, cwd, isa_name(isa));
    if (run_sh(cmd) != 0) {
        fprintf(stderr, "error: FreeBSD oracle build failed. See build/logs/oracle-%s.log\n",
                isa_name(isa));
        return false;
    }
    char stamp[PATH_MAX];
    snprintf(stamp, sizeof(stamp), "%s/made-from", out->oracle_dir);
    return write_file_all(stamp, out->revision, strlen(out->revision));
}
