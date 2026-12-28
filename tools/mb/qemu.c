/* SPDX-License-Identifier: BSD-2-Clause */
/* Copyright (c) 2026, James R Kane */
/*
 * QEMU UEFI boot, stock FreeBSD oracle runner, transcript comparison, and
 * DTrace contract measurement harness (`./mb boot`, `oracle`, `compare`, `measure`).
 */

#include "mb.h"

#include <fcntl.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

static const char *efi_boot_filename(mb_isa_t isa) {
    switch (isa) {
    case ISA_AMD64:
        return "BOOTX64.EFI";
    case ISA_ARM64:
        return "BOOTAA64.EFI";
    case ISA_RISCV64:
        return "BOOTRISCV64.EFI";
    }
    return "BOOTX64.EFI";
}

static bool prepare_edk2_flash(mb_isa_t isa, const char *work_dir, char *code_out, size_t code_sz,
                               char *vars_out, size_t vars_sz) {
    const char *src_code = nullptr;
    const char *src_vars = nullptr;
    switch (isa) {
    case ISA_AMD64:
        src_code = "/usr/share/edk2/ovmf/OVMF_CODE.fd";
        src_vars = "/usr/share/edk2/ovmf/OVMF_VARS.fd";
        break;
    case ISA_ARM64:
        src_code = "/usr/share/edk2/aarch64/QEMU_EFI-pflash.raw";
        src_vars = "/usr/share/edk2/aarch64/vars-template-pflash.raw";
        break;
    case ISA_RISCV64:
        src_code = "/usr/share/edk2/riscv/RISCV_VIRT_CODE.fd";
        src_vars = "/usr/share/edk2/riscv/RISCV_VIRT_VARS.fd";
        break;
    }
    if (!file_exists(src_code) || !file_exists(src_vars)) {
        fprintf(stderr, "error: missing EDK2 firmware %s or %s\n", src_code, src_vars);
        return false;
    }
    snprintf(code_out, code_sz, "%s/code.fd", work_dir);
    snprintf(vars_out, vars_sz, "%s/vars.fd", work_dir);
    if (!copy_file(src_code, code_out, 0644) || !copy_file(src_vars, vars_out, 0644)) {
        return false;
    }
    if (isa == ISA_RISCV64) {
        if (truncate(code_out, 32 * 1024 * 1024) != 0 ||
            truncate(vars_out, 32 * 1024 * 1024) != 0) {
            return false;
        }
    }
    return true;
}

static bool run_qemu_until(mb_isa_t isa, const char *work_dir, const char *drive_opt,
                           const char *extra_args, const char *sentinel, int timeout_sec,
                           char **serial_out) {
    char code_fd[PATH_MAX];
    char vars_fd[PATH_MAX];
    if (!prepare_edk2_flash(isa, work_dir, code_fd, sizeof(code_fd), vars_fd, sizeof(vars_fd))) {
        return false;
    }

    char serial_path[PATH_MAX];
    char qlog_path[PATH_MAX];
    snprintf(serial_path, sizeof(serial_path), "%s/serial.log", work_dir);
    snprintf(qlog_path, sizeof(qlog_path), "%s/qemu.log", work_dir);
    write_file_all(serial_path, "", 0);
    write_file_all(qlog_path, "", 0);

    const char *qbin = nullptr;
    const char *qmach = nullptr;
    switch (isa) {
    case ISA_AMD64:
        qbin = "qemu-system-x86_64";
        qmach = "-machine q35 -accel kvm -accel tcg -cpu max";
        break;
    case ISA_ARM64:
        qbin = "qemu-system-aarch64";
        qmach = "-machine virt,gic-version=3 -cpu neoverse-n1";
        break;
    case ISA_RISCV64:
        qbin = "qemu-system-riscv64";
        qmach = "-machine virt,acpi=off -cpu max -boot menu=on,splash-time=0";
        break;
    }

    char cmd[4096];
    snprintf(cmd, sizeof(cmd),
             "exec %s %s -smp 4 -m 2G -display none -monitor none -no-reboot -net none "
             "-drive if=pflash,format=raw,readonly=on,file='%s' "
             "-drive if=pflash,format=raw,file='%s' "
             "-drive if=none,id=disk,format=raw,%s "
             "-device virtio-blk-pci,drive=disk,bootindex=0 "
             "-device virtio-rng-pci "
             "-serial file:'%s' %s 2>'%s'",
             qbin, qmach, code_fd, vars_fd, drive_opt, serial_path,
             extra_args != nullptr ? extra_args : "", qlog_path);

    pid_t pid = fork();
    if (pid < 0) {
        perror("fork");
        return false;
    }
    if (pid == 0) {
        execl("/bin/sh", "sh", "-c", cmd, (char *)nullptr);
        _exit(127);
    }

    time_t start = time(nullptr);
    bool found = false;
    bool exited = false;
    char *content = nullptr;

    while (time(nullptr) - start < timeout_sec) {
        int status = 0;
        pid_t w = waitpid(pid, &status, WNOHANG);
        if (w == pid) {
            exited = true;
        }
        free(content);
        content = nullptr;
        if (read_file_all(serial_path, &content, nullptr) && content != nullptr) {
            if (strstr(content, sentinel) != nullptr) {
                found = true;
                break;
            }
            if (strstr(content, "MB_BOOT_FAIL") != nullptr ||
                strstr(content, "panic:") != nullptr ||
                strstr(content, "db>") != nullptr) {
                break;
            }
        }
        if (exited) {
            break;
        }
        struct timespec ts = { .tv_sec = 0, .tv_nsec = 100 * 1000 * 1000 };
        nanosleep(&ts, nullptr);
    }

    if (!exited) {
        kill(pid, SIGKILL);
        waitpid(pid, nullptr, 0);
    }

    if (serial_out != nullptr) {
        *serial_out = content;
    } else {
        free(content);
    }

    if (!found) {
        fprintf(stderr, "error: %s QEMU did not reach '%s' within %ds (logs in %s)\n",
                isa_name(isa), sentinel, timeout_sec, work_dir);
        return false;
    }
    return true;
}

static int boot_one_isa(mb_isa_t isa) {
    if (build_one_isa(isa_name(isa)) != 0) {
        return 1;
    }

    freebsd_paths_t fb = {};
    if (!freebsd_ensure_loader(isa, &fb)) {
        return 1;
    }

    char work[PATH_MAX];
    snprintf(work, sizeof(work), "build/%s/qemu/boot", isa_name(isa));
    char rm_cmd[PATH_MAX + 32];
    snprintf(rm_cmd, sizeof(rm_cmd), "rm -rf '%s'", work);
    run_sh(rm_cmd);

    char esp[PATH_MAX];
    char efi_dir[PATH_MAX];
    char kern_dir[PATH_MAX];
    snprintf(esp, sizeof(esp), "%s/esp", work);
    snprintf(efi_dir, sizeof(efi_dir), "%s/EFI/BOOT", esp);
    snprintf(kern_dir, sizeof(kern_dir), "%s/boot/kernel", esp);
    if (!mkdir_p(efi_dir) || !mkdir_p(kern_dir)) {
        return 1;
    }

    char src_efi[PATH_MAX];
    char dst_efi[PATH_MAX];
    char src_boot[PATH_MAX];
    char dst_boot[PATH_MAX];
    char src_kern[PATH_MAX];
    char dst_kern[PATH_MAX];
    snprintf(src_efi, sizeof(src_efi), "%s/loader.efi", fb.loader_dir);
    snprintf(dst_efi, sizeof(dst_efi), "%s/%s", efi_dir, efi_boot_filename(isa));
    snprintf(src_boot, sizeof(src_boot), "%s/boot", fb.loader_dir);
    snprintf(dst_boot, sizeof(dst_boot), "%s/boot", esp);
    snprintf(src_kern, sizeof(src_kern), "build/%s/image/kernel", isa_name(isa));
    snprintf(dst_kern, sizeof(dst_kern), "%s/kernel", kern_dir);

    if (!copy_file(src_efi, dst_efi, 0755) || !copy_tree(src_boot, dst_boot) ||
        !copy_file(src_kern, dst_kern, 0755)) {
        fprintf(stderr, "error: failed to populate ESP for %s\n", isa_name(isa));
        return 1;
    }

    static const char k_loader_conf[] =
        "autoboot_delay=\"-1\"\n"
        "beastie_disable=\"YES\"\n"
        "loader_color=\"NO\"\n"
        "boot_serial=\"YES\"\n";
    char lconf[PATH_MAX];
    snprintf(lconf, sizeof(lconf), "%s/boot/loader.conf", esp);
    if (!write_file_all(lconf, k_loader_conf, strlen(k_loader_conf))) {
        return 1;
    }

    char drive[PATH_MAX + 64];
    snprintf(drive, sizeof(drive), "read-only=on,file=fat:'%s'", esp);
    printf("==> booting ModernBSD on %s via FreeBSD loader.efi%s\n", isa_name(isa),
           fb.is_shared_cache ? " (cached)" : "");

    char *serial = nullptr;
    int timeout = (isa == ISA_AMD64) ? 60 : 120;
    bool ok = run_qemu_until(isa, work, drive, nullptr, "MB_BOOT_OK", timeout, &serial);
    if (serial != nullptr) {
        const char *banner = strstr(serial, "ModernBSD M0");
        printf("%s\n", banner != nullptr ? banner : serial);
        free(serial);
    }
    return ok ? 0 : 1;
}

int cmd_boot(int argc, char **argv) {
    if (cmd_check() != 0) {
        return 1;
    }
    if (argc == 0) {
        for (int i = 0; i < 3; i++) {
            if (boot_one_isa((mb_isa_t)i) != 0) {
                return 1;
            }
        }
        return 0;
    }
    for (int i = 0; i < argc; i++) {
        mb_isa_t isa;
        if (!parse_isa(argv[i], &isa)) {
            fprintf(stderr, "error: unknown ISA '%s'\n", argv[i]);
            return 1;
        }
        if (boot_one_isa(isa) != 0) {
            return 1;
        }
    }
    return 0;
}

typedef struct {
    char *key;
    char *line;
    size_t seq;
} mf_entry_t;

static int mf_cmp(const void *a, const void *b) {
    const mf_entry_t *ea = a;
    const mf_entry_t *eb = b;
    int c = strcmp(ea->key, eb->key);
    if (c != 0) {
        return c;
    }
    return (ea->seq < eb->seq) ? -1 : (ea->seq > eb->seq ? 1 : 0);
}

static bool write_dedup_manifest(const char *metalog_src, const char *extra_lines,
                                 const char *manifest_dst) {
    char *raw = nullptr;
    if (!read_file_all(metalog_src, &raw, nullptr)) {
        return false;
    }
    size_t raw_len = strlen(raw);
    size_t extra_len = extra_lines != nullptr ? strlen(extra_lines) : 0;
    char *combined = malloc(raw_len + extra_len + 2);
    if (combined == nullptr) {
        free(raw);
        return false;
    }
    memcpy(combined, raw, raw_len);
    combined[raw_len] = '\n';
    if (extra_len > 0) {
        memcpy(combined + raw_len + 1, extra_lines, extra_len);
    }
    combined[raw_len + 1 + extra_len] = '\0';
    free(raw);

    size_t cap = 16384;
    size_t len = 0;
    mf_entry_t *arr = malloc(cap * sizeof(*arr));
    if (arr == nullptr) {
        free(combined);
        return false;
    }

    char *p = combined;
    size_t seq = 0;
    while (*p != '\0') {
        char *nl = strchr(p, '\n');
        if (nl != nullptr) {
            *nl = '\0';
        }
        if (p[0] != '\0' && p[0] != '#') {
            char *sp = strchr(p, ' ');
            if (sp != nullptr) {
                if (len == cap) {
                    cap *= 2;
                    mf_entry_t *next = realloc(arr, cap * sizeof(*arr));
                    if (next == nullptr) {
                        free(arr);
                        free(combined);
                        return false;
                    }
                    arr = next;
                }
                size_t klen = (size_t)(sp - p);
                char *key = malloc(klen + 1);
                if (key == nullptr) {
                    free(arr);
                    free(combined);
                    return false;
                }
                memcpy(key, p, klen);
                key[klen] = '\0';
                arr[len++] = (mf_entry_t){ .key = key, .line = p, .seq = seq++ };
            }
        }
        if (nl == nullptr) {
            break;
        }
        p = nl + 1;
    }

    qsort(arr, len, sizeof(*arr), mf_cmp);

    FILE *out = fopen(manifest_dst, "wb");
    if (out == nullptr) {
        for (size_t i = 0; i < len; i++) {
            free(arr[i].key);
        }
        free(arr);
        free(combined);
        return false;
    }
    fprintf(out, "#mtree 2.0\n");
    for (size_t i = 0; i < len; i++) {
        /* Keep only the last entry for duplicate keys (highest seq). */
        if (i + 1 < len && strcmp(arr[i].key, arr[i + 1].key) == 0) {
            continue;
        }
        fprintf(out, "%s\n", arr[i].line);
    }
    bool ok = fclose(out) == 0;
    for (size_t i = 0; i < len; i++) {
        free(arr[i].key);
    }
    free(arr);
    free(combined);
    return ok;
}

/* Build a GPT+ESP+UFS2 disk image from stock FreeBSD oracle with extra files injected. */
static bool make_oracle_disk(mb_isa_t isa, const freebsd_paths_t *fb, const char *work_dir,
                             const char *runner_path, const char *script_path,
                             const char *extra_loader_conf, const char *free_space,
                             const char *extra_manifest_lines, char *disk_out, size_t disk_sz) {
    char cwd[PATH_MAX];
    if (getcwd(cwd, sizeof(cwd)) == nullptr) {
        return false;
    }
    char work_abs[PATH_MAX];
    snprintf(work_abs, sizeof(work_abs), "%s/%s", cwd, work_dir);

    char esp_efi_dir[PATH_MAX];
    snprintf(esp_efi_dir, sizeof(esp_efi_dir), "%s/esp/EFI/BOOT", work_abs);
    if (!mkdir_p(esp_efi_dir)) {
        return false;
    }
    char src_efi[PATH_MAX];
    char dst_efi[PATH_MAX];
    snprintf(src_efi, sizeof(src_efi), "%s/root/boot/loader.efi", fb->oracle_dir);
    snprintf(dst_efi, sizeof(dst_efi), "%s/%s", esp_efi_dir, efi_boot_filename(isa));
    if (!copy_file(src_efi, dst_efi, 0755)) {
        fprintf(stderr, "error: missing oracle loader %s\n", src_efi);
        return false;
    }

    char lconf_buf[1024];
    snprintf(lconf_buf, sizeof(lconf_buf),
             "autoboot_delay=\"-1\"\n"
             "beastie_disable=\"YES\"\n"
             "loader_color=\"NO\"\n"
             "boot_serial=\"YES\"\n"
             "vfs.root.mountfrom=\"ufs:/dev/gpt/root\"\n"
             "init_script=\"/mb/run\"\n"
             "%s",
             extra_loader_conf != nullptr ? extra_loader_conf : "");
    char lconf_path[PATH_MAX];
    snprintf(lconf_path, sizeof(lconf_path), "%s/loader.conf", work_abs);
    if (!write_file_all(lconf_path, lconf_buf, strlen(lconf_buf))) {
        return false;
    }

    char extra_buf[8192];
    size_t pos = 0;
    pos += (size_t)snprintf(extra_buf + pos, sizeof(extra_buf) - pos,
                            "./mb type=dir uname=root gname=wheel mode=0755\n");
    if (runner_path != nullptr) {
        char r_abs[PATH_MAX];
        if (realpath(runner_path, r_abs) == nullptr) {
            snprintf(r_abs, sizeof(r_abs), "%s", runner_path);
        }
        pos += (size_t)snprintf(extra_buf + pos, sizeof(extra_buf) - pos,
                                "./mb/run type=file uname=root gname=wheel mode=0755 contents=%s\n",
                                r_abs);
    }
    if (script_path != nullptr) {
        char s_abs[PATH_MAX];
        if (realpath(script_path, s_abs) == nullptr) {
            snprintf(s_abs, sizeof(s_abs), "%s", script_path);
        }
        pos += (size_t)snprintf(extra_buf + pos, sizeof(extra_buf) - pos,
                                "./mb/script type=file uname=root gname=wheel mode=0644 contents=%s\n",
                                s_abs);
    }
    pos += (size_t)snprintf(
        extra_buf + pos, sizeof(extra_buf) - pos,
        "./boot/loader.conf type=file uname=root gname=wheel mode=0644 contents=%s\n", lconf_path);
    if (extra_manifest_lines != nullptr) {
        snprintf(extra_buf + pos, sizeof(extra_buf) - pos, "%s", extra_manifest_lines);
    }

    char metalog_src[PATH_MAX];
    char manifest_dst[PATH_MAX];
    snprintf(metalog_src, sizeof(metalog_src), "%s/METALOG", fb->oracle_dir);
    snprintf(manifest_dst, sizeof(manifest_dst), "%s/manifest", work_abs);
    if (!write_dedup_manifest(metalog_src, extra_buf, manifest_dst)) {
        fprintf(stderr, "error: cannot build manifest from %s\n", metalog_src);
        return false;
    }

    char cmd[4096];
    snprintf(cmd, sizeof(cmd),
             "{ cd '%s/root' && "
             "'%s/makefs' -t msdos -o fat_type=16,sectors_per_cluster=1 -s 32m '%s/esp.img' '%s/esp' && "
             "'%s/makefs' -t ffs -B little -Z -o version=2,label=root -b %s -N '%s/root/etc' "
             "'%s/root.img' '%s' && "
             "'%s/mkimg' -s gpt -f raw -p efi/esp:='%s/esp.img' -p freebsd-ufs/root:='%s/root.img' "
             "-o '%s/disk.img' && rm -f '%s/root.img' '%s/esp.img'; } > '%s/image.log' 2>&1",
             fb->oracle_dir, fb->host_tools_dir, work_abs, work_abs, fb->host_tools_dir,
             free_space, fb->oracle_dir, work_abs, manifest_dst, fb->host_tools_dir, work_abs,
             work_abs, work_abs, work_abs, work_abs, work_abs);
    if (run_sh(cmd) != 0) {
        fprintf(stderr, "error: failed to construct oracle disk image (see %s/image.log)\n",
                work_abs);
        return false;
    }

    snprintf(disk_out, disk_sz, "%s/disk.img", work_abs);
    return true;
}

static bool extract_transcript(const char *serial, char **out_body, int *out_status) {
    static const char k_begin[] = "===MB_BEGIN===\n";
    static const char k_end[] = "===MB_END ";
    const char *b = strstr(serial, k_begin);
    if (b == nullptr) {
        /* Handle \r\n line endings from serial console. */
        static const char k_begin_cr[] = "===MB_BEGIN===\r\n";
        b = strstr(serial, k_begin_cr);
        if (b == nullptr) {
            return false;
        }
        b += strlen(k_begin_cr);
    } else {
        b += strlen(k_begin);
    }
    const char *e = strstr(b, k_end);
    if (e == nullptr) {
        return false;
    }
    const char *st_str = e + strlen(k_end);
    int st = atoi(st_str);

    /* Strip \r for clean cross-platform transcript comparison. */
    size_t raw_len = (size_t)(e - b);
    char *clean = malloc(raw_len + 1);
    if (clean == nullptr) {
        return false;
    }
    size_t o = 0;
    for (size_t i = 0; i < raw_len; i++) {
        if (b[i] != '\r') {
            clean[o++] = b[i];
        }
    }
    clean[o] = '\0';
    *out_body = clean;
    if (out_status != nullptr) {
        *out_status = st;
    }
    return true;
}

static int run_oracle_one(mb_isa_t isa, const char *script_path, char **out_transcript,
                          int *out_status) {
    freebsd_paths_t fb = {};
    if (!freebsd_ensure_oracle(isa, &fb)) {
        return 1;
    }

    char work[PATH_MAX];
    snprintf(work, sizeof(work), "build/%s/qemu/oracle", isa_name(isa));
    char rm_cmd[PATH_MAX + 32];
    snprintf(rm_cmd, sizeof(rm_cmd), "rm -rf '%s'", work);
    run_sh(rm_cmd);
    if (!mkdir_p(work)) {
        return 1;
    }

    static const char k_runner[] =
        "#!/rescue/sh\n"
        "export PATH=/rescue:/sbin:/bin:/usr/sbin:/usr/bin\n"
        "sysctl -q kern.consmute=1 2>/dev/null || true\n"
        "printf '===MB_BEGIN===\\n'\n"
        "/rescue/sh /mb/script 2>&1\n"
        "rc=$?\n"
        "printf '===MB_END %d===\\n' \"$rc\"\n"
        "sysctl -q kern.consmute=0 2>/dev/null || true\n"
        "exit 0\n";

    char runner_path[PATH_MAX];
    snprintf(runner_path, sizeof(runner_path), "%s/run.sh", work);
    if (!write_file_all(runner_path, k_runner, strlen(k_runner))) {
        return 1;
    }

    char disk[PATH_MAX];
    if (!make_oracle_disk(isa, &fb, work, runner_path, script_path,
                          "init_shell=\"/rescue/sh\"\n", "10%", nullptr, disk, sizeof(disk))) {
        return 1;
    }

    char drive[PATH_MAX + 64];
    snprintf(drive, sizeof(drive), "snapshot=on,file='%s'", disk);
    printf("==> running oracle (%s) on %s%s\n", isa_name(isa), script_path,
           fb.is_shared_cache ? " (cached)" : "");

    char *serial = nullptr;
    int timeout = (isa == ISA_AMD64) ? 120 : 240;
    bool ok = run_qemu_until(isa, work, drive, nullptr, "===MB_END ", timeout, &serial);
    if (!ok || serial == nullptr) {
        free(serial);
        return 1;
    }

    char *body = nullptr;
    int st = -1;
    if (!extract_transcript(serial, &body, &st)) {
        fprintf(stderr, "error: failed to parse oracle transcript on %s\n", isa_name(isa));
        free(serial);
        return 1;
    }
    free(serial);

    if (out_transcript != nullptr) {
        *out_transcript = body;
        if (out_status != nullptr) {
            *out_status = st;
        }
    } else {
        printf("--- oracle %s (exit %d) ---\n%s", isa_name(isa), st, body);
        free(body);
    }
    return 0;
}

int cmd_oracle(int argc, char **argv) {
    const char *script = (argc >= 1) ? argv[0] : "tests/oracle/shell.sh";
    if (!file_exists(script)) {
        fprintf(stderr, "error: script '%s' not found\n", script);
        return 1;
    }
    if (argc <= 1) {
        for (int i = 0; i < 3; i++) {
            if (run_oracle_one((mb_isa_t)i, script, nullptr, nullptr) != 0) {
                return 1;
            }
        }
        return 0;
    }
    for (int i = 1; i < argc; i++) {
        mb_isa_t isa;
        if (!parse_isa(argv[i], &isa)) {
            fprintf(stderr, "error: unknown ISA '%s'\n", argv[i]);
            return 1;
        }
        if (run_oracle_one(isa, script, nullptr, nullptr) != 0) {
            return 1;
        }
    }
    return 0;
}

int cmd_compare(int argc, char **argv) {
    const char *script = (argc >= 1) ? argv[0] : "tests/oracle/shell.sh";
    if (!file_exists(script)) {
        fprintf(stderr, "error: script '%s' not found\n", script);
        return 1;
    }
    mb_isa_t isa = ISA_AMD64;
    if (argc >= 2 && !parse_isa(argv[1], &isa)) {
        fprintf(stderr, "error: unknown ISA '%s'\n", argv[1]);
        return 1;
    }
    char *oracle_body = nullptr;
    int oracle_status = -1;
    if (run_oracle_one(isa, script, &oracle_body, &oracle_status) != 0) {
        return 1;
    }
    printf("oracle (%s) succeeded (exit %d, %zu bytes). "
           "ModernBSD userland execution arrives in M2; M0 kernel boot verified via ./mb boot.\n",
           isa_name(isa), oracle_status, strlen(oracle_body));
    free(oracle_body);
    return 0;
}

int cmd_measure(int argc, char **argv) {
    bool local_only = false;
    mb_isa_t target_isas[3];
    int n_isas = 0;

    for (int i = 0; i < argc; i++) {
        if (strcmp(argv[i], "--local") == 0) {
            local_only = true;
            continue;
        }
        mb_isa_t isa;
        if (!parse_isa(argv[i], &isa)) {
            fprintf(stderr, "error: unknown argument '%s'\n", argv[i]);
            return 1;
        }
        target_isas[n_isas++] = isa;
    }
    if (n_isas == 0) {
        target_isas[0] = ISA_AMD64;
        n_isas = 1;
    }

    for (int idx = 0; idx < n_isas; idx++) {
        mb_isa_t isa = target_isas[idx];
        freebsd_paths_t fb = {};
        if (!freebsd_ensure_oracle(isa, &fb)) {
            return 1;
        }
        char work[PATH_MAX];
        snprintf(work, sizeof(work), "build/%s/qemu/measure", isa_name(isa));
        char rm_cmd[PATH_MAX + 32];
        snprintf(rm_cmd, sizeof(rm_cmd), "rm -rf '%s'", work);
        run_sh(rm_cmd);
        if (!mkdir_p(work)) {
            return 1;
        }

        char cwd[PATH_MAX];
        if (getcwd(cwd, sizeof(cwd)) == nullptr) {
            return 1;
        }
        char extra_mf[4096];
        snprintf(extra_mf, sizeof(extra_mf),
                 "./mb/contract.d type=file uname=root gname=wheel mode=0644 contents=%s/tests/measure/contract.d\n"
                 "./mb/scenario type=file uname=root gname=wheel mode=0755 contents=%s/tests/measure/%s\n"
                 "./etc/rc.conf type=file uname=root gname=wheel mode=0644 contents=%s/tests/measure/rc.conf\n"
                 "./etc/rc.local type=file uname=root gname=wheel mode=0755 contents=%s/tests/measure/rc.local\n"
                 "./etc/fstab type=file uname=root gname=wheel mode=0644 contents=%s/tests/measure/fstab\n",
                 cwd, cwd, local_only ? "scenario-local.sh" : "scenario.sh", cwd, cwd, cwd);

        char disk[PATH_MAX];
        if (!make_oracle_disk(isa, &fb, work, "tests/measure/start.sh", nullptr,
                              "dtraceall_load=\"YES\"\n", "256m", extra_mf, disk, sizeof(disk))) {
            return 1;
        }

        char results_tar[PATH_MAX];
        snprintf(results_tar, sizeof(results_tar), "%s/%s/results.tar", cwd, work);
        if (!write_file_all(results_tar, "", 0) || truncate(results_tar, 32 * 1024 * 1024) != 0) {
            return 1;
        }

        char drive[PATH_MAX + 64];
        snprintf(drive, sizeof(drive), "snapshot=on,file='%s'", disk);
        char extra_q[PATH_MAX + 256];
        snprintf(extra_q, sizeof(extra_q),
                 "-drive if=none,id=results,format=raw,file='%s' -device virtio-blk-pci,drive=results%s",
                 results_tar,
                 local_only ? "" : " -netdev user,id=net -device virtio-net-pci,netdev=net");

        printf("==> running DTrace contract measurement on %s (%s)\n", isa_name(isa),
               local_only ? "local verification" : "full scenario");
        char *serial = nullptr;
        int timeout = (isa == ISA_AMD64) ? 240 : 600;
        bool ok = run_qemu_until(isa, work, drive, extra_q, "===MB_END ", timeout, &serial);
        if (!ok || serial == nullptr) {
            free(serial);
            return 1;
        }
        char *body = nullptr;
        int st = -1;
        if (!extract_transcript(serial, &body, &st)) {
            free(serial);
            return 1;
        }
        printf("--- measure %s (exit %d) ---\n%s", isa_name(isa), st, body);
        free(body);
        free(serial);

        char extract_cmd[PATH_MAX * 2 + 128];
        snprintf(extract_cmd, sizeof(extract_cmd),
                 "mkdir -p '%s/%s/results' && tar -xf '%s' -C '%s/%s/results'", cwd, work,
                 results_tar, cwd, work);
        if (run_sh(extract_cmd) != 0) {
            fprintf(stderr, "error: failed to unpack DTrace results from %s\n", results_tar);
            return 1;
        }
        printf("measure (%s): DTrace results unpacked to %s/results\n", isa_name(isa), work);
    }
    return 0;
}
