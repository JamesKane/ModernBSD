/* SPDX-License-Identifier: BSD-2-Clause */
/* Copyright (c) 2026, James R Kane */
/*
 * QEMU UEFI boot, stock FreeBSD oracle runner, transcript comparison, and
 * DTrace contract measurement harness (`./mb boot`, `oracle`, `compare`, `measure`).
 */

#include "mb.h"

#include <errno.h>
#include <fcntl.h>
#include <poll.h>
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
                strstr(content, "db>") != nullptr ||
                strstr(content, "No bootable option") != nullptr ||
                strstr(content, "Fatal error '") != nullptr) {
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
    static const char k_begin[] = "===MB_BEGIN===";
    static const char k_end[] = "===MB_END ";
    const char *b = strstr(serial, k_begin);
    if (b == nullptr) {
        return false;
    }
    b += strlen(k_begin);
    while (*b == '\r') {
        b++;
    }
    if (*b == '\n') {
        b++;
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
        "mount -u -w / 2>/dev/null || true\n"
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

/* Build a 64 MiB FAT32 ESP image containing ModernBSD kernel + loader.efi + mfs_root rootfs.tar. */
static bool build_modernbsd_userland_esp(mb_isa_t isa, const freebsd_paths_t *fb,
                                         const char *work_dir, const char *script_path,
                                         bool interactive, char *esp_img_out, size_t esp_img_sz) {
    char esp[PATH_MAX];
    char efi_dir[PATH_MAX];
    char kern_dir[PATH_MAX];
    char rootfs[PATH_MAX];
    snprintf(esp, sizeof(esp), "%s/esp", work_dir);
    snprintf(efi_dir, sizeof(efi_dir), "%s/EFI/BOOT", esp);
    snprintf(kern_dir, sizeof(kern_dir), "%s/boot/kernel", esp);
    snprintf(rootfs, sizeof(rootfs), "%s/rootfs", work_dir);

    char dir_buf[PATH_MAX];
    snprintf(dir_buf, sizeof(dir_buf), "%s/rescue", rootfs);
    if (!mkdir_p(efi_dir) || !mkdir_p(kern_dir) || !mkdir_p(dir_buf)) {
        return false;
    }
    snprintf(dir_buf, sizeof(dir_buf), "%s/bin", rootfs);
    if (!mkdir_p(dir_buf)) {
        return false;
    }
    snprintf(dir_buf, sizeof(dir_buf), "%s/etc", rootfs);
    if (!mkdir_p(dir_buf)) {
        return false;
    }
    snprintf(dir_buf, sizeof(dir_buf), "%s/mb", rootfs);
    if (!mkdir_p(dir_buf)) {
        return false;
    }
    snprintf(dir_buf, sizeof(dir_buf), "%s/dev", rootfs);
    if (!mkdir_p(dir_buf)) {
        return false;
    }
    snprintf(dir_buf, sizeof(dir_buf), "%s/tmp", rootfs);
    if (!mkdir_p(dir_buf)) {
        return false;
    }

    /* Copy unmodified FreeBSD /rescue/rescue and create hardlinks for base utilities. */
    char src_rescue[PATH_MAX];
    char dst_rescue[PATH_MAX];
    snprintf(src_rescue, sizeof(src_rescue), "%s/root/rescue/rescue", fb->oracle_dir);
    snprintf(dst_rescue, sizeof(dst_rescue), "%s/rescue/rescue", rootfs);
    if (!copy_file(src_rescue, dst_rescue, 0755)) {
        fprintf(stderr, "error: missing FreeBSD /rescue/rescue at %s\n", src_rescue);
        return false;
    }

    static const char *const k_rescue_links[] = {
        "init",     "sh",       "sed",      "ls",       "cat",      "id",       "sleep",
        "kill",     "echo",     "test",     "[",        "cp",       "rm",       "mv",
        "mkdir",    "rmdir",    "ln",       "chmod",    "stty",     "dd",       "head",
        "tail",     "ps",       "sync",     "halt",     "reboot",   "pwd",      "expr",
        "realpath", "chown",    "df",       "hostname", "date",     "kenv",     "sysctl",
        "tee",      "chgrp",
    };
    for (size_t i = 0; i < sizeof(k_rescue_links) / sizeof(k_rescue_links[0]); i++) {
        char link_dst[PATH_MAX];
        snprintf(link_dst, sizeof(link_dst), "%s/rescue/%s", rootfs, k_rescue_links[i]);
        (void)unlink(link_dst);
        if (link(dst_rescue, link_dst) != 0) {
            perror("link");
            return false;
        }
    }

    /* Include verbatim FreeBSD dynamic linker + core shared libs + /usr/bin/{uname,grep}. */
    static const struct {
        const char *rel;
        mode_t mode;
    } k_extra_files[] = {
        { "libexec/ld-elf.so.1", 0755 },
        { "lib/libc.so.7", 0644 },
        { "lib/libsys.so.7", 0644 },
        { "usr/lib/libregex.so.1", 0644 },
        { "usr/bin/uname", 0755 },
        { "usr/bin/grep", 0755 },
    };
    static const char *const k_extra_dirs[] = {
        "libexec", "lib", "usr/lib", "usr/bin",
    };
    for (size_t i = 0; i < sizeof(k_extra_dirs) / sizeof(k_extra_dirs[0]); i++) {
        snprintf(dir_buf, sizeof(dir_buf), "%s/%s", rootfs, k_extra_dirs[i]);
        if (!mkdir_p(dir_buf)) {
            return false;
        }
    }
    for (size_t i = 0; i < sizeof(k_extra_files) / sizeof(k_extra_files[0]); i++) {
        char s[PATH_MAX];
        char d[PATH_MAX];
        snprintf(s, sizeof(s), "%s/root/%s", fb->oracle_dir, k_extra_files[i].rel);
        snprintf(d, sizeof(d), "%s/%s", rootfs, k_extra_files[i].rel);
        if (!copy_file(s, d, k_extra_files[i].mode)) {
            fprintf(stderr, "error: missing FreeBSD file %s\n", s);
            return false;
        }
    }

    /* /bin/sh -> /rescue/sh symlink (required by FreeBSD /rescue/init). */
    char bin_sh[PATH_MAX];
    snprintf(bin_sh, sizeof(bin_sh), "%s/bin/sh", rootfs);
    (void)unlink(bin_sh);
    if (symlink("/rescue/sh", bin_sh) != 0) {
        perror("symlink");
        return false;
    }

    /* Copy verbatim FreeBSD /etc/shells. */
    char src_shells[PATH_MAX];
    char dst_shells[PATH_MAX];
    snprintf(src_shells, sizeof(src_shells), "%s/root/etc/shells", fb->oracle_dir);
    snprintf(dst_shells, sizeof(dst_shells), "%s/etc/shells", rootfs);
    if (!copy_file(src_shells, dst_shells, 0644)) {
        fprintf(stderr, "error: missing FreeBSD /etc/shells at %s\n", src_shells);
        return false;
    }

    /* Populate /mb/script and /etc/rc for scripted comparison runs. */
    if (script_path != nullptr) {
        char dst_script[PATH_MAX];
        snprintf(dst_script, sizeof(dst_script), "%s/mb/script", rootfs);
        if (!copy_file(script_path, dst_script, 0644)) {
            return false;
        }
        static const char k_rc[] =
            "#!/rescue/sh\n"
            "export PATH=/rescue:/sbin:/bin:/usr/sbin:/usr/bin\n"
            "printf '===MB_BEGIN===\\n'\n"
            "/rescue/sh /mb/script 2>&1\n"
            "rc=$?\n"
            "printf '===MB_END %d===\\n' \"$rc\"\n"
            "exit 0\n";
        char dst_rc[PATH_MAX];
        snprintf(dst_rc, sizeof(dst_rc), "%s/etc/rc", rootfs);
        if (!write_file_all(dst_rc, k_rc, strlen(k_rc)) || chmod(dst_rc, 0755) != 0) {
            return false;
        }
    }

    /* Populate ESP: loader.efi, /boot support files, ModernBSD kernel, /boot/rootfs.tar. */
    char src_efi[PATH_MAX];
    char dst_efi[PATH_MAX];
    char src_boot[PATH_MAX];
    char dst_boot[PATH_MAX];
    char src_kern[PATH_MAX];
    char dst_kern[PATH_MAX];
    snprintf(src_efi, sizeof(src_efi), "%s/loader.efi", fb->loader_dir);
    snprintf(dst_efi, sizeof(dst_efi), "%s/%s", efi_dir, efi_boot_filename(isa));
    snprintf(src_boot, sizeof(src_boot), "%s/boot", fb->loader_dir);
    snprintf(dst_boot, sizeof(dst_boot), "%s/boot", esp);
    snprintf(src_kern, sizeof(src_kern), "build/%s/image/kernel", isa_name(isa));
    snprintf(dst_kern, sizeof(dst_kern), "%s/kernel", kern_dir);

    if (!copy_file(src_efi, dst_efi, 0755) || !copy_tree(src_boot, dst_boot) ||
        !copy_file(src_kern, dst_kern, 0755)) {
        fprintf(stderr, "error: failed to populate ESP for %s\n", isa_name(isa));
        return false;
    }

    char tar_dst[PATH_MAX];
    snprintf(tar_dst, sizeof(tar_dst), "%s/boot/rootfs.tar", esp);
    char tar_cmd[PATH_MAX * 2 + 128];
    snprintf(tar_cmd, sizeof(tar_cmd), "tar --format=ustar -cf '%s' -C '%s' .", tar_dst, rootfs);
    if (run_sh(tar_cmd) != 0) {
        fprintf(stderr, "error: failed to build ustar rootfs.tar\n");
        return false;
    }

    char lconf_buf[1024];
    snprintf(lconf_buf, sizeof(lconf_buf),
             "autoboot_delay=\"-1\"\n"
             "beastie_disable=\"YES\"\n"
             "loader_color=\"NO\"\n"
             "boot_serial=\"YES\"\n"
             "rootfs_load=\"YES\"\n"
             "rootfs_type=\"mfs_root\"\n"
             "rootfs_name=\"/boot/rootfs.tar\"\n"
             "%s",
             interactive ? "modernbsd.interactive=\"1\"\n" : "");
    char lconf[PATH_MAX];
    snprintf(lconf, sizeof(lconf), "%s/boot/loader.conf", esp);
    if (!write_file_all(lconf, lconf_buf, strlen(lconf_buf))) {
        return false;
    }

    char esp_part[PATH_MAX];
    snprintf(esp_part, sizeof(esp_part), "%s/esp.img", work_dir);
    snprintf(esp_img_out, esp_img_sz, "%s/disk.img", work_dir);
    char mkfs_cmd[PATH_MAX * 4 + 256];
    snprintf(mkfs_cmd, sizeof(mkfs_cmd),
             "{ '%s/makefs' -t msdos -o fat_type=32,sectors_per_cluster=1 -s 48m '%s' '%s' && "
             "'%s/mkimg' -s gpt -f raw -p efi/esp:='%s' -o '%s' && rm -f '%s'; } "
             "> '%s/esp.log' 2>&1",
             fb->host_tools_dir, esp_part, esp, fb->host_tools_dir, esp_part, esp_img_out,
             esp_part, work_dir);
    if (run_sh(mkfs_cmd) != 0) {
        fprintf(stderr, "error: makefs/mkimg failed building ESP image (see %s/esp.log)\n",
                work_dir);
        return false;
    }
    return true;
}

static int run_modernbsd_script(mb_isa_t isa, const char *script_path, char **out_transcript,
                                int *out_status) {
    if (build_one_isa(isa_name(isa)) != 0) {
        return 1;
    }
    freebsd_paths_t fb = {};
    if (!freebsd_ensure_loader(isa, &fb) || !freebsd_ensure_oracle(isa, &fb)) {
        return 1;
    }

    char work[PATH_MAX];
    snprintf(work, sizeof(work), "build/%s/qemu/modernbsd", isa_name(isa));
    char rm_cmd[PATH_MAX + 32];
    snprintf(rm_cmd, sizeof(rm_cmd), "rm -rf '%s'", work);
    run_sh(rm_cmd);
    if (!mkdir_p(work)) {
        return 1;
    }

    char esp_img[PATH_MAX];
    if (!build_modernbsd_userland_esp(isa, &fb, work, script_path, false, esp_img,
                                      sizeof(esp_img))) {
        return 1;
    }

    char drive[PATH_MAX + 64];
    snprintf(drive, sizeof(drive), "read-only=on,file='%s'", esp_img);
    printf("==> running ModernBSD (%s) on %s\n", isa_name(isa), script_path);

    char *serial = nullptr;
    int timeout = (isa == ISA_AMD64) ? 90 : 180;
    bool ok = run_qemu_until(isa, work, drive, nullptr, "===MB_END ", timeout, &serial);
    if (!ok || serial == nullptr) {
        if (serial != nullptr) {
            fprintf(stderr, "--- ModernBSD %s serial tail ---\n%s\n", isa_name(isa), serial);
            free(serial);
        }
        return 1;
    }

    char *body = nullptr;
    int st = -1;
    if (!extract_transcript(serial, &body, &st)) {
        fprintf(stderr, "error: failed to parse ModernBSD transcript on %s\n%s\n", isa_name(isa),
                serial);
        free(serial);
        return 1;
    }
    free(serial);
    *out_transcript = body;
    *out_status = st;
    return 0;
}

static int compare_one_isa(mb_isa_t isa, const char *script_path) {
    char *oracle_body = nullptr;
    int oracle_status = -1;
    if (run_oracle_one(isa, script_path, &oracle_body, &oracle_status) != 0) {
        return 1;
    }

    char *mb_body = nullptr;
    int mb_status = -1;
    if (run_modernbsd_script(isa, script_path, &mb_body, &mb_status) != 0) {
        free(oracle_body);
        return 1;
    }

    bool match = (oracle_status == mb_status) && (strcmp(oracle_body, mb_body) == 0);
    if (!match) {
        fprintf(stderr, "MISMATCH on %s for %s (oracle exit=%d, modernbsd exit=%d)\n",
                isa_name(isa), script_path, oracle_status, mb_status);
        char opath[PATH_MAX];
        char mpath[PATH_MAX];
        snprintf(opath, sizeof(opath), "build/%s/qemu/oracle_transcript.txt", isa_name(isa));
        snprintf(mpath, sizeof(mpath), "build/%s/qemu/modernbsd_transcript.txt", isa_name(isa));
        write_file_all(opath, oracle_body, strlen(oracle_body));
        write_file_all(mpath, mb_body, strlen(mb_body));
        char diff_cmd[PATH_MAX * 2 + 64];
        snprintf(diff_cmd, sizeof(diff_cmd), "diff -u '%s' '%s' || true", opath, mpath);
        run_sh(diff_cmd);
        free(oracle_body);
        free(mb_body);
        return 1;
    }

    printf("compare (%s, %s): EXACT MATCH (exit %d, %zu bytes)\n", isa_name(isa), script_path,
           mb_status, strlen(mb_body));
    free(oracle_body);
    free(mb_body);
    return 0;
}

int cmd_compare(int argc, char **argv) {
    if (cmd_check() != 0) {
        return 1;
    }
    const char *script = (argc >= 1) ? argv[0] : "tests/oracle/shell.sh";
    if (!file_exists(script)) {
        fprintf(stderr, "error: script '%s' not found\n", script);
        return 1;
    }
    if (argc <= 1) {
        for (int i = 0; i < 3; i++) {
            if (compare_one_isa((mb_isa_t)i, script) != 0) {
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
        if (compare_one_isa(isa, script) != 0) {
            return 1;
        }
    }
    return 0;
}

static bool wait_for_substr(int fd, char *buf, size_t *len, size_t cap, const char *needle,
                            size_t search_from, int timeout_sec) {
    time_t start = time(nullptr);
    while (time(nullptr) - start < timeout_sec) {
        if (*len >= search_from && strstr(buf + search_from, needle) != nullptr) {
            return true;
        }
        if (strstr(buf, "panic:") != nullptr || strstr(buf, "MB_BOOT_FAIL") != nullptr) {
            return false;
        }
        struct pollfd pfd = { .fd = fd, .events = POLLIN };
        int r = poll(&pfd, 1, 100);
        if (r > 0 && (pfd.revents & POLLIN) != 0) {
            if (*len + 1 < cap) {
                ssize_t n = read(fd, buf + *len, cap - 1 - *len);
                if (n > 0) {
                    *len += (size_t)n;
                    buf[*len] = '\0';
                } else if (n == 0) {
                    break;
                }
            }
        }
    }
    return (*len >= search_from && strstr(buf + search_from, needle) != nullptr);
}

static void write_all_fd(int fd, const char *s, size_t n) {
    size_t off = 0;
    while (off < n) {
        ssize_t w = write(fd, s + off, 1);
        if (w <= 0) {
            if (errno == EINTR) {
                continue;
            }
            break;
        }
        off += (size_t)w;
        /* Pace keystrokes (8 ms/byte) so QEMU's 16-byte 16550A RX FIFO never overruns. */
        struct timespec kts = { .tv_sec = 0, .tv_nsec = 8 * 1000 * 1000 };
        nanosleep(&kts, nullptr);
    }
}

static int interactive_one_isa(mb_isa_t isa) {
    if (build_one_isa(isa_name(isa)) != 0) {
        return 1;
    }
    freebsd_paths_t fb = {};
    if (!freebsd_ensure_loader(isa, &fb) || !freebsd_ensure_oracle(isa, &fb)) {
        return 1;
    }

    char work[PATH_MAX];
    snprintf(work, sizeof(work), "build/%s/qemu/interactive", isa_name(isa));
    char rm_cmd[PATH_MAX + 32];
    snprintf(rm_cmd, sizeof(rm_cmd), "rm -rf '%s'", work);
    run_sh(rm_cmd);
    if (!mkdir_p(work)) {
        return 1;
    }

    char esp_img[PATH_MAX];
    if (!build_modernbsd_userland_esp(isa, &fb, work, nullptr, true, esp_img, sizeof(esp_img))) {
        return 1;
    }

    char code_fd[PATH_MAX];
    char vars_fd[PATH_MAX];
    if (!prepare_edk2_flash(isa, work, code_fd, sizeof(code_fd), vars_fd, sizeof(vars_fd))) {
        return 1;
    }

    int in_pipe[2];
    int out_pipe[2];
    if (pipe(in_pipe) != 0 || pipe(out_pipe) != 0) {
        perror("pipe");
        return 1;
    }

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

    char qlog_path[PATH_MAX];
    snprintf(qlog_path, sizeof(qlog_path), "%s/qemu.log", work);
    char cmd[4096];
    snprintf(cmd, sizeof(cmd),
             "exec %s %s -smp 4 -m 2G -display none -monitor none -no-reboot -net none "
             "-drive if=pflash,format=raw,readonly=on,file='%s' "
             "-drive if=pflash,format=raw,file='%s' "
             "-drive if=none,id=disk,format=raw,read-only=on,file='%s' "
             "-device virtio-blk-pci,drive=disk,bootindex=0 "
             "-device virtio-rng-pci -serial stdio 2>'%s'",
             qbin, qmach, code_fd, vars_fd, esp_img, qlog_path);

    printf("==> running interactive typed session on ModernBSD (%s)\n", isa_name(isa));
    pid_t pid = fork();
    if (pid < 0) {
        perror("fork");
        return 1;
    }
    if (pid == 0) {
        dup2(in_pipe[0], STDIN_FILENO);
        dup2(out_pipe[1], STDOUT_FILENO);
        close(in_pipe[0]);
        close(in_pipe[1]);
        close(out_pipe[0]);
        close(out_pipe[1]);
        execl("/bin/sh", "sh", "-c", cmd, (char *)nullptr);
        _exit(127);
    }
    close(in_pipe[0]);
    close(out_pipe[1]);

    size_t cap = 2 * 1024 * 1024;
    char *log = calloc(1, cap);
    size_t len = 0;
    int timeout = (isa == ISA_AMD64) ? 60 : 120;
    bool ok = false;

    /* 1. Wait for FreeBSD /rescue/init single-user shell prompt and hit RETURN. */
    if (!wait_for_substr(out_pipe[0], log, &len, cap, "Enter full pathname of shell", 0, timeout)) {
        fprintf(stderr, "interactive (%s): did not see init single-user prompt\n", isa_name(isa));
        goto done;
    }
    size_t mark = len;
    write_all_fd(in_pipe[1], "\n", 1);

    if (!wait_for_substr(out_pipe[0], log, &len, cap, "# ", mark, 30)) {
        fprintf(stderr, "interactive (%s): did not see # shell prompt\n", isa_name(isa));
        goto done;
    }

    /* 2. Type uname -s & arithmetic command. */
    mark = len;
    const char *cmd1 = "echo \"OK:$(uname -s):$((21 * 2))\"\n";
    write_all_fd(in_pipe[1], cmd1, strlen(cmd1));
    if (!wait_for_substr(out_pipe[0], log, &len, cap, "OK:FreeBSD:42", mark, 20) ||
        !wait_for_substr(out_pipe[0], log, &len, cap, "# ", mark, 20)) {
        fprintf(stderr, "interactive (%s): command 1 failed\n", isa_name(isa));
        goto done;
    }

    /* 3. Test backspace line editing (type 'echo heX<DEL>llo\n'). */
    mark = len;
    const char *cmd2 = "echo heX\x7fllo\n";
    write_all_fd(in_pipe[1], cmd2, strlen(cmd2));
    if (!wait_for_substr(out_pipe[0], log, &len, cap, "\nhello", mark, 20) ||
        !wait_for_substr(out_pipe[0], log, &len, cap, "# ", mark, 20)) {
        fprintf(stderr, "interactive (%s): backspace editing failed\n", isa_name(isa));
        goto done;
    }

    /* 4. Test Ctrl-C SIGINT interrupting foreground sleep 30. */
    mark = len;
    const char *cmd3 = "sleep 30\n";
    write_all_fd(in_pipe[1], cmd3, strlen(cmd3));
    struct timespec pause_ts = { .tv_sec = 0, .tv_nsec = 600 * 1000 * 1000 };
    nanosleep(&pause_ts, nullptr);
    write_all_fd(in_pipe[1], "\x03", 1);
    if (!wait_for_substr(out_pipe[0], log, &len, cap, "^C", mark, 20) ||
        !wait_for_substr(out_pipe[0], log, &len, cap, "# ", mark, 20)) {
        fprintf(stderr, "interactive (%s): Ctrl-C SIGINT did not interrupt sleep\n", isa_name(isa));
        goto done;
    }

    /* 5. Verify shell recovered cleanly after SIGINT. */
    mark = len;
    const char *cmd4 = "echo AFTER_SIGINT_OK\n";
    write_all_fd(in_pipe[1], cmd4, strlen(cmd4));
    if (!wait_for_substr(out_pipe[0], log, &len, cap, "AFTER_SIGINT_OK", mark, 20)) {
        fprintf(stderr, "interactive (%s): post-SIGINT command failed\n", isa_name(isa));
        goto done;
    }

    ok = true;
    printf("interactive (%s): PASSED (init -s, /rescue/sh prompt, echo, backspace, Ctrl-C SIGINT)\n",
           isa_name(isa));

done:
    close(in_pipe[1]);
    close(out_pipe[0]);
    kill(pid, SIGKILL);
    waitpid(pid, nullptr, 0);

    char slog[PATH_MAX];
    snprintf(slog, sizeof(slog), "%s/session.log", work);
    write_file_all(slog, log, len);
    if (!ok) {
        fprintf(stderr, "--- interactive %s session log ---\n%s\n", isa_name(isa), log);
    }
    free(log);
    return ok ? 0 : 1;
}

int cmd_interactive(int argc, char **argv) {
    if (cmd_check() != 0) {
        return 1;
    }
    if (argc == 0) {
        for (int i = 0; i < 3; i++) {
            if (interactive_one_isa((mb_isa_t)i) != 0) {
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
        if (interactive_one_isa(isa) != 0) {
            return 1;
        }
    }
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
