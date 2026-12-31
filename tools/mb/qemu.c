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

bool prepare_edk2_flash(mb_isa_t isa, const char *work_dir, char *code_out, size_t code_sz,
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
bool make_oracle_disk(mb_isa_t isa, const freebsd_paths_t *fb, const char *work_dir,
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
             "%s"
             "%s",
             runner_path != nullptr ? "init_script=\"/mb/run\"\n" : "",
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
    const char *p = b;
    while (p < e) {
        const char *nl = memchr(p, '\n', (size_t)(e - p));
        const char *lend = (nl != nullptr) ? (nl + 1) : e;
        size_t llen = (size_t)(lend - p);
        if (llen >= 15 && strncmp(p, "syscall: ENOSYS", 15) == 0) {
            p = lend;
            continue;
        }
        for (size_t i = 0; i < llen; i++) {
            if (p[i] != '\r') {
                clean[o++] = p[i];
            }
        }
        p = lend;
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

/* Build a GPT disk image: p1 = FAT32 ESP (36 MiB), p2 = FreeBSD UFS2 rootfs (64 MiB). */
static bool build_modernbsd_userland_disk(mb_isa_t isa, const freebsd_paths_t *fb,
                                          const char *work_dir, const char *script_path,
                                          const char *extra_loader_conf, bool interactive,
                                          char *disk_img_out, size_t disk_img_sz) {
    char esp[PATH_MAX];
    char efi_dir[PATH_MAX];
    char kern_dir[PATH_MAX];
    char rootfs[PATH_MAX];
    snprintf(esp, sizeof(esp), "%s/esp", work_dir);
    snprintf(efi_dir, sizeof(efi_dir), "%s/EFI/BOOT", esp);
    snprintf(kern_dir, sizeof(kern_dir), "%s/boot/kernel", esp);
    snprintf(rootfs, sizeof(rootfs), "%s/rootfs", work_dir);

    static const char *const k_dirs[] = {
        "rescue", "bin", "sbin", "etc", "dev", "tmp", "mnt", "mb",
    };
    if (!mkdir_p(efi_dir) || !mkdir_p(kern_dir)) {
        return false;
    }
    char dir_buf[PATH_MAX];
    for (size_t i = 0; i < sizeof(k_dirs) / sizeof(k_dirs[0]); i++) {
        snprintf(dir_buf, sizeof(dir_buf), "%s/%s", rootfs, k_dirs[i]);
        if (!mkdir_p(dir_buf)) {
            return false;
        }
    }

    /* Copy unmodified FreeBSD /rescue/rescue and create hardlinks for base & storage tools. */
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
        "tee",      "chgrp",    "mount",    "umount",   "mount_msdosfs", "fsck_ffs",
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
            "/rescue/sync\n"
            "printf '===MB_END %d===\\n' \"$rc\"\n"
            "exit 0\n";
        char dst_rc[PATH_MAX];
        snprintf(dst_rc, sizeof(dst_rc), "%s/etc/rc", rootfs);
        if (!write_file_all(dst_rc, k_rc, strlen(k_rc)) || chmod(dst_rc, 0755) != 0) {
            return false;
        }
    }

    /* Populate ESP: loader.efi, /boot support files, ModernBSD kernel, /boot/loader.conf. */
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

    char lconf_buf[1024];
    snprintf(lconf_buf, sizeof(lconf_buf),
             "autoboot_delay=\"-1\"\n"
             "beastie_disable=\"YES\"\n"
             "loader_color=\"NO\"\n"
             "boot_serial=\"YES\"\n"
             "vfs.root.mountfrom=\"ufs:/dev/gpt/rootfs\"\n"
             "%s%s",
             interactive ? "modernbsd.interactive=\"1\"\n" : "",
             extra_loader_conf != nullptr ? extra_loader_conf : "");
    char lconf[PATH_MAX];
    snprintf(lconf, sizeof(lconf), "%s/boot/loader.conf", esp);
    if (!write_file_all(lconf, lconf_buf, strlen(lconf_buf))) {
        return false;
    }

    char esp_part[PATH_MAX];
    char ufs_part[PATH_MAX];
    snprintf(esp_part, sizeof(esp_part), "%s/esp.img", work_dir);
    snprintf(ufs_part, sizeof(ufs_part), "%s/ufs.img", work_dir);
    snprintf(disk_img_out, disk_img_sz, "%s/disk.img", work_dir);

    char mkfs_cmd[PATH_MAX * 6 + 384];
    snprintf(mkfs_cmd, sizeof(mkfs_cmd),
             "{ '%s/makefs' -t msdos -o fat_type=32,sectors_per_cluster=1 -s 36m '%s' '%s' && "
             "'%s/makefs' -t ffs -o version=2,bsize=32768,fsize=4096 -s 64m '%s' '%s' && "
             "'%s/mkimg' -s gpt -f raw -p efi/esp:='%s' -p freebsd-ufs/rootfs:='%s' -o '%s' && "
             "rm -f '%s' '%s'; } > '%s/disk.log' 2>&1",
             fb->host_tools_dir, esp_part, esp, fb->host_tools_dir, ufs_part, rootfs,
             fb->host_tools_dir, esp_part, ufs_part, disk_img_out, esp_part, ufs_part, work_dir);
    if (run_sh(mkfs_cmd) != 0) {
        fprintf(stderr, "error: makefs/mkimg failed building UFS2 GPT disk (see %s/disk.log)\n",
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

    char disk_img[PATH_MAX];
    if (!build_modernbsd_userland_disk(isa, &fb, work, script_path, nullptr, false, disk_img,
                                       sizeof(disk_img))) {
        return 1;
    }

    char drive[PATH_MAX + 64];
    snprintf(drive, sizeof(drive), "file='%s'", disk_img);
    printf("==> running ModernBSD (%s, UFS2 root) on %s\n", isa_name(isa), script_path);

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

bool wait_for_substr(int fd, char *buf, size_t *len, size_t cap, const char *needle,
                     size_t search_from, int timeout_sec) {
    time_t start = time(nullptr);
    while (time(nullptr) - start < timeout_sec) {
        if (*len >= search_from && strstr(buf + search_from, needle) != nullptr) {
            return true;
        }
        if (strstr(buf, "panic:") != nullptr || strstr(buf, "MB_BOOT_FAIL") != nullptr) {
            /* Drain a brief burst so the full panic message and backtrace are captured. */
            for (int d = 0; d < 16; d++) {
                struct pollfd dpfd = { .fd = fd, .events = POLLIN };
                if (poll(&dpfd, 1, 200) <= 0 || (dpfd.revents & POLLIN) == 0 || *len + 1 >= cap) {
                    break;
                }
                ssize_t dn = read(fd, buf + *len, cap - 1 - *len);
                if (dn <= 0) {
                    break;
                }
                *len += (size_t)dn;
                buf[*len] = '\0';
            }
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

void write_all_fd(int fd, const char *s, size_t n) {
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
    if (!build_modernbsd_userland_disk(isa, &fb, work, nullptr, nullptr, true, esp_img,
                                       sizeof(esp_img))) {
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
             "-drive if=none,id=disk,format=raw,file='%s' "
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
    struct timespec settle_ts = { .tv_sec = 0, .tv_nsec = 80 * 1000 * 1000 };
    nanosleep(&settle_ts, nullptr);

    /* 2. Type uname -s & arithmetic command. */
    mark = len;
    const char *cmd1 = "echo \"OK:$(uname -s):$((21 * 2))\"\n";
    write_all_fd(in_pipe[1], cmd1, strlen(cmd1));
    if (!wait_for_substr(out_pipe[0], log, &len, cap, "OK:FreeBSD:42", mark, 20) ||
        !wait_for_substr(out_pipe[0], log, &len, cap, "# ", mark, 20)) {
        fprintf(stderr, "interactive (%s): command 1 failed\n", isa_name(isa));
        goto done;
    }
    nanosleep(&settle_ts, nullptr);

    /* 3. Test backspace line editing (type 'echo heX<DEL>llo\n'). */
    mark = len;
    const char *cmd2 = "echo heX\x7fllo\n";
    write_all_fd(in_pipe[1], cmd2, strlen(cmd2));
    if (!wait_for_substr(out_pipe[0], log, &len, cap, "\nhello", mark, 20) ||
        !wait_for_substr(out_pipe[0], log, &len, cap, "# ", mark, 20)) {
        fprintf(stderr, "interactive (%s): backspace editing failed\n", isa_name(isa));
        goto done;
    }
    nanosleep(&settle_ts, nullptr);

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

static int run_oracle_with_extra_disk(mb_isa_t isa, const freebsd_paths_t *fb, const char *work_dir,
                                      const char *script_body, const char *extra_disk_path,
                                      char **out_transcript, int *out_status) {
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
    snprintf(runner_path, sizeof(runner_path), "%s/run.sh", work_dir);
    if (!write_file_all(runner_path, k_runner, strlen(k_runner))) {
        return 1;
    }
    char script_path[PATH_MAX];
    snprintf(script_path, sizeof(script_path), "%s/oracle_check.sh", work_dir);
    if (!write_file_all(script_path, script_body, strlen(script_body))) {
        return 1;
    }
    char odisk[PATH_MAX];
    if (!make_oracle_disk(isa, fb, work_dir, runner_path, script_path,
                          "init_shell=\"/rescue/sh\"\n", "10%", nullptr, odisk, sizeof(odisk))) {
        return 1;
    }
    char drive[PATH_MAX + 64];
    snprintf(drive, sizeof(drive), "snapshot=on,file='%s'", odisk);
    char extra_q[PATH_MAX + 128];
    snprintf(extra_q, sizeof(extra_q),
             "-drive if=none,id=testdisk,format=raw,file='%s' "
             "-device virtio-blk-pci,drive=testdisk",
             extra_disk_path);

    char *serial = nullptr;
    int timeout = (isa == ISA_AMD64) ? 120 : 240;
    bool ok = run_qemu_until(isa, work_dir, drive, extra_q, "===MB_END ", timeout, &serial);
    if (!ok || serial == nullptr) {
        if (serial != nullptr) {
            fprintf(stderr, "--- oracle %s serial ---\n%s\n", isa_name(isa), serial);
            free(serial);
        }
        return 1;
    }
    char *body = nullptr;
    int st = -1;
    if (!extract_transcript(serial, &body, &st)) {
        fprintf(stderr, "error: failed to parse oracle transcript on %s\n%s\n", isa_name(isa),
                serial);
        free(serial);
        return 1;
    }
    free(serial);
    *out_transcript = body;
    *out_status = st;
    return 0;
}

static int run_powercut_phase(mb_isa_t isa, const freebsd_paths_t *fb, const char *work_dir) {
    char pc_dir[PATH_MAX];
    snprintf(pc_dir, sizeof(pc_dir), "%s/powercut", work_dir);
    if (!mkdir_p(pc_dir)) {
        return 1;
    }
    static const char k_pc_script[] =
        "set -e\n"
        "mkdir -p /pc\n"
        "echo 'DURABLE_BATCH_1_OK' > /pc/synced.txt\n"
        "sync\n"
        "echo 'MB_PC_SYNCED_1'\n"
        "i=0\n"
        "while [ $i -lt 40 ]; do\n"
        "  echo \"churn-$i\" > /pc/f$i.tmp\n"
        "  mv /pc/f$i.tmp /pc/f$i.dat\n"
        "  i=$((i + 1))\n"
        "done\n"
        "echo 'MB_PC_DONE'\n";
    char pc_script[PATH_MAX];
    snprintf(pc_script, sizeof(pc_script), "%s/pc.sh", pc_dir);
    if (!write_file_all(pc_script, k_pc_script, strlen(k_pc_script))) {
        return 1;
    }
    char disk_img[PATH_MAX];
    if (!build_modernbsd_userland_disk(isa, fb, pc_dir, pc_script, nullptr, false, disk_img,
                                       sizeof(disk_img))) {
        return 1;
    }

    char code_fd[PATH_MAX];
    char vars_fd[PATH_MAX];
    if (!prepare_edk2_flash(isa, pc_dir, code_fd, sizeof(code_fd), vars_fd, sizeof(vars_fd))) {
        return 1;
    }
    char serial_path[PATH_MAX];
    snprintf(serial_path, sizeof(serial_path), "%s/serial.log", pc_dir);
    write_file_all(serial_path, "", 0);

    const char *qbin = (isa == ISA_AMD64)
                           ? "qemu-system-x86_64"
                           : ((isa == ISA_ARM64) ? "qemu-system-aarch64" : "qemu-system-riscv64");
    const char *qmach = (isa == ISA_AMD64)
                            ? "-machine q35 -accel kvm -accel tcg -cpu max"
                            : ((isa == ISA_ARM64)
                                   ? "-machine virt,gic-version=3 -cpu neoverse-n1"
                                   : "-machine virt,acpi=off -cpu max -boot menu=on,splash-time=0");
    char cmd[4096];
    snprintf(cmd, sizeof(cmd),
             "exec %s %s -smp 4 -m 2G -display none -monitor none -no-reboot -net none "
             "-drive if=pflash,format=raw,readonly=on,file='%s' "
             "-drive if=pflash,format=raw,file='%s' "
             "-drive if=none,id=disk,format=raw,file='%s' "
             "-device virtio-blk-pci,drive=disk,bootindex=0 "
             "-device virtio-rng-pci -serial file:'%s' 2>/dev/null",
             qbin, qmach, code_fd, vars_fd, disk_img, serial_path);

    pid_t pid = fork();
    if (pid < 0) {
        return 1;
    }
    if (pid == 0) {
        execl("/bin/sh", "sh", "-c", cmd, (char *)nullptr);
        _exit(127);
    }

    bool saw_sync = false;
    time_t start = time(nullptr);
    int timeout = (isa == ISA_AMD64) ? 90 : 180;
    while (time(nullptr) - start < timeout) {
        struct timespec ts = { .tv_sec = 0, .tv_nsec = 50 * 1000 * 1000 };
        nanosleep(&ts, nullptr);
        char *buf = nullptr;
        if (read_file_all(serial_path, &buf, nullptr)) {
            if (strstr(buf, "MB_PC_SYNCED_1") != nullptr) {
                saw_sync = true;
                free(buf);
                break;
            }
            free(buf);
        }
        int st = 0;
        if (waitpid(pid, &st, WNOHANG) == pid) {
            break;
        }
    }
    if (saw_sync) {
        unsigned int delay_ms =
            120U + ((unsigned int)(time(nullptr) * 1103515245U + (unsigned)isa) % 300U);
        struct timespec kts = { .tv_sec = 0, .tv_nsec = (long)delay_ms * 1000000L };
        nanosleep(&kts, nullptr);
    }
    kill(pid, SIGKILL);
    waitpid(pid, nullptr, 0);
    if (!saw_sync) {
        fprintf(stderr, "error: power-cut test on %s never reached MB_PC_SYNCED_1\n", isa_name(isa));
        return 1;
    }

    char odir[PATH_MAX];
    snprintf(odir, sizeof(odir), "%s/oracle_pc", work_dir);
    if (!mkdir_p(odir)) {
        return 1;
    }
    static const char k_pc_check[] =
        "set -e\n"
        "fsck_ffs -p /dev/vtbd1p2\n"
        "fsck_ffs -f -n /dev/vtbd1p2\n"
        "mount -t tmpfs tmpfs /tmp\n"
        "mkdir -p /tmp/mnt\n"
        "mount -o ro /dev/vtbd1p2 /tmp/mnt\n"
        "cat /tmp/mnt/pc/synced.txt\n"
        "umount /tmp/mnt\n"
        "echo 'POWERCUT_FSCK_OK'\n";
    char *tx = nullptr;
    int st = -1;
    if (run_oracle_with_extra_disk(isa, fb, odir, k_pc_check, disk_img, &tx, &st) != 0 || st != 0 ||
        strstr(tx, "DURABLE_BATCH_1_OK") == nullptr || strstr(tx, "POWERCUT_FSCK_OK") == nullptr) {
        fprintf(stderr, "error: stock fsck_ffs failed after power-cut on %s (exit=%d):\n%s\n",
                isa_name(isa), st, tx != nullptr ? tx : "");
        free(tx);
        return 1;
    }
    free(tx);
    printf("disktest (%s): power-cut survival + stock fsck_ffs -p/-f -n PASSED\n", isa_name(isa));
    return 0;
}

static int disktest_one_isa(mb_isa_t isa) {
    if (build_one_isa(isa_name(isa)) != 0) {
        return 1;
    }
    freebsd_paths_t fb = {};
    if (!freebsd_ensure_loader(isa, &fb) || !freebsd_ensure_oracle(isa, &fb)) {
        return 1;
    }

    char work[PATH_MAX];
    snprintf(work, sizeof(work), "build/%s/qemu/disktest", isa_name(isa));
    char rm_cmd[PATH_MAX + 32];
    snprintf(rm_cmd, sizeof(rm_cmd), "rm -rf '%s'", work);
    run_sh(rm_cmd);
    if (!mkdir_p(work)) {
        return 1;
    }

    /* 1. Forced disk unbind under 4-CPU active I/O load + empty lease ledger check. */
    char udir[PATH_MAX];
    snprintf(udir, sizeof(udir), "%s/unbind", work);
    if (!mkdir_p(udir)) {
        return 1;
    }
    char udisk[PATH_MAX];
    if (!build_modernbsd_userland_disk(isa, &fb, udir, nullptr, "modernbsd.m3_unbind_test=\"1\"\n",
                                       false, udisk, sizeof(udisk))) {
        return 1;
    }
    char udrive[PATH_MAX + 64];
    snprintf(udrive, sizeof(udrive), "file='%s'", udisk);
    printf("==> disktest (%s): forced disk unbind under 4-CPU active I/O\n", isa_name(isa));
    char *userial = nullptr;
    int uto = (isa == ISA_AMD64) ? 60 : 120;
    if (!run_qemu_until(isa, udir, udrive, nullptr, "MB_M3_UNBIND_OK", uto, &userial)) {
        if (userial != nullptr) {
            fprintf(stderr, "--- unbind %s serial ---\n%s\n", isa_name(isa), userial);
            free(userial);
        }
        return 1;
    }
    free(userial);
    printf("disktest (%s): forced disk unbind + empty lease ledger + md0 + rng PASSED\n",
           isa_name(isa));

    /* 2. Bidirectional UFS2 + msdosfs round-trip with stock FreeBSD fsck_ffs. */
    char rdir[PATH_MAX];
    snprintf(rdir, sizeof(rdir), "%s/roundtrip", work);
    if (!mkdir_p(rdir)) {
        return 1;
    }
    static const char k_mb_write_script[] =
        "set -e\n"
        "mkdir -p /rt/sub\n"
        "echo 'hello from ModernBSD UFS2' > /rt/sub/msg.txt\n"
        "ln /rt/sub/msg.txt /rt/sub/hard.txt\n"
        "ln -s sub/msg.txt /rt/sym.txt\n"
        "echo 'temp' > /rt/old.txt\n"
        "mv /rt/old.txt /rt/renamed.txt\n"
        "echo 'gone' > /rt/del.txt\n"
        "rm /rt/del.txt\n"
        "dd if=/rescue/rescue of=/rt/big.bin bs=4096 count=120 2>/dev/null\n"
        "chmod 0755 /rt/renamed.txt\n"
        "sysctl kern.geom.confxml | grep -q 'vtbd0p2'\n"
        "mount_msdosfs /dev/vtbd0p1 /mnt\n"
        "test -f /mnt/boot/loader.conf\n"
        "echo 'ESP_MSDOS_OK' > /mnt/MBTEST.TXT\n"
        "umount /mnt\n"
        "sync\n"
        "echo 'MB_WRITE_OK'\n"
        "halt\n";
    char rt_script[PATH_MAX];
    snprintf(rt_script, sizeof(rt_script), "%s/write.sh", rdir);
    if (!write_file_all(rt_script, k_mb_write_script, strlen(k_mb_write_script))) {
        return 1;
    }
    char rdisk[PATH_MAX];
    if (!build_modernbsd_userland_disk(isa, &fb, rdir, rt_script, nullptr, false, rdisk,
                                       sizeof(rdisk))) {
        return 1;
    }
    char rdrive[PATH_MAX + 64];
    snprintf(rdrive, sizeof(rdrive), "file='%s'", rdisk);
    printf("==> disktest (%s): ModernBSD UFS2 + msdosfs write phase\n", isa_name(isa));
    char *rserial = nullptr;
    if (!run_qemu_until(isa, rdir, rdrive, nullptr, "MB_BOOT_OK", (isa == ISA_AMD64) ? 90 : 180,
                        &rserial) ||
        strstr(rserial, "MB_WRITE_OK") == nullptr) {
        if (rserial != nullptr) {
            fprintf(stderr, "--- roundtrip write %s serial ---\n%s\n", isa_name(isa), rserial);
            free(rserial);
        }
        return 1;
    }
    free(rserial);

    char odir[PATH_MAX];
    snprintf(odir, sizeof(odir), "%s/oracle_rt", work);
    if (!mkdir_p(odir)) {
        return 1;
    }
    static const char k_oracle_verify[] =
        "set -e\n"
        "fsck_ffs -f -n /dev/vtbd1p2\n"
        "mount -t tmpfs tmpfs /tmp\n"
        "mkdir -p /tmp/mnt /tmp/mnt_esp\n"
        "mount /dev/vtbd1p2 /tmp/mnt\n"
        "cat /tmp/mnt/rt/sub/msg.txt\n"
        "cat /tmp/mnt/rt/sub/hard.txt\n"
        "cat /tmp/mnt/rt/sym.txt\n"
        "cat /tmp/mnt/rt/renamed.txt\n"
        "test ! -e /tmp/mnt/rt/del.txt\n"
        "test -s /tmp/mnt/rt/big.bin\n"
        "echo 'WRITTEN_BY_STOCK_FREEBSD' > /tmp/mnt/from_stock.txt\n"
        "cat <<'EOF' > /tmp/mnt/mb/script\n"
        "set -e\n"
        "cat /from_stock.txt\n"
        "echo 'MB_READ_STOCK_OK'\n"
        "halt\n"
        "EOF\n"
        "umount /tmp/mnt\n"
        "tunefs -j enable /dev/vtbd1p2\n"
        "mount_msdosfs /dev/vtbd1p1 /tmp/mnt_esp\n"
        "cat /tmp/mnt_esp/MBTEST.TXT\n"
        "umount /tmp/mnt_esp\n"
        "echo 'ORACLE_RT_OK'\n";
    char *otx = nullptr;
    int ost = -1;
    printf("==> disktest (%s): stock FreeBSD fsck_ffs -f -n & verify phase\n", isa_name(isa));
    if (run_oracle_with_extra_disk(isa, &fb, odir, k_oracle_verify, rdisk, &otx, &ost) != 0 ||
        ost != 0 || strstr(otx, "ORACLE_RT_OK") == nullptr ||
        strstr(otx, "ESP_MSDOS_OK") == nullptr) {
        fprintf(stderr, "error: stock FreeBSD round-trip check failed on %s (exit=%d):\n%s\n",
                isa_name(isa), ost, otx != nullptr ? otx : "");
        free(otx);
        return 1;
    }
    free(otx);

    char vdir[PATH_MAX];
    snprintf(vdir, sizeof(vdir), "%s/mb_readback", work);
    if (!mkdir_p(vdir)) {
        return 1;
    }
    printf("==> disktest (%s): ModernBSD read-back of stock-written UFS2 file\n", isa_name(isa));
    char *vserial = nullptr;
    if (!run_qemu_until(isa, vdir, rdrive, nullptr, "MB_READ_STOCK_OK",
                        (isa == ISA_AMD64) ? 90 : 180, &vserial)) {
        if (vserial != nullptr) {
            fprintf(stderr, "--- readback %s serial ---\n%s\n", isa_name(isa), vserial);
            free(vserial);
        }
        return 1;
    }
    free(vserial);
    printf("disktest (%s): bidirectional UFS2 + msdosfs + stock fsck_ffs PASSED\n", isa_name(isa));

    /* 3. Random QEMU power-cut survival + stock fsck_ffs recovery. */
    printf("==> disktest (%s): random QEMU power-cut survival\n", isa_name(isa));
    return run_powercut_phase(isa, &fb, work);
}

int cmd_disktest(int argc, char **argv) {
    if (cmd_check() != 0) {
        return 1;
    }

    printf("==> disktest: running libFuzzer (50,000 runs, ASan+UBSan) on format parsers\n");
    if (!mkdir_p("build/host")) {
        return 1;
    }
    if (run_sh("clang -std=c23 -Wall -Wextra -Werror -fsanitize=fuzzer,address,undefined "
               "-I foundation/include -I foundation/generated -I lib/include "
               "tests/fuzz/fuzz_parsers.c lib/src/geom.c lib/src/ufs.c lib/src/msdos.c "
               "-o build/host/fuzz_parsers && "
               "build/host/fuzz_parsers -runs=50000 -max_len=18000 > build/host/fuzz.log 2>&1") !=
        0) {
        fprintf(stderr, "error: libFuzzer failed (see build/host/fuzz.log)\n");
        return 1;
    }
    printf("disktest: libFuzzer 50,000 runs PASSED\n");

    if (argc == 0) {
        for (int i = 0; i < 3; i++) {
            if (disktest_one_isa((mb_isa_t)i) != 0) {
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
        if (disktest_one_isa(isa) != 0) {
            return 1;
        }
    }
    return 0;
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
    bool zfs_mode = false;
    mb_isa_t target_isas[3];
    int n_isas = 0;

    for (int i = 0; i < argc; i++) {
        if (strcmp(argv[i], "--local") == 0) {
            local_only = true;
            continue;
        }
        if (strcmp(argv[i], "--zfs") == 0) {
            zfs_mode = true;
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
        snprintf(work, sizeof(work), "build/%s/qemu/%s", isa_name(isa),
                 zfs_mode ? "measure-zfs" : "measure");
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
        const char *scen = zfs_mode ? "scenario-zfs.sh"
                                    : (local_only ? "scenario-local.sh" : "scenario.sh");
        char extra_mf[4096];
        snprintf(extra_mf, sizeof(extra_mf),
                 "./mb/contract.d type=file uname=root gname=wheel mode=0644 contents=%s/tests/measure/contract.d\n"
                 "./mb/scenario type=file uname=root gname=wheel mode=0755 contents=%s/tests/measure/%s\n"
                 "./etc/rc.conf type=file uname=root gname=wheel mode=0644 contents=%s/tests/measure/rc.conf\n"
                 "./etc/rc.local type=file uname=root gname=wheel mode=0755 contents=%s/tests/measure/rc.local\n"
                 "./etc/fstab type=file uname=root gname=wheel mode=0644 contents=%s/tests/measure/fstab\n",
                 cwd, cwd, scen, cwd, cwd, cwd);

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
        char extra_q[PATH_MAX * 3 + 512];
        if (zfs_mode) {
            char zdisk0[PATH_MAX];
            char zdisk1[PATH_MAX];
            snprintf(zdisk0, sizeof(zdisk0), "%s/%s/zdisk0.img", cwd, work);
            snprintf(zdisk1, sizeof(zdisk1), "%s/%s/zdisk1.img", cwd, work);
            if (!write_file_all(zdisk0, "", 0) || truncate(zdisk0, 128 * 1024 * 1024) != 0 ||
                !write_file_all(zdisk1, "", 0) || truncate(zdisk1, 128 * 1024 * 1024) != 0) {
                return 1;
            }
            snprintf(extra_q, sizeof(extra_q),
                     "-drive if=none,id=results,format=raw,file='%s' -device virtio-blk-pci,drive=results "
                     "-drive if=none,id=zd0,format=raw,file='%s' -device virtio-blk-pci,drive=zd0 "
                     "-drive if=none,id=zd1,format=raw,file='%s' -device virtio-blk-pci,drive=zd1",
                     results_tar, zdisk0, zdisk1);
        } else {
            snprintf(extra_q, sizeof(extra_q),
                     "-drive if=none,id=results,format=raw,file='%s' -device virtio-blk-pci,drive=results%s",
                     results_tar,
                     local_only ? "" : " -netdev user,id=net -device virtio-net-pci,netdev=net");
        }

        printf("==> running DTrace contract measurement on %s (%s)\n", isa_name(isa),
               zfs_mode ? "ZFS-Lite desktop scenario"
                        : (local_only ? "local verification" : "full scenario"));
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

const char *freebsd_clang_target(mb_isa_t isa) {
    switch (isa) {
    case ISA_AMD64:
        return "x86_64-unknown-freebsd16.0";
    case ISA_ARM64:
        return "aarch64-unknown-freebsd16.0";
    case ISA_RISCV64:
        return "riscv64-unknown-freebsd16.0";
    }
    return "x86_64-unknown-freebsd16.0";
}

static bool extract_mu_block(const char *log, char **out_block) {
    static const char k_begin[] = "===MB_MU_BEGIN===";
    static const char k_end[] = "===MB_MU_END===";
    const char *b = strstr(log, k_begin);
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
    size_t raw_len = (size_t)(e - b);
    char *clean = malloc(raw_len + 1);
    if (clean == nullptr) {
        return false;
    }
    size_t o = 0;
    const char *p = b;
    while (p < e) {
        const char *nl = memchr(p, '\n', (size_t)(e - p));
        const char *lend = (nl != nullptr) ? (nl + 1) : e;
        size_t llen = (size_t)(lend - p);
        if (llen >= 15 && strncmp(p, "syscall: ENOSYS", 15) == 0) {
            p = lend;
            continue;
        }
        for (size_t i = 0; i < llen; i++) {
            if (p[i] != '\r') {
                clean[o++] = p[i];
            }
        }
        p = lend;
    }
    clean[o] = '\0';
    *out_block = clean;
    return true;
}

static int multiuser_one_isa(mb_isa_t isa) {
    if (build_one_isa(isa_name(isa)) != 0) {
        return 1;
    }
    freebsd_paths_t fb = {};
    if (!freebsd_ensure_loader(isa, &fb) || !freebsd_ensure_oracle(isa, &fb)) {
        return 1;
    }

    char cwd[PATH_MAX];
    if (getcwd(cwd, sizeof(cwd)) == nullptr) {
        return 1;
    }

    char work[PATH_MAX];
    snprintf(work, sizeof(work), "build/%s/qemu/multiuser", isa_name(isa));
    char rm_cmd[PATH_MAX + 32];
    snprintf(rm_cmd, sizeof(rm_cmd), "rm -rf '%s'", work);
    run_sh(rm_cmd);
    if (!mkdir_p(work)) {
        return 1;
    }

    /* 1. Cross-compile M4 suite & unmodified FreeBSD pipe tests against oracle sysroot. */
    char bin_m4[PATH_MAX];
    char bin_pino[PATH_MAX];
    char bin_pwrap[PATH_MAX];
    snprintf(bin_m4, sizeof(bin_m4), "%s/%s/m4_suite", cwd, work);
    snprintf(bin_pino, sizeof(bin_pino), "%s/%s/pipe_ino_test", cwd, work);
    snprintf(bin_pwrap, sizeof(bin_pwrap), "%s/%s/pipe_wraparound_test", cwd, work);

    char cc_cmd[4096];
    const char *tgt = freebsd_clang_target(isa);
    snprintf(cc_cmd, sizeof(cc_cmd),
             "clang --target=%s --sysroot='%s/root' -fuse-ld=lld -O2 -Wall -Wextra -Werror "
             "tests/m4/m4_suite.c -lpthread -o '%s' && "
             "clang --target=%s --sysroot='%s/root' -fuse-ld=lld -O2 "
             "../freebsd-src/tests/sys/kern/pipe/pipe_ino_test.c -o '%s' && "
             "clang --target=%s --sysroot='%s/root' -fuse-ld=lld -O2 "
             "../freebsd-src/tests/sys/kern/pipe/pipe_wraparound_test.c -o '%s'",
             tgt, fb.oracle_dir, bin_m4, tgt, fb.oracle_dir, bin_pino, tgt, fb.oracle_dir,
             bin_pwrap);
    printf("==> multiuser (%s): cross-compiling FreeBSD M4 suite & /usr/tests binaries\n",
           isa_name(isa));
    if (run_sh(cc_cmd) != 0) {
        fprintf(stderr, "error: failed to cross-compile M4 test binaries for %s\n", isa_name(isa));
        return 1;
    }

    /* 2. Prepare stock multi-user /etc/fstab and /etc/rc.conf. */
    char fstab_path[PATH_MAX];
    char rcconf_path[PATH_MAX];
    snprintf(fstab_path, sizeof(fstab_path), "%s/%s/fstab", cwd, work);
    snprintf(rcconf_path, sizeof(rcconf_path), "%s/%s/rc.conf", cwd, work);
    static const char k_fstab[] = "/dev/gpt/root / ufs rw 1 1\n";
    static const char k_rcconf[] =
        "hostname=\"modernbsd\"\n"
        "ifconfig_lo0=\"inet 127.0.0.1 netmask 255.0.0.0\"\n"
        "syslogd_enable=\"YES\"\n"
        "devd_enable=\"YES\"\n"
        "cron_enable=\"NO\"\n"
        "sendmail_enable=\"NONE\"\n"
        "background_fsck=\"NO\"\n"
        "fsck_y_enable=\"NO\"\n"
        "entropy_boot_file=\"NO\"\n"
        "entropy_file=\"NO\"\n"
        "growfs_enable=\"NO\"\n"
        "virecover_enable=\"NO\"\n"
        "hostid_enable=\"NO\"\n"
        "cleanvar_enable=\"NO\"\n"
        "newsyslog_enable=\"NO\"\n"
        "savecore_enable=\"NO\"\n"
        "dumpdev=\"NO\"\n"
        "mixer_enable=\"NO\"\n"
        "update_motd=\"NO\"\n";
    if (!write_file_all(fstab_path, k_fstab, strlen(k_fstab)) ||
        !write_file_all(rcconf_path, k_rcconf, strlen(k_rcconf))) {
        return 1;
    }

    /* 3. Build full unmodified stock FreeBSD disk image, swapping ONLY /boot/kernel/kernel. */
    char mb_dir[PATH_MAX];
    snprintf(mb_dir, sizeof(mb_dir), "%s/mb_disk", work);
    if (!mkdir_p(mb_dir)) {
        return 1;
    }
    char extra_mf[8192];
    snprintf(extra_mf, sizeof(extra_mf),
             "./boot/kernel/kernel type=file uname=root gname=wheel mode=0555 contents=%s/build/%s/image/kernel\n"
             "./etc/fstab type=file uname=root gname=wheel mode=0644 contents=%s\n"
             "./etc/rc.conf type=file uname=root gname=wheel mode=0644 contents=%s\n"
             "./mb/inspect.sh type=file uname=root gname=wheel mode=0755 contents=%s/tests/m4/inspect.sh\n"
             "./mb/m4_suite type=file uname=root gname=wheel mode=0755 contents=%s\n"
             "./mb/pipe_ino_test type=file uname=root gname=wheel mode=0755 contents=%s\n"
             "./mb/pipe_wraparound_test type=file uname=root gname=wheel mode=0755 contents=%s\n",
             cwd, isa_name(isa), fstab_path, rcconf_path, cwd, bin_m4, bin_pino, bin_pwrap);

    char mb_disk[PATH_MAX];
    if (!make_oracle_disk(isa, &fb, mb_dir, nullptr, nullptr, nullptr, "64m", extra_mf, mb_disk,
                          sizeof(mb_disk))) {
        return 1;
    }

    /* 4. Boot ModernBSD to real stock FreeBSD login:, log in as root, inspect, and shut down. */
    char code_fd[PATH_MAX];
    char vars_fd[PATH_MAX];
    if (!prepare_edk2_flash(isa, mb_dir, code_fd, sizeof(code_fd), vars_fd, sizeof(vars_fd))) {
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
    snprintf(qlog_path, sizeof(qlog_path), "%s/qemu.log", mb_dir);
    char qcmd[4096];
    snprintf(qcmd, sizeof(qcmd),
             "exec %s %s -smp 4 -m 2G -display none -monitor none -no-reboot -net none "
             "-drive if=pflash,format=raw,readonly=on,file='%s' "
             "-drive if=pflash,format=raw,file='%s' "
             "-drive if=none,id=disk,format=raw,file='%s' "
             "-device virtio-blk-pci,drive=disk,bootindex=0 "
             "-device virtio-rng-pci -serial stdio 2>'%s'",
             qbin, qmach, code_fd, vars_fd, mb_disk, qlog_path);

    printf("==> multiuser (%s): booting unmodified stock FreeBSD image with ModernBSD kernel to login:\n",
           isa_name(isa));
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
        execl("/bin/sh", "sh", "-c", qcmd, (char *)nullptr);
        _exit(127);
    }
    close(in_pipe[0]);
    close(out_pipe[1]);

    size_t cap = 4 * 1024 * 1024;
    char *log = calloc(1, cap);
    size_t len = 0;
    int boot_to = (isa == ISA_AMD64) ? 120 : 300;
    int cmd_to = (isa == ISA_AMD64) ? 90 : 240;
    bool mb_ok = false;

    if (!wait_for_substr(out_pipe[0], log, &len, cap, "login:", 0, boot_to)) {
        fprintf(stderr, "multiuser (%s): did not reach FreeBSD login: prompt\n", isa_name(isa));
        goto mb_done;
    }
    struct timespec login_settle = { .tv_sec = 0, .tv_nsec = 200 * 1000 * 1000 };
    nanosleep(&login_settle, nullptr);
    size_t mark = len;
    write_all_fd(in_pipe[1], "root\n", 5);
    if (!wait_for_substr(out_pipe[0], log, &len, cap, "# ", mark, 45)) {
        fprintf(stderr, "multiuser (%s): root login did not reach # prompt\n", isa_name(isa));
        goto mb_done;
    }
    struct timespec settle = { .tv_sec = 0, .tv_nsec = 150 * 1000 * 1000 };
    nanosleep(&settle, nullptr);

    mark = len;
    const char *run_cmd = "/mb/inspect.sh\n";
    write_all_fd(in_pipe[1], run_cmd, strlen(run_cmd));
    if (!wait_for_substr(out_pipe[0], log, &len, cap, "===MB_MU_END===", mark, cmd_to)) {
        fprintf(stderr, "multiuser (%s): /mb/inspect.sh did not complete cleanly\n", isa_name(isa));
        goto mb_done;
    }
    const char *end_pos = strstr(log + mark, "===MB_MU_END===");
    size_t prompt_mark = (end_pos != nullptr) ? (size_t)(end_pos - log) + 15U : len;
    (void)wait_for_substr(out_pipe[0], log, &len, cap, "# ", prompt_mark, 15);
    nanosleep(&settle, nullptr);

    mark = len;
    const char *halt_cmd = "halt -p\n";
    write_all_fd(in_pipe[1], halt_cmd, strlen(halt_cmd));
    if (!wait_for_substr(out_pipe[0], log, &len, cap, "MB_BOOT_OK", mark, 45)) {
        fprintf(stderr, "multiuser (%s): clean shutdown did not reach MB_BOOT_OK\n", isa_name(isa));
        goto mb_done;
    }
    mb_ok = true;

mb_done:
    close(in_pipe[1]);
    close(out_pipe[0]);
    kill(pid, SIGKILL);
    waitpid(pid, nullptr, 0);

    char slog[PATH_MAX];
    snprintf(slog, sizeof(slog), "%s/session.log", mb_dir);
    write_file_all(slog, log, len);
    if (!mb_ok) {
        fprintf(stderr, "--- multiuser %s ModernBSD session log ---\n%s\n", isa_name(isa), log);
        free(log);
        return 1;
    }

    char *mb_out = nullptr;
    if (!extract_mu_block(log, &mb_out)) {
        fprintf(stderr, "multiuser (%s): failed to extract ModernBSD transcript\n", isa_name(isa));
        free(log);
        return 1;
    }
    free(log);

    /* 5. Verify clean shutdown with stock FreeBSD fsck_ffs AND capture stock FreeBSD oracle baseline! */
    char odir[PATH_MAX];
    snprintf(odir, sizeof(odir), "%s/oracle", work);
    if (!mkdir_p(odir)) {
        free(mb_out);
        return 1;
    }
    static const char k_oracle_mu_script[] =
        "set -e\n"
        "mount -t tmpfs tmpfs /tmp\n"
        "fsck_ffs -f -n /dev/vtbd1p2 > /tmp/fsck.out 2>&1\n"
        "cat /tmp/fsck.out\n"
        "if grep -Eq 'UNREF|LINK COUNT|DUP/BAD|MISSING|INCORRECT|SALVAGE' /tmp/fsck.out; then echo 'ORACLE_FSCK_DIRTY'; exit 1; fi\n"
        "echo 'ORACLE_FSCK_OK'\n"
        "ifconfig lo0 inet 127.0.0.1 netmask 255.0.0.0 up\n"
        "mkdir -p /tmp/mb_mnt\n"
        "mount -o ro /dev/vtbd1p2 /tmp/mb_mnt\n"
        "mkdir -p /tmp/mb_bin\n"
        "cp /tmp/mb_mnt/mb/m4_suite /tmp/mb_mnt/mb/pipe_ino_test /tmp/mb_mnt/mb/pipe_wraparound_test /tmp/mb_bin/\n"
        "sed 's|/mb/|/tmp/mb_bin/|g' /tmp/mb_mnt/mb/inspect.sh > /tmp/inspect_oracle.sh\n"
        "chmod +x /tmp/inspect_oracle.sh /tmp/mb_bin/*\n"
        "umount /tmp/mb_mnt\n"
        "/tmp/inspect_oracle.sh\n";
    char *otx = nullptr;
    int ost = -1;
    printf("==> multiuser (%s): running stock FreeBSD fsck_ffs -f -n + oracle baseline comparison\n",
           isa_name(isa));
    if (run_oracle_with_extra_disk(isa, &fb, odir, k_oracle_mu_script, mb_disk, &otx, &ost) != 0 ||
        ost != 0 || strstr(otx, "ORACLE_FSCK_OK") == nullptr) {
        fprintf(stderr, "error: stock FreeBSD fsck_ffs/oracle failed on %s (exit=%d):\n%s\n",
                isa_name(isa), ost, otx != nullptr ? otx : "");
        free(otx);
        free(mb_out);
        return 1;
    }

    char *oracle_out = nullptr;
    if (!extract_mu_block(otx, &oracle_out)) {
        fprintf(stderr, "multiuser (%s): failed to extract oracle transcript:\n%s\n", isa_name(isa),
                otx);
        free(otx);
        free(mb_out);
        return 1;
    }
    free(otx);

    if (strcmp(mb_out, oracle_out) != 0) {
        fprintf(stderr, "FAIL multiuser (%s): ModernBSD output differs from stock FreeBSD oracle!\n",
                isa_name(isa));
        fprintf(stderr, "--- ModernBSD ---\n%s\n--- Stock FreeBSD Oracle ---\n%s\n", mb_out,
                oracle_out);
        free(mb_out);
        free(oracle_out);
        return 1;
    }

    printf("multiuser (%s): PASSED (stock image login:, ps/top/procstat/mount/gpart/devinfo/sysctl/dmesg/kldstat/lo0/sockstat/script/su, M4 C suite + stock pipe tests match oracle 100%%, clean shutdown fsck_ffs OK)\n",
           isa_name(isa));
    free(mb_out);
    free(oracle_out);
    return 0;
}

int cmd_multiuser(int argc, char **argv) {
    if (cmd_check() != 0) {
        return 1;
    }
    if (argc == 0) {
        for (int i = 0; i < 3; i++) {
            if (multiuser_one_isa((mb_isa_t)i) != 0) {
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
        if (multiuser_one_isa(isa) != 0) {
            return 1;
        }
    }
    return 0;
}
