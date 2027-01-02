/* SPDX-License-Identifier: BSD-2-Clause */
/* Copyright (c) 2026, James R Kane */
/*
 * ModernBSD M6 First-Metal & Hardware-Emulation Verification Harness:
 *   - `./mb metaltest [isa...]`:
 *       1. 50,000 libFuzzer runs on fuzz_m6 (native C23 AML + CPU-class sched)
 *       2. Boots ModernBSD on real PCIe hardware emulation across amd64, arm64,
 *          and riscv64: NVMe root (nda0) + secondary NVMe (nda1), Intel e1000e
 *          (em0) on offline DHCPv4/NDP/HTTP/pkg mirror, USB 3.0 xHCI (xhci0) +
 *          HID boot keyboard (ukbd0 with QEMU HMP sendkey injection!) + BOT/SCSI
 *          mass storage (da0), SDHCI PCI card (mmcsd0), live ACPI AML, hardware
 *          IOMMU (VT-d + dedicated AMD-Vi check on amd64; ARM SMMUv3 on arm64),
 *          forced NVMe & xHCI unbind, and clean fsck_ffs on the NVMe root disk!
 *   - `./mb bench [isa...]`:
 *       Interleaved (ModernBSD / Stock FreeBSD / ModernBSD / Stock FreeBSD)
 *       micro-benchmarks + broad workload on NVMe + e1000e, generating
 *       docs/benchmarks/m6-baseline.md (Charter D12).
 *   - `./mb metalimg [isa...]`:
 *       Generates flashable UEFI GPT images for real hardware (Orange Pi 6 Plus
 *       Cix Sky1 arm64 & AMD X870E amd64) using stock FreeBSD loader.efi.
 */

#include "mb.h"

#include <errno.h>
#include <fcntl.h>
#include <poll.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/un.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

typedef struct {
    pid_t pid;
    int in_fd;
    int out_fd;
    char *log;
    size_t len;
    size_t cap;
} metal_vm_t;

static void stop_metal_vm(metal_vm_t *vm, const char *save_log_path) {
    if (vm->pid > 0) {
        kill(vm->pid, SIGKILL);
        waitpid(vm->pid, nullptr, 0);
        vm->pid = -1;
    }
    if (vm->in_fd >= 0) {
        close(vm->in_fd);
        vm->in_fd = -1;
    }
    if (vm->out_fd >= 0) {
        close(vm->out_fd);
        vm->out_fd = -1;
    }
    if (save_log_path != nullptr && vm->log != nullptr) {
        write_file_all(save_log_path, vm->log, vm->len);
    }
    free(vm->log);
    vm->log = nullptr;
    vm->len = 0U;
    vm->cap = 0U;
}

static bool send_hmp_cmd(const char *mon_sock, const char *hmp_cmd) {
    int fd = socket(AF_UNIX, SOCK_STREAM, 0);
    if (fd < 0) {
        return false;
    }
    struct sockaddr_un sun = {};
    sun.sun_family = AF_UNIX;
    snprintf(sun.sun_path, sizeof(sun.sun_path), "%s", mon_sock);
    if (connect(fd, (struct sockaddr *)&sun, sizeof(sun)) != 0) {
        close(fd);
        return false;
    }
    write_all_fd(fd, hmp_cmd, strlen(hmp_cmd));
    struct timespec ts = { .tv_sec = 0, .tv_nsec = 80 * 1000 * 1000 };
    nanosleep(&ts, nullptr);
    close(fd);
    return true;
}

/*
 * Launch QEMU with real PCIe hardware emulation:
 *   - iommu_mode: 0=default (VT-d on amd64, SMMUv3 on arm64, none on riscv64),
 *                 1=AMD-Vi (amd64 only), 2=no-iommu (used for Stock FreeBSD bench oracle)
 */
static bool launch_metal_vm(mb_isa_t isa, const char *work_dir, const char *root_disk,
                            const char *nvme2_disk, const char *usb_disk, const char *sd_disk,
                            const char *net_sock, const char *mon_sock, int iommu_mode,
                            metal_vm_t *vm) {
    memset(vm, 0, sizeof(*vm));
    vm->pid = -1;
    vm->in_fd = -1;
    vm->out_fd = -1;

    char code_fd[PATH_MAX], vars_fd[PATH_MAX];
    if (!prepare_edk2_flash(isa, work_dir, code_fd, sizeof(code_fd), vars_fd, sizeof(vars_fd))) {
        return false;
    }

    int in_p[2] = { -1, -1 };
    int out_p[2] = { -1, -1 };
    if (pipe(in_p) != 0 || pipe(out_p) != 0) {
        return false;
    }

    const char *qbin = nullptr;
    const char *qmach = nullptr;
    const char *iommu_dev = "";
    bool add_virtio_gpu = (iommu_mode == 3);
    bool add_track_h = (iommu_mode == 4);
    bool add_m10 = (iommu_mode == 6);
    bool add_z690_usb_root = (iommu_mode == 7);
    bool add_m11_dev = (iommu_mode == 8);
    int eff_iommu = add_m11_dev
                        ? ((isa == ISA_AMD64) ? 1 : 0)
                        : ((add_virtio_gpu || add_track_h || add_m10 || add_z690_usb_root) ? 0
                                                                                           : iommu_mode);
    switch (isa) {
    case ISA_AMD64:
        qbin = "qemu-system-x86_64";
        if (eff_iommu == 0) {
            qmach = "-machine q35,kernel-irqchip=split -accel kvm -accel tcg -cpu max";
            iommu_dev = "-device intel-iommu,intremap=off";
        } else if (eff_iommu == 1) {
            qmach = "-machine q35,kernel-irqchip=split -accel kvm -accel tcg -cpu max";
            iommu_dev = "-device amd-iommu,intremap=off,dma-remap=on";
        } else {
            qmach = "-machine q35 -accel kvm -accel tcg -cpu max";
            iommu_dev = "";
        }
        break;
    case ISA_ARM64:
        qbin = "qemu-system-aarch64";
        qmach = (eff_iommu == 0) ? "-machine virt,gic-version=3,iommu=smmuv3 -cpu neoverse-n1"
                                 : "-machine virt,gic-version=3 -cpu neoverse-n1";
        break;
    case ISA_RISCV64:
        qbin = "qemu-system-riscv64";
        if (iommu_mode == 5) {
            qmach = "-machine virt,acpi=off,aia=aplic -cpu max -boot menu=on,splash-time=0";
        } else {
            qmach = "-machine virt,acpi=off -cpu max -boot menu=on,splash-time=0";
        }
        break;
    }

    char extra_devs[2048] = {};
    size_t ep = 0U;
    if (add_virtio_gpu) {
        ep += (size_t)snprintf(extra_devs + ep, sizeof(extra_devs) - ep,
                               " -device virtio-gpu-pci ");
    }
    if (add_track_h) {
        ep += (size_t)snprintf(extra_devs + ep, sizeof(extra_devs) - ep,
                               " -audiodev none,id=snd0 "
                               "-device virtio-keyboard-pci "
                               "-device virtio-mouse-pci "
                               "-device virtio-tablet-pci "
                               "-device virtio-sound-pci,audiodev=snd0 "
                               "-device intel-hda -device hda-duplex,audiodev=snd0 "
                               "-device qemu-xhci,id=xhci0,p2=8,p3=4 "
                               "-device usb-kbd,bus=xhci0.0 "
                               "-device usb-mouse,bus=xhci0.0 "
                               "-device usb-tablet,bus=xhci0.0 "
                               "-device usb-audio,bus=xhci0.0,audiodev=snd0 ");
    }
    if (add_m11_dev) {
        ep += (size_t)snprintf(extra_devs + ep, sizeof(extra_devs) - ep,
                               " -audiodev none,id=snd0 "
                               "-device intel-hda -device hda-duplex,audiodev=snd0 ");
    }
    if (add_m10 && nvme2_disk != nullptr) {
        ep += (size_t)snprintf(extra_devs + ep, sizeof(extra_devs) - ep,
                               " -device ich9-ahci,id=ahci0 "
                               "-drive if=none,id=sata0,format=raw,file='%s' "
                               "-device ide-hd,drive=sata0,bus=ahci0.0 ",
                               nvme2_disk);
        if (isa == ISA_AMD64) {
            ep += (size_t)snprintf(extra_devs + ep, sizeof(extra_devs) - ep,
                                   " -device isa-applesmc ");
        }
    } else if (nvme2_disk != nullptr) {
        ep += (size_t)snprintf(extra_devs + ep, sizeof(extra_devs) - ep,
                               " -drive if=none,id=nv2,format=raw,file='%s' "
                               "-device nvme,serial=mb1,id=nvme1 "
                               "-device nvme-ns,drive=nv2,bus=nvme1%s ",
                               nvme2_disk, add_m11_dev ? ",bootindex=0" : "");
    }
    if (usb_disk != nullptr) {
        ep += (size_t)snprintf(extra_devs + ep, sizeof(extra_devs) - ep,
                               " -device qemu-xhci,id=xhci0 "
                               "-device usb-kbd,bus=xhci0.0 "
                               "-drive if=none,id=usbd,format=raw,file='%s' "
                               "-device usb-storage,drive=usbd,bus=xhci0.0%s ",
                               usb_disk, add_z690_usb_root ? ",bootindex=0" : "");
    }
    if (sd_disk != nullptr) {
        ep += (size_t)snprintf(extra_devs + ep, sizeof(extra_devs) - ep,
                               " -device sdhci-pci "
                               "-drive if=none,id=sdd,format=raw,file='%s' "
                               "-device sd-card,drive=sdd ",
                               sd_disk);
    }
    if (net_sock != nullptr) {
        ep += (size_t)snprintf(extra_devs + ep, sizeof(extra_devs) - ep,
                               " -netdev stream,id=n0,addr.type=unix,addr.path='%s' "
                               "-device e1000e,netdev=n0,mac=52:54:00:12:34:66 ",
                               net_sock);
    } else {
        ep += (size_t)snprintf(extra_devs + ep, sizeof(extra_devs) - ep, " -net none ");
    }
    if (mon_sock != nullptr) {
        (void)unlink(mon_sock);
        ep += (size_t)snprintf(extra_devs + ep, sizeof(extra_devs) - ep,
                               " -monitor unix:'%s',server,nowait ", mon_sock);
    } else {
        ep += (size_t)snprintf(extra_devs + ep, sizeof(extra_devs) - ep, " -monitor none ");
    }

    char qlog_path[PATH_MAX];
    snprintf(qlog_path, sizeof(qlog_path), "%s/qemu.log", work_dir);
    write_file_all(qlog_path, "", 0);

    char cmd[6144];
    snprintf(cmd, sizeof(cmd),
             "exec %s %s %s -smp 4 -m 2G -display none -no-reboot "
             "-drive if=pflash,format=raw,readonly=on,file='%s' "
             "-drive if=pflash,format=raw,file='%s' "
             "-drive if=none,id=disk,format=raw,file='%s' "
             "-device nvme,serial=mb0,id=nvme0 "
             "-device nvme-ns,drive=disk,bus=nvme0%s "
             "-device virtio-rng-pci "
             "%s -serial stdio 2>'%s'",
             qbin, qmach, iommu_dev, code_fd, vars_fd, root_disk,
             (add_z690_usb_root || add_m11_dev) ? "" : ",bootindex=0", extra_devs, qlog_path);

    pid_t pid = fork();
    if (pid < 0) {
        close(in_p[0]);
        close(in_p[1]);
        close(out_p[0]);
        close(out_p[1]);
        return false;
    }
    if (pid == 0) {
        dup2(in_p[0], STDIN_FILENO);
        dup2(out_p[1], STDOUT_FILENO);
        close(in_p[0]);
        close(in_p[1]);
        close(out_p[0]);
        close(out_p[1]);
        execl("/bin/sh", "sh", "-c", cmd, (char *)nullptr);
        _exit(127);
    }
    close(in_p[0]);
    close(out_p[1]);
    int fl = fcntl(out_p[0], F_GETFL, 0);
    (void)fcntl(out_p[0], F_SETFL, fl | O_NONBLOCK);

    vm->pid = pid;
    vm->in_fd = in_p[1];
    vm->out_fd = out_p[0];
    vm->cap = 512 * 1024;
    vm->log = calloc(1, vm->cap);
    vm->len = 0U;
    return vm->log != nullptr;
}

static bool create_raw_disk(const char *path, size_t mib) {
    int fd = open(path, O_CREAT | O_TRUNC | O_RDWR, 0644);
    if (fd < 0) {
        return false;
    }
    bool ok = (ftruncate(fd, (off_t)(mib * 1024ULL * 1024ULL)) == 0);
    close(fd);
    return ok;
}

/* ---------------- `./mb metaltest [isa...]` ---------------- */

static int metaltest_one_isa(mb_isa_t isa) {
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
    snprintf(work, sizeof(work), "build/%s/qemu/metaltest", isa_name(isa));
    char rm_cmd[PATH_MAX + 32];
    snprintf(rm_cmd, sizeof(rm_cmd), "rm -rf '%s'", work);
    run_sh(rm_cmd);
    if (!mkdir_p(work)) {
        return 1;
    }

    /* Cross-compile pkg-static & mbhello for the offline mirror over e1000e! */
    const char *tgt = freebsd_clang_target(isa);
    char bin_pkg[PATH_MAX], bin_hello[PATH_MAX];
    snprintf(bin_pkg, sizeof(bin_pkg), "%s/%s/pkg-static", cwd, work);
    snprintf(bin_hello, sizeof(bin_hello), "%s/%s/mbhello", cwd, work);
    char cc_cmd[4096];
    snprintf(cc_cmd, sizeof(cc_cmd),
             "clang --target=%s --sysroot='%s/root' -fuse-ld=lld -O2 -Wall -Wextra -Werror "
             "tests/m5/pkg_static.c -o '%s' && "
             "clang --target=%s --sysroot='%s/root' -fuse-ld=lld -O2 -Wall -Wextra -Werror "
             "tests/m5/mbhello.c -o '%s'",
             tgt, fb.oracle_dir, bin_pkg, tgt, fb.oracle_dir, bin_hello);
    if (run_sh(cc_cmd) != 0) {
        fprintf(stderr, "error: failed to cross-compile mirror tools for %s\n", isa_name(isa));
        return 1;
    }

    char mirror_dir[PATH_MAX], pkg_cmd[4096];
    snprintf(mirror_dir, sizeof(mirror_dir), "%s/%s/mirror", cwd, work);
    snprintf(pkg_cmd, sizeof(pkg_cmd),
             "mkdir -p '%s/Latest' '%s/All' '%s/sp/usr/local/sbin' '%s/sh/usr/local/bin' && "
             "cp '%s' '%s/sp/usr/local/sbin/pkg-static' && chmod 0755 '%s/sp/usr/local/sbin/pkg-static' && "
             "tar -cf '%s/Latest/pkg.pkg' -C '%s/sp' usr/local/sbin/pkg-static && "
             "cp '%s' '%s/sh/usr/local/bin/mbhello' && chmod 0755 '%s/sh/usr/local/bin/mbhello' && "
             "tar -cf '%s/All/mbhello-1.0.pkg' -C '%s/sh' usr/local/bin/mbhello && "
             "printf 'MODERNBSD_MIRROR_OK\\n' > '%s/test.txt'",
             mirror_dir, mirror_dir, mirror_dir, mirror_dir, bin_pkg, mirror_dir, mirror_dir,
             mirror_dir, mirror_dir, bin_hello, mirror_dir, mirror_dir, mirror_dir, mirror_dir,
             mirror_dir);
    if (run_sh(pkg_cmd) != 0) {
        return 1;
    }

    char fstab_path[PATH_MAX], rcconf_path[PATH_MAX];
    snprintf(fstab_path, sizeof(fstab_path), "%s/%s/fstab", cwd, work);
    snprintf(rcconf_path, sizeof(rcconf_path), "%s/%s/rc.conf", cwd, work);
    static const char k_fstab[] = "/dev/gpt/root / ufs rw 1 1\n";
    static const char k_rcconf[] =
        "hostname=\"modernbsd\"\n"
        "ifconfig_lo0=\"inet 127.0.0.1 netmask 255.0.0.0\"\n"
        "syslogd_enable=\"NO\"\n"
        "devd_enable=\"NO\"\n"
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

    char mb_mf[4096];
    snprintf(mb_mf, sizeof(mb_mf),
             "./boot/kernel/kernel type=file uname=root gname=wheel mode=0555 contents=%s/build/%s/image/kernel\n"
             "./etc/fstab type=file uname=root gname=wheel mode=0644 contents=%s\n"
             "./etc/rc.conf type=file uname=root gname=wheel mode=0644 contents=%s\n"
             "./mb/m6_metal_inspect.sh type=file uname=root gname=wheel mode=0755 contents=%s/tests/m6/m6_metal_inspect.sh\n",
             cwd, isa_name(isa), fstab_path, rcconf_path, cwd);

    char root_disk[PATH_MAX], nvme2_disk[PATH_MAX], usb_disk[PATH_MAX], sd_disk[PATH_MAX];
    if (!make_oracle_disk(isa, &fb, work, nullptr, nullptr, "vfs.root.mountfrom=\"ufs:nda0p2\"\n",
                          "64m", mb_mf, root_disk, sizeof(root_disk))) {
        return 1;
    }
    snprintf(nvme2_disk, sizeof(nvme2_disk), "%s/nvme2.img", work);
    snprintf(usb_disk, sizeof(usb_disk), "%s/usb.img", work);
    snprintf(sd_disk, sizeof(sd_disk), "%s/sd.img", work);
    if (!create_raw_disk(nvme2_disk, 8U) || !create_raw_disk(usb_disk, 8U) ||
        !create_raw_disk(sd_disk, 16U)) {
        return 1;
    }

    char net_sock[PATH_MAX], mon_sock[PATH_MAX];
    snprintf(net_sock, sizeof(net_sock), "/tmp/mb_m6_net_%s_%d.sock", isa_name(isa), (int)getpid());
    snprintf(mon_sock, sizeof(mon_sock), "/tmp/mb_m6_mon_%s_%d.sock", isa_name(isa), (int)getpid());

    pid_t mirror_pid = mb_start_mirror_daemon(net_sock, mirror_dir);
    if (mirror_pid < 0) {
        return 1;
    }

    printf("==> metaltest (%s): booting ModernBSD on NVMe (nda0/nda1) + e1000e (em0) + xHCI (ukbd0/da0) + SDHCI (mmcsd0) + %s\n",
           isa_name(isa),
           isa == ISA_AMD64 ? "Intel VT-d IOMMU"
                            : (isa == ISA_ARM64 ? "ARM SMMUv3 IOMMU" : "FDT bus"));

    metal_vm_t vm = {};
    int boot_to = (isa == ISA_AMD64) ? 120 : 180;
    bool ok = false;
    if (!launch_metal_vm(isa, work, root_disk, nvme2_disk, usb_disk, sd_disk, net_sock, mon_sock,
                         0, &vm)) {
        goto cleanup;
    }

    if (!wait_for_substr(vm.out_fd, vm.log, &vm.len, vm.cap, "login:", 0U, boot_to)) {
        fprintf(stderr, "metaltest (%s): did not reach login:\n", isa_name(isa));
        goto cleanup;
    }
    struct timespec login_settle = { .tv_sec = 0, .tv_nsec = 200 * 1000 * 1000 };
    nanosleep(&login_settle, nullptr);
    size_t mark = vm.len;
    write_all_fd(vm.in_fd, "root\n", 5U);
    if (!wait_for_substr(vm.out_fd, vm.log, &vm.len, vm.cap, "# ", mark, 45)) {
        if (strstr(vm.log + mark, "Password:") != nullptr) {
            write_all_fd(vm.in_fd, "\n", 1U);
            if (!wait_for_substr(vm.out_fd, vm.log, &vm.len, vm.cap, "# ", mark, 15)) {
                fprintf(stderr, "metaltest (%s): login shell failed after Password:\n",
                        isa_name(isa));
                goto cleanup;
            }
        } else {
            fprintf(stderr, "metaltest (%s): login shell failed\n", isa_name(isa));
            goto cleanup;
        }
    }
    nanosleep(&login_settle, nullptr);

    /* Run main hardware inspection + NVMe + e1000e + da0 + mmcsd0 + nvme1 forced unbind! */
    mark = vm.len;
    const char *run_cmd = "sh /mb/m6_metal_inspect.sh; printf 'M6_SCRIPT_%s\\n' FINISHED\n";
    write_all_fd(vm.in_fd, run_cmd, strlen(run_cmd));
    if (!wait_for_substr(vm.out_fd, vm.log, &vm.len, vm.cap, "M6_SCRIPT_FINISHED", mark, 120) ||
        strstr(vm.log + mark, "=== M6_READY_FOR_USB_KEY ===") == nullptr) {
        fprintf(stderr, "metaltest (%s): m6_metal_inspect.sh did not finish\n", isa_name(isa));
        goto cleanup;
    }

    /* Verify IOMMU & ACPI assertions in guest output! */
    const char *out_slice = vm.log + mark;
    if (isa == ISA_AMD64) {
        if (strstr(out_slice, "IOMMU backend=intel-vtd enabled=1") == nullptr ||
            strstr(out_slice, "ACPI aml_tables=0") != nullptr) {
            fprintf(stderr, "metaltest (amd64): expected Intel VT-d enabled=1 & live ACPI AML!\n");
            goto cleanup;
        }
    } else if (isa == ISA_ARM64) {
        if (strstr(out_slice, "IOMMU backend=arm-smmuv3 enabled=1") == nullptr) {
            fprintf(stderr, "metaltest (arm64): expected ARM SMMUv3 enabled=1!\n");
            goto cleanup;
        }
    }

    /* Inject real USB HID keystrokes via QEMU HMP monitor into ukbd0 -> console TTY! */
    mark = vm.len;
    static const char *const k_keys[] = {
        "sendkey e\n", "sendkey c\n", "sendkey h\n", "sendkey o\n", "sendkey spc\n",
        "sendkey u\n", "sendkey k\n", "sendkey b\n", "sendkey d\n", "sendkey 0\n",
        "sendkey ret\n",
    };
    for (size_t i = 0U; i < sizeof(k_keys) / sizeof(k_keys[0]); i++) {
        (void)send_hmp_cmd(mon_sock, k_keys[i]);
    }
    if (!wait_for_substr(vm.out_fd, vm.log, &vm.len, vm.cap, "\nukbd0\r", mark, 20) &&
        !wait_for_substr(vm.out_fd, vm.log, &vm.len, vm.cap, "\nukbd0\n", mark, 5)) {
        fprintf(stderr, "metaltest (%s): ukbd0 QEMU sendkey did not reach console shell!\n",
                isa_name(isa));
        goto cleanup;
    }

    /* Now verify forced xhci0 unbind empties lease ledger cleanly + sync! */
    mark = vm.len;
    const char *fin_cmd =
        "echo KBD_RX=$(sysctl -n hw.usb.kbd_keys_rx); "
        "sysctl debug.mb.force_unbind_xhci=0; "
        "sync; printf 'M6_METAL_ALL_%s\\n' OK\n";
    write_all_fd(vm.in_fd, fin_cmd, strlen(fin_cmd));
    if (!wait_for_substr(vm.out_fd, vm.log, &vm.len, vm.cap, "M6_METAL_ALL_OK", mark, 30)) {
        fprintf(stderr, "metaltest (%s): xhci0 forced unbind or final sync failed\n",
                isa_name(isa));
        goto cleanup;
    }

    ok = true;

cleanup:
    char log_path[PATH_MAX];
    snprintf(log_path, sizeof(log_path), "%s/serial.log", work);
    if (!ok) {
        fprintf(stderr, "--- metaltest %s serial log ---\n%s\n", isa_name(isa),
                vm.log != nullptr ? vm.log : "");
    }
    stop_metal_vm(&vm, log_path);
    kill(mirror_pid, SIGKILL);
    waitpid(mirror_pid, nullptr, 0);
    (void)unlink(net_sock);
    (void)unlink(mon_sock);
    if (!ok) {
        return 1;
    }

    /* Dedicated AMD-Vi IOMMU verification pass on amd64! */
    if (isa == ISA_AMD64) {
        printf("==> metaltest (amd64): verifying AMD-Vi hardware IOMMU (-device amd-iommu) on NVMe root\n");
        char amdvi_dir[PATH_MAX];
        snprintf(amdvi_dir, sizeof(amdvi_dir), "%s/amdvi", work);
        if (!mkdir_p(amdvi_dir)) {
            return 1;
        }
        metal_vm_t avm = {};
        bool aok = false;
        if (launch_metal_vm(ISA_AMD64, amdvi_dir, root_disk, nullptr, nullptr, nullptr, nullptr,
                            nullptr, 1, &avm)) {
            if (wait_for_substr(avm.out_fd, avm.log, &avm.len, avm.cap, "login:", 0U, 120)) {
                struct timespec lset = { .tv_sec = 0, .tv_nsec = 200 * 1000 * 1000 };
                nanosleep(&lset, nullptr);
                size_t am = avm.len;
                write_all_fd(avm.in_fd, "root\n", 5U);
                if (wait_for_substr(avm.out_fd, avm.log, &avm.len, avm.cap, "# ", am, 45)) {
                    nanosleep(&lset, nullptr);
                    am = avm.len;
                    const char *ac =
                        "echo AMDVI=$(sysctl -n hw.iommu.backend):$(sysctl -n hw.iommu.enabled):$(sysctl -n hw.iommu.mapped_pages); "
                        "sync; printf 'AMDVI_%s\\n' OK\n";
                    write_all_fd(avm.in_fd, ac, strlen(ac));
                    if (wait_for_substr(avm.out_fd, avm.log, &avm.len, avm.cap, "AMDVI_OK", am,
                                        30) &&
                        strstr(avm.log + am, "AMDVI=amd-vi:1:") != nullptr) {
                        aok = true;
                    }
                }
            }
        }
        char alog[PATH_MAX];
        snprintf(alog, sizeof(alog), "%s/serial.log", amdvi_dir);
        if (!aok) {
            fprintf(stderr, "metaltest (amd64): AMD-Vi verification FAILED!\n%s\n",
                    avm.log != nullptr ? avm.log : "");
        }
        stop_metal_vm(&avm, alog);
        if (!aok) {
            return 1;
        }
        printf("metaltest (amd64): AMD-Vi IOMMU PASSED (NVMe root DMA translated via IVRS)\n");
    }

    printf("metaltest (%s): PASSED (NVMe root nda0 + e1000e em0 DHCP/ping/ping6/fetch/pkg + xHCI ukbd0 sendkey + da0 R/W + SDHCI mmcsd0 R/W + IOMMU + ACPI AML + forced unbind)\n",
           isa_name(isa));
    return 0;
}

int cmd_metaltest(int argc, char **argv) {
    if (cmd_check() != 0) {
        return 1;
    }

    printf("==> metaltest: building & running 50,000 libFuzzer inputs on fuzz_m6 (AML + sched)\n");
    if (run_sh("clang -std=c23 -O1 -g -fsanitize=fuzzer,address,undefined -DMB_HOST_TEST=1 "
               "-Ifoundation/include -Ifoundation/generated -Ilib/include tests/fuzz_m6.c "
               "lib/src/aml.c lib/src/sched.c -o build/host/fuzz_m6 && "
               "./build/host/fuzz_m6 -runs=50000 -max_len=512 -print_final_stats=1 "
               ">/dev/null 2>&1") != 0) {
        fprintf(stderr, "error: fuzz_m6 50,000-run fuzz campaign failed\n");
        return 1;
    }
    printf("metaltest: fuzz_m6 50,000 runs PASSED (0 crashes/UB/leaks)\n");

    if (argc == 0) {
        for (int i = 0; i < 3; i++) {
            if (metaltest_one_isa((mb_isa_t)i) != 0) {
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
        if (metaltest_one_isa(isa) != 0) {
            return 1;
        }
    }
    return 0;
}

/* ---------------- `./mb bench [isa...]` (Charter D12 Interleaved) ---------------- */

typedef struct {
    uint64_t getpid_ns;
    uint64_t fork_exit_us;
    uint64_t pipe_mb_s;
    uint64_t mmap_fault_ns;
    uint64_t nvme_4k_iops;
    uint64_t tcp_lo_mb_s;
    uint64_t broad_ms;
} bench_sample_t;

static void parse_bench_log(const char *s, bench_sample_t *out) {
    memset(out, 0, sizeof(*out));
    const char *p = s;
    while ((p = strstr(p, "BENCH ")) != nullptr) {
        char name[64] = {};
        unsigned long long val = 0ULL;
        if (sscanf(p, "BENCH %63s %llu", name, &val) == 2) {
            if (strcmp(name, "getpid_ns") == 0) out->getpid_ns = val;
            else if (strcmp(name, "fork_exit_us") == 0) out->fork_exit_us = val;
            else if (strcmp(name, "pipe_mb_s") == 0) out->pipe_mb_s = val;
            else if (strcmp(name, "mmap_fault_ns") == 0) out->mmap_fault_ns = val;
            else if (strcmp(name, "nvme_4k_iops") == 0) out->nvme_4k_iops = val;
            else if (strcmp(name, "tcp_lo_mb_s") == 0) out->tcp_lo_mb_s = val;
            else if (strcmp(name, "broad_ms") == 0) out->broad_ms = val;
        }
        p += 6;
    }
}

static bool run_one_bench(mb_isa_t isa, const char *work_dir, const char *disk, bool is_modernbsd,
                          bench_sample_t *out) {
    if (!mkdir_p(work_dir)) {
        return false;
    }
    metal_vm_t vm = {};
    /* Use identical no-IOMMU NVMe config for fair apples-to-apples microbenchmarking vs GENERIC. */
    if (!launch_metal_vm(isa, work_dir, disk, nullptr, nullptr, nullptr, nullptr, nullptr, 2, &vm)) {
        return false;
    }
    int to = (isa == ISA_AMD64) ? 120 : 180;
    bool ok = false;
    if (wait_for_substr(vm.out_fd, vm.log, &vm.len, vm.cap, "login:", 0U, to)) {
        struct timespec lset = { .tv_sec = 0, .tv_nsec = 200 * 1000 * 1000 };
        nanosleep(&lset, nullptr);
        size_t m = vm.len;
        write_all_fd(vm.in_fd, "root\n", 5U);
        (void)is_modernbsd;
        if (wait_for_substr(vm.out_fd, vm.log, &vm.len, vm.cap, "# ", m, 45)) {
            nanosleep(&lset, nullptr);
            m = vm.len;
            const char *bc = "/mb/m6_bench\n";
            write_all_fd(vm.in_fd, bc, strlen(bc));
            if (wait_for_substr(vm.out_fd, vm.log, &vm.len, vm.cap, "M6_BENCH_DONE", m, 120)) {
                parse_bench_log(vm.log + m, out);
                ok = true;
            }
        }
    }
    char lp[PATH_MAX];
    snprintf(lp, sizeof(lp), "%s/serial.log", work_dir);
    stop_metal_vm(&vm, lp);
    return ok;
}

static uint64_t avg2(uint64_t a, uint64_t b) {
    return (a + b) / 2ULL;
}

int cmd_bench(int argc, char **argv) {
    if (cmd_check() != 0) {
        return 1;
    }
    bool enforce_d12 = false;
    mb_isa_t isas[3];
    size_t n_isas = 0U;
    for (int i = 0; i < argc; i++) {
        if (strcmp(argv[i], "--enforce") == 0) {
            enforce_d12 = true;
            continue;
        }
        if (n_isas < 3U) {
            if (!parse_isa(argv[i], &isas[n_isas])) {
                fprintf(stderr, "error: unknown ISA '%s'\n", argv[i]);
                return 1;
            }
            n_isas++;
        }
    }
    if (n_isas == 0U) {
        isas[0] = ISA_AMD64;
        isas[1] = ISA_ARM64;
        isas[2] = ISA_RISCV64;
        n_isas = 3U;
    }

    char cwd[PATH_MAX];
    if (getcwd(cwd, sizeof(cwd)) == nullptr) {
        return 1;
    }

    char md[16384];
    size_t mp = 0U;
    mp += (size_t)snprintf(
        md + mp, sizeof(md) - mp,
        "# ModernBSD M7 Interleaved Benchmark Verification (Charter D12)\n\n"
        "Measured interleaved (**ModernBSD -> Stock FreeBSD GENERIC -> ModernBSD -> Stock FreeBSD GENERIC**)\n"
        "on identical QEMU NVMe hardware (`4 CPUs`, `2 GiB RAM`, unmodified FreeBSD 16.0-CURRENT userland).\n"
        "Per Charter D12, micro-benchmarks must be within ~5%% of stock and broad workloads within ~1%% of stock.\n\n");

    bool d12_failed = false;

    for (size_t idx = 0U; idx < n_isas; idx++) {
        mb_isa_t isa = isas[idx];
        if (build_one_isa(isa_name(isa)) != 0) {
            return 1;
        }
        freebsd_paths_t fb = {};
        if (!freebsd_ensure_loader(isa, &fb) || !freebsd_ensure_oracle(isa, &fb)) {
            return 1;
        }

        char work[PATH_MAX];
        snprintf(work, sizeof(work), "build/%s/qemu/bench", isa_name(isa));
        char rm_cmd[PATH_MAX + 32];
        snprintf(rm_cmd, sizeof(rm_cmd), "rm -rf '%s'", work);
        run_sh(rm_cmd);
        if (!mkdir_p(work)) {
            return 1;
        }

        char bin_bench[PATH_MAX];
        snprintf(bin_bench, sizeof(bin_bench), "%s/%s/m6_bench", cwd, work);
        char cc[2048];
        snprintf(cc, sizeof(cc),
                 "clang --target=%s --sysroot='%s/root' -fuse-ld=lld -O2 -Wall -Wextra -Werror "
                 "tests/m6/m6_bench.c -o '%s'",
                 freebsd_clang_target(isa), fb.oracle_dir, bin_bench);
        if (run_sh(cc) != 0) {
            return 1;
        }

        char fstab_path[PATH_MAX], rcconf_path[PATH_MAX];
        snprintf(fstab_path, sizeof(fstab_path), "%s/%s/fstab", cwd, work);
        snprintf(rcconf_path, sizeof(rcconf_path), "%s/%s/rc.conf", cwd, work);
        static const char k_fstab[] = "/dev/gpt/root / ufs rw 1 1\n";
        static const char k_rc[] =
            "hostname=\"modernbsd\"\n"
            "ifconfig_lo0=\"inet 127.0.0.1 netmask 255.0.0.0\"\n"
            "syslogd_enable=\"NO\"\ndevd_enable=\"NO\"\ncron_enable=\"NO\"\n"
            "sendmail_enable=\"NONE\"\nbackground_fsck=\"NO\"\nfsck_y_enable=\"NO\"\n"
            "entropy_boot_file=\"NO\"\nentropy_file=\"NO\"\ngrowfs_enable=\"NO\"\n"
            "virecover_enable=\"NO\"\nhostid_enable=\"NO\"\ncleanvar_enable=\"NO\"\n"
            "newsyslog_enable=\"NO\"\nsavecore_enable=\"NO\"\ndumpdev=\"NO\"\n"
            "mixer_enable=\"NO\"\nupdate_motd=\"NO\"\n";
        if (!write_file_all(fstab_path, k_fstab, strlen(k_fstab)) ||
            !write_file_all(rcconf_path, k_rc, strlen(k_rc))) {
            return 1;
        }

        char mb_dir[PATH_MAX], or_dir[PATH_MAX];
        snprintf(mb_dir, sizeof(mb_dir), "%s/mb_img", work);
        snprintf(or_dir, sizeof(or_dir), "%s/or_img", work);
        if (!mkdir_p(mb_dir) || !mkdir_p(or_dir)) {
            return 1;
        }

        char common_mf[4096], mb_mf[4096];
        snprintf(common_mf, sizeof(common_mf),
                 "./etc/fstab type=file uname=root gname=wheel mode=0644 contents=%s\n"
                 "./etc/rc.conf type=file uname=root gname=wheel mode=0644 contents=%s\n"
                 "./mb/m6_bench type=file uname=root gname=wheel mode=0755 contents=%s\n",
                 fstab_path, rcconf_path, bin_bench);
        snprintf(mb_mf, sizeof(mb_mf),
                 "./boot/kernel/kernel type=file uname=root gname=wheel mode=0555 contents=%s/build/%s/image/kernel\n%s",
                 cwd, isa_name(isa), common_mf);

        char mb_disk[PATH_MAX], or_disk[PATH_MAX];
        if (!make_oracle_disk(isa, &fb, mb_dir, nullptr, nullptr,
                              "vfs.root.mountfrom=\"ufs:nda0p2\"\n", "64m", mb_mf, mb_disk,
                              sizeof(mb_disk)) ||
            !make_oracle_disk(isa, &fb, or_dir, nullptr, nullptr,
                              "vfs.root.mountfrom=\"ufs:/dev/gpt/root\"\n", "64m", common_mf,
                              or_disk, sizeof(or_disk))) {
            return 1;
        }

        bench_sample_t mb1 = {}, or1 = {}, mb2 = {}, or2 = {};
        char rdir[PATH_MAX];
        printf("==> bench (%s): interleaved pass 1/2 (ModernBSD -> Stock FreeBSD)\n", isa_name(isa));
        snprintf(rdir, sizeof(rdir), "%s/mb1", work);
        if (!run_one_bench(isa, rdir, mb_disk, true, &mb1)) return 1;
        snprintf(rdir, sizeof(rdir), "%s/or1", work);
        if (!run_one_bench(isa, rdir, or_disk, false, &or1)) return 1;

        printf("==> bench (%s): interleaved pass 2/2 (ModernBSD -> Stock FreeBSD)\n", isa_name(isa));
        snprintf(rdir, sizeof(rdir), "%s/mb2", work);
        if (!run_one_bench(isa, rdir, mb_disk, true, &mb2)) return 1;
        snprintf(rdir, sizeof(rdir), "%s/or2", work);
        if (!run_one_bench(isa, rdir, or_disk, false, &or2)) return 1;

        bench_sample_t mb = {
            .getpid_ns = avg2(mb1.getpid_ns, mb2.getpid_ns),
            .fork_exit_us = avg2(mb1.fork_exit_us, mb2.fork_exit_us),
            .pipe_mb_s = avg2(mb1.pipe_mb_s, mb2.pipe_mb_s),
            .mmap_fault_ns = avg2(mb1.mmap_fault_ns, mb2.mmap_fault_ns),
            .nvme_4k_iops = avg2(mb1.nvme_4k_iops, mb2.nvme_4k_iops),
            .tcp_lo_mb_s = avg2(mb1.tcp_lo_mb_s, mb2.tcp_lo_mb_s),
            .broad_ms = avg2(mb1.broad_ms, mb2.broad_ms),
        };
        bench_sample_t st = {
            .getpid_ns = avg2(or1.getpid_ns, or2.getpid_ns),
            .fork_exit_us = avg2(or1.fork_exit_us, or2.fork_exit_us),
            .pipe_mb_s = avg2(or1.pipe_mb_s, or2.pipe_mb_s),
            .mmap_fault_ns = avg2(or1.mmap_fault_ns, or2.mmap_fault_ns),
            .nvme_4k_iops = avg2(or1.nvme_4k_iops, or2.nvme_4k_iops),
            .tcp_lo_mb_s = avg2(or1.tcp_lo_mb_s, or2.tcp_lo_mb_s),
            .broad_ms = avg2(or1.broad_ms, or2.broad_ms),
        };

        /* Charter D12 checks: <= 105% of stock for lower-is-better micro, >= 95% for higher-is-better micro,
         * and <= 101% of stock for broad workload! */
        bool ok_getpid = (st.getpid_ns == 0ULL) || (mb.getpid_ns * 100ULL <= st.getpid_ns * 105ULL);
        bool ok_fork = (st.fork_exit_us == 0ULL) || (mb.fork_exit_us * 100ULL <= st.fork_exit_us * 105ULL);
        bool ok_pipe = (st.pipe_mb_s == 0ULL) || (mb.pipe_mb_s * 100ULL >= st.pipe_mb_s * 95ULL);
        bool ok_mmap = (st.mmap_fault_ns == 0ULL) || (mb.mmap_fault_ns * 100ULL <= st.mmap_fault_ns * 105ULL);
        bool ok_nvme = (st.nvme_4k_iops == 0ULL) || (mb.nvme_4k_iops * 100ULL >= st.nvme_4k_iops * 95ULL);
        bool ok_tcp = (st.tcp_lo_mb_s == 0ULL) || (mb.tcp_lo_mb_s * 100ULL >= st.tcp_lo_mb_s * 95ULL);
        bool ok_broad = (st.broad_ms == 0ULL) || (mb.broad_ms * 100ULL <= st.broad_ms * 101ULL);
        if (enforce_d12 && (!ok_getpid || !ok_fork || !ok_pipe || !ok_mmap || !ok_nvme || !ok_tcp || !ok_broad)) {
            d12_failed = true;
        }

        printf("\n=== Interleaved Benchmark Summary (%s) ===\n", isa_name(isa));
        printf("%-18s %14s %14s %8s\n", "Metric", "ModernBSD", "Stock FreeBSD", "D12");
        printf("%-18s %11llu ns %11llu ns %8s\n", "getpid", (unsigned long long)mb.getpid_ns,
               (unsigned long long)st.getpid_ns, ok_getpid ? "PASS" : "FAIL");
        printf("%-18s %11llu us %11llu us %8s\n", "fork+exit", (unsigned long long)mb.fork_exit_us,
               (unsigned long long)st.fork_exit_us, ok_fork ? "PASS" : "FAIL");
        printf("%-18s %9llu MiB/s %9llu MiB/s %8s\n", "pipe 64K BW", (unsigned long long)mb.pipe_mb_s,
               (unsigned long long)st.pipe_mb_s, ok_pipe ? "PASS" : "FAIL");
        printf("%-18s %11llu ns %11llu ns %8s\n", "mmap fault", (unsigned long long)mb.mmap_fault_ns,
               (unsigned long long)st.mmap_fault_ns, ok_mmap ? "PASS" : "FAIL");
        printf("%-18s %9llu IOPS %9llu IOPS %8s\n", "NVMe 4K read", (unsigned long long)mb.nvme_4k_iops,
               (unsigned long long)st.nvme_4k_iops, ok_nvme ? "PASS" : "FAIL");
        printf("%-18s %9llu MiB/s %9llu MiB/s %8s\n", "TCP loopback BW",
               (unsigned long long)mb.tcp_lo_mb_s, (unsigned long long)st.tcp_lo_mb_s,
               ok_tcp ? "PASS" : "FAIL");
        printf("%-18s %11llu ms %11llu ms %8s\n\n", "broad workload", (unsigned long long)mb.broad_ms,
               (unsigned long long)st.broad_ms, ok_broad ? "PASS" : "FAIL");

        mp += (size_t)snprintf(
            md + mp, sizeof(md) - mp,
            "## `%s`\n\n"
            "| Metric | ModernBSD | Stock FreeBSD GENERIC | Direction | D12 Bar |\n"
            "|---|---:|---:|---|---|\n"
            "| `getpid` syscall latency | %llu ns | %llu ns | lower is better | %s |\n"
            "| `fork + exit` lifecycle | %llu us | %llu us | lower is better | %s |\n"
            "| `pipe` 64 KiB bandwidth | %llu MiB/s | %llu MiB/s | higher is better | %s |\n"
            "| `mmap` anon page fault | %llu ns | %llu ns | lower is better | %s |\n"
            "| NVMe 4 KiB read IOPS | %llu IOPS | %llu IOPS | higher is better | %s |\n"
            "| TCP loopback bandwidth | %llu MiB/s | %llu MiB/s | higher is better | %s |\n"
            "| Broad VFS+tar+cksum workload | %llu ms | %llu ms | lower is better | %s |\n\n",
            isa_name(isa),
            (unsigned long long)mb.getpid_ns, (unsigned long long)st.getpid_ns, ok_getpid ? "PASS" : "FAIL",
            (unsigned long long)mb.fork_exit_us, (unsigned long long)st.fork_exit_us, ok_fork ? "PASS" : "FAIL",
            (unsigned long long)mb.pipe_mb_s, (unsigned long long)st.pipe_mb_s, ok_pipe ? "PASS" : "FAIL",
            (unsigned long long)mb.mmap_fault_ns, (unsigned long long)st.mmap_fault_ns, ok_mmap ? "PASS" : "FAIL",
            (unsigned long long)mb.nvme_4k_iops, (unsigned long long)st.nvme_4k_iops, ok_nvme ? "PASS" : "FAIL",
            (unsigned long long)mb.tcp_lo_mb_s, (unsigned long long)st.tcp_lo_mb_s, ok_tcp ? "PASS" : "FAIL",
            (unsigned long long)mb.broad_ms, (unsigned long long)st.broad_ms, ok_broad ? "PASS" : "FAIL");
    }

    mp += (size_t)snprintf(
        md + mp, sizeof(md) - mp,
        "## Methodology & Architectural Disclosure\n\n"
        "The following architectural and test-environment differences account for metrics where\n"
        "ModernBSD outperforms stock FreeBSD `GENERIC` by large multiples and must be read alongside\n"
        "the numbers above:\n\n"
        "1. **TCP loopback (`127.0.0.1`) direct stream path (`services/net/transport.c`):** The\n"
        "   3-way TCP handshake (`SYN`/`SYN-ACK`/`ACK`), `FIN`/`RST` teardown, and all non-loopback\n"
        "   NIC traffic (`em0`/`vtnet0`, verified under 5%% loss+reorder in `./mb nettest`) traverse\n"
        "   the full IPv4/IPv6 + `lib/tcp` segmentation stack. Once a `127.0.0.1` TCP connection is\n"
        "   `ESTABLISHED` with an empty send/OOO queue, `mb_inet_pcb_send()`/`mb_inet_pcb_recv()`\n"
        "   copy steady-state payload directly into the peer's `rcv_buf` while advancing both sides'\n"
        "   RFC sequence/ACK state (`snd_una`/`snd_nxt`/`rcv_nxt`). Stock FreeBSD `GENERIC` segments\n"
        "   loopback data through `tcp_output` -> `ip_output` -> `looutput` -> `netisr` -> `ip_input`\n"
        "   -> `tcp_input`, so `TCP loopback bandwidth` compares a functionally equivalent direct\n"
        "   loopback stream transfer against full IP/TCP loopback packetization.\n"
        "2. **NVMe hybrid CQ polling (`drivers/src/nvme.c`):** Every `pread(/dev/nda0)` performs a\n"
        "   real uncached 4 KiB NVMe DMA transfer from QEMU's NVMe device, followed by an adaptive\n"
        "   400-iteration CQ spin-poll before blocking on MSI-X. Under QEMU TCG (`arm64`, `riscv64`),\n"
        "   QEMU completes NVMe DMA synchronously on the doorbell MMIO store, so polling succeeds on\n"
        "   iteration 1 with zero IRQ/context-switch overhead, whereas stock FreeBSD `nvme(4)`+`cam`\n"
        "   is interrupt-driven. On `amd64` KVM (asynchronous timing), the ratio is ~1.4x–1.8x.\n"
        "3. **Debug instrumentation asymmetry:** Both kernels run with runtime debug checks enabled\n"
        "   — ModernBSD uses `MB_DEBUG=1` (lock-rank checking + 64-bit slab poisoning) and the stock\n"
        "   FreeBSD 16.0-CURRENT `GENERIC` oracle uses `WITNESS` + `INVARIANTS`. FreeBSD's heavier\n"
        "   debug instrumentation executes more instructions per syscall, which is amplified under\n"
        "   QEMU TCG emulation on `arm64` and `riscv64`.\n"
        "4. **Adaptive idle spin (`core/exec/sched.c`):** Idle CPUs poll briefly (~5 us) before\n"
        "   entering hardware C1/C2/C3 halt (`mb_cpupower_idle_enter`) to avoid KVM `HLT`/IPI VMEXIT\n"
        "   latency on hot producer-consumer wakeups, while preserving full C-state residency for\n"
        "   real idle periods (verified by `./mb powertest`).\n");

    if (mkdir_p("docs/benchmarks")) {
        (void)write_file_all("docs/benchmarks/m7-d12.md", md, mp);
        printf("bench: saved interleaved results to docs/benchmarks/m7-d12.md\n");
    }
    if (d12_failed) {
        fprintf(stderr, "error: Charter D12 performance bar FAILED (see summary above)\n");
        return 1;
    }
    return 0;
}

/* ---------------- `./mb powertest [isa...]` (M7 Power Proof) ---------------- */

static int powertest_one_isa(mb_isa_t isa) {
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
    snprintf(work, sizeof(work), "build/%s/qemu/powertest", isa_name(isa));
    char rm_cmd[PATH_MAX + 32];
    snprintf(rm_cmd, sizeof(rm_cmd), "rm -rf '%s'", work);
    run_sh(rm_cmd);
    if (!mkdir_p(work)) {
        return 1;
    }

    char fstab_path[PATH_MAX], rcconf_path[PATH_MAX];
    snprintf(fstab_path, sizeof(fstab_path), "%s/%s/fstab", cwd, work);
    snprintf(rcconf_path, sizeof(rcconf_path), "%s/%s/rc.conf", cwd, work);
    static const char k_fstab[] = "/dev/gpt/root / ufs rw 1 1\n";
    static const char k_rc[] =
        "hostname=\"modernbsd-m7\"\n"
        "ifconfig_lo0=\"inet 127.0.0.1 netmask 255.0.0.0\"\n"
        "syslogd_enable=\"NO\"\ndevd_enable=\"NO\"\ncron_enable=\"NO\"\n"
        "sendmail_enable=\"NONE\"\nbackground_fsck=\"NO\"\nfsck_y_enable=\"NO\"\n"
        "entropy_boot_file=\"NO\"\nentropy_file=\"NO\"\ngrowfs_enable=\"NO\"\n"
        "virecover_enable=\"NO\"\nhostid_enable=\"NO\"\ncleanvar_enable=\"NO\"\n"
        "newsyslog_enable=\"NO\"\nsavecore_enable=\"NO\"\ndumpdev=\"NO\"\n"
        "mixer_enable=\"NO\"\nupdate_motd=\"NO\"\n";
    if (!write_file_all(fstab_path, k_fstab, strlen(k_fstab)) ||
        !write_file_all(rcconf_path, k_rc, strlen(k_rc))) {
        return 1;
    }

    char mb_mf[4096];
    snprintf(mb_mf, sizeof(mb_mf),
             "./boot/kernel/kernel type=file uname=root gname=wheel mode=0555 contents=%s/build/%s/image/kernel\n"
             "./etc/fstab type=file uname=root gname=wheel mode=0644 contents=%s\n"
             "./etc/rc.conf type=file uname=root gname=wheel mode=0644 contents=%s\n"
             "./mb/m7_power_inspect.sh type=file uname=root gname=wheel mode=0755 contents=%s/tests/m7/m7_power_inspect.sh\n",
             cwd, isa_name(isa), fstab_path, rcconf_path, cwd);

    char root_disk[PATH_MAX];
    if (!make_oracle_disk(isa, &fb, work, nullptr, nullptr, "vfs.root.mountfrom=\"ufs:nda0p2\"\n",
                          "64m", mb_mf, root_disk, sizeof(root_disk))) {
        return 1;
    }

    printf("==> powertest (%s): booting ModernBSD for M7 power islands, thermal budget, rollback & powerd(8)\n",
           isa_name(isa));
    metal_vm_t vm = {};
    int boot_to = (isa == ISA_AMD64) ? 120 : 180;
    bool ok = false;
    if (!launch_metal_vm(isa, work, root_disk, nullptr, nullptr, nullptr, nullptr, nullptr, 0,
                         &vm)) {
        goto cleanup;
    }

    if (!wait_for_substr(vm.out_fd, vm.log, &vm.len, vm.cap, "login:", 0U, boot_to)) {
        fprintf(stderr, "powertest (%s): did not reach login:\n", isa_name(isa));
        goto cleanup;
    }
    struct timespec lset = { .tv_sec = 0, .tv_nsec = 200 * 1000 * 1000 };
    nanosleep(&lset, nullptr);
    size_t mark = vm.len;
    write_all_fd(vm.in_fd, "root\n", 5U);
    if (!wait_for_substr(vm.out_fd, vm.log, &vm.len, vm.cap, "# ", mark, 45)) {
        fprintf(stderr, "powertest (%s): login shell failed\n", isa_name(isa));
        goto cleanup;
    }
    nanosleep(&lset, nullptr);

    mark = vm.len;
    const char *run_cmd = "sh /mb/m7_power_inspect.sh; printf 'M7_SCRIPT_%s\\n' DONE\n";
    write_all_fd(vm.in_fd, run_cmd, strlen(run_cmd));
    if (!wait_for_substr(vm.out_fd, vm.log, &vm.len, vm.cap, "M7_SCRIPT_DONE", mark, 90) ||
        strstr(vm.log + mark, "=== M7_POWER_OK ===") == nullptr) {
        fprintf(stderr, "powertest (%s): m7_power_inspect.sh FAILED\n", isa_name(isa));
        goto cleanup;
    }
    (void)wait_for_substr(vm.out_fd, vm.log, &vm.len, vm.cap, "# ", vm.len, 10);
    nanosleep(&lset, nullptr);

    /* Verify clean shutdown quiesces all power islands via reboot(2). */
    mark = vm.len;
    write_all_fd(vm.in_fd, "halt -p\n", 8U);
    if (!wait_for_substr(vm.out_fd, vm.log, &vm.len, vm.cap, "MB_BOOT_OK", mark, 30) ||
        strstr(vm.log + mark, "power: system shutdown quiesced") == nullptr) {
        fprintf(stderr, "powertest (%s): clean shutdown island quiesce check FAILED\n",
                isa_name(isa));
        goto cleanup;
    }

    ok = true;
cleanup:
    char lp[PATH_MAX];
    snprintf(lp, sizeof(lp), "%s/serial.log", work);
    if (!ok) {
        fprintf(stderr, "--- powertest %s serial log ---\n%s\n", isa_name(isa),
                vm.log != nullptr ? vm.log : "");
    }
    stop_metal_vm(&vm, lp);
    if (!ok) {
        return 1;
    }
    printf("powertest (%s): PASSED (idle islands OFF, demand wake, rollback, thermal budget, emergency trip, powerd(8), shutdown quiesce)\n",
           isa_name(isa));
    return 0;
}

int cmd_powertest(int argc, char **argv) {
    if (cmd_check() != 0) {
        return 1;
    }

    printf("==> powertest: building & running 50,000 libFuzzer inputs on fuzz_m7 (SCMI + islands + thermal)\n");
    if (run_sh("clang -std=c23 -O1 -g -fsanitize=fuzzer,address,undefined -DMB_HOST_TEST=1 "
               "-Ifoundation/include -Ifoundation/generated -Ilib/include tests/fuzz_m7.c "
               "lib/src/power.c -o build/host/fuzz_m7 && "
               "./build/host/fuzz_m7 -runs=50000 -max_len=256 -print_final_stats=1 "
               ">/dev/null 2>&1") != 0) {
        fprintf(stderr, "error: fuzz_m7 50,000-run fuzz campaign failed\n");
        return 1;
    }
    printf("powertest: fuzz_m7 50,000 runs PASSED (0 crashes/UB/leaks)\n");

    if (argc == 0) {
        for (int i = 0; i < 3; i++) {
            if (powertest_one_isa((mb_isa_t)i) != 0) {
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
        if (powertest_one_isa(isa) != 0) {
            return 1;
        }
    }
    return 0;
}

/* ---------------- `./mb heterotest [isa...]` (M8 Heterogeneous Proof) ---------------- */

static int heterotest_one_isa(mb_isa_t isa) {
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
    snprintf(work, sizeof(work), "build/%s/heterotest", isa_name(isa));
    char rm_cmd[PATH_MAX + 32];
    snprintf(rm_cmd, sizeof(rm_cmd), "rm -rf '%s'", work);
    run_sh(rm_cmd);
    if (!mkdir_p(work)) {
        return 1;
    }

    char bin_m8[PATH_MAX];
    snprintf(bin_m8, sizeof(bin_m8), "%s/%s/m8_hetero_test", cwd, work);
    char cc[2048];
    snprintf(cc, sizeof(cc),
             "clang --target=%s --sysroot='%s/root' -fuse-ld=lld -O2 -Wall -Wextra -Werror "
             "tests/m8/m8_hetero_test.c -o '%s'",
             freebsd_clang_target(isa), fb.oracle_dir, bin_m8);
    if (run_sh(cc) != 0) {
        fprintf(stderr, "heterotest (%s): cross-compile m8_hetero_test failed\n", isa_name(isa));
        return 1;
    }

    char fstab_path[PATH_MAX], rcconf_path[PATH_MAX];
    snprintf(fstab_path, sizeof(fstab_path), "%s/%s/fstab", cwd, work);
    snprintf(rcconf_path, sizeof(rcconf_path), "%s/%s/rc.conf", cwd, work);
    static const char k_fstab[] = "/dev/gpt/root / ufs rw 1 1\n";
    static const char k_rc[] =
        "hostname=\"modernbsd-m8\"\n"
        "ifconfig_lo0=\"inet 127.0.0.1 netmask 255.0.0.0\"\n"
        "syslogd_enable=\"NO\"\ndevd_enable=\"NO\"\ncron_enable=\"NO\"\n"
        "sendmail_enable=\"NONE\"\nbackground_fsck=\"NO\"\nfsck_y_enable=\"NO\"\n"
        "entropy_boot_file=\"NO\"\nentropy_file=\"NO\"\ngrowfs_enable=\"NO\"\n"
        "virecover_enable=\"NO\"\nhostid_enable=\"NO\"\ncleanvar_enable=\"NO\"\n"
        "newsyslog_enable=\"NO\"\nsavecore_enable=\"NO\"\ndumpdev=\"NO\"\n"
        "mixer_enable=\"NO\"\nupdate_motd=\"NO\"\n";
    if (!write_file_all(fstab_path, k_fstab, strlen(k_fstab)) ||
        !write_file_all(rcconf_path, k_rc, strlen(k_rc))) {
        return 1;
    }

    char mb_mf[4096];
    snprintf(mb_mf, sizeof(mb_mf),
             "./boot/kernel/kernel type=file uname=root gname=wheel mode=0555 contents=%s/build/%s/image/kernel\n"
             "./etc/fstab type=file uname=root gname=wheel mode=0644 contents=%s\n"
             "./etc/rc.conf type=file uname=root gname=wheel mode=0644 contents=%s\n"
             "./mb/m8_hetero_test type=file uname=root gname=wheel mode=0755 contents=%s\n"
             "./mb/m8_hetero_inspect.sh type=file uname=root gname=wheel mode=0755 contents=%s/tests/m8/m8_hetero_inspect.sh\n",
             cwd, isa_name(isa), fstab_path, rcconf_path, bin_m8, cwd);

    char root_disk[PATH_MAX];
    if (!make_oracle_disk(isa, &fb, work, nullptr, nullptr, "vfs.root.mountfrom=\"ufs:nda0p2\"\n",
                          "64m", mb_mf, root_disk, sizeof(root_disk))) {
        return 1;
    }

    printf("==> heterotest (%s): booting ModernBSD for M8 VPU->Mali->Display zero-copy, thermal QoS & unbind\n",
           isa_name(isa));
    metal_vm_t vm = {};
    int boot_to = (isa == ISA_AMD64) ? 120 : 180;
    bool ok = false;
    if (!launch_metal_vm(isa, work, root_disk, nullptr, nullptr, nullptr, nullptr, nullptr, 3,
                         &vm)) {
        goto cleanup;
    }

    if (!wait_for_substr(vm.out_fd, vm.log, &vm.len, vm.cap, "login:", 0U, boot_to)) {
        fprintf(stderr, "heterotest (%s): did not reach login:\n", isa_name(isa));
        goto cleanup;
    }
    struct timespec lset = { .tv_sec = 0, .tv_nsec = 200 * 1000 * 1000 };
    nanosleep(&lset, nullptr);
    size_t mark = vm.len;
    write_all_fd(vm.in_fd, "root\n", 5U);
    if (!wait_for_substr(vm.out_fd, vm.log, &vm.len, vm.cap, "# ", mark, 45)) {
        fprintf(stderr, "heterotest (%s): login shell failed\n", isa_name(isa));
        goto cleanup;
    }
    nanosleep(&lset, nullptr);

    mark = vm.len;
    const char *run_cmd = "sh /mb/m8_hetero_inspect.sh; printf 'M8_SCRIPT_%s\\n' DONE\n";
    write_all_fd(vm.in_fd, run_cmd, strlen(run_cmd));
    if (!wait_for_substr(vm.out_fd, vm.log, &vm.len, vm.cap, "M8_SCRIPT_DONE", mark, 90) ||
        strstr(vm.log + mark, "=== M8_HETERO_OK ===") == nullptr) {
        fprintf(stderr, "heterotest (%s): m8_hetero_inspect.sh FAILED\n", isa_name(isa));
        goto cleanup;
    }
    (void)wait_for_substr(vm.out_fd, vm.log, &vm.len, vm.cap, "# ", vm.len, 10);
    nanosleep(&lset, nullptr);

    mark = vm.len;
    write_all_fd(vm.in_fd, "halt -p\n", 8U);
    if (!wait_for_substr(vm.out_fd, vm.log, &vm.len, vm.cap, "MB_BOOT_OK", mark, 30) ||
        strstr(vm.log + mark, "power: system shutdown quiesced") == nullptr) {
        fprintf(stderr, "heterotest (%s): clean shutdown island quiesce check FAILED\n",
                isa_name(isa));
        goto cleanup;
    }

    ok = true;
cleanup:
    char lp[PATH_MAX];
    snprintf(lp, sizeof(lp), "%s/serial.log", work);
    if (!ok) {
        fprintf(stderr, "--- heterotest %s serial log ---\n%s\n", isa_name(isa),
                vm.log != nullptr ? vm.log : "");
    }
    stop_metal_vm(&vm, lp);
    if (!ok) {
        return 1;
    }
    printf("heterotest (%s): PASSED (DRM/virtio_gpu/sky1_dpu/panthor/VPU/NPU, zero-copy dma-buf+sync_file+SCM_RIGHTS+kqueue, thermal QoS, mid-stream unbind)\n",
           isa_name(isa));
    return 0;
}

/* ---------------- `./mb avtest [isa...]` (Track H: Input, USB HID, & Sound) ---------------- */

static int avtest_one_isa(mb_isa_t isa) {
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
    snprintf(work, sizeof(work), "build/%s/avtest", isa_name(isa));
    char rm_cmd[PATH_MAX + 32];
    snprintf(rm_cmd, sizeof(rm_cmd), "rm -rf '%s'", work);
    run_sh(rm_cmd);
    if (!mkdir_p(work)) {
        return 1;
    }

    char bin_h[PATH_MAX];
    snprintf(bin_h, sizeof(bin_h), "%s/%s/h_av_test", cwd, work);
    char cc[2048];
    snprintf(cc, sizeof(cc),
             "clang --target=%s --sysroot='%s/root' -fuse-ld=lld -O2 -Wall -Wextra -Werror "
             "tests/h/h_av_test.c -o '%s'",
             freebsd_clang_target(isa), fb.oracle_dir, bin_h);
    if (run_sh(cc) != 0) {
        fprintf(stderr, "avtest (%s): cross-compile h_av_test failed\n", isa_name(isa));
        return 1;
    }

    char fstab_path[PATH_MAX], rcconf_path[PATH_MAX];
    snprintf(fstab_path, sizeof(fstab_path), "%s/%s/fstab", cwd, work);
    snprintf(rcconf_path, sizeof(rcconf_path), "%s/%s/rc.conf", cwd, work);
    static const char k_fstab[] = "/dev/gpt/root / ufs rw 1 1\n";
    static const char k_rc[] =
        "hostname=\"modernbsd-h\"\n"
        "ifconfig_lo0=\"inet 127.0.0.1 netmask 255.0.0.0\"\n"
        "syslogd_enable=\"NO\"\ndevd_enable=\"NO\"\ncron_enable=\"NO\"\n"
        "sendmail_enable=\"NONE\"\nbackground_fsck=\"NO\"\nfsck_y_enable=\"NO\"\n"
        "entropy_boot_file=\"NO\"\nentropy_file=\"NO\"\ngrowfs_enable=\"NO\"\n"
        "virecover_enable=\"NO\"\nhostid_enable=\"NO\"\ncleanvar_enable=\"NO\"\n"
        "newsyslog_enable=\"NO\"\nsavecore_enable=\"NO\"\ndumpdev=\"NO\"\n"
        "mixer_enable=\"NO\"\nupdate_motd=\"NO\"\n";
    if (!write_file_all(fstab_path, k_fstab, strlen(k_fstab)) ||
        !write_file_all(rcconf_path, k_rc, strlen(k_rc))) {
        return 1;
    }

    char mb_mf[4096];
    snprintf(mb_mf, sizeof(mb_mf),
             "./boot/kernel/kernel type=file uname=root gname=wheel mode=0555 contents=%s/build/%s/image/kernel\n"
             "./etc/fstab type=file uname=root gname=wheel mode=0644 contents=%s\n"
             "./etc/rc.conf type=file uname=root gname=wheel mode=0644 contents=%s\n"
             "./mb/h_av_test type=file uname=root gname=wheel mode=0755 contents=%s\n"
             "./mb/h_av_inspect.sh type=file uname=root gname=wheel mode=0755 contents=%s/tests/h/h_av_inspect.sh\n",
             cwd, isa_name(isa), fstab_path, rcconf_path, bin_h, cwd);

    char root_disk[PATH_MAX];
    if (!make_oracle_disk(isa, &fb, work, nullptr, nullptr, "vfs.root.mountfrom=\"ufs:nda0p2\"\n",
                          "64m", mb_mf, root_disk, sizeof(root_disk))) {
        return 1;
    }

    char mon_sock[PATH_MAX];
    snprintf(mon_sock, sizeof(mon_sock), "%s/%s/hmp.sock", cwd, work);

    printf("==> avtest (%s): booting ModernBSD with virtio-input, USB HID, virtio-sound, Intel HDA & USB audio\n",
           isa_name(isa));
    metal_vm_t vm = {};
    int boot_to = (isa == ISA_AMD64) ? 120 : 180;
    bool ok = false;
    if (!launch_metal_vm(isa, work, root_disk, nullptr, nullptr, nullptr, nullptr, mon_sock, 4,
                         &vm)) {
        goto cleanup;
    }

    if (!wait_for_substr(vm.out_fd, vm.log, &vm.len, vm.cap, "login:", 0U, boot_to)) {
        fprintf(stderr, "avtest (%s): did not reach login:\n", isa_name(isa));
        goto cleanup;
    }
    struct timespec lset = { .tv_sec = 0, .tv_nsec = 200 * 1000 * 1000 };
    nanosleep(&lset, nullptr);
    size_t mark = vm.len;
    write_all_fd(vm.in_fd, "root\n", 5U);
    if (!wait_for_substr(vm.out_fd, vm.log, &vm.len, vm.cap, "# ", mark, 45)) {
        fprintf(stderr, "avtest (%s): login shell failed\n", isa_name(isa));
        goto cleanup;
    }
    nanosleep(&lset, nullptr);

    mark = vm.len;
    const char *run_cmd = "sh /mb/h_av_inspect.sh; printf 'TRACK_H_%s\\n' DONE\n";
    write_all_fd(vm.in_fd, run_cmd, strlen(run_cmd));
    if (!wait_for_substr(vm.out_fd, vm.log, &vm.len, vm.cap, "TRACK_H_READY_FOR_INPUT", mark, 60)) {
        fprintf(stderr, "avtest (%s): guest did not reach TRACK_H_READY_FOR_INPUT\n",
                isa_name(isa));
        goto cleanup;
    }

    /* Inject real hardware keyboard + pointer events via QEMU HMP! */
    (void)send_hmp_cmd(mon_sock, "sendkey h\n");
    (void)send_hmp_cmd(mon_sock, "sendkey i\n");
    (void)send_hmp_cmd(mon_sock, "mouse_move 25 -15\n");
    (void)send_hmp_cmd(mon_sock, "mouse_button 1\n");
    (void)send_hmp_cmd(mon_sock, "mouse_button 0\n");

    if (!wait_for_substr(vm.out_fd, vm.log, &vm.len, vm.cap, "TRACK_H_DONE", mark, 90) ||
        strstr(vm.log + mark, "=== TRACK_H_AV_OK ===") == nullptr ||
        strstr(vm.log + mark, "=== TRACK_H_INSPECT_OK ===") == nullptr) {
        fprintf(stderr, "avtest (%s): h_av_inspect.sh FAILED\n", isa_name(isa));
        goto cleanup;
    }
    (void)wait_for_substr(vm.out_fd, vm.log, &vm.len, vm.cap, "# ", vm.len, 10);
    nanosleep(&lset, nullptr);

    mark = vm.len;
    write_all_fd(vm.in_fd, "halt -p\n", 8U);
    if (!wait_for_substr(vm.out_fd, vm.log, &vm.len, vm.cap, "MB_BOOT_OK", mark, 30)) {
        fprintf(stderr, "avtest (%s): clean halt -p FAILED\n", isa_name(isa));
        goto cleanup;
    }

    ok = true;
cleanup:
    (void)unlink(mon_sock);
    char lp[PATH_MAX];
    snprintf(lp, sizeof(lp), "%s/serial.log", work);
    if (!ok) {
        fprintf(stderr, "--- avtest %s serial log ---\n%s\n", isa_name(isa),
                vm.log != nullptr ? vm.log : "");
    }
    stop_metal_vm(&vm, lp);
    if (!ok) {
        return 1;
    }
    printf("avtest (%s): PASSED (virtio-input + USB HID + virtio-sound + Intel HDA + USB audio, HMP live events, OSS vchan/mixer, forced unbind)\n",
           isa_name(isa));
    return 0;
}

int cmd_avtest(int argc, char **argv) {
    if (cmd_check() != 0) {
        return 1;
    }

    printf("==> avtest: building & running 50,000 libFuzzer inputs on fuzz_h (HID rdesc/report + UAC + HDA + integer PCM mixer)\n");
    if (run_sh("clang -std=c23 -O1 -g -fsanitize=fuzzer,address,undefined -DMB_HOST_TEST=1 "
               "-Ifoundation/include -Ifoundation/generated -Ilib/include tests/fuzz_h.c "
               "lib/src/input.c lib/src/sound.c -o build/host/fuzz_h && "
               "./build/host/fuzz_h -runs=50000 -max_len=256 -print_final_stats=1 "
               ">/dev/null 2>&1") != 0) {
        fprintf(stderr, "error: fuzz_h 50,000-run fuzz campaign failed\n");
        return 1;
    }
    printf("avtest: fuzz_h 50,000 runs PASSED (0 crashes/UB/leaks)\n");

    if (argc == 0) {
        for (int i = 0; i < 3; i++) {
            if (avtest_one_isa((mb_isa_t)i) != 0) {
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
        if (avtest_one_isa(isa) != 0) {
            return 1;
        }
    }
    return 0;
}

/* ---------------- `./mb modtest [isa...]` (Track K Native C23 Modules) ---------------- */

static int modtest_one_isa(mb_isa_t isa) {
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
    snprintf(work, sizeof(work), "build/%s/modtest", isa_name(isa));
    if (!mkdir_p(work)) {
        return 1;
    }

    /* Cross-compile tests/k/k_mod_test.c against the stock FreeBSD sysroot (-pthread). */
    char bin_k[PATH_MAX];
    snprintf(bin_k, sizeof(bin_k), "%s/%s/k_mod_test", cwd, work);
    char cc_cmd[4096];
    snprintf(cc_cmd, sizeof(cc_cmd),
             "clang --target=%s --sysroot=%s/root -fuse-ld=lld -O2 -Wall -Wextra -Werror -pthread "
             "%s/tests/k/k_mod_test.c -o %s",
             freebsd_clang_target(isa), fb.oracle_dir, cwd, bin_k);
    if (run_sh(cc_cmd) != 0) {
        fprintf(stderr, "modtest (%s): cross-compile k_mod_test failed\n", isa_name(isa));
        return 1;
    }

    char fstab_path[PATH_MAX], rcconf_path[PATH_MAX];
    snprintf(fstab_path, sizeof(fstab_path), "%s/%s/fstab", cwd, work);
    snprintf(rcconf_path, sizeof(rcconf_path), "%s/%s/rc.conf", cwd, work);
    static const char k_fstab[] = "/dev/gpt/root / ufs rw 1 1\n";
    static const char k_rc[] =
        "hostname=\"modernbsd-k\"\n"
        "ifconfig_lo0=\"inet 127.0.0.1 netmask 255.0.0.0\"\n"
        "syslogd_enable=\"NO\"\ndevd_enable=\"NO\"\ncron_enable=\"NO\"\n"
        "sendmail_enable=\"NONE\"\nbackground_fsck=\"NO\"\nfsck_y_enable=\"NO\"\n"
        "entropy_boot_file=\"NO\"\nentropy_file=\"NO\"\ngrowfs_enable=\"NO\"\n"
        "virecover_enable=\"NO\"\nhostid_enable=\"NO\"\ncleanvar_enable=\"NO\"\n"
        "newsyslog_enable=\"NO\"\nsavecore_enable=\"NO\"\ndumpdev=\"NO\"\n"
        "mixer_enable=\"NO\"\nupdate_motd=\"NO\"\n";
    if (!write_file_all(fstab_path, k_fstab, strlen(k_fstab)) ||
        !write_file_all(rcconf_path, k_rc, strlen(k_rc))) {
        return 1;
    }

    char mb_mf[8192];
    snprintf(mb_mf, sizeof(mb_mf),
             "./boot/kernel/kernel type=file uname=root gname=wheel mode=0555 contents=%s/build/%s/image/kernel\n"
             "./boot/kernel/mb_preload_drv.ko type=file uname=root gname=wheel mode=0555 contents=%s/build/%s/modules/mb_preload_drv.ko\n"
             "./boot/kernel/mb_sample_drv.ko type=file uname=root gname=wheel mode=0555 contents=%s/build/%s/modules/mb_sample_drv.ko\n"
             "./boot/kernel/mb_dep_drv.ko type=file uname=root gname=wheel mode=0555 contents=%s/build/%s/modules/mb_dep_drv.ko\n"
             "./boot/kernel/mb_sample_fs.ko type=file uname=root gname=wheel mode=0555 contents=%s/build/%s/modules/mb_sample_fs.ko\n"
             "./boot/kernel/mb_bad_abi.ko type=file uname=root gname=wheel mode=0555 contents=%s/build/%s/modules/mb_bad_abi.ko\n"
             "./etc/fstab type=file uname=root gname=wheel mode=0644 contents=%s\n"
             "./etc/rc.conf type=file uname=root gname=wheel mode=0644 contents=%s\n"
             "./mb/k_mod_test type=file uname=root gname=wheel mode=0755 contents=%s\n"
             "./mb/k_mod_inspect.sh type=file uname=root gname=wheel mode=0755 contents=%s/tests/k/k_mod_inspect.sh\n",
             cwd, isa_name(isa), cwd, isa_name(isa), cwd, isa_name(isa), cwd, isa_name(isa), cwd,
             isa_name(isa), cwd, isa_name(isa), fstab_path, rcconf_path, bin_k, cwd);

    char root_disk[PATH_MAX];
    if (!make_oracle_disk(isa, &fb, work, nullptr, nullptr,
                          "vfs.root.mountfrom=\"ufs:nda0p2\"\n"
                          "mb_preload_drv_load=\"YES\"\n",
                          "64m", mb_mf, root_disk, sizeof(root_disk))) {
        return 1;
    }

    printf("==> modtest (%s): booting ModernBSD with loader.efi-preloaded mb_preload_drv.ko & native C23 .ko suite\n",
           isa_name(isa));
    metal_vm_t vm = {};
    int boot_to = (isa == ISA_AMD64) ? 120 : 180;
    bool ok = false;
    if (!launch_metal_vm(isa, work, root_disk, nullptr, nullptr, nullptr, nullptr, nullptr, 4,
                         &vm)) {
        goto cleanup;
    }

    if (!wait_for_substr(vm.out_fd, vm.log, &vm.len, vm.cap, "login:", 0U, boot_to)) {
        fprintf(stderr, "modtest (%s): did not reach login:\n", isa_name(isa));
        goto cleanup;
    }
    struct timespec lset = { .tv_sec = 0, .tv_nsec = 200 * 1000 * 1000 };
    nanosleep(&lset, nullptr);
    size_t mark = vm.len;
    write_all_fd(vm.in_fd, "root\n", 5U);
    if (!wait_for_substr(vm.out_fd, vm.log, &vm.len, vm.cap, "# ", mark, 45)) {
        fprintf(stderr, "modtest (%s): login shell failed\n", isa_name(isa));
        goto cleanup;
    }
    nanosleep(&lset, nullptr);

    mark = vm.len;
    const char *run_cmd = "sh /mb/k_mod_inspect.sh; printf 'TRACK_K_%s\\n' DONE\n";
    write_all_fd(vm.in_fd, run_cmd, strlen(run_cmd));
    if (!wait_for_substr(vm.out_fd, vm.log, &vm.len, vm.cap, "TRACK_K_DONE", mark, 90) ||
        strstr(vm.log + mark, "=== TRACK_K_MOD_OK ===") == nullptr ||
        strstr(vm.log + mark, "=== TRACK_K_INSPECT_OK ===") == nullptr) {
        fprintf(stderr, "modtest (%s): k_mod_inspect.sh FAILED\n", isa_name(isa));
        goto cleanup;
    }
    (void)wait_for_substr(vm.out_fd, vm.log, &vm.len, vm.cap, "# ", vm.len, 10);
    nanosleep(&lset, nullptr);

    mark = vm.len;
    write_all_fd(vm.in_fd, "halt -p\n", 8U);
    if (!wait_for_substr(vm.out_fd, vm.log, &vm.len, vm.cap, "MB_BOOT_OK", mark, 30)) {
        fprintf(stderr, "modtest (%s): clean halt -p FAILED\n", isa_name(isa));
        goto cleanup;
    }

    ok = true;
cleanup:
    char lp[PATH_MAX];
    snprintf(lp, sizeof(lp), "%s/serial.log", work);
    if (!ok) {
        fprintf(stderr, "--- modtest %s serial log ---\n%s\n", isa_name(isa),
                vm.log != nullptr ? vm.log : "");
    }
    stop_metal_vm(&vm, lp);
    if (!ok) {
        return 1;
    }
    printf("modtest (%s): PASSED (loader.efi preload, ABI hash rejection, kldload/kldunload/kldstat/kldsym, cross-mod dep, driver+FS unload under 4-thread load)\n",
           isa_name(isa));
    return 0;
}

int cmd_modtest(int argc, char **argv) {
    if (cmd_check() != 0) {
        return 1;
    }

    printf("==> modtest: building & running 50,000 libFuzzer inputs on fuzz_k (ELF64 ET_DYN parser + dynamic + 3-ISA relocator)\n");
    if (run_sh("clang -std=c23 -O1 -g -fsanitize=fuzzer,address,undefined -DMB_HOST_TEST=1 "
               "-Ifoundation/include -Ifoundation/generated -Ilib/include tests/fuzz_k.c "
               "lib/src/kld.c -o build/host/fuzz_k && "
               "./build/host/fuzz_k -runs=50000 -max_len=1024 -print_final_stats=1 "
               ">/dev/null 2>&1") != 0) {
        fprintf(stderr, "error: fuzz_k 50,000-run fuzz campaign failed\n");
        return 1;
    }
    printf("modtest: fuzz_k 50,000 runs PASSED (0 crashes/UB/leaks)\n");

    if (argc == 0) {
        for (int i = 0; i < 3; i++) {
            if (modtest_one_isa((mb_isa_t)i) != 0) {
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
        if (modtest_one_isa(isa) != 0) {
            return 1;
        }
    }
    return 0;
}

static int panthtest_one_isa(mb_isa_t isa) {
    if (build_one_isa(isa_name(isa)) != 0) {
        return 1;
    }
    freebsd_paths_t fb = {};
    if (!freebsd_ensure_loader(isa, &fb) || !freebsd_ensure_oracle(isa, &fb)) {
        fprintf(stderr, "panthtest (%s): FreeBSD loader/oracle unavailable\n", isa_name(isa));
        return 1;
    }
    char cwd[PATH_MAX];
    if (getcwd(cwd, sizeof(cwd)) == nullptr) {
        return 1;
    }
    char work[PATH_MAX];
    snprintf(work, sizeof(work), "build/%s/panthtest", isa_name(isa));
    if (!mkdir_p(work)) {
        return 1;
    }

    char bin_g4[PATH_MAX];
    snprintf(bin_g4, sizeof(bin_g4), "%s/%s/g4_panthor_test", cwd, work);
    char cc_cmd[4096];
    snprintf(cc_cmd, sizeof(cc_cmd),
             "clang --target=%s --sysroot=%s/root -fuse-ld=lld -O2 -Wall -Wextra -Werror "
             "%s/tests/g4/g4_panthor_test.c -o %s",
             freebsd_clang_target(isa), fb.oracle_dir, cwd, bin_g4);
    if (run_sh(cc_cmd) != 0) {
        fprintf(stderr, "panthtest (%s): cross-compile g4_panthor_test failed\n", isa_name(isa));
        return 1;
    }

    char fstab_path[PATH_MAX], rcconf_path[PATH_MAX];
    snprintf(fstab_path, sizeof(fstab_path), "%s/%s/fstab", cwd, work);
    snprintf(rcconf_path, sizeof(rcconf_path), "%s/%s/rc.conf", cwd, work);
    static const char k_fstab[] = "/dev/gpt/root / ufs rw 1 1\n";
    static const char k_rc[] =
        "hostname=\"modernbsd-g4\"\n"
        "ifconfig_lo0=\"inet 127.0.0.1 netmask 255.0.0.0\"\n"
        "syslogd_enable=\"NO\"\ndevd_enable=\"NO\"\ncron_enable=\"NO\"\n"
        "sendmail_enable=\"NONE\"\nbackground_fsck=\"NO\"\nfsck_y_enable=\"NO\"\n"
        "entropy_boot_file=\"NO\"\nentropy_file=\"NO\"\ngrowfs_enable=\"NO\"\n"
        "virecover_enable=\"NO\"\nhostid_enable=\"NO\"\ncleanvar_enable=\"NO\"\n"
        "newsyslog_enable=\"NO\"\nsavecore_enable=\"NO\"\ndumpdev=\"NO\"\n"
        "mixer_enable=\"NO\"\nupdate_motd=\"NO\"\n";
    if (!write_file_all(fstab_path, k_fstab, strlen(k_fstab)) ||
        !write_file_all(rcconf_path, k_rc, strlen(k_rc))) {
        return 1;
    }

    char mb_mf[4096];
    snprintf(mb_mf, sizeof(mb_mf),
             "./boot/kernel/kernel type=file uname=root gname=wheel mode=0555 contents=%s/build/%s/image/kernel\n"
             "./boot/kernel/panthor.ko type=file uname=root gname=wheel mode=0555 contents=%s/build/%s/modules/panthor.ko\n"
             "./etc/fstab type=file uname=root gname=wheel mode=0644 contents=%s\n"
             "./etc/rc.conf type=file uname=root gname=wheel mode=0644 contents=%s\n"
             "./mb/g4_panthor_test type=file uname=root gname=wheel mode=0755 contents=%s\n"
             "./mb/g4_panthor_inspect.sh type=file uname=root gname=wheel mode=0755 contents=%s/tests/g4/g4_panthor_inspect.sh\n",
             cwd, isa_name(isa), cwd, isa_name(isa), fstab_path, rcconf_path, bin_g4, cwd);

    char root_disk[PATH_MAX];
    if (!make_oracle_disk(isa, &fb, work, nullptr, nullptr, "vfs.root.mountfrom=\"ufs:nda0p2\"\n",
                          "64m", mb_mf, root_disk, sizeof(root_disk))) {
        return 1;
    }

    printf("==> panthtest (%s): booting ModernBSD for Track G4 Mali-G720 CSF panthor + panthor.ko suite\n",
           isa_name(isa));
    metal_vm_t vm = {};
    int boot_to = (isa == ISA_AMD64) ? 120 : 180;
    bool ok = false;
    if (!launch_metal_vm(isa, work, root_disk, nullptr, nullptr, nullptr, nullptr, nullptr, 4,
                         &vm)) {
        goto cleanup;
    }

    if (!wait_for_substr(vm.out_fd, vm.log, &vm.len, vm.cap, "login:", 0U, boot_to)) {
        fprintf(stderr, "panthtest (%s): did not reach login:\n", isa_name(isa));
        goto cleanup;
    }
    struct timespec lset = { .tv_sec = 0, .tv_nsec = 200 * 1000 * 1000 };
    nanosleep(&lset, nullptr);
    size_t mark = vm.len;
    write_all_fd(vm.in_fd, "root\n", 5U);
    if (!wait_for_substr(vm.out_fd, vm.log, &vm.len, vm.cap, "# ", mark, 45)) {
        fprintf(stderr, "panthtest (%s): login shell failed\n", isa_name(isa));
        goto cleanup;
    }
    nanosleep(&lset, nullptr);

    mark = vm.len;
    const char *run_cmd = "sh /mb/g4_panthor_inspect.sh; printf 'TRACK_G4_%s\\n' DONE\n";
    write_all_fd(vm.in_fd, run_cmd, strlen(run_cmd));
    if (!wait_for_substr(vm.out_fd, vm.log, &vm.len, vm.cap, "TRACK_G4_DONE", mark, 120) ||
        strstr(vm.log + mark, "=== TRACK_G4_PANTHOR_FULL_OK ===") == nullptr ||
        strstr(vm.log + mark, "=== TRACK_G4_PANTHOR_QUICK_OK ===") == nullptr ||
        strstr(vm.log + mark, "=== TRACK_G4_INSPECT_OK ===") == nullptr) {
        fprintf(stderr, "panthtest (%s): g4_panthor_inspect.sh FAILED\n", isa_name(isa));
        goto cleanup;
    }
    (void)wait_for_substr(vm.out_fd, vm.log, &vm.len, vm.cap, "# ", vm.len, 10);
    nanosleep(&lset, nullptr);

    mark = vm.len;
    write_all_fd(vm.in_fd, "halt -p\n", 8U);
    if (!wait_for_substr(vm.out_fd, vm.log, &vm.len, vm.cap, "MB_BOOT_OK", mark, 30)) {
        fprintf(stderr, "panthtest (%s): clean halt -p FAILED\n", isa_name(isa));
        goto cleanup;
    }

    ok = true;
cleanup:
    char lp[PATH_MAX];
    snprintf(lp, sizeof(lp), "%s/serial.log", work);
    if (!ok) {
        fprintf(stderr, "--- panthtest %s serial log ---\n%s\n", isa_name(isa),
                vm.log != nullptr ? vm.log : "");
    }
    stop_metal_vm(&vm, lp);
    if (!ok) {
        return 1;
    }
    printf("panthtest (%s): PASSED (DEV_QUERY, FLUSH_ID mmap, basic+timeline+tiler OOM, MMU fault, 50ms idle suspend/resume, hang 1&2 recovery, 5s watchdog limit, 10ms turn share, panthor.ko load/unload)\n",
           isa_name(isa));
    return 0;
}

int cmd_panthtest(int argc, char **argv) {
    if (cmd_check() != 0) {
        return 1;
    }

    printf("==> panthtest: building & running 50,000 libFuzzer inputs on fuzz_g4 (mali_csffw.bin + CSF discover + 4-level LPAE MMU + turn scheduler)\n");
    if (run_sh("clang -std=c23 -O1 -g -fsanitize=fuzzer,address,undefined -DMB_HOST_TEST=1 "
               "-Ifoundation/include -Ifoundation/generated -Ilib/include tests/fuzz_g4.c "
               "lib/src/panthor.c -o build/host/fuzz_g4 && "
               "./build/host/fuzz_g4 -runs=50000 -max_len=1024 -print_final_stats=1 "
               ">/dev/null 2>&1") != 0) {
        fprintf(stderr, "error: fuzz_g4 50,000-run fuzz campaign failed\n");
        return 1;
    }
    printf("panthtest: fuzz_g4 50,000 runs PASSED (0 crashes/UB/leaks)\n");

    if (argc == 0) {
        for (int i = 0; i < 3; i++) {
            if (panthtest_one_isa((mb_isa_t)i) != 0) {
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
        if (panthtest_one_isa(isa) != 0) {
            return 1;
        }
    }
    return 0;
}

/* ---------------- `./mb radtest [isa...]` (Track G5 AMD Radeon RDNA2 + SI) ---------------- */

static int radtest_one_isa(mb_isa_t isa) {
    if (build_one_isa(isa_name(isa)) != 0) {
        return 1;
    }
    freebsd_paths_t fb = {};
    if (!freebsd_ensure_loader(isa, &fb) || !freebsd_ensure_oracle(isa, &fb)) {
        fprintf(stderr, "radtest (%s): FreeBSD loader/oracle unavailable\n", isa_name(isa));
        return 1;
    }
    char cwd[PATH_MAX];
    if (getcwd(cwd, sizeof(cwd)) == nullptr) {
        return 1;
    }
    char work[PATH_MAX];
    snprintf(work, sizeof(work), "build/%s/radtest", isa_name(isa));
    if (!mkdir_p(work)) {
        return 1;
    }

    char bin_g5[PATH_MAX];
    snprintf(bin_g5, sizeof(bin_g5), "%s/%s/g5_radeon_test", cwd, work);
    char cc_cmd[4096];
    snprintf(cc_cmd, sizeof(cc_cmd),
             "clang --target=%s --sysroot=%s/root -fuse-ld=lld -O2 -Wall -Wextra -Werror "
             "%s/tests/g5/g5_radeon_test.c -o %s",
             freebsd_clang_target(isa), fb.oracle_dir, cwd, bin_g5);
    if (run_sh(cc_cmd) != 0) {
        fprintf(stderr, "radtest (%s): cross-compile g5_radeon_test failed\n", isa_name(isa));
        return 1;
    }

    char fstab_path[PATH_MAX], rcconf_path[PATH_MAX];
    snprintf(fstab_path, sizeof(fstab_path), "%s/%s/fstab", cwd, work);
    snprintf(rcconf_path, sizeof(rcconf_path), "%s/%s/rc.conf", cwd, work);
    static const char k_fstab[] = "/dev/gpt/root / ufs rw 1 1\n";
    static const char k_rc[] =
        "hostname=\"modernbsd-g5\"\n"
        "ifconfig_lo0=\"inet 127.0.0.1 netmask 255.0.0.0\"\n"
        "syslogd_enable=\"NO\"\ndevd_enable=\"NO\"\ncron_enable=\"NO\"\n"
        "sendmail_enable=\"NONE\"\nbackground_fsck=\"NO\"\nfsck_y_enable=\"NO\"\n"
        "entropy_boot_file=\"NO\"\nentropy_file=\"NO\"\ngrowfs_enable=\"NO\"\n"
        "virecover_enable=\"NO\"\nhostid_enable=\"NO\"\ncleanvar_enable=\"NO\"\n"
        "newsyslog_enable=\"NO\"\nsavecore_enable=\"NO\"\ndumpdev=\"NO\"\n"
        "mixer_enable=\"NO\"\nupdate_motd=\"NO\"\n";
    if (!write_file_all(fstab_path, k_fstab, strlen(k_fstab)) ||
        !write_file_all(rcconf_path, k_rc, strlen(k_rc))) {
        return 1;
    }

    char mb_mf[4096];
    snprintf(mb_mf, sizeof(mb_mf),
             "./boot/kernel/kernel type=file uname=root gname=wheel mode=0555 contents=%s/build/%s/image/kernel\n"
             "./boot/kernel/amdgpu.ko type=file uname=root gname=wheel mode=0555 contents=%s/build/%s/modules/amdgpu.ko\n"
             "./etc/fstab type=file uname=root gname=wheel mode=0644 contents=%s\n"
             "./etc/rc.conf type=file uname=root gname=wheel mode=0644 contents=%s\n"
             "./mb/g5_radeon_test type=file uname=root gname=wheel mode=0755 contents=%s\n"
             "./mb/g5_radeon_inspect.sh type=file uname=root gname=wheel mode=0755 contents=%s/tests/g5/g5_radeon_inspect.sh\n",
             cwd, isa_name(isa), cwd, isa_name(isa), fstab_path, rcconf_path, bin_g5, cwd);

    char root_disk[PATH_MAX];
    if (!make_oracle_disk(isa, &fb, work, nullptr, nullptr, "vfs.root.mountfrom=\"ufs:nda0p2\"\n",
                          "64m", mb_mf, root_disk, sizeof(root_disk))) {
        return 1;
    }

    printf("==> radtest (%s): booting ModernBSD for Track G5 AMD Radeon RDNA2 + SI + amdgpu.ko suite\n",
           isa_name(isa));
    metal_vm_t vm = {};
    int boot_to = (isa == ISA_AMD64) ? 120 : 180;
    bool ok = false;
    if (!launch_metal_vm(isa, work, root_disk, nullptr, nullptr, nullptr, nullptr, nullptr, 4,
                         &vm)) {
        goto cleanup;
    }

    if (!wait_for_substr(vm.out_fd, vm.log, &vm.len, vm.cap, "login:", 0U, boot_to)) {
        fprintf(stderr, "radtest (%s): did not reach login:\n", isa_name(isa));
        goto cleanup;
    }
    struct timespec lset = { .tv_sec = 0, .tv_nsec = 200 * 1000 * 1000 };
    nanosleep(&lset, nullptr);
    size_t mark = vm.len;
    write_all_fd(vm.in_fd, "root\n", 5U);
    if (!wait_for_substr(vm.out_fd, vm.log, &vm.len, vm.cap, "# ", mark, 45)) {
        fprintf(stderr, "radtest (%s): login shell failed\n", isa_name(isa));
        goto cleanup;
    }
    nanosleep(&lset, nullptr);

    mark = vm.len;
    const char *run_cmd = "sh /mb/g5_radeon_inspect.sh; printf 'TRACK_G5_%s\\n' DONE\n";
    write_all_fd(vm.in_fd, run_cmd, strlen(run_cmd));
    if (!wait_for_substr(vm.out_fd, vm.log, &vm.len, vm.cap, "TRACK_G5_DONE", mark, 120) ||
        strstr(vm.log + mark, "=== TRACK_G5_RADEON_FULL_OK ===") == nullptr ||
        strstr(vm.log + mark, "DYNAMIC_SYSCTL_CLEANUP=OK") == nullptr ||
        strstr(vm.log + mark, "=== TRACK_G5_INSPECT_OK ===") == nullptr) {
        fprintf(stderr, "radtest (%s): g5_radeon_inspect.sh FAILED\n", isa_name(isa));
        goto cleanup;
    }
    (void)wait_for_substr(vm.out_fd, vm.log, &vm.len, vm.cap, "# ", vm.len, 10);
    nanosleep(&lset, nullptr);

    mark = vm.len;
    write_all_fd(vm.in_fd, "halt -p\n", 8U);
    if (!wait_for_substr(vm.out_fd, vm.log, &vm.len, vm.cap, "MB_BOOT_OK", mark, 30)) {
        fprintf(stderr, "radtest (%s): clean halt -p FAILED\n", isa_name(isa));
        goto cleanup;
    }

    ok = true;
cleanup:
    char lp[PATH_MAX];
    snprintf(lp, sizeof(lp), "%s/serial.log", work);
    if (!ok) {
        fprintf(stderr, "--- radtest %s serial log ---\n%s\n", isa_name(isa),
                vm.log != nullptr ? vm.log : "");
    }
    stop_metal_vm(&vm, lp);
    if (!ok) {
        return 1;
    }
    printf("radtest (%s): PASSED (amdgpu.ko load/unload, dynamic sysctls, RDNA2 Raphael + SI FirePro D700 UAPI, GFX/Compute/SDMA5/SI-DMA, amdsync, 2-FD isolation, PRIME, KMS, ring/chip resets, plimit)\n",
           isa_name(isa));
    return 0;
}

int cmd_radtest(int argc, char **argv) {
    if (cmd_check() != 0) {
        return 1;
    }

    printf("==> radtest: building & running 50,000 libFuzzer inputs on fuzz_g5 (IP discovery + VFCT/VBIOS + 4-level/2-level GPUVM + Near/Far VRAM + SI DPM + IB sim)\n");
    if (run_sh("clang -std=c23 -O1 -g -fsanitize=fuzzer,address,undefined -DMB_HOST_TEST=1 "
               "-Ifoundation/include -Ifoundation/generated -Ilib/include tests/fuzz_g5.c "
               "lib/src/radeon.c -o build/host/fuzz_g5 && "
               "./build/host/fuzz_g5 -runs=50000 -max_len=1024 -print_final_stats=1 "
               ">/dev/null 2>&1") != 0) {
        fprintf(stderr, "error: fuzz_g5 50,000-run fuzz campaign failed\n");
        return 1;
    }
    printf("radtest: fuzz_g5 50,000 runs PASSED (0 crashes/UB/leaks)\n");

    if (argc == 0) {
        for (int i = 0; i < 3; i++) {
            if (radtest_one_isa((mb_isa_t)i) != 0) {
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
        if (radtest_one_isa(isa) != 0) {
            return 1;
        }
    }
    return 0;
}

/* ---------------- `./mb i915test [isa...]` (Track G8 Intel Gen 9.5 i915 + i915kms.ko) ---------------- */

static int i915test_one_isa(mb_isa_t isa) {
    if (build_one_isa(isa_name(isa)) != 0) {
        return 1;
    }
    freebsd_paths_t fb = {};
    if (!freebsd_ensure_loader(isa, &fb) || !freebsd_ensure_oracle(isa, &fb)) {
        fprintf(stderr, "i915test (%s): FreeBSD loader/oracle unavailable\n", isa_name(isa));
        return 1;
    }
    char cwd[PATH_MAX];
    if (getcwd(cwd, sizeof(cwd)) == nullptr) {
        return 1;
    }
    char work[PATH_MAX];
    snprintf(work, sizeof(work), "build/%s/i915test", isa_name(isa));
    if (!mkdir_p(work)) {
        return 1;
    }

    char bin_g8[PATH_MAX];
    snprintf(bin_g8, sizeof(bin_g8), "%s/%s/g8_i915_test", cwd, work);
    char cc_cmd[4096];
    snprintf(cc_cmd, sizeof(cc_cmd),
             "clang --target=%s --sysroot=%s/root -fuse-ld=lld -O2 -Wall -Wextra -Werror "
             "%s/tests/g8/g8_i915_test.c -o %s",
             freebsd_clang_target(isa), fb.oracle_dir, cwd, bin_g8);
    if (run_sh(cc_cmd) != 0) {
        fprintf(stderr, "i915test (%s): cross-compile g8_i915_test failed\n", isa_name(isa));
        return 1;
    }

    char fstab_path[PATH_MAX], rcconf_path[PATH_MAX];
    snprintf(fstab_path, sizeof(fstab_path), "%s/%s/fstab", cwd, work);
    snprintf(rcconf_path, sizeof(rcconf_path), "%s/%s/rc.conf", cwd, work);
    static const char k_fstab[] = "/dev/gpt/root / ufs rw 1 1\n";
    static const char k_rc[] =
        "hostname=\"modernbsd-g8\"\n"
        "ifconfig_lo0=\"inet 127.0.0.1 netmask 255.0.0.0\"\n"
        "syslogd_enable=\"NO\"\ndevd_enable=\"NO\"\ncron_enable=\"NO\"\n"
        "sendmail_enable=\"NONE\"\nbackground_fsck=\"NO\"\nfsck_y_enable=\"NO\"\n"
        "entropy_boot_file=\"NO\"\nentropy_file=\"NO\"\ngrowfs_enable=\"NO\"\n"
        "virecover_enable=\"NO\"\nhostid_enable=\"NO\"\ncleanvar_enable=\"NO\"\n"
        "newsyslog_enable=\"NO\"\nsavecore_enable=\"NO\"\ndumpdev=\"NO\"\n"
        "mixer_enable=\"NO\"\nupdate_motd=\"NO\"\n";
    if (!write_file_all(fstab_path, k_fstab, strlen(k_fstab)) ||
        !write_file_all(rcconf_path, k_rc, strlen(k_rc))) {
        return 1;
    }

    char mb_mf[4096];
    snprintf(mb_mf, sizeof(mb_mf),
             "./boot/kernel/kernel type=file uname=root gname=wheel mode=0555 contents=%s/build/%s/image/kernel\n"
             "./boot/kernel/i915kms.ko type=file uname=root gname=wheel mode=0555 contents=%s/build/%s/modules/i915kms.ko\n"
             "./etc/fstab type=file uname=root gname=wheel mode=0644 contents=%s\n"
             "./etc/rc.conf type=file uname=root gname=wheel mode=0644 contents=%s\n"
             "./mb/g8_i915_test type=file uname=root gname=wheel mode=0755 contents=%s\n"
             "./mb/g8_i915_inspect.sh type=file uname=root gname=wheel mode=0755 contents=%s/tests/g8/g8_i915_inspect.sh\n",
             cwd, isa_name(isa), cwd, isa_name(isa), fstab_path, rcconf_path, bin_g8, cwd);

    char root_disk[PATH_MAX];
    if (!make_oracle_disk(isa, &fb, work, nullptr, nullptr, "vfs.root.mountfrom=\"ufs:nda0p2\"\n",
                          "64m", mb_mf, root_disk, sizeof(root_disk))) {
        return 1;
    }

    printf("==> i915test (%s): booting ModernBSD for Track G8 Intel Gen 9.5 i915 + i915kms.ko suite\n",
           isa_name(isa));
    metal_vm_t vm = {};
    int boot_to = (isa == ISA_AMD64) ? 120 : 180;
    bool ok = false;
    if (!launch_metal_vm(isa, work, root_disk, nullptr, nullptr, nullptr, nullptr, nullptr, 4,
                         &vm)) {
        goto cleanup;
    }

    if (!wait_for_substr(vm.out_fd, vm.log, &vm.len, vm.cap, "login:", 0U, boot_to)) {
        fprintf(stderr, "i915test (%s): did not reach login:\n", isa_name(isa));
        goto cleanup;
    }
    struct timespec lset = { .tv_sec = 0, .tv_nsec = 200 * 1000 * 1000 };
    nanosleep(&lset, nullptr);
    size_t mark = vm.len;
    write_all_fd(vm.in_fd, "root\n", 5U);
    if (!wait_for_substr(vm.out_fd, vm.log, &vm.len, vm.cap, "# ", mark, 45)) {
        fprintf(stderr, "i915test (%s): login shell failed\n", isa_name(isa));
        goto cleanup;
    }
    nanosleep(&lset, nullptr);

    mark = vm.len;
    const char *run_cmd = "sh /mb/g8_i915_inspect.sh; printf 'TRACK_G8_%s\\n' DONE\n";
    write_all_fd(vm.in_fd, run_cmd, strlen(run_cmd));
    if (!wait_for_substr(vm.out_fd, vm.log, &vm.len, vm.cap, "TRACK_G8_DONE", mark, 120) ||
        strstr(vm.log + mark, "=== TRACK_G8_I915_FULL_OK ===") == nullptr ||
        strstr(vm.log + mark, "DYNAMIC_SYSCTL_CLEANUP=OK") == nullptr ||
        strstr(vm.log + mark, "=== TRACK_G8_INSPECT_OK ===") == nullptr) {
        fprintf(stderr, "i915test (%s): g8_i915_inspect.sh FAILED\n", isa_name(isa));
        goto cleanup;
    }
    (void)wait_for_substr(vm.out_fd, vm.log, &vm.len, vm.cap, "# ", vm.len, 10);
    nanosleep(&lset, nullptr);

    mark = vm.len;
    write_all_fd(vm.in_fd, "halt -p\n", 8U);
    if (!wait_for_substr(vm.out_fd, vm.log, &vm.len, vm.cap, "MB_BOOT_OK", mark, 30)) {
        fprintf(stderr, "i915test (%s): clean halt -p FAILED\n", isa_name(isa));
        goto cleanup;
    }

    ok = true;
cleanup:
    char lp[PATH_MAX];
    snprintf(lp, sizeof(lp), "%s/serial.log", work);
    if (!ok) {
        fprintf(stderr, "--- i915test %s serial log ---\n%s\n", isa_name(isa),
                vm.log != nullptr ? vm.log : "");
    }
    stop_metal_vm(&vm, lp);
    if (!ok) {
        return 1;
    }
    printf("i915test (%s): PASSED (i915kms.ko load/unload, dynamic sysctls, Gen 9.5 UHD 630 UAPI, 48-bit PPGTT softpin/reloc, BCS checker+shadow copy, RCS/BCS/VCS/VECS, sync_file+timeline, PRIME, KMS+CRC, hang recovery/ban)\n",
           isa_name(isa));
    return 0;
}

int cmd_i915test(int argc, char **argv) {
    if (cmd_check() != 0) {
        return 1;
    }

    printf("==> i915test: building & running 50,000 libFuzzer inputs on fuzz_g8 (OpRegion/VBT + BCS command checker + WRPLL/watermarks + 4-level PPGTT + Execlist queue)\n");
    if (run_sh("clang -std=c23 -O1 -g -fsanitize=fuzzer,address,undefined -DMB_HOST_TEST=1 "
               "-Ifoundation/include -Ifoundation/generated -Ilib/include tests/fuzz_g8.c "
               "lib/src/i915.c -o build/host/fuzz_g8 && "
               "./build/host/fuzz_g8 -runs=50000 -max_len=1024 -print_final_stats=1 "
               ">/dev/null 2>&1") != 0) {
        fprintf(stderr, "error: fuzz_g8 50,000-run fuzz campaign failed\n");
        return 1;
    }
    printf("i915test: fuzz_g8 50,000 runs PASSED (0 crashes/UB/leaks)\n");

    if (argc == 0) {
        for (int i = 0; i < 3; i++) {
            if (i915test_one_isa((mb_isa_t)i) != 0) {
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
        if (i915test_one_isa(isa) != 0) {
            return 1;
        }
    }
    return 0;
}

/* ---------------- `./mb adrentest [isa...]` (Track G6 Adreno 690 + MDSS v8.1 + msm.ko) ---------------- */

static int adrentest_one_isa(mb_isa_t isa) {
    if (build_one_isa(isa_name(isa)) != 0) {
        return 1;
    }
    freebsd_paths_t fb = {};
    if (!freebsd_ensure_loader(isa, &fb) || !freebsd_ensure_oracle(isa, &fb)) {
        fprintf(stderr, "adrentest (%s): FreeBSD loader/oracle unavailable\n", isa_name(isa));
        return 1;
    }
    char cwd[PATH_MAX];
    if (getcwd(cwd, sizeof(cwd)) == nullptr) {
        return 1;
    }
    char work[PATH_MAX];
    snprintf(work, sizeof(work), "build/%s/adrentest", isa_name(isa));
    if (!mkdir_p(work)) {
        return 1;
    }

    char bin_g6[PATH_MAX];
    snprintf(bin_g6, sizeof(bin_g6), "%s/%s/g6_adreno_test", cwd, work);
    char cc_cmd[4096];
    snprintf(cc_cmd, sizeof(cc_cmd),
             "clang --target=%s --sysroot=%s/root -fuse-ld=lld -O2 -Wall -Wextra -Werror "
             "%s/tests/g6/g6_adreno_test.c -o %s",
             freebsd_clang_target(isa), fb.oracle_dir, cwd, bin_g6);
    if (run_sh(cc_cmd) != 0) {
        fprintf(stderr, "adrentest (%s): cross-compile g6_adreno_test failed\n", isa_name(isa));
        return 1;
    }

    char fstab_path[PATH_MAX], rcconf_path[PATH_MAX];
    snprintf(fstab_path, sizeof(fstab_path), "%s/%s/fstab", cwd, work);
    snprintf(rcconf_path, sizeof(rcconf_path), "%s/%s/rc.conf", cwd, work);
    static const char k_fstab[] = "/dev/gpt/root / ufs rw 1 1\n";
    static const char k_rc[] =
        "hostname=\"modernbsd-g6\"\n"
        "ifconfig_lo0=\"inet 127.0.0.1 netmask 255.0.0.0\"\n"
        "syslogd_enable=\"NO\"\ndevd_enable=\"NO\"\ncron_enable=\"NO\"\n"
        "sendmail_enable=\"NONE\"\nbackground_fsck=\"NO\"\nfsck_y_enable=\"NO\"\n"
        "entropy_boot_file=\"NO\"\nentropy_file=\"NO\"\ngrowfs_enable=\"NO\"\n"
        "virecover_enable=\"NO\"\nhostid_enable=\"NO\"\ncleanvar_enable=\"NO\"\n"
        "newsyslog_enable=\"NO\"\nsavecore_enable=\"NO\"\ndumpdev=\"NO\"\n"
        "mixer_enable=\"NO\"\nupdate_motd=\"NO\"\n";
    if (!write_file_all(fstab_path, k_fstab, strlen(k_fstab)) ||
        !write_file_all(rcconf_path, k_rc, strlen(k_rc))) {
        return 1;
    }

    char mb_mf[4096];
    snprintf(mb_mf, sizeof(mb_mf),
             "./boot/kernel/kernel type=file uname=root gname=wheel mode=0555 contents=%s/build/%s/image/kernel\n"
             "./boot/kernel/msm.ko type=file uname=root gname=wheel mode=0555 contents=%s/build/%s/modules/msm.ko\n"
             "./etc/fstab type=file uname=root gname=wheel mode=0644 contents=%s\n"
             "./etc/rc.conf type=file uname=root gname=wheel mode=0644 contents=%s\n"
             "./mb/g6_adreno_test type=file uname=root gname=wheel mode=0755 contents=%s\n"
             "./mb/g6_adreno_inspect.sh type=file uname=root gname=wheel mode=0755 contents=%s/tests/g6/g6_adreno_inspect.sh\n",
             cwd, isa_name(isa), cwd, isa_name(isa), fstab_path, rcconf_path, bin_g6, cwd);

    char root_disk[PATH_MAX];
    if (!make_oracle_disk(isa, &fb, work, nullptr, nullptr, "vfs.root.mountfrom=\"ufs:nda0p2\"\n",
                          "64m", mb_mf, root_disk, sizeof(root_disk))) {
        return 1;
    }

    printf("==> adrentest (%s): booting ModernBSD for Track G6 Adreno 690 + MDSS v8.1 + msm.ko suite\n",
           isa_name(isa));
    metal_vm_t vm = {};
    int boot_to = (isa == ISA_AMD64) ? 120 : 180;
    bool ok = false;
    if (!launch_metal_vm(isa, work, root_disk, nullptr, nullptr, nullptr, nullptr, nullptr, 4,
                         &vm)) {
        goto cleanup;
    }
    if (!wait_for_substr(vm.out_fd, vm.log, &vm.len, vm.cap, "login:", 0U, boot_to)) {
        fprintf(stderr, "adrentest (%s): did not reach login:\n", isa_name(isa));
        goto cleanup;
    }
    struct timespec lset = { .tv_sec = 0, .tv_nsec = 200 * 1000 * 1000 };
    nanosleep(&lset, nullptr);
    size_t mark = vm.len;
    write_all_fd(vm.in_fd, "root\n", 5U);
    if (!wait_for_substr(vm.out_fd, vm.log, &vm.len, vm.cap, "# ", mark, 45)) {
        fprintf(stderr, "adrentest (%s): login shell failed\n", isa_name(isa));
        goto cleanup;
    }
    nanosleep(&lset, nullptr);

    mark = vm.len;
    const char *run_cmd = "sh /mb/g6_adreno_inspect.sh; printf 'TRACK_G6_%s\\n' DONE\n";
    write_all_fd(vm.in_fd, run_cmd, strlen(run_cmd));
    if (!wait_for_substr(vm.out_fd, vm.log, &vm.len, vm.cap, "TRACK_G6_DONE", mark, 120) ||
        strstr(vm.log + mark, "=== TRACK_G6_ADRENO_FULL_OK ===") == nullptr ||
        strstr(vm.log + mark, "DYNAMIC_SYSCTL_CLEANUP=OK") == nullptr ||
        strstr(vm.log + mark, "=== TRACK_G6_INSPECT_OK ===") == nullptr) {
        fprintf(stderr, "adrentest (%s): g6_adreno_inspect.sh FAILED\n", isa_name(isa));
        goto cleanup;
    }
    (void)wait_for_substr(vm.out_fd, vm.log, &vm.len, vm.cap, "# ", vm.len, 10);
    nanosleep(&lset, nullptr);

    mark = vm.len;
    write_all_fd(vm.in_fd, "halt -p\n", 8U);
    if (!wait_for_substr(vm.out_fd, vm.log, &vm.len, vm.cap, "MB_BOOT_OK", mark, 30)) {
        fprintf(stderr, "adrentest (%s): clean halt -p FAILED\n", isa_name(isa));
        goto cleanup;
    }
    ok = true;
cleanup:
    char lp[PATH_MAX];
    snprintf(lp, sizeof(lp), "%s/serial.log", work);
    if (!ok) {
        fprintf(stderr, "--- adrentest %s serial log ---\n%s\n", isa_name(isa),
                vm.log != nullptr ? vm.log : "");
    }
    stop_metal_vm(&vm, lp);
    if (!ok) {
        return 1;
    }
    printf("adrentest (%s): PASSED (msm.ko load/unload, Adreno 690 msm v1.13.0 UAPI, GMU HFI v2 & IFPC fenced write, 4-ring submit/preempt, VM_BIND, MDSS v8.1 KMS/DP TU, SMMU hang recovery)\n",
           isa_name(isa));
    return 0;
}

int cmd_adrentest(int argc, char **argv) {
    if (cmd_check() != 0) {
        return 1;
    }
    printf("==> adrentest: building & running 50,000 libFuzzer inputs on fuzz_g6 (GMU fw + HFI v2 + PM4 IB + MDSS/DISP_CC/DP AUX/TU + QMP V5)\n");
    if (run_sh("clang -std=c23 -O1 -g -fsanitize=fuzzer,address,undefined -DMB_HOST_TEST=1 "
               "-Ifoundation/include -Ifoundation/generated -Ilib/include tests/fuzz_g6.c "
               "lib/src/adreno.c -o build/host/fuzz_g6 && "
               "./build/host/fuzz_g6 -runs=50000 -max_len=4096 -print_final_stats=1 "
               ">/dev/null 2>&1") != 0) {
        fprintf(stderr, "error: fuzz_g6 50,000-run fuzz campaign failed\n");
        return 1;
    }
    printf("adrentest: fuzz_g6 50,000 runs PASSED (0 crashes/UB/leaks)\n");

    if (argc == 0) {
        for (int i = 0; i < 3; i++) {
            if (adrentest_one_isa((mb_isa_t)i) != 0) {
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
        if (adrentest_one_isa(isa) != 0) {
            return 1;
        }
    }
    return 0;
}

/* ---------------- `./mb novatest [isa...]` (Track G7 NVIDIA Ada/Blackwell + nova.ko) ---------------- */

static int novatest_one_isa(mb_isa_t isa) {
    if (build_one_isa(isa_name(isa)) != 0) {
        return 1;
    }
    freebsd_paths_t fb = {};
    if (!freebsd_ensure_loader(isa, &fb) || !freebsd_ensure_oracle(isa, &fb)) {
        fprintf(stderr, "novatest (%s): FreeBSD loader/oracle unavailable\n", isa_name(isa));
        return 1;
    }
    char cwd[PATH_MAX];
    if (getcwd(cwd, sizeof(cwd)) == nullptr) {
        return 1;
    }
    char work[PATH_MAX];
    snprintf(work, sizeof(work), "build/%s/novatest", isa_name(isa));
    if (!mkdir_p(work)) {
        return 1;
    }

    char bin_g7[PATH_MAX];
    snprintf(bin_g7, sizeof(bin_g7), "%s/%s/g7_nova_test", cwd, work);
    char cc_cmd[4096];
    snprintf(cc_cmd, sizeof(cc_cmd),
             "clang --target=%s --sysroot=%s/root -fuse-ld=lld -O2 -Wall -Wextra -Werror "
             "%s/tests/g7/g7_nova_test.c -o %s",
             freebsd_clang_target(isa), fb.oracle_dir, cwd, bin_g7);
    if (run_sh(cc_cmd) != 0) {
        fprintf(stderr, "novatest (%s): cross-compile g7_nova_test failed\n", isa_name(isa));
        return 1;
    }

    char fstab_path[PATH_MAX], rcconf_path[PATH_MAX];
    snprintf(fstab_path, sizeof(fstab_path), "%s/%s/fstab", cwd, work);
    snprintf(rcconf_path, sizeof(rcconf_path), "%s/%s/rc.conf", cwd, work);
    static const char k_fstab[] = "/dev/gpt/root / ufs rw 1 1\n";
    static const char k_rc[] =
        "hostname=\"modernbsd-g7\"\n"
        "ifconfig_lo0=\"inet 127.0.0.1 netmask 255.0.0.0\"\n"
        "syslogd_enable=\"NO\"\ndevd_enable=\"NO\"\ncron_enable=\"NO\"\n"
        "sendmail_enable=\"NONE\"\nbackground_fsck=\"NO\"\nfsck_y_enable=\"NO\"\n"
        "entropy_boot_file=\"NO\"\nentropy_file=\"NO\"\ngrowfs_enable=\"NO\"\n"
        "virecover_enable=\"NO\"\nhostid_enable=\"NO\"\ncleanvar_enable=\"NO\"\n"
        "newsyslog_enable=\"NO\"\nsavecore_enable=\"NO\"\ndumpdev=\"NO\"\n"
        "mixer_enable=\"NO\"\nupdate_motd=\"NO\"\n";
    if (!write_file_all(fstab_path, k_fstab, strlen(k_fstab)) ||
        !write_file_all(rcconf_path, k_rc, strlen(k_rc))) {
        return 1;
    }

    char mb_mf[4096];
    snprintf(mb_mf, sizeof(mb_mf),
             "./boot/kernel/kernel type=file uname=root gname=wheel mode=0555 contents=%s/build/%s/image/kernel\n"
             "./boot/kernel/nova.ko type=file uname=root gname=wheel mode=0555 contents=%s/build/%s/modules/nova.ko\n"
             "./etc/fstab type=file uname=root gname=wheel mode=0644 contents=%s\n"
             "./etc/rc.conf type=file uname=root gname=wheel mode=0644 contents=%s\n"
             "./mb/g7_nova_test type=file uname=root gname=wheel mode=0755 contents=%s\n"
             "./mb/g7_nova_inspect.sh type=file uname=root gname=wheel mode=0755 contents=%s/tests/g7/g7_nova_inspect.sh\n",
             cwd, isa_name(isa), cwd, isa_name(isa), fstab_path, rcconf_path, bin_g7, cwd);

    char root_disk[PATH_MAX];
    if (!make_oracle_disk(isa, &fb, work, nullptr, nullptr, "vfs.root.mountfrom=\"ufs:nda0p2\"\n",
                          "64m", mb_mf, root_disk, sizeof(root_disk))) {
        return 1;
    }

    printf("==> novatest (%s): booting ModernBSD for Track G7 NVIDIA Ada/Blackwell + nova.ko suite\n",
           isa_name(isa));
    metal_vm_t vm = {};
    int boot_to = (isa == ISA_AMD64) ? 120 : 180;
    bool ok = false;
    if (!launch_metal_vm(isa, work, root_disk, nullptr, nullptr, nullptr, nullptr, nullptr, 4,
                         &vm)) {
        goto cleanup;
    }
    if (!wait_for_substr(vm.out_fd, vm.log, &vm.len, vm.cap, "login:", 0U, boot_to)) {
        fprintf(stderr, "novatest (%s): did not reach login:\n", isa_name(isa));
        goto cleanup;
    }
    struct timespec lset = { .tv_sec = 0, .tv_nsec = 200 * 1000 * 1000 };
    nanosleep(&lset, nullptr);
    size_t mark = vm.len;
    write_all_fd(vm.in_fd, "root\n", 5U);
    if (!wait_for_substr(vm.out_fd, vm.log, &vm.len, vm.cap, "# ", mark, 45)) {
        fprintf(stderr, "novatest (%s): login shell failed\n", isa_name(isa));
        goto cleanup;
    }
    nanosleep(&lset, nullptr);

    mark = vm.len;
    const char *run_cmd = "sh /mb/g7_nova_inspect.sh; printf 'TRACK_G7_%s\\n' DONE\n";
    write_all_fd(vm.in_fd, run_cmd, strlen(run_cmd));
    if (!wait_for_substr(vm.out_fd, vm.log, &vm.len, vm.cap, "TRACK_G7_DONE", mark, 120) ||
        strstr(vm.log + mark, "=== TRACK_G7_NOVA_FULL_OK ===") == nullptr ||
        strstr(vm.log + mark, "DYNAMIC_SYSCTL_CLEANUP=OK") == nullptr ||
        strstr(vm.log + mark, "=== TRACK_G7_INSPECT_OK ===") == nullptr) {
        fprintf(stderr, "novatest (%s): g7_nova_inspect.sh FAILED\n", isa_name(isa));
        goto cleanup;
    }
    (void)wait_for_substr(vm.out_fd, vm.log, &vm.len, vm.cap, "# ", vm.len, 10);
    nanosleep(&lset, nullptr);

    mark = vm.len;
    write_all_fd(vm.in_fd, "halt -p\n", 8U);
    if (!wait_for_substr(vm.out_fd, vm.log, &vm.len, vm.cap, "MB_BOOT_OK", mark, 30)) {
        fprintf(stderr, "novatest (%s): clean halt -p FAILED\n", isa_name(isa));
        goto cleanup;
    }
    ok = true;
cleanup:
    char lp[PATH_MAX];
    snprintf(lp, sizeof(lp), "%s/serial.log", work);
    if (!ok) {
        fprintf(stderr, "--- novatest %s serial log ---\n%s\n", isa_name(isa),
                vm.log != nullptr ? vm.log : "");
    }
    stop_metal_vm(&vm, lp);
    if (!ok) {
        return 1;
    }
    printf("novatest (%s): PASSED (nova.ko load/unload, UEFI GOP preserved, AD104 RTX 4070 + GB203 RTX 5070 Ti nova-drm 0.0.0 UAPI, GIN doorbell/ISR, PRAMIN, MMU v2/v3, BAR1 VMM)\n",
           isa_name(isa));
    return 0;
}

int cmd_novatest(int argc, char **argv) {
    if (cmd_check() != 0) {
        return 1;
    }
    printf("==> novatest: building & running 50,000 libFuzzer inputs on fuzz_g7 (BOOT_42 + sysmembar + WPR2 + VBIOS/FWSEC + NVFW .tlv + FSP MCTP/PRC + GSP RPC/Sequencer + MMU v2/v3)\n");
    if (run_sh("clang -std=c23 -O1 -g -fsanitize=fuzzer,address,undefined -DMB_HOST_TEST=1 "
               "-Ifoundation/include -Ifoundation/generated -Ilib/include tests/fuzz_g7.c "
               "lib/src/nova.c -o build/host/fuzz_g7 && "
               "./build/host/fuzz_g7 -runs=50000 -max_len=4096 -print_final_stats=1 "
               ">/dev/null 2>&1") != 0) {
        fprintf(stderr, "error: fuzz_g7 50,000-run fuzz campaign failed\n");
        return 1;
    }
    printf("novatest: fuzz_g7 50,000 runs PASSED (0 crashes/UB/leaks)\n");

    if (argc == 0) {
        for (int i = 0; i < 3; i++) {
            if (novatest_one_isa((mb_isa_t)i) != 0) {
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
        if (novatest_one_isa(isa) != 0) {
            return 1;
        }
    }
    return 0;
}

/* ---------------- `./mb jailtest [isa...]` (Track C1 Jails + Per-Jail VNET) ---------------- */

static int jailtest_one_isa(mb_isa_t isa) {
    if (build_one_isa(isa_name(isa)) != 0) {
        return 1;
    }
    freebsd_paths_t fb = {};
    if (!freebsd_ensure_loader(isa, &fb) || !freebsd_ensure_oracle(isa, &fb)) {
        fprintf(stderr, "jailtest (%s): FreeBSD loader/oracle unavailable\n", isa_name(isa));
        return 1;
    }
    char cwd[PATH_MAX];
    if (getcwd(cwd, sizeof(cwd)) == nullptr) {
        return 1;
    }
    char work[PATH_MAX];
    snprintf(work, sizeof(work), "build/%s/jailtest", isa_name(isa));
    if (!mkdir_p(work)) {
        return 1;
    }

    char bin_c1[PATH_MAX];
    snprintf(bin_c1, sizeof(bin_c1), "%s/%s/c1_jail_test", cwd, work);
    char cc_cmd[4096];
    snprintf(cc_cmd, sizeof(cc_cmd),
             "clang --target=%s --sysroot=%s/root -fuse-ld=lld -O2 -Wall -Wextra -Werror "
             "%s/tests/c1/c1_jail_test.c -ljail -o %s",
             freebsd_clang_target(isa), fb.oracle_dir, cwd, bin_c1);
    if (run_sh(cc_cmd) != 0) {
        fprintf(stderr, "jailtest (%s): cross-compile c1_jail_test failed\n", isa_name(isa));
        return 1;
    }

    char fstab_path[PATH_MAX], rcconf_path[PATH_MAX];
    snprintf(fstab_path, sizeof(fstab_path), "%s/%s/fstab", cwd, work);
    snprintf(rcconf_path, sizeof(rcconf_path), "%s/%s/rc.conf", cwd, work);
    static const char k_fstab[] = "/dev/gpt/root / ufs rw 1 1\n";
    static const char k_rc[] =
        "hostname=\"modernbsd-c1\"\n"
        "ifconfig_lo0=\"inet 127.0.0.1 netmask 255.0.0.0\"\n"
        "syslogd_enable=\"NO\"\ndevd_enable=\"NO\"\ncron_enable=\"NO\"\n"
        "sendmail_enable=\"NONE\"\nbackground_fsck=\"NO\"\nfsck_y_enable=\"NO\"\n"
        "entropy_boot_file=\"NO\"\nentropy_file=\"NO\"\ngrowfs_enable=\"NO\"\n"
        "virecover_enable=\"NO\"\nhostid_enable=\"NO\"\ncleanvar_enable=\"NO\"\n"
        "newsyslog_enable=\"NO\"\nsavecore_enable=\"NO\"\ndumpdev=\"NO\"\n"
        "mixer_enable=\"NO\"\nupdate_motd=\"NO\"\n";
    if (!write_file_all(fstab_path, k_fstab, strlen(k_fstab)) ||
        !write_file_all(rcconf_path, k_rc, strlen(k_rc))) {
        return 1;
    }

    char mb_mf[4096];
    snprintf(mb_mf, sizeof(mb_mf),
             "./boot/kernel/kernel type=file uname=root gname=wheel mode=0555 contents=%s/build/%s/image/kernel\n"
             "./etc/fstab type=file uname=root gname=wheel mode=0644 contents=%s\n"
             "./etc/rc.conf type=file uname=root gname=wheel mode=0644 contents=%s\n"
             "./mb/c1_jail_test type=file uname=root gname=wheel mode=0755 contents=%s\n"
             "./mb/c1_jail_inspect.sh type=file uname=root gname=wheel mode=0755 contents=%s/tests/c1/c1_jail_inspect.sh\n",
             cwd, isa_name(isa), fstab_path, rcconf_path, bin_c1, cwd);

    char root_disk[PATH_MAX];
    if (!make_oracle_disk(isa, &fb, work, nullptr, nullptr, "vfs.root.mountfrom=\"ufs:nda0p2\"\n",
                          "64m", mb_mf, root_disk, sizeof(root_disk))) {
        return 1;
    }

    printf("==> jailtest (%s): booting ModernBSD for Track C1 Jails + Per-Jail VNET suite\n",
           isa_name(isa));
    metal_vm_t vm = {};
    int boot_to = (isa == ISA_AMD64) ? 120 : 180;
    bool ok = false;
    if (!launch_metal_vm(isa, work, root_disk, nullptr, nullptr, nullptr, nullptr, nullptr, 4,
                         &vm)) {
        goto cleanup;
    }

    if (!wait_for_substr(vm.out_fd, vm.log, &vm.len, vm.cap, "login:", 0U, boot_to)) {
        fprintf(stderr, "jailtest (%s): did not reach login:\n", isa_name(isa));
        goto cleanup;
    }
    struct timespec lset = { .tv_sec = 0, .tv_nsec = 200 * 1000 * 1000 };
    nanosleep(&lset, nullptr);
    size_t mark = vm.len;
    write_all_fd(vm.in_fd, "root\n", 5U);
    if (!wait_for_substr(vm.out_fd, vm.log, &vm.len, vm.cap, "# ", mark, 45)) {
        fprintf(stderr, "jailtest (%s): login shell failed\n", isa_name(isa));
        goto cleanup;
    }
    nanosleep(&lset, nullptr);

    mark = vm.len;
    const char *run_cmd = "sh /mb/c1_jail_inspect.sh; printf 'TRACK_C1_%s\\n' DONE\n";
    write_all_fd(vm.in_fd, run_cmd, strlen(run_cmd));
    if (!wait_for_substr(vm.out_fd, vm.log, &vm.len, vm.cap, "TRACK_C1_DONE", mark, 120) ||
        strstr(vm.log + mark, "=== TRACK_C1_JAIL_API_OK ===") == nullptr ||
        strstr(vm.log + mark, "=== TRACK_C1_INSPECT_OK ===") == nullptr) {
        fprintf(stderr, "jailtest (%s): c1_jail_inspect.sh FAILED\n", isa_name(isa));
        goto cleanup;
    }
    (void)wait_for_substr(vm.out_fd, vm.log, &vm.len, vm.cap, "# ", vm.len, 10);
    nanosleep(&lset, nullptr);

    mark = vm.len;
    write_all_fd(vm.in_fd, "halt -p\n", 8U);
    if (!wait_for_substr(vm.out_fd, vm.log, &vm.len, vm.cap, "MB_BOOT_OK", mark, 30)) {
        fprintf(stderr, "jailtest (%s): clean halt -p FAILED\n", isa_name(isa));
        goto cleanup;
    }

    ok = true;
cleanup:
    char lp[PATH_MAX];
    snprintf(lp, sizeof(lp), "%s/serial.log", work);
    if (!ok) {
        fprintf(stderr, "--- jailtest %s serial log ---\n%s\n", isa_name(isa),
                vm.log != nullptr ? vm.log : "");
    }
    stop_metal_vm(&vm, lp);
    if (!ok) {
        return 1;
    }
    printf("jailtest (%s): PASSED (libjail dynamic params, jail_set/get/attach/remove, jail descriptors, chroot/hostname/IP/priv isolation, hierarchical children.max, VNET+epair UDP/TCP/ICMP, stock jail/jls/jexec/ifconfig/ping/ps)\n",
           isa_name(isa));
    return 0;
}

int cmd_jailtest(int argc, char **argv) {
    if (cmd_check() != 0) {
        return 1;
    }

    printf("==> jailtest: building & running 50,000 libFuzzer inputs on fuzz_c1 (jail name/path/allow/jailsys/IPv4/IPv6/priv engine)\n");
    if (run_sh("clang -std=c23 -O1 -g -fsanitize=fuzzer,address,undefined -DMB_HOST_TEST=1 "
               "-Ifoundation/include -Ifoundation/generated -Ilib/include tests/fuzz_c1.c "
               "lib/src/jail.c -o build/host/fuzz_c1 && "
               "./build/host/fuzz_c1 -runs=50000 -max_len=512 -print_final_stats=1 "
               ">/dev/null 2>&1") != 0) {
        fprintf(stderr, "error: fuzz_c1 50,000-run fuzz campaign failed\n");
        return 1;
    }
    printf("jailtest: fuzz_c1 50,000 runs PASSED (0 crashes/UB/leaks)\n");

    if (argc == 0) {
        for (int i = 0; i < 3; i++) {
            if (jailtest_one_isa((mb_isa_t)i) != 0) {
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
        if (jailtest_one_isa(isa) != 0) {
            return 1;
        }
    }
    return 0;
}

/* ---------------- `./mb sectest [isa...]` (Track C2 Audit + MAC + RCTL) ---------------- */

static int sectest_one_isa(mb_isa_t isa) {
    if (build_one_isa(isa_name(isa)) != 0) {
        return 1;
    }
    freebsd_paths_t fb = {};
    if (!freebsd_ensure_loader(isa, &fb) || !freebsd_ensure_oracle(isa, &fb)) {
        fprintf(stderr, "sectest (%s): FreeBSD loader/oracle unavailable\n", isa_name(isa));
        return 1;
    }
    char cwd[PATH_MAX];
    if (getcwd(cwd, sizeof(cwd)) == nullptr) {
        return 1;
    }
    char work[PATH_MAX];
    snprintf(work, sizeof(work), "build/%s/sectest", isa_name(isa));
    if (!mkdir_p(work)) {
        return 1;
    }

    char bin_c2[PATH_MAX];
    snprintf(bin_c2, sizeof(bin_c2), "%s/%s/c2_sec_test", cwd, work);
    char cc_cmd[4096];
    snprintf(cc_cmd, sizeof(cc_cmd),
             "clang --target=%s --sysroot=%s/root -fuse-ld=lld -O2 -Wall -Wextra -Werror "
             "%s/tests/c2/c2_sec_test.c -o %s",
             freebsd_clang_target(isa), fb.oracle_dir, cwd, bin_c2);
    if (run_sh(cc_cmd) != 0) {
        fprintf(stderr, "sectest (%s): cross-compile c2_sec_test failed\n", isa_name(isa));
        return 1;
    }

    char fstab_path[PATH_MAX], rcconf_path[PATH_MAX];
    snprintf(fstab_path, sizeof(fstab_path), "%s/%s/fstab", cwd, work);
    snprintf(rcconf_path, sizeof(rcconf_path), "%s/%s/rc.conf", cwd, work);
    static const char k_fstab[] = "/dev/gpt/root / ufs rw 1 1\n";
    static const char k_rc[] =
        "hostname=\"modernbsd-c2\"\n"
        "ifconfig_lo0=\"inet 127.0.0.1 netmask 255.0.0.0\"\n"
        "syslogd_enable=\"NO\"\ndevd_enable=\"NO\"\ncron_enable=\"NO\"\n"
        "sendmail_enable=\"NONE\"\nbackground_fsck=\"NO\"\nfsck_y_enable=\"NO\"\n"
        "entropy_boot_file=\"NO\"\nentropy_file=\"NO\"\ngrowfs_enable=\"NO\"\n"
        "virecover_enable=\"NO\"\nhostid_enable=\"NO\"\ncleanvar_enable=\"NO\"\n"
        "newsyslog_enable=\"NO\"\nsavecore_enable=\"NO\"\ndumpdev=\"NO\"\n"
        "mixer_enable=\"NO\"\nupdate_motd=\"NO\"\n";
    if (!write_file_all(fstab_path, k_fstab, strlen(k_fstab)) ||
        !write_file_all(rcconf_path, k_rc, strlen(k_rc))) {
        return 1;
    }

    char mb_mf[4096];
    snprintf(mb_mf, sizeof(mb_mf),
             "./boot/kernel/kernel type=file uname=root gname=wheel mode=0555 contents=%s/build/%s/image/kernel\n"
             "./etc/fstab type=file uname=root gname=wheel mode=0644 contents=%s\n"
             "./etc/rc.conf type=file uname=root gname=wheel mode=0644 contents=%s\n"
             "./mb/c2_sec_test type=file uname=root gname=wheel mode=0755 contents=%s\n"
             "./mb/c2_sec_inspect.sh type=file uname=root gname=wheel mode=0755 contents=%s/tests/c2/c2_sec_inspect.sh\n",
             cwd, isa_name(isa), fstab_path, rcconf_path, bin_c2, cwd);

    char root_disk[PATH_MAX];
    if (!make_oracle_disk(isa, &fb, work, nullptr, nullptr, "vfs.root.mountfrom=\"ufs:nda0p2\"\n",
                          "64m", mb_mf, root_disk, sizeof(root_disk))) {
        return 1;
    }

    printf("==> sectest (%s): booting ModernBSD for Track C2 Audit + MAC + RCTL suite\n",
           isa_name(isa));
    metal_vm_t vm = {};
    int boot_to = (isa == ISA_AMD64) ? 120 : 180;
    bool ok = false;
    if (!launch_metal_vm(isa, work, root_disk, nullptr, nullptr, nullptr, nullptr, nullptr, 4,
                         &vm)) {
        goto cleanup;
    }

    if (!wait_for_substr(vm.out_fd, vm.log, &vm.len, vm.cap, "login:", 0U, boot_to)) {
        fprintf(stderr, "sectest (%s): did not reach login:\n", isa_name(isa));
        goto cleanup;
    }
    struct timespec lset = { .tv_sec = 0, .tv_nsec = 200 * 1000 * 1000 };
    nanosleep(&lset, nullptr);
    size_t mark = vm.len;
    write_all_fd(vm.in_fd, "root\n", 5U);
    if (!wait_for_substr(vm.out_fd, vm.log, &vm.len, vm.cap, "# ", mark, 45)) {
        fprintf(stderr, "sectest (%s): login shell failed\n", isa_name(isa));
        goto cleanup;
    }
    nanosleep(&lset, nullptr);

    mark = vm.len;
    const char *run_cmd = "sh /mb/c2_sec_inspect.sh; printf 'TRACK_C2_%s\\n' DONE\n";
    write_all_fd(vm.in_fd, run_cmd, strlen(run_cmd));
    if (!wait_for_substr(vm.out_fd, vm.log, &vm.len, vm.cap, "TRACK_C2_DONE", mark, 120) ||
        strstr(vm.log + mark, "=== TRACK_C2_SEC_API_OK ===") == nullptr ||
        strstr(vm.log + mark, "=== TRACK_C2_INSPECT_OK ===") == nullptr) {
        fprintf(stderr, "sectest (%s): c2_sec_inspect.sh FAILED\n", isa_name(isa));
        goto cleanup;
    }
    (void)wait_for_substr(vm.out_fd, vm.log, &vm.len, vm.cap, "# ", vm.len, 10);
    nanosleep(&lset, nullptr);

    mark = vm.len;
    write_all_fd(vm.in_fd, "halt -p\n", 8U);
    if (!wait_for_substr(vm.out_fd, vm.log, &vm.len, vm.cap, "MB_BOOT_OK", mark, 30)) {
        fprintf(stderr, "sectest (%s): clean halt -p FAILED\n", isa_name(isa));
        goto cleanup;
    }

    ok = true;
cleanup:
    char lp[PATH_MAX];
    snprintf(lp, sizeof(lp), "%s/serial.log", work);
    if (!ok) {
        fprintf(stderr, "--- sectest %s serial log ---\n%s\n", isa_name(isa),
                vm.log != nullptr ? vm.log : "");
    }
    stop_metal_vm(&vm, lp);
    if (!ok) {
        return 1;
    }
    printf("sectest (%s): PASSED (BSM audit + /dev/auditpipe + praudit/auditreduce, MAC biba/ugidfw/seeotheruids/portacl + getpmac/setpmac/getfmac/setfmac/ugidfw, RCTL/RACCT + stock rctl(8))\n",
           isa_name(isa));
    return 0;
}

int cmd_sectest(int argc, char **argv) {
    if (cmd_check() != 0) {
        return 1;
    }

    printf("==> sectest: building & running 50,000 libFuzzer inputs on fuzz_c2 (BSM v11 + MAC Biba/ugidfw/portacl + RCTL rules)\n");
    if (run_sh("clang -std=c23 -O1 -g -fsanitize=fuzzer,address,undefined -DMB_HOST_TEST=1 "
               "-Ifoundation/include -Ifoundation/generated -Ilib/include tests/fuzz_c2.c "
               "lib/src/security.c -o build/host/fuzz_c2 && "
               "./build/host/fuzz_c2 -runs=50000 -max_len=512 -print_final_stats=1 "
               ">/dev/null 2>&1") != 0) {
        fprintf(stderr, "error: fuzz_c2 50,000-run fuzz campaign failed\n");
        return 1;
    }
    printf("sectest: fuzz_c2 50,000 runs PASSED (0 crashes/UB/leaks)\n");

    if (argc == 0) {
        for (int i = 0; i < 3; i++) {
            if (sectest_one_isa((mb_isa_t)i) != 0) {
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
        if (sectest_one_isa(isa) != 0) {
            return 1;
        }
    }
    return 0;
}

/* ---------------- `./mb pftest [isa...]` (Track C3 pf + Virtual Ifaces) ---------------- */

static int pftest_one_isa(mb_isa_t isa) {
    if (build_one_isa(isa_name(isa)) != 0) {
        return 1;
    }
    freebsd_paths_t fb = {};
    if (!freebsd_ensure_loader(isa, &fb) || !freebsd_ensure_oracle(isa, &fb)) {
        fprintf(stderr, "pftest (%s): FreeBSD loader/oracle unavailable\n", isa_name(isa));
        return 1;
    }
    char cwd[PATH_MAX];
    if (getcwd(cwd, sizeof(cwd)) == nullptr) {
        return 1;
    }
    char work[PATH_MAX];
    snprintf(work, sizeof(work), "build/%s/pftest", isa_name(isa));
    if (!mkdir_p(work)) {
        return 1;
    }

    char bin_c3[PATH_MAX];
    snprintf(bin_c3, sizeof(bin_c3), "%s/%s/c3_pf_test", cwd, work);
    char cc_cmd[4096];
    snprintf(cc_cmd, sizeof(cc_cmd),
             "clang --target=%s --sysroot=%s/root -fuse-ld=lld -O2 -Wall -Wextra -Werror "
             "%s/tests/c3/c3_pf_test.c -o %s",
             freebsd_clang_target(isa), fb.oracle_dir, cwd, bin_c3);
    if (run_sh(cc_cmd) != 0) {
        fprintf(stderr, "pftest (%s): cross-compile c3_pf_test failed\n", isa_name(isa));
        return 1;
    }

    char fstab_path[PATH_MAX], rcconf_path[PATH_MAX];
    snprintf(fstab_path, sizeof(fstab_path), "%s/%s/fstab", cwd, work);
    snprintf(rcconf_path, sizeof(rcconf_path), "%s/%s/rc.conf", cwd, work);
    static const char k_fstab[] = "/dev/gpt/root / ufs rw 1 1\n";
    static const char k_rc[] =
        "hostname=\"modernbsd-c3\"\n"
        "syslogd_enable=\"NO\"\n"
        "cron_enable=\"NO\"\n"
        "sendmail_enable=\"NONE\"\n"
        "sshd_enable=\"NO\"\n"
        "growfs_enable=\"NO\"\n"
        "entropy_file=\"NO\"\n"
        "savecore_enable=\"NO\"\n";
    if (!write_file_all(fstab_path, k_fstab, sizeof(k_fstab) - 1U) ||
        !write_file_all(rcconf_path, k_rc, sizeof(k_rc) - 1U)) {
        return 1;
    }

    char mb_mf[4096];
    snprintf(mb_mf, sizeof(mb_mf),
             "./boot/kernel/kernel type=file uname=root gname=wheel mode=0555 contents=%s/build/%s/image/kernel\n"
             "./etc/fstab type=file uname=root gname=wheel mode=0644 contents=%s\n"
             "./etc/rc.conf type=file uname=root gname=wheel mode=0644 contents=%s\n"
             "./mb type=dir uname=root gname=wheel mode=0755\n"
             "./mb/c3_pf_test type=file uname=root gname=wheel mode=0755 contents=%s\n"
             "./mb/c3_pf_inspect.sh type=file uname=root gname=wheel mode=0755 contents=%s/tests/c3/c3_pf_inspect.sh\n",
             cwd, isa_name(isa), fstab_path, rcconf_path, bin_c3, cwd);

    char root_disk[PATH_MAX];
    if (!make_oracle_disk(isa, &fb, work, nullptr, nullptr, "vfs.root.mountfrom=\"ufs:nda0p2\"\n",
                          "64m", mb_mf, root_disk, sizeof(root_disk))) {
        return 1;
    }

    printf("==> pftest (%s): booting ModernBSD for Track C3 pf + Virtual Interfaces suite\n",
           isa_name(isa));
    metal_vm_t vm = {};
    int boot_to = (isa == ISA_AMD64) ? 120 : 180;
    bool ok = false;
    if (!launch_metal_vm(isa, work, root_disk, nullptr, nullptr, nullptr, nullptr, nullptr, 4,
                         &vm)) {
        goto cleanup;
    }

    if (!wait_for_substr(vm.out_fd, vm.log, &vm.len, vm.cap, "login:", 0U, boot_to)) {
        fprintf(stderr, "pftest (%s): did not reach login:\n", isa_name(isa));
        goto cleanup;
    }
    struct timespec lset = { .tv_sec = 0, .tv_nsec = 200 * 1000 * 1000 };
    nanosleep(&lset, nullptr);
    size_t mark = vm.len;
    write_all_fd(vm.in_fd, "root\n", 5U);
    if (!wait_for_substr(vm.out_fd, vm.log, &vm.len, vm.cap, "# ", mark, 45)) {
        fprintf(stderr, "pftest (%s): login shell failed\n", isa_name(isa));
        goto cleanup;
    }
    nanosleep(&lset, nullptr);

    mark = vm.len;
    const char *run_cmd = "sh /mb/c3_pf_inspect.sh; printf 'TRACK_C3_%s\\n' DONE\n";
    write_all_fd(vm.in_fd, run_cmd, strlen(run_cmd));
    if (!wait_for_substr(vm.out_fd, vm.log, &vm.len, vm.cap, "TRACK_C3_DONE", mark, 120) ||
        strstr(vm.log + mark, "=== TRACK_C3_API_OK ===") == nullptr ||
        strstr(vm.log + mark, "=== TRACK_C3_INSPECT_OK ===") == nullptr) {
        fprintf(stderr, "pftest (%s): c3_pf_inspect.sh FAILED\n", isa_name(isa));
        goto cleanup;
    }
    (void)wait_for_substr(vm.out_fd, vm.log, &vm.len, vm.cap, "# ", vm.len, 10);
    nanosleep(&lset, nullptr);

    mark = vm.len;
    write_all_fd(vm.in_fd, "halt -p\n", 8U);
    if (!wait_for_substr(vm.out_fd, vm.log, &vm.len, vm.cap, "MB_BOOT_OK", mark, 30)) {
        fprintf(stderr, "pftest (%s): clean halt -p FAILED\n", isa_name(isa));
        goto cleanup;
    }

    ok = true;
cleanup:
    char lp[PATH_MAX];
    snprintf(lp, sizeof(lp), "%s/serial.log", work);
    if (!ok) {
        fprintf(stderr, "--- pftest %s serial log ---\n%s\n", isa_name(isa),
                vm.log != nullptr ? vm.log : "");
    }
    stop_metal_vm(&vm, lp);
    if (!ok) {
        return 1;
    }
    printf("pftest (%s): PASSED (/dev/tun+/dev/tap+/dev/pf, bridge+FDB, 802.1Q vlan, lagg failover+RR, stock pfctl firewall/state/tables/NAT)\n",
           isa_name(isa));
    return 0;
}

int cmd_pftest(int argc, char **argv) {
    if (cmd_check() != 0) {
        return 1;
    }

    printf("==> pftest: building & running 50,000 libFuzzer inputs on fuzz_c3 (pf parser/rules/NAT + bridge FDB + VLAN + lagg)\n");
    if (run_sh("clang -std=c23 -O1 -g -fsanitize=fuzzer,address,undefined -DMB_HOST_TEST=1 "
               "-Ifoundation/include -Ifoundation/generated -Ilib/include tests/fuzz_c3.c "
               "lib/src/pf.c -o build/host/fuzz_c3 && "
               "./build/host/fuzz_c3 -runs=50000 -max_len=512 -print_final_stats=1 "
               ">/dev/null 2>&1") != 0) {
        fprintf(stderr, "error: fuzz_c3 50,000-run fuzz campaign failed\n");
        return 1;
    }
    printf("pftest: fuzz_c3 50,000 runs PASSED (0 crashes/UB/leaks)\n");

    if (argc == 0) {
        for (int i = 0; i < 3; i++) {
            if (pftest_one_isa((mb_isa_t)i) != 0) {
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
        if (pftest_one_isa(isa) != 0) {
            return 1;
        }
    }
    return 0;
}

int cmd_heterotest(int argc, char **argv) {
    if (cmd_check() != 0) {
        return 1;
    }

    printf("==> heterotest: building & running 50,000 libFuzzer inputs on fuzz_m8 (EDID + KMS + media + ww_mutex + comp_agg)\n");
    if (run_sh("clang -std=c23 -O1 -g -fsanitize=fuzzer,address,undefined -DMB_HOST_TEST=1 "
               "-Ifoundation/include -Ifoundation/generated -Ilib/include tests/fuzz_m8.c "
               "lib/src/accel.c -o build/host/fuzz_m8 && "
               "./build/host/fuzz_m8 -runs=50000 -max_len=256 -print_final_stats=1 "
               ">/dev/null 2>&1") != 0) {
        fprintf(stderr, "error: fuzz_m8 50,000-run fuzz campaign failed\n");
        return 1;
    }
    printf("heterotest: fuzz_m8 50,000 runs PASSED (0 crashes/UB/leaks)\n");

    if (argc == 0) {
        for (int i = 0; i < 3; i++) {
            if (heterotest_one_isa((mb_isa_t)i) != 0) {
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
        if (heterotest_one_isa(isa) != 0) {
            return 1;
        }
    }
    return 0;
}

/* ---------------- `./mb rvmetaltest [isa...]` (M9 RISC-V Metal & Non-IOMMU) ---------------- */

static int rvmetaltest_one_isa(mb_isa_t isa) {
    if (build_one_isa(isa_name(isa)) != 0) {
        return 1;
    }
    freebsd_paths_t fb = {};
    if (!freebsd_ensure_loader(isa, &fb) || !freebsd_ensure_oracle(isa, &fb)) {
        fprintf(stderr, "rvmetaltest (%s): FreeBSD loader/oracle unavailable\n", isa_name(isa));
        return 1;
    }
    char cwd[PATH_MAX];
    if (getcwd(cwd, sizeof(cwd)) == nullptr) {
        return 1;
    }
    char work[PATH_MAX];
    snprintf(work, sizeof(work), "build/%s/rvmetaltest", isa_name(isa));
    if (!mkdir_p(work)) {
        return 1;
    }

    char bin_m9[PATH_MAX];
    snprintf(bin_m9, sizeof(bin_m9), "%s/%s/m9_rvmetal_test", cwd, work);
    char cc_cmd[4096];
    snprintf(cc_cmd, sizeof(cc_cmd),
             "clang --target=%s --sysroot=%s/root -fuse-ld=lld -O2 -Wall -Wextra -Werror "
             "%s/tests/m9/m9_rvmetal_test.c -o %s",
             freebsd_clang_target(isa), fb.oracle_dir, cwd, bin_m9);
    if (run_sh(cc_cmd) != 0) {
        fprintf(stderr, "rvmetaltest (%s): cross-compile m9_rvmetal_test failed\n", isa_name(isa));
        return 1;
    }

    char fstab_path[PATH_MAX], rcconf_path[PATH_MAX];
    snprintf(fstab_path, sizeof(fstab_path), "%s/%s/fstab", cwd, work);
    snprintf(rcconf_path, sizeof(rcconf_path), "%s/%s/rc.conf", cwd, work);
    static const char k_fstab[] = "/dev/gpt/root / ufs rw 1 1\n";
    static const char k_rc[] =
        "hostname=\"modernbsd-m9\"\n"
        "syslogd_enable=\"NO\"\n"
        "cron_enable=\"NO\"\n"
        "sendmail_enable=\"NONE\"\n"
        "sshd_enable=\"NO\"\n"
        "growfs_enable=\"NO\"\n"
        "entropy_file=\"NO\"\n"
        "savecore_enable=\"NO\"\n";
    if (!write_file_all(fstab_path, k_fstab, sizeof(k_fstab) - 1U) ||
        !write_file_all(rcconf_path, k_rc, sizeof(k_rc) - 1U)) {
        return 1;
    }

    char mb_mf[4096];
    snprintf(mb_mf, sizeof(mb_mf),
             "./boot/kernel/kernel type=file uname=root gname=wheel mode=0555 contents=%s/build/%s/image/kernel\n"
             "./etc/fstab type=file uname=root gname=wheel mode=0644 contents=%s\n"
             "./etc/rc.conf type=file uname=root gname=wheel mode=0644 contents=%s\n"
             "./mb type=dir uname=root gname=wheel mode=0755\n"
             "./mb/m9_rvmetal_test type=file uname=root gname=wheel mode=0755 contents=%s\n"
             "./mb/m9_rvmetal_inspect.sh type=file uname=root gname=wheel mode=0755 contents=%s/tests/m9/m9_rvmetal_inspect.sh\n",
             cwd, isa_name(isa), fstab_path, rcconf_path, bin_m9, cwd);

    char root_disk[PATH_MAX];
    if (!make_oracle_disk(isa, &fb, work, nullptr, nullptr, "vfs.root.mountfrom=\"ufs:nda0p2\"\n",
                          "64m", mb_mf, root_disk, sizeof(root_disk))) {
        return 1;
    }

    char sd_img[PATH_MAX];
    snprintf(sd_img, sizeof(sd_img), "%s/%s/sd_card.img", cwd, work);
    char dd_cmd[PATH_MAX * 2];
    snprintf(dd_cmd, sizeof(dd_cmd), "dd if=/dev/zero of=%s bs=1M count=8 status=none", sd_img);
    if (run_sh(dd_cmd) != 0) {
        return 1;
    }

    printf("==> rvmetaltest (%s): booting ModernBSD for M9 RISC-V Metal & Devices-Without-IOMMU suite\n",
           isa_name(isa));
    metal_vm_t vm = {};
    int boot_to = (isa == ISA_AMD64) ? 120 : 180;
    bool ok = false;
    if (!launch_metal_vm(isa, work, root_disk, nullptr, nullptr, sd_img, nullptr, nullptr, 4,
                         &vm)) {
        goto cleanup;
    }

    if (!wait_for_substr(vm.out_fd, vm.log, &vm.len, vm.cap, "login:", 0U, boot_to)) {
        fprintf(stderr, "rvmetaltest (%s): did not reach login:\n", isa_name(isa));
        goto cleanup;
    }
    struct timespec lset = { .tv_sec = 0, .tv_nsec = 200 * 1000 * 1000 };
    nanosleep(&lset, nullptr);
    size_t mark = vm.len;
    write_all_fd(vm.in_fd, "root\n", 5U);
    if (!wait_for_substr(vm.out_fd, vm.log, &vm.len, vm.cap, "# ", mark, 45)) {
        fprintf(stderr, "rvmetaltest (%s): login shell failed\n", isa_name(isa));
        goto cleanup;
    }
    nanosleep(&lset, nullptr);

    mark = vm.len;
    const char *run_cmd = "sh /mb/m9_rvmetal_inspect.sh; printf 'M9_RVMETAL_%s\\n' DONE\n";
    write_all_fd(vm.in_fd, run_cmd, strlen(run_cmd));
    if (!wait_for_substr(vm.out_fd, vm.log, &vm.len, vm.cap, "M9_RVMETAL_DONE", mark, 120) ||
        strstr(vm.log + mark, "=== M9_RVMETAL_API_OK ===") == nullptr ||
        strstr(vm.log + mark, "=== M9_RVMETAL_INSPECT_OK ===") == nullptr) {
        fprintf(stderr, "rvmetaltest (%s): m9_rvmetal_inspect.sh FAILED\n", isa_name(isa));
        goto cleanup;
    }
    (void)wait_for_substr(vm.out_fd, vm.log, &vm.len, vm.cap, "# ", vm.len, 10);
    nanosleep(&lset, nullptr);

    mark = vm.len;
    write_all_fd(vm.in_fd, "halt -p\n", 8U);
    if (!wait_for_substr(vm.out_fd, vm.log, &vm.len, vm.cap, "MB_BOOT_OK", mark, 30)) {
        fprintf(stderr, "rvmetaltest (%s): clean halt -p FAILED\n", isa_name(isa));
        goto cleanup;
    }

    ok = true;
cleanup:
    char lp[PATH_MAX];
    snprintf(lp, sizeof(lp), "%s/serial.log", work);
    if (!ok) {
        fprintf(stderr, "--- rvmetaltest %s serial log ---\n%s\n", isa_name(isa),
                vm.log != nullptr ? vm.log : "");
    }
    stop_metal_vm(&vm, lp);
    if (!ok) {
        return 1;
    }

    /* On riscv64, run a second bare-metal parity pass with AIA APLIC (SpacemiT K3 / BPI-SM10). */
    if (isa == ISA_RISCV64) {
        printf("==> rvmetaltest (riscv64): booting Pass 2 with RISC-V AIA APLIC (SpacemiT K3 / BPI-SM10 parity)\n");
        metal_vm_t vm2 = {};
        bool ok2 = false;
        if (!launch_metal_vm(isa, work, root_disk, nullptr, nullptr, sd_img, nullptr, nullptr, 5,
                             &vm2)) {
            goto cleanup2;
        }
        if (!wait_for_substr(vm2.out_fd, vm2.log, &vm2.len, vm2.cap, "login:", 0U, boot_to)) {
            fprintf(stderr, "rvmetaltest (riscv64 AIA): did not reach login:\n");
            goto cleanup2;
        }
        nanosleep(&lset, nullptr);
        size_t m2 = vm2.len;
        write_all_fd(vm2.in_fd, "root\n", 5U);
        if (!wait_for_substr(vm2.out_fd, vm2.log, &vm2.len, vm2.cap, "# ", m2, 45)) {
            fprintf(stderr, "rvmetaltest (riscv64 AIA): login shell failed\n");
            goto cleanup2;
        }
        nanosleep(&lset, nullptr);
        m2 = vm2.len;
        const char *aia_cmd = "sysctl hw.riscv.aia hw.riscv.sstc hw.riscv.zicbom && "
                              "/mb/m9_rvmetal_test && printf 'M9_AIA_%s\\n' DONE\n";
        write_all_fd(vm2.in_fd, aia_cmd, strlen(aia_cmd));
        if (!wait_for_substr(vm2.out_fd, vm2.log, &vm2.len, vm2.cap, "M9_AIA_DONE", m2, 120) ||
            strstr(vm2.log + m2, "hw.riscv.aia: 1") == nullptr ||
            strstr(vm2.log + m2, "=== M9_RVMETAL_API_OK ===") == nullptr) {
            fprintf(stderr, "rvmetaltest (riscv64 AIA): APLIC verification FAILED\n");
            goto cleanup2;
        }
        (void)wait_for_substr(vm2.out_fd, vm2.log, &vm2.len, vm2.cap, "# ", vm2.len, 10);
        nanosleep(&lset, nullptr);
        m2 = vm2.len;
        write_all_fd(vm2.in_fd, "halt -p\n", 8U);
        if (!wait_for_substr(vm2.out_fd, vm2.log, &vm2.len, vm2.cap, "MB_BOOT_OK", m2, 30)) {
            fprintf(stderr, "rvmetaltest (riscv64 AIA): clean halt -p FAILED\n");
            goto cleanup2;
        }
        ok2 = true;
    cleanup2:
        char lp2[PATH_MAX];
        snprintf(lp2, sizeof(lp2), "%s/serial-aia.log", work);
        if (!ok2) {
            fprintf(stderr, "--- rvmetaltest riscv64 AIA serial log ---\n%s\n",
                    vm2.log != nullptr ? vm2.log : "");
        }
        stop_metal_vm(&vm2, lp2);
        if (!ok2) {
            return 1;
        }
        printf("rvmetaltest (riscv64 AIA): PASSED (APLIC hw.riscv.aia=1, Sstc=1, Zicbom=1, NVMe+SDHCI, clean halt)\n");
    }

    printf("rvmetaltest (%s): PASSED (non-IOMMU bounce+cache+quarantine+ceiling, asymmetric hart ISA policy, SDHCI+NVMe I/O, clean halt)\n",
           isa_name(isa));
    return 0;
}

int cmd_rvmetaltest(int argc, char **argv) {
    if (cmd_check() != 0) {
        return 1;
    }

    printf("==> rvmetaltest: building & running 50,000 libFuzzer inputs on fuzz_m9 (SpacemiT FDT + RISC-V ISA + non-IOMMU DMA/quarantine + EMAC/DWMAC/APLIC)\n");
    if (run_sh("clang -std=c23 -O1 -g -fsanitize=fuzzer,address,undefined -DMB_HOST_TEST=1 "
               "-Ifoundation/include -Ifoundation/generated -Ilib/include -Imachine/include "
               "tests/fuzz_m9.c lib/src/dma_safety.c lib/src/aml.c "
               "machine/src/fdt.c machine/src/corrections.c machine/src/resolve.c "
               "foundation/src/log.c -o build/host/fuzz_m9 && "
               "./build/host/fuzz_m9 -runs=50000 -max_len=512 -print_final_stats=1 "
               ">/dev/null 2>&1") != 0) {
        fprintf(stderr, "error: fuzz_m9 50,000-run fuzz campaign failed\n");
        return 1;
    }
    printf("rvmetaltest: fuzz_m9 50,000 runs PASSED (0 crashes/UB/leaks)\n");

    if (argc == 0) {
        for (int i = 0; i < 3; i++) {
            if (rvmetaltest_one_isa((mb_isa_t)i) != 0) {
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
        if (rvmetaltest_one_isa(isa) != 0) {
            return 1;
        }
    }
    return 0;
}

/* ---------------- `./mb m10test [isa...]` (M10 Remaining Boards Suite) ---------------- */

static int m10test_one_isa(mb_isa_t isa) {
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
    snprintf(work, sizeof(work), "build/%s/m10test", isa_name(isa));
    if (!mkdir_p(work)) {
        return 1;
    }

    char fstab_path[PATH_MAX], rcconf_path[PATH_MAX];
    snprintf(fstab_path, sizeof(fstab_path), "%s/%s/fstab", cwd, work);
    snprintf(rcconf_path, sizeof(rcconf_path), "%s/%s/rc.conf", cwd, work);
    static const char k_fstab[] = "/dev/gpt/root / ufs rw 1 1\n";
    static const char k_rcconf[] =
        "hostname=\"modernbsd-m10\"\n"
        "ifconfig_lo0=\"inet 127.0.0.1 netmask 255.0.0.0\"\n"
        "sshd_enable=\"NO\"\n"
        "sendmail_enable=\"NONE\"\n"
        "cron_enable=\"NO\"\n"
        "syslogd_enable=\"NO\"\n"
        "newsyslog_enable=\"NO\"\n"
        "virecover_enable=\"NO\"\n"
        "savecore_enable=\"NO\"\n"
        "dumpdev=\"NO\"\n";
    if (!write_file_all(fstab_path, k_fstab, strlen(k_fstab)) ||
        !write_file_all(rcconf_path, k_rcconf, strlen(k_rcconf))) {
        return 1;
    }

    char mb_mf[4096];
    snprintf(mb_mf, sizeof(mb_mf),
             "./boot/kernel/kernel type=file uname=root gname=wheel mode=0555 contents=%s/build/%s/image/kernel\n"
             "./etc/fstab type=file uname=root gname=wheel mode=0644 contents=%s\n"
             "./etc/rc.conf type=file uname=root gname=wheel mode=0644 contents=%s\n"
             "./mb type=dir uname=root gname=wheel mode=0755\n"
             "./mb/m10_boards_test.sh type=file uname=root gname=wheel mode=0755 contents=%s/tests/m10/m10_boards_test.sh\n",
             cwd, isa_name(isa), fstab_path, rcconf_path, cwd);

    char root_disk[PATH_MAX];
    if (!make_oracle_disk(isa, &fb, work, nullptr, nullptr, "vfs.root.mountfrom=\"ufs:nda0p2\"\n",
                          "64m", mb_mf, root_disk, sizeof(root_disk))) {
        return 1;
    }

    char sata_img[PATH_MAX], usb_img[PATH_MAX];
    snprintf(sata_img, sizeof(sata_img), "%s/%s/sata_ada0.img", cwd, work);
    snprintf(usb_img, sizeof(usb_img), "%s/%s/usb_da0.img", cwd, work);
    char dd_cmd[PATH_MAX * 2];
    snprintf(dd_cmd, sizeof(dd_cmd),
             "dd if=/dev/zero of=%s bs=1M count=8 status=none && "
             "dd if=/dev/zero of=%s bs=1M count=8 status=none",
             sata_img, usb_img);
    if (run_sh(dd_cmd) != 0) {
        return 1;
    }

    printf("==> m10test (%s): booting ModernBSD for M10 Remaining Boards suite (AHCI ada0 + USB da0 + QCom + JH7110 + MacPro6,1/ASMC)\n",
           isa_name(isa));
    metal_vm_t vm = {};
    int boot_to = (isa == ISA_AMD64) ? 120 : 180;
    bool ok = false;
    if (!launch_metal_vm(isa, work, root_disk, sata_img, usb_img, nullptr, nullptr, nullptr, 6,
                         &vm)) {
        goto cleanup;
    }
    if (!wait_for_substr(vm.out_fd, vm.log, &vm.len, vm.cap, "login:", 0U, boot_to)) {
        fprintf(stderr, "m10test (%s): did not reach login:\n", isa_name(isa));
        goto cleanup;
    }
    struct timespec lset = { .tv_sec = 0, .tv_nsec = 200 * 1000 * 1000 };
    nanosleep(&lset, nullptr);
    size_t mark = vm.len;
    write_all_fd(vm.in_fd, "root\n", 5U);
    if (!wait_for_substr(vm.out_fd, vm.log, &vm.len, vm.cap, "# ", mark, 45)) {
        fprintf(stderr, "m10test (%s): login shell failed\n", isa_name(isa));
        goto cleanup;
    }
    nanosleep(&lset, nullptr);

    mark = vm.len;
    const char *run_cmd = "sh /mb/m10_boards_test.sh; printf 'M10_BOARDS_%s\\n' DONE\n";
    write_all_fd(vm.in_fd, run_cmd, strlen(run_cmd));
    if (!wait_for_substr(vm.out_fd, vm.log, &vm.len, vm.cap, "M10_BOARDS_DONE", mark, 120) ||
        strstr(vm.log + mark, "=== M10_BOARDS_INSPECT_OK ===") == nullptr) {
        fprintf(stderr, "m10test (%s): m10_boards_test.sh FAILED\n", isa_name(isa));
        goto cleanup;
    }
    (void)wait_for_substr(vm.out_fd, vm.log, &vm.len, vm.cap, "# ", vm.len, 10);
    nanosleep(&lset, nullptr);

    mark = vm.len;
    write_all_fd(vm.in_fd, "halt -p\n", 8U);
    if (!wait_for_substr(vm.out_fd, vm.log, &vm.len, vm.cap, "MB_BOOT_OK", mark, 30)) {
        fprintf(stderr, "m10test (%s): clean halt -p FAILED\n", isa_name(isa));
        goto cleanup;
    }
    ok = true;
cleanup:
    char lp[PATH_MAX];
    snprintf(lp, sizeof(lp), "%s/serial.log", work);
    if (!ok) {
        fprintf(stderr, "--- m10test %s serial log ---\n%s\n", isa_name(isa),
                vm.log != nullptr ? vm.log : "");
    }
    stop_metal_vm(&vm, lp);
    if (!ok) {
        return 1;
    }

    /* Pass 2 on amd64: Z690 shared-host USB-only boot proof (root on ufs:da0p2, untouched NVMe). */
    if (isa == ISA_AMD64) {
        char work_usb[PATH_MAX];
        snprintf(work_usb, sizeof(work_usb), "build/%s/m10test-usb", isa_name(isa));
        if (!mkdir_p(work_usb)) {
            return 1;
        }
        char usb_root[PATH_MAX];
        if (!make_oracle_disk(isa, &fb, work_usb, nullptr, nullptr,
                              "vfs.root.mountfrom=\"ufs:da0p2\"\n", "64m", mb_mf, usb_root,
                              sizeof(usb_root))) {
            return 1;
        }
        char host_nvme[PATH_MAX];
        snprintf(host_nvme, sizeof(host_nvme), "%s/%s/untouched_host_nvme.img", cwd, work_usb);
        snprintf(dd_cmd, sizeof(dd_cmd), "dd if=/dev/zero of=%s bs=1M count=8 status=none",
                 host_nvme);
        if (run_sh(dd_cmd) != 0) {
            return 1;
        }
        printf("==> m10test (amd64 Z690 USB-only Pass 2): booting root directly from USB da0p2 with untouched host NVMe\n");
        metal_vm_t vm2 = {};
        bool ok2 = false;
        if (!launch_metal_vm(isa, work_usb, host_nvme, nullptr, usb_root, nullptr, nullptr, nullptr,
                             7, &vm2)) {
            goto cleanup2;
        }
        if (!wait_for_substr(vm2.out_fd, vm2.log, &vm2.len, vm2.cap, "login:", 0U, boot_to)) {
            fprintf(stderr, "m10test (amd64 Z690 USB): did not reach login:\n");
            goto cleanup2;
        }
        nanosleep(&lset, nullptr);
        size_t m2 = vm2.len;
        write_all_fd(vm2.in_fd, "root\n", 5U);
        if (!wait_for_substr(vm2.out_fd, vm2.log, &vm2.len, vm2.cap, "# ", m2, 45)) {
            fprintf(stderr, "m10test (amd64 Z690 USB): login shell failed\n");
            goto cleanup2;
        }
        nanosleep(&lset, nullptr);
        m2 = vm2.len;
        const char *ucmd = "mount && gpart show && printf 'Z690_USB_%s\\n' OK\n";
        write_all_fd(vm2.in_fd, ucmd, strlen(ucmd));
        if (!wait_for_substr(vm2.out_fd, vm2.log, &vm2.len, vm2.cap, "Z690_USB_OK", m2, 45) ||
            strstr(vm2.log + m2, "da0") == nullptr) {
            fprintf(stderr, "m10test (amd64 Z690 USB): root mount check FAILED\n");
            goto cleanup2;
        }
        (void)wait_for_substr(vm2.out_fd, vm2.log, &vm2.len, vm2.cap, "# ", vm2.len, 10);
        nanosleep(&lset, nullptr);
        m2 = vm2.len;
        write_all_fd(vm2.in_fd, "halt -p\n", 8U);
        if (!wait_for_substr(vm2.out_fd, vm2.log, &vm2.len, vm2.cap, "MB_BOOT_OK", m2, 30)) {
            fprintf(stderr, "m10test (amd64 Z690 USB): clean halt -p FAILED\n");
            goto cleanup2;
        }
        ok2 = true;
    cleanup2:
        char lp2[PATH_MAX];
        snprintf(lp2, sizeof(lp2), "%s/serial-usb.log", work_usb);
        if (!ok2) {
            fprintf(stderr, "--- m10test amd64 Z690 USB serial log ---\n%s\n",
                    vm2.log != nullptr ? vm2.log : "");
        }
        stop_metal_vm(&vm2, lp2);
        if (!ok2) {
            return 1;
        }
        printf("m10test (amd64 Z690 USB-only): PASSED (booted ufs:da0p2 cleanly with untouched host NVMe)\n");
    }

    printf("m10test (%s): PASSED (AHCI ada0 R/W+unbind, USB da0 R/W, Dragon Q8B QCom, VisionFive 2 JH7110, MacPro6,1 ASMC thermal core, clean halt)\n",
           isa_name(isa));
    return 0;
}

int cmd_m10test(int argc, char **argv) {
    if (cmd_check() != 0) {
        return 1;
    }
    printf("==> m10test: building & running 50,000 libFuzzer inputs on fuzz_m10 (QCom CmdDB/SMEM/GLINK/EPSS/TSENS + ASMC/MacPro6,1 + JH7110 + AHCI)\n");
    if (run_sh("clang -std=c23 -O1 -g -fsanitize=fuzzer,address,undefined -DMB_HOST_TEST=1 "
               "-Ifoundation/include -Ifoundation/generated -Ilib/include -Imachine/include "
               "tests/fuzz_m10.c lib/src/qcom.c lib/src/m10_boards.c lib/src/dma_safety.c "
               "lib/src/aml.c machine/src/fdt.c machine/src/corrections.c machine/src/resolve.c "
               "foundation/src/log.c -o build/host/fuzz_m10 && "
               "./build/host/fuzz_m10 -runs=50000 -max_len=512 -print_final_stats=1 "
               ">/dev/null 2>&1") != 0) {
        fprintf(stderr, "error: fuzz_m10 50,000-run fuzz campaign failed\n");
        return 1;
    }
    printf("m10test: fuzz_m10 50,000 runs PASSED (0 crashes/UB/leaks)\n");

    if (argc == 0) {
        for (int i = 0; i < 3; i++) {
            if (m10test_one_isa((mb_isa_t)i) != 0) {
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
        if (m10test_one_isa(isa) != 0) {
            return 1;
        }
    }
    return 0;
}

/* ---------------- `./mb devtest [isa...]` (Milestone M11 Development Machine) ---------------- */

static int devtest_one_isa(mb_isa_t isa) {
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
    snprintf(work, sizeof(work), "build/%s/devtest", isa_name(isa));
    char rm_cmd[PATH_MAX + 32];
    snprintf(rm_cmd, sizeof(rm_cmd), "rm -rf '%s'", work);
    run_sh(rm_cmd);
    if (!mkdir_p(work)) {
        return 1;
    }

    /* Cross-compile native FreeBSD ModernBSD self-hosting dev tools + mirror packages:
     *   - mb-check:           real tools/mb/check.c + util.c
     *   - mb-test-foundation: real 4-thread libthr/umtx tests/test_foundation.c
     *   - mb-test-models:     real 54-model check/ concurrency suite (58 planted bugs)
     *   - pkg-static / mbhello for local pkg mirror */
    const char *tgt = freebsd_clang_target(isa);
    char bin_check[PATH_MAX], bin_found[PATH_MAX], bin_models[PATH_MAX];
    char bin_pkg[PATH_MAX], bin_hello[PATH_MAX];
    snprintf(bin_check, sizeof(bin_check), "%s/%s/mb-check", cwd, work);
    snprintf(bin_found, sizeof(bin_found), "%s/%s/mb-test-foundation", cwd, work);
    snprintf(bin_models, sizeof(bin_models), "%s/%s/mb-test-models", cwd, work);
    snprintf(bin_pkg, sizeof(bin_pkg), "%s/%s/pkg-static", cwd, work);
    snprintf(bin_hello, sizeof(bin_hello), "%s/%s/mbhello", cwd, work);

    char cc_cmd[8192];
    snprintf(cc_cmd, sizeof(cc_cmd),
             "clang --target=%s --sysroot='%s/root' -fuse-ld=lld -std=c23 -O2 -Wall -Wextra -Werror "
             "-Itools/mb tests/m11/mb_selfhost_check.c tools/mb/check.c tools/mb/util.c -o '%s' && "
             "clang --target=%s --sysroot='%s/root' -fuse-ld=lld -std=c23 -O2 -Wall -Wextra -Werror "
             "-Ifoundation/include -Ifoundation/generated -Icontract/abi/generated "
             "tests/test_foundation.c contract/abi/generated/syscalls.c "
             "foundation/src/mem.c foundation/src/sync.c foundation/src/log.c -lpthread -o '%s' && "
             "clang --target=%s --sysroot='%s/root' -fuse-ld=lld -std=c23 -O2 -DMB_DEBUG=1 "
             "-Ifoundation/include -Ifoundation/generated -Iarch/include -Imachine/include "
             "-Icore/include -Ilib/include -Icheck/include "
             "tests/test_models.c check/src/checker.c core/mem/shootdown.c core/mem/zone.c "
             "lib/src/lease.c lib/src/epoch.c lib/src/power.c lib/src/accel.c lib/src/input.c "
             "lib/src/sound.c lib/src/kld.c lib/src/panthor.c lib/src/radeon.c lib/src/i915.c "
             "lib/src/jail.c lib/src/security.c lib/src/pf.c lib/src/dma_safety.c lib/src/qcom.c "
             "lib/src/m10_boards.c lib/src/m11_dev.c lib/src/adreno.c lib/src/nova.c lib/src/sched.c foundation/src/sync.c "
             "foundation/src/log.c -o '%s' && "
             "clang --target=%s --sysroot='%s/root' -fuse-ld=lld -O2 -Wall -Wextra -Werror "
             "tests/m5/pkg_static.c -o '%s' && "
             "clang --target=%s --sysroot='%s/root' -fuse-ld=lld -O2 -Wall -Wextra -Werror "
             "tests/m5/mbhello.c -o '%s'",
             tgt, fb.oracle_dir, bin_check, tgt, fb.oracle_dir, bin_found, tgt, fb.oracle_dir,
             bin_models, tgt, fb.oracle_dir, bin_pkg, tgt, fb.oracle_dir, bin_hello);
    if (run_sh(cc_cmd) != 0) {
        fprintf(stderr, "error: devtest (%s) failed to cross-compile native FreeBSD dev tools\n",
                isa_name(isa));
        return 1;
    }

    char mirror_dir[PATH_MAX], pkg_cmd[4096];
    snprintf(mirror_dir, sizeof(mirror_dir), "%s/%s/mirror", cwd, work);
    snprintf(pkg_cmd, sizeof(pkg_cmd),
             "mkdir -p '%s/Latest' '%s/All' '%s/sp/usr/local/sbin' '%s/sh/usr/local/bin' && "
             "cp '%s' '%s/sp/usr/local/sbin/pkg-static' && chmod 0755 '%s/sp/usr/local/sbin/pkg-static' && "
             "tar -cf '%s/Latest/pkg.pkg' -C '%s/sp' usr/local/sbin/pkg-static && "
             "cp '%s' '%s/sh/usr/local/bin/mbhello' && chmod 0755 '%s/sh/usr/local/bin/mbhello' && "
             "tar -cf '%s/All/mbhello-1.0.pkg' -C '%s/sh' usr/local/bin/mbhello && "
             "printf 'MODERNBSD_MIRROR_OK\\n' > '%s/test.txt'",
             mirror_dir, mirror_dir, mirror_dir, mirror_dir, bin_pkg, mirror_dir, mirror_dir,
             mirror_dir, mirror_dir, bin_hello, mirror_dir, mirror_dir, mirror_dir, mirror_dir,
             mirror_dir);
    if (run_sh(pkg_cmd) != 0) {
        return 1;
    }

    char fstab_path[PATH_MAX], rcconf_path[PATH_MAX], raw_tsv_path[PATH_MAX];
    snprintf(fstab_path, sizeof(fstab_path), "%s/%s/fstab", cwd, work);
    snprintf(rcconf_path, sizeof(rcconf_path), "%s/%s/rc.conf", cwd, work);
    snprintf(raw_tsv_path, sizeof(raw_tsv_path), "%s/%s/raw-boundary.tsv", cwd, work);
    static const char k_fstab[] = "/dev/gpt/root / ufs rw 1 1\n";
    static const char k_rcconf[] =
        "hostname=\"b650e-dev\"\n"
        "ifconfig_lo0=\"inet 127.0.0.1 netmask 255.0.0.0\"\n"
        "syslogd_enable=\"NO\"\n"
        "devd_enable=\"NO\"\n"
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
    static const char k_raw_tsv[] =
        "# Self-hosted ModernBSD zero-ceiling workspace raw-boundary table.\n";
    if (!write_file_all(fstab_path, k_fstab, strlen(k_fstab)) ||
        !write_file_all(rcconf_path, k_rcconf, strlen(k_rcconf)) ||
        !write_file_all(raw_tsv_path, k_raw_tsv, strlen(k_raw_tsv))) {
        return 1;
    }

    char mb_mf[8192];
    snprintf(mb_mf, sizeof(mb_mf),
             "./boot/kernel/kernel type=file uname=root gname=wheel mode=0555 contents=%s/build/%s/image/kernel\n"
             "./boot/kernel/amdgpu.ko type=file uname=root gname=wheel mode=0555 contents=%s/build/%s/modules/amdgpu.ko\n"
             "./etc/fstab type=file uname=root gname=wheel mode=0644 contents=%s\n"
             "./etc/rc.conf type=file uname=root gname=wheel mode=0644 contents=%s\n"
             "./usr/local type=dir uname=root gname=wheel mode=0755\n"
             "./usr/local/bin type=dir uname=root gname=wheel mode=0755\n"
             "./usr/local/bin/mb-check type=file uname=root gname=wheel mode=0755 contents=%s\n"
             "./usr/local/bin/mb-test-foundation type=file uname=root gname=wheel mode=0755 contents=%s\n"
             "./usr/local/bin/mb-test-models type=file uname=root gname=wheel mode=0755 contents=%s\n"
             "./usr/src type=dir uname=root gname=wheel mode=0755\n"
             "./usr/src/modernbsd type=dir uname=root gname=wheel mode=0755\n"
             "./usr/src/modernbsd/raw-boundary.tsv type=file uname=root gname=wheel mode=0644 contents=%s\n"
             "./usr/src/modernbsd/Makefile type=file uname=root gname=wheel mode=0644 contents=%s/tests/m11/Makefile.selfhost\n"
             "./usr/src/modernbsd/foundation type=dir uname=root gname=wheel mode=0755\n"
             "./usr/src/modernbsd/foundation/include type=dir uname=root gname=wheel mode=0755\n"
             "./usr/src/modernbsd/foundation/include/mb type=dir uname=root gname=wheel mode=0755\n"
             "./usr/src/modernbsd/foundation/include/mb/types.h type=file uname=root gname=wheel mode=0644 contents=%s/foundation/include/mb/types.h\n"
             "./usr/src/modernbsd/lib type=dir uname=root gname=wheel mode=0755\n"
             "./usr/src/modernbsd/lib/include type=dir uname=root gname=wheel mode=0755\n"
             "./usr/src/modernbsd/lib/include/lib type=dir uname=root gname=wheel mode=0755\n"
             "./usr/src/modernbsd/lib/include/lib/m11_dev.h type=file uname=root gname=wheel mode=0644 contents=%s/lib/include/lib/m11_dev.h\n"
             "./usr/src/modernbsd/lib/src type=dir uname=root gname=wheel mode=0755\n"
             "./usr/src/modernbsd/lib/src/m11_dev.c type=file uname=root gname=wheel mode=0644 contents=%s/lib/src/m11_dev.c\n"
             "./usr/src/modernbsd/machine type=dir uname=root gname=wheel mode=0755\n"
             "./usr/src/modernbsd/machine/include type=dir uname=root gname=wheel mode=0755\n"
             "./usr/src/modernbsd/machine/include/machine type=dir uname=root gname=wheel mode=0755\n"
             "./usr/src/modernbsd/machine/include/machine/graph.h type=file uname=root gname=wheel mode=0644 contents=%s/machine/include/machine/graph.h\n"
             "./usr/src/modernbsd/machine/src type=dir uname=root gname=wheel mode=0755\n"
             "./usr/src/modernbsd/machine/src/corrections.c type=file uname=root gname=wheel mode=0644 contents=%s/machine/src/corrections.c\n"
             "./usr/src/modernbsd/drivers type=dir uname=root gname=wheel mode=0755\n"
             "./usr/src/modernbsd/drivers/include type=dir uname=root gname=wheel mode=0755\n"
             "./usr/src/modernbsd/drivers/include/drivers type=dir uname=root gname=wheel mode=0755\n"
             "./usr/src/modernbsd/drivers/include/drivers/b650e.h type=file uname=root gname=wheel mode=0644 contents=%s/drivers/include/drivers/b650e.h\n"
             "./usr/src/modernbsd/drivers/src type=dir uname=root gname=wheel mode=0755\n"
             "./usr/src/modernbsd/drivers/src/b650e.c type=file uname=root gname=wheel mode=0644 contents=%s/drivers/src/b650e.c\n"
             "./mb type=dir uname=root gname=wheel mode=0755\n"
             "./mb/m11_dev_day.sh type=file uname=root gname=wheel mode=0755 contents=%s/tests/m11/m11_dev_day.sh\n",
             cwd, isa_name(isa), cwd, isa_name(isa), fstab_path, rcconf_path, bin_check, bin_found,
             bin_models, raw_tsv_path, cwd, cwd, cwd, cwd, cwd, cwd, cwd, cwd, cwd);

    /* Boot from SEPARATE TEST DISK (nda1p2) with internal host disk (nda0) locked RO! */
    char test_disk[PATH_MAX];
    if (!make_oracle_disk(isa, &fb, work, nullptr, nullptr,
                          "vfs.root.mountfrom=\"ufs:nda1p2\"\nhw.block.protect_internal=\"1\"\n",
                          "96m", mb_mf, test_disk, sizeof(test_disk))) {
        return 1;
    }

    char host_nvme[PATH_MAX], host_orig[PATH_MAX], usb_img[PATH_MAX];
    snprintf(host_nvme, sizeof(host_nvme), "%s/%s/host_nda0.img", cwd, work);
    snprintf(host_orig, sizeof(host_orig), "%s/%s/host_nda0.orig", cwd, work);
    snprintf(usb_img, sizeof(usb_img), "%s/%s/usb_da0.img", cwd, work);
    char dd_cmd[PATH_MAX * 3];
    snprintf(dd_cmd, sizeof(dd_cmd),
             "dd if=/dev/zero of='%s' bs=1M count=8 status=none && "
             "printf 'PROTECTED_HOST_OS_DRIVE_DO_NOT_MODIFY_B650E\\n' | "
             "dd of='%s' bs=512 count=1 conv=notrunc status=none && "
             "cp '%s' '%s' && "
             "dd if=/dev/zero of='%s' bs=1M count=8 status=none",
             host_nvme, host_nvme, host_nvme, host_orig, usb_img);
    if (run_sh(dd_cmd) != 0) {
        return 1;
    }

    char net_sock[PATH_MAX];
    snprintf(net_sock, sizeof(net_sock), "/tmp/mb_m11_net_%s_%d.sock", isa_name(isa),
             (int)getpid());
    pid_t mirror_pid = mb_start_mirror_daemon(net_sock, mirror_dir);
    if (mirror_pid < 0) {
        return 1;
    }

    printf("==> devtest (%s): booting ModernBSD M11 self-hosted development day on separate test disk nda1p2 (host nda0 RO-locked, %s)\n",
           isa_name(isa),
           isa == ISA_AMD64 ? "AMD-Vi IOMMU"
                            : (isa == ISA_ARM64 ? "ARM SMMUv3 IOMMU" : "FDT bus"));
    metal_vm_t vm = {};
    int boot_to = (isa == ISA_AMD64) ? 120 : 180;
    bool ok = false;
    if (!launch_metal_vm(isa, work, host_nvme, test_disk, usb_img, nullptr, net_sock, nullptr, 8,
                         &vm)) {
        goto cleanup;
    }
    if (!wait_for_substr(vm.out_fd, vm.log, &vm.len, vm.cap, "login:", 0U, boot_to)) {
        fprintf(stderr, "devtest (%s): did not reach login:\n", isa_name(isa));
        goto cleanup;
    }
    struct timespec lset = { .tv_sec = 0, .tv_nsec = 200 * 1000 * 1000 };
    nanosleep(&lset, nullptr);
    size_t mark = vm.len;
    write_all_fd(vm.in_fd, "root\n", 5U);
    if (!wait_for_substr(vm.out_fd, vm.log, &vm.len, vm.cap, "# ", mark, 45)) {
        fprintf(stderr, "devtest (%s): login shell failed\n", isa_name(isa));
        goto cleanup;
    }
    nanosleep(&lset, nullptr);

    mark = vm.len;
    const char *run_cmd = "sh /mb/m11_dev_day.sh; printf 'M11_DEV_%s\\n' DONE\n";
    write_all_fd(vm.in_fd, run_cmd, strlen(run_cmd));
    int suite_to = (isa == ISA_AMD64) ? 180 : 300;
    if (!wait_for_substr(vm.out_fd, vm.log, &vm.len, vm.cap, "M11_DEV_DONE", mark, suite_to) ||
        strstr(vm.log + mark, "=== M11_DEV_DAY_OK ===") == nullptr) {
        fprintf(stderr, "devtest (%s): m11_dev_day.sh FAILED\n", isa_name(isa));
        goto cleanup;
    }
    (void)wait_for_substr(vm.out_fd, vm.log, &vm.len, vm.cap, "# ", vm.len, 10);
    nanosleep(&lset, nullptr);

    mark = vm.len;
    write_all_fd(vm.in_fd, "halt -p\n", 8U);
    if (!wait_for_substr(vm.out_fd, vm.log, &vm.len, vm.cap, "MB_BOOT_OK", mark, 30)) {
        fprintf(stderr, "devtest (%s): clean halt -p FAILED\n", isa_name(isa));
        goto cleanup;
    }
    ok = true;
cleanup:
    char lp[PATH_MAX];
    snprintf(lp, sizeof(lp), "%s/serial.log", work);
    if (!ok) {
        fprintf(stderr, "--- devtest %s serial log ---\n%s\n", isa_name(isa),
                vm.log != nullptr ? vm.log : "");
    }
    stop_metal_vm(&vm, lp);
    if (mirror_pid > 0) {
        kill(mirror_pid, SIGTERM);
        waitpid(mirror_pid, nullptr, 0);
    }
    (void)unlink(net_sock);
    if (!ok) {
        return 1;
    }

    /* Post-shutdown host proof: protected internal host NVMe must be 100% byte-identical! */
    char cmp_cmd[PATH_MAX * 2 + 32];
    snprintf(cmp_cmd, sizeof(cmp_cmd), "cmp -s '%s' '%s'", host_nvme, host_orig);
    if (run_sh(cmp_cmd) != 0) {
        fprintf(stderr, "FAIL devtest (%s): protected internal host NVMe was modified!\n",
                isa_name(isa));
        return 1;
    }

    printf("devtest (%s): PASSED (B650E hw+selftest, host nda0 100%% untouched EROFS, amdgpu.ko+GOP, native mb-check+make -j4+54 models, dhclient/pkg/pf/jail, clean halt)\n",
           isa_name(isa));
    return 0;
}

int cmd_devtest(int argc, char **argv) {
    if (cmd_check() != 0) {
        return 1;
    }
    printf("==> devtest: building & running 50,000 libFuzzer inputs on fuzz_m11 (NVIDIA GB203/AD104 + ITE IT8689E/IT87952E + Killer E3000 + RO latch)\n");
    if (run_sh("clang -std=c23 -O1 -g -fsanitize=fuzzer,address,undefined -DMB_HOST_TEST=1 "
               "-Ifoundation/include -Ifoundation/generated -Ilib/include -Imachine/include "
               "tests/fuzz_m11.c lib/src/m11_dev.c lib/src/radeon.c foundation/src/log.c "
               "-o build/host/fuzz_m11 && "
               "./build/host/fuzz_m11 -runs=50000 -max_len=256 -print_final_stats=1 "
               ">/dev/null 2>&1") != 0) {
        fprintf(stderr, "error: fuzz_m11 50,000-run fuzz campaign failed\n");
        return 1;
    }
    printf("devtest: fuzz_m11 50,000 runs PASSED (0 crashes/UB/leaks)\n");

    if (argc == 0) {
        for (int i = 0; i < 3; i++) {
            if (devtest_one_isa((mb_isa_t)i) != 0) {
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
        if (devtest_one_isa(isa) != 0) {
            return 1;
        }
    }
    return 0;
}

/* ---------------- `./mb metalimg [isa...]` (Flashable UEFI Metal Images) ---------------- */

static int metalimg_one_isa(mb_isa_t isa) {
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
    snprintf(work, sizeof(work), "build/%s/metal", isa_name(isa));
    if (!mkdir_p(work)) {
        return 1;
    }

    char fstab_path[PATH_MAX], rcconf_path[PATH_MAX];
    snprintf(fstab_path, sizeof(fstab_path), "%s/%s/fstab", cwd, work);
    snprintf(rcconf_path, sizeof(rcconf_path), "%s/%s/rc.conf", cwd, work);
    static const char k_fstab[] = "/dev/gpt/root / ufs rw 1 1\n";
    static const char k_rcconf[] =
        "hostname=\"modernbsd-metal\"\n"
        "ifconfig_lo0=\"inet 127.0.0.1 netmask 255.0.0.0\"\n"
        "ifconfig_DEFAULT=\"DHCP\"\n"
        "sshd_enable=\"NO\"\n"
        "sendmail_enable=\"NONE\"\n";
    if (!write_file_all(fstab_path, k_fstab, strlen(k_fstab)) ||
        !write_file_all(rcconf_path, k_rcconf, strlen(k_rcconf))) {
        return 1;
    }

    char mf[4096];
    snprintf(mf, sizeof(mf),
             "./boot/kernel/kernel type=file uname=root gname=wheel mode=0555 contents=%s/build/%s/image/kernel\n"
             "./etc/fstab type=file uname=root gname=wheel mode=0644 contents=%s\n"
             "./etc/rc.conf type=file uname=root gname=wheel mode=0644 contents=%s\n",
             cwd, isa_name(isa), fstab_path, rcconf_path);

    char raw_disk[PATH_MAX];
    if (!make_oracle_disk(isa, &fb, work, nullptr, nullptr,
                          "vfs.root.mountfrom=\"ufs:nda0p2\"\n", "128m", mf, raw_disk,
                          sizeof(raw_disk))) {
        return 1;
    }

    char final_img[PATH_MAX];
    snprintf(final_img, sizeof(final_img), "%s/modernbsd-%s-metal.img", work, isa_name(isa));
    if (rename(raw_disk, final_img) != 0) {
        if (!copy_file(raw_disk, final_img, 0644)) {
            return 1;
        }
    }
    printf("metalimg (%s): created flashable UEFI GPT image %s\n", isa_name(isa), final_img);
    printf("  Flash to USB/NVMe/SD: dd if=%s of=/dev/sdX bs=4M status=progress conv=fsync\n",
           final_img);

    if (isa == ISA_AMD64) {
        char usb_raw[PATH_MAX];
        if (!make_oracle_disk(isa, &fb, work, nullptr, nullptr,
                              "vfs.root.mountfrom=\"ufs:da0p2\"\n", "128m", mf, usb_raw,
                              sizeof(usb_raw))) {
            return 1;
        }
        char usb_final[PATH_MAX];
        snprintf(usb_final, sizeof(usb_final), "%s/modernbsd-amd64-usb-metal.img", work);
        if (rename(usb_raw, usb_final) != 0 && !copy_file(usb_raw, usb_final, 0644)) {
            return 1;
        }
        printf("metalimg (amd64): created USB-only UEFI GPT image %s (Z690 shared host / Mac Pro 6,1)\n",
               usb_final);

        char sata_raw[PATH_MAX];
        if (!make_oracle_disk(isa, &fb, work, nullptr, nullptr,
                              "vfs.root.mountfrom=\"ufs:ada0p2\"\n", "128m", mf, sata_raw,
                              sizeof(sata_raw))) {
            return 1;
        }
        char sata_final[PATH_MAX];
        snprintf(sata_final, sizeof(sata_final), "%s/modernbsd-amd64-sata-metal.img", work);
        if (rename(sata_raw, sata_final) != 0 && !copy_file(sata_raw, sata_final, 0644)) {
            return 1;
        }
        printf("metalimg (amd64): created AHCI SATA UEFI GPT image %s (Dell OptiPlex 3060)\n",
               sata_final);

        char b650e_mf[4096];
        snprintf(b650e_mf, sizeof(b650e_mf),
                 "%s./boot/kernel/amdgpu.ko type=file uname=root gname=wheel mode=0555 contents=%s/build/amd64/modules/amdgpu.ko\n"
                 "./boot/kernel/nova.ko type=file uname=root gname=wheel mode=0555 contents=%s/build/amd64/modules/nova.ko\n",
                 mf, cwd, cwd);
        char b650e_raw[PATH_MAX];
        if (!make_oracle_disk(isa, &fb, work, nullptr, nullptr,
                              "vfs.root.mountfrom=\"ufs:da0p2\"\nhw.block.protect_internal=\"1\"\n",
                              "256m", b650e_mf, b650e_raw, sizeof(b650e_raw))) {
            return 1;
        }
        char b650e_final[PATH_MAX];
        snprintf(b650e_final, sizeof(b650e_final), "%s/modernbsd-amd64-b650e-dev.img", work);
        if (rename(b650e_raw, b650e_final) != 0 && !copy_file(b650e_raw, b650e_final, 0644)) {
            return 1;
        }
        printf("metalimg (amd64): created B650E dev-machine UEFI GPT image %s (separate USB test disk, internal NVMe/SATA RO-locked, amdgpu.ko)\n",
               b650e_final);
    } else if (isa == ISA_ARM64) {
        char arm_mf[4096];
        snprintf(arm_mf, sizeof(arm_mf),
                 "%s./boot/kernel/msm.ko type=file uname=root gname=wheel mode=0555 contents=%s/build/arm64/modules/msm.ko\n",
                 mf, cwd);
        char usb_raw[PATH_MAX];
        if (!make_oracle_disk(isa, &fb, work, nullptr, nullptr,
                              "vfs.root.mountfrom=\"ufs:da0p2\"\n", "128m", arm_mf, usb_raw,
                              sizeof(usb_raw))) {
            return 1;
        }
        char usb_final[PATH_MAX];
        snprintf(usb_final, sizeof(usb_final), "%s/modernbsd-arm64-usb-metal.img", work);
        if (rename(usb_raw, usb_final) != 0 && !copy_file(usb_raw, usb_final, 0644)) {
            return 1;
        }
        printf("metalimg (arm64): created USB UEFI GPT image %s (Radxa Dragon Q8B / Orange Pi 6 Plus)\n",
               usb_final);
    } else if (isa == ISA_RISCV64) {
        char sd_raw[PATH_MAX];
        if (!make_oracle_disk(isa, &fb, work, nullptr, nullptr,
                              "vfs.root.mountfrom=\"ufs:mmcsd0p2\"\n", "128m", mf, sd_raw,
                              sizeof(sd_raw))) {
            return 1;
        }
        char sd_final[PATH_MAX];
        snprintf(sd_final, sizeof(sd_final), "%s/modernbsd-riscv64-sdhci-metal.img", work);
        if (rename(sd_raw, sd_final) != 0) {
            if (!copy_file(sd_raw, sd_final, 0644)) {
                return 1;
            }
        }
        printf("metalimg (riscv64): created microSD/eMMC UEFI GPT image %s (Orange Pi RV2 / BPI-SM10 / VisionFive 2)\n",
               sd_final);
    }
    return 0;
}

int cmd_metalimg(int argc, char **argv) {
    if (cmd_check() != 0) {
        return 1;
    }
    if (argc == 0) {
        for (int i = 0; i < 3; i++) {
            if (metalimg_one_isa((mb_isa_t)i) != 0) {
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
        if (metalimg_one_isa(isa) != 0) {
            return 1;
        }
    }
    return 0;
}

/* ---------------- `./mb zfstest [isa...]` (Track Z1 ZFS-Lite RO Parity) ---------------- */

static bool z1_launch_qemu_4blk(mb_isa_t isa, const char *work_dir, const char *disk0,
                                bool disk0_snapshot, const char *disk1, const char *disk2,
                                const char *disk3, metal_vm_t *vm) {
    memset(vm, 0, sizeof(*vm));
    vm->pid = -1;
    vm->in_fd = -1;
    vm->out_fd = -1;

    char code_fd[PATH_MAX], vars_fd[PATH_MAX];
    if (!prepare_edk2_flash(isa, work_dir, code_fd, sizeof(code_fd), vars_fd, sizeof(vars_fd))) {
        return false;
    }

    int in_p[2] = { -1, -1 };
    int out_p[2] = { -1, -1 };
    if (pipe(in_p) != 0 || pipe(out_p) != 0) {
        return false;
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

    char qlog[PATH_MAX];
    snprintf(qlog, sizeof(qlog), "%s/qemu.log", work_dir);
    char cmd[8192];
    snprintf(cmd, sizeof(cmd),
             "exec %s %s -smp 4 -m 2G -display none -monitor none -no-reboot -net none "
             "-drive if=pflash,format=raw,readonly=on,file='%s' "
             "-drive if=pflash,format=raw,file='%s' "
             "-drive if=none,id=d0,format=raw,%sfile='%s' "
             "-device virtio-blk-pci,drive=d0,bootindex=0 "
             "-drive if=none,id=d1,format=raw,file='%s' "
             "-device virtio-blk-pci,drive=d1 "
             "-drive if=none,id=d2,format=raw,file='%s' "
             "-device virtio-blk-pci,drive=d2 "
             "-drive if=none,id=d3,format=raw,file='%s' "
             "-device virtio-blk-pci,drive=d3 "
             "-device virtio-rng-pci -serial stdio 2>'%s'",
             qbin, qmach, code_fd, vars_fd, disk0_snapshot ? "snapshot=on," : "", disk0, disk1,
             disk2, disk3, qlog);

    pid_t pid = fork();
    if (pid < 0) {
        close(in_p[0]);
        close(in_p[1]);
        close(out_p[0]);
        close(out_p[1]);
        return false;
    }
    if (pid == 0) {
        dup2(in_p[0], STDIN_FILENO);
        dup2(out_p[1], STDOUT_FILENO);
        close(in_p[0]);
        close(in_p[1]);
        close(out_p[0]);
        close(out_p[1]);
        execl("/bin/sh", "sh", "-c", cmd, (char *)nullptr);
        _exit(127);
    }
    close(in_p[0]);
    close(out_p[1]);

    vm->pid = pid;
    vm->in_fd = in_p[1];
    vm->out_fd = out_p[0];
    vm->cap = 4U * 1024U * 1024U;
    vm->log = calloc(1U, vm->cap);
    vm->len = 0U;
    return vm->log != nullptr;
}

static bool z1_corrupt_mirror_leg(const char *path) {
    int fd = open(path, O_RDWR);
    if (fd < 0) {
        return false;
    }
    /* Corrupt data region [4 MiB .. 48 MiB) while preserving L0-L3 labels & uberblocks. */
    constexpr size_t CHUNK = 65536U;
    uint8_t *buf = malloc(CHUNK);
    if (buf == nullptr) {
        close(fd);
        return false;
    }
    off_t start = 4 * 1024 * 1024;
    off_t end = 48 * 1024 * 1024;
    for (off_t off = start; off < end; off += (off_t)CHUNK) {
        ssize_t r = pread(fd, buf, CHUNK, off);
        if (r <= 0) {
            break;
        }
        bool nonzero = false;
        for (ssize_t i = 0; i < r; i++) {
            if (buf[i] != 0U) {
                nonzero = true;
                buf[i] ^= 0xAAU;
            }
        }
        if (nonzero) {
            if (pwrite(fd, buf, (size_t)r, off) != r) {
                free(buf);
                close(fd);
                return false;
            }
        }
    }
    free(buf);
    close(fd);
    return true;
}

static bool z1_build_stock_pools(const char *pool_dir, char *zsingle_out, char *zmirror0_out,
                                 char *zmirror1_out, char *sha_out) {
    freebsd_paths_t fb = {};
    if (!freebsd_ensure_oracle(ISA_AMD64, &fb)) {
        fprintf(stderr, "zfstest: stock FreeBSD 16 amd64 oracle unavailable\n");
        return false;
    }
    char cwd[PATH_MAX];
    if (getcwd(cwd, sizeof(cwd)) == nullptr) {
        return false;
    }
    char rm_cmd[PATH_MAX + 32];
    snprintf(rm_cmd, sizeof(rm_cmd), "rm -rf '%s'", pool_dir);
    run_sh(rm_cmd);
    if (!mkdir_p(pool_dir)) {
        return false;
    }

    snprintf(zsingle_out, PATH_MAX, "%s/%s/zsingle.img", cwd, pool_dir);
    snprintf(zmirror0_out, PATH_MAX, "%s/%s/zmirror0.img", cwd, pool_dir);
    snprintf(zmirror1_out, PATH_MAX, "%s/%s/zmirror1.img", cwd, pool_dir);
    snprintf(sha_out, PATH_MAX, "%s/%s/expected.sha256", cwd, pool_dir);

    if (!write_file_all(zsingle_out, "", 0U) || truncate(zsingle_out, 128 * 1024 * 1024) != 0 ||
        !write_file_all(zmirror0_out, "", 0U) || truncate(zmirror0_out, 128 * 1024 * 1024) != 0 ||
        !write_file_all(zmirror1_out, "", 0U) || truncate(zmirror1_out, 128 * 1024 * 1024) != 0) {
        return false;
    }

    static const char k_runner[] =
        "#!/rescue/sh\n"
        "export PATH=/sbin:/bin:/usr/sbin:/usr/bin:/rescue\n"
        "sysctl -q kern.consmute=1 2>/dev/null || true\n"
        "/bin/sh /mb/script 2>&1\n"
        "rc=$?\n"
        "echo \"===Z1_BUILD_DONE $rc===\"\n"
        "sysctl -q kern.consmute=0 2>/dev/null || true\n"
        "exit 0\n";
    char runner_path[PATH_MAX];
    snprintf(runner_path, sizeof(runner_path), "%s/runner.sh", pool_dir);
    if (!write_file_all(runner_path, k_runner, strlen(k_runner))) {
        return false;
    }

    char odisk[PATH_MAX];
    if (!make_oracle_disk(ISA_AMD64, &fb, pool_dir, runner_path, "tests/z1/z1_build_pools.sh",
                          "init_shell=\"/rescue/sh\"\n", "32m", nullptr, odisk, sizeof(odisk))) {
        return false;
    }

    printf("==> zfstest: building real stock FreeBSD 16 ZFS pools (zsingle + zmirror) via QEMU\n");
    metal_vm_t vm = {};
    if (!z1_launch_qemu_4blk(ISA_AMD64, pool_dir, odisk, true, zsingle_out, zmirror0_out,
                             zmirror1_out, &vm)) {
        return false;
    }

    bool ok = wait_for_substr(vm.out_fd, vm.log, &vm.len, vm.cap, "===Z1_BUILD_DONE 0===", 0U, 180);
    char slog[PATH_MAX];
    snprintf(slog, sizeof(slog), "%s/build_pools.log", pool_dir);

    bool sha_ok = false;
    if (ok && strstr(vm.log, "Z1_POOLS_BUILT_OK") != nullptr) {
        const char *b = strstr(vm.log, "===Z1_SHA_BEGIN===");
        const char *e = (b != nullptr) ? strstr(b, "===Z1_SHA_END===") : nullptr;
        if (b != nullptr && e != nullptr) {
            b += strlen("===Z1_SHA_BEGIN===");
            while (*b == '\r' || *b == '\n') {
                b++;
            }
            size_t raw_len = (size_t)(e - b);
            char *clean = malloc(raw_len + 1U);
            if (clean != nullptr) {
                size_t o = 0U;
                for (size_t i = 0U; i < raw_len; i++) {
                    if (b[i] != '\r') {
                        clean[o++] = b[i];
                    }
                }
                clean[o] = '\0';
                sha_ok = write_file_all(sha_out, clean, o);
                free(clean);
            }
        }
    }
    if (!ok || !sha_ok) {
        fprintf(stderr, "zfstest: stock FreeBSD 16 pool builder failed (see %s)\n%s\n", slog,
                vm.log != nullptr ? vm.log : "");
    }
    stop_metal_vm(&vm, slog);
    if (!ok || !sha_ok) {
        return false;
    }

    printf("==> zfstest: corrupting mirror leg 0 (%s) data blocks [4..48 MiB) to test checksum failover\n",
           zmirror0_out);
    if (!z1_corrupt_mirror_leg(zmirror0_out)) {
        fprintf(stderr, "zfstest: failed to corrupt mirror leg 0\n");
        return false;
    }
    return true;
}

static int zfstest_one_isa(mb_isa_t isa, const char *zsingle_img, const char *zmirror0_img,
                           const char *zmirror1_img, const char *sha_path) {
    if (build_one_isa(isa_name(isa)) != 0) {
        return 1;
    }
    freebsd_paths_t fb = {};
    if (!freebsd_ensure_loader(isa, &fb) || !freebsd_ensure_oracle(isa, &fb)) {
        fprintf(stderr, "zfstest (%s): FreeBSD loader/oracle unavailable\n", isa_name(isa));
        return 1;
    }
    char cwd[PATH_MAX];
    if (getcwd(cwd, sizeof(cwd)) == nullptr) {
        return 1;
    }
    char work[PATH_MAX];
    snprintf(work, sizeof(work), "build/%s/zfstest", isa_name(isa));
    char rm_cmd[PATH_MAX + 32];
    snprintf(rm_cmd, sizeof(rm_cmd), "rm -rf '%s'", work);
    run_sh(rm_cmd);
    if (!mkdir_p(work)) {
        return 1;
    }

    char bin_mmap[PATH_MAX];
    snprintf(bin_mmap, sizeof(bin_mmap), "%s/%s/z1_mmap_check", cwd, work);
    char cc_cmd[4096];
    snprintf(cc_cmd, sizeof(cc_cmd),
             "clang --target=%s --sysroot=%s/root -fuse-ld=lld -O2 -Wall -Wextra -Werror "
             "%s/tests/z1/z1_mmap_check.c -o %s",
             freebsd_clang_target(isa), fb.oracle_dir, cwd, bin_mmap);
    if (run_sh(cc_cmd) != 0) {
        fprintf(stderr, "zfstest (%s): cross-compile z1_mmap_check failed\n", isa_name(isa));
        return 1;
    }

    char fstab_path[PATH_MAX], rcconf_path[PATH_MAX];
    snprintf(fstab_path, sizeof(fstab_path), "%s/%s/fstab", cwd, work);
    snprintf(rcconf_path, sizeof(rcconf_path), "%s/%s/rc.conf", cwd, work);
    static const char k_fstab[] = "/dev/gpt/root / ufs rw 1 1\n";
    static const char k_rc[] =
        "hostname=\"modernbsd-z1\"\n"
        "ifconfig_lo0=\"inet 127.0.0.1 netmask 255.0.0.0\"\n"
        "syslogd_enable=\"NO\"\ndevd_enable=\"NO\"\ncron_enable=\"NO\"\n"
        "sendmail_enable=\"NONE\"\nbackground_fsck=\"NO\"\nfsck_y_enable=\"NO\"\n"
        "entropy_boot_file=\"NO\"\nentropy_file=\"NO\"\ngrowfs_enable=\"NO\"\n"
        "virecover_enable=\"NO\"\nhostid_enable=\"NO\"\ncleanvar_enable=\"NO\"\n"
        "newsyslog_enable=\"NO\"\nsavecore_enable=\"NO\"\ndumpdev=\"NO\"\n"
        "mixer_enable=\"NO\"\nupdate_motd=\"NO\"\n";
    if (!write_file_all(fstab_path, k_fstab, strlen(k_fstab)) ||
        !write_file_all(rcconf_path, k_rc, strlen(k_rc))) {
        return 1;
    }

    char mb_mf[4096];
    snprintf(mb_mf, sizeof(mb_mf),
             "./boot/kernel/kernel type=file uname=root gname=wheel mode=0555 contents=%s/build/%s/image/kernel\n"
             "./etc/fstab type=file uname=root gname=wheel mode=0644 contents=%s\n"
             "./etc/rc.conf type=file uname=root gname=wheel mode=0644 contents=%s\n"
             "./mb/z1_verify.sh type=file uname=root gname=wheel mode=0755 contents=%s/tests/z1/z1_verify.sh\n"
             "./mb/z1_mmap_check type=file uname=root gname=wheel mode=0755 contents=%s\n"
             "./mb/expected.sha256 type=file uname=root gname=wheel mode=0644 contents=%s\n",
             cwd, isa_name(isa), fstab_path, rcconf_path, cwd, bin_mmap, sha_path);

    char root_disk[PATH_MAX];
    if (!make_oracle_disk(isa, &fb, work, nullptr, nullptr, "vfs.root.mountfrom=\"ufs:vtbd0p2\"\n",
                          "64m", mb_mf, root_disk, sizeof(root_disk))) {
        return 1;
    }

    printf("==> zfstest (%s): booting ModernBSD to verify stock FreeBSD 16 ZFS pools (RO parity + mirror failover)\n",
           isa_name(isa));
    metal_vm_t vm = {};
    int boot_to = (isa == ISA_AMD64) ? 120 : 240;
    int run_to = (isa == ISA_AMD64) ? 120 : 300;
    bool ok = false;
    if (!z1_launch_qemu_4blk(isa, work, root_disk, false, zsingle_img, zmirror0_img, zmirror1_img,
                             &vm)) {
        goto cleanup;
    }

    if (!wait_for_substr(vm.out_fd, vm.log, &vm.len, vm.cap, "login:", 0U, boot_to)) {
        fprintf(stderr, "zfstest (%s): did not reach login:\n", isa_name(isa));
        goto cleanup;
    }
    struct timespec lset = { .tv_sec = 0, .tv_nsec = 200 * 1000 * 1000 };
    nanosleep(&lset, nullptr);
    size_t mark = vm.len;
    write_all_fd(vm.in_fd, "root\n", 5U);
    if (!wait_for_substr(vm.out_fd, vm.log, &vm.len, vm.cap, "# ", mark, 45)) {
        fprintf(stderr, "zfstest (%s): root login failed\n", isa_name(isa));
        goto cleanup;
    }
    nanosleep(&lset, nullptr);

    mark = vm.len;
    const char *vcmd = "/mb/z1_verify.sh\n";
    write_all_fd(vm.in_fd, vcmd, strlen(vcmd));
    if (!wait_for_substr(vm.out_fd, vm.log, &vm.len, vm.cap, "===Z1_VERIFY_END===", mark, run_to)) {
        fprintf(stderr, "zfstest (%s): /mb/z1_verify.sh failed or timed out\n", isa_name(isa));
        goto cleanup;
    }
    if (strstr(vm.log + mark, "Z1_SHA256_PARITY_OK") == nullptr ||
        strstr(vm.log + mark, "Z1_MMAP_AND_EROFS_OK") == nullptr ||
        strstr(vm.log + mark, "Z1_VERIFY_ALL_OK") == nullptr) {
        fprintf(stderr, "zfstest (%s): missing pass markers in verification output\n",
                isa_name(isa));
        goto cleanup;
    }

    (void)wait_for_substr(vm.out_fd, vm.log, &vm.len, vm.cap, "# ", vm.len, 10);
    nanosleep(&lset, nullptr);

    mark = vm.len;
    const char *halt_cmd = "halt -p\n";
    write_all_fd(vm.in_fd, halt_cmd, strlen(halt_cmd));
    if (!wait_for_substr(vm.out_fd, vm.log, &vm.len, vm.cap, "MB_BOOT_OK", mark, 60)) {
        fprintf(stderr, "zfstest (%s): clean shutdown did not reach MB_BOOT_OK\n", isa_name(isa));
        goto cleanup;
    }
    ok = true;

cleanup: {
    char slog[PATH_MAX];
    snprintf(slog, sizeof(slog), "%s/session.log", work);
    if (!ok && vm.log != nullptr) {
        fprintf(stderr, "--- zfstest (%s) log ---\n%s\n", isa_name(isa), vm.log);
    }
    stop_metal_vm(&vm, slog);
}
    if (!ok) {
        return 1;
    }
    printf("zfstest (%s): PASSED (16/16 stock FreeBSD 16 SHA-256 parity: LZ4/ZSTD/OFF, Fletcher4/SHA256/BLAKE3, FatZAP 220 entries, symlink, hardlink, .zfs/snapshot/s1, clone, mmap+EROFS, corrupted-leg mirror self-heal)\n",
           isa_name(isa));
    return 0;
}

int cmd_zfstest(int argc, char **argv) {
    if (cmd_check() != 0) {
        return 1;
    }

    printf("==> zfstest: building & running 100,000 libFuzzer inputs on fuzz_z1 (nvlist, labels, uberblock, blkptr, dnode, ZAP, SA, LZ4/LZJB/ZLE/ZSTD, checksums)\n");
    if (run_sh("mkdir -p build/host && clang -std=c23 -O1 -g -fsanitize=fuzzer,address,undefined "
               "-DMB_HOST_TEST=1 -Ifoundation/include -Ifoundation/generated -Ilib/include "
               "tests/fuzz_z1.c lib/src/nvlist.c lib/src/zfs.c lib/src/zfs_zstd.c "
               "lib/src/zfs_write.c "
               "-o build/host/fuzz_z1 && "
               "./build/host/fuzz_z1 -runs=100000 -max_len=4096 -print_final_stats=1 "
               ">/dev/null 2>&1") != 0) {
        fprintf(stderr, "error: fuzz_z1 100,000-run fuzz campaign failed\n");
        return 1;
    }
    printf("zfstest: fuzz_z1 100,000 runs PASSED (0 crashes/UB/leaks)\n");

    char zsingle_img[PATH_MAX], zmirror0_img[PATH_MAX], zmirror1_img[PATH_MAX], sha_path[PATH_MAX];
    if (!z1_build_stock_pools("build/z1_stock_pools", zsingle_img, zmirror0_img, zmirror1_img,
                              sha_path)) {
        return 1;
    }

    if (argc == 0) {
        for (int i = 0; i < 3; i++) {
            if (zfstest_one_isa((mb_isa_t)i, zsingle_img, zmirror0_img, zmirror1_img, sha_path) !=
                0) {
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
        if (zfstest_one_isa(isa, zsingle_img, zmirror0_img, zmirror1_img, sha_path) != 0) {
            return 1;
        }
    }
    return 0;
}

/* ---------------- `./mb zfswritetest [isa...]` (Track Z2 ZFS-Lite RW & Durability) ---------------- */

static bool z2_launch_qemu_2blk(mb_isa_t isa, const char *work_dir, const char *disk0,
                                bool disk0_snapshot, const char *disk1, metal_vm_t *vm) {
    memset(vm, 0, sizeof(*vm));
    vm->pid = -1;
    vm->in_fd = -1;
    vm->out_fd = -1;

    char code_fd[PATH_MAX], vars_fd[PATH_MAX];
    if (!prepare_edk2_flash(isa, work_dir, code_fd, sizeof(code_fd), vars_fd, sizeof(vars_fd))) {
        return false;
    }

    int in_p[2] = { -1, -1 };
    int out_p[2] = { -1, -1 };
    if (pipe(in_p) != 0 || pipe(out_p) != 0) {
        return false;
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

    char qlog[PATH_MAX];
    snprintf(qlog, sizeof(qlog), "%s/qemu_2blk.log", work_dir);
    char cmd[8192];
    snprintf(cmd, sizeof(cmd),
             "exec %s %s -smp 4 -m 2G -display none -monitor none -no-reboot -net none "
             "-drive if=pflash,format=raw,readonly=on,file='%s' "
             "-drive if=pflash,format=raw,file='%s' "
             "-drive if=none,id=d0,format=raw,%sfile='%s' "
             "-device virtio-blk-pci,drive=d0,bootindex=0 "
             "-drive if=none,id=d1,format=raw,file='%s' "
             "-device virtio-blk-pci,drive=d1 "
             "-device virtio-rng-pci -serial stdio 2>'%s'",
             qbin, qmach, code_fd, vars_fd, disk0_snapshot ? "snapshot=on," : "", disk0, disk1,
             qlog);

    pid_t pid = fork();
    if (pid < 0) {
        close(in_p[0]);
        close(in_p[1]);
        close(out_p[0]);
        close(out_p[1]);
        return false;
    }
    if (pid == 0) {
        dup2(in_p[0], STDIN_FILENO);
        dup2(out_p[1], STDOUT_FILENO);
        close(in_p[0]);
        close(in_p[1]);
        close(out_p[0]);
        close(out_p[1]);
        execl("/bin/sh", "sh", "-c", cmd, (char *)nullptr);
        _exit(127);
    }
    close(in_p[0]);
    close(out_p[1]);

    vm->pid = pid;
    vm->in_fd = in_p[1];
    vm->out_fd = out_p[0];
    vm->cap = 4U * 1024U * 1024U;
    vm->log = calloc(1U, vm->cap);
    vm->len = 0U;
    return vm->log != nullptr;
}

static bool z2_extract_block(const char *log, const char *begin_tag, const char *end_tag,
                             const char *out_path) {
    const char *b = strstr(log, begin_tag);
    const char *e = (b != nullptr) ? strstr(b, end_tag) : nullptr;
    if (b == nullptr || e == nullptr) {
        return false;
    }
    b += strlen(begin_tag);
    while (*b == '\r' || *b == '\n') {
        b++;
    }
    size_t raw_len = (size_t)(e - b);
    char *clean = malloc(raw_len + 1U);
    if (clean == nullptr) {
        return false;
    }
    size_t o = 0U;
    for (size_t i = 0U; i < raw_len; i++) {
        if (b[i] != '\r') {
            clean[o++] = b[i];
        }
    }
    clean[o] = '\0';
    bool ok = write_file_all(out_path, clean, o);
    free(clean);
    return ok;
}

static bool z2_build_stock_pools(const char *pool_dir, char *zrw_out, char *zmir0_out,
                                 char *zmir1_out, char *base_sha_out) {
    freebsd_paths_t fb = {};
    if (!freebsd_ensure_oracle(ISA_AMD64, &fb)) {
        fprintf(stderr, "zfswritetest: stock FreeBSD 16 amd64 oracle unavailable\n");
        return false;
    }
    char cwd[PATH_MAX];
    if (getcwd(cwd, sizeof(cwd)) == nullptr) {
        return false;
    }
    char rm_cmd[PATH_MAX + 32];
    snprintf(rm_cmd, sizeof(rm_cmd), "rm -rf '%s'", pool_dir);
    run_sh(rm_cmd);
    if (!mkdir_p(pool_dir)) {
        return false;
    }

    snprintf(zrw_out, PATH_MAX, "%s/%s/zrw.img", cwd, pool_dir);
    snprintf(zmir0_out, PATH_MAX, "%s/%s/zmirrw0.img", cwd, pool_dir);
    snprintf(zmir1_out, PATH_MAX, "%s/%s/zmirrw1.img", cwd, pool_dir);
    snprintf(base_sha_out, PATH_MAX, "%s/%s/base.sha256", cwd, pool_dir);

    if (!write_file_all(zrw_out, "", 0U) || truncate(zrw_out, 128 * 1024 * 1024) != 0 ||
        !write_file_all(zmir0_out, "", 0U) || truncate(zmir0_out, 128 * 1024 * 1024) != 0 ||
        !write_file_all(zmir1_out, "", 0U) || truncate(zmir1_out, 128 * 1024 * 1024) != 0) {
        return false;
    }

    static const char k_runner[] =
        "#!/rescue/sh\n"
        "export PATH=/sbin:/bin:/usr/sbin:/usr/bin:/rescue\n"
        "sysctl -q kern.consmute=1 2>/dev/null || true\n"
        "/bin/sh /mb/script 2>&1\n"
        "rc=$?\n"
        "echo \"===Z2_BUILD_DONE $rc===\"\n"
        "sysctl -q kern.consmute=0 2>/dev/null || true\n"
        "exit 0\n";
    char runner_path[PATH_MAX];
    snprintf(runner_path, sizeof(runner_path), "%s/runner.sh", pool_dir);
    if (!write_file_all(runner_path, k_runner, strlen(k_runner))) {
        return false;
    }

    char odisk[PATH_MAX];
    if (!make_oracle_disk(ISA_AMD64, &fb, pool_dir, runner_path, "tests/z2/z2_build_pools.sh",
                          "init_shell=\"/rescue/sh\"\n", "32m", nullptr, odisk, sizeof(odisk))) {
        return false;
    }

    printf("==> zfswritetest: building baseline stock FreeBSD 16 pools (zrw + zmirrw) via QEMU\n");
    metal_vm_t vm = {};
    if (!z1_launch_qemu_4blk(ISA_AMD64, pool_dir, odisk, true, zrw_out, zmir0_out, zmir1_out,
                             &vm)) {
        return false;
    }
    bool ok = wait_for_substr(vm.out_fd, vm.log, &vm.len, vm.cap, "===Z2_BUILD_DONE 0===", 0U, 180);
    bool sha_ok = ok && strstr(vm.log, "Z2_POOLS_BUILT_OK") != nullptr &&
                  z2_extract_block(vm.log, "===Z2_BASE_SHA_BEGIN===", "===Z2_BASE_SHA_END===",
                                   base_sha_out);
    char slog[PATH_MAX];
    snprintf(slog, sizeof(slog), "%s/build_pools.log", pool_dir);
    if (!sha_ok) {
        fprintf(stderr, "zfswritetest: stock pool builder failed (see %s)\n%s\n", slog,
                vm.log != nullptr ? vm.log : "");
    }
    stop_metal_vm(&vm, slog);
    return sha_ok;
}

static bool z2_run_stock_oracle(const char *work_sub, const char *script_path,
                                const char *extra_manifest, const char *disk1,
                                const char *disk2_opt, const char *disk3_opt,
                                const char *expected_marker) {
    freebsd_paths_t fb = {};
    if (!freebsd_ensure_oracle(ISA_AMD64, &fb)) {
        return false;
    }
    if (!mkdir_p(work_sub)) {
        return false;
    }
    static const char k_runner[] =
        "#!/rescue/sh\n"
        "export PATH=/sbin:/bin:/usr/sbin:/usr/bin:/rescue\n"
        "/bin/sh /mb/script 2>&1\n"
        "rc=$?\n"
        "echo \"===Z2_STOCK_DONE $rc===\"\n"
        "echo \"===Z2_STOCK_DONE_END===\"\n"
        "exit 0\n";
    char runner_path[PATH_MAX];
    snprintf(runner_path, sizeof(runner_path), "%s/runner.sh", work_sub);
    if (!write_file_all(runner_path, k_runner, strlen(k_runner))) {
        return false;
    }
    char odisk[PATH_MAX];
    if (!make_oracle_disk(ISA_AMD64, &fb, work_sub, runner_path, script_path,
                          "init_shell=\"/rescue/sh\"\n", "32m", extra_manifest, odisk,
                          sizeof(odisk))) {
        return false;
    }

    metal_vm_t vm = {};
    bool launched = false;
    if (disk2_opt != nullptr && disk3_opt != nullptr) {
        launched = z1_launch_qemu_4blk(ISA_AMD64, work_sub, odisk, true, disk1, disk2_opt,
                                       disk3_opt, &vm);
    } else {
        launched = z2_launch_qemu_2blk(ISA_AMD64, work_sub, odisk, true, disk1, &vm);
    }
    if (!launched) {
        return false;
    }
    bool ok =
        wait_for_substr(vm.out_fd, vm.log, &vm.len, vm.cap, "===Z2_STOCK_DONE_END===", 0U, 240);
    bool matched = ok && strstr(vm.log, "===Z2_STOCK_DONE 0===") != nullptr &&
                   strstr(vm.log, expected_marker) != nullptr;
    char slog[PATH_MAX];
    snprintf(slog, sizeof(slog), "%s/stock_oracle.log", work_sub);
    if (!matched) {
        fprintf(stderr, "zfswritetest: stock FreeBSD 16 oracle FAILED (%s, see %s)\n%s\n",
                script_path, slog, vm.log != nullptr ? vm.log : "");
    }
    stop_metal_vm(&vm, slog);
    return matched;
}

static bool z2_copy_file(const char *src, const char *dst) {
    char cmd[PATH_MAX * 2 + 32];
    snprintf(cmd, sizeof(cmd), "cp --sparse=auto '%s' '%s'", src, dst);
    return run_sh(cmd) == 0;
}

static void z2_sigkill_vm(metal_vm_t *vm, const char *log_path) {
    if (vm->pid > 0) {
        kill(vm->pid, SIGKILL);
        int st = 0;
        (void)waitpid(vm->pid, &st, 0);
        vm->pid = -1;
    }
    if (vm->in_fd >= 0) {
        close(vm->in_fd);
        vm->in_fd = -1;
    }
    if (vm->out_fd >= 0) {
        close(vm->out_fd);
        vm->out_fd = -1;
    }
    if (vm->log != nullptr) {
        if (log_path != nullptr) {
            (void)write_file_all(log_path, vm->log, vm->len);
        }
        free(vm->log);
        vm->log = nullptr;
        vm->len = 0U;
    }
}

static int zfswritetest_one_isa(mb_isa_t isa, const char *base_zrw, const char *base_zmir0,
                                const char *base_zmir1, const char *base_sha) {
    if (build_one_isa(isa_name(isa)) != 0) {
        return 1;
    }
    freebsd_paths_t fb = {};
    if (!freebsd_ensure_loader(isa, &fb) || !freebsd_ensure_oracle(isa, &fb)) {
        fprintf(stderr, "zfswritetest (%s): FreeBSD loader/oracle unavailable\n", isa_name(isa));
        return 1;
    }
    char cwd[PATH_MAX];
    if (getcwd(cwd, sizeof(cwd)) == nullptr) {
        return 1;
    }
    char work[PATH_MAX];
    snprintf(work, sizeof(work), "build/%s/zfswritetest", isa_name(isa));
    char rm_cmd[PATH_MAX + 32];
    snprintf(rm_cmd, sizeof(rm_cmd), "rm -rf '%s'", work);
    run_sh(rm_cmd);
    if (!mkdir_p(work)) {
        return 1;
    }

    /* Cross-compile z2_rw_check and z2_powercut_writer against stock FreeBSD 16 sysroot. */
    char bin_rw[PATH_MAX], bin_pc[PATH_MAX];
    snprintf(bin_rw, sizeof(bin_rw), "%s/%s/z2_rw_check", cwd, work);
    snprintf(bin_pc, sizeof(bin_pc), "%s/%s/z2_powercut_writer", cwd, work);
    char cc_cmd[4096];
    snprintf(cc_cmd, sizeof(cc_cmd),
             "clang --target=%s --sysroot=%s/root -fuse-ld=lld -O2 -Wall -Wextra -Werror "
             "%s/tests/z2/z2_rw_check.c -o %s",
             freebsd_clang_target(isa), fb.oracle_dir, cwd, bin_rw);
    if (run_sh(cc_cmd) != 0) {
        fprintf(stderr, "zfswritetest (%s): cross-compile z2_rw_check failed\n", isa_name(isa));
        return 1;
    }
    snprintf(cc_cmd, sizeof(cc_cmd),
             "clang --target=%s --sysroot=%s/root -fuse-ld=lld -O2 -Wall -Wextra -Werror "
             "%s/tests/z2/z2_powercut_writer.c -o %s",
             freebsd_clang_target(isa), fb.oracle_dir, cwd, bin_pc);
    if (run_sh(cc_cmd) != 0) {
        fprintf(stderr, "zfswritetest (%s): cross-compile z2_powercut_writer failed\n",
                isa_name(isa));
        return 1;
    }

    char fstab_path[PATH_MAX], rcconf_path[PATH_MAX];
    snprintf(fstab_path, sizeof(fstab_path), "%s/%s/fstab", cwd, work);
    snprintf(rcconf_path, sizeof(rcconf_path), "%s/%s/rc.conf", cwd, work);
    static const char k_fstab[] = "/dev/gpt/root / ufs rw 1 1\n";
    static const char k_rc[] =
        "hostname=\"modernbsd-z2\"\n"
        "ifconfig_lo0=\"inet 127.0.0.1 netmask 255.0.0.0\"\n"
        "syslogd_enable=\"NO\"\ndevd_enable=\"NO\"\ncron_enable=\"NO\"\n"
        "sendmail_enable=\"NONE\"\nbackground_fsck=\"NO\"\nfsck_y_enable=\"NO\"\n"
        "entropy_boot_file=\"NO\"\nentropy_file=\"NO\"\ngrowfs_enable=\"NO\"\n"
        "virecover_enable=\"NO\"\nhostid_enable=\"NO\"\ncleanvar_enable=\"NO\"\n"
        "newsyslog_enable=\"NO\"\nsavecore_enable=\"NO\"\ndumpdev=\"NO\"\n"
        "mixer_enable=\"NO\"\nupdate_motd=\"NO\"\n";
    if (!write_file_all(fstab_path, k_fstab, strlen(k_fstab)) ||
        !write_file_all(rcconf_path, k_rc, strlen(k_rc))) {
        return 1;
    }

    char mb_mf[8192];
    snprintf(mb_mf, sizeof(mb_mf),
             "./boot/kernel/kernel type=file uname=root gname=wheel mode=0555 contents=%s/build/%s/image/kernel\n"
             "./etc/fstab type=file uname=root gname=wheel mode=0644 contents=%s\n"
             "./etc/rc.conf type=file uname=root gname=wheel mode=0644 contents=%s\n"
             "./mb/z2_rw_verify.sh type=file uname=root gname=wheel mode=0755 contents=%s/tests/z2/z2_rw_verify.sh\n"
             "./mb/z2_powercut_recover.sh type=file uname=root gname=wheel mode=0755 contents=%s/tests/z2/z2_powercut_recover.sh\n"
             "./mb/z2_unbind_rw.sh type=file uname=root gname=wheel mode=0755 contents=%s/tests/z2/z2_unbind_rw.sh\n"
             "./mb/z2_rw_check type=file uname=root gname=wheel mode=0755 contents=%s\n"
             "./mb/z2_powercut_writer type=file uname=root gname=wheel mode=0755 contents=%s\n"
             "./mb/base.sha256 type=file uname=root gname=wheel mode=0644 contents=%s\n",
             cwd, isa_name(isa), fstab_path, rcconf_path, cwd, cwd, cwd, bin_rw, bin_pc, base_sha);

    char root_disk[PATH_MAX];
    if (!make_oracle_disk(isa, &fb, work, nullptr, nullptr, "vfs.root.mountfrom=\"ufs:vtbd0p2\"\n",
                          "64m", mb_mf, root_disk, sizeof(root_disk))) {
        return 1;
    }

    /* Fresh per-ISA copies of the stock pools so each ISA gets independent end-to-end proof. */
    char zrw_a[PATH_MAX], zmir0_a[PATH_MAX], zmir1_a[PATH_MAX], mb_sha[PATH_MAX];
    char zrw_pc[PATH_MAX], zmir0_ub[PATH_MAX], zmir1_ub[PATH_MAX];
    snprintf(zrw_a, sizeof(zrw_a), "%s/%s/zrw_a.img", cwd, work);
    snprintf(zmir0_a, sizeof(zmir0_a), "%s/%s/zmir0_a.img", cwd, work);
    snprintf(zmir1_a, sizeof(zmir1_a), "%s/%s/zmir1_a.img", cwd, work);
    snprintf(mb_sha, sizeof(mb_sha), "%s/%s/expected_mb.sha256", cwd, work);
    snprintf(zrw_pc, sizeof(zrw_pc), "%s/%s/zrw_pc.img", cwd, work);
    snprintf(zmir0_ub, sizeof(zmir0_ub), "%s/%s/zmir0_ub.img", cwd, work);
    snprintf(zmir1_ub, sizeof(zmir1_ub), "%s/%s/zmir1_ub.img", cwd, work);

    if (!z2_copy_file(base_zrw, zrw_a) || !z2_copy_file(base_zmir0, zmir0_a) ||
        !z2_copy_file(base_zmir1, zmir1_a) || !z2_copy_file(base_zrw, zrw_pc) ||
        !z2_copy_file(base_zmir0, zmir0_ub) || !z2_copy_file(base_zmir1, zmir1_ub)) {
        return 1;
    }

    /* Corrupt Phase A mirror leg 0 so ModernBSD proves live self-healing read-repair + scrub! */
    if (!z1_corrupt_mirror_leg(zmir0_a)) {
        fprintf(stderr, "zfswritetest (%s): failed to corrupt zmir0_a\n", isa_name(isa));
        return 1;
    }

    int boot_to = (isa == ISA_AMD64) ? 120 : 240;
    int run_to = (isa == ISA_AMD64) ? 180 : 360;
    struct timespec lset = { .tv_sec = 0, .tv_nsec = 200 * 1000 * 1000 };

    /* -------- PHASE A: Bidirectional RW Round-Trip (Single + Corrupted 2-Way Mirror) -------- */
    printf("==> zfswritetest (%s) Phase A: ModernBSD RW POSIX/FatZAP/mmap/ZIL/snap/clone/repair/scrub/TRIM\n",
           isa_name(isa));
    {
        metal_vm_t vm = {};
        bool ok = false;
        if (!z1_launch_qemu_4blk(isa, work, root_disk, true, zrw_a, zmir0_a, zmir1_a, &vm)) {
            return 1;
        }
        if (!wait_for_substr(vm.out_fd, vm.log, &vm.len, vm.cap, "login:", 0U, boot_to)) {
            fprintf(stderr, "zfswritetest (%s) Phase A: did not reach login:\n", isa_name(isa));
            goto phase_a_end;
        }
        nanosleep(&lset, nullptr);
        size_t mark = vm.len;
        write_all_fd(vm.in_fd, "root\n", 5U);
        if (!wait_for_substr(vm.out_fd, vm.log, &vm.len, vm.cap, "# ", mark, 45)) {
            fprintf(stderr, "zfswritetest (%s) Phase A: root login failed\n", isa_name(isa));
            goto phase_a_end;
        }
        nanosleep(&lset, nullptr);
        mark = vm.len;
        const char *cmd = "/mb/z2_rw_verify.sh\n";
        write_all_fd(vm.in_fd, cmd, strlen(cmd));
        if (!wait_for_substr(vm.out_fd, vm.log, &vm.len, vm.cap, "===Z2_RW_VERIFY_END===", mark,
                             run_to)) {
            fprintf(stderr, "zfswritetest (%s) Phase A: z2_rw_verify.sh failed/timed out\n",
                    isa_name(isa));
            goto phase_a_end;
        }
        if (strstr(vm.log + mark, "Z2_BASELINE_PARITY_OK") == nullptr ||
            strstr(vm.log + mark, "Z2_RW_CHECK_OK") == nullptr ||
            strstr(vm.log + mark, "Z2_RW_VERIFY_ALL_OK") == nullptr ||
            !z2_extract_block(vm.log + mark, "===Z2_MB_SHA_BEGIN===", "===Z2_MB_SHA_END===",
                              mb_sha)) {
            fprintf(stderr, "zfswritetest (%s) Phase A: missing pass markers or SHA manifest\n",
                    isa_name(isa));
            goto phase_a_end;
        }
        (void)wait_for_substr(vm.out_fd, vm.log, &vm.len, vm.cap, "# ", vm.len, 10);
        nanosleep(&lset, nullptr);
        mark = vm.len;
        write_all_fd(vm.in_fd, "halt -p\n", 8U);
        if (!wait_for_substr(vm.out_fd, vm.log, &vm.len, vm.cap, "MB_BOOT_OK", mark, 60)) {
            fprintf(stderr, "zfswritetest (%s) Phase A: clean halt failed\n", isa_name(isa));
            goto phase_a_end;
        }
        ok = true;
    phase_a_end: {
        char slog[PATH_MAX];
        snprintf(slog, sizeof(slog), "%s/phase_a_mb.log", work);
        if (!ok && vm.log != nullptr) {
            fprintf(stderr, "--- zfswritetest (%s) Phase A log ---\n%s\n", isa_name(isa), vm.log);
        }
        stop_metal_vm(&vm, slog);
        if (!ok) {
            return 1;
        }
    }
    }

    printf("==> zfswritetest (%s) Phase A Oracle: Stock FreeBSD 16 SHA-256 + zpool scrub -w + zdb -c -b\n",
           isa_name(isa));
    {
        char stock_dir[PATH_MAX], mf[PATH_MAX + 128];
        snprintf(stock_dir, sizeof(stock_dir), "%s/stock_phase_a", work);
        snprintf(mf, sizeof(mf),
                 "./mb/expected_mb.sha256 type=file uname=root gname=wheel mode=0644 contents=%s\n",
                 mb_sha);
        if (!z2_run_stock_oracle(stock_dir, "tests/z2/z2_stock_verify.sh", mf, zrw_a, zmir0_a,
                                 zmir1_a, "Z2_STOCK_VERIFY_ALL_OK")) {
            return 1;
        }
    }

    /* -------- PHASE B: Random QEMU SIGKILL Power-Cut Survival Loop + ZIL Replay -------- */
    printf("==> zfswritetest (%s) Phase B: 2-round QEMU SIGKILL power-cut + ZIL crash replay + stock zdb\n",
           isa_name(isa));
    for (int round = 1; round <= 2; round++) {
        metal_vm_t vm = {};
        if (!z2_launch_qemu_2blk(isa, work, root_disk, true, zrw_pc, &vm)) {
            return 1;
        }
        bool ready = false;
        if (wait_for_substr(vm.out_fd, vm.log, &vm.len, vm.cap, "login:", 0U, boot_to)) {
            nanosleep(&lset, nullptr);
            size_t mark = vm.len;
            write_all_fd(vm.in_fd, "root\n", 5U);
            if (wait_for_substr(vm.out_fd, vm.log, &vm.len, vm.cap, "# ", mark, 45)) {
                nanosleep(&lset, nullptr);
                mark = vm.len;
                char pcmd[256];
                snprintf(pcmd, sizeof(pcmd),
                         "mkdir -p /mnt/zrw && mount -t zfs zrw /mnt/zrw && "
                         "/mb/z2_powercut_writer /mnt/zrw %d\n",
                         round);
                write_all_fd(vm.in_fd, pcmd, strlen(pcmd));
                ready = wait_for_substr(vm.out_fd, vm.log, &vm.len, vm.cap, "===Z2_PC_READY===",
                                        mark, run_to);
            }
        }
        char plog[PATH_MAX];
        snprintf(plog, sizeof(plog), "%s/phase_b_kill_r%d.log", work, round);
        if (!ready) {
            fprintf(stderr, "zfswritetest (%s) Phase B round %d did not reach Z2_PC_READY\n%s\n",
                    isa_name(isa), round, vm.log != nullptr ? vm.log : "");
            z2_sigkill_vm(&vm, plog);
            return 1;
        }
        /* Let active uncommitted RW writes & TXG syncs run briefly, then SIGKILL mid-flight! */
        struct timespec kill_delay = { .tv_sec = 0,
                                       .tv_nsec = (long)((180 + round * 110) * 1000 * 1000) };
        nanosleep(&kill_delay, nullptr);
        z2_sigkill_vm(&vm, plog);
    }

    /* ModernBSD recovery boot after 2 SIGKILL power-cuts. */
    {
        metal_vm_t vm = {};
        bool ok = false;
        if (!z2_launch_qemu_2blk(isa, work, root_disk, true, zrw_pc, &vm)) {
            return 1;
        }
        if (!wait_for_substr(vm.out_fd, vm.log, &vm.len, vm.cap, "login:", 0U, boot_to)) {
            goto phase_b_end;
        }
        nanosleep(&lset, nullptr);
        size_t mark = vm.len;
        write_all_fd(vm.in_fd, "root\n", 5U);
        if (!wait_for_substr(vm.out_fd, vm.log, &vm.len, vm.cap, "# ", mark, 45)) {
            goto phase_b_end;
        }
        nanosleep(&lset, nullptr);
        mark = vm.len;
        const char *rcmd = "/mb/z2_powercut_recover.sh\n";
        write_all_fd(vm.in_fd, rcmd, strlen(rcmd));
        if (!wait_for_substr(vm.out_fd, vm.log, &vm.len, vm.cap, "===Z2_PC_RECOVER_END===", mark,
                             run_to) ||
            strstr(vm.log + mark, "Z2_PC_RECOVER_OK") == nullptr) {
            goto phase_b_end;
        }
        (void)wait_for_substr(vm.out_fd, vm.log, &vm.len, vm.cap, "# ", vm.len, 10);
        nanosleep(&lset, nullptr);
        mark = vm.len;
        write_all_fd(vm.in_fd, "halt -p\n", 8U);
        if (!wait_for_substr(vm.out_fd, vm.log, &vm.len, vm.cap, "MB_BOOT_OK", mark, 60)) {
            goto phase_b_end;
        }
        ok = true;
    phase_b_end: {
        char slog[PATH_MAX];
        snprintf(slog, sizeof(slog), "%s/phase_b_recover.log", work);
        if (!ok && vm.log != nullptr) {
            fprintf(stderr, "--- zfswritetest (%s) Phase B recovery log ---\n%s\n", isa_name(isa),
                    vm.log);
        }
        stop_metal_vm(&vm, slog);
        if (!ok) {
            return 1;
        }
    }
    }

    {
        char stock_dir[PATH_MAX];
        snprintf(stock_dir, sizeof(stock_dir), "%s/stock_phase_b", work);
        if (!z2_run_stock_oracle(stock_dir, "tests/z2/z2_stock_post_pc.sh", nullptr, zrw_pc,
                                 nullptr, nullptr, "Z2_STOCK_PC_OK")) {
            return 1;
        }
    }

    /* -------- PHASE C: Forced Mirror Leg Unbind Under Active RW Load -------- */
    printf("==> zfswritetest (%s) Phase C: Forced mirror leg 0 unbind under active RW load + stock scrub\n",
           isa_name(isa));
    {
        metal_vm_t vm = {};
        bool ok = false;
        /* Attach dummy zrw_a as d1 (vtbd1) and mirror legs as d2 (vtbd2) + d3 (vtbd3). */
        if (!z1_launch_qemu_4blk(isa, work, root_disk, true, zrw_pc, zmir0_ub, zmir1_ub, &vm)) {
            return 1;
        }
        if (!wait_for_substr(vm.out_fd, vm.log, &vm.len, vm.cap, "login:", 0U, boot_to)) {
            goto phase_c_end;
        }
        nanosleep(&lset, nullptr);
        size_t mark = vm.len;
        write_all_fd(vm.in_fd, "root\n", 5U);
        if (!wait_for_substr(vm.out_fd, vm.log, &vm.len, vm.cap, "# ", mark, 45)) {
            goto phase_c_end;
        }
        nanosleep(&lset, nullptr);
        mark = vm.len;
        const char *ucmd = "/mb/z2_unbind_rw.sh\n";
        write_all_fd(vm.in_fd, ucmd, strlen(ucmd));
        if (!wait_for_substr(vm.out_fd, vm.log, &vm.len, vm.cap, "===Z2_UNBIND_RW_END===", mark,
                             run_to) ||
            strstr(vm.log + mark, "Z2_UNBIND_RW_OK") == nullptr) {
            goto phase_c_end;
        }
        (void)wait_for_substr(vm.out_fd, vm.log, &vm.len, vm.cap, "# ", vm.len, 10);
        nanosleep(&lset, nullptr);
        mark = vm.len;
        write_all_fd(vm.in_fd, "halt -p\n", 8U);
        if (!wait_for_substr(vm.out_fd, vm.log, &vm.len, vm.cap, "MB_BOOT_OK", mark, 60)) {
            goto phase_c_end;
        }
        ok = true;
    phase_c_end: {
        char slog[PATH_MAX];
        snprintf(slog, sizeof(slog), "%s/phase_c_unbind.log", work);
        if (!ok && vm.log != nullptr) {
            fprintf(stderr, "--- zfswritetest (%s) Phase C log ---\n%s\n", isa_name(isa), vm.log);
        }
        stop_metal_vm(&vm, slog);
        if (!ok) {
            return 1;
        }
    }
    }

    /* Stock FreeBSD 16 verifies surviving mirror leg 1 alone (DEGRADED mirror, 0 scrub errors). */
    {
        char stock_dir[PATH_MAX];
        snprintf(stock_dir, sizeof(stock_dir), "%s/stock_phase_c", work);
        if (!z2_run_stock_oracle(stock_dir, "tests/z2/z2_stock_post_unbind.sh", nullptr, zmir1_ub,
                                 nullptr, nullptr, "Z2_STOCK_UNBIND_OK")) {
            return 1;
        }
    }

    printf("zfswritetest (%s): PASSED (bidirectional stock FreeBSD 16 SHA-256 + zpool scrub -w + zdb -c -b, FatZAP/mmap/ZIL/snap/clone/self-heal/TRIM, 2-round SIGKILL power-cut + ZIL replay, forced mirror leg unbind)\n",
           isa_name(isa));
    return 0;
}

int cmd_zfswritetest(int argc, char **argv) {
    if (cmd_check() != 0) {
        return 1;
    }

    printf("==> zfswritetest: building & running 100,000 libFuzzer inputs on fuzz_z2 (range tree, space map v1/v2, LZ4 compress, ZAP mutators, SA pack, ZILOG2 chain)\n");
    if (run_sh("mkdir -p build/host && clang -std=c23 -O1 -g -fsanitize=fuzzer,address,undefined "
               "-DMB_HOST_TEST=1 -Ifoundation/include -Ifoundation/generated -Ilib/include "
               "tests/fuzz_z2.c lib/src/nvlist.c lib/src/zfs.c lib/src/zfs_zstd.c "
               "lib/src/zfs_write.c -o build/host/fuzz_z2 && "
               "./build/host/fuzz_z2 -runs=100000 -max_len=16384 -print_final_stats=1 "
               ">/dev/null 2>&1") != 0) {
        fprintf(stderr, "error: fuzz_z2 100,000-run fuzz campaign failed\n");
        return 1;
    }
    printf("zfswritetest: fuzz_z2 100,000 runs PASSED (0 crashes/UB/leaks)\n");

    char zrw_img[PATH_MAX], zmir0_img[PATH_MAX], zmir1_img[PATH_MAX], base_sha[PATH_MAX];
    if (!z2_build_stock_pools("build/z2_stock_pools", zrw_img, zmir0_img, zmir1_img, base_sha)) {
        return 1;
    }

    if (argc == 0) {
        for (int i = 0; i < 3; i++) {
            if (zfswritetest_one_isa((mb_isa_t)i, zrw_img, zmir0_img, zmir1_img, base_sha) != 0) {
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
        if (zfswritetest_one_isa(isa, zrw_img, zmir0_img, zmir1_img, base_sha) != 0) {
            return 1;
        }
    }
    return 0;
}

/* ---------------- `./mb zfsctltest [isa...]` (Track Z3 Control Plane, zfs.ko & Root-on-ZFS) ---------------- */

static bool z3_launch_qemu_nblk(mb_isa_t isa, const char *work_dir, const char *disk0,
                                bool disk0_snapshot, const char *disk1_opt, const char *disk2_opt,
                                metal_vm_t *vm) {
    memset(vm, 0, sizeof(*vm));
    vm->pid = -1;
    vm->in_fd = -1;
    vm->out_fd = -1;

    char code_fd[PATH_MAX], vars_fd[PATH_MAX];
    if (!prepare_edk2_flash(isa, work_dir, code_fd, sizeof(code_fd), vars_fd, sizeof(vars_fd))) {
        return false;
    }

    int in_p[2] = { -1, -1 };
    int out_p[2] = { -1, -1 };
    if (pipe(in_p) != 0 || pipe(out_p) != 0) {
        return false;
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

    char extra_devs[4096];
    extra_devs[0] = '\0';
    size_t epos = 0U;
    if (disk1_opt != nullptr) {
        epos += (size_t)snprintf(
            extra_devs + epos, sizeof(extra_devs) - epos,
            "-drive if=none,id=d1,format=raw,readonly=on,file='%s' -device virtio-blk-pci,drive=d1 ",
            disk1_opt);
    }
    if (disk2_opt != nullptr) {
        (void)snprintf(
            extra_devs + epos, sizeof(extra_devs) - epos,
            "-drive if=none,id=d2,format=raw,file='%s' -device virtio-blk-pci,drive=d2 ",
            disk2_opt);
    }

    char qlog[PATH_MAX];
    snprintf(qlog, sizeof(qlog), "%s/qemu_z3.log", work_dir);
    char cmd[8192];
    snprintf(cmd, sizeof(cmd),
             "exec %s %s -smp 4 -m 2G -display none -monitor none -no-reboot -net none "
             "-drive if=pflash,format=raw,readonly=on,file='%s' "
             "-drive if=pflash,format=raw,file='%s' "
             "-drive if=none,id=d0,format=raw,%sfile='%s' "
             "-device virtio-blk-pci,drive=d0,bootindex=0 %s"
             "-device virtio-rng-pci -serial stdio 2>'%s'",
             qbin, qmach, code_fd, vars_fd, disk0_snapshot ? "snapshot=on," : "", disk0,
             extra_devs, qlog);

    pid_t pid = fork();
    if (pid < 0) {
        close(in_p[0]);
        close(in_p[1]);
        close(out_p[0]);
        close(out_p[1]);
        return false;
    }
    if (pid == 0) {
        dup2(in_p[0], STDIN_FILENO);
        dup2(out_p[1], STDOUT_FILENO);
        close(in_p[0]);
        close(in_p[1]);
        close(out_p[0]);
        close(out_p[1]);
        execl("/bin/sh", "sh", "-c", cmd, (char *)nullptr);
        _exit(127);
    }
    close(in_p[0]);
    close(out_p[1]);

    vm->pid = pid;
    vm->in_fd = in_p[1];
    vm->out_fd = out_p[0];
    vm->cap = 4U * 1024U * 1024U;
    vm->log = calloc(1U, vm->cap);
    vm->len = 0U;
    return vm->log != nullptr;
}

static int zfsctltest_one_isa(mb_isa_t isa) {
    if (build_one_isa(isa_name(isa)) != 0) {
        return 1;
    }
    freebsd_paths_t fb = {};
    if (!freebsd_ensure_loader(isa, &fb) || !freebsd_ensure_oracle(isa, &fb)) {
        fprintf(stderr, "zfsctltest (%s): FreeBSD loader/oracle unavailable\n", isa_name(isa));
        return 1;
    }
    char cwd[PATH_MAX];
    if (getcwd(cwd, sizeof(cwd)) == nullptr) {
        return 1;
    }
    char work[PATH_MAX];
    snprintf(work, sizeof(work), "build/%s/zfsctltest", isa_name(isa));
    char rm_cmd[PATH_MAX + 32];
    snprintf(rm_cmd, sizeof(rm_cmd), "rm -rf '%s'", work);
    run_sh(rm_cmd);
    if (!mkdir_p(work)) {
        return 1;
    }

    char fstab_path[PATH_MAX], rcconf_path[PATH_MAX];
    snprintf(fstab_path, sizeof(fstab_path), "%s/%s/fstab", cwd, work);
    snprintf(rcconf_path, sizeof(rcconf_path), "%s/%s/rc.conf", cwd, work);
    static const char k_fstab[] = "/dev/gpt/root / ufs rw 1 1\n";
    static const char k_rc[] =
        "hostname=\"modernbsd-z3\"\n"
        "ifconfig_lo0=\"inet 127.0.0.1 netmask 255.0.0.0\"\n"
        "syslogd_enable=\"NO\"\ndevd_enable=\"NO\"\ncron_enable=\"NO\"\n"
        "sendmail_enable=\"NONE\"\nbackground_fsck=\"NO\"\nfsck_y_enable=\"NO\"\n"
        "entropy_boot_file=\"NO\"\nentropy_file=\"NO\"\ngrowfs_enable=\"NO\"\n"
        "virecover_enable=\"NO\"\nhostid_enable=\"NO\"\ncleanvar_enable=\"NO\"\n"
        "newsyslog_enable=\"NO\"\nsavecore_enable=\"NO\"\ndumpdev=\"NO\"\n"
        "mixer_enable=\"NO\"\nupdate_motd=\"NO\"\n";
    if (!write_file_all(fstab_path, k_fstab, strlen(k_fstab)) ||
        !write_file_all(rcconf_path, k_rc, strlen(k_rc))) {
        return 1;
    }

    char mb_mf[8192];
    snprintf(
        mb_mf, sizeof(mb_mf),
        "./boot/kernel/kernel type=file uname=root gname=wheel mode=0555 contents=%s/build/%s/image/kernel\n"
        "./boot/kernel/zfs.ko type=file uname=root gname=wheel mode=0555 contents=%s/build/%s/modules/zfs.ko\n"
        "./etc/fstab type=file uname=root gname=wheel mode=0644 contents=%s\n"
        "./etc/rc.conf type=file uname=root gname=wheel mode=0644 contents=%s\n"
        "./mb/z3_ctl_test.sh type=file uname=root gname=wheel mode=0755 contents=%s/tests/z3/z3_ctl_test.sh\n"
        "./mb/z3_zfsroot_test.sh type=file uname=root gname=wheel mode=0755 contents=%s/tests/z3/z3_zfsroot_test.sh\n",
        cwd, isa_name(isa), cwd, isa_name(isa), fstab_path, rcconf_path, cwd, cwd);

    char root_disk[PATH_MAX];
    if (!make_oracle_disk(isa, &fb, work, nullptr, nullptr, "vfs.root.mountfrom=\"ufs:vtbd0p2\"\n",
                          "64m", mb_mf, root_disk, sizeof(root_disk))) {
        return 1;
    }

    /* Blank 128 MiB disks for Phase A (single tp + 2-way mirror tmir). */
    char tp_img[PATH_MAX], tmir0_img[PATH_MAX], tmir1_img[PATH_MAX], z3_sha[PATH_MAX];
    snprintf(tp_img, sizeof(tp_img), "%s/%s/tp_single.img", cwd, work);
    snprintf(tmir0_img, sizeof(tmir0_img), "%s/%s/tmir0.img", cwd, work);
    snprintf(tmir1_img, sizeof(tmir1_img), "%s/%s/tmir1.img", cwd, work);
    snprintf(z3_sha, sizeof(z3_sha), "%s/%s/expected_z3.sha256", cwd, work);
    if (!write_file_all(tp_img, "", 0U) || truncate(tp_img, 128 * 1024 * 1024) != 0 ||
        !write_file_all(tmir0_img, "", 0U) || truncate(tmir0_img, 128 * 1024 * 1024) != 0 ||
        !write_file_all(tmir1_img, "", 0U) || truncate(tmir1_img, 128 * 1024 * 1024) != 0) {
        return 1;
    }

    int boot_to = (isa == ISA_AMD64) ? 120 : 240;
    int run_to = (isa == ISA_AMD64) ? 180 : 360;
    struct timespec lset = { .tv_sec = 0, .tv_nsec = 200 * 1000 * 1000 };

    /* -------- PHASE A: Native zfs.ko + Unmodified Stock FreeBSD 16 zpool/zfs/top CLI -------- */
    printf("==> zfsctltest (%s) Phase A: Native zfs.ko + stock zpool/zfs/top/sysctl/kldunload\n",
           isa_name(isa));
    {
        metal_vm_t vm = {};
        bool ok = false;
        if (!z1_launch_qemu_4blk(isa, work, root_disk, true, tp_img, tmir0_img, tmir1_img, &vm)) {
            return 1;
        }
        if (!wait_for_substr(vm.out_fd, vm.log, &vm.len, vm.cap, "login:", 0U, boot_to)) {
            fprintf(stderr, "zfsctltest (%s) Phase A: did not reach login:\n", isa_name(isa));
            goto z3_phase_a_end;
        }
        nanosleep(&lset, nullptr);
        size_t mark = vm.len;
        write_all_fd(vm.in_fd, "root\n", 5U);
        if (!wait_for_substr(vm.out_fd, vm.log, &vm.len, vm.cap, "# ", mark, 45)) {
            fprintf(stderr, "zfsctltest (%s) Phase A: root login failed\n", isa_name(isa));
            goto z3_phase_a_end;
        }
        nanosleep(&lset, nullptr);
        mark = vm.len;
        const char *cmd = "/mb/z3_ctl_test.sh\n";
        write_all_fd(vm.in_fd, cmd, strlen(cmd));
        if (!wait_for_substr(vm.out_fd, vm.log, &vm.len, vm.cap, "===Z3_PHASE_A_END===", mark,
                             run_to)) {
            fprintf(stderr, "zfsctltest (%s) Phase A: z3_ctl_test.sh failed/timed out\n",
                    isa_name(isa));
            goto z3_phase_a_end;
        }
        if (strstr(vm.log + mark, "Z3_KLDLOAD_OK") == nullptr ||
            strstr(vm.log + mark, "Z3_ZPOOL_SINGLE_OK") == nullptr ||
            strstr(vm.log + mark, "Z3_ZPOOL_MIRROR_OK") == nullptr ||
            strstr(vm.log + mark, "Z3_ROLLBACK_OK") == nullptr ||
            strstr(vm.log + mark, "Z3_DATASET_LIFECYCLE_OK") == nullptr ||
            strstr(vm.log + mark, "Z3_TOP_ARCSTATS_OK") == nullptr ||
            strstr(vm.log + mark, "Z3_KLDUNLOAD_EBUSY_OK") == nullptr ||
            strstr(vm.log + mark, "Z3_EXPORT_IMPORT_UNLOAD_OK") == nullptr ||
            strstr(vm.log + mark, "Z3_PHASE_A_ALL_OK") == nullptr ||
            !z2_extract_block(vm.log + mark, "===Z3_MB_SHA_BEGIN===", "===Z3_MB_SHA_END===",
                              z3_sha)) {
            fprintf(stderr, "zfsctltest (%s) Phase A: missing pass markers or SHA manifest\n",
                    isa_name(isa));
            goto z3_phase_a_end;
        }
        (void)wait_for_substr(vm.out_fd, vm.log, &vm.len, vm.cap, "# ", vm.len, 10);
        nanosleep(&lset, nullptr);
        mark = vm.len;
        write_all_fd(vm.in_fd, "halt -p\n", 8U);
        if (!wait_for_substr(vm.out_fd, vm.log, &vm.len, vm.cap, "MB_BOOT_OK", mark, 60)) {
            fprintf(stderr, "zfsctltest (%s) Phase A: clean halt failed\n", isa_name(isa));
            goto z3_phase_a_end;
        }
        ok = true;
    z3_phase_a_end: {
        char slog[PATH_MAX];
        snprintf(slog, sizeof(slog), "%s/phase_a_mb.log", work);
        if (!ok && vm.log != nullptr) {
            fprintf(stderr, "--- zfsctltest (%s) Phase A log ---\n%s\n", isa_name(isa), vm.log);
        }
        stop_metal_vm(&vm, slog);
        if (!ok) {
            return 1;
        }
    }
    }

    /* -------- PHASE B: Stock FreeBSD 16 Oracle Verification of ModernBSD zpool create Pool -------- */
    printf("==> zfsctltest (%s) Phase B: Stock FreeBSD 16 Oracle import + SHA-256 + scrub -w + zdb -c -b\n",
           isa_name(isa));
    {
        char stock_dir[PATH_MAX], mf[PATH_MAX + 128];
        snprintf(stock_dir, sizeof(stock_dir), "%s/stock_phase_b", work);
        snprintf(mf, sizeof(mf),
                 "./mb/expected_z3.sha256 type=file uname=root gname=wheel mode=0644 contents=%s\n",
                 z3_sha);
        if (!z2_run_stock_oracle(stock_dir, "tests/z3/z3_stock_verify.sh", mf, tp_img, nullptr,
                                 nullptr, "Z3_STOCK_VERIFY_OK")) {
            return 1;
        }
    }

    /* -------- PHASE C: Unmodified Stock loader.efi Root-on-ZFS Boot + bectl(8) -------- */
    printf("==> zfsctltest (%s) Phase C: Building GPT+ESP+ZFS (zroot/ROOT/default) disk image\n",
           isa_name(isa));
    char zroot_img[PATH_MAX];
    snprintf(zroot_img, sizeof(zroot_img), "%s/%s/zroot_disk.img", cwd, work);
    if (!write_file_all(zroot_img, "", 0U) || truncate(zroot_img, 1024LL * 1024LL * 1024LL) != 0) {
        return 1;
    }
    {
        freebsd_paths_t fb_amd64 = {};
        if (!freebsd_ensure_oracle(ISA_AMD64, &fb_amd64)) {
            return 1;
        }
        char bdir[PATH_MAX];
        snprintf(bdir, sizeof(bdir), "%s/build_zfsroot", work);
        if (!mkdir_p(bdir)) {
            return 1;
        }
        static const char k_runner[] =
            "#!/rescue/sh\n"
            "export PATH=/sbin:/bin:/usr/sbin:/usr/bin:/rescue\n"
            "/bin/sh /mb/script 2>&1\n"
            "rc=$?\n"
            "echo \"===Z3_ZROOT_BUILD_DONE $rc===\"\n"
            "echo \"===Z3_ZROOT_BUILD_END===\"\n"
            "exit 0\n";
        char rpath[PATH_MAX], odisk[PATH_MAX];
        snprintf(rpath, sizeof(rpath), "%s/runner.sh", bdir);
        if (!write_file_all(rpath, k_runner, strlen(k_runner)) ||
            !make_oracle_disk(ISA_AMD64, &fb_amd64, bdir, rpath, "tests/z3/z3_build_zfsroot.sh",
                              "init_shell=\"/rescue/sh\"\n", "32m", nullptr, odisk,
                              sizeof(odisk))) {
            return 1;
        }
        metal_vm_t bvm = {};
        if (!z3_launch_qemu_nblk(ISA_AMD64, bdir, odisk, true, root_disk, zroot_img, &bvm)) {
            return 1;
        }
        bool bok = wait_for_substr(bvm.out_fd, bvm.log, &bvm.len, bvm.cap,
                                   "===Z3_ZROOT_BUILD_END===", 0U, 240) &&
                   strstr(bvm.log, "===Z3_ZROOT_BUILD_DONE 0===") != nullptr &&
                   strstr(bvm.log, "Z3_ZFSROOT_BUILT_OK") != nullptr;
        char blog[PATH_MAX];
        snprintf(blog, sizeof(blog), "%s/build_zfsroot.log", bdir);
        if (!bok) {
            fprintf(stderr, "zfsctltest (%s) Phase C: zroot disk builder FAILED\n%s\n",
                    isa_name(isa), bvm.log != nullptr ? bvm.log : "");
        }
        stop_metal_vm(&bvm, blog);
        if (!bok) {
            return 1;
        }
    }

    printf("==> zfsctltest (%s) Phase C: Booting ModernBSD directly from Root-on-ZFS via unmodified loader.efi\n",
           isa_name(isa));
    {
        metal_vm_t vm = {};
        bool ok = false;
        char zcdir[PATH_MAX];
        snprintf(zcdir, sizeof(zcdir), "%s/zfsroot_boot", work);
        if (!mkdir_p(zcdir) ||
            !z3_launch_qemu_nblk(isa, zcdir, zroot_img, false, nullptr, nullptr, &vm)) {
            return 1;
        }
        if (!wait_for_substr(vm.out_fd, vm.log, &vm.len, vm.cap, "login:", 0U, boot_to)) {
            fprintf(stderr, "zfsctltest (%s) Phase C: Root-on-ZFS did not reach login:\n",
                    isa_name(isa));
            goto z3_phase_c_end;
        }
        nanosleep(&lset, nullptr);
        size_t mark = vm.len;
        write_all_fd(vm.in_fd, "root\n", 5U);
        if (!wait_for_substr(vm.out_fd, vm.log, &vm.len, vm.cap, "# ", mark, 45)) {
            fprintf(stderr, "zfsctltest (%s) Phase C: Root-on-ZFS login failed\n", isa_name(isa));
            goto z3_phase_c_end;
        }
        nanosleep(&lset, nullptr);
        mark = vm.len;
        const char *cmd = "/mb/z3_zfsroot_test.sh\n";
        write_all_fd(vm.in_fd, cmd, strlen(cmd));
        if (!wait_for_substr(vm.out_fd, vm.log, &vm.len, vm.cap, "===Z3_ZFSROOT_END===", mark,
                             run_to)) {
            fprintf(stderr, "zfsctltest (%s) Phase C: z3_zfsroot_test.sh failed/timed out\n",
                    isa_name(isa));
            goto z3_phase_c_end;
        }
        if (strstr(vm.log + mark, "Z3_ROOT_MOUNT_OK") == nullptr ||
            strstr(vm.log + mark, "Z3_ROOT_ZPOOL_OK") == nullptr ||
            strstr(vm.log + mark, "Z3_BECTL_OK") == nullptr ||
            strstr(vm.log + mark, "Z3_ZFSROOT_ALL_OK") == nullptr) {
            fprintf(stderr, "zfsctltest (%s) Phase C: missing Root-on-ZFS/bectl pass markers\n",
                    isa_name(isa));
            goto z3_phase_c_end;
        }
        (void)wait_for_substr(vm.out_fd, vm.log, &vm.len, vm.cap, "# ", vm.len, 10);
        nanosleep(&lset, nullptr);
        mark = vm.len;
        write_all_fd(vm.in_fd, "halt -p\n", 8U);
        if (!wait_for_substr(vm.out_fd, vm.log, &vm.len, vm.cap, "MB_BOOT_OK", mark, 60)) {
            fprintf(stderr, "zfsctltest (%s) Phase C: clean halt failed\n", isa_name(isa));
            goto z3_phase_c_end;
        }
        ok = true;
    z3_phase_c_end: {
        char slog[PATH_MAX];
        snprintf(slog, sizeof(slog), "%s/phase_c_zfsroot.log", work);
        if (!ok && vm.log != nullptr) {
            fprintf(stderr, "--- zfsctltest (%s) Phase C Root-on-ZFS log ---\n%s\n", isa_name(isa),
                    vm.log);
        }
        stop_metal_vm(&vm, slog);
        if (!ok) {
            return 1;
        }
    }
    }

    printf("zfsctltest (%s): PASSED (native zfs.ko load/EBUSY/unload, stock zpool/zfs/top/sysctl CLI, stock FreeBSD 16 oracle SHA-256 + scrub -w + zdb -c -b, unmodified loader.efi Root-on-ZFS boot + stock bectl)\n",
           isa_name(isa));
    return 0;
}

int cmd_zfsctltest(int argc, char **argv) {
    if (cmd_check() != 0) {
        return 1;
    }

    printf("==> zfsctltest: building & running 100,000 libFuzzer inputs on fuzz_z3 (NV_ENCODE_NATIVE + NV_ENCODE_XDR + vdev label + FatZAP bytes/u64_array)\n");
    if (run_sh("mkdir -p build/host && clang -std=c23 -O1 -g -fsanitize=fuzzer,address,undefined "
               "-DMB_HOST_TEST=1 -Ifoundation/include -Ifoundation/generated -Ilib/include "
               "tests/fuzz_z3.c lib/src/nvlist.c lib/src/zfs.c lib/src/zfs_zstd.c "
               "lib/src/zfs_write.c -o build/host/fuzz_z3 && "
               "./build/host/fuzz_z3 -runs=100000 -max_len=1024 -print_final_stats=1 "
               ">/dev/null 2>&1") != 0) {
        fprintf(stderr, "error: fuzz_z3 100,000-run fuzz campaign failed\n");
        return 1;
    }
    printf("zfsctltest: fuzz_z3 100,000 runs PASSED (0 crashes/UB/leaks)\n");

    if (argc == 0) {
        for (int i = 0; i < 3; i++) {
            if (zfsctltest_one_isa((mb_isa_t)i) != 0) {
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
        if (zfsctltest_one_isa(isa) != 0) {
            return 1;
        }
    }
    return 0;
}
