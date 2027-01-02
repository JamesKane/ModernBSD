/* SPDX-License-Identifier: BSD-2-Clause */
/* Copyright (c) 2026, James R Kane */
/*
 * ModernBSD front-door CLI (`./mb`), written in standard hosted C23.
 */

#include "mb.h"

#include <stdio.h>
#include <string.h>

int build_one_isa(const char *isa) {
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
        mb_isa_t isa;
        if (!parse_isa(argv[i], &isa)) {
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
    char *abi_chk[] = { "--check" };
    if (cmd_abi(1, abi_chk) != 0) {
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
           "  ./mb check                       Verify SPDX, layer includes, .S rules, raw-boundary.tsv\n"
           "  ./mb probe                       Run C23 positive & negative compiler probes (3 ISAs)\n"
           "  ./mb build [isa...]              Check sources and build kernel (amd64, arm64, riscv64)\n"
           "  ./mb boot [isa...]               Build and boot ModernBSD in QEMU via stock loader.efi\n"
           "  ./mb oracle [script] [isa...]    Run script on stock FreeBSD GENERIC oracle in QEMU\n"
           "  ./mb compare [script] [isa...]   Compare script output against stock FreeBSD oracle\n"
           "  ./mb interactive [isa...]        Run interactive typed session over QEMU serial\n"
           "  ./mb disktest [isa...]           Run M3 UFS2/msdosfs/fsck_ffs/power-cut/unbind/fuzz suite\n"
           "  ./mb multiuser [isa...]          Boot stock FreeBSD to login:, inspect, run tests & fsck\n"
           "  ./mb nettest [isa...]            Run M5 dhclient/pkg mirror, dual-VM loss/reorder TCP & net tests\n"
           "  ./mb metaltest [isa...]          Run M6 NVMe/e1000e/xHCI/SDHCI/IOMMU/AML/unbind suite\n"
           "  ./mb powertest [isa...]          Run M7 islands, thermal budget, rollback, powerd & fuzz_m7\n"
           "  ./mb heterotest [isa...]         Run M8 VPU->GPU->Display zero-copy, thermal QoS, unbind & fuzz_m8\n"
           "  ./mb avtest [isa...]             Run Track H /dev/input, USB HID, /dev/dsp+mixer (virtio/HDA/USB) & fuzz_h\n"
           "  ./mb modtest [isa...]            Run Track K native C23 .ko ELF64 linker, loader.efi preload, driver+FS load/unload & fuzz_k\n"
           "  ./mb panthtest [isa...]          Run Track G4 Mali-G720 CSF panthor UAPI, pt_job, fault/idle/hang/limit/share, panthor.ko & fuzz_g4\n"
           "  ./mb radtest [isa...]            Run Track G5 AMD Radeon RDNA2 + SI amdgpu 3.64 UAPI, amdsync, amdhang, plimit, amdgpu.ko & fuzz_g5\n"
           "  ./mb adrentest [isa...]          Run Track G6 Qualcomm Adreno 690 msm 1.13 UAPI, MDSS v8.1 KMS/DP TU, GMU IFPC, msm.ko & fuzz_g6\n"
           "  ./mb novatest [isa...]           Run Track G7 NVIDIA Ada AD104 + Blackwell GB203 nova-drm 0.0.0 UAPI, GIN/PRAMIN/MMU, nova.ko & fuzz_g7\n"
           "  ./mb i915test [isa...]           Run Track G8 Intel Gen 9.5 i915 1.6 UAPI, BCS checker, PPGTT, KMS/CRC, hang/ban, i915kms.ko & fuzz_g8\n"
           "  ./mb jailtest [isa...]           Run Track C1 hierarchical jails, per-jail VNET, epair, stock jail/jls/jexec/ifconfig/ping & fuzz_c1\n"
           "  ./mb sectest [isa...]            Run Track C2 BSM audit (praudit/auditreduce), MAC (biba/ugidfw/seeotheruids/portacl), rctl/racct & fuzz_c2\n"
           "  ./mb pftest [isa...]             Run Track C3 pf (pfctl), bridge, vlan, tun/tap, lagg & fuzz_c3\n"
           "  ./mb rvmetaltest [isa...]        Run M9 RISC-V metal, non-IOMMU bounce/cache/quarantine, asymmetric harts & fuzz_m9\n"
           "  ./mb m10test [isa...]            Run M10 remaining boards (OptiPlex AHCI, Z690 USB, Dragon Q8B, VisionFive 2, MacPro6,1) & fuzz_m10\n"
           "  ./mb devtest [isa...]            Run M11 B650E self-hosted development day suite (separate test disk, native mb-check/models) & fuzz_m11\n"
           "  ./mb zfstest [isa...]            Run Track Z1 ZFS-Lite RO stock FreeBSD 16 parity (LZ4/ZSTD/SHA256/BLAKE3/FatZAP/.zfs/mirror) & fuzz_z1\n"
           "  ./mb zfswritetest [isa...]       Run Track Z2 ZFS-Lite RW bidirectional stock FreeBSD 16 parity, zpool scrub/zdb, SIGKILL power-cut, mirror unbind & fuzz_z2\n"
           "  ./mb zfsctltest [isa...]         Run Track Z3 zfs.ko, stock zpool/zfs/bectl/top CLI, oracle zdb check, Root-on-ZFS boot & fuzz_z3\n"
           "  ./mb bench [--enforce] [isa...]  Run interleaved benchmarks vs stock FreeBSD (Charter D12)\n"
           "  ./mb metalimg [isa...]           Build flashable UEFI GPT images for bare metal\n"
           "  ./mb measure [--local] [isa...]  Trace stock FreeBSD contract with DTrace in QEMU\n"
           "  ./mb abi [--check]               Import verbatim FreeBSD ABI headers & generate C23 files\n"
           "  ./mb dump <file>                 Decode a ModernBSD structured crash dump (charter D8)\n"
           "  ./mb test                        Run checks, probes, and host ASan/UBSan tests\n"
           "  ./mb clean                       Remove build directory\n"
           "  ./mb help                        Show this help\n");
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
    if (strcmp(argv[1], "boot") == 0) {
        return cmd_boot(argc - 2, argv + 2);
    }
    if (strcmp(argv[1], "oracle") == 0) {
        return cmd_oracle(argc - 2, argv + 2);
    }
    if (strcmp(argv[1], "compare") == 0) {
        return cmd_compare(argc - 2, argv + 2);
    }
    if (strcmp(argv[1], "interactive") == 0) {
        return cmd_interactive(argc - 2, argv + 2);
    }
    if (strcmp(argv[1], "disktest") == 0) {
        return cmd_disktest(argc - 2, argv + 2);
    }
    if (strcmp(argv[1], "multiuser") == 0) {
        return cmd_multiuser(argc - 2, argv + 2);
    }
    if (strcmp(argv[1], "nettest") == 0) {
        return cmd_nettest(argc - 2, argv + 2);
    }
    if (strcmp(argv[1], "metaltest") == 0) {
        return cmd_metaltest(argc - 2, argv + 2);
    }
    if (strcmp(argv[1], "powertest") == 0) {
        return cmd_powertest(argc - 2, argv + 2);
    }
    if (strcmp(argv[1], "heterotest") == 0) {
        return cmd_heterotest(argc - 2, argv + 2);
    }
    if (strcmp(argv[1], "avtest") == 0) {
        return cmd_avtest(argc - 2, argv + 2);
    }
    if (strcmp(argv[1], "modtest") == 0) {
        return cmd_modtest(argc - 2, argv + 2);
    }
    if (strcmp(argv[1], "panthtest") == 0) {
        return cmd_panthtest(argc - 2, argv + 2);
    }
    if (strcmp(argv[1], "radtest") == 0) {
        return cmd_radtest(argc - 2, argv + 2);
    }
    if (strcmp(argv[1], "i915test") == 0) {
        return cmd_i915test(argc - 2, argv + 2);
    }
    if (strcmp(argv[1], "adrentest") == 0) {
        return cmd_adrentest(argc - 2, argv + 2);
    }
    if (strcmp(argv[1], "novatest") == 0) {
        return cmd_novatest(argc - 2, argv + 2);
    }
    if (strcmp(argv[1], "jailtest") == 0) {
        return cmd_jailtest(argc - 2, argv + 2);
    }
    if (strcmp(argv[1], "sectest") == 0) {
        return cmd_sectest(argc - 2, argv + 2);
    }
    if (strcmp(argv[1], "pftest") == 0) {
        return cmd_pftest(argc - 2, argv + 2);
    }
    if (strcmp(argv[1], "rvmetaltest") == 0) {
        return cmd_rvmetaltest(argc - 2, argv + 2);
    }
    if (strcmp(argv[1], "m10test") == 0) {
        return cmd_m10test(argc - 2, argv + 2);
    }
    if (strcmp(argv[1], "devtest") == 0) {
        return cmd_devtest(argc - 2, argv + 2);
    }
    if (strcmp(argv[1], "zfstest") == 0) {
        return cmd_zfstest(argc - 2, argv + 2);
    }
    if (strcmp(argv[1], "zfswritetest") == 0) {
        return cmd_zfswritetest(argc - 2, argv + 2);
    }
    if (strcmp(argv[1], "zfsctltest") == 0) {
        return cmd_zfsctltest(argc - 2, argv + 2);
    }
    if (strcmp(argv[1], "bench") == 0) {
        return cmd_bench(argc - 2, argv + 2);
    }
    if (strcmp(argv[1], "metalimg") == 0) {
        return cmd_metalimg(argc - 2, argv + 2);
    }
    if (strcmp(argv[1], "measure") == 0) {
        return cmd_measure(argc - 2, argv + 2);
    }
    if (strcmp(argv[1], "abi") == 0) {
        return cmd_abi(argc - 2, argv + 2);
    }
    if (strcmp(argv[1], "dump") == 0) {
        return cmd_dump(argc - 2, argv + 2);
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
