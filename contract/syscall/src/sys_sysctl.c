/* SPDX-License-Identifier: BSD-2-Clause */
/* Copyright (c) 2026, James R Kane */
/*
 * Layer 6 FreeBSD sysctl Tree Projections (__sysctl / __sysctlbyname), clocks,
 * nanosleep, getrandom, and kenv (docs/lld/sysctl-projection.md).
 * Powers ps, top, procstat, dmesg, devinfo, gpart, mount, sockstat, ifconfig,
 * route, vmstat, w, and sysctl -a with zero raw-boundary lines.
 */

#include "syscall_priv.h"
#include <arch/address_map.h>
#include <arch/boot.h>
#include <arch/boot_info.h>
#include <arch/platform.h>
#include <arch/user.h>
#include <core/iommu.h>
#include <core/kld.h>
#include <core/mem.h>
#include <core/power.h>
#include <core/sysctl.h>
#include <core/vm.h>
#include <drivers/accel.h>
#include <drivers/input.h>
#include <drivers/net.h>
#include <drivers/nvme.h>
#include <drivers/pci.h>
#include <drivers/platform.h>
#include <drivers/rng.h>
#include <drivers/sdhci.h>
#include <drivers/sound.h>
#include <drivers/usb.h>
#include <machine/graph.h>
#include <mb/log.h>
#include <mb/mem.h>
#include <netinet/in_pcb.h>
#include <netinet/tcp_var.h>
#include <security/mac_bsdextended/mac_bsdextended.h>
#include <services/event.h>
#include <services/geom.h>
#include <services/input.h>
#include <services/jail.h>
#include <services/net.h>
#include <services/netstack.h>
#include <services/security.h>
#include <services/sound.h>
#include <sys/jail.h>

/* ---------------- Output Helpers ---------------- */

static mb_errno_t sysctl_out_bytes(uint64_t oldp, uint64_t oldlenp, const void *MB_NULLABLE data,
                                   size_t len) {
    if (oldlenp == 0ULL) {
        return MB_OK;
    }
    size_t cap = 0U;
    mb_errno_t err = arch_copyin(oldlenp, &cap, sizeof(cap));
    if (mb_is_err(err)) {
        return err;
    }
    if (oldp == 0ULL) {
        return arch_copyout(&len, oldlenp, sizeof(len));
    }
    size_t ncopy = (cap < len) ? cap : len;
    if (ncopy > 0U && data != nullptr) {
        err = arch_copyout(data, oldp, ncopy);
        if (mb_is_err(err)) {
            return err;
        }
    }
    mb_errno_t err2 = arch_copyout(&ncopy, oldlenp, sizeof(ncopy));
    if (mb_is_err(err2)) {
        return err2;
    }
    return (cap < len) ? MB_ENOMEM : MB_OK;
}

static mb_errno_t sysctl_out_str(uint64_t oldp, uint64_t oldlenp, const char *MB_NONNULL s) {
    return sysctl_out_bytes(oldp, oldlenp, s, strnlen(s, 255U) + 1U);
}

static mb_errno_t sysctl_out_i32(uint64_t oldp, uint64_t oldlenp, int32_t v) {
    return sysctl_out_bytes(oldp, oldlenp, &v, sizeof(v));
}

static mb_errno_t sysctl_out_u32(uint64_t oldp, uint64_t oldlenp, uint32_t v) {
    return sysctl_out_bytes(oldp, oldlenp, &v, sizeof(v));
}

static mb_errno_t sysctl_out_u64(uint64_t oldp, uint64_t oldlenp, uint64_t v) {
    return sysctl_out_bytes(oldp, oldlenp, &v, sizeof(v));
}

static mb_errno_t sysctl_out_long(uint64_t oldp, uint64_t oldlenp, long v) {
    return sysctl_out_bytes(oldp, oldlenp, &v, sizeof(v));
}

/* ---------------- Sysctl OID Table ---------------- */

constexpr uint32_t MB_CTLTYPE_INT = 2U;
constexpr uint32_t MB_CTLTYPE_STRING = 3U;
constexpr uint32_t MB_CTLTYPE_OPAQUE = 5U;
constexpr uint32_t MB_CTLTYPE_UINT = 6U;
constexpr uint32_t MB_CTLTYPE_LONG = 7U;
constexpr uint32_t MB_CTLTYPE_ULONG = 8U;
constexpr uint32_t MB_CTLTYPE_U64 = 9U;
constexpr uint32_t MB_CTLFLAG_RD = 0x80000000U;
constexpr uint32_t MB_CTLFLAG_WR = 0x40000000U;
constexpr uint32_t MB_CTLFLAG_SKIP = 0x00080000U;

typedef struct {
    const char *MB_NONNULL name;
    int32_t oid[5];
    uint32_t len;
    uint32_t kind;
    const char *MB_NONNULL fmt;
    const char *MB_NONNULL descr;
} sysctl_name_entry_t;

static const sysctl_name_entry_t g_sysctl_names[] = {
    /* CTL_KERN (1) */
    { "kern.ostype", { CTL_KERN, KERN_OSTYPE }, 2U, MB_CTLTYPE_STRING | MB_CTLFLAG_RD, "A",
      "Operating system type" },
    { "kern.osrelease", { CTL_KERN, KERN_OSRELEASE }, 2U, MB_CTLTYPE_STRING | MB_CTLFLAG_RD, "A",
      "Operating system release" },
    { "kern.osrev", { CTL_KERN, KERN_OSREV }, 2U, MB_CTLTYPE_INT | MB_CTLFLAG_RD, "I",
      "Operating system revision" },
    { "kern.version", { CTL_KERN, KERN_VERSION }, 2U, MB_CTLTYPE_STRING | MB_CTLFLAG_RD, "A",
      "Kernel version" },
    { "kern.maxvnodes", { CTL_KERN, KERN_MAXVNODES }, 2U, MB_CTLTYPE_INT | MB_CTLFLAG_RD, "I",
      "Maximum number of vnodes" },
    { "kern.maxproc", { CTL_KERN, KERN_MAXPROC }, 2U, MB_CTLTYPE_INT | MB_CTLFLAG_RD, "I",
      "Maximum number of processes" },
    { "kern.maxfiles", { CTL_KERN, KERN_MAXFILES }, 2U, MB_CTLTYPE_INT | MB_CTLFLAG_RD, "I",
      "Maximum number of files" },
    { "kern.argmax", { CTL_KERN, KERN_ARGMAX }, 2U, MB_CTLTYPE_INT | MB_CTLFLAG_RD, "I",
      "Maximum bytes of argument to execve(2)" },
    { "kern.securelevel", { CTL_KERN, KERN_SECURELVL }, 2U, MB_CTLTYPE_INT | MB_CTLFLAG_RD, "I",
      "Current secure level" },
    { "kern.hostname", { CTL_KERN, KERN_HOSTNAME }, 2U,
      MB_CTLTYPE_STRING | MB_CTLFLAG_RD | MB_CTLFLAG_WR, "A", "Host name" },
    { "kern.domainname", { CTL_KERN, KERN_NISDOMAINNAME }, 2U,
      MB_CTLTYPE_STRING | MB_CTLFLAG_RD | MB_CTLFLAG_WR, "A", "Domain name" },
    { "kern.hostid", { CTL_KERN, KERN_HOSTID }, 2U,
      MB_CTLTYPE_ULONG | MB_CTLFLAG_RD | MB_CTLFLAG_WR, "LU", "Host ID" },
    { "kern.clockrate", { CTL_KERN, KERN_CLOCKRATE }, 2U,
      MB_CTLTYPE_OPAQUE | MB_CTLFLAG_RD | MB_CTLFLAG_SKIP, "S,clockinfo", "Rate and period of clocks" },
    { "kern.proc", { CTL_KERN, KERN_PROC }, 2U, MB_CTLTYPE_OPAQUE | MB_CTLFLAG_RD | MB_CTLFLAG_SKIP,
      "S", "Process table" },
    { "kern.proc.all", { CTL_KERN, KERN_PROC, KERN_PROC_ALL }, 3U,
      MB_CTLTYPE_OPAQUE | MB_CTLFLAG_RD | MB_CTLFLAG_SKIP, "S,kinfo_proc", "All processes" },
    { "kern.proc.pid", { CTL_KERN, KERN_PROC, KERN_PROC_PID }, 3U,
      MB_CTLTYPE_OPAQUE | MB_CTLFLAG_RD | MB_CTLFLAG_SKIP, "S,kinfo_proc", "Process by PID" },
    { "kern.proc.pgrp", { CTL_KERN, KERN_PROC, KERN_PROC_PGRP }, 3U,
      MB_CTLTYPE_OPAQUE | MB_CTLFLAG_RD | MB_CTLFLAG_SKIP, "S,kinfo_proc", "Process by PGRP" },
    { "kern.proc.session", { CTL_KERN, KERN_PROC, KERN_PROC_SESSION }, 3U,
      MB_CTLTYPE_OPAQUE | MB_CTLFLAG_RD | MB_CTLFLAG_SKIP, "S,kinfo_proc", "Process by session" },
    { "kern.proc.tty", { CTL_KERN, KERN_PROC, KERN_PROC_TTY }, 3U,
      MB_CTLTYPE_OPAQUE | MB_CTLFLAG_RD | MB_CTLFLAG_SKIP, "S,kinfo_proc", "Process by TTY" },
    { "kern.proc.uid", { CTL_KERN, KERN_PROC, KERN_PROC_UID }, 3U,
      MB_CTLTYPE_OPAQUE | MB_CTLFLAG_RD | MB_CTLFLAG_SKIP, "S,kinfo_proc", "Process by UID" },
    { "kern.proc.ruid", { CTL_KERN, KERN_PROC, KERN_PROC_RUID }, 3U,
      MB_CTLTYPE_OPAQUE | MB_CTLFLAG_RD | MB_CTLFLAG_SKIP, "S,kinfo_proc", "Process by RUID" },
    { "kern.proc.args", { CTL_KERN, KERN_PROC, KERN_PROC_ARGS }, 3U,
      MB_CTLTYPE_STRING | MB_CTLFLAG_RD | MB_CTLFLAG_SKIP, "A", "Process arguments" },
    { "kern.proc.proc", { CTL_KERN, KERN_PROC, KERN_PROC_PROC }, 3U,
      MB_CTLTYPE_OPAQUE | MB_CTLFLAG_RD | MB_CTLFLAG_SKIP, "S,kinfo_proc", "Process list" },
    { "kern.proc.pathname", { CTL_KERN, KERN_PROC, KERN_PROC_PATHNAME }, 3U,
      MB_CTLTYPE_STRING | MB_CTLFLAG_RD | MB_CTLFLAG_SKIP, "A", "Process executable path" },
    { "kern.proc.vmmap", { CTL_KERN, KERN_PROC, KERN_PROC_VMMAP }, 3U,
      MB_CTLTYPE_OPAQUE | MB_CTLFLAG_RD | MB_CTLFLAG_SKIP, "S,kinfo_vmentry", "Process VM map" },
    { "kern.proc.filedesc", { CTL_KERN, KERN_PROC, KERN_PROC_FILEDESC }, 3U,
      MB_CTLTYPE_OPAQUE | MB_CTLFLAG_RD | MB_CTLFLAG_SKIP, "S,kinfo_file", "Process file descriptors" },
    { "kern.proc.umask", { CTL_KERN, KERN_PROC, KERN_PROC_UMASK }, 3U,
      MB_CTLTYPE_INT | MB_CTLFLAG_RD | MB_CTLFLAG_SKIP, "I", "Process umask" },
    { "kern.proc.cwd", { CTL_KERN, KERN_PROC, KERN_PROC_CWD }, 3U,
      MB_CTLTYPE_OPAQUE | MB_CTLFLAG_RD | MB_CTLFLAG_SKIP, "S,kinfo_file", "Process cwd" },
    { "kern.file", { CTL_KERN, KERN_FILE }, 2U, MB_CTLTYPE_OPAQUE | MB_CTLFLAG_RD | MB_CTLFLAG_SKIP,
      "S,xfile", "Open files table" },
    { "kern.ngroups", { CTL_KERN, KERN_NGROUPS }, 2U, MB_CTLTYPE_INT | MB_CTLFLAG_RD, "I",
      "Maximum number of supplemental groups" },
    { "kern.boottime", { CTL_KERN, KERN_BOOTTIME }, 2U,
      MB_CTLTYPE_OPAQUE | MB_CTLFLAG_RD | MB_CTLFLAG_SKIP, "S,timeval", "System boottime" },
    { "kern.osreldate", { CTL_KERN, KERN_OSRELDATE }, 2U, MB_CTLTYPE_INT | MB_CTLFLAG_RD, "I",
      "Kernel version integer" },
    { "kern.bootfile", { CTL_KERN, KERN_BOOTFILE }, 2U, MB_CTLTYPE_STRING | MB_CTLFLAG_RD, "A",
      "Name of kernel file booted" },
    { "kern.usrstack", { CTL_KERN, KERN_USRSTACK }, 2U, MB_CTLTYPE_U64 | MB_CTLFLAG_RD, "QU",
      "Top of user stack" },
    { "kern.hostuuid", { CTL_KERN, KERN_HOSTUUID }, 2U,
      MB_CTLTYPE_STRING | MB_CTLFLAG_RD | MB_CTLFLAG_WR, "A", "Host UUID" },
    { "kern.arnd", { CTL_KERN, KERN_ARND }, 2U, MB_CTLTYPE_OPAQUE | MB_CTLFLAG_RD | MB_CTLFLAG_SKIP,
      "S", "ARC4 random bytes" },
    { "kern.console", { CTL_KERN, 9001 }, 2U, MB_CTLTYPE_STRING | MB_CTLFLAG_RD, "A",
      "Console device control" },
    { "kern.init_path", { CTL_KERN, 9002 }, 2U, MB_CTLTYPE_STRING | MB_CTLFLAG_RD, "A",
      "Init executable search path" },
    { "kern.geom.confxml", { CTL_KERN, 9006 }, 2U, MB_CTLTYPE_STRING | MB_CTLFLAG_RD, "A",
      "GEOM XML configuration" },
    { "kern.msgbuf", { CTL_KERN, 9010 }, 2U, MB_CTLTYPE_STRING | MB_CTLFLAG_RD | MB_CTLFLAG_SKIP,
      "A", "Contents of kernel message buffer" },
    { "kern.msgbufsize", { CTL_KERN, 9011 }, 2U, MB_CTLTYPE_INT | MB_CTLFLAG_RD, "I",
      "Size of kernel message buffer" },
    { "kern.consmute", { CTL_KERN, 9012 }, 2U, MB_CTLTYPE_INT | MB_CTLFLAG_RD | MB_CTLFLAG_WR, "I",
      "Mute console output" },
    { "kern.cp_time", { CTL_KERN, 9013 }, 2U, MB_CTLTYPE_OPAQUE | MB_CTLFLAG_RD | MB_CTLFLAG_SKIP,
      "S", "CPU time statistics" },
    { "kern.cp_times", { CTL_KERN, 9014 }, 2U, MB_CTLTYPE_OPAQUE | MB_CTLFLAG_RD | MB_CTLFLAG_SKIP,
      "S", "Per-CPU time statistics" },
    { "kern.ccpu", { CTL_KERN, 9015 }, 2U, MB_CTLTYPE_UINT | MB_CTLFLAG_RD, "IU",
      "Decay factor used for updating %CPU" },
    { "kern.fscale", { CTL_KERN, 9016 }, 2U, MB_CTLTYPE_INT | MB_CTLFLAG_RD, "I",
      "Fixed-point scale factor" },
    { "kern.lastpid", { CTL_KERN, 9017 }, 2U, MB_CTLTYPE_INT | MB_CTLFLAG_RD, "I",
      "Last allocated PID" },
    { "kern.pid_max", { CTL_KERN, 9018 }, 2U, MB_CTLTYPE_INT | MB_CTLFLAG_RD, "I",
      "Maximum PID value" },
    { "kern.module_path", { CTL_KERN, 9019 }, 2U,
      MB_CTLTYPE_STRING | MB_CTLFLAG_RD | MB_CTLFLAG_WR, "A", "Kernel module load path" },
    { "kern.mb.foreign_modules", { CTL_KERN, 9040 }, 2U, MB_CTLTYPE_STRING | MB_CTLFLAG_RD, "A",
      "Loaded foreign C modules (empty unless ckpi approved)" },
    { "kern.mb.modules.loaded", { CTL_KERN, 9041 }, 2U, MB_CTLTYPE_UINT | MB_CTLFLAG_RD, "IU",
      "Currently loaded native C23 .ko modules" },
    { "kern.mb.modules.preloaded", { CTL_KERN, 9042 }, 2U, MB_CTLTYPE_UINT | MB_CTLFLAG_RD, "IU",
      "Currently loaded preloaded .ko modules" },
    { "kern.mb.modules.total_loads", { CTL_KERN, 9043 }, 2U, MB_CTLTYPE_U64 | MB_CTLFLAG_RD, "QU",
      "Cumulative native C23 .ko module loads" },
    { "kern.mb.modules.total_unloads", { CTL_KERN, 9044 }, 2U, MB_CTLTYPE_U64 | MB_CTLFLAG_RD,
      "QU", "Cumulative native C23 .ko module unloads" },
    { "kern.mb.modules.abi_rejections", { CTL_KERN, 9045 }, 2U, MB_CTLTYPE_U64 | MB_CTLFLAG_RD,
      "QU", "Rejected .ko loads due to ABI hash mismatch" },
    { "kern.mb.modules.last_unload_ledger_rem", { CTL_KERN, 9046 }, 2U,
      MB_CTLTYPE_UINT | MB_CTLFLAG_RD, "IU", "Remaining lease grants after last module unload" },
    { "kern.mb.modules.abi_hash", { CTL_KERN, 9047 }, 2U, MB_CTLTYPE_U64 | MB_CTLFLAG_RD, "QU",
      "Build-time native C23 module ABI fingerprint" },
    { "kern.smp.active", { CTL_KERN, 9020 }, 2U, MB_CTLTYPE_INT | MB_CTLFLAG_RD, "I",
      "SMP active status" },
    { "kern.smp.cpus", { CTL_KERN, 9021 }, 2U, MB_CTLTYPE_INT | MB_CTLFLAG_RD, "I",
      "Number of CPUs online" },
    { "kern.smp.maxcpus", { CTL_KERN, 9022 }, 2U, MB_CTLTYPE_INT | MB_CTLFLAG_RD, "I",
      "Maximum CPUs supported" },
    { "kern.smp.maxid", { CTL_KERN, 9023 }, 2U, MB_CTLTYPE_INT | MB_CTLFLAG_RD, "I",
      "Max CPU ID" },
    { "kern.vm_guest", { CTL_KERN, 9024 }, 2U, MB_CTLTYPE_STRING | MB_CTLFLAG_RD, "A",
      "Virtual machine guest type" },
    { "kern.features.inet", { CTL_KERN, 9025 }, 2U, MB_CTLTYPE_INT | MB_CTLFLAG_RD, "I",
      "IPv4 loopback feature" },
    { "kern.features.inet6", { CTL_KERN, 9026 }, 2U, MB_CTLTYPE_INT | MB_CTLFLAG_RD, "I",
      "IPv6 loopback feature" },
    { "kern.openfiles", { CTL_KERN, 9027 }, 2U, MB_CTLTYPE_INT | MB_CTLFLAG_RD, "I",
      "System-wide open files" },
    { "kern.ipc.maxsockbuf", { CTL_KERN, 9028 }, 2U, MB_CTLTYPE_ULONG | MB_CTLFLAG_RD, "LU",
      "Maximum socket buffer size" },
    { "kern.ipc.somaxconn", { CTL_KERN, 9029 }, 2U, MB_CTLTYPE_INT | MB_CTLFLAG_RD, "I",
      "Maximum listen queue length" },
    { "kern.random.harvest.mask", { CTL_KERN, 9030 }, 2U,
      MB_CTLTYPE_UINT | MB_CTLFLAG_RD | MB_CTLFLAG_WR, "IU", "Entropy harvest mask" },
    { "kern.tty_pts_max", { CTL_KERN, 9031 }, 2U, MB_CTLTYPE_INT | MB_CTLFLAG_RD, "I",
      "Maximum pseudo-terminals" },
    { "kern.sched.name", { CTL_KERN, 9032 }, 2U, MB_CTLTYPE_STRING | MB_CTLFLAG_RD, "A",
      "Scheduler name" },
    { "kern.sched.quantum", { CTL_KERN, 9033 }, 2U, MB_CTLTYPE_INT | MB_CTLFLAG_RD, "I",
      "Scheduler quantum (us)" },
    { "kern.sched.steals", { CTL_KERN, 9034 }, 2U, MB_CTLTYPE_U64 | MB_CTLFLAG_RD, "QU",
      "Work-stealing migrations" },
    { "kern.sched.migrations", { CTL_KERN, 9035 }, 2U, MB_CTLTYPE_U64 | MB_CTLFLAG_RD, "QU",
      "Cross-CPU wake migrations" },
    { "kern.sched.cpu_classes", { CTL_KERN, 9036 }, 2U, MB_CTLTYPE_UINT | MB_CTLFLAG_RD, "IU",
      "Distinct CPU performance classes" },
    { "kern.sched.thermal_throttled", { CTL_KERN, 9037 }, 2U, MB_CTLTYPE_UINT | MB_CTLFLAG_RD, "IU",
      "Number of CPUs currently thermally throttled" },

    /* CTL_VM (2) */
    { "vm.vmtotal", { CTL_VM, VM_TOTAL }, 2U, MB_CTLTYPE_OPAQUE | MB_CTLFLAG_RD | MB_CTLFLAG_SKIP,
      "S,vmtotal", "System virtual memory statistics" },
    { "vm.loadavg", { CTL_VM, VM_LOADAVG }, 2U, MB_CTLTYPE_OPAQUE | MB_CTLFLAG_RD | MB_CTLFLAG_SKIP,
      "S,loadavg", "System load average" },
    { "vm.overcommit", { CTL_VM, 9005 }, 2U, MB_CTLTYPE_INT | MB_CTLFLAG_RD, "I",
      "VM overcommit behavior" },
    { "vm.nswapdev", { CTL_VM, 9040 }, 2U, MB_CTLTYPE_INT | MB_CTLFLAG_RD, "I",
      "Number of swap devices" },
    { "vm.swap_info", { CTL_VM, 9041 }, 2U, MB_CTLTYPE_OPAQUE | MB_CTLFLAG_RD | MB_CTLFLAG_SKIP,
      "S", "Swap device information" },
    { "vm.dmmax", { CTL_VM, 9042 }, 2U, MB_CTLTYPE_INT | MB_CTLFLAG_RD, "I",
      "Maximum swap allocation chunk" },
    { "vm.stats.sys.v_swtch", { CTL_VM, 9050 }, 2U, MB_CTLTYPE_UINT | MB_CTLFLAG_RD, "IU",
      "Context switches" },
    { "vm.stats.sys.v_trap", { CTL_VM, 9051 }, 2U, MB_CTLTYPE_UINT | MB_CTLFLAG_RD, "IU",
      "Traps" },
    { "vm.stats.sys.v_syscall", { CTL_VM, 9052 }, 2U, MB_CTLTYPE_UINT | MB_CTLFLAG_RD, "IU",
      "System calls" },
    { "vm.stats.sys.v_intr", { CTL_VM, 9053 }, 2U, MB_CTLTYPE_UINT | MB_CTLFLAG_RD, "IU",
      "Device interrupts" },
    { "vm.stats.sys.v_soft", { CTL_VM, 9054 }, 2U, MB_CTLTYPE_UINT | MB_CTLFLAG_RD, "IU",
      "Software interrupts" },
    { "vm.stats.vm.v_page_size", { CTL_VM, 9060 }, 2U, MB_CTLTYPE_UINT | MB_CTLFLAG_RD, "IU",
      "Page size in bytes" },
    { "vm.stats.vm.v_page_count", { CTL_VM, 9061 }, 2U, MB_CTLTYPE_UINT | MB_CTLFLAG_RD, "IU",
      "Total number of pages" },
    { "vm.stats.vm.v_free_count", { CTL_VM, 9062 }, 2U, MB_CTLTYPE_UINT | MB_CTLFLAG_RD, "IU",
      "Free pages" },
    { "vm.stats.vm.v_active_count", { CTL_VM, 9063 }, 2U, MB_CTLTYPE_UINT | MB_CTLFLAG_RD, "IU",
      "Active pages" },
    { "vm.stats.vm.v_inactive_count", { CTL_VM, 9064 }, 2U, MB_CTLTYPE_UINT | MB_CTLFLAG_RD, "IU",
      "Inactive pages" },
    { "vm.stats.vm.v_wire_count", { CTL_VM, 9065 }, 2U, MB_CTLTYPE_UINT | MB_CTLFLAG_RD, "IU",
      "Wired pages" },
    { "vm.stats.vm.v_laundry_count", { CTL_VM, 9066 }, 2U, MB_CTLTYPE_UINT | MB_CTLFLAG_RD, "IU",
      "Laundry pages" },
    { "vm.stats.vm.v_vnodepgsin", { CTL_VM, 9067 }, 2U, MB_CTLTYPE_UINT | MB_CTLFLAG_RD, "IU",
      "Vnode pages paged in" },
    { "vm.stats.vm.v_swapin", { CTL_VM, 9068 }, 2U, MB_CTLTYPE_UINT | MB_CTLFLAG_RD, "IU",
      "Swap pager pageins" },
    { "vm.stats.vm.v_swapout", { CTL_VM, 9069 }, 2U, MB_CTLTYPE_UINT | MB_CTLFLAG_RD, "IU",
      "Swap pager pageouts" },
    { "vm.stats.vm.v_swappgsin", { CTL_VM, 9101 }, 2U, MB_CTLTYPE_U64 | MB_CTLFLAG_RD, "QU",
      "Swap pages paged in" },
    { "vm.stats.vm.v_swappgsout", { CTL_VM, 9102 }, 2U, MB_CTLTYPE_U64 | MB_CTLFLAG_RD, "QU",
      "Swap pages paged out" },
    { "vm.stats.vm.v_vnodepgsout", { CTL_VM, 9103 }, 2U, MB_CTLTYPE_UINT | MB_CTLFLAG_RD, "IU",
      "Vnode pages paged out" },
    { "vm.swap_maxpages", { CTL_VM, 9104 }, 2U, MB_CTLTYPE_ULONG | MB_CTLFLAG_RD, "LU",
      "Maximum swap pages" },

    /* CTL_VFS (3) */
    { "vfs.conflist", { CTL_VFS, 9070 }, 2U, MB_CTLTYPE_OPAQUE | MB_CTLFLAG_RD | MB_CTLFLAG_SKIP,
      "S,xvfsconf", "List of configured filesystems" },
    { "vfs.bufspace", { CTL_VFS, 9071 }, 2U, MB_CTLTYPE_LONG | MB_CTLFLAG_RD, "L",
      "Virtual memory used for filesystem buffers" },
    { "vfs.root_mount_hold", { CTL_VFS, 9072 }, 2U, MB_CTLTYPE_STRING | MB_CTLFLAG_RD, "A",
      "Active root mount holds" },

    /* CTL_NET (4) */
    { "net.fibs", { CTL_NET, 9080 }, 2U, MB_CTLTYPE_INT | MB_CTLFLAG_RD, "I",
      "Number of FIBs" },
    { "net.my_fibnum", { CTL_NET, 9081 }, 2U, MB_CTLTYPE_INT | MB_CTLFLAG_RD, "I",
      "Current process FIB" },
    { "net.local.stream.pcblist", { CTL_NET, 9082 }, 2U,
      MB_CTLTYPE_OPAQUE | MB_CTLFLAG_RD | MB_CTLFLAG_SKIP, "S,xunpcb", "AF_UNIX stream sockets" },
    { "net.local.dgram.pcblist", { CTL_NET, 9083 }, 2U,
      MB_CTLTYPE_OPAQUE | MB_CTLFLAG_RD | MB_CTLFLAG_SKIP, "S,xunpcb", "AF_UNIX dgram sockets" },
    { "net.local.seqpacket.pcblist", { CTL_NET, 9084 }, 2U,
      MB_CTLTYPE_OPAQUE | MB_CTLFLAG_RD | MB_CTLFLAG_SKIP, "S,xunpcb", "AF_UNIX seqpacket sockets" },
    { "net.inet.tcp.pcblist", { CTL_NET, 9085 }, 2U,
      MB_CTLTYPE_OPAQUE | MB_CTLFLAG_RD | MB_CTLFLAG_SKIP, "S,xtcpcb", "TCP protocol control blocks" },
    { "net.inet.udp.pcblist", { CTL_NET, 9086 }, 2U,
      MB_CTLTYPE_OPAQUE | MB_CTLFLAG_RD | MB_CTLFLAG_SKIP, "S,xinpcb", "UDP protocol control blocks" },
    { "net.inet.tcp.cc.algorithm", { CTL_NET, 9087 }, 2U,
      MB_CTLTYPE_STRING | MB_CTLFLAG_RD | MB_CTLFLAG_WR, "A", "Default TCP congestion control algorithm" },
    { "net.inet.tcp.cc.available", { CTL_NET, 9088 }, 2U, MB_CTLTYPE_STRING | MB_CTLFLAG_RD, "A",
      "Available TCP congestion control algorithms" },
    { "net.inet.ip.forwarding", { CTL_NET, PF_INET, IPPROTO_IP, IPCTL_FORWARDING }, 4U,
      MB_CTLTYPE_INT | MB_CTLFLAG_RD | MB_CTLFLAG_WR, "I", "Enable IPv4 packet forwarding" },
    { "net.link.generic.system.ifcount", { CTL_NET, PF_LINK, NETLINK_GENERIC, IFMIB_SYSTEM,
      IFMIB_IFCOUNT }, 5U, MB_CTLTYPE_INT | MB_CTLFLAG_RD, "I", "Number of network interfaces" },
    { "net.link.generic.ifdata", { CTL_NET, PF_LINK, NETLINK_GENERIC, IFMIB_IFDATA }, 4U,
      MB_CTLTYPE_OPAQUE | MB_CTLFLAG_RD | MB_CTLFLAG_SKIP, "S,ifmibdata", "Interface MIB data" },

    /* CTL_DEBUG (5) */
    { "debug.mb.force_unbind_blk", { CTL_DEBUG, 9007 }, 2U,
      MB_CTLTYPE_INT | MB_CTLFLAG_RD | MB_CTLFLAG_WR, "I", "Trigger forced disk unbind test" },
    { "debug.mb.force_unbind_net", { CTL_DEBUG, 9008 }, 2U,
      MB_CTLTYPE_INT | MB_CTLFLAG_RD | MB_CTLFLAG_WR, "I", "Trigger forced NIC unbind test" },
    { "debug.mb.force_unbind_nvme", { CTL_DEBUG, 9009 }, 2U,
      MB_CTLTYPE_INT | MB_CTLFLAG_RD | MB_CTLFLAG_WR, "I", "Trigger forced NVMe unbind test" },
    { "debug.mb.force_unbind_xhci", { CTL_DEBUG, 9010 }, 2U,
      MB_CTLTYPE_INT | MB_CTLFLAG_RD | MB_CTLFLAG_WR, "I", "Trigger forced xHCI unbind test" },
    { "debug.mb.power.pulse_island", { CTL_DEBUG, 9020 }, 2U,
      MB_CTLTYPE_INT | MB_CTLFLAG_RD | MB_CTLFLAG_WR, "I", "Pulse hold/release on power island ID" },
    { "debug.mb.power.inject_fail", { CTL_DEBUG, 9021 }, 2U,
      MB_CTLTYPE_INT | MB_CTLFLAG_RD | MB_CTLFLAG_WR, "I", "Inject power recipe step failure" },
    { "debug.mb.power.synth_load", { CTL_DEBUG, 9022 }, 2U,
      MB_CTLTYPE_UINT | MB_CTLFLAG_RD | MB_CTLFLAG_WR, "IU", "Synthetic multi-engine load pct" },
    { "debug.mb.power.synth_temp_mc", { CTL_DEBUG, 9023 }, 2U,
      MB_CTLTYPE_INT | MB_CTLFLAG_RD | MB_CTLFLAG_WR, "I", "Synthetic thermal sensor temp (mC)" },
    { "debug.mb.power.budget_cap_mw", { CTL_DEBUG, 9024 }, 2U,
      MB_CTLTYPE_UINT | MB_CTLFLAG_RD | MB_CTLFLAG_WR, "IU", "Thermal group budget cap (mW)" },
    { "debug.mb.power.reset_emergency", { CTL_DEBUG, 9025 }, 2U,
      MB_CTLTYPE_INT | MB_CTLFLAG_RD | MB_CTLFLAG_WR, "I", "Reset latched thermal emergency trip" },
    { "debug.mb.accel.unbind", { CTL_DEBUG, 9030 }, 2U,
      MB_CTLTYPE_STRING | MB_CTLFLAG_RD | MB_CTLFLAG_WR, "A",
      "Trigger mid-stream lease unbind of accel engine (vpu|gpu|disp|npu)" },
    { "debug.mb.input.unbind", { CTL_DEBUG, 9031 }, 2U,
      MB_CTLTYPE_INT | MB_CTLFLAG_RD | MB_CTLFLAG_WR, "I",
      "Trigger forced lease unbind on /dev/input/event<unit>" },
    { "debug.mb.sound.unbind", { CTL_DEBUG, 9032 }, 2U,
      MB_CTLTYPE_INT | MB_CTLFLAG_RD | MB_CTLFLAG_WR, "I",
      "Trigger forced lease unbind on pcm<unit>" },

    /* CTL_HW (6) */
    { "hw.machine", { CTL_HW, HW_MACHINE }, 2U, MB_CTLTYPE_STRING | MB_CTLFLAG_RD, "A",
      "Machine class" },
    { "hw.model", { CTL_HW, HW_MODEL }, 2U, MB_CTLTYPE_STRING | MB_CTLFLAG_RD, "A",
      "Machine model" },
    { "hw.ncpu", { CTL_HW, HW_NCPU }, 2U, MB_CTLTYPE_INT | MB_CTLFLAG_RD, "I",
      "Number of active CPUs" },
    { "hw.pagesize", { CTL_HW, HW_PAGESIZE }, 2U, MB_CTLTYPE_INT | MB_CTLFLAG_RD, "I",
      "System memory page size" },
    { "hw.physmem", { CTL_HW, HW_PHYSMEM }, 2U, MB_CTLTYPE_ULONG | MB_CTLFLAG_RD, "LU",
      "Amount of physical memory" },
    { "hw.usermem", { CTL_HW, HW_USERMEM }, 2U, MB_CTLTYPE_ULONG | MB_CTLFLAG_RD, "LU",
      "Amount of user memory" },
    { "hw.machine_arch", { CTL_HW, HW_MACHINE_ARCH }, 2U, MB_CTLTYPE_STRING | MB_CTLFLAG_RD, "A",
      "CPU architecture" },
    { "hw.realmem", { CTL_HW, HW_REALMEM }, 2U, MB_CTLTYPE_ULONG | MB_CTLFLAG_RD, "LU",
      "Amount of real memory" },
    { "hw.clockrate", { CTL_HW, 9090 }, 2U, MB_CTLTYPE_INT | MB_CTLFLAG_RD, "I",
      "CPU instruction clock rate (MHz)" },
    { "hw.availpages", { CTL_HW, 9003 }, 2U, MB_CTLTYPE_ULONG | MB_CTLFLAG_RD, "LU",
      "Available memory pages" },
    { "hw.pagesizes", { CTL_HW, 9004 }, 2U, MB_CTLTYPE_OPAQUE | MB_CTLFLAG_RD | MB_CTLFLAG_SKIP,
      "S", "Supported page sizes" },
    { "hw.bus.info", { CTL_HW, 9091 }, 2U, MB_CTLTYPE_OPAQUE | MB_CTLFLAG_RD | MB_CTLFLAG_SKIP,
      "S,u_businfo", "Bus interface version and generation" },
    { "hw.bus.devices", { CTL_HW, 9092 }, 2U, MB_CTLTYPE_OPAQUE | MB_CTLFLAG_RD | MB_CTLFLAG_SKIP,
      "S,u_device", "Attached device tree" },
    { "hw.bus.rman", { CTL_HW, 9093 }, 2U, MB_CTLTYPE_OPAQUE | MB_CTLFLAG_RD | MB_CTLFLAG_SKIP,
      "S,u_rman", "Resource managers" },
    { "hw.bus.devctl_queue", { CTL_HW, 9094 }, 2U, MB_CTLTYPE_INT | MB_CTLFLAG_RD, "I",
      "Pending devctl event queue length" },
    { "hw.bus.devctl_nomatch_enabled", { CTL_HW, 9095 }, 2U,
      MB_CTLTYPE_INT | MB_CTLFLAG_RD | MB_CTLFLAG_WR, "I", "Emit devctl nomatch events" },
    { "hw.iommu.backend", { CTL_HW, 9200 }, 2U, MB_CTLTYPE_STRING | MB_CTLFLAG_RD, "A",
      "Active hardware IOMMU backend" },
    { "hw.iommu.enabled", { CTL_HW, 9201 }, 2U, MB_CTLTYPE_INT | MB_CTLFLAG_RD, "I",
      "Hardware IOMMU DMA isolation enabled" },
    { "hw.iommu.domains", { CTL_HW, 9202 }, 2U, MB_CTLTYPE_UINT | MB_CTLFLAG_RD, "IU",
      "Active IOMMU device domains" },
    { "hw.iommu.mapped_pages", { CTL_HW, 9203 }, 2U, MB_CTLTYPE_U64 | MB_CTLFLAG_RD, "QU",
      "Total IOVA pages mapped through IOMMU" },
    { "hw.iommu.iotlb_flushes", { CTL_HW, 9204 }, 2U, MB_CTLTYPE_U64 | MB_CTLFLAG_RD, "QU",
      "Synchronous hardware IOTLB invalidations" },
    { "hw.acpi.aml_tables", { CTL_HW, 9210 }, 2U, MB_CTLTYPE_UINT | MB_CTLFLAG_RD, "IU",
      "ACPI AML DSDT/SSDT tables loaded" },
    { "hw.acpi.aml_nodes", { CTL_HW, 9211 }, 2U, MB_CTLTYPE_UINT | MB_CTLFLAG_RD, "IU",
      "ACPI AML namespace nodes parsed" },
    { "hw.acpi.aml_devices", { CTL_HW, 9212 }, 2U, MB_CTLTYPE_UINT | MB_CTLFLAG_RD, "IU",
      "ACPI AML Device objects discovered" },
    { "hw.usb.controllers", { CTL_HW, 9220 }, 2U, MB_CTLTYPE_UINT | MB_CTLFLAG_RD, "IU",
      "Attached xHCI USB controllers" },
    { "hw.usb.devices", { CTL_HW, 9221 }, 2U, MB_CTLTYPE_UINT | MB_CTLFLAG_RD, "IU",
      "Enumerated USB devices" },
    { "hw.usb.keyboards", { CTL_HW, 9222 }, 2U, MB_CTLTYPE_UINT | MB_CTLFLAG_RD, "IU",
      "Attached USB HID boot keyboards" },
    { "hw.usb.disks", { CTL_HW, 9223 }, 2U, MB_CTLTYPE_UINT | MB_CTLFLAG_RD, "IU",
      "Attached USB mass storage disks" },
    { "hw.usb.kbd_keys_rx", { CTL_HW, 9224 }, 2U, MB_CTLTYPE_U64 | MB_CTLFLAG_RD, "QU",
      "Keystrokes received from USB keyboards" },
    { "dev.nvme.0.%desc", { CTL_HW, 9230 }, 2U, MB_CTLTYPE_STRING | MB_CTLFLAG_RD, "A",
      "NVMe controller 0 model description" },
    { "dev.em.0.%desc", { CTL_HW, 9231 }, 2U, MB_CTLTYPE_STRING | MB_CTLFLAG_RD, "A",
      "Intel PCIe Ethernet 0 description" },
    { "dev.xhci.0.%desc", { CTL_HW, 9232 }, 2U, MB_CTLTYPE_STRING | MB_CTLFLAG_RD, "A",
      "USB 3.0 xHCI host controller 0 description" },

    /* M7 Power, Thermal, ACPI, and CPUfreq/powerd(8) projections */
    { "hw.acpi.acline", { CTL_HW, 9240 }, 2U, MB_CTLTYPE_INT | MB_CTLFLAG_RD, "I",
      "AC power line status" },
    { "hw.acpi.supported_sleep_state", { CTL_HW, 9241 }, 2U, MB_CTLTYPE_STRING | MB_CTLFLAG_RD, "A",
      "Supported ACPI sleep states" },
    { "hw.acpi.cpu.cx_lowest", { CTL_HW, 9242 }, 2U,
      MB_CTLTYPE_STRING | MB_CTLFLAG_RD | MB_CTLFLAG_WR, "A", "Lowest allowed CPU C-state" },
    { "hw.acpi.battery.units", { CTL_HW, 9243 }, 2U, MB_CTLTYPE_INT | MB_CTLFLAG_RD, "I",
      "Number of batteries" },
    { "hw.acpi.thermal.tz0.temperature", { CTL_HW, 9244 }, 2U, MB_CTLTYPE_INT | MB_CTLFLAG_RD, "IK",
      "Thermal zone 0 current temperature (dK)" },
    { "hw.acpi.thermal.tz0.active", { CTL_HW, 9245 }, 2U, MB_CTLTYPE_INT | MB_CTLFLAG_RD, "I",
      "Thermal zone 0 active cooling level" },
    { "hw.acpi.thermal.tz0.passive_cooling", { CTL_HW, 9246 }, 2U, MB_CTLTYPE_INT | MB_CTLFLAG_RD,
      "I", "Thermal zone 0 passive cooling enabled" },
    { "hw.acpi.thermal.tz0._PSV", { CTL_HW, 9247 }, 2U, MB_CTLTYPE_INT | MB_CTLFLAG_RD, "IK",
      "Thermal zone 0 passive trip point (dK)" },
    { "hw.acpi.thermal.tz0._CRT", { CTL_HW, 9248 }, 2U, MB_CTLTYPE_INT | MB_CTLFLAG_RD, "IK",
      "Thermal zone 0 critical trip point (dK)" },
    { "dev.cpu.0.freq", { CTL_HW, 9250 }, 2U, MB_CTLTYPE_INT | MB_CTLFLAG_RD | MB_CTLFLAG_WR, "I",
      "Current CPU 0 frequency (MHz)" },
    { "dev.cpu.0.freq_levels", { CTL_HW, 9251 }, 2U, MB_CTLTYPE_STRING | MB_CTLFLAG_RD, "A",
      "Available CPU 0 frequency levels (MHz/mW)" },
    { "dev.cpu.0.cx_supported", { CTL_HW, 9252 }, 2U, MB_CTLTYPE_STRING | MB_CTLFLAG_RD, "A",
      "CPU 0 supported C-states" },
    { "dev.cpu.0.cx_lowest", { CTL_HW, 9253 }, 2U,
      MB_CTLTYPE_STRING | MB_CTLFLAG_RD | MB_CTLFLAG_WR, "A", "CPU 0 lowest C-state" },
    { "dev.cpu.0.cx_usage", { CTL_HW, 9254 }, 2U, MB_CTLTYPE_STRING | MB_CTLFLAG_RD, "A",
      "CPU 0 C-state usage percentages" },
    { "dev.cpu.0.temperature", { CTL_HW, 9255 }, 2U, MB_CTLTYPE_INT | MB_CTLFLAG_RD, "IK",
      "CPU 0 temperature (dK)" },
    { "dev.cpu.1.cx_usage", { CTL_HW, 9256 }, 2U, MB_CTLTYPE_STRING | MB_CTLFLAG_RD, "A",
      "CPU 1 C-state usage percentages" },
    { "dev.cpu.2.cx_usage", { CTL_HW, 9257 }, 2U, MB_CTLTYPE_STRING | MB_CTLFLAG_RD, "A",
      "CPU 2 C-state usage percentages" },
    { "dev.cpu.3.cx_usage", { CTL_HW, 9258 }, 2U, MB_CTLTYPE_STRING | MB_CTLFLAG_RD, "A",
      "CPU 3 C-state usage percentages" },
    { "hw.mb.power.peer", { CTL_HW, 9260 }, 2U, MB_CTLTYPE_STRING | MB_CTLFLAG_RD, "A",
      "Active power firmware peer" },
    { "hw.mb.power.islands", { CTL_HW, 9261 }, 2U, MB_CTLTYPE_STRING | MB_CTLFLAG_RD, "A",
      "Power island states" },
    { "hw.mb.power.islands_total", { CTL_HW, 9262 }, 2U, MB_CTLTYPE_UINT | MB_CTLFLAG_RD, "IU",
      "Total registered power islands" },
    { "hw.mb.power.islands_on", { CTL_HW, 9263 }, 2U, MB_CTLTYPE_UINT | MB_CTLFLAG_RD, "IU",
      "Power islands currently ON" },
    { "hw.mb.power.islands_off", { CTL_HW, 9264 }, 2U, MB_CTLTYPE_UINT | MB_CTLFLAG_RD, "IU",
      "Power islands currently OFF" },
    { "hw.mb.power.islands_failed", { CTL_HW, 9265 }, 2U, MB_CTLTYPE_UINT | MB_CTLFLAG_RD, "IU",
      "Power islands in FAILED state" },
    { "hw.mb.power.transitions", { CTL_HW, 9266 }, 2U, MB_CTLTYPE_U64 | MB_CTLFLAG_RD, "QU",
      "Total power island state transitions" },
    { "hw.mb.power.active_mw", { CTL_HW, 9267 }, 2U, MB_CTLTYPE_UINT | MB_CTLFLAG_RD, "IU",
      "Estimated active island power (mW)" },
    { "hw.mb.power.idle_mw", { CTL_HW, 9268 }, 2U, MB_CTLTYPE_UINT | MB_CTLFLAG_RD, "IU",
      "Estimated idle package power (mW)" },
    { "hw.mb.power.budget_mw", { CTL_HW, 9269 }, 2U, MB_CTLTYPE_UINT | MB_CTLFLAG_RD, "IU",
      "Current thermal group power budget (mW)" },
    { "hw.mb.power.allocated_mw", { CTL_HW, 9270 }, 2U, MB_CTLTYPE_UINT | MB_CTLFLAG_RD, "IU",
      "Allocated multi-engine power draw (mW)" },
    { "hw.mb.power.temp_mc", { CTL_HW, 9271 }, 2U, MB_CTLTYPE_INT | MB_CTLFLAG_RD, "I",
      "Peak thermal group temperature (mC)" },
    { "hw.mb.power.thermal_state", { CTL_HW, 9272 }, 2U, MB_CTLTYPE_STRING | MB_CTLFLAG_RD, "A",
      "Thermal group control state" },
    { "hw.mb.power.fan_pct", { CTL_HW, 9273 }, 2U, MB_CTLTYPE_UINT | MB_CTLFLAG_RD, "IU",
      "Active cooling fan duty cycle (%)" },
    { "hw.mb.power.poll_ms", { CTL_HW, 9274 }, 2U, MB_CTLTYPE_UINT | MB_CTLFLAG_RD, "IU",
      "Adaptive thermal poll interval (ms)" },
    { "hw.mb.power.trips", { CTL_HW, 9275 }, 2U, MB_CTLTYPE_U64 | MB_CTLFLAG_RD, "QU",
      "Thermal trip count" },
    { "hw.mb.power.emergency_trip", { CTL_HW, 9276 }, 2U, MB_CTLTYPE_INT | MB_CTLFLAG_RD, "I",
      "Critical thermal emergency trip latched" },
    { "hw.mb.power.domains", { CTL_HW, 9277 }, 2U, MB_CTLTYPE_STRING | MB_CTLFLAG_RD, "A",
      "Performance domain frequencies and budgets" },
    { "hw.dri.count", { CTL_HW, 9280 }, 2U, MB_CTLTYPE_UINT | MB_CTLFLAG_RD, "IU",
      "Number of native DRM devices" },
    { "dev.drm.0.name", { CTL_HW, 9285 }, 2U, MB_CTLTYPE_STRING | MB_CTLFLAG_RD, "A",
      "Primary DRM driver name" },
    { "hw.mb.accel.engines", { CTL_HW, 9286 }, 2U, MB_CTLTYPE_STRING | MB_CTLFLAG_RD, "A",
      "Active heterogeneous compute/display/media engines" },
    { "hw.mb.accel.zero_copy_handoffs", { CTL_HW, 9287 }, 2U, MB_CTLTYPE_U64 | MB_CTLFLAG_RD, "QU",
      "Zero-copy cross-engine dma-buf handoffs" },
    { "hw.mb.accel.cpu_copy_bytes", { CTL_HW, 9288 }, 2U, MB_CTLTYPE_U64 | MB_CTLFLAG_RD, "QU",
      "CPU bounce-copy bytes in heterogeneous pipeline" },
    { "hw.mb.accel.vpu_frames", { CTL_HW, 9289 }, 2U, MB_CTLTYPE_U64 | MB_CTLFLAG_RD, "QU",
      "Hardware VPU decoded frames" },
    { "hw.mb.accel.gpu_frames", { CTL_HW, 9290 }, 2U, MB_CTLTYPE_U64 | MB_CTLFLAG_RD, "QU",
      "GPU composited/rendered frames" },
    { "hw.mb.accel.disp_flips", { CTL_HW, 9291 }, 2U, MB_CTLTYPE_U64 | MB_CTLFLAG_RD, "QU",
      "Display DPU atomic page-flips" },
    { "hw.mb.accel.npu_jobs", { CTL_HW, 9292 }, 2U, MB_CTLTYPE_U64 | MB_CTLFLAG_RD, "QU",
      "NPU inference jobs completed" },
    { "hw.mb.accel.active_dmabufs", { CTL_HW, 9293 }, 2U, MB_CTLTYPE_UINT | MB_CTLFLAG_RD, "IU",
      "Active dma-buf buffer objects" },
    { "hw.mb.accel.active_fences", { CTL_HW, 9294 }, 2U, MB_CTLTYPE_UINT | MB_CTLFLAG_RD, "IU",
      "Active sync_file / engine fences" },
    { "hw.mb.accel.qos_tier", { CTL_HW, 9295 }, 2U, MB_CTLTYPE_UINT | MB_CTLFLAG_RD, "IU",
      "Current heterogeneous thermal QoS tier (0=nominal..3=clamp)" },
    { "hw.mb.accel.fps_cap", { CTL_HW, 9296 }, 2U, MB_CTLTYPE_UINT | MB_CTLFLAG_RD, "IU",
      "Current heterogeneous thermal frame-rate cap" },
    { "hw.mb.accel.fwfb_handed_over", { CTL_HW, 9297 }, 2U, MB_CTLTYPE_INT | MB_CTLFLAG_RD, "I",
      "Whether UEFI GOP simpledrm handed over to native display" },
    { "hw.mb.accel.last_unbind_ledger_rem", { CTL_HW, 9298 }, 2U, MB_CTLTYPE_UINT | MB_CTLFLAG_RD,
      "IU", "Remaining lease ledger entries after last engine unbind" },
    { "hw.snd.default_unit", { CTL_HW, 9300 }, 2U, MB_CTLTYPE_INT | MB_CTLFLAG_RD | MB_CTLFLAG_WR,
      "I", "Default OSS audio device unit" },
    { "hw.snd.verbose", { CTL_HW, 9301 }, 2U, MB_CTLTYPE_INT | MB_CTLFLAG_RD, "I",
      "OSS /dev/sndstat verbosity level" },
    { "hw.snd.maxautovchans", { CTL_HW, 9302 }, 2U, MB_CTLTYPE_INT | MB_CTLFLAG_RD, "I",
      "Maximum automatic virtual audio channels per device" },
    { "hw.mb.input.devices", { CTL_HW, 9310 }, 2U, MB_CTLTYPE_UINT | MB_CTLFLAG_RD, "IU",
      "Active /dev/input/eventN devices" },
    { "hw.mb.input.virtio_devices", { CTL_HW, 9311 }, 2U, MB_CTLTYPE_UINT | MB_CTLFLAG_RD, "IU",
      "Active VirtIO input devices" },
    { "hw.mb.input.usb_hid_devices", { CTL_HW, 9312 }, 2U, MB_CTLTYPE_UINT | MB_CTLFLAG_RD, "IU",
      "Active USB HID input devices" },
    { "hw.mb.input.total_events", { CTL_HW, 9313 }, 2U, MB_CTLTYPE_U64 | MB_CTLFLAG_RD, "QU",
      "Total input events delivered" },
    { "hw.mb.input.last_unbind_ledger_rem", { CTL_HW, 9314 }, 2U, MB_CTLTYPE_UINT | MB_CTLFLAG_RD,
      "IU", "Remaining lease ledger entries after last input unbind" },
    { "hw.mb.sound.devices", { CTL_HW, 9320 }, 2U, MB_CTLTYPE_UINT | MB_CTLFLAG_RD, "IU",
      "Active OSS PCM audio devices" },
    { "hw.mb.sound.virtio_snd", { CTL_HW, 9321 }, 2U, MB_CTLTYPE_UINT | MB_CTLFLAG_RD, "IU",
      "Active VirtIO Sound devices" },
    { "hw.mb.sound.hda", { CTL_HW, 9322 }, 2U, MB_CTLTYPE_UINT | MB_CTLFLAG_RD, "IU",
      "Active Intel HD Audio devices" },
    { "hw.mb.sound.usb_audio", { CTL_HW, 9323 }, 2U, MB_CTLTYPE_UINT | MB_CTLFLAG_RD, "IU",
      "Active USB Audio Class devices" },
    { "hw.mb.sound.frames_played", { CTL_HW, 9324 }, 2U, MB_CTLTYPE_U64 | MB_CTLFLAG_RD, "QU",
      "Total PCM audio frames played" },
    { "hw.mb.sound.frames_captured", { CTL_HW, 9325 }, 2U, MB_CTLTYPE_U64 | MB_CTLFLAG_RD, "QU",
      "Total PCM audio frames captured" },
    { "hw.mb.sound.last_unbind_ledger_rem", { CTL_HW, 9326 }, 2U, MB_CTLTYPE_UINT | MB_CTLFLAG_RD,
      "IU", "Remaining lease ledger entries after last sound unbind" },

    /* CTL_USER (8) */
    { "user.cs_path", { CTL_USER, USER_CS_PATH }, 2U, MB_CTLTYPE_STRING | MB_CTLFLAG_RD, "A",
      "Default PATH" },
    { "user.localbase", { CTL_USER, 9100 }, 2U, MB_CTLTYPE_STRING | MB_CTLFLAG_RD, "A",
      "Local software base directory" },

    /* Security / Jail (900 subtree) */
    { "security.jail.jailed", { 900, 1 }, 2U, MB_CTLTYPE_INT | MB_CTLFLAG_RD, "I",
      "Process in jail" },
    { "security.bsd.see_other_uids", { 900, 2 }, 2U, MB_CTLTYPE_INT | MB_CTLFLAG_RD, "I",
      "Unprivileged processes may see other UIDs" },
    { "security.bsd.see_other_gids", { 900, 3 }, 2U, MB_CTLTYPE_INT | MB_CTLFLAG_RD, "I",
      "Unprivileged processes may see other GIDs" },
    { "security.jail.list", { 900, 10, 3 }, 3U,
      MB_CTLTYPE_OPAQUE | MB_CTLFLAG_RD | MB_CTLFLAG_SKIP, "S,xprison", "List of active jails" },
};

static int oid_cmp(const int32_t *MB_NONNULL a, uint32_t alen, const int32_t *MB_NONNULL b,
                   uint32_t blen) {
    uint32_t n = (alen < blen) ? alen : blen;
    for (uint32_t i = 0U; i < n; i++) {
        if (a[i] < b[i]) {
            return -1;
        }
        if (a[i] > b[i]) {
            return 1;
        }
    }
    if (alen < blen) {
        return -1;
    }
    if (alen > blen) {
        return 1;
    }
    return 0;
}

static const sysctl_name_entry_t *MB_NULLABLE sysctl_find_by_oid(const int32_t *MB_NONNULL oid,
                                                                 uint32_t oidlen) {
    for (size_t i = 0U; i < MB_ARRAY_LEN(g_sysctl_names); i++) {
        if (g_sysctl_names[i].len == oidlen &&
            memcmp(g_sysctl_names[i].oid, oid, oidlen * sizeof(int32_t)) == 0) {
            return &g_sysctl_names[i];
        }
    }
    return nullptr;
}

static const sysctl_name_entry_t *MB_NULLABLE sysctl_find_next(const int32_t *MB_NULLABLE cur,
                                                               uint32_t curlen, bool noskip) {
    const sysctl_name_entry_t *best = nullptr;
    for (size_t i = 0U; i < MB_ARRAY_LEN(g_sysctl_names); i++) {
        const sysctl_name_entry_t *e = &g_sysctl_names[i];
        if (!noskip && (e->kind & MB_CTLFLAG_SKIP) != 0U) {
            continue;
        }
        if (cur != nullptr && curlen > 0U && oid_cmp(e->oid, e->len, cur, curlen) <= 0) {
            continue;
        }
        if (best == nullptr || oid_cmp(e->oid, e->len, best->oid, best->len) < 0) {
            best = e;
        }
    }
    return best;
}

/* ---------------- Mutable Host State ---------------- */

static uint32_t g_harvest_mask = 0x3ffU;
static atomic_uint_least64_t g_rand_seed = 0x9e3779b97f4a7c15ULL;

static void fill_random_bytes(uint8_t *MB_NONNULL dst, size_t len) {
    size_t i = 0U;
    while (i < len) {
        uint64_t x = atomic_load_explicit(&g_rand_seed, memory_order_relaxed) ^ arch_ticks_now();
        x ^= x >> 12;
        x ^= x << 25;
        x ^= x >> 27;
        atomic_store_explicit(&g_rand_seed, x, memory_order_relaxed);
        uint64_t val = x * 0x2545f4914f6cdd1dULL;
        size_t chunk = (len - i < 8U) ? (len - i) : 8U;
        memcpy(dst + i, &val, chunk);
        i += chunk;
    }
}

/* ---------------- kern.proc.* Projections ---------------- */

static void fill_one_kinfo_proc(mb_proc_t *MB_NONNULL p, struct kinfo_proc *MB_NONNULL kp) {
    memset(kp, 0, sizeof(*kp));
    kp->ki_structsize = (int)sizeof(*kp);
    kp->ki_layout = 0;
    kp->ki_pid = p->pid;
    kp->ki_ppid = p->ppid;
    kp->ki_pgid = p->pgrp;
    kp->ki_sid = p->sid;

    mb_cred_t *cr = mb_proc_get_cred(p);
    kp->ki_uid = cr->euid;
    kp->ki_ruid = cr->uid;
    kp->ki_svuid = cr->suid;
    kp->ki_rgid = cr->gid;
    kp->ki_svgid = cr->sgid;
    kp->ki_ngroups = (short)((cr->ngroups > KI_NGROUPS) ? KI_NGROUPS : cr->ngroups);
    for (int i = 0; i < kp->ki_ngroups; i++) {
        kp->ki_groups[i] = cr->groups[i];
    }
    kp->ki_jid = (int)cr->jail_id;
    size_t ll = strnlen(cr->login, sizeof(kp->ki_login) - 1U);
    memcpy(kp->ki_login, cr->login, ll);
    size_t lcl = strnlen(cr->loginclass, sizeof(kp->ki_loginclass) - 1U);
    memcpy(kp->ki_loginclass, cr->loginclass, lcl);
    mb_cred_release(cr);

    mb_spin_lock(&p->lock);
    enum mb_proc_state st = p->state;
    kp->ki_nice = (signed char)p->nice_val;
    kp->ki_numthreads = (int)(p->thread_count > 0U ? p->thread_count : 1U);
    kp->ki_tracer = p->tracer_pid;
    kp->ki_reaper = p->is_reaper ? p->pid : 1;
    kp->ki_tid = (p->main_pt != nullptr) ? (lwpid_t)p->main_pt->lwpid : (lwpid_t)(100000 + p->pid);
    memcpy(kp->ki_siglist.__bits, p->sigs.pending.bits, sizeof(p->sigs.pending.bits));
    memcpy(kp->ki_sigmask.__bits, p->sigs.blocked.bits, sizeof(p->sigs.blocked.bits));
    mb_tty_t *ctty = p->ctty;
    mb_spin_unlock(&p->lock);

    if (ctty != nullptr) {
        kp->ki_tdev = 0x100ULL;
        kp->ki_tdev_freebsd11 = 0x100U;
        kp->ki_tpgid = mb_tty_get_pgrp(ctty);
        kp->ki_tsid = p->sid;
        kp->ki_kiflag |= KI_CTTY;
    } else {
        kp->ki_tdev = (uint64_t)-1;
        kp->ki_tdev_freebsd11 = (uint32_t)-1;
    }

    if (p->sid == p->pid) {
        kp->ki_kiflag |= KI_SLEADER;
    }
    kp->ki_sflag = PS_INMEM;
    kp->ki_flag = P_INMEM;
    switch (st) {
    case MB_PROC_MAKING:
        kp->ki_stat = SIDL;
        break;
    case MB_PROC_ALIVE:
        kp->ki_stat = (p == mb_current_proc()) ? SRUN : SSLEEP;
        break;
    case MB_PROC_STOPPED:
        kp->ki_stat = SSTOP;
        break;
    case MB_PROC_EXITING:
    case MB_PROC_ZOMBIE:
    case MB_PROC_GONE:
        kp->ki_stat = SZOMB;
        break;
    }
    kp->ki_size = 4ULL * 1024ULL * 1024ULL;
    kp->ki_rssize = 64;
    kp->ki_tsize = 16;
    kp->ki_dsize = 32;
    kp->ki_ssize = 16;
    kp->ki_start.tv_sec = 1766800000LL;
    kp->ki_start.tv_usec = 0;

    size_t cl = strnlen(p->comm, sizeof(kp->ki_comm) - 1U);
    memcpy(kp->ki_comm, p->comm, cl);
    memcpy(kp->ki_tdname, p->comm, (cl < sizeof(kp->ki_tdname) - 1U) ? cl : sizeof(kp->ki_tdname) - 1U);
    memcpy(kp->ki_emul, "FreeBSD ELF64", 14U);
    if (kp->ki_stat == SSLEEP) {
        memcpy(kp->ki_wmesg, "wait", 5U);
    }
}

typedef struct {
    int32_t subop;
    int32_t arg;
    struct kinfo_proc *MB_NULLABLE out;
    size_t cap;
    size_t count;
} kp_collect_ctx_t;

static bool kp_collect_cb(mb_proc_t *MB_NONNULL proc, void *MB_NULLABLE vctx) {
    kp_collect_ctx_t *c = (kp_collect_ctx_t *)vctx;
    if (c == nullptr) {
        return false;
    }
    bool match = false;
    int32_t base = c->subop & ~KERN_PROC_INC_THREAD;
    switch (base) {
    case KERN_PROC_ALL:
    case KERN_PROC_PROC:
        match = true;
        break;
    case KERN_PROC_PID:
        match = (proc->pid == c->arg);
        break;
    case KERN_PROC_PGRP:
        match = (proc->pgrp == c->arg);
        break;
    case KERN_PROC_SESSION:
        match = (proc->sid == c->arg);
        break;
    case KERN_PROC_TTY:
        mb_spin_lock(&proc->lock);
        match = (proc->ctty != nullptr);
        mb_spin_unlock(&proc->lock);
        break;
    case KERN_PROC_UID: {
        mb_cred_t *cr = mb_proc_get_cred(proc);
        match = (cr->euid == (uint32_t)c->arg);
        mb_cred_release(cr);
        break;
    }
    case KERN_PROC_RUID: {
        mb_cred_t *cr = mb_proc_get_cred(proc);
        match = (cr->uid == (uint32_t)c->arg);
        mb_cred_release(cr);
        break;
    }
    default:
        match = true;
        break;
    }
    if (!match) {
        return true;
    }
    if (c->out != nullptr && c->count < c->cap) {
        fill_one_kinfo_proc(proc, &c->out[c->count]);
    }
    c->count++;
    return true;
}

[[gnu::noinline]] static mb_errno_t sysctl_kern_proc_filedesc(mb_proc_t *MB_NONNULL target,
                                                              uint64_t oldp, uint64_t oldlenp) {
    if (target->fds == nullptr) {
        return sysctl_out_bytes(oldp, oldlenp, nullptr, 0U);
    }
    struct kinfo_file *kf =
        (struct kinfo_file *)mb_kmalloc(sizeof(*kf), alignof(struct kinfo_file));
    if (kf == nullptr) {
        return MB_ENOMEM;
    }

    size_t cap = 0U;
    if (oldlenp != 0ULL) {
        mb_errno_t err = arch_copyin(oldlenp, &cap, sizeof(cap));
        if (mb_is_err(err)) {
            mb_kfree(kf, sizeof(*kf), alignof(struct kinfo_file));
            return err;
        }
    }

    size_t off = 0U;
    mb_errno_t err = MB_OK;
    for (int fd = 0; fd < (int)MB_MAX_FDS; fd++) {
        mb_file_t *f = nullptr;
        uint32_t fdfl = 0U;
        if (!mb_fd_snapshot(target->fds, fd, &f, &fdfl, nullptr) || f == nullptr) {
            continue;
        }
        memset(kf, 0, sizeof(*kf));
        kf->kf_fd = fd;
        kf->kf_ref_count = 1;
        mb_spin_lock(&f->lock);
        kf->kf_offset = (int64_t)f->offset;
        mb_spin_unlock(&f->lock);

        char pathbuf[256] = {};
        switch (f->kind) {
        case MB_FILE_VNODE:
            kf->kf_type = KF_TYPE_VNODE;
            if (f->vnode != nullptr) {
                (void)mb_vfs_realpath(f->vnode, pathbuf, sizeof(pathbuf));
            }
            break;
        case MB_FILE_TTY:
            kf->kf_type = KF_TYPE_VNODE;
            if (f->tty != nullptr) {
                const char *dn = mb_tty_dev_name(f->tty);
                memcpy(pathbuf, "/dev/", 5U);
                size_t dl = strnlen(dn, sizeof(pathbuf) - 6U);
                memcpy(pathbuf + 5U, dn, dl);
                pathbuf[5U + dl] = '\0';
            }
            break;
        case MB_FILE_PTY_MASTER:
            kf->kf_type = KF_TYPE_PTS;
            break;
        case MB_FILE_PIPE:
            kf->kf_type = KF_TYPE_PIPE;
            break;
        case MB_FILE_KQUEUE:
            kf->kf_type = KF_TYPE_KQUEUE;
            break;
        case MB_FILE_INOTIFY:
            kf->kf_type = KF_TYPE_INOTIFY;
            break;
        case MB_FILE_BPF:
            kf->kf_type = KF_TYPE_VNODE;
            memcpy(pathbuf, "/dev/bpf", 9U);
            break;
        case MB_FILE_SOCKET:
            kf->kf_type = KF_TYPE_SOCKET;
            if (f->socket != nullptr) {
                kf->kf_sock_domain = mb_sock_domain(f->socket);
                kf->kf_sock_type = mb_sock_type(f->socket);
                kf->kf_un.kf_sock.kf_sock_pcb = mb_sock_serial(f->socket);
            }
            break;
        case MB_FILE_PROCDESC:
            kf->kf_type = KF_TYPE_PROCDESC;
            kf->kf_un.kf_proc.kf_pid = f->procdesc_pid;
            break;
        case MB_FILE_JAIL:
            kf->kf_type = KF_TYPE_JAILDESC;
            break;
        case MB_FILE_AUDITPIPE:
            kf->kf_type = KF_TYPE_VNODE;
            memcpy(pathbuf, "/dev/auditpipe", 15U);
            break;
        case MB_FILE_PF:
            kf->kf_type = KF_TYPE_VNODE;
            memcpy(pathbuf, "/dev/pf", 8U);
            break;
        case MB_FILE_TUNTAP:
            kf->kf_type = KF_TYPE_VNODE;
            memcpy(pathbuf, "/dev/tun", 9U);
            break;
        case MB_FILE_SHM:
            kf->kf_type = KF_TYPE_SHM;
            break;
        case MB_FILE_DRM:
        case MB_FILE_MEDIA:
        case MB_FILE_NPU:
        case MB_FILE_EVDEV:
        case MB_FILE_DSP:
        case MB_FILE_MIXER:
            kf->kf_type = KF_TYPE_VNODE;
            if (f->vnode != nullptr) {
                (void)mb_vfs_realpath(f->vnode, pathbuf, sizeof(pathbuf));
            }
            break;
        case MB_FILE_DMABUF:
            kf->kf_type = KF_TYPE_SHM;
            memcpy(pathbuf, "dma-buf", 8U);
            break;
        case MB_FILE_SYNC_FILE:
            kf->kf_type = KF_TYPE_KQUEUE;
            memcpy(pathbuf, "sync_file", 10U);
            break;
        }
        mb_file_release(f);

        size_t plen = strnlen(pathbuf, sizeof(pathbuf) - 1U);
        memcpy(kf->kf_path, pathbuf, plen + 1U);
        size_t rec_sz = (offsetof(struct kinfo_file, kf_path) + plen + 1U + 7U) & ~7U;
        kf->kf_structsize = (int)rec_sz;

        if (oldp != 0ULL && off + rec_sz <= cap) {
            err = arch_copyout(kf, oldp + off, rec_sz);
            if (mb_is_err(err)) {
                break;
            }
        }
        off += rec_sz;
    }

    mb_kfree(kf, sizeof(*kf), alignof(struct kinfo_file));
    if (mb_is_err(err)) {
        return err;
    }
    if (oldlenp != 0ULL) {
        size_t out_len = (oldp == 0ULL) ? off : ((off < cap) ? off : cap);
        err = arch_copyout(&out_len, oldlenp, sizeof(out_len));
        if (mb_is_err(err)) {
            return err;
        }
    }
    return (oldp != 0ULL && cap < off) ? MB_ENOMEM : MB_OK;
}

[[gnu::noinline]] static mb_errno_t sysctl_kern_proc_vmmap(mb_proc_t *MB_NONNULL target,
                                                           uint64_t oldp, uint64_t oldlenp,
                                                           mb_sleepable_t *MB_NONNULL ctx)
    MB_REQUIRES(ctx) {
    if (target->vmspace == nullptr) {
        return sysctl_out_bytes(oldp, oldlenp, nullptr, 0U);
    }
    struct kinfo_vmentry *kv =
        (struct kinfo_vmentry *)mb_kmalloc(sizeof(*kv), alignof(struct kinfo_vmentry));
    if (kv == nullptr) {
        return MB_ENOMEM;
    }

    size_t cap = 0U;
    if (oldlenp != 0ULL) {
        mb_errno_t err = arch_copyin(oldlenp, &cap, sizeof(cap));
        if (mb_is_err(err)) {
            mb_kfree(kv, sizeof(*kv), alignof(struct kinfo_vmentry));
            return err;
        }
    }

    /* Snapshot map entries first so we don't call arch_copyout under vmspace->lock. */
    mb_map_entry_t *snap = (mb_map_entry_t *)mb_kmalloc(64U * sizeof(*snap), alignof(mb_map_entry_t));
    if (snap == nullptr) {
        mb_kfree(kv, sizeof(*kv), alignof(struct kinfo_vmentry));
        return MB_ENOMEM;
    }
    size_t nent = 0U;
    mb_sharedlock_rlock(&target->vmspace->lock, ctx);
    for (mb_map_node_t *n = mb_map_first(&target->vmspace->map); n != nullptr && nent < 64U;
         n = mb_map_next(n)) {
        snap[nent++] = n->entry;
    }
    mb_sharedlock_runlock(&target->vmspace->lock);

    size_t off = 0U;
    mb_errno_t err = MB_OK;
    for (size_t i = 0U; i < nent; i++) {
        memset(kv, 0, sizeof(*kv));
        kv->kve_type = KVME_TYPE_SWAP;
        kv->kve_start = snap[i].start;
        kv->kve_end = snap[i].end;
        kv->kve_offset = snap[i].offset;
        if ((snap[i].prot & MB_VM_PROT_READ) != 0U) {
            kv->kve_protection |= KVME_PROT_READ;
        }
        if ((snap[i].prot & MB_VM_PROT_WRITE) != 0U) {
            kv->kve_protection |= KVME_PROT_WRITE;
        }
        if ((snap[i].prot & MB_VM_PROT_EXEC) != 0U) {
            kv->kve_protection |= KVME_PROT_EXEC;
        }
        kv->kve_resident = (int)((snap[i].end - snap[i].start) / 4096ULL);
        kv->kve_ref_count = 1;
        size_t rec_sz = (offsetof(struct kinfo_vmentry, kve_path) + 1U + 7U) & ~7U;
        kv->kve_structsize = (int)rec_sz;

        if (oldp != 0ULL && off + rec_sz <= cap) {
            err = arch_copyout(kv, oldp + off, rec_sz);
            if (mb_is_err(err)) {
                break;
            }
        }
        off += rec_sz;
    }

    mb_kfree(snap, 64U * sizeof(*snap), alignof(mb_map_entry_t));
    mb_kfree(kv, sizeof(*kv), alignof(struct kinfo_vmentry));
    if (mb_is_err(err)) {
        return err;
    }
    if (oldlenp != 0ULL) {
        size_t out_len = (oldp == 0ULL) ? off : ((off < cap) ? off : cap);
        err = arch_copyout(&out_len, oldlenp, sizeof(out_len));
        if (mb_is_err(err)) {
            return err;
        }
    }
    return (oldp != 0ULL && cap < off) ? MB_ENOMEM : MB_OK;
}

[[gnu::noinline]] static mb_errno_t sysctl_kern_proc(mb_proc_t *MB_NONNULL cur,
                                                     const int32_t *MB_NONNULL oid, uint32_t oidlen,
                                                     uint64_t oldp, uint64_t oldlenp, uint64_t newp,
                                                     size_t newlen, mb_sleepable_t *MB_NONNULL ctx)
    MB_REQUIRES(ctx) {
    if (oidlen < 3U) {
        return MB_ENOENT;
    }
    int32_t sub = oid[2];
    int32_t arg = (oidlen >= 4U) ? oid[3] : 0;

    if (sub == KERN_PROC_ARGS || sub == KERN_PROC_PATHNAME || sub == KERN_PROC_FILEDESC ||
        sub == KERN_PROC_VMMAP || sub == KERN_PROC_UMASK || sub == KERN_PROC_CWD ||
        sub == KERN_PROC_NFDS || sub == KERN_PROC_OSREL || sub == KERN_PROC_SV_NAME ||
        sub == KERN_PROC_GROUPS) {
        mb_proc_t *target = nullptr;
        if (arg == -1 || arg == 0 || arg == cur->pid) {
            mb_proc_retain(cur);
            target = cur;
        } else {
            mb_cred_t *vc = mb_proc_get_cred(cur);
            target = mb_proc_find_visible(vc, arg);
            mb_cred_release(vc);
        }
        if (target == nullptr) {
            return MB_ESRCH;
        }

        mb_errno_t err = MB_OK;
        if (sub == KERN_PROC_ARGS) {
            if (newp != 0ULL && newlen > 0U && target == cur) {
                size_t cl = (newlen < MB_PROC_ARGS_CAP - 1U) ? newlen : (MB_PROC_ARGS_CAP - 1U);
                char *nbuf = (char *)mb_kmalloc(MB_PROC_ARGS_CAP, 16U);
                if (nbuf != nullptr) {
                    memset(nbuf, 0, MB_PROC_ARGS_CAP);
                    if (mb_is_ok(arch_copyin(newp, nbuf, cl))) {
                        mb_spin_lock(&target->lock);
                        memcpy(target->args_flat, nbuf, cl + 1U);
                        target->args_flat_len = cl + 1U;
                        mb_spin_unlock(&target->lock);
                    }
                    mb_kfree(nbuf, MB_PROC_ARGS_CAP, 16U);
                }
            }
            char *abuf = (char *)mb_kmalloc(MB_PROC_ARGS_CAP, 16U);
            if (abuf == nullptr) {
                err = MB_ENOMEM;
            } else {
                mb_spin_lock(&target->lock);
                size_t alen = target->args_flat_len;
                if (alen == 0U) {
                    alen = strnlen(target->comm, sizeof(target->comm) - 1U) + 1U;
                    memcpy(abuf, target->comm, alen);
                } else {
                    if (alen > MB_PROC_ARGS_CAP) {
                        alen = MB_PROC_ARGS_CAP;
                    }
                    memcpy(abuf, target->args_flat, alen);
                }
                mb_spin_unlock(&target->lock);
                err = sysctl_out_bytes(oldp, oldlenp, abuf, alen);
                mb_kfree(abuf, MB_PROC_ARGS_CAP, 16U);
            }
        } else if (sub == KERN_PROC_PATHNAME) {
            err = sysctl_out_str(oldp, oldlenp, target->exec_path[0] != '\0' ? target->exec_path : target->comm);
        } else if (sub == KERN_PROC_FILEDESC) {
            err = sysctl_kern_proc_filedesc(target, oldp, oldlenp);
        } else if (sub == KERN_PROC_VMMAP) {
            err = sysctl_kern_proc_vmmap(target, oldp, oldlenp, ctx);
        } else if (sub == KERN_PROC_UMASK) {
            mb_spin_lock(&target->lock);
            uint16_t um = (uint16_t)target->umask;
            mb_spin_unlock(&target->lock);
            err = sysctl_out_bytes(oldp, oldlenp, &um, sizeof(um));
        } else if (sub == KERN_PROC_OSREL) {
            err = sysctl_out_i32(oldp, oldlenp, 1600000);
        } else if (sub == KERN_PROC_SV_NAME) {
            err = sysctl_out_str(oldp, oldlenp, "FreeBSD ELF64");
        } else if (sub == KERN_PROC_NFDS) {
            int nf = 0;
            if (target->fds != nullptr) {
                for (int fd = 0; fd < (int)MB_MAX_FDS; fd++) {
                    mb_file_t *f = nullptr;
                    if (mb_fd_snapshot(target->fds, fd, &f, nullptr, nullptr) && f != nullptr) {
                        nf++;
                        mb_file_release(f);
                    }
                }
            }
            err = sysctl_out_i32(oldp, oldlenp, nf);
        } else if (sub == KERN_PROC_GROUPS) {
            mb_cred_t *tc = mb_proc_get_cred(target);
            gid_t gs[MB_MAX_GROUPS] = {};
            for (size_t i = 0U; i < tc->ngroups; i++) {
                gs[i] = tc->groups[i];
            }
            err = sysctl_out_bytes(oldp, oldlenp, gs, tc->ngroups * sizeof(gid_t));
            mb_cred_release(tc);
        } else if (sub == KERN_PROC_CWD) {
            struct kinfo_file *kf =
                (struct kinfo_file *)mb_kmalloc(sizeof(*kf), alignof(struct kinfo_file));
            if (kf == nullptr) {
                err = MB_ENOMEM;
            } else {
                memset(kf, 0, sizeof(*kf));
                kf->kf_fd = KF_FD_TYPE_CWD;
                kf->kf_type = KF_TYPE_VNODE;
                mb_vnode_t *cwd = mb_proc_get_cwd(target);
                if (cwd != nullptr) {
                    (void)mb_vfs_realpath(cwd, kf->kf_path, 256U);
                    mb_vnode_release(cwd);
                } else {
                    memcpy(kf->kf_path, "/", 2U);
                }
                size_t plen = strnlen(kf->kf_path, 255U);
                size_t rec_sz = (offsetof(struct kinfo_file, kf_path) + plen + 1U + 7U) & ~7U;
                kf->kf_structsize = (int)rec_sz;
                err = sysctl_out_bytes(oldp, oldlenp, kf, rec_sz);
                mb_kfree(kf, sizeof(*kf), alignof(struct kinfo_file));
            }
        }
        mb_proc_release(target);
        return err;
    }

    /* List of struct kinfo_proc */
    constexpr size_t MAX_KP = 64U;
    struct kinfo_proc *arr =
        (struct kinfo_proc *)mb_kmalloc(MAX_KP * sizeof(*arr), alignof(struct kinfo_proc));
    if (arr == nullptr) {
        return MB_ENOMEM;
    }
    kp_collect_ctx_t c = {
        .subop = sub,
        .arg = arg,
        .out = arr,
        .cap = MAX_KP,
        .count = 0U,
    };
    mb_cred_t *vc = mb_proc_get_cred(cur);
    mb_proc_for_each_visible(vc, kp_collect_cb, &c);
    mb_cred_release(vc);

    size_t n = (c.count < MAX_KP) ? c.count : MAX_KP;
    mb_errno_t err = sysctl_out_bytes(oldp, oldlenp, arr, n * sizeof(struct kinfo_proc));
    mb_kfree(arr, MAX_KP * sizeof(*arr), alignof(struct kinfo_proc));
    return err;
}

/* ---------------- kern.file (struct xfile) ---------------- */

typedef struct {
    struct xfile *MB_NONNULL out;
    size_t cap;
    size_t count;
} xfile_collect_ctx_t;

static bool xfile_collect_cb(mb_proc_t *MB_NONNULL proc, void *MB_NULLABLE vctx) {
    xfile_collect_ctx_t *c = (xfile_collect_ctx_t *)vctx;
    if (c == nullptr || proc->fds == nullptr) {
        return true;
    }
    mb_cred_t *cr = mb_proc_get_cred(proc);
    uid_t uid = cr->euid;
    mb_cred_release(cr);

    for (int fd = 0; fd < (int)MB_MAX_FDS && c->count < c->cap; fd++) {
        mb_file_t *f = nullptr;
        if (!mb_fd_snapshot(proc->fds, fd, &f, nullptr, nullptr) || f == nullptr) {
            continue;
        }
        struct xfile *xf = &c->out[c->count++];
        memset(xf, 0, sizeof(*xf));
        xf->xf_size = sizeof(*xf);
        xf->xf_pid = proc->pid;
        xf->xf_uid = uid;
        xf->xf_fd = fd;
        xf->xf_file = (kvaddr_t)(uintptr_t)f;
        xf->xf_count = 1;
        switch (f->kind) {
        case MB_FILE_VNODE:
        case MB_FILE_TTY:
            xf->xf_type = DTYPE_VNODE;
            xf->xf_vnode = (kvaddr_t)(uintptr_t)f->vnode;
            break;
        case MB_FILE_SOCKET:
            xf->xf_type = DTYPE_SOCKET;
            xf->xf_data = (f->socket != nullptr) ? mb_sock_serial(f->socket) : 0ULL;
            break;
        case MB_FILE_PIPE:
            xf->xf_type = DTYPE_PIPE;
            break;
        case MB_FILE_KQUEUE:
            xf->xf_type = DTYPE_KQUEUE;
            break;
        case MB_FILE_PTY_MASTER:
            xf->xf_type = DTYPE_PTS;
            break;
        case MB_FILE_PROCDESC:
            xf->xf_type = DTYPE_PROCDESC;
            break;
        case MB_FILE_JAIL:
            xf->xf_type = DTYPE_JAILDESC;
            break;
        case MB_FILE_AUDITPIPE:
        case MB_FILE_PF:
        case MB_FILE_TUNTAP:
            xf->xf_type = DTYPE_VNODE;
            break;
        case MB_FILE_SHM:
            xf->xf_type = DTYPE_SHM;
            break;
        case MB_FILE_INOTIFY:
            xf->xf_type = DTYPE_INOTIFY;
            break;
        case MB_FILE_BPF:
        case MB_FILE_DRM:
        case MB_FILE_MEDIA:
        case MB_FILE_NPU:
        case MB_FILE_EVDEV:
        case MB_FILE_DSP:
        case MB_FILE_MIXER:
            xf->xf_type = DTYPE_VNODE;
            break;
        case MB_FILE_DMABUF:
            xf->xf_type = DTYPE_SHM;
            break;
        case MB_FILE_SYNC_FILE:
            xf->xf_type = DTYPE_KQUEUE;
            break;
        }
        mb_file_release(f);
    }
    return c->count < c->cap;
}

[[gnu::noinline]] static mb_errno_t sysctl_kern_file(mb_proc_t *MB_NONNULL cur, uint64_t oldp,
                                                     uint64_t oldlenp) {
    constexpr size_t MAX_XF = 128U;
    struct xfile *arr = (struct xfile *)mb_kmalloc(MAX_XF * sizeof(*arr), alignof(struct xfile));
    if (arr == nullptr) {
        return MB_ENOMEM;
    }
    xfile_collect_ctx_t c = { .out = arr, .cap = MAX_XF, .count = 0U };
    mb_cred_t *vc = mb_proc_get_cred(cur);
    mb_proc_for_each_visible(vc, xfile_collect_cb, &c);
    mb_cred_release(vc);
    mb_errno_t err = sysctl_out_bytes(oldp, oldlenp, arr, c.count * sizeof(struct xfile));
    mb_kfree(arr, MAX_XF * sizeof(*arr), alignof(struct xfile));
    return err;
}

/* ---------------- hw.bus.devices (devinfo) ---------------- */

static void append_udev_field(char *MB_NONNULL buf, size_t cap, size_t *MB_NONNULL pos,
                              const char *MB_NONNULL s) {
    size_t l = strnlen(s, 127U);
    if (*pos + l + 1U < cap) {
        memcpy(buf + *pos, s, l);
        buf[*pos + l] = '\0';
        *pos += l + 1U;
    }
}

static void fill_udev(struct u_device *MB_NONNULL d, uintptr_t handle, uintptr_t parent,
                      const char *MB_NONNULL name, const char *MB_NONNULL desc,
                      const char *MB_NONNULL drv, const char *MB_NONNULL pnp,
                      const char *MB_NONNULL loc) {
    memset(d, 0, sizeof(*d));
    d->dv_handle = handle;
    d->dv_parent = parent;
    d->dv_flags = DF_ENABLED | DF_ATTACHED_ONCE;
    d->dv_state = DS_ATTACHED;
    size_t pos = 0U;
    append_udev_field(d->dv_fields, sizeof(d->dv_fields), &pos, name);
    append_udev_field(d->dv_fields, sizeof(d->dv_fields), &pos, desc);
    append_udev_field(d->dv_fields, sizeof(d->dv_fields), &pos, drv);
    append_udev_field(d->dv_fields, sizeof(d->dv_fields), &pos, pnp);
    append_udev_field(d->dv_fields, sizeof(d->dv_fields), &pos, loc);
}

[[gnu::noinline]] static mb_errno_t sysctl_hw_bus_devices(const int32_t *MB_NONNULL oid,
                                                          uint32_t oidlen, uint64_t oldp,
                                                          uint64_t oldlenp) {
    constexpr size_t MAX_DEV = 48U;
    struct u_device *devs =
        (struct u_device *)mb_kmalloc(MAX_DEV * sizeof(*devs), alignof(struct u_device));
    if (devs == nullptr) {
        return MB_ENOMEM;
    }
    size_t n = 0U;
    fill_udev(&devs[n++], 1U, 0U, "root0", "System root bus", "root", "", "");
    fill_udev(&devs[n++], 2U, 1U, "nexus0", "ModernBSD Nexus", "nexus", "", "");
#if defined(__riscv)
    fill_udev(&devs[n++], 3U, 2U, "ofwbus0", "Open Firmware Device Tree", "ofwbus", "", "");
#else
    fill_udev(&devs[n++], 3U, 2U, "acpi0", "ACPI Bus", "acpi", "", "");
#endif
    fill_udev(&devs[n++], 4U, 3U, "uart0", "Serial Console UART", "uart", "", "");
    fill_udev(&devs[n++], 5U, 3U, "pcib0", "PCIe ECAM Host Bridge", "pcib", "", "");
    fill_udev(&devs[n++], 6U, 5U, "pci0", "PCI bus", "pci", "", "");

    uintptr_t next_h = 10U;
    size_t npci = mb_pci_dev_count();
    for (size_t i = 0U; i < npci && n < MAX_DEV; i++) {
        const mb_pci_dev_t *pd = mb_pci_dev_get(i);
        if (pd == nullptr || strcmp(pd->driver_name, "none") == 0 ||
            strcmp(pd->driver_name, "hostb") == 0) {
            continue;
        }
        char name[32];
        char pnp[64];
        char loc[48];
        mb_snprintf(name, sizeof(name), "%s%u", pd->driver_name, (unsigned int)pd->driver_unit);
        mb_snprintf(pnp, sizeof(pnp), "vendor=0x%04x device=0x%04x class=0x%02x%02x%02x",
                    (unsigned int)pd->vendor_id, (unsigned int)pd->device_id,
                    (unsigned int)pd->class_code, (unsigned int)pd->subclass,
                    (unsigned int)pd->progif);
        mb_snprintf(loc, sizeof(loc), "bus=%u slot=%u function=%u", (unsigned int)pd->bus,
                    (unsigned int)pd->dev, (unsigned int)pd->func);
        fill_udev(&devs[n++], next_h++, 6U, name, name, pd->driver_name, pnp, loc);
    }

    mb_errno_t err = MB_ENOENT;
    if (oidlen >= 4U) {
        /* libdevinfo queries hw.bus.devices.<gen>.<idx> one struct u_device at a time. */
        int32_t gen = oid[2];
        int32_t idx = oid[3];
        if (gen != 1) {
            err = MB_EINVAL;
        } else if (idx >= 0 && (size_t)idx < n) {
            err = sysctl_out_bytes(oldp, oldlenp, &devs[idx], sizeof(struct u_device));
        } else {
            err = MB_ENOENT;
        }
    } else {
        err = sysctl_out_bytes(oldp, oldlenp, devs, n * sizeof(struct u_device));
    }
    mb_kfree(devs, MAX_DEV * sizeof(*devs), alignof(struct u_device));
    return err;
}

/* ---------------- net.local.*.pcblist & net.routetable ---------------- */

[[gnu::noinline]] static mb_errno_t sysctl_unix_pcblist(int stype, uint64_t oldp,
                                                        uint64_t oldlenp) {
    mb_unix_pcb_info_t *info =
        (mb_unix_pcb_info_t *)mb_kmalloc(64U * sizeof(*info), alignof(mb_unix_pcb_info_t));
    if (info == nullptr) {
        return MB_ENOMEM;
    }
    size_t n = mb_unix_list_pcbs(stype, info, 64U);
    size_t total = sizeof(struct xunpgen) + n * sizeof(struct xunpcb) + sizeof(struct xunpgen);
    uint8_t *buf = (uint8_t *)mb_kmalloc(total, 16U);
    if (buf == nullptr) {
        mb_kfree(info, 64U * sizeof(*info), alignof(mb_unix_pcb_info_t));
        return MB_ENOMEM;
    }
    memset(buf, 0, total);

    struct xunpgen gen = {
        .xug_len = sizeof(struct xunpgen),
        .xug_count = (u_int)n,
        .xug_gen = 1U,
        .xug_sogen = 1U,
    };
    memcpy(buf, &gen, sizeof(gen));
    size_t off = sizeof(gen);
    for (size_t i = 0U; i < n; i++) {
        struct xunpcb xu = {};
        xu.xu_len = sizeof(xu);
        xu.xu_unpp = info[i].serial;
        xu.unp_conn = info[i].peer_serial;
        xu.unp_gencnt = 1U;
        if (info[i].path[0] != '\0') {
            xu.xu_addr.sun_family = AF_UNIX;
            size_t pl = strnlen(info[i].path, sizeof(xu.xu_addr.sun_path) - 1U);
            memcpy(xu.xu_addr.sun_path, info[i].path, pl);
            xu.xu_addr.sun_len = (unsigned char)(2U + pl + 1U);
        }
        xu.xu_socket.xso_len = sizeof(xu.xu_socket);
        xu.xu_socket.xso_so = info[i].serial;
        xu.xu_socket.so_pcb = info[i].serial;
        xu.xu_socket.so_type = (short)info[i].sock_type;
        xu.xu_socket.xso_family = AF_UNIX;
        xu.xu_socket.so_rcv.sb_cc = (uint32_t)info[i].rcv_cc;
        xu.xu_socket.so_snd.sb_cc = (uint32_t)info[i].snd_cc;
        memcpy(buf + off, &xu, sizeof(xu));
        off += sizeof(xu);
    }
    memcpy(buf + off, &gen, sizeof(gen));

    mb_errno_t err = sysctl_out_bytes(oldp, oldlenp, buf, total);
    mb_kfree(buf, total, 16U);
    mb_kfree(info, 64U * sizeof(*info), alignof(mb_unix_pcb_info_t));
    return err;
}

static size_t rt_roundup(size_t l) {
    return (l == 0U) ? sizeof(long) : ((l + sizeof(long) - 1U) & ~(sizeof(long) - 1U));
}

static void fill_xinpcb(struct xinpcb *MB_NONNULL xi, const mb_inet_pcb_info_t *MB_NONNULL p) {
    memset(xi, 0, sizeof(*xi));
    xi->xi_len = sizeof(*xi);
    xi->xi_socket.xso_len = sizeof(xi->xi_socket);
    xi->xi_socket.xso_so = p->serial;
    xi->xi_socket.so_pcb = p->serial;
    xi->xi_socket.so_type = (p->proto == MB_IPPROTO_TCP) ? SOCK_STREAM : SOCK_DGRAM;
    xi->xi_socket.xso_protocol = (short)p->proto;
    xi->xi_socket.xso_family = (short)p->domain;
    xi->xi_socket.so_rcv.sb_cc = (uint32_t)p->rcv_cc;
    xi->xi_socket.so_snd.sb_cc = (uint32_t)p->snd_cc;
    xi->inp_gencnt = 1U;
    xi->inp_ip_p = (uint8_t)p->proto;
    xi->inp_inc.inc_lport = (uint16_t)((p->lport >> 8) | (p->lport << 8));
    xi->inp_inc.inc_fport = (uint16_t)((p->fport >> 8) | (p->fport << 8));
    if (p->domain == MB_AF_INET6) {
        xi->inp_vflag = INP_IPV6 | INP_IPV6PROTO;
        xi->inp_inc.inc_flags = INC_ISIPV6;
        memcpy(&xi->inp_inc.inc6_laddr, p->laddr6, 16U);
        memcpy(&xi->inp_inc.inc6_faddr, p->faddr6, 16U);
    } else {
        xi->inp_vflag = INP_IPV4;
        xi->inp_inc.inc_laddr.s_addr = p->laddr4;
        xi->inp_inc.inc_faddr.s_addr = p->faddr4;
    }
}

[[gnu::noinline]] static mb_errno_t sysctl_inet_pcblist(int proto, uint64_t oldp,
                                                        uint64_t oldlenp) {
    mb_inet_pcb_info_t *info =
        (mb_inet_pcb_info_t *)mb_kmalloc(64U * sizeof(*info), alignof(mb_inet_pcb_info_t));
    if (info == nullptr) {
        return MB_ENOMEM;
    }
    size_t n = mb_inet_list_pcbs(proto, info, 64U);
    size_t elem_sz = (proto == MB_IPPROTO_TCP) ? sizeof(struct xtcpcb) : sizeof(struct xinpcb);
    size_t total = sizeof(struct xinpgen) + n * elem_sz + sizeof(struct xinpgen);
    uint8_t *buf = (uint8_t *)mb_kmalloc(total, 16U);
    if (buf == nullptr) {
        mb_kfree(info, 64U * sizeof(*info), alignof(mb_inet_pcb_info_t));
        return MB_ENOMEM;
    }
    memset(buf, 0, total);
    struct xinpgen gen = {
        .xig_len = sizeof(struct xinpgen),
        .xig_count = (u_int)n,
        .xig_gen = 1U,
        .xig_sogen = 1U,
    };
    memcpy(buf, &gen, sizeof(gen));
    size_t off = sizeof(gen);
    for (size_t i = 0U; i < n; i++) {
        if (proto == MB_IPPROTO_TCP) {
            struct xtcpcb xt = {};
            xt.xt_len = sizeof(xt);
            fill_xinpcb(&xt.xt_inp, &info[i]);
            memcpy(xt.xt_stack, "freebsd", 8U);
            const char *cc = mb_net_get_default_tcp_cc(mb_netstack_default());
            size_t cl = strnlen(cc, sizeof(xt.xt_cc) - 1U);
            memcpy(xt.xt_cc, cc, cl + 1U);
            xt.t_state = (int32_t)info[i].tcp_state;
            xt.t_maxseg = 1460U;
            memcpy(buf + off, &xt, sizeof(xt));
            off += sizeof(xt);
        } else {
            struct xinpcb xi = {};
            fill_xinpcb(&xi, &info[i]);
            memcpy(buf + off, &xi, sizeof(xi));
            off += sizeof(xi);
        }
    }
    memcpy(buf + off, &gen, sizeof(gen));
    mb_errno_t err = sysctl_out_bytes(oldp, oldlenp, buf, total);
    mb_kfree(buf, total, 16U);
    mb_kfree(info, 64U * sizeof(*info), alignof(mb_inet_pcb_info_t));
    return err;
}

static void fill_ipv6_mask(uint8_t plen, struct in6_addr *MB_NONNULL out) {
    uint8_t b[16] = {};
    if (plen > 128U) {
        plen = 128U;
    }
    size_t fb = plen / 8U;
    uint8_t rb = (uint8_t)(plen % 8U);
    if (fb > 0U) {
        memset(b, 0xff, fb);
    }
    if (rb > 0U && fb < 16U) {
        b[fb] = (uint8_t)(0xffU << (8U - rb));
    }
    memcpy(out, b, 16U);
}

[[gnu::noinline]] static mb_errno_t sysctl_net_routetable(mb_netstack_t *MB_NONNULL ns,
                                                          const int32_t *MB_NONNULL oid,
                                                          uint32_t oidlen, uint64_t oldp,
                                                          uint64_t oldlenp) {
    if (oidlen < 5U) {
        return MB_EINVAL;
    }
    int32_t af = oid[3];
    int32_t op = oid[4];

    if (op == NET_RT_IFMALIST) {
        return sysctl_out_bytes(oldp, oldlenp, nullptr, 0U);
    }

    constexpr size_t RT_BUF_CAP = 8192U;
    uint8_t *buf = (uint8_t *)mb_kmalloc(RT_BUF_CAP, 16U);
    if (buf == nullptr) {
        return MB_ENOMEM;
    }
    memset(buf, 0, RT_BUF_CAP);
    size_t off = 0U;

    if (op == NET_RT_DUMP) {
        if (af == 0 || af == AF_INET) {
            mb_route4_entry_t *r4 =
                (mb_route4_entry_t *)mb_kmalloc(MB_NET_MAX_ROUTES * sizeof(*r4),
                                                alignof(mb_route4_entry_t));
            if (r4 != nullptr) {
                size_t n4 = mb_net_route4_list(ns, r4, MB_NET_MAX_ROUTES);
                size_t sin_sz = rt_roundup(sizeof(struct sockaddr_in));
                for (size_t i = 0U; i < n4; i++) {
                    bool has_gw = (r4[i].gateway != 0U);
                    struct sockaddr_dl sdl = {};
                    mb_iface_info_t inf = {};
                    (void)mb_net_get_iface_by_index(ns, r4[i].ifindex, &inf);
                    size_t nlen = strnlen(inf.name, 15U);
                    sdl.sdl_family = AF_LINK;
                    sdl.sdl_index = (u_short)r4[i].ifindex;
                    sdl.sdl_type = (inf.kind == MB_IF_LOOPBACK) ? IFT_LOOP : IFT_ETHER;
                    sdl.sdl_nlen = (u_char)nlen;
                    memcpy(sdl.sdl_data, inf.name, nlen);
                    sdl.sdl_len = (u_char)(offsetof(struct sockaddr_dl, sdl_data) + nlen);
                    size_t gw_sz = has_gw ? sin_sz : rt_roundup(sdl.sdl_len);
                    size_t need = sizeof(struct rt_msghdr) + sin_sz + gw_sz + sin_sz;
                    if (off + need > RT_BUF_CAP) {
                        break;
                    }
                    struct rt_msghdr rtm = {};
                    rtm.rtm_msglen = (u_short)need;
                    rtm.rtm_version = RTM_VERSION;
                    rtm.rtm_type = RTM_GET;
                    rtm.rtm_index = (u_short)r4[i].ifindex;
                    rtm.rtm_flags = (int)(r4[i].flags | RTF_UP);
                    rtm.rtm_addrs = RTA_DST | RTA_GATEWAY | RTA_NETMASK;
                    rtm.rtm_rmx.rmx_mtu = inf.mtu;
                    memcpy(buf + off, &rtm, sizeof(rtm));
                    off += sizeof(rtm);

                    struct sockaddr_in dst = { .sin_len = sizeof(dst), .sin_family = AF_INET };
                    dst.sin_addr.s_addr = r4[i].dst;
                    memcpy(buf + off, &dst, sizeof(dst));
                    off += sin_sz;

                    if (has_gw) {
                        struct sockaddr_in gw = { .sin_len = sizeof(gw), .sin_family = AF_INET };
                        gw.sin_addr.s_addr = r4[i].gateway;
                        memcpy(buf + off, &gw, sizeof(gw));
                        off += sin_sz;
                    } else {
                        memcpy(buf + off, &sdl, sdl.sdl_len);
                        off += gw_sz;
                    }

                    struct sockaddr_in mask = { .sin_len = sizeof(mask), .sin_family = AF_INET };
                    mask.sin_addr.s_addr = r4[i].mask;
                    memcpy(buf + off, &mask, sizeof(mask));
                    off += sin_sz;
                }
                mb_kfree(r4, MB_NET_MAX_ROUTES * sizeof(*r4), alignof(mb_route4_entry_t));
            }
        }
        if (af == 0 || af == AF_INET6) {
            mb_route6_entry_t *r6 =
                (mb_route6_entry_t *)mb_kmalloc(MB_NET_MAX_ROUTES * sizeof(*r6),
                                                alignof(mb_route6_entry_t));
            if (r6 != nullptr) {
                size_t n6 = mb_net_route6_list(ns, r6, MB_NET_MAX_ROUTES);
                size_t sin6_sz = rt_roundup(sizeof(struct sockaddr_in6));
                for (size_t i = 0U; i < n6; i++) {
                    struct sockaddr_dl sdl = {};
                    mb_iface_info_t inf = {};
                    (void)mb_net_get_iface_by_index(ns, r6[i].ifindex, &inf);
                    size_t nlen = strnlen(inf.name, 15U);
                    sdl.sdl_family = AF_LINK;
                    sdl.sdl_index = (u_short)r6[i].ifindex;
                    sdl.sdl_type = (inf.kind == MB_IF_LOOPBACK) ? IFT_LOOP : IFT_ETHER;
                    sdl.sdl_nlen = (u_char)nlen;
                    memcpy(sdl.sdl_data, inf.name, nlen);
                    sdl.sdl_len = (u_char)(offsetof(struct sockaddr_dl, sdl_data) + nlen);
                    size_t gw_sz = r6[i].has_gateway ? sin6_sz : rt_roundup(sdl.sdl_len);
                    size_t need = sizeof(struct rt_msghdr) + sin6_sz + gw_sz + sin6_sz;
                    if (off + need > RT_BUF_CAP) {
                        break;
                    }
                    struct rt_msghdr rtm = {};
                    rtm.rtm_msglen = (u_short)need;
                    rtm.rtm_version = RTM_VERSION;
                    rtm.rtm_type = RTM_GET;
                    rtm.rtm_index = (u_short)r6[i].ifindex;
                    rtm.rtm_flags = (int)(r6[i].flags | RTF_UP);
                    rtm.rtm_addrs = RTA_DST | RTA_GATEWAY | RTA_NETMASK;
                    rtm.rtm_rmx.rmx_mtu = inf.mtu;
                    memcpy(buf + off, &rtm, sizeof(rtm));
                    off += sizeof(rtm);

                    struct sockaddr_in6 dst = { .sin6_len = sizeof(dst), .sin6_family = AF_INET6 };
                    memcpy(&dst.sin6_addr, r6[i].dst, 16U);
                    memcpy(buf + off, &dst, sizeof(dst));
                    off += sin6_sz;

                    if (r6[i].has_gateway) {
                        struct sockaddr_in6 gw = { .sin6_len = sizeof(gw), .sin6_family = AF_INET6 };
                        memcpy(&gw.sin6_addr, r6[i].gateway, 16U);
                        memcpy(buf + off, &gw, sizeof(gw));
                        off += sin6_sz;
                    } else {
                        memcpy(buf + off, &sdl, sdl.sdl_len);
                        off += gw_sz;
                    }

                    struct sockaddr_in6 mask = { .sin6_len = sizeof(mask), .sin6_family = AF_INET6 };
                    fill_ipv6_mask(r6[i].prefix_len, &mask.sin6_addr);
                    memcpy(buf + off, &mask, sizeof(mask));
                    off += sin6_sz;
                }
                mb_kfree(r6, MB_NET_MAX_ROUTES * sizeof(*r6), alignof(mb_route6_entry_t));
            }
        }
        mb_errno_t err = sysctl_out_bytes(oldp, oldlenp, buf, off);
        mb_kfree(buf, RT_BUF_CAP, 16U);
        return err;
    }

    if (op == NET_RT_FLAGS) {
        if (af == 0 || af == AF_INET) {
            mb_neigh4_info_t *n4 =
                (mb_neigh4_info_t *)mb_kmalloc(MB_NET_MAX_NEIGH * sizeof(*n4),
                                               alignof(mb_neigh4_info_t));
            if (n4 != nullptr) {
                size_t cnt = mb_net_neigh4_list(ns, n4, MB_NET_MAX_NEIGH);
                size_t sin_sz = rt_roundup(sizeof(struct sockaddr_in));
                for (size_t i = 0U; i < cnt; i++) {
                    struct sockaddr_dl sdl = {};
                    sdl.sdl_family = AF_LINK;
                    sdl.sdl_index = (u_short)n4[i].ifindex;
                    sdl.sdl_type = IFT_ETHER;
                    sdl.sdl_alen = 6U;
                    memcpy(sdl.sdl_data, n4[i].mac, 6U);
                    sdl.sdl_len = (u_char)(offsetof(struct sockaddr_dl, sdl_data) + 6U);
                    size_t sdl_sz = rt_roundup(sdl.sdl_len);
                    size_t need = sizeof(struct rt_msghdr) + sin_sz + sdl_sz;
                    if (off + need > RT_BUF_CAP) {
                        break;
                    }
                    struct rt_msghdr rtm = {};
                    rtm.rtm_msglen = (u_short)need;
                    rtm.rtm_version = RTM_VERSION;
                    rtm.rtm_type = RTM_GET;
                    rtm.rtm_index = (u_short)n4[i].ifindex;
                    rtm.rtm_flags = RTF_UP | RTF_HOST | RTF_LLDATA;
                    rtm.rtm_addrs = RTA_DST | RTA_GATEWAY;
                    memcpy(buf + off, &rtm, sizeof(rtm));
                    off += sizeof(rtm);

                    struct sockaddr_in dst = { .sin_len = sizeof(dst), .sin_family = AF_INET };
                    dst.sin_addr.s_addr = n4[i].ip;
                    memcpy(buf + off, &dst, sizeof(dst));
                    off += sin_sz;

                    memcpy(buf + off, &sdl, sdl.sdl_len);
                    off += sdl_sz;
                }
                mb_kfree(n4, MB_NET_MAX_NEIGH * sizeof(*n4), alignof(mb_neigh4_info_t));
            }
        }
        if (af == 0 || af == AF_INET6) {
            mb_neigh6_info_t *n6 =
                (mb_neigh6_info_t *)mb_kmalloc(MB_NET_MAX_NEIGH * sizeof(*n6),
                                               alignof(mb_neigh6_info_t));
            if (n6 != nullptr) {
                size_t cnt = mb_net_neigh6_list(ns, n6, MB_NET_MAX_NEIGH);
                size_t sin6_sz = rt_roundup(sizeof(struct sockaddr_in6));
                for (size_t i = 0U; i < cnt; i++) {
                    struct sockaddr_dl sdl = {};
                    sdl.sdl_family = AF_LINK;
                    sdl.sdl_index = (u_short)n6[i].ifindex;
                    sdl.sdl_type = IFT_ETHER;
                    sdl.sdl_alen = 6U;
                    memcpy(sdl.sdl_data, n6[i].mac, 6U);
                    sdl.sdl_len = (u_char)(offsetof(struct sockaddr_dl, sdl_data) + 6U);
                    size_t sdl_sz = rt_roundup(sdl.sdl_len);
                    size_t need = sizeof(struct rt_msghdr) + sin6_sz + sdl_sz;
                    if (off + need > RT_BUF_CAP) {
                        break;
                    }
                    struct rt_msghdr rtm = {};
                    rtm.rtm_msglen = (u_short)need;
                    rtm.rtm_version = RTM_VERSION;
                    rtm.rtm_type = RTM_GET;
                    rtm.rtm_index = (u_short)n6[i].ifindex;
                    rtm.rtm_flags = RTF_UP | RTF_HOST | RTF_LLDATA;
                    rtm.rtm_addrs = RTA_DST | RTA_GATEWAY;
                    memcpy(buf + off, &rtm, sizeof(rtm));
                    off += sizeof(rtm);

                    struct sockaddr_in6 dst = { .sin6_len = sizeof(dst), .sin6_family = AF_INET6 };
                    memcpy(&dst.sin6_addr, n6[i].ip, 16U);
                    memcpy(buf + off, &dst, sizeof(dst));
                    off += sin6_sz;

                    memcpy(buf + off, &sdl, sdl.sdl_len);
                    off += sdl_sz;
                }
                mb_kfree(n6, MB_NET_MAX_NEIGH * sizeof(*n6), alignof(mb_neigh6_info_t));
            }
        }
        mb_errno_t err = sysctl_out_bytes(oldp, oldlenp, buf, off);
        mb_kfree(buf, RT_BUF_CAP, 16U);
        return err;
    }

    if (op != NET_RT_IFLIST && op != NET_RT_IFLISTL) {
        mb_kfree(buf, RT_BUF_CAP, 16U);
        return sysctl_out_bytes(oldp, oldlenp, nullptr, 0U);
    }

    mb_iface_info_t *ifs =
        (mb_iface_info_t *)mb_kmalloc(MB_NET_MAX_IFACES * sizeof(*ifs), alignof(mb_iface_info_t));
    if (ifs == nullptr) {
        mb_kfree(buf, RT_BUF_CAP, 16U);
        return MB_ENOMEM;
    }
    size_t nifs = mb_net_list_ifaces(ns, ifs, MB_NET_MAX_IFACES);
    size_t sin_sz = rt_roundup(sizeof(struct sockaddr_in));
    size_t sin6_sz = rt_roundup(sizeof(struct sockaddr_in6));

    for (size_t i = 0U; i < nifs; i++) {
        const mb_iface_info_t *inf = &ifs[i];
        size_t nlen = strnlen(inf->name, 15U);
        size_t alen = (inf->kind == MB_IF_ETHERNET) ? 6U : 0U;
        struct sockaddr_dl sdl = {};
        sdl.sdl_family = AF_LINK;
        sdl.sdl_index = (u_short)inf->index;
        sdl.sdl_type = (inf->kind == MB_IF_LOOPBACK) ? IFT_LOOP : IFT_ETHER;
        sdl.sdl_nlen = (u_char)nlen;
        sdl.sdl_alen = (u_char)alen;
        memcpy(sdl.sdl_data, inf->name, nlen);
        if (alen > 0U) {
            memcpy(sdl.sdl_data + nlen, inf->mac, alen);
        }
        sdl.sdl_len = (u_char)(offsetof(struct sockaddr_dl, sdl_data) + nlen + alen);
        size_t sdl_sz = rt_roundup(sdl.sdl_len);

        size_t ifm_hdr_sz = (op == NET_RT_IFLISTL) ? sizeof(struct if_msghdrl)
                                                   : sizeof(struct if_msghdr);
        if (off + ifm_hdr_sz + sdl_sz > RT_BUF_CAP) {
            break;
        }
        if (op == NET_RT_IFLISTL) {
            struct if_msghdrl ifml = {};
            ifml.ifm_msglen = (u_short)(sizeof(ifml) + sdl_sz);
            ifml.ifm_version = RTM_VERSION;
            ifml.ifm_type = RTM_IFINFO;
            ifml.ifm_addrs = RTA_IFP;
            ifml.ifm_flags = (int)inf->flags;
            ifml.ifm_index = (u_short)inf->index;
            ifml.ifm_len = (u_short)sizeof(ifml);
            ifml.ifm_data_off = (u_short)offsetof(struct if_msghdrl, ifm_data);
            ifml.ifm_data.ifi_type = sdl.sdl_type;
            ifml.ifm_data.ifi_datalen = (u_char)sizeof(struct if_data);
            ifml.ifm_data.ifi_mtu = inf->mtu;
            ifml.ifm_data.ifi_link_state = inf->link_up ? LINK_STATE_UP : LINK_STATE_DOWN;
            ifml.ifm_data.ifi_ipackets = inf->ipackets;
            ifml.ifm_data.ifi_opackets = inf->opackets;
            ifml.ifm_data.ifi_ibytes = inf->ibytes;
            ifml.ifm_data.ifi_obytes = inf->obytes;
            memcpy(buf + off, &ifml, sizeof(ifml));
            off += sizeof(ifml);
        } else {
            struct if_msghdr ifm = {};
            ifm.ifm_msglen = (u_short)(sizeof(ifm) + sdl_sz);
            ifm.ifm_version = RTM_VERSION;
            ifm.ifm_type = RTM_IFINFO;
            ifm.ifm_addrs = RTA_IFP;
            ifm.ifm_flags = (int)inf->flags;
            ifm.ifm_index = (u_short)inf->index;
            ifm.ifm_data.ifi_type = sdl.sdl_type;
            ifm.ifm_data.ifi_mtu = inf->mtu;
            ifm.ifm_data.ifi_link_state = inf->link_up ? LINK_STATE_UP : LINK_STATE_DOWN;
            ifm.ifm_data.ifi_ipackets = inf->ipackets;
            ifm.ifm_data.ifi_opackets = inf->opackets;
            ifm.ifm_data.ifi_ibytes = inf->ibytes;
            ifm.ifm_data.ifi_obytes = inf->obytes;
            memcpy(buf + off, &ifm, sizeof(ifm));
            off += sizeof(ifm);
        }
        memcpy(buf + off, &sdl, sdl.sdl_len);
        off += sdl_sz;

        /* Emit IPv4 addresses. */
        if (af == 0 || af == AF_INET) {
            size_t ifa_hdr_sz = (op == NET_RT_IFLISTL) ? sizeof(struct ifa_msghdrl)
                                                       : sizeof(struct ifa_msghdr);
            for (size_t a = 0U; a < inf->n_addr4; a++) {
                bool has_brd = (inf->kind == MB_IF_ETHERNET && inf->addr4[a].broadcast != 0U);
                size_t addrs_sz = (has_brd ? 3U : 2U) * sin_sz;
                if (off + ifa_hdr_sz + addrs_sz > RT_BUF_CAP) {
                    break;
                }
                int addrs_mask = RTA_NETMASK | RTA_IFA | (has_brd ? RTA_BRD : 0);
                if (op == NET_RT_IFLISTL) {
                    struct ifa_msghdrl ifaml = {};
                    ifaml.ifam_msglen = (u_short)(sizeof(ifaml) + addrs_sz);
                    ifaml.ifam_version = RTM_VERSION;
                    ifaml.ifam_type = RTM_NEWADDR;
                    ifaml.ifam_addrs = addrs_mask;
                    ifaml.ifam_index = (u_short)inf->index;
                    ifaml.ifam_len = (u_short)sizeof(ifaml);
                    ifaml.ifam_data_off = (u_short)offsetof(struct ifa_msghdrl, ifam_data);
                    ifaml.ifam_data.ifi_datalen = (u_char)sizeof(struct if_data);
                    memcpy(buf + off, &ifaml, sizeof(ifaml));
                    off += sizeof(ifaml);
                } else {
                    struct ifa_msghdr ifam = {};
                    ifam.ifam_msglen = (u_short)(sizeof(ifam) + addrs_sz);
                    ifam.ifam_version = RTM_VERSION;
                    ifam.ifam_type = RTM_NEWADDR;
                    ifam.ifam_addrs = addrs_mask;
                    ifam.ifam_index = (u_short)inf->index;
                    memcpy(buf + off, &ifam, sizeof(ifam));
                    off += sizeof(ifam);
                }
                struct sockaddr_in m4 = { .sin_len = sizeof(m4), .sin_family = AF_INET };
                m4.sin_addr.s_addr = inf->addr4[a].mask;
                memcpy(buf + off, &m4, sizeof(m4));
                off += sin_sz;

                struct sockaddr_in a4 = { .sin_len = sizeof(a4), .sin_family = AF_INET };
                a4.sin_addr.s_addr = inf->addr4[a].addr;
                memcpy(buf + off, &a4, sizeof(a4));
                off += sin_sz;

                if (has_brd) {
                    struct sockaddr_in b4 = { .sin_len = sizeof(b4), .sin_family = AF_INET };
                    b4.sin_addr.s_addr = inf->addr4[a].broadcast;
                    memcpy(buf + off, &b4, sizeof(b4));
                    off += sin_sz;
                }
            }
        }

        /* Emit IPv6 addresses. */
        if (af == 0 || af == AF_INET6) {
            size_t ifa_hdr_sz = (op == NET_RT_IFLISTL) ? sizeof(struct ifa_msghdrl)
                                                       : sizeof(struct ifa_msghdr);
            for (size_t a = 0U; a < inf->n_addr6; a++) {
                if (off + ifa_hdr_sz + 2U * sin6_sz > RT_BUF_CAP) {
                    break;
                }
                if (op == NET_RT_IFLISTL) {
                    struct ifa_msghdrl ifaml = {};
                    ifaml.ifam_msglen = (u_short)(sizeof(ifaml) + 2U * sin6_sz);
                    ifaml.ifam_version = RTM_VERSION;
                    ifaml.ifam_type = RTM_NEWADDR;
                    ifaml.ifam_addrs = RTA_NETMASK | RTA_IFA;
                    ifaml.ifam_index = (u_short)inf->index;
                    ifaml.ifam_len = (u_short)sizeof(ifaml);
                    ifaml.ifam_data_off = (u_short)offsetof(struct ifa_msghdrl, ifam_data);
                    ifaml.ifam_data.ifi_datalen = (u_char)sizeof(struct if_data);
                    memcpy(buf + off, &ifaml, sizeof(ifaml));
                    off += sizeof(ifaml);
                } else {
                    struct ifa_msghdr ifam = {};
                    ifam.ifam_msglen = (u_short)(sizeof(ifam) + 2U * sin6_sz);
                    ifam.ifam_version = RTM_VERSION;
                    ifam.ifam_type = RTM_NEWADDR;
                    ifam.ifam_addrs = RTA_NETMASK | RTA_IFA;
                    ifam.ifam_index = (u_short)inf->index;
                    memcpy(buf + off, &ifam, sizeof(ifam));
                    off += sizeof(ifam);
                }
                struct sockaddr_in6 m6 = { .sin6_len = sizeof(m6), .sin6_family = AF_INET6 };
                fill_ipv6_mask(inf->addr6[a].prefix_len, &m6.sin6_addr);
                memcpy(buf + off, &m6, sizeof(m6));
                off += sin6_sz;

                struct sockaddr_in6 a6 = { .sin6_len = sizeof(a6), .sin6_family = AF_INET6 };
                memcpy(&a6.sin6_addr, inf->addr6[a].addr, 16U);
                if (inf->addr6[a].addr[0] == 0xfeU && (inf->addr6[a].addr[1] & 0xc0U) == 0x80U) {
                    a6.sin6_addr.s6_addr[2] = (uint8_t)((inf->index >> 8) & 0xffU);
                    a6.sin6_addr.s6_addr[3] = (uint8_t)(inf->index & 0xffU);
                }
                memcpy(buf + off, &a6, sizeof(a6));
                off += sin6_sz;
            }
        }
    }

    mb_kfree(ifs, MB_NET_MAX_IFACES * sizeof(*ifs), alignof(mb_iface_info_t));
    mb_errno_t err = sysctl_out_bytes(oldp, oldlenp, buf, off);
    mb_kfree(buf, RT_BUF_CAP, 16U);
    return err;
}

/* ---------------- Main OID Evaluator ---------------- */

static mb_errno_t sysctl_eval_oid(mb_proc_t *MB_NONNULL cur, const int32_t *MB_NONNULL oid,
                                  uint32_t oidlen, uint64_t oldp, uint64_t oldlenp, uint64_t newp,
                                  size_t newlen, mb_sleepable_t *MB_NONNULL ctx) MB_REQUIRES(ctx) {
    if (oidlen < 2U) {
        return MB_ENOENT;
    }

    /* Dynamic lease-backed sysctl nodes registered by L3/L4/L5 and .ko modules. */
    mb_sysctl_info_t dyn_hit = {};
    if (oidlen > 0U && oidlen <= MB_SYSCTL_OID_MAX && mb_sysctl_find_by_oid(oid, oidlen, &dyn_hit)) {
        uint8_t kout[256] = {};
        uint8_t kin[128] = {};
        mb_sysctl_req_t req = {
            .out_buf = kout,
            .out_cap = sizeof(kout),
            .out_len = 0U,
            .in_buf = nullptr,
            .in_len = 0U,
            .has_write = (newp != 0ULL && newlen > 0U),
        };
        if (req.has_write) {
            if (newlen > sizeof(kin)) {
                return MB_EINVAL;
            }
            mb_errno_t cerr = arch_copyin(newp, kin, newlen);
            if (mb_is_err(cerr)) {
                return cerr;
            }
            req.in_buf = kin;
            req.in_len = newlen;
        }
        mb_errno_t derr = mb_sysctl_invoke_oid(oid, oidlen, &req, ctx);
        if (mb_is_err(derr)) {
            return derr;
        }
        return sysctl_out_bytes(oldp, oldlenp, kout, req.out_len);
    }

    /* CTL_SYSCTL (0) metadata introspection */
    if (oid[0] == CTL_SYSCTL) {
        switch (oid[1]) {
        case CTL_SYSCTL_NAME2OID: {
            if (newp == 0ULL || newlen == 0U || newlen >= 128U) {
                return MB_EINVAL;
            }
            char name[128] = {};
            mb_errno_t err = arch_copyin(newp, name, newlen);
            if (mb_is_err(err)) {
                return err;
            }
            name[newlen] = '\0';
            for (size_t i = 0U; i < MB_ARRAY_LEN(g_sysctl_names); i++) {
                if (strcmp(g_sysctl_names[i].name, name) == 0) {
                    return sysctl_out_bytes(oldp, oldlenp, g_sysctl_names[i].oid,
                                            g_sysctl_names[i].len * sizeof(int32_t));
                }
            }
            mb_sysctl_info_t dinfo = {};
            if (mb_sysctl_find_by_name(name, &dinfo)) {
                return sysctl_out_bytes(oldp, oldlenp, dinfo.oid,
                                        dinfo.oid_len * sizeof(int32_t));
            }
            return MB_ENOENT;
        }
        case CTL_SYSCTL_NAME: {
            if (oidlen <= 2U) {
                return MB_ENOENT;
            }
            const sysctl_name_entry_t *e = sysctl_find_by_oid(&oid[2], oidlen - 2U);
            if (e != nullptr) {
                return sysctl_out_str(oldp, oldlenp, e->name);
            }
            mb_sysctl_info_t dinfo = {};
            if (mb_sysctl_find_by_oid(&oid[2], oidlen - 2U, &dinfo)) {
                return sysctl_out_str(oldp, oldlenp, dinfo.name);
            }
            return MB_ENOENT;
        }
        case CTL_SYSCTL_NEXT:
        case CTL_SYSCTL_NEXTNOSKIP: {
            const int32_t *cur_oid = (oidlen > 2U) ? &oid[2] : nullptr;
            uint32_t cur_len = (oidlen > 2U) ? (oidlen - 2U) : 0U;
            bool noskip = (oid[1] == CTL_SYSCTL_NEXTNOSKIP);
            const sysctl_name_entry_t *snext = sysctl_find_next(cur_oid, cur_len, noskip);
            mb_sysctl_info_t dnext = {};
            bool has_dyn = mb_sysctl_find_next(cur_oid, cur_len, noskip, &dnext);
            if (snext != nullptr &&
                (!has_dyn || oid_cmp(snext->oid, snext->len, dnext.oid, dnext.oid_len) < 0)) {
                return sysctl_out_bytes(oldp, oldlenp, snext->oid, snext->len * sizeof(int32_t));
            }
            if (has_dyn) {
                return sysctl_out_bytes(oldp, oldlenp, dnext.oid, dnext.oid_len * sizeof(int32_t));
            }
            return MB_ENOENT;
        }
        case CTL_SYSCTL_OIDFMT: {
            if (oidlen <= 2U) {
                return MB_ENOENT;
            }
            const sysctl_name_entry_t *e = sysctl_find_by_oid(&oid[2], oidlen - 2U);
            uint32_t kind = 0U;
            const char *fmt = nullptr;
            mb_sysctl_info_t dinfo = {};
            if (e != nullptr) {
                kind = e->kind;
                fmt = e->fmt;
            } else if (mb_sysctl_find_by_oid(&oid[2], oidlen - 2U, &dinfo)) {
                kind = dinfo.kind;
                fmt = dinfo.fmt;
            } else {
                return MB_ENOENT;
            }
            uint8_t buf[32] = {};
            memcpy(buf, &kind, sizeof(kind));
            size_t flen = strnlen(fmt, sizeof(buf) - sizeof(kind) - 1U);
            memcpy(buf + sizeof(kind), fmt, flen + 1U);
            return sysctl_out_bytes(oldp, oldlenp, buf, sizeof(kind) + flen + 1U);
        }
        case CTL_SYSCTL_OIDDESCR: {
            if (oidlen <= 2U) {
                return MB_ENOENT;
            }
            const sysctl_name_entry_t *e = sysctl_find_by_oid(&oid[2], oidlen - 2U);
            if (e != nullptr) {
                return sysctl_out_str(oldp, oldlenp, e->descr);
            }
            mb_sysctl_info_t dinfo = {};
            if (mb_sysctl_find_by_oid(&oid[2], oidlen - 2U, &dinfo)) {
                return sysctl_out_str(oldp, oldlenp, dinfo.descr);
            }
            return MB_ENOENT;
        }
        default:
            return MB_ENOENT;
        }
    }

    /* CTL_KERN (1) */
    if (oid[0] == CTL_KERN) {
        switch (oid[1]) {
        case KERN_OSTYPE:
            return sysctl_out_str(oldp, oldlenp, "FreeBSD");
        case KERN_OSRELEASE:
            return sysctl_out_str(oldp, oldlenp, "16.0-CURRENT");
        case KERN_OSREV:
            return sysctl_out_i32(oldp, oldlenp, 199506);
        case KERN_VERSION:
            return sysctl_out_str(oldp, oldlenp, "FreeBSD 16.0-CURRENT ModernBSD");
        case KERN_MAXVNODES:
            return sysctl_out_i32(oldp, oldlenp, 16384);
        case KERN_MAXPROC:
            return sysctl_out_i32(oldp, oldlenp, 4096);
        case KERN_MAXFILES:
            return sysctl_out_i32(oldp, oldlenp, 65536);
        case KERN_HOSTNAME: {
            mb_cred_t *cr = mb_proc_get_cred(cur);
            char hbuf[256] = {};
            mb_jail_get_host_str(cr->jail_id, MB_JAIL_HOST_HOSTNAME, hbuf, sizeof(hbuf));
            mb_errno_t oerr = sysctl_out_str(oldp, oldlenp, hbuf);
            if (newp != 0ULL && newlen > 0U && newlen < sizeof(hbuf)) {
                char nbuf[256] = {};
                mb_errno_t cerr = arch_copyin(newp, nbuf, newlen);
                if (mb_is_ok(cerr)) {
                    nbuf[newlen] = '\0';
                    cerr = mb_jail_set_host_str(cr, MB_JAIL_HOST_HOSTNAME, nbuf);
                }
                mb_cred_release(cr);
                return mb_is_err(cerr) ? cerr : oerr;
            }
            mb_cred_release(cr);
            return oerr;
        }
        case KERN_NISDOMAINNAME: {
            mb_cred_t *cr = mb_proc_get_cred(cur);
            char dbuf[256] = {};
            mb_jail_get_host_str(cr->jail_id, MB_JAIL_HOST_DOMAINNAME, dbuf, sizeof(dbuf));
            mb_errno_t oerr = sysctl_out_str(oldp, oldlenp, dbuf);
            if (newp != 0ULL && newlen > 0U && newlen < sizeof(dbuf)) {
                char nbuf[256] = {};
                mb_errno_t cerr = arch_copyin(newp, nbuf, newlen);
                if (mb_is_ok(cerr)) {
                    nbuf[newlen] = '\0';
                    cerr = mb_jail_set_host_str(cr, MB_JAIL_HOST_DOMAINNAME, nbuf);
                }
                mb_cred_release(cr);
                return mb_is_err(cerr) ? cerr : oerr;
            }
            mb_cred_release(cr);
            return oerr;
        }
        case KERN_HOSTID: {
            mb_cred_t *cr = mb_proc_get_cred(cur);
            unsigned long hid = (unsigned long)mb_jail_get_hostid(cr->jail_id);
            mb_errno_t oerr = sysctl_out_bytes(oldp, oldlenp, &hid, sizeof(hid));
            if (newp != 0ULL && newlen >= sizeof(unsigned long)) {
                unsigned long nhid = 0UL;
                mb_errno_t cerr = arch_copyin(newp, &nhid, sizeof(nhid));
                if (mb_is_ok(cerr)) {
                    cerr = mb_jail_set_hostid(cr, (uint64_t)nhid);
                }
                mb_cred_release(cr);
                return mb_is_err(cerr) ? cerr : oerr;
            }
            mb_cred_release(cr);
            return oerr;
        }
        case KERN_HOSTUUID: {
            mb_cred_t *cr = mb_proc_get_cred(cur);
            char ubuf[64] = {};
            mb_jail_get_host_str(cr->jail_id, MB_JAIL_HOST_HOSTUUID, ubuf, sizeof(ubuf));
            mb_errno_t oerr = sysctl_out_str(oldp, oldlenp, ubuf);
            if (newp != 0ULL && newlen > 0U && newlen < sizeof(ubuf)) {
                char nbuf[64] = {};
                mb_errno_t cerr = arch_copyin(newp, nbuf, newlen);
                if (mb_is_ok(cerr)) {
                    nbuf[newlen] = '\0';
                    cerr = mb_jail_set_host_str(cr, MB_JAIL_HOST_HOSTUUID, nbuf);
                }
                mb_cred_release(cr);
                return mb_is_err(cerr) ? cerr : oerr;
            }
            mb_cred_release(cr);
            return oerr;
        }
        case KERN_ARGMAX:
            return sysctl_out_i32(oldp, oldlenp, 524288);
        case KERN_NGROUPS:
            return sysctl_out_i32(oldp, oldlenp, 1023);
        case KERN_OSRELDATE:
            return sysctl_out_i32(oldp, oldlenp, 1600000);
        case KERN_SECURELVL:
            return sysctl_out_i32(oldp, oldlenp, -1);
        case KERN_BOOTFILE:
            return sysctl_out_str(oldp, oldlenp, "/boot/kernel/kernel");
        case KERN_USRSTACK:
            return sysctl_out_u64(oldp, oldlenp, MB_USER_STACK_TOP);
        case KERN_BOOTTIME: {
            struct timeval bt = { .tv_sec = 1766800000LL, .tv_usec = 0 };
            return sysctl_out_bytes(oldp, oldlenp, &bt, sizeof(bt));
        }
        case KERN_CLOCKRATE: {
            struct clockinfo ci = {
                .hz = 1000,
                .tick = 1000,
                .spare = 0,
                .stathz = 128,
                .profhz = 8192,
            };
            return sysctl_out_bytes(oldp, oldlenp, &ci, sizeof(ci));
        }
        case KERN_PROC:
            return sysctl_kern_proc(cur, oid, oidlen, oldp, oldlenp, newp, newlen, ctx);
        case KERN_FILE:
            return sysctl_kern_file(cur, oldp, oldlenp);
        case KERN_ARND: {
            size_t cap = 0U;
            if (oldlenp != 0ULL && !mb_is_err(arch_copyin(oldlenp, &cap, sizeof(cap)))) {
                if (cap > 256U) {
                    cap = 256U;
                }
                uint8_t buf[256];
                fill_random_bytes(buf, cap);
                return sysctl_out_bytes(oldp, oldlenp, buf, cap);
            }
            return MB_EINVAL;
        }
        case 9001: /* kern.console */
            return sysctl_out_str(oldp, oldlenp, "ttyu0,/");
        case 9002: /* kern.init_path */
            return sysctl_out_str(oldp, oldlenp, "/sbin/init:/rescue/init");
        case 9006: { /* kern.geom.confxml */
            char *xml = (char *)mb_kmalloc(8192U, 64U);
            if (xml == nullptr) {
                return MB_ENOMEM;
            }
            size_t len = mb_geom_format_confxml(xml, 8192U);
            mb_errno_t err = sysctl_out_bytes(oldp, oldlenp, xml, len + 1U);
            mb_kfree(xml, 8192U, 64U);
            return err;
        }
        case 9010: { /* kern.msgbuf */
            size_t mlen = mb_log_msgbuf_len();
            char *mbuf = (char *)mb_kmalloc(mlen + 2U, 16U);
            if (mbuf == nullptr) {
                return MB_ENOMEM;
            }
            size_t got = mb_log_msgbuf_copy(mbuf, mlen + 1U);
            mbuf[got] = '\0';
            mb_errno_t err = sysctl_out_bytes(oldp, oldlenp, mbuf, got + 1U);
            mb_kfree(mbuf, mlen + 2U, 16U);
            return err;
        }
        case 9011: /* kern.msgbufsize */
            return sysctl_out_i32(oldp, oldlenp, 32768);
        case 9012: { /* kern.consmute */
            if (newp != 0ULL && newlen >= sizeof(int32_t)) {
                int32_t v = 0;
                if (mb_is_ok(arch_copyin(newp, &v, sizeof(v)))) {
                    mb_log_set_consmute(v != 0);
                }
            }
            return sysctl_out_i32(oldp, oldlenp, mb_log_is_consmute() ? 1 : 0);
        }
        case 9013: { /* kern.cp_time */
            uint64_t raw[5] = {};
            mb_sched_get_cp_time(MB_CPU_NONE, raw);
            long ct[CPUSTATES] = {
                (long)raw[0] + 1L,
                (long)raw[1],
                (long)raw[2] + 1L,
                (long)raw[3],
                (long)raw[4] + 1L,
            };
            return sysctl_out_bytes(oldp, oldlenp, ct, sizeof(ct));
        }
        case 9014: { /* kern.cp_times */
            uint32_t nc = mb_online_cpu_count();
            if (nc > 16U) {
                nc = 16U;
            }
            long cts[16U * CPUSTATES] = {};
            for (uint32_t c = 0U; c < nc; c++) {
                uint64_t raw[5] = {};
                mb_sched_get_cp_time(c, raw);
                cts[c * CPUSTATES + CP_USER] = (long)raw[0] + 1L;
                cts[c * CPUSTATES + CP_NICE] = (long)raw[1];
                cts[c * CPUSTATES + CP_SYS] = (long)raw[2] + 1L;
                cts[c * CPUSTATES + CP_INTR] = (long)raw[3];
                cts[c * CPUSTATES + CP_IDLE] = (long)raw[4] + 1L;
            }
            return sysctl_out_bytes(oldp, oldlenp, cts, nc * CPUSTATES * sizeof(long));
        }
        case 9015: /* kern.ccpu */
            return sysctl_out_u32(oldp, oldlenp, 1948U);
        case 9016: /* kern.fscale */
            return sysctl_out_i32(oldp, oldlenp, FSCALE);
        case 9017: /* kern.lastpid */
            return sysctl_out_i32(oldp, oldlenp, mb_proc_last_pid());
        case 9018: /* kern.pid_max */
            return sysctl_out_i32(oldp, oldlenp, 99999);
        case 9019: { /* kern.module_path */
            if (newp != 0ULL && newlen > 0U && newlen < 256U) {
                char np[256] = {};
                mb_errno_t err = arch_copyin(newp, np, newlen);
                if (mb_is_err(err)) {
                    return err;
                }
                np[newlen] = '\0';
                err = mb_kld_module_path_set(np);
                if (mb_is_err(err)) {
                    return err;
                }
            }
            char mp[256] = {};
            mb_kld_module_path_get(mp, sizeof(mp));
            return sysctl_out_str(oldp, oldlenp, mp);
        }
        case 9040: /* kern.mb.foreign_modules */
            return sysctl_out_str(oldp, oldlenp, "");
        case 9041: {
            mb_kld_stats_t ks = {};
            mb_kld_stats_get(&ks);
            return sysctl_out_u32(oldp, oldlenp, ks.loaded_count);
        }
        case 9042: {
            mb_kld_stats_t ks = {};
            mb_kld_stats_get(&ks);
            return sysctl_out_u32(oldp, oldlenp, ks.preloaded_count);
        }
        case 9043: {
            mb_kld_stats_t ks = {};
            mb_kld_stats_get(&ks);
            return sysctl_out_u64(oldp, oldlenp, ks.total_loads);
        }
        case 9044: {
            mb_kld_stats_t ks = {};
            mb_kld_stats_get(&ks);
            return sysctl_out_u64(oldp, oldlenp, ks.total_unloads);
        }
        case 9045: {
            mb_kld_stats_t ks = {};
            mb_kld_stats_get(&ks);
            return sysctl_out_u64(oldp, oldlenp, ks.abi_rejections);
        }
        case 9046: {
            mb_kld_stats_t ks = {};
            mb_kld_stats_get(&ks);
            return sysctl_out_u32(oldp, oldlenp, ks.last_unload_ledger_rem);
        }
        case 9047:
            return sysctl_out_u64(oldp, oldlenp, mb_kld_abi_hash());
        case 9020: /* kern.smp.active */
            return sysctl_out_i32(oldp, oldlenp, 1);
        case 9021: /* kern.smp.cpus */
            return sysctl_out_i32(oldp, oldlenp, (int32_t)mb_online_cpu_count());
        case 9022: /* kern.smp.maxcpus */
            return sysctl_out_i32(oldp, oldlenp, 16);
        case 9023: { /* kern.smp.maxid */
            uint32_t nc = mb_online_cpu_count();
            return sysctl_out_i32(oldp, oldlenp, (int32_t)(nc > 0U ? nc - 1U : 0U));
        }
        case 9024: /* kern.vm_guest */
            return sysctl_out_str(oldp, oldlenp, "generic");
        case 9025: /* kern.features.inet */
        case 9026: /* kern.features.inet6 */
            return sysctl_out_i32(oldp, oldlenp, 1);
        case 9027: /* kern.openfiles */
            return sysctl_out_i32(oldp, oldlenp, 32);
        case 9028: /* kern.ipc.maxsockbuf */
            return sysctl_out_u64(oldp, oldlenp, 2097152ULL);
        case 9029: /* kern.ipc.somaxconn */
            return sysctl_out_i32(oldp, oldlenp, 128);
        case 9030: /* kern.random.harvest.mask */
            if (newp != 0ULL && newlen >= sizeof(uint32_t)) {
                (void)arch_copyin(newp, &g_harvest_mask, sizeof(g_harvest_mask));
            }
            return sysctl_out_u32(oldp, oldlenp, g_harvest_mask);
        case 9031: /* kern.tty_pts_max */
            return sysctl_out_i32(oldp, oldlenp, 32);
        case 9032: /* kern.sched.name */
            return sysctl_out_str(oldp, oldlenp, "ModernBSD-ULE-Class");
        case 9033: /* kern.sched.quantum */
            return sysctl_out_i32(oldp, oldlenp, 5000);
        case 9034: { /* kern.sched.steals */
            mb_sched_stats_t ss = {};
            mb_sched_get_stats(&ss);
            return sysctl_out_u64(oldp, oldlenp, ss.steals);
        }
        case 9035: { /* kern.sched.migrations */
            mb_sched_stats_t ss = {};
            mb_sched_get_stats(&ss);
            return sysctl_out_u64(oldp, oldlenp, ss.migrations);
        }
        case 9036: { /* kern.sched.cpu_classes */
            mb_sched_stats_t ss = {};
            mb_sched_get_stats(&ss);
            return sysctl_out_u32(oldp, oldlenp, ss.cpu_classes);
        }
        case 9037: { /* kern.sched.thermal_throttled */
            mb_sched_stats_t ss = {};
            mb_sched_get_stats(&ss);
            return sysctl_out_u32(oldp, oldlenp, ss.thermal_throttled);
        }
        default:
            return MB_ENOENT;
        }
    }

    /* CTL_VM (2) */
    if (oid[0] == CTL_VM) {
        uint64_t total_pages = mb_mem_boot_info()->total_ram_bytes / 4096ULL;
        uint64_t free_pages = mb_frame_free_count();
        uint64_t used_pages = (total_pages > free_pages) ? (total_pages - free_pages) : 0ULL;

        switch (oid[1]) {
        case VM_TOTAL: {
            struct vmtotal vt = {};
            vt.t_rq = 1;
            vt.t_sl = 2;
            vt.t_vm = used_pages;
            vt.t_avm = used_pages;
            vt.t_rm = used_pages;
            vt.t_arm = used_pages;
            vt.t_free = free_pages;
            return sysctl_out_bytes(oldp, oldlenp, &vt, sizeof(vt));
        }
        case VM_LOADAVG: {
            struct loadavg la = { .ldavg = { 0U, 0U, 0U }, .fscale = FSCALE };
            return sysctl_out_bytes(oldp, oldlenp, &la, sizeof(la));
        }
        case 9005: /* vm.overcommit */
        case 9040: /* vm.nswapdev */
            return sysctl_out_i32(oldp, oldlenp, 0);
        case 9041: /* vm.swap_info */
            return MB_ENOENT;
        case 9042: /* vm.dmmax */
            return sysctl_out_i32(oldp, oldlenp, 32);
        case 9050:
        case 9051:
        case 9052:
        case 9053:
        case 9054:
            return sysctl_out_u32(oldp, oldlenp, 100U);
        case 9060: /* v_page_size */
            return sysctl_out_u32(oldp, oldlenp, 4096U);
        case 9061: /* v_page_count */
            return sysctl_out_u32(oldp, oldlenp, (uint32_t)total_pages);
        case 9062: /* v_free_count */
            return sysctl_out_u32(oldp, oldlenp, (uint32_t)free_pages);
        case 9063: /* v_active_count */
            return sysctl_out_u32(oldp, oldlenp, (uint32_t)(used_pages / 2U));
        case 9064: /* v_inactive_count */
            return sysctl_out_u32(oldp, oldlenp, (uint32_t)(used_pages / 4U));
        case 9065: /* v_wire_count */
            return sysctl_out_u32(oldp, oldlenp, (uint32_t)(used_pages / 4U));
        case 9066:
        case 9067:
        case 9068:
        case 9069:
        case 9103:
            return sysctl_out_u32(oldp, oldlenp, 0U);
        case 9101:
        case 9102:
        case 9104:
            return sysctl_out_u64(oldp, oldlenp, 0ULL);
        default:
            return MB_ENOENT;
        }
    }

    /* CTL_VFS (3) */
    if (oid[0] == CTL_VFS) {
        if (oid[1] == 9070) { /* vfs.conflist */
            static const char *const k_fs[] = { "ufs", "msdosfs", "tmpfs", "devfs" };
            struct xvfsconf vc[4] = {};
            for (size_t i = 0U; i < 4U; i++) {
                size_t l = strnlen(k_fs[i], MFSNAMELEN - 1U);
                memcpy(vc[i].vfc_name, k_fs[i], l);
                vc[i].vfc_typenum = (int)(i + 1U);
                vc[i].vfc_refcount = 1;
                vc[i].vfc_flags = VFCF_STATIC;
            }
            return sysctl_out_bytes(oldp, oldlenp, vc, sizeof(vc));
        }
        if (oid[1] == 9071) { /* vfs.bufspace */
            return sysctl_out_long(oldp, oldlenp, 4L * 1024L * 1024L);
        }
        if (oid[1] == 9072) { /* vfs.root_mount_hold */
            return sysctl_out_str(oldp, oldlenp, "");
        }
        return MB_ENOENT;
    }

    /* CTL_NET (4) */
    if (oid[0] == CTL_NET) {
        if (oid[1] == PF_ROUTE) {
            mb_cred_t *cr = mb_proc_get_cred(cur);
            mb_netstack_t *ns = mb_jail_proc_netstack(cr);
            mb_cred_release(cr);
            mb_errno_t rerr = sysctl_net_routetable(ns, oid, oidlen, oldp, oldlenp);
            mb_netstack_release(ns);
            return rerr;
        }
        if (oid[1] == PF_LINK && oidlen >= 5U && oid[2] == NETLINK_GENERIC) {
            mb_cred_t *cr = mb_proc_get_cred(cur);
            mb_netstack_t *ns = mb_jail_proc_netstack(cr);
            mb_cred_release(cr);
            if (oid[3] == IFMIB_SYSTEM && oid[4] == IFMIB_IFCOUNT) {
                mb_iface_info_t *ifs =
                    (mb_iface_info_t *)mb_kmalloc(MB_NET_MAX_IFACES * sizeof(*ifs),
                                                  alignof(mb_iface_info_t));
                if (ifs == nullptr) {
                    mb_netstack_release(ns);
                    return MB_ENOMEM;
                }
                size_t n = mb_net_list_ifaces(ns, ifs, MB_NET_MAX_IFACES);
                mb_kfree(ifs, MB_NET_MAX_IFACES * sizeof(*ifs), alignof(mb_iface_info_t));
                mb_netstack_release(ns);
                return sysctl_out_i32(oldp, oldlenp, (int32_t)n);
            }
            if (oid[3] == IFMIB_IFDATA && oid[4] >= 1) {
                mb_iface_info_t inf = {};
                bool ok = mb_net_get_iface_by_index(ns, (uint32_t)oid[4], &inf);
                mb_netstack_release(ns);
                if (!ok) {
                    return MB_ENOENT;
                }
                struct ifmibdata imd = {};
                memcpy(imd.ifmd_name, inf.name, sizeof(imd.ifmd_name));
                imd.ifmd_flags = (int)inf.flags;
                imd.ifmd_data.ifi_type = (inf.kind == MB_IF_LOOPBACK) ? IFT_LOOP : IFT_ETHER;
                imd.ifmd_data.ifi_mtu = inf.mtu;
                imd.ifmd_data.ifi_link_state = inf.link_up ? LINK_STATE_UP : LINK_STATE_DOWN;
                imd.ifmd_data.ifi_ipackets = inf.ipackets;
                imd.ifmd_data.ifi_opackets = inf.opackets;
                imd.ifmd_data.ifi_ibytes = inf.ibytes;
                imd.ifmd_data.ifi_obytes = inf.obytes;
                return sysctl_out_bytes(oldp, oldlenp, &imd, sizeof(imd));
            }
            mb_netstack_release(ns);
            return MB_ENOENT;
        }
        if (oid[1] == 9080) {
            return sysctl_out_i32(oldp, oldlenp, 1);
        }
        if (oid[1] == 9081) {
            return sysctl_out_i32(oldp, oldlenp, 0);
        }
        if (oid[1] == 9082) {
            return sysctl_unix_pcblist(MB_SOCK_STREAM, oldp, oldlenp);
        }
        if (oid[1] == 9083) {
            return sysctl_unix_pcblist(MB_SOCK_DGRAM, oldp, oldlenp);
        }
        if (oid[1] == 9084) {
            return sysctl_unix_pcblist(MB_SOCK_SEQPACKET, oldp, oldlenp);
        }
        if (oid[1] == 9085) {
            return sysctl_inet_pcblist(MB_IPPROTO_TCP, oldp, oldlenp);
        }
        if (oid[1] == 9086) {
            return sysctl_inet_pcblist(MB_IPPROTO_UDP, oldp, oldlenp);
        }
        if (oid[1] == 9087) {
            mb_cred_t *cr = mb_proc_get_cred(cur);
            mb_netstack_t *ns = mb_jail_proc_netstack(cr);
            mb_cred_release(cr);
            const char *cur_cc = mb_net_get_default_tcp_cc(ns);
            mb_errno_t oerr = sysctl_out_str(oldp, oldlenp, cur_cc);
            if (newp != 0ULL && newlen > 0U && newlen < 16U) {
                char alg[16] = {};
                mb_errno_t err = arch_copyin(newp, alg, newlen);
                if (mb_is_ok(err)) {
                    alg[newlen] = '\0';
                    err = mb_net_set_default_tcp_cc(ns, alg);
                }
                mb_netstack_release(ns);
                return err;
            }
            mb_netstack_release(ns);
            return oerr;
        }
        if (oid[1] == 9088) {
            return sysctl_out_str(oldp, oldlenp, "cubic newreno");
        }
        if (oidlen >= 4U && oid[1] == PF_INET && oid[2] == IPPROTO_IP &&
            oid[3] == IPCTL_FORWARDING) {
            mb_cred_t *cr = mb_proc_get_cred(cur);
            mb_netstack_t *ns = mb_jail_proc_netstack(cr);
            mb_cred_release(cr);
            int32_t cur_v = mb_netstack_get_forwarding(ns) ? 1 : 0;
            mb_errno_t oerr = sysctl_out_i32(oldp, oldlenp, cur_v);
            if (newp != 0ULL && newlen >= sizeof(int)) {
                int nv = 0;
                mb_errno_t err = arch_copyin(newp, &nv, sizeof(nv));
                if (mb_is_ok(err)) {
                    mb_netstack_set_forwarding(ns, nv != 0);
                } else {
                    oerr = err;
                }
            }
            mb_netstack_release(ns);
            return oerr;
        }
        return MB_ENOENT;
    }

    /* CTL_DEBUG (5) */
    if (oid[0] == CTL_DEBUG && oid[1] == 9007) { /* debug.mb.force_unbind_blk */
        int32_t unit = 0;
        if (newp != 0ULL && newlen >= sizeof(int32_t)) {
            mb_errno_t err = arch_copyin(newp, &unit, sizeof(unit));
            if (mb_is_err(err)) {
                return err;
            }
            uint32_t rem = 999U;
            err = mb_pci_force_unbind_blk((uint32_t)unit, &rem);
            if (mb_is_err(err)) {
                return err;
            }
            return sysctl_out_i32(oldp, oldlenp, (int32_t)rem);
        }
        return sysctl_out_i32(oldp, oldlenp, 0);
    }
    if (oid[0] == CTL_DEBUG && oid[1] == 9008) { /* debug.mb.force_unbind_net */
        int32_t trigger = 0;
        if (newp != 0ULL && newlen >= sizeof(int32_t)) {
            mb_errno_t err = arch_copyin(newp, &trigger, sizeof(trigger));
            if (mb_is_err(err)) {
                return err;
            }
            uint32_t rem = 999U;
            err = mb_net_force_unbind_nic(mb_netstack_default(), &rem);
            if (mb_is_err(err)) {
                return err;
            }
            return sysctl_out_i32(oldp, oldlenp, (int32_t)rem);
        }
        return sysctl_out_i32(oldp, oldlenp, 0);
    }
    if (oid[0] == CTL_DEBUG && oid[1] == 9009) { /* debug.mb.force_unbind_nvme */
        int32_t unit = 0;
        if (newp != 0ULL && newlen >= sizeof(int32_t)) {
            mb_errno_t err = arch_copyin(newp, &unit, sizeof(unit));
            if (mb_is_err(err)) {
                return err;
            }
            uint32_t rem = 999U;
            err = mb_nvme_force_unbind((uint32_t)unit, &rem);
            if (mb_is_err(err)) {
                return err;
            }
            return sysctl_out_i32(oldp, oldlenp, (int32_t)rem);
        }
        return sysctl_out_i32(oldp, oldlenp, 0);
    }
    if (oid[0] == CTL_DEBUG && oid[1] == 9010) { /* debug.mb.force_unbind_xhci */
        int32_t unit = 0;
        if (newp != 0ULL && newlen >= sizeof(int32_t)) {
            mb_errno_t err = arch_copyin(newp, &unit, sizeof(unit));
            if (mb_is_err(err)) {
                return err;
            }
            uint32_t rem = 999U;
            err = mb_xhci_force_unbind((uint32_t)unit, &rem);
            if (mb_is_err(err)) {
                return err;
            }
            return sysctl_out_i32(oldp, oldlenp, (int32_t)rem);
        }
        return sysctl_out_i32(oldp, oldlenp, 0);
    }
    if (oid[0] == CTL_DEBUG && oid[1] == 9020) { /* debug.mb.power.pulse_island */
        int32_t id = 0;
        if (newp != 0ULL && newlen >= sizeof(int32_t)) {
            mb_errno_t err = arch_copyin(newp, &id, sizeof(id));
            if (mb_is_err(err)) {
                return err;
            }
            err = mb_power_island_demand_pulse((uint16_t)id, ctx);
            if (mb_is_err(err)) {
                return err;
            }
            return sysctl_out_i32(oldp, oldlenp, id);
        }
        return sysctl_out_i32(oldp, oldlenp, 0);
    }
    if (oid[0] == CTL_DEBUG && oid[1] == 9021) { /* debug.mb.power.inject_fail */
        int32_t val = 0;
        if (newp != 0ULL && newlen >= sizeof(int32_t)) {
            mb_errno_t err = arch_copyin(newp, &val, sizeof(val));
            if (mb_is_err(err)) {
                return err;
            }
            if (val < 0) {
                uint16_t id = (uint16_t)(-val - 1);
                (void)mb_power_island_reset_failed(id);
            } else {
                uint16_t id = (uint16_t)((uint32_t)val >> 8);
                int32_t step = (int32_t)((uint32_t)val & 0xffU);
                mb_power_island_inject_fail(id, step);
            }
        }
        return sysctl_out_i32(oldp, oldlenp, val);
    }
    if (oid[0] == CTL_DEBUG && oid[1] == 9022) { /* debug.mb.power.synth_load */
        uint32_t pct = 0U;
        if (newp != 0ULL && newlen >= sizeof(uint32_t)) {
            mb_errno_t err = arch_copyin(newp, &pct, sizeof(pct));
            if (mb_is_err(err)) {
                return err;
            }
            mb_thermal_set_synth_load(pct);
        }
        return sysctl_out_u32(oldp, oldlenp, pct);
    }
    if (oid[0] == CTL_DEBUG && oid[1] == 9023) { /* debug.mb.power.synth_temp_mc */
        int32_t mc = 0;
        if (newp != 0ULL && newlen >= sizeof(int32_t)) {
            mb_errno_t err = arch_copyin(newp, &mc, sizeof(mc));
            if (mb_is_err(err)) {
                return err;
            }
            mb_thermal_set_synth_temp(mc);
        }
        mb_power_telemetry_t pt = {};
        mb_power_get_telemetry(&pt);
        return sysctl_out_i32(oldp, oldlenp, pt.peak_temp_mc);
    }
    if (oid[0] == CTL_DEBUG && oid[1] == 9024) { /* debug.mb.power.budget_cap_mw */
        uint32_t mw = 0U;
        if (newp != 0ULL && newlen >= sizeof(uint32_t)) {
            mb_errno_t err = arch_copyin(newp, &mw, sizeof(mw));
            if (mb_is_err(err)) {
                return err;
            }
            mb_thermal_set_budget_cap(mw);
        }
        mb_power_telemetry_t pt = {};
        mb_power_get_telemetry(&pt);
        return sysctl_out_u32(oldp, oldlenp, pt.group_budget_mw);
    }
    if (oid[0] == CTL_DEBUG && oid[1] == 9025) { /* debug.mb.power.reset_emergency */
        int32_t v = 0;
        if (newp != 0ULL && newlen >= sizeof(int32_t)) {
            mb_errno_t err = arch_copyin(newp, &v, sizeof(v));
            if (mb_is_err(err)) {
                return err;
            }
            if (v != 0) {
                mb_thermal_reset_emergency();
            }
        }
        mb_power_telemetry_t pt = {};
        mb_power_get_telemetry(&pt);
        return sysctl_out_i32(oldp, oldlenp, pt.emergency_shutdown ? 1 : 0);
    }
    if (oid[0] == CTL_DEBUG && oid[1] == 9030) { /* debug.mb.accel.unbind */
        char eng[32] = {};
        if (newp != 0ULL && newlen > 0U) {
            size_t clen = (newlen < sizeof(eng) - 1U) ? newlen : (sizeof(eng) - 1U);
            mb_errno_t err = arch_copyin(newp, eng, clen);
            if (mb_is_err(err)) {
                return err;
            }
            eng[clen] = '\0';
            while (clen > 0U && (eng[clen - 1U] == '\n' || eng[clen - 1U] == '\r')) {
                eng[--clen] = '\0';
            }
            uint32_t rem = 999U;
            err = mb_accel_force_unbind(eng, &rem);
            if (mb_is_err(err)) {
                return err;
            }
            char resp[48];
            mb_snprintf(resp, sizeof(resp), "unbound:%s:ledger=%u", eng, (unsigned int)rem);
            return sysctl_out_str(oldp, oldlenp, resp);
        }
        return sysctl_out_str(oldp, oldlenp, "ready");
    }
    static uint32_t g_last_input_unbind_rem = 0U;
    static uint32_t g_last_sound_unbind_rem = 0U;
    if (oid[0] == CTL_DEBUG && oid[1] == 9031) { /* debug.mb.input.unbind */
        int unit = -1;
        if (newp != 0ULL && newlen >= sizeof(unit)) {
            mb_errno_t err = arch_copyin(newp, &unit, sizeof(unit));
            if (mb_is_err(err)) {
                return err;
            }
            if (unit < 0) {
                return MB_EINVAL;
            }
            uint32_t rem = 999U;
            err = mb_input_force_unbind((uint32_t)unit, &rem);
            if (mb_is_err(err)) {
                return err;
            }
            g_last_input_unbind_rem = rem;
        }
        return sysctl_out_i32(oldp, oldlenp, (int32_t)g_last_input_unbind_rem);
    }
    if (oid[0] == CTL_DEBUG && oid[1] == 9032) { /* debug.mb.sound.unbind */
        int unit = -1;
        if (newp != 0ULL && newlen >= sizeof(unit)) {
            mb_errno_t err = arch_copyin(newp, &unit, sizeof(unit));
            if (mb_is_err(err)) {
                return err;
            }
            if (unit < 0) {
                return MB_EINVAL;
            }
            uint32_t rem = 999U;
            err = mb_sound_force_unbind((uint32_t)unit, &rem);
            if (mb_is_err(err)) {
                return err;
            }
            g_last_sound_unbind_rem = rem;
        }
        return sysctl_out_i32(oldp, oldlenp, (int32_t)g_last_sound_unbind_rem);
    }

    /* CTL_HW (6) */
    if (oid[0] == CTL_HW) {
        switch (oid[1]) {
        case HW_MACHINE:
            return sysctl_out_str(oldp, oldlenp, arch_freebsd_machine());
        case HW_MACHINE_ARCH:
            return sysctl_out_str(oldp, oldlenp, arch_isa_name());
        case HW_MODEL:
            return sysctl_out_str(oldp, oldlenp, "ModernBSD Virtual CPU");
        case HW_NCPU:
            return sysctl_out_i32(oldp, oldlenp, (int32_t)mb_online_cpu_count());
        case HW_PAGESIZE:
            return sysctl_out_i32(oldp, oldlenp, 4096);
        case HW_PHYSMEM:
        case HW_USERMEM:
        case HW_REALMEM:
            return sysctl_out_u64(oldp, oldlenp, mb_mem_boot_info()->total_ram_bytes);
        case 9003: /* hw.availpages */
            return sysctl_out_u64(oldp, oldlenp, mb_frame_free_count());
        case 9004: { /* hw.pagesizes */
            uint64_t ps[2] = { 4096ULL, 2ULL * 1024ULL * 1024ULL };
            return sysctl_out_bytes(oldp, oldlenp, ps, sizeof(ps));
        }
        case 9090: /* hw.clockrate */
            return sysctl_out_i32(oldp, oldlenp, 2000);
        case 9091: { /* hw.bus.info */
            struct u_businfo bi = { .ub_version = BUS_USER_VERSION, .ub_generation = 1 };
            return sysctl_out_bytes(oldp, oldlenp, &bi, sizeof(bi));
        }
        case 9092: /* hw.bus.devices */
            return sysctl_hw_bus_devices(oid, oidlen, oldp, oldlenp);
        case 9093: /* hw.bus.rman */
            return (oidlen >= 4U) ? MB_ENOENT : sysctl_out_bytes(oldp, oldlenp, nullptr, 0U);
        case 9094: /* hw.bus.devctl_queue */
            return sysctl_out_i32(oldp, oldlenp, (int32_t)mb_devctl_queue_len());
        case 9095: /* hw.bus.devctl_nomatch_enabled */
            return sysctl_out_i32(oldp, oldlenp, 1);
        case 9200: { /* hw.iommu.backend */
            mb_iommu_stats_t is = {};
            mb_iommu_get_stats(&is);
            const char *bname = "none";
            if (is.backend == MB_IOMMU_BACKEND_VTD) {
                bname = "intel-vtd";
            } else if (is.backend == MB_IOMMU_BACKEND_AMDVI) {
                bname = "amd-vi";
            } else if (is.backend == MB_IOMMU_BACKEND_SMMUV3) {
                bname = "arm-smmuv3";
            } else if (is.backend == MB_IOMMU_BACKEND_RISCV) {
                bname = "riscv-iommu";
            }
            return sysctl_out_str(oldp, oldlenp, bname);
        }
        case 9201: { /* hw.iommu.enabled */
            mb_iommu_stats_t is = {};
            mb_iommu_get_stats(&is);
            return sysctl_out_i32(oldp, oldlenp, is.enabled ? 1 : 0);
        }
        case 9202: { /* hw.iommu.domains */
            mb_iommu_stats_t is = {};
            mb_iommu_get_stats(&is);
            return sysctl_out_u32(oldp, oldlenp, is.active_domains);
        }
        case 9203: { /* hw.iommu.mapped_pages */
            mb_iommu_stats_t is = {};
            mb_iommu_get_stats(&is);
            return sysctl_out_u64(oldp, oldlenp, is.mapped_pages);
        }
        case 9204: { /* hw.iommu.iotlb_flushes */
            mb_iommu_stats_t is = {};
            mb_iommu_get_stats(&is);
            return sysctl_out_u64(oldp, oldlenp, is.iotlb_flushes);
        }
        case 9210: /* hw.acpi.aml_tables */
            return sysctl_out_u32(oldp, oldlenp,
                                  g_syscall_machine_graph != nullptr
                                      ? (uint32_t)g_syscall_machine_graph->aml_tables
                                      : 0U);
        case 9211: /* hw.acpi.aml_nodes */
            return sysctl_out_u32(oldp, oldlenp,
                                  g_syscall_machine_graph != nullptr
                                      ? g_syscall_machine_graph->aml_nodes
                                      : 0U);
        case 9212: /* hw.acpi.aml_devices */
            return sysctl_out_u32(oldp, oldlenp,
                                  g_syscall_machine_graph != nullptr
                                      ? (uint32_t)g_syscall_machine_graph->aml_devices
                                      : 0U);
        case 9220: { /* hw.usb.controllers */
            mb_usb_stats_t us = {};
            mb_usb_get_stats(&us);
            return sysctl_out_u32(oldp, oldlenp, us.controllers);
        }
        case 9221: { /* hw.usb.devices */
            mb_usb_stats_t us = {};
            mb_usb_get_stats(&us);
            return sysctl_out_u32(oldp, oldlenp, us.devices_attached);
        }
        case 9222: { /* hw.usb.keyboards */
            mb_usb_stats_t us = {};
            mb_usb_get_stats(&us);
            return sysctl_out_u32(oldp, oldlenp, us.keyboards);
        }
        case 9223: { /* hw.usb.disks */
            mb_usb_stats_t us = {};
            mb_usb_get_stats(&us);
            return sysctl_out_u32(oldp, oldlenp, us.disks);
        }
        case 9224: { /* hw.usb.kbd_keys_rx */
            mb_usb_stats_t us = {};
            mb_usb_get_stats(&us);
            return sysctl_out_u64(oldp, oldlenp, us.kbd_keys_rx);
        }
        case 9230: { /* dev.nvme.0.%desc */
            const char *m = mb_nvme_model(0U);
            return sysctl_out_str(oldp, oldlenp, m != nullptr ? m : "none");
        }
        case 9231: { /* dev.em.0.%desc */
            mb_nic_dev_t *nic = mb_nic_primary();
            return sysctl_out_str(oldp, oldlenp, nic != nullptr ? mb_nic_desc(nic) : "none");
        }
        case 9232: { /* dev.xhci.0.%desc */
            mb_usb_stats_t us = {};
            mb_usb_get_stats(&us);
            return sysctl_out_str(oldp, oldlenp,
                                  us.controllers > 0U ? "xHCI (generic) USB 3.0 controller" : "none");
        }
        case 9240: { /* hw.acpi.acline */
            mb_power_telemetry_t pt = {};
            mb_power_get_telemetry(&pt);
            return sysctl_out_i32(oldp, oldlenp, pt.ac_online ? 1 : 0);
        }
        case 9241: /* hw.acpi.supported_sleep_state */
            return sysctl_out_str(oldp, oldlenp, "S5");
        case 9242: { /* hw.acpi.cpu.cx_lowest */
            if (newp != 0ULL && newlen > 0U) {
                char s[16] = {};
                size_t cl = (newlen < sizeof(s) - 1U) ? newlen : (sizeof(s) - 1U);
                if (mb_is_ok(arch_copyin(newp, s, cl))) {
                    uint8_t cx = 3U;
                    if (strncmp(s, "C1", 2U) == 0) {
                        cx = 1U;
                    } else if (strncmp(s, "C2", 2U) == 0) {
                        cx = 2U;
                    } else if (strncmp(s, "C3", 2U) == 0 || strncmp(s, "Cmax", 4U) == 0) {
                        cx = 3U;
                    }
                    (void)mb_cpupower_set_cx_lowest(MB_CPU_NONE, cx);
                }
            }
            uint8_t c = mb_cpupower_get_cx_lowest(0U);
            char out_s[8];
            mb_snprintf(out_s, sizeof(out_s), "C%u", (unsigned int)c);
            return sysctl_out_str(oldp, oldlenp, out_s);
        }
        case 9243: /* hw.acpi.battery.units */
            return sysctl_out_i32(oldp, oldlenp, 0);
        case 9244: { /* hw.acpi.thermal.tz0.temperature */
            mb_power_telemetry_t pt = {};
            mb_power_get_telemetry(&pt);
            return sysctl_out_i32(oldp, oldlenp, 2731 + (pt.peak_temp_mc / 100));
        }
        case 9245: { /* hw.acpi.thermal.tz0.active */
            mb_power_telemetry_t pt = {};
            mb_power_get_telemetry(&pt);
            return sysctl_out_i32(oldp, oldlenp, pt.fan_pct > 0U ? (int32_t)pt.fan_pct : -1);
        }
        case 9246: /* hw.acpi.thermal.tz0.passive_cooling */
            return sysctl_out_i32(oldp, oldlenp, 1);
        case 9247: { /* hw.acpi.thermal.tz0._PSV */
            mb_power_telemetry_t pt = {};
            mb_power_get_telemetry(&pt);
            return sysctl_out_i32(oldp, oldlenp, 2731 + (pt.passive_mc / 100));
        }
        case 9248: { /* hw.acpi.thermal.tz0._CRT */
            mb_power_telemetry_t pt = {};
            mb_power_get_telemetry(&pt);
            return sysctl_out_i32(oldp, oldlenp, 2731 + (pt.critical_mc / 100));
        }
        case 9250: { /* dev.cpu.0.freq */
            if (newp != 0ULL && newlen >= sizeof(int32_t)) {
                int32_t mhz = 0;
                mb_errno_t err = arch_copyin(newp, &mhz, sizeof(mhz));
                if (mb_is_err(err)) {
                    return err;
                }
                if (mhz > 0) {
                    (void)mb_cpupower_set_freq_mhz(0U, (uint32_t)mhz);
                }
            }
            return sysctl_out_i32(oldp, oldlenp, (int32_t)mb_cpupower_get_freq_mhz(0U));
        }
        case 9251: { /* dev.cpu.0.freq_levels */
            char buf[192];
            mb_cpupower_format_freq_levels(0U, buf, sizeof(buf));
            return sysctl_out_str(oldp, oldlenp, buf);
        }
        case 9252: { /* dev.cpu.0.cx_supported */
            char buf[64];
            mb_cpupower_format_cx_supported(0U, buf, sizeof(buf));
            return sysctl_out_str(oldp, oldlenp, buf);
        }
        case 9253: { /* dev.cpu.0.cx_lowest */
            if (newp != 0ULL && newlen > 0U) {
                char s[16] = {};
                size_t cl = (newlen < sizeof(s) - 1U) ? newlen : (sizeof(s) - 1U);
                if (mb_is_ok(arch_copyin(newp, s, cl))) {
                    uint8_t cx = 3U;
                    if (strncmp(s, "C1", 2U) == 0) {
                        cx = 1U;
                    } else if (strncmp(s, "C2", 2U) == 0) {
                        cx = 2U;
                    }
                    (void)mb_cpupower_set_cx_lowest(0U, cx);
                }
            }
            uint8_t c = mb_cpupower_get_cx_lowest(0U);
            char out_s[8];
            mb_snprintf(out_s, sizeof(out_s), "C%u", (unsigned int)c);
            return sysctl_out_str(oldp, oldlenp, out_s);
        }
        case 9254:
        case 9256:
        case 9257:
        case 9258: { /* dev.cpu.{0..3}.cx_usage */
            uint32_t cid = (oid[1] == 9254) ? 0U : (uint32_t)(oid[1] - 9255);
            char buf[96];
            mb_cpupower_format_cx_usage(cid, buf, sizeof(buf));
            return sysctl_out_str(oldp, oldlenp, buf);
        }
        case 9255: /* dev.cpu.0.temperature */
            return sysctl_out_i32(oldp, oldlenp, mb_cpupower_get_temp_dk(0U));
        case 9260: { /* hw.mb.power.peer */
            mb_power_telemetry_t pt = {};
            mb_power_get_telemetry(&pt);
            return sysctl_out_str(oldp, oldlenp, pt.peer_name);
        }
        case 9261: { /* hw.mb.power.islands */
            char *ibuf = (char *)mb_kmalloc(1024U, 16U);
            if (ibuf == nullptr) {
                return MB_ENOMEM;
            }
            mb_power_format_islands(ibuf, 1024U);
            mb_errno_t err = sysctl_out_bytes(oldp, oldlenp, ibuf, strnlen(ibuf, 1023U) + 1U);
            mb_kfree(ibuf, 1024U, 16U);
            return err;
        }
        case 9262: { /* hw.mb.power.islands_total */
            mb_power_telemetry_t pt = {};
            mb_power_get_telemetry(&pt);
            return sysctl_out_u32(oldp, oldlenp, pt.islands_total);
        }
        case 9263: { /* hw.mb.power.islands_on */
            mb_power_telemetry_t pt = {};
            mb_power_get_telemetry(&pt);
            return sysctl_out_u32(oldp, oldlenp, pt.islands_on);
        }
        case 9264: { /* hw.mb.power.islands_off */
            mb_power_telemetry_t pt = {};
            mb_power_get_telemetry(&pt);
            return sysctl_out_u32(oldp, oldlenp, pt.islands_off);
        }
        case 9265: { /* hw.mb.power.islands_failed */
            mb_power_telemetry_t pt = {};
            mb_power_get_telemetry(&pt);
            return sysctl_out_u32(oldp, oldlenp, pt.islands_failed);
        }
        case 9266: { /* hw.mb.power.transitions */
            mb_power_telemetry_t pt = {};
            mb_power_get_telemetry(&pt);
            return sysctl_out_u64(oldp, oldlenp, pt.power_transitions);
        }
        case 9267: { /* hw.mb.power.active_mw */
            mb_power_telemetry_t pt = {};
            mb_power_get_telemetry(&pt);
            return sysctl_out_u32(oldp, oldlenp, pt.active_power_mw);
        }
        case 9268: { /* hw.mb.power.idle_mw */
            mb_power_telemetry_t pt = {};
            mb_power_get_telemetry(&pt);
            return sysctl_out_u32(oldp, oldlenp, pt.idle_power_mw);
        }
        case 9269: { /* hw.mb.power.budget_mw */
            mb_power_telemetry_t pt = {};
            mb_power_get_telemetry(&pt);
            return sysctl_out_u32(oldp, oldlenp, pt.group_budget_mw);
        }
        case 9270: { /* hw.mb.power.allocated_mw */
            mb_power_telemetry_t pt = {};
            mb_power_get_telemetry(&pt);
            return sysctl_out_u32(oldp, oldlenp, pt.allocated_mw);
        }
        case 9271: { /* hw.mb.power.temp_mc */
            mb_power_telemetry_t pt = {};
            mb_power_get_telemetry(&pt);
            return sysctl_out_i32(oldp, oldlenp, pt.peak_temp_mc);
        }
        case 9272: { /* hw.mb.power.thermal_state */
            mb_power_telemetry_t pt = {};
            mb_power_get_telemetry(&pt);
            return sysctl_out_str(oldp, oldlenp,
                                  mb_thermal_state_name((enum mb_thermal_state)pt.thermal_state));
        }
        case 9273: { /* hw.mb.power.fan_pct */
            mb_power_telemetry_t pt = {};
            mb_power_get_telemetry(&pt);
            return sysctl_out_u32(oldp, oldlenp, pt.fan_pct);
        }
        case 9274: { /* hw.mb.power.poll_ms */
            mb_power_telemetry_t pt = {};
            mb_power_get_telemetry(&pt);
            return sysctl_out_u32(oldp, oldlenp, pt.poll_interval_ms);
        }
        case 9275: { /* hw.mb.power.trips */
            mb_power_telemetry_t pt = {};
            mb_power_get_telemetry(&pt);
            return sysctl_out_u64(oldp, oldlenp, pt.thermal_trips);
        }
        case 9276: { /* hw.mb.power.emergency_trip */
            mb_power_telemetry_t pt = {};
            mb_power_get_telemetry(&pt);
            return sysctl_out_i32(oldp, oldlenp, pt.emergency_shutdown ? 1 : 0);
        }
        case 9277: { /* hw.mb.power.domains */
            char *dbuf = (char *)mb_kmalloc(1024U, 16U);
            if (dbuf == nullptr) {
                return MB_ENOMEM;
            }
            mb_thermal_format_domains(dbuf, 1024U);
            mb_errno_t err = sysctl_out_bytes(oldp, oldlenp, dbuf, strnlen(dbuf, 1023U) + 1U);
            mb_kfree(dbuf, 1024U, 16U);
            return err;
        }
        case 9280: /* hw.dri.count */
            return sysctl_out_u32(oldp, oldlenp, (uint32_t)mb_accel_drm_count());
        case 9285: { /* dev.drm.0.name */
            mb_drm_dev_t *d = mb_accel_drm_get(0U);
            return sysctl_out_str(oldp, oldlenp, d != nullptr ? d->name : "none");
        }
        case 9286: { /* hw.mb.accel.engines */
            char ebuf[512];
            mb_accel_format_engines(ebuf, sizeof(ebuf));
            return sysctl_out_str(oldp, oldlenp, ebuf);
        }
        case 9287: {
            mb_accel_telemetry_t at = {};
            mb_accel_get_telemetry(&at);
            return sysctl_out_u64(oldp, oldlenp, at.zero_copy_handoffs);
        }
        case 9288: {
            mb_accel_telemetry_t at = {};
            mb_accel_get_telemetry(&at);
            return sysctl_out_u64(oldp, oldlenp, at.cpu_copy_bytes);
        }
        case 9289: {
            mb_accel_telemetry_t at = {};
            mb_accel_get_telemetry(&at);
            return sysctl_out_u64(oldp, oldlenp, at.vpu_frames);
        }
        case 9290: {
            mb_accel_telemetry_t at = {};
            mb_accel_get_telemetry(&at);
            return sysctl_out_u64(oldp, oldlenp, at.gpu_frames);
        }
        case 9291: {
            mb_accel_telemetry_t at = {};
            mb_accel_get_telemetry(&at);
            return sysctl_out_u64(oldp, oldlenp, at.disp_flips);
        }
        case 9292: {
            mb_accel_telemetry_t at = {};
            mb_accel_get_telemetry(&at);
            return sysctl_out_u64(oldp, oldlenp, at.npu_jobs);
        }
        case 9293: {
            mb_accel_telemetry_t at = {};
            mb_accel_get_telemetry(&at);
            return sysctl_out_u32(oldp, oldlenp, at.active_dmabufs);
        }
        case 9294: {
            mb_accel_telemetry_t at = {};
            mb_accel_get_telemetry(&at);
            return sysctl_out_u32(oldp, oldlenp, at.active_fences);
        }
        case 9295: {
            mb_accel_telemetry_t at = {};
            mb_accel_get_telemetry(&at);
            return sysctl_out_u32(oldp, oldlenp, at.qos_tier);
        }
        case 9296: {
            mb_accel_telemetry_t at = {};
            mb_accel_get_telemetry(&at);
            return sysctl_out_u32(oldp, oldlenp, at.fps_cap);
        }
        case 9297: {
            mb_accel_telemetry_t at = {};
            mb_accel_get_telemetry(&at);
            return sysctl_out_i32(oldp, oldlenp, at.fwfb_handed_over ? 1 : 0);
        }
        case 9298: {
            mb_accel_telemetry_t at = {};
            mb_accel_get_telemetry(&at);
            return sysctl_out_u32(oldp, oldlenp, at.last_unbind_ledger_rem);
        }
        case 9300: { /* hw.snd.default_unit */
            if (newp != 0ULL && newlen >= sizeof(int32_t)) {
                int32_t u = 0;
                mb_errno_t err = arch_copyin(newp, &u, sizeof(u));
                if (mb_is_err(err)) {
                    return err;
                }
                if (u >= 0) {
                    mb_sound_set_default_unit((uint32_t)u);
                }
            }
            return sysctl_out_i32(oldp, oldlenp, (int32_t)mb_sound_default_unit());
        }
        case 9301: /* hw.snd.verbose */
            return sysctl_out_i32(oldp, oldlenp, 1);
        case 9302: /* hw.snd.maxautovchans */
            return sysctl_out_i32(oldp, oldlenp, 16);
        case 9310: {
            mb_input_stats_t is = {};
            mb_input_get_stats(&is);
            return sysctl_out_u32(oldp, oldlenp, is.devices_active);
        }
        case 9311: {
            mb_input_stats_t is = {};
            mb_input_get_stats(&is);
            return sysctl_out_u32(oldp, oldlenp, is.virtio_devices);
        }
        case 9312: {
            mb_input_stats_t is = {};
            mb_input_get_stats(&is);
            return sysctl_out_u32(oldp, oldlenp, is.usb_hid_devices);
        }
        case 9313: {
            mb_input_stats_t is = {};
            mb_input_get_stats(&is);
            return sysctl_out_u64(oldp, oldlenp, is.total_events);
        }
        case 9314:
            return sysctl_out_u32(oldp, oldlenp, g_last_input_unbind_rem);
        case 9320: {
            mb_sound_stats_t ss = {};
            mb_sound_get_stats(&ss);
            return sysctl_out_u32(oldp, oldlenp, ss.devices_active);
        }
        case 9321: {
            mb_sound_stats_t ss = {};
            mb_sound_get_stats(&ss);
            return sysctl_out_u32(oldp, oldlenp, ss.virtio_snd_count);
        }
        case 9322: {
            mb_sound_stats_t ss = {};
            mb_sound_get_stats(&ss);
            return sysctl_out_u32(oldp, oldlenp, ss.hda_count);
        }
        case 9323: {
            mb_sound_stats_t ss = {};
            mb_sound_get_stats(&ss);
            return sysctl_out_u32(oldp, oldlenp, ss.usb_audio_count);
        }
        case 9324: {
            mb_sound_stats_t ss = {};
            mb_sound_get_stats(&ss);
            return sysctl_out_u64(oldp, oldlenp, ss.total_frames_played);
        }
        case 9325: {
            mb_sound_stats_t ss = {};
            mb_sound_get_stats(&ss);
            return sysctl_out_u64(oldp, oldlenp, ss.total_frames_captured);
        }
        case 9326:
            return sysctl_out_u32(oldp, oldlenp, g_last_sound_unbind_rem);
        default:
            return MB_ENOENT;
        }
    }

    /* CTL_USER (8) */
    if (oid[0] == CTL_USER) {
        if (oid[1] == USER_CS_PATH) {
            return sysctl_out_str(oldp, oldlenp, "/sbin:/bin:/usr/sbin:/usr/bin:/rescue");
        }
        if (oid[1] == 9100) {
            return sysctl_out_str(oldp, oldlenp, "/usr/local");
        }
    }

    /* Security / Jail (900) */
    if (oid[0] == 900) {
        if (oid[1] == 1) {
            mb_cred_t *c = mb_proc_get_cred(cur);
            int32_t j = (c->jail_id != 0U) ? 1 : 0;
            mb_cred_release(c);
            return sysctl_out_i32(oldp, oldlenp, j);
        }
        if (oid[1] == 2 || oid[1] == 3) {
            return sysctl_out_i32(oldp, oldlenp, 1);
        }
        if (oidlen == 4U && oid[1] == MB_MAC_SYSCTL_SUB && oid[2] == MB_MAC_UGIDFW_RULES_NODE) {
            uint32_t slot = (uint32_t)oid[3];
            if (newp != 0ULL) {
                mb_cred_t *cr = mb_proc_get_cred(cur);
                bool is_root = (cr->euid == 0U);
                mb_cred_release(cr);
                if (!is_root) {
                    return MB_EPERM;
                }
                if (newlen == 0U) {
                    return mb_mac_ugidfw_del_rule(slot);
                }
                if (newlen != sizeof(struct mac_bsdextended_rule)) {
                    return MB_EINVAL;
                }
                struct mac_bsdextended_rule ur = {};
                mb_errno_t cerr = arch_copyin(newp, &ur, sizeof(ur));
                if (mb_is_err(cerr)) {
                    return cerr;
                }
                mb_ugidfw_rule_t kr = {
                    .active = true,
                    .s_flags = (uint32_t)ur.mbr_subject.mbs_flags,
                    .s_neg = (uint32_t)ur.mbr_subject.mbs_neg,
                    .s_uid_min = ur.mbr_subject.mbs_uid_min,
                    .s_uid_max = ur.mbr_subject.mbs_uid_max,
                    .s_gid_min = ur.mbr_subject.mbs_gid_min,
                    .s_gid_max = ur.mbr_subject.mbs_gid_max,
                    .s_prison = ur.mbr_subject.mbs_prison,
                    .o_flags = (uint32_t)ur.mbr_object.mbo_flags,
                    .o_neg = (uint32_t)ur.mbr_object.mbo_neg,
                    .o_uid_min = ur.mbr_object.mbo_uid_min,
                    .o_uid_max = ur.mbr_object.mbo_uid_max,
                    .o_gid_min = ur.mbr_object.mbo_gid_min,
                    .o_gid_max = ur.mbr_object.mbo_gid_max,
                    .o_fsid = { ur.mbr_object.mbo_fsid.val[0], ur.mbr_object.mbo_fsid.val[1] },
                    .o_type = (uint32_t)ur.mbr_object.mbo_type,
                    .mode = ur.mbr_mode,
                };
                return mb_mac_ugidfw_set_rule(slot, &kr);
            }
            mb_ugidfw_rule_t kr = {};
            mb_errno_t gerr = mb_mac_ugidfw_get_rule(slot, &kr);
            if (mb_is_err(gerr)) {
                return gerr;
            }
            struct mac_bsdextended_rule ur = {
                .mbr_subject = {
                    .mbs_flags = (int)kr.s_flags,
                    .mbs_neg = (int)kr.s_neg,
                    .mbs_uid_min = kr.s_uid_min,
                    .mbs_uid_max = kr.s_uid_max,
                    .mbs_gid_min = kr.s_gid_min,
                    .mbs_gid_max = kr.s_gid_max,
                    .mbs_prison = kr.s_prison,
                },
                .mbr_object = {
                    .mbo_flags = (int)kr.o_flags,
                    .mbo_neg = (int)kr.o_neg,
                    .mbo_uid_min = kr.o_uid_min,
                    .mbo_uid_max = kr.o_uid_max,
                    .mbo_gid_min = kr.o_gid_min,
                    .mbo_gid_max = kr.o_gid_max,
                    .mbo_fsid = { .val = { kr.o_fsid[0], kr.o_fsid[1] } },
                    .mbo_type = (int)kr.o_type,
                },
                .mbr_mode = (mode_t)kr.mode,
            };
            return sysctl_out_bytes(oldp, oldlenp, &ur, sizeof(ur));
        }
        if (oidlen == 3U && oid[1] == 10 && oid[2] == 3) { /* security.jail.list */
            mb_cred_t *c = mb_proc_get_cred(cur);
            uint32_t vjid = c->jail_id;
            mb_cred_release(c);
            constexpr size_t MAX_J = 32U;
            mb_jail_snapshot_t *snaps =
                (mb_jail_snapshot_t *)mb_kmalloc(MAX_J * sizeof(*snaps),
                                                 alignof(mb_jail_snapshot_t));
            if (snaps == nullptr) {
                return MB_ENOMEM;
            }
            size_t nj = mb_jail_list_visible(vjid, snaps, MAX_J);
            if (nj == 0U) {
                mb_kfree(snaps, MAX_J * sizeof(*snaps), alignof(mb_jail_snapshot_t));
                return sysctl_out_bytes(oldp, oldlenp, nullptr, 0U);
            }
            size_t total = nj * sizeof(struct xprison);
            struct xprison *xp = (struct xprison *)mb_kmalloc(total, alignof(struct xprison));
            if (xp == nullptr) {
                mb_kfree(snaps, MAX_J * sizeof(*snaps), alignof(mb_jail_snapshot_t));
                return MB_ENOMEM;
            }
            memset(xp, 0, total);
            for (size_t i = 0U; i < nj; i++) {
                xp[i].pr_version = XPRISON_VERSION;
                xp[i].pr_id = snaps[i].jid;
                xp[i].pr_state = snaps[i].state;
                xp[i].pr_cpusetid = (cpusetid_t)snaps[i].cpuset_id;
                size_t pl = strnlen(snaps[i].path, sizeof(xp[i].pr_path) - 1U);
                memcpy(xp[i].pr_path, snaps[i].path, pl);
                size_t hl = strnlen(snaps[i].hostname, sizeof(xp[i].pr_host) - 1U);
                memcpy(xp[i].pr_host, snaps[i].hostname, hl);
                size_t nl = strnlen(snaps[i].name, sizeof(xp[i].pr_name) - 1U);
                memcpy(xp[i].pr_name, snaps[i].name, nl);
                xp[i].pr_ip4s = 0U;
                xp[i].pr_ip6s = 0U;
            }
            mb_errno_t oerr = sysctl_out_bytes(oldp, oldlenp, xp, total);
            mb_kfree(xp, total, alignof(struct xprison));
            mb_kfree(snaps, MAX_J * sizeof(*snaps), alignof(mb_jail_snapshot_t));
            return oerr;
        }
    }

    return MB_ENOENT;
}

static void monotonic_timespec(struct timespec *MB_NONNULL ts) {
    uint64_t ticks = arch_ticks_now();
    uint64_t freq = arch_ticks_freq();
    if (freq == 0ULL) {
        freq = 1000000ULL;
    }
    ts->tv_sec = (time_t)(ticks / freq);
    ts->tv_nsec = (long)(((ticks % freq) * 1000000000ULL) / freq);
}

bool mb_sys_dispatch_sysctl(mb_proc_t *MB_NONNULL p, uint32_t num,
                            const uint64_t args[MB_NONNULL static 8], mb_sysret_t *MB_NONNULL ret,
                            mb_errno_t *MB_NONNULL out_err, mb_sleepable_t *MB_NONNULL ctx)
    MB_REQUIRES(ctx) {
    switch (num) {
    case SYS___sysctl: {
        uint64_t name_ua = args[0];
        uint32_t namelen = (uint32_t)args[1];
        if (namelen == 0U || namelen > 16U) {
            *out_err = MB_EINVAL;
            return true;
        }
        int32_t oid[16] = {};
        mb_errno_t err = arch_copyin(name_ua, oid, namelen * sizeof(int32_t));
        if (!mb_is_err(err)) {
            err = sysctl_eval_oid(p, oid, namelen, args[2], args[3], args[4], (size_t)args[5], ctx);
        }
        *out_err = err;
        ret->r0 = 0ULL;
        return true;
    }

    case SYS___sysctlbyname: {
        uint64_t name_ua = args[0];
        size_t namelen = (size_t)args[1];
        if (namelen == 0U || namelen >= 128U) {
            *out_err = MB_EINVAL;
            return true;
        }
        char name[128] = {};
        mb_errno_t err = arch_copyin(name_ua, name, namelen);
        if (mb_is_err(err)) {
            *out_err = err;
            return true;
        }
        name[namelen] = '\0';
        for (size_t i = 0U; i < MB_ARRAY_LEN(g_sysctl_names); i++) {
            if (strcmp(g_sysctl_names[i].name, name) == 0) {
                *out_err = sysctl_eval_oid(p, g_sysctl_names[i].oid, g_sysctl_names[i].len, args[2],
                                           args[3], args[4], (size_t)args[5], ctx);
                ret->r0 = 0ULL;
                return true;
            }
        }
        mb_sysctl_info_t dinfo = {};
        if (mb_sysctl_find_by_name(name, &dinfo)) {
            *out_err = sysctl_eval_oid(p, dinfo.oid, dinfo.oid_len, args[2], args[3], args[4],
                                       (size_t)args[5], ctx);
            ret->r0 = 0ULL;
            return true;
        }
        *out_err = MB_ENOENT;
        return true;
    }

    case SYS_clock_gettime: {
        struct timespec ts = {};
        monotonic_timespec(&ts);
        if ((clockid_t)args[0] == CLOCK_REALTIME || (clockid_t)args[0] == CLOCK_REALTIME_FAST ||
            (clockid_t)args[0] == CLOCK_REALTIME_PRECISE) {
            ts.tv_sec += 1766800000LL;
        }
        *out_err = arch_copyout(&ts, args[1], sizeof(ts));
        ret->r0 = 0ULL;
        return true;
    }

    case SYS_clock_getres: {
        struct timespec ts = { .tv_sec = 0, .tv_nsec = 1000 };
        if (args[1] != 0ULL) {
            *out_err = arch_copyout(&ts, args[1], sizeof(ts));
        }
        ret->r0 = 0ULL;
        return true;
    }

    case SYS_gettimeofday: {
        struct timespec ts = {};
        monotonic_timespec(&ts);
        if (args[0] != 0ULL) {
            struct timeval tv = {
                .tv_sec = ts.tv_sec + 1766800000LL,
                .tv_usec = ts.tv_nsec / 1000L,
            };
            *out_err = arch_copyout(&tv, args[0], sizeof(tv));
        }
        if (!mb_is_err(*out_err) && args[1] != 0ULL) {
            struct timezone tz = {};
            *out_err = arch_copyout(&tz, args[1], sizeof(tz));
        }
        ret->r0 = 0ULL;
        return true;
    }

    case SYS_nanosleep:
    case SYS_clock_nanosleep: {
        uint64_t rqtp_ua = (num == SYS_clock_nanosleep) ? args[2] : args[0];
        uint64_t rmtp_ua = (num == SYS_clock_nanosleep) ? args[3] : args[1];
        struct timespec req = {};
        mb_errno_t err = arch_copyin(rqtp_ua, &req, sizeof(req));
        if (mb_is_err(err)) {
            *out_err = err;
            return true;
        }
        if (req.tv_sec < 0 || req.tv_nsec < 0 || req.tv_nsec >= 1000000000L) {
            *out_err = MB_EINVAL;
            return true;
        }
        uint64_t total_ms = (uint64_t)req.tv_sec * 1000ULL + (uint64_t)req.tv_nsec / 1000000ULL;
        uint64_t waited = 0ULL;
        while (waited < total_ms) {
            if (mb_vfs_has_pending_signal()) {
                if (rmtp_ua != 0ULL) {
                    uint64_t rem_ms = total_ms - waited;
                    struct timespec rem = {
                        .tv_sec = (time_t)(rem_ms / 1000ULL),
                        .tv_nsec = (long)((rem_ms % 1000ULL) * 1000000ULL),
                    };
                    (void)arch_copyout(&rem, rmtp_ua, sizeof(rem));
                }
                *out_err = MB_EINTR;
                return true;
            }
            uint64_t step = (total_ms - waited > 20ULL) ? 20ULL : (total_ms - waited);
            mb_sleep_ms(step, ctx);
            waited += step;
        }
        ret->r0 = 0ULL;
        return true;
    }

    case SYS_getrandom: {
        uint64_t buf_ua = args[0];
        size_t len = (size_t)args[1];
        if (len > 256U) {
            len = 256U;
        }
        uint8_t buf[256];
        if (!mb_rng_is_ready() || mb_is_err(mb_rng_fill(buf, len, ctx))) {
            fill_random_bytes(buf, len);
        }
        *out_err = arch_copyout(buf, buf_ua, len);
        ret->r0 = len;
        return true;
    }

    case SYS_kenv: {
        int what = (int)args[0];
        if (what == KENV_GET && g_syscall_boot_info != nullptr) {
            char key[128];
            mb_errno_t err = arch_copyinstr(args[1], key, sizeof(key), nullptr);
            if (mb_is_err(err)) {
                *out_err = err;
                return true;
            }
            const char *val = arch_boot_kenv_find(g_syscall_boot_info, key);
            if (val == nullptr) {
                *out_err = MB_ENOENT;
                return true;
            }
            size_t vlen = strnlen(val, 255U) + 1U;
            size_t cap = (size_t)args[3];
            size_t ncopy = (cap < vlen) ? cap : vlen;
            err = arch_copyout(val, args[2], ncopy);
            *out_err = err;
            ret->r0 = ncopy;
            return true;
        }
        *out_err = MB_ENOENT;
        return true;
    }

    default:
        return false;
    }
}
