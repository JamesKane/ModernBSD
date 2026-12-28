# LLD: `sysctl` Tree Projections (`sysctl-projection`)

- **Milestone:** M4 (Multi-user)
- **Triggers:** I (Shared interface)
- **Layers:** L5 (`services/proc`, `services/geom`, `services/net`, `drivers/pci`), L6 (`contract/syscall/src/sys_sysctl.c`)
- **Status:** Accepted (2026-12-28)

## 1. Purpose

Replace M2's flat static sysctl table with a structured, self-describing, credential-filtered FreeBSD `sysctl` tree supporting `sysctl -a`, `sysctl <prefix>`, `ps`, `top`, `procstat`, `gpart`, `devinfo`, `dmesg`, `vmstat`, `sockstat`, `w`, and `sysctl` writes — rendering exact FreeBSD ABI structs (`kinfo_proc`, `kinfo_file`, `kinfo_vmentry`, `u_device`, `u_rman`, `vmtotal`, `loadavg`, `xunpcb`) on demand from live L2/L3/L5 state with zero-initialized padding.

## 2. Sysctl Node & Tree Model

```c
enum mb_sysctl_type : uint8_t {
    MB_SYSCTL_NODE = 1,
    MB_SYSCTL_INT = 2,
    MB_SYSCTL_STRING = 3,
    MB_SYSCTL_S64 = 4,
    MB_SYSCTL_OPAQUE = 5,
    MB_SYSCTL_UINT = 6,
    MB_SYSCTL_LONG = 7,
    MB_SYSCTL_ULONG = 8,
    MB_SYSCTL_U64 = 9,
};

typedef struct mb_sysctl_node {
    const char *MB_NONNULL name;  /* dotted canonical path, e.g. "kern.proc.pid" */
    int32_t oid[6];
    uint32_t oidlen;
    uint32_t kind;                /* CTLTYPE_* | CTLFLAG_RD/WR/MPSAFE */
    const char *MB_NONNULL fmt;   /* "A", "I", "IU", "L", "LU", "Q", "QU", "S,kinfo_proc", ... */
    const char *MB_NONNULL descr;
    bool prefix_match;            /* true for dynamic sub-OIDs like kern.proc.pid.<pid> */
} mb_sysctl_node_t;
```

### Meta-OIDs (`CTL_SYSCTL` = 0)
- `CTL_SYSCTL_NAME` (1): returns dotted name for exact or prefix-matched OID (including dynamic suffix such as `.123`).
- `CTL_SYSCTL_NEXT` (2) / `CTL_SYSCTL_NEXTNOSKIP` (7): lexicographic OID walk across all registered leaf nodes so `sysctl -a` and `sysctl kern` enumerate the full tree deterministically.
- `CTL_SYSCTL_NAME2OID` (3): exact name lookup (and dynamic `dev.<driver>.<unit>.*` lookup).
- `CTL_SYSCTL_OIDFMT` (4): `uint32_t kind` + NUL-terminated format string.
- `CTL_SYSCTL_OIDDESCR` (5): NUL-terminated description string.

## 3. Required M4 Projections (From `docs/contract/amd64/sysctl.txt`)

| MIB / OID | Consumer(s) | Rendered ABI Payload |
|---|---|---|
| `kern.proc.{all,proc,pgrp,session,tty,uid,ruid,pid}` | `ps`, `top`, `pgrep`, `pkill`, `w`, `procstat` | Array of verbatim `struct kinfo_proc` (`sizeof == 1088` on 64-bit, zero-padded via `MB_ABI_ZERO`) |
| `kern.proc.args.<pid>` | `ps`, `w`, `procstat -c` | NUL-separated saved `argv` bytes |
| `kern.proc.pathname.<pid>` | `procstat -b` | Saved executable path string |
| `kern.proc.filedesc.<pid>` | `procstat -f`, `sockstat` | Packed `struct kinfo_file` records (8-byte aligned `kf_structsize`) |
| `kern.proc.vmmap.<pid>` | `procstat -v` | Packed `struct kinfo_vmentry` records from `mb_vmspace_t` AVL map |
| `kern.proc.umask.<pid>` | `chmod`, `mkdir`, `pkg` | `uint16_t` umask |
| `kern.file` | `sockstat` | Array of `struct xfile` |
| `kern.msgbuf` | `dmesg` | Ring buffer of kernel `mb_logf` output (64 KiB) |
| `kern.boottime`, `kern.clockrate`, `kern.cp_time`, `kern.cp_times`, `kern.ccpu`, `kern.fscale`, `kern.lastpid`, `kern.pid_max`, `kern.bootfile`, `kern.hostid`, `kern.hostuuid`, `kern.smp.{active,maxcpus}`, `kern.features.*` | `top`, `ps`, `vmstat`, `sysctl`, `dmesg`, `rc` | Verbatim `struct timeval`, `struct clockinfo`, `long[CPUSTATES]`, scalars |
| `kern.geom.confxml` | `gpart`, `geom` | Live XML from `mb_geom_format_confxml()` (M3) |
| `hw.bus.info`, `hw.bus.devices`, `hw.bus.rman`, `hw.bus.devctl_queue`, `dev.*` | `devinfo`, `devmatch`, `devd` | `struct u_businfo`, `struct u_device` (root0/nexus0/acpi0/pcib0/pci0/virtio_pci*/vtblk*/vtrng*/uart0), `struct u_rman` |
| `vm.loadavg`, `vm.vmtotal`, `vm.nswapdev`, `vm.swap_info`, `vm.dmmax`, `vm.stats.sys.*`, `vm.stats.vm.*` | `top`, `vmstat`, `w`, `swapinfo` | `struct loadavg`, `struct vmtotal`, live frame/fault/syscall/switch counters |
| `vfs.conflist`, `vfs.bufspace`, `vfs.root_mount_hold` | `bsdtar`, `top`, `rc` | Array of `struct xvfsconf` (`ufs`, `msdosfs`, `tmpfs`, `devfs`) |
| `net.local.{stream,dgram,seqpacket}.pcblist`, `net.routetable`, `net.link.generic.ifdata`, `net.fibs`, `net.my_fibnum` | `sockstat`, `ifconfig`, `route`, `netstat` | `struct xunpgen`/`struct xunpcb`, `if_msghdr`/`ifa_msghdr` for `lo0` |
| `security.jail.jailed` | `rc`, `pkg`, `sysctl` | `0` (host prison0) |

## 4. Credential Filtering & Stable Opaque IDs

- Every `kern.proc.*` and `kern.file` projection iterates exclusively through L5 credential-filtered iterators (`mb_proc_for_each_visible(cred, cb, ctx)`), never exposing raw process tables to L6.
- Kernel pointers are **never** leaked into `ki_paddr`/`kf_vnode`/`dd_handle`/`unp_vnode`; opaque handles are derived deterministically from stable IDs (PID, lwpid, device unit ID, socket serial).

## 5. Verification

- Compile-time `static_assert`s in `contract/abi/` already verify `sizeof(struct kinfo_proc)`, `sizeof(struct kinfo_file)`, `sizeof(struct kinfo_vmentry)`, `sizeof(struct u_device)`, `sizeof(struct vmtotal)`, `sizeof(struct xunpcb)`.
- Differential output comparison of unmodified FreeBSD `ps`, `top -b -d1`, `procstat -a`, `gpart show`, `devinfo`, `vmstat`, `dmesg`, `sysctl`, and `sockstat` against stock oracle on all 3 ISAs (with timestamps/PIDs masked explicitly).

## 6. Non-Goals

- `/dev/kmem` or `kvm(3)` live-kernel memory reads (explicitly excluded by Charter D8).
