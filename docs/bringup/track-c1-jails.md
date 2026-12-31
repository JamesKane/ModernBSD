# Track C1 Bring-Up Report: Hierarchical Jails & Per-Jail VNET (`mb_netstack_t`)

*Completed 2026-12-30 across `amd64`, `arm64`, and `riscv64`.*

## Summary

Track C1 delivers native C23 FreeBSD 16.0 hierarchical jails and per-jail virtual network stacks (`VNET`, isolated `mb_netstack_t` instances) with `epair(4)` virtual Ethernet pairs and FreeBSD 15/16 jail descriptors — running unmodified stock FreeBSD `jail(8)`, `jls(8)`, `jexec(8)`, `ifconfig(8)`, `ping(8)`, `hostname(1)`, and `ps(1)` end-to-end across `amd64`, `arm64`, and `riscv64` with zero raw-boundary escapes and zero hardcoded per-parameter sysctl OIDs.

## Implemented Components

- **Layer 2 Pure Jail Engine ([`lib/include/lib/jail.h`](../../lib/include/lib/jail.h), [`lib/src/jail.c`](../../lib/src/jail.c)):**
  - Zero-raw, zero-heap pure C23 policy and validation library: component name validation (rejecting dots and numeric names that do not match the JID), hierarchical dotted fullname formatting, `allow.*` / `allow.no*` bitmask parsing, `jailsys` (`disable`/`new`/`inherit`) enum decoding, non-VNET IPv4/IPv6 bind/connect containment (loopback & `INADDR_ANY` remapping to primary jail address, `EADDRNOTAVAIL` on foreign bind, `EPROTONOSUPPORT` on disabled family), `mb_jail_priv_allowed` privilege matrix, and `children.max` enforcement.
- **Layer 3 Dynamic Sysctl Extensions ([`core/include/core/sysctl.h`](../../core/include/core/sysctl.h), [`core/exec/sysctl.c`](../../core/exec/sysctl.c)):**
  - Extended the lease-backed dynamic sysctl registry with `MB_SYSCTL_NODE`, `MB_SYSCTL_OPAQUE`, `MB_SYSCTL_ULONG`, `MB_SYSCTL_ANYBODY`, custom format strings (`"B"`, `"E,jailsys"`, `"S,in_addr,a"`, `"S,in6_addr,a"`), and fixed OID prefixes up to 4 components so `kern.features.{inet,inet6,vimage}`, `security.jail.vnet`, `security.jail.param`, and all 36 `security.jail.param.*` leaf descriptors register dynamically and enumerate cleanly via `SYSCTL_NEXT` / `SYSCTL_OIDFMT` for unmodified `libjail.so`.
- **Layer 5 Multi-VNET Network Stack & `epair(4)` ([`services/include/services/netstack.h`](../../services/include/services/netstack.h), [`services/net/netstack.c`](../../services/net/netstack.c), [`services/net/socket.c`](../../services/net/socket.c), [`services/net/transport.c`](../../services/net/transport.c)):**
  - Refcounted `mb_netstack_t` instances (`mb_netstack_create`, `mb_netstack_retain`, `mb_netstack_release`) with independent `lo0`, interface tables, IPv4/IPv6 routes, ARP/NDP neighbor caches, BPF taps, and per-VNET TCP/UDP PCB port spaces (all ticked from `mb_netstack_timer_tick()`).
  - Cross-VNET `epairNa` <-> `epairNb` virtual Ethernet pairs (`mb_netstack_create_epair`, `mb_netstack_destroy_iface`, `mb_netstack_move_iface`) with non-recursive queued Ethernet delivery (`veth_q`), `SIOCIFGCLONERS`/`SIOCIFCREATE`/`SIOCIFCREATE2`/`SIOCIFDESTROY`/`SIOCSIFVNET`/`SIOCSIFRVNET` ioctls, and automatic interface return to `home_ns` on VNET teardown (`mb_netstack_return_ifaces`) with `dying` lock-checked synchronization.
- **Layer 5 Jail Service, VFS Confinement & Process Hooks ([`services/include/services/jail.h`](../../services/include/services/jail.h), [`services/jail/jail.c`](../../services/jail/jail.c), [`services/vfs/vnode.c`](../../services/vfs/vnode.c), [`services/vfs/fdtable.c`](../../services/vfs/fdtable.c), [`services/proc/proc.c`](../../services/proc/proc.c), [`services/proc/cred.c`](../../services/proc/cred.c)):**
  - `prison0` + hierarchical child prisons with `pr_ref`/`pr_uref` lifecycle, `MB_PRISON_ALIVE`/`MB_PRISON_DYING` state transitions, `MB_FILE_JAIL` jail descriptors (`JAIL_GET_DESC`, `JAIL_OWN_DESC`, `JAIL_USE_DESC`, `JAIL_AT_DESC`), per-jail hostname/domainname/hostuuid/hostid, and recursive `mb_jail_remove` terminating remaining jailed processes and returning VNET interfaces.
  - VFS chroot/jail root confinement anchoring `/` and clamping `..` and `mb_vfs_realpath()` at `p->root_dir` (inherited across `fork()`), per-jail process & signal visibility filtering (`proc_visible_to`, `mb_proc_kill`), `mb_authorize()` jail privilege enforcement, and per-jail `/dev/bpf` netstack binding.
- **Layer 6 FreeBSD 16.0 Jail Syscalls ([`contract/syscall/src/sys_jail.c`](../../contract/syscall/src/sys_jail.c), [`contract/syscall/src/sys_net.c`](../../contract/syscall/src/sys_net.c), [`contract/syscall/src/sys_sysctl.c`](../../contract/syscall/src/sys_sysctl.c)):**
  - Syscalls `338 jail`, `436 jail_attach`, `506 jail_get`, `507 jail_set`, `508 jail_remove`, `597 jail_attach_jd`, and `598 jail_remove_jd` with full `errmsg` copyout, per-jail `kern.{hostname,domainname,hostuuid,hostid}`, VNET-scoped `NET_RT_*` / `PF_LINK` / `net.inet.tcp.cc.algorithm`, and `security.jail.list` (`struct xprison`).

## Verification Results (All 3 ISAs: `amd64`, `arm64`, `riscv64`)

| Suite | Result |
|---|---|
| `./mb check` | PASS — zero raw-boundary lines in `lib/`, `machine/`, `drivers/`, `services/`, non-ABI `contract/`, and `modules/`; `raw-boundary.tsv` unchanged (50 entries) |
| `./mb build` | PASS — 0 warnings / 0 errors across `amd64`, `arm64`, and `riscv64` |
| `./mb test` | PASS — `abi --check` (390 headers), 4 positive × 3 ISAs + 9 negative compiler probes, 8/8 host ASan/UBSan suites (`lib_core_unit` including `test_jail()`), **40 `check/` kernel concurrency models catching 44/44 planted bugs** (added Model 39 `jail-attach-vs-remove-dying` and Model 40 `jail-vnet-ifmove-vs-destroy`) |
| `fuzz_c1` (`libFuzzer` + ASan/UBSan) | PASS — 50,000 runs over jail component names, fullname formatting, `allow.*` parsing, `jailsys` modes, IPv4/IPv6 containment, privilege matrix, and `children.max` (0 crashes, 0 UB, 0 leaks) |
| `./mb jailtest` (`amd64`, `arm64`, `riscv64`) | PASS on all 3 ISAs — unmodified `libjail.so` dynamic discovery of 36 `security.jail.param.*` sysctls; `jail_set`/`jail_get`/`jail_attach`/`jail_remove`; chroot `..` escape prevention; per-jail hostname & `allow.noset_hostname` `EPERM`; `SOCK_RAW` `EPERM`; non-VNET IPv4 `EADDRNOTAVAIL`; FreeBSD 15/16 jail descriptors (`JAIL_OWN_DESC` auto-reap on `close`, `JAIL_GET_DESC`, `jail_attach_jd`, `jail_remove_jd`); hierarchical `children.max`; VNET TCP port-space isolation + cross-VNET `epair` UDP/TCP echo; unmodified stock `jail -c`, `jls`, `jls -n`, `jexec`, `hostname`, `ps`, `ifconfig epair create`, `ifconfig epairNb vnet v1`, bidirectional `ping -c 3` (0.1 ms RTT), `jail -r v1` automatic interface return + `destroy`, and clean `halt -p` |
| Regressions (`./mb nettest`, `./mb modtest`, `./mb i915test`, `./mb boot`) | PASS |
