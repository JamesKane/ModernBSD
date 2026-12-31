# LLD: Hierarchical Jails & Per-Jail VNET (`mb_prison_t` / `mb_netstack_t`)

*Milestone: Track C1. Triggers: **C** (concurrent jail hierarchy lifecycle, dying-state refcount drain, VNET teardown & interface return, attach vs remove).*

## 1. Purpose

Implement FreeBSD 16.0-compatible hierarchical Jails (`jail_set`, `jail_get`, `jail_attach`, `jail_remove`, legacy `jail`, and FreeBSD 15/16 jail descriptors `jail_attach_jd` / `jail_remove_jd`) with true per-jail isolated network stacks (`vnet=new` creating a fresh `mb_netstack_t` instance, `SIOCSIFVNET`/`SIOCSIFRVNET` interface movement, and `epair` virtual Ethernet pairs) so unmodified stock FreeBSD `jail(8)`, `jls(8)`, `jexec(8)`, `ifconfig(8)`, `ping(8)`, `hostname(1)`, and `ps(1)` work out of the box across `amd64`, `arm64`, and `riscv64`.

Zero raw-boundary lines, zero floating-point, zero hardcoded per-jail sysctls in Layer 6 (`security.jail.param.*` and `kern.features.{inet,inet6,vimage}` are registered dynamically via Layer 3 `<core/sysctl.h>`).

## 2. C23 Types & Tagged States

```c
enum mb_prison_state : uint8_t {
    MB_PRISON_INVALID = 0, /* Being constructed; invisible to lookups */
    MB_PRISON_ALIVE   = 1, /* Active and attachable */
    MB_PRISON_DYING   = 2, /* Removed / zero urefs; draining sockets & VNET */
};

enum mb_jail_sys : uint8_t {
    MB_JAIL_SYS_DISABLE = 0,
    MB_JAIL_SYS_NEW     = 1,
    MB_JAIL_SYS_INHERIT = 2,
};

constexpr uint64_t MB_JAIL_ALLOW_SET_HOSTNAME   = 1ULL << 0;
constexpr uint64_t MB_JAIL_ALLOW_SYSVIPC        = 1ULL << 1;
constexpr uint64_t MB_JAIL_ALLOW_RAW_SOCKETS    = 1ULL << 2;
constexpr uint64_t MB_JAIL_ALLOW_CHFLAGS        = 1ULL << 3;
constexpr uint64_t MB_JAIL_ALLOW_MOUNT          = 1ULL << 4;
constexpr uint64_t MB_JAIL_ALLOW_QUOTAS         = 1ULL << 5;
constexpr uint64_t MB_JAIL_ALLOW_SOCKET_AF      = 1ULL << 6;
constexpr uint64_t MB_JAIL_ALLOW_MLOCK          = 1ULL << 7;
constexpr uint64_t MB_JAIL_ALLOW_RESERVED_PORTS = 1ULL << 8;
constexpr uint64_t MB_JAIL_ALLOW_READ_MSGBUF    = 1ULL << 9;
```

## 3. Layer 2 Pure Jail Policy Engine (`lib/include/lib/jail.h`, `lib/src/jail.c`)

Zero-raw, zero-heap pure C23 engine tested directly under host ASan/UBSan and 50,000-run `libFuzzer` (`fuzz_c1`):

1. **Name & Hierarchy Validation (`mb_jail_validate_name`, `mb_jail_format_fullname`):** rejects empty/dot-containing single-component names, enforces FreeBSD's numeric-name-equals-JID rule, composes hierarchical dotted names (`parent.child`), and checks `children.max` depth limits.
2. **Allow-Flag & Jailsys Parsing (`mb_jail_parse_allow_param`, `mb_jail_parse_sys_mode`):** parses both positive and negated boolean parameters (`allow.raw_sockets` / `allow.noraw_sockets`, `persist` / `nopersist`, `ip4.saddrsel` / `ip4.nosaddrsel`) and `disable`/`new`/`inherit` modes.
3. **IP Restriction Policy (`mb_jail_ip4_check`, `mb_jail_ip6_check`):** enforces non-VNET IP jail address containment (allowing assigned IPv4/IPv6 addresses, mapping `INADDR_ANY` / loopback `127.0.0.1` to the jail's primary IPv4 address when `ip4=new`, rejecting unauthorized binds with `EADDRNOTAVAIL`).
4. **Privilege & Ancestry Checks (`mb_jail_priv_allowed`):** decides which `enum mb_priv_action` capabilities are permitted inside a non-zero jail given its `allow_flags` and `vnet_mode`.

## 4. Layer 3 Dynamic Sysctl Extensions (`core/include/core/sysctl.h`, `core/exec/sysctl.c`)

Stock FreeBSD `libjail` discovers every jail parameter by walking the `security.jail.param` OID subtree via `SYSCTL_NAME2OID`, `SYSCTL_NEXT`, and `SYSCTL_OIDFMT`. To support this without hardcoding jail parameters in Layer 6:

- Add `MB_SYSCTL_NODE` (`1`), `MB_SYSCTL_OPAQUE` (`5`), and `MB_SYSCTL_ULONG` (`7`) to `enum mb_sysctl_type`.
- Add optional `fmt` override (e.g. `"B"`, `"E,jailsys"`, `"S,in_addr,a"`, `"S,in6_addr,a"`, `"LU"`) and optional `parent_oid[3]` / `parent_oid_len` prefix to `mb_sysctl_desc_t` (defaulting to `{ CTL_HW, auto_leaf }` when `parent_oid_len == 0`).
- `services/jail/jail.c` dynamically registers `security.jail.param` (`CTLTYPE_NODE` at `{ 900, 2, 1 }`) and all `security.jail.param.*` leaf descriptors under `{ 900, 2, 1, <seq> }`, plus `kern.features.{inet,inet6,vimage}` and `security.jail.vnet`.

## 5. Multi-VNET Network Stack (`services/net/netstack.c`, `socket.c`, `transport.c`)

- `mb_netstack_t` gains a reference count (`mb_refcount_t refs`), `uint32_t vnet_id`, and registration in a global VNET table (`MB_MAX_VNETS = 32`) ticked by the 10 ms network timer thread.
- `mb_netstack_create()` allocates a fresh `mb_netstack_t` with its own `lo0` (`127.0.0.1/8`, `::1/128`), empty LPM route snapshot, empty ARP/NDP tables, and loopback queue.
- **Interface Movement & Virtual Pairs:**
  - `mb_netstack_create_epair()` (`SIOCIFCREATE2` `"epair"` / `SIOCIFDESTROY`) creates paired Ethernet interfaces `epairNa` and `epairNb` that cross-deliver Ethernet frames between their respective owning `mb_netstack_t` instances (with zero lock inversion: TX unlocks source `stack_lock` before invoking RX on the peer `mb_netstack_t`).
  - `mb_netstack_move_iface()` (`SIOCSIFVNET` / `SIOCSIFRVNET`) detaches an interface (non-loopback) from its current `mb_netstack_t`, flushes routes pointing to it, updates its `home_ns` / `cur_ns`, attaches it to the destination `mb_netstack_t`, and creates its connected routes.
  - On VNET destruction, every remaining non-loopback interface is automatically returned to its `home_ns` (parent VNET) before the `mb_netstack_t` is freed.
- **Per-Process Resolution:** `mb_proc_netstack(mb_proc_t *p)` resolves the caller's jail's `mb_netstack_t *` (defaulting to `mb_netstack_default()` for `prison0`). Every socket (`mb_socket_t`) retains its creation `mb_netstack_t *ns`; all `SIOC*`, `AF_ROUTE`, `AF_NETLINK`, `/dev/bpf`, `NET_RT_IFLIST`, and `NET_RT_DUMP` paths operate on `mb_proc_netstack(p)` / `so->ns`.

## 6. Layer 5 Jail Service, VFS Confinement & Syscalls

- **Hierarchy & Dual Refcounts:**
  - `pr_uref` (user references): incremented for each attached process, `persist == true`, each living child prison, and each owning jail descriptor (`JAIL_OWN_DESC`).
  - `pr_ref` (structural references): incremented for `pr_uref > 0`, non-owning jail descriptors (`JAIL_GET_DESC`), and transient kernel lookups.
  - When `jail_remove(jid)` is called or `pr_uref` drops to 0: state moves `ALIVE -> DYING`, attached processes receive `SIGKILL`, `children_cur` on the parent decrements once dead, and when `pr_ref` reaches 0 the prison returns any VNET interfaces to its parent VNET, releases `vnet` & `root_vnode`, and frees cleanly.
- **VFS Root Confinement (`services/vfs/vnode.c`):**
  - `mb_vfs_set_proc_root_cb()` lets `lookup_internal()` anchor `/` and clamp `..` at the calling process's `root_dir`, preventing any chroot or jail escape via `..` or absolute symlinks.
- **Process Visibility & Authorization (`services/proc/proc.c`, `cred.c`):**
  - `proc_visible_to(viewer, target)` allows `prison0` to see all processes, and jail `J` to see processes in `J` or any descendant of `J` (never parent or sibling jails).
  - `mb_authorize()` enforces jail privilege rules (`EPERM` for reboot, kldload, host mount/net-admin outside VNET, etc.).
- **Syscalls (`contract/syscall/src/sys_jail.c`):**
  - `338 jail`, `436 jail_attach`, `506 jail_get`, `507 jail_set`, `508 jail_remove`, `597 jail_attach_jd`, `598 jail_remove_jd`.
  - FreeBSD 15/16 jail descriptors use `MB_FILE_JAIL` in `mb_file_t` (`JAIL_GET_DESC`, `JAIL_OWN_DESC`, `JAIL_USE_DESC`, `JAIL_AT_DESC`).

## 7. Lock Ordering

Strictly ascending lock order (verified by WITNESS and `check/` models):
1. `g_jail_lock` (sleeplock, `MB_RANK_PROC` / before spinlocks) — serializes `jail_set`, `jail_remove`, hierarchy mutations, and VNET teardown.
2. `g_jail_spin` (spinlock, `MB_RANK_CRED`) — protects fast prison lookup, `state`, `pr_ref`, `pr_uref`, and ancestry checks.
3. `g_proctree_lock` (`MB_RANK_PROCTREE`) -> `p->lock` (`MB_RANK_PROC`) -> `ns->stack_lock` (`MB_RANK_NET_STACK`).

## 8. Verification Plan

- Host ASan/UBSan unit tests (`tests/test_lib.c` `test_jail()`).
- 50,000-run `libFuzzer` + ASan/UBSan campaign (`tests/fuzz_c1.c`).
- Two new `check/` concurrency models (`tests/test_models.c`): Model 39 (`jail-attach-vs-remove-dying`) and Model 40 (`jail-vnet-ifmove-vs-destroy`) — 40 models / 44 planted bugs total.
- Full 3-ISA (`amd64`, `arm64`, `riscv64`) `./mb jailtest` running unmodified stock FreeBSD `jail(8)`, `jls(8)`, `jexec(8)`, `ifconfig(8)`, `ping(8)`, `ps(1)`, and `hostname(1)` plus C17 syscall tests covering VNET isolation, live `epair` host↔jail ping/TCP/UDP, nested jails + `children.max`, root-dir chroot containment, privilege denial, non-VNET IP restriction, jail descriptors (`*_jd`), and clean VNET destruction with interface return.

## 9. Non-Goals

- ZFS dataset delegation (`jail -m zfs.dataset`), `devfs` dynamic rule filtering beyond ruleset number tracking, and System V IPC per-jail namespaces (`sysvmsg`/`sysvsem`/`sysvshm` are tracked as `disable`/`inherit` parameters).
