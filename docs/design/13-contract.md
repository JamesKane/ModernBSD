# 13 The FreeBSD contract

**Purpose.** Define everything userland can observe and build L6 as the sole layer that knows FreeBSD's binary structures, syscall tables, `sysctl` projections, and `ioctl` encodings.

## What the contract covers

FreeBSD exposes far more than system calls — most inspection happens through **`sysctl`** (a self-describing tree returning typed values and whole binary structs) and device **`ioctl`**s rather than `/proc` or `/sys`:

| Surface | Shape | Source of truth |
|---|---|---|
| **System calls** | ~562 numbered entries in `syscalls.master` (up to 607; ~135 compat/obsolete/unused) | `sys/kern/syscalls.master` |
| **`sysctl`** | Named and numbered tree returning integers, strings, and binary structs (`kinfo_proc`, `kinfo_file`, `xinpcb`, `xvnode`, `vmtotal`, `if_msghdr`, `rt_msghdr`) | Declarations in `sys/` and ABI headers |
| **Device nodes & `ioctl`** | `/dev` names, permissions, `devfs.rules`, `devd` events, per-device ioctl structs | `sys/sys/*.h`, `sys/dev/**/*.h` |
| **Descriptors & events** | `kqueue`, `poll`, `select`, `aio`, `pdfork`, `eventfd`, `timerfd`, `inotify`, POSIX & SysV IPC | Headers and man pages |
| **Process startup** | ELF64 load, auxv, initial stack, shared page (signal trampoline + vdso timehands) | `sys/kern/imgact_elf.c`, `sys/sys/vdso.h` |
| **Signals & traps** | Per-ISA `sigframe`, `siginfo_t`, `ucontext_t`, fault-to-signal mapping | Per-port headers |
| **Network configuration** | `SIOC*` ioctls, routing sockets, netlink, `nvlist` ioctls (`pf`) | [12](12-network.md) |
| **Kernel linker** | `kldload`, `kldunload`, `kldstat`, `kldfind`, `modfind`, `modstat` | [15](15-modules.md) |
| **Boot** | `loader.conf`, `kenv`, tunables, root mount | [02](02-arch-boot.md) |
| **Errors & limits** | Exact `errno`, validation order, `ERESTART` rules, resource limits | Code and oracle tests |

### What is NOT contract

- Any internal kernel API (KPI) or binary compatibility with stock FreeBSD `.ko` files.
- `/dev/kmem`, `/dev/mem` kernel-structure inspection, `kvm(3)` live-kernel reads, or FreeBSD minidump layout (charter D8).
- Console diagnostic phrasing (except strings matched by base scripts).
- Features excluded by our published omission list (`GENERIC` minus omissions).

## Measure first

Before implementing any surface, measure what stock FreeBSD actually uses:
1. Trace the oracle (`./mb measure`) from boot through multi-user login and `pkg install`, recording every syscall, `sysctl` OID, `ioctl` command, and `/dev` open.
2. Scan `../freebsd-src` userland sources for upper bounds on base-system `sysctl` and `ioctl` usage.
3. Commit per-ISA measured lists under `docs/contract/` so every milestone builds to a counted target.

## Structure of L6

```text
 user trap ─► L1 entry ─► decode ─► authorize ─► L5 service ─► encode ─► user return
                            │           │                        │
                     typed request  Capsicum mode,        FreeBSD errno,
                     or errno       rights, audit         zero-padded ABI struct
```

### Direct C23 ABI headers (`contract/abi/`)

A major advantage of standard C23 is that `contract/abi/` imports FreeBSD's ABI headers **verbatim** from `../freebsd-src` (tracked in `IMPORTS.tsv`) without a foreign-language C importer:

- Unions, bit-fields, flexible array members, and casted `ioctl` macros work natively in C23.
- Generated `static_assert` suites pin `sizeof` and `offsetof` of every boundary structure for each ISA against the reference FreeBSD target, so any upstream ABI shift fails the build immediately.
- **No padding leaks:** L6 copyout helpers construct every outgoing ABI struct inside a zeroed buffer (`memset` / C23 `{}` + `-ftrivial-auto-var-init=zero`) before calling `arch_copyout`.
- **No double-fetch:** userland structs are copied in exactly once via `arch_copyin` and validated into typed internal structs before L5 sees them.
- **Generated syscall table:** a small C23 generator reads `syscalls.master` (parameterized by charter D4's FreeBSD 14 compat cutoff) and emits syscall numbers, argument metadata, Capsicum capability-mode flags, and BSM audit event IDs.

## `sysctl` and `devfs` as pure projections

- `sysctl` renders `kinfo_*`, `dev.*`, `vm.*`, and `net.*` on demand from live L2/L3/L5 state through credential/jail-filtered iterators ([10](10-process-security.md)).
- `/dev` projects nodes published by active device leases ([07](07-lifetimes.md)), applying `devfs.rules` and emitting `devd` notifications.
- Writable tunables and runtime `sysctl`s share one typed declaration with explicit min/max bounds.

## No silent stubs

Every syscall, `sysctl`, and `ioctl` is in one of three states:
1. **Implemented** — matches stock FreeBSD and verified by differential call tests.
2. **Omitted by decision** — returns the exact error stock returns when built without that option, documented on the omission list.
3. **Not yet implemented** — returns `ENOSYS` / `ENOENT` / `ENOTTY`, logs caller + symbol once, and appears as missing in `docs/contract/`.

Returning `0` without performing the operation is strictly forbidden.
