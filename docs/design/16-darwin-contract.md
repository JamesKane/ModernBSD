# 16 The Darwin contract

*Proposal carried from KaneBSD's design (D16). Nothing is scheduled before M4; settled by the owner once FreeBSD multi-user parity is in sight. Small M2/M3/M4 hooks keep the door open at negligible cost.*

**Purpose.** Optionally run unmodified third-party 64-bit macOS applications (x86-64 and ARM64) on a clean-room Darwin userland beside FreeBSD's userland without weakening the FreeBSD guarantee.

## Architecture: a second L6 contract beside FreeBSD

Each process carries a `enum mb_contract : uint8_t` (`MB_CONTRACT_FREEBSD`, later `MB_CONTRACT_DARWIN`), set only at `execve` commit and inherited by `fork`. Descriptors, credentials, signals, and the process tree remain shared.

```text
        FreeBSD programs                    Darwin programs
              │                    our libSystem, dyld, frameworks
 ═════════════╪═══════════════════════════════╪══════════════════════
 L6   contract/freebsd                contract/darwin
      ELF64, FreeBSD syscalls,        Mach-O, BSD calls, Mach traps,
      sysctl, devfs                   MIG decode, comm page
 ─────────────────────────────────────────────────────────────────────
 L5   process · security · vfs · net · accel  +  services/mach:
                                                 semaphores, ports, messages
 ─────────────────────────────────────────────────────────────────────
 L3   memory · execution · power
```

Rules:
1. Neither L6 contract includes headers from the other.
2. `services/mach` uses typed C23 ports, rights, semaphores, and messages with zero Darwin wire constants.
3. FreeBSD processes pay at most one branch on `proc->contract` per trap/syscall (within D12).

## What the kernel adds (Track X)

- **Loader:** pure C23 `lib/macho` (thin/fat binaries, `LC_MAIN`, `LC_UNIXTHREAD`, dyld), fuzzed on the host.
- **Syscalls & errnos:** Darwin syscall/Mach-trap dispatch table; edge `errno` translation (1–81 match; >81 differ, including `SO_ERROR` and `kevent` payloads).
- **Memory:** 16 KiB logical page contract on ARM64 over 4 KiB frames; detached copy-on-write memory descriptors for Mach OOL messages; named entries; per-contract `MapLayout` and comm page.
- **Mach IPC (`services/mach`):** high-speed Mach semaphores first (hot path for games like Baldur's Gate 3), then ports, port sets, messages, task/thread ports (gated by `mb_authorize`), exception messages, and cycle collection unified with UNIX-domain `SCM_RIGHTS`.
- **Threads:** `TPIDRRO_EL0` TLS word on ARM64; `__ulock_wait`/`__ulock_wake` backed by `umtx`; QoS priorities mapped to CPU classes; AVX/XSAVE state in Darwin x86-64 signal frames.
- **Files & events:** optional case-insensitive mounts and reverse file-to-path lookup in the M3 name cache; recursive directory-change notifications (`FSEvents` backing) designed alongside M4 `kqueue`/`inotify`; `EVFILT_MACHPORT` and `EVFILT_WORKLOOP`.

## Early low-cost hooks (M2–M4)

1. **M2:** `proc->contract` enum (single case at first); typed `mb_errno_t` translated only at L6 encode.
2. **M3:** case-insensitive lookup option and reverse file-to-path query in the name cache.
3. **M4:** shared cycle-collection algorithm for `SCM_RIGHTS` (reused by Mach ports), extensible `kqueue` filter table, and shared file-change hook for `inotify` + recursive watches.

## Clean-room licence discipline

- XNU (APSL) is never read by kernel authors; kernel interfaces derive strictly from public SDK facts, CMU Mach (permissive), published documentation, and observed behaviour.
- Any APSL userland components remain isolated in a separate userland repository, never mixed with BSD-2-Clause kernel code. No Apple binary, font, artwork, or SDK header is redistributed. GPL code is never read.
