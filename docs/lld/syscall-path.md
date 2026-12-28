# LLD: `syscall-path`

*Accepted (2026-12-27). M2. High-level designs: [13 The FreeBSD contract](../design/13-contract.md), [10 Processes and security](../design/10-process-security.md).*

**Purpose.** Define one uniform, ABI-exact C23 path for every FreeBSD system call across `amd64`, `arm64`, and `riscv64`: user trap entry → argument extraction → capability-mode check → decode → L5 service → result/errno encoding → signal delivery & user return.

## Architectural ABI per ISA (verified against `../freebsd-src`)

| Field | `amd64` | `arm64` | `riscv64` |
|---|---|---|---|
| Entry instruction | `syscall` (`LSTAR` + `SWAPGS`) | `svc #0` (`EC = 0x15`) | `ecall` (`scause = 8`) |
| Syscall number | `rax` | `x8` | `t0` |
| Arguments 0..5 (..7) | `rdi, rsi, rdx, r10, r8, r9`, then `[rsp+8..]` | `x0..x7` | `a0..a7` |
| Success | `RFLAGS.CF = 0`, `rax` (`rdx` preserved unless pair) | `SPSR.C = 0`, `x0`, `x1` | `t0 = 0`, `a0`, `a1` |
| Error | `RFLAGS.CF = 1`, `rax = errno` | `SPSR.C = 1`, `x0 = errno` | `t0 = 1`, `a0 = errno` |
| Indirect syscalls | `0` (`syscall`), `198` (`__syscall`): shift args down by 1 | Same | Same |
| Restart (`ERESTART`) | `rip -= 2` (`syscall` length), `r10 = rcx`, full `iretq` | `elr -= 4` | `sepc -= 4` |

## Entry, copyin/copyout & return (`arch/`)

- **Full user trapframe:** every EL0/U-mode/ring-3 trap or syscall saves all general-purpose registers + user stack pointer + TLS base (`FS_BASE` / `TPIDR_EL0` / user `tp`) on the thread's 16 KiB kernel stack.
- **`amd64` return safety:** `sysretq` is used only when returning normally from `syscall` with a canonical user `rip` (`rip < 0x0000800000000000ULL`); any modified frame (`execve`, `fork` child, signal delivery, `sigreturn`, restart) sets `full_return = true` and leaves via `iretq`. Non-canonical `rip` is converted to `SIGSEGV` before `iretq`/`sysretq`.
- **Safe user memory copy (`arch_copyin`, `arch_copyout`, `arch_copyinstr`):**
  - Verifies `[addr, addr + len)` lies strictly inside the user half (`< MB_USER_MAX_VA`, no wrap).
  - Enables `SSTATUS.SUM` on `riscv64` around the copy loop; executes under `.fixups` recovery so any unmapped/read-only fault returns `MB_EFAULT` cleanly.
  - Outgoing ABI structs are always zeroed (`MB_ABI_ZERO`) before field population so kernel stack/heap padding bytes never leak.

## Syscall dispatch (`contract/syscall/`)

```c
typedef struct {
    uint32_t number;
    uint64_t args[8];
} mb_syscall_req_t;

enum mb_sys_reply_kind : uint8_t {
    MB_SYS_VAL = 0,       /* single return value */
    MB_SYS_PAIR,          /* two return values (e.g. pipe/lseek) */
    MB_SYS_ERRNO,         /* FreeBSD errno */
    MB_SYS_RESTART,       /* rewind PC and restart after signal */
    MB_SYS_JUSTRETURN,    /* trapframe already set (execve, sigreturn) */
};

typedef struct {
    enum mb_sys_reply_kind kind;
    uint64_t r0;
    uint64_t r1;
    mb_errno_t err;
} mb_sys_reply_t;
```

1. Extract `mb_syscall_req_t` from `mb_trapframe_t` (handling indirect `0`/`198` and amd64 stack args 6–7 via `arch_copyin`; `EFAULT` here returns before capability check).
2. Look up `mb_syscall_lookup(req.number)` in the generated table (`contract/abi/generated/syscalls.c`).
3. If process is in Capsicum capability mode and `!desc->cap_enabled`, return `MB_ECAPMODE`.
4. Dispatch to the L6 handler (zero silent stubs: unimplemented syscalls log once with caller name and return `MB_ENOSYS`; unknown numbers outside table post `SIGSYS` + `MB_ENOSYS`).
5. Encode `mb_sys_reply_t` into `mb_trapframe_t` and invoke `mb_proc_before_user_return(tf)` to deliver pending signals or handle exit/stop before returning to user mode.

## Shared page & `sigcode` (settled M2 decision A3)

- Mapped read+exec at the top of user VA (`sv_shared_page_base = MB_USER_MAX_VA - 4096`) in every process:
  - Contains `struct vdso_timehands` with `th_algo = 0` (`VDSO_TH_ALGO_NONE`) so FreeBSD libc cleanly falls back to `clock_gettime` / `gettimeofday` syscalls.
  - Contains the per-ISA `sigcode` signal trampoline (copies `&sf->sf_uc` into arg0 and invokes `SYS_sigreturn` = 417), advertised via `AT_TIMEKEEP` / `AT_KPRELOAD` or `ps_strings` / `sigframe` return address.

## Verification

- Host unit tests for syscall argument decoding and error encoding.
- Differential syscall tests comparing ModernBSD against stock FreeBSD oracle on `amd64`, `arm64`, and `riscv64`.
