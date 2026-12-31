# Low-Level Design: BSM Audit, MAC Framework & `rctl`/`racct` (Track C2)

## 1. Purpose & Contract Scope

Track C2 implements FreeBSD 16.0's three core security and resource-control subsystems cleanly in native C23 with zero raw-boundary escapes and zero GPL/LGPL code:

1. **BSM Audit (`audit(2)`, `auditon(2)`, `auditctl(2)`, `getauid(2)`/`setauid(2)`, `getaudit(2)`/`setaudit(2)`, `getaudit_addr(2)`/`setaudit_addr(2)`, `/dev/auditpipe`):**
   - Per-credential audit identity (`auid`, `asid`, `am_success`/`am_failure` preselection masks, `ai_termid`, `ai_flags`) inherited across `fork(2)`.
   - OpenBSM v11 binary record encoder (`AUT_HEADER32`, `AUT_SUBJECT32`, optional `AUT_PATH`/`AUT_TEXT`, `AUT_RETURN32`, `AUT_TRAILER` with `0xb105` trailer magic) producing trails directly readable by unmodified stock FreeBSD `praudit(1)` and `auditreduce(1)`.
   - Clonable `/dev/auditpipe` (`MB_FILE_AUDITPIPE`) with per-client ring buffer, `AUDITPIPE_*` ioctls, `poll`/`kqueue` readiness, and trail file persistence via `auditctl(path)`.
2. **MAC Framework & Base Policies (`__mac_*` syscalls + dynamic `security.mac.*` sysctls):**
   - Per-credential and per-vnode MAC labels (`mb_mac_label_t`, inherited on `fork(2)` and file creation) supporting unmodified `getpmac(8)`, `setpmac(8)`, `getfmac(8)`, and `setfmac(8)`.
   - Four native base policies registered dynamically under `security.mac.*` via Layer 3 `<core/sysctl.h>`:
     - **`mac_biba`** (`biba/high`, `biba/low`, `biba/equal`, `biba/<grade>`): strict no-write-up / no-read-down integrity enforcement on VFS access and controlled subject transitions.
     - **`mac_bsdextended`** (`ugidfw(8)`): rule table (`security.mac.bsdextended.{enabled,rule_version,rule_count,rule_slots,rules.<n>}`) enforcing subject/object UID/GID/prison/type/mode firewall rules on VFS access.
     - **`mac_seeotheruids`**: restricts `proc_visible_to` (and `ps`/`kill`) so unprivileged users only see their own processes (with `specificgid` and `primarygroup` exemptions).
     - **`mac_portacl`**: rule-driven low-port (`<= port_high`) bind authorization (`uid:<id>:<proto>:<port>`, `gid:<id>:<proto>:<port>`).
3. **`rctl`/`racct` Resource Accounting & Limits (`rctl_*` syscalls + `kern.racct.enable`):**
   - Live per-process accounting (`openfiles`, `maxproc`, `vmemoryuse`, `datasize`, `stacksize`, `memoryuse`, `nthr`, `cputime`, `wallclock`) aggregated across `process`, `user`, `loginclass`, and `jail` subjects.
   - Text rule engine (`subject:subject_id:resource:action=amount[/per]`) supporting `deny`, `log`, `devctl`, `throttle`, and `sig*` (`SIGKILL`/`SIGTERM`/`SIGXCPU`/etc.) actions for unmodified stock `rctl(8)`.

## 2. Layer Split & Dependencies

| Layer | Files | Responsibility |
|---|---|---|
| Layer 2 (`lib_core`) | `lib/include/lib/security.h`, `lib/src/security.c` | Pure zero-raw, zero-heap BSM binary encoder/validator, Biba label parser/dominance engine, `ugidfw` rule evaluator, `portacl` parser/matcher, and `rctl` rule parser/formatter/matcher. |
| Layer 5 (`services`) | `services/include/services/security.h`, `services/security/{audit.c,mac.c,rctl.c}` | Audit queue/trail/`/dev/auditpipe`, MAC framework + dynamic `security.mac.*` sysctls, and live `racct`/`rctl` rule table & enforcement hooks. |
| Layer 6 (`contract/syscall`) | `contract/syscall/src/sys_security.c`, `dispatch.c`, `sys_vfs.c`, `sys_net.c`, `sys_sysctl.c` | 24 FreeBSD 16.0 syscalls, `/dev/auditpipe` ioctls, `security.mac.bsdextended.rules.<n>` indexed OID dispatch, and syscall audit hook. |

## 3. Lock Ordering & Lifetimes

- `MB_RANK_SECURITY = 20` (leaf spinlocks `g_audit_lock`, `g_mac_lock`, `g_rctl_lock` and per-auditpipe `pipe->lock`; never acquire `g_proctree_lock` (11), `VFS` (14), `FD` (15), or `p->lock` (19) while held).
- Audit trail file writes (`mb_file_write`) happen outside `g_audit_lock` using a retained `mb_file_t *` reference and a sleepable context (`mb_sleepable_t *`).
- Audit pipe handles (`mb_auditpipe_t`) are refcounted (`mb_refcount_t`) and unregistered from the active reader list under `g_audit_lock` before freeing ring memory.
- `ugidfw` rules are copied under `g_mac_lock` or evaluated with `g_mac_lock` held over an O(N) fixed-size array (`MB_UGIDFW_MAX_RULES = 64`), guaranteeing atomic updates vs concurrent VFS checks.
- `rctl` rules are stored in a fixed-size slot table (`MB_RCTL_MAX_RULES = 128`) under `g_rctl_lock`; limit evaluation snapshots matching actions under `g_rctl_lock` and delivers signals/devctl notifications after unlock.

## 4. Verification Plan

- **Host ASan/UBSan (`./mb test`):** `test_security()` in `tests/test_lib.c` covering BSM binary encode/validate & preselection, Biba parse/format/dominance, `ugidfw` rule matching/negation, `portacl` parsing, and `rctl` rule parse/format/filter/limit checks.
- **Concurrency Models (`check/`):**
  - Model 41 (`audit-pipe-enqueue-vs-close`): closing an auditpipe reader must unlink before freeing so concurrent audit record broadcast never UAFs.
  - Model 42 (`mac-ugidfw-rule-update-vs-check`): rule slot mutation serialized against concurrent VFS evaluation prevents torn subject/mode reads.
  - Model 43 (`rctl-limit-check-vs-rule-remove`): removing a rule while checking limits never dereferences freed/mutated rule state.
- **Fuzzer (`tests/fuzz_c2.c`):** 50,000 `libFuzzer` + ASan/UBSan inputs over BSM record validation, Biba labels, `ugidfw` rules, `portacl` rules, and `rctl` rule strings.
- **3-ISA QEMU Suite (`./mb sectest`):** `tests/c2/c2_sec_test.c` + `tests/c2/c2_sec_inspect.sh` exercising unmodified stock FreeBSD `praudit`, `auditreduce`, `getpmac`, `setpmac`, `getfmac`, `setfmac`, `ugidfw`, `rctl`, and `mac_seeotheruids` across `amd64`, `arm64`, and `riscv64`.

## 5. Non-Goals (Deferred)

- Full `auditd(8)` network `auditdistd` replication and kernel-triggered log rotation daemonization (trail writes, `auditctl`, `/dev/auditpipe`, `praudit`, and `auditreduce` are implemented).
- Multi-compartment MLS/LOMAC policies (Biba, `bsdextended`, `seeotheruids`, and `portacl` cover all base policy classes; additional policies plug into the same hook table).
- Throttling sleep-delay (`throttle`) for disk IOPS (accepted as a valid rule action; `deny`, `log`, `devctl`, and all `sig*` actions enforce synchronously).
