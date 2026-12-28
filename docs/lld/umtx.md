# LLD: `umtx` and 1:1 `libthr` Multithreading (`umtx`)

- **Milestone:** M4 (Multi-user)
- **Triggers:** C (Concurrency)
- **Layers:** L2 (`lib/umtx` pure wait-key / chain core), L3 (`core/exec`), L5 (`services/proc`), L6 (`contract/syscall`)
- **Status:** Accepted (2026-12-28)

## 1. Purpose

Support unmodified FreeBSD `libthr` (`pthread_*`) with real 1:1 SMP kernel threads per process (`thr_new`, `thr_exit`, `thr_self`, `thr_kill`, `thr_kill2`, `thr_wake`, `thr_suspend`, `thr_set_name`) and full `_umtx_op` user-space synchronization primitives (`WAIT`, `WAKE`, `WAIT_UINT`, `WAIT_UINT_PRIVATE`, `WAKE_PRIVATE`, `MUTEX_*`, `CV_*`, `RW_*`, `SEM2_*`, `ROBUST_LISTS`).

## 2. 1:1 Multi-Threaded Process Model

```c
typedef struct mb_proc_thread {
    mb_refcount_t refs;
    int64_t lwpid;                 /* FreeBSD lwpid_t (returned by thr_self, >= 100001) */
    struct mb_proc *MB_NONNULL proc;
    mb_thread_t *MB_NULLABLE kthread;
    uint64_t tls_base;             /* amd64 FSBASE, arm64 TPIDR_EL0, riscv64 TP */
    uint64_t sigfastblock_va;
    uint64_t robust_list_va;       /* UMTX_OP_ROBUST_LISTS head */
    uint64_t robust_inact_va;
    uint64_t child_tid_va;         /* written with lwpid & woken on thr_exit */
    mb_sigset_t sigmask;
    mb_sigset_t sigpending;
    mb_sigaltstack_t altstack;
    bool thr_woken;                /* latched thr_wake(2) token */
    bool exiting;
    char name[32];
    mb_list_node_t proc_link;      /* linked into proc->threads under proc->thr_lock */
} mb_proc_thread_t;
```

- Every process has 1 or more `mb_proc_thread_t` sharing `vmspace`, `fds`, `cred`, `cwd`, `sigacts`, and `rlimits`.
- **`thr_new(param, param_size)`**:
  1. Copies `struct thr_param` (`start_func`, `arg`, `stack_base`, `stack_size`, `tls_base`, `child_tid`, `parent_tid`, `flags`, `rtp`).
  2. Allocates `mb_proc_thread_t` with unique `lwpid`, writes `lwpid` to `parent_tid` and `child_tid` if non-null.
  3. Initializes a fresh user `mb_trapframe_t` with `pc = start_func`, `arg0 = arg`, `sp = align16(stack_base + stack_size)`, `tls = tls_base`.
  4. Spawns a real L3 SMP `mb_thread_t` runnable on all 4 CPUs.
- **`thr_exit(state)`**:
  1. Walks `robust_list_va` (bounded to 1024 entries to prevent malicious loops), marking owned robust `umutex` words `UMUTEX_OWNER_DEAD` and waking one waiter per lock.
  2. If `state != 0`, atomically writes `1` to `*state` and wakes `umtx` waiters on `state` (FreeBSD `pthread_join` protocol!).
  3. If this is the last thread in `proc`, transitions `proc` to `MB_PROC_ZOMBIE` with exit status 0; otherwise detaches the thread and exits cleanly.

## 3. `umtx` Wait Queues

```c
typedef struct mb_umtx_key {
    uint64_t space_id;  /* process vmspace pointer for PRIVATE, or (vm_obj, offset) for SHARED */
    uint64_t addr;
} mb_umtx_key_t;
```

- Global hash table of **64 buckets** (`MB_UMTX_BUCKETS = 64`), each with its own `mb_spinlock_t` at `MB_RANK_UMTX` (21) and waiter list.
- **No lost wakeups**:
  1. Caller resolves `mb_umtx_key_t` and locks `bucket->lock`.
  2. Enqueues waiter on `bucket->waiters` **before** unlocking `bucket->lock`? Wait: reading user memory (`arch_copyin`) may page-fault and sleep, so **never** call `arch_copyin` while holding a spinlock!
  3. **Exact lock-free / two-step protocol**:
     - Step A: Enqueue waiter node (`state = MB_UMTX_ARMED`) into `bucket->waiters` under `bucket->lock`; unlock `bucket->lock`.
     - Step B: Read user word via `arch_copyin` (safe to page-fault!).
     - Step C: Re-acquire `bucket->lock`. If `waiter->woken` is already `true` (a concurrent `WAKE` arrived during Step B!), remove and return `MB_OK`. If user word `!= expected`, remove and return `MB_OK` (value already changed!). Otherwise sleep on `waiter->wq` with optional `CLOCK_REALTIME`/`CLOCK_MONOTONIC` relative or absolute timeout (`_umtx_time`).
  4. `WAKE` acquires `bucket->lock`, pops up to `n_wake` waiters matching `key`, sets `waiter->woken = true`, and wakes them.
  - Because `ARMED` is visible in `bucket->waiters` **before** reading the user word in Step B, any store-then-wake on another CPU is strictly ordered with our arm-then-load, eliminating lost wakeups completely without ever faulting under a spinlock!

### Supported `_umtx_op` Commands
- `UMTX_OP_WAIT` (2), `UMTX_OP_WAKE` (3), `UMTX_OP_MUTEX_TRYLOCK` (4), `UMTX_OP_MUTEX_LOCK` (5), `UMTX_OP_MUTEX_UNLOCK` (6), `UMTX_OP_SET_CEILING` (7), `UMTX_OP_CV_WAIT` (8), `UMTX_OP_CV_SIGNAL` (9), `UMTX_OP_CV_BROADCAST` (10), `UMTX_OP_WAIT_UINT` (11), `UMTX_OP_RW_RDLOCK` (12), `UMTX_OP_RW_WRLOCK` (13), `UMTX_OP_RW_UNLOCK` (14), `UMTX_OP_WAIT_UINT_PRIVATE` (15), `UMTX_OP_WAKE_PRIVATE` (16), `UMTX_OP_MUTEX_WAIT` (17), `UMTX_OP_MUTEX_WAKE` (18), `UMTX_OP_MUTEX_WAKE2` (21), `UMTX_OP_SEM2_WAIT` (23), `UMTX_OP_SEM2_WAKE` (24), `UMTX_OP_ROBUST_LISTS` (26).

## 4. Verification

- **`check/` Model 14 (`umtx-wait-wake-requeue`)**: 3 actors (`waiter`, `waker`, `timeout_or_second_waker`) verifying the two-step arm-before-load protocol never loses a wakeup and catches a planted bug that loads before arming.
- Cross-compiled real multi-threaded `libthr` (`pthread_create`, `pthread_join`, `pthread_mutex`, `pthread_cond`, `pthread_rwlock`, `sem_wait`, `thr_kill`, TLS) tests run on 4 CPUs across all 3 ISAs.

## 5. Non-Goals

- Priority-protect ceiling enforcement across cross-process shared memory (basic mutex ceiling field stored and honored).
