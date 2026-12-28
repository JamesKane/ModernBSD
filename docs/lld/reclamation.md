# LLD: `reclamation`

*Accepted on 2026-12-27.* M3. High-level designs: [05 Execution](../design/05-execution.md), [11 Files and storage](../design/11-storage.md).

**Purpose.** Provide epoch-based safe memory reclamation (SMR / EBR) in L3 (`core/exec/epoch.c`) over a pure C23 model-checked core (`lib/src/epoch.c`), and use it to power a lock-free VFS name cache (`services/vfs/namecache.c`) that honours Capsicum (`O_RESOLVE_BENEATH`, `..`), mounts, negative entries, and `rename`/`unlink` invalidation.

## C23 Types and States

### Pure C23 Epoch/SMR Core (`lib/include/lib/epoch.h`)

```c
typedef struct mb_epoch_node {
    struct mb_epoch_node *MB_NULLABLE next;
    uint64_t retire_epoch;
    void (*MB_NONNULL free_fn)(struct mb_epoch_node *MB_NONNULL node);
} mb_epoch_node_t;

typedef struct {
    alignas(64) atomic_uint_least64_t active_epoch; /* bit 0 = in_read_section, bits 63..1 = epoch */
} mb_epoch_cpu_t;

typedef struct {
    atomic_uint_least64_t global_epoch;
    uint32_t cpu_count;
    mb_epoch_cpu_t cpus[MB_MAX_CPUS];
    mb_spinlock_t retire_lock;
    mb_epoch_node_t *MB_NULLABLE retire_head MB_GUARDED_BY(retire_lock);
    mb_epoch_node_t *MB_NULLABLE retire_tail MB_GUARDED_BY(retire_lock);
    size_t pending_count MB_GUARDED_BY(retire_lock);
} mb_epoch_t;
```

### Protocol

- **Reader enter (`mb_epoch_enter`):** disables preemption (pins thread to CPU), reads `e = load(global_epoch, seq_cst)`, stores `(e << 1) | 1` into `cpus[cpu].active_epoch` with `seq_cst`. Zero shared writes, zero locks!
- **Reader exit (`mb_epoch_exit`):** stores `0` into `cpus[cpu].active_epoch` with `release`, re-enables preemption.
- **Retire (`mb_epoch_retire`):** unlinks the object from the lock-free structure first (with `release`), then stamps `node->retire_epoch = fetch_add(global_epoch, 1, seq_cst)` and appends `node` to the retire list.
- **Poll / Reclaim (`mb_epoch_poll` / `mb_epoch_drain`):** computes `min_active = min(cpu_epoch)` across all CPUs where `(active_epoch & 1) != 0` (using `seq_cst` loads). Every retired node with `retire_epoch < min_active` (or all nodes when no CPU is active) is guaranteed unreachable by any reader and is freed via `node->free_fn(node)`.

### Lock-Free VFS Name Cache (`services/vfs/namecache.c`)

```c
typedef struct mb_nc_entry {
    _Atomic(struct mb_nc_entry *MB_NULLABLE) next;
    mb_vnode_t *MB_NONNULL parent;
    mb_vnode_t *MB_NULLABLE target; /* nullptr => negative cache entry */
    uint32_t hash;
    uint16_t name_len;
    atomic_bool valid;
    char name[MB_NAME_MAX + 1U];
    mb_epoch_node_t rcu;
} mb_nc_entry_t;
```

- Fixed power-of-two bucket table (`MB_NC_BUCKETS = 1024`) with atomic singly-linked hash chains.
- **Fast lookup (`mb_nc_lookup`):** enters `mb_epoch_enter`, traverses bucket chain with `memory_order_acquire`, matches `(parent, hash, name)`, retains `target` via `mb_vnode_ref_unless_reclaiming` (atomically rejecting `RECLAIMING`/`DEAD` vnodes), and calls `mb_epoch_exit`. Zero locks on cache hit!
- **Insert / Invalidate (`mb_nc_enter`, `mb_nc_purge_entry`, `mb_nc_purge_vnode`, `mb_nc_purge_mount`):** takes `nc_write_lock` (`MB_RANK_NAMECACHE = 17`), marks `valid = false`, unlinks from bucket, and defers `mb_kfree` via `mb_epoch_retire`.
- **Capsicum & Mount Safety:** `mb_nc_lookup` operates per-component inside `mb_vfs_lookup`, so `O_RESOLVE_BENEATH` depth tracking, symlink loop limits, and mount-point traversal (`mb_vfs_lookup_mount`) remain 100% intact.
- **Shrinker:** registers with `mb_shrinker_register` so memory pressure can purge cached entries and advance reclamation.

## Lock-Rank Ordering

- Readers acquire **no locks** (only preemption pin via `mb_sched_pin` / `mb_sched_unpin`).
- Writers take `MB_RANK_NAMECACHE = 17` (below `MB_RANK_OBJECT` / `MB_RANK_ZONE`), and `mb_epoch_retire` takes `MB_RANK_EPOCH = 45` (between `ZONE` and `FRAMES`).

## Verification

- `check/` model (`epoch-smr`) over real `lib/src/epoch.c` with `weak_memory = true`:
  - Clean: concurrent reader traversing retired object vs writer unlinking + retiring + polling never triggers use-after-free.
  - Planted bugs: (1) freeing node when `retire_epoch <= min_active` instead of `< min_active`; (2) relaxed load/store on `active_epoch` under weak memory.
- Host unit tests (`tests/test_lib.c`) verifying multi-epoch retirement, drain, and shrinker bounds.
- QEMU 4-CPU verification: parallel path lookups racing with `rename`/`unlink`/`rmdir` on UFS2 and `tmpfs`.

## Non-Goals

- Full-path reverse lookup (`vn_fullpath`) optimization beyond parent-link traversal (M4).
