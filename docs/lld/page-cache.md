# LLD: `page-cache`

*Accepted on 2026-12-27.* M3. High-level designs: [06 Memory](../design/06-memory.md), [11 Files and storage](../design/11-storage.md).

**Purpose.** Unify file I/O (`read`, `write`, `mmap`), block-device caching, read-ahead, dirty-page write-back, `fsync`/`fdatasync`/`sync`, sticky write-error tracking, and memory-pressure shrinkers onto L3's `mb_vm_object_t` 64-way radix page store.

## C23 Types and States

Extend `mb_vm_object_t` (`core/include/core/vm.h`) with pager callbacks and dirty-page tracking:

```c
enum mb_page_flags : uint8_t {
    MB_PG_CLEAN = 0,
    MB_PG_DIRTY = 1U << 0,
    MB_PG_WRITEBACK = 1U << 1,
    MB_PG_ERROR = 1U << 2,
};

typedef struct {
    [[nodiscard]] mb_errno_t (*MB_NONNULL page_in)(void *MB_NULLABLE ctx, uint64_t pindex,
                                                   mb_paddr_t dst_pa);
    [[nodiscard]] mb_errno_t (*MB_NONNULL page_out)(void *MB_NULLABLE ctx, uint64_t pindex,
                                                    mb_paddr_t src_pa);
} mb_pager_ops_t;
```

### Shrinker Registry (`core/include/core/page_cache.h`)

```c
typedef struct mb_shrinker {
    const char *MB_NONNULL name;
    size_t (*MB_NONNULL shrink)(void *MB_NULLABLE ctx, size_t target_pages);
    void *MB_NULLABLE ctx;
} mb_shrinker_t;
```

- `mb_shrinker_register(const mb_shrinker_t *s)` / `mb_page_daemon_reclaim(size_t target_pages)`: invokes registered shrinkers (clean page-cache pages, cached vnodes, name-cache entries) when free frames drop below the low-water mark (1/16 of usable RAM) or when explicitly triggered in tests.

## Core Operations (`core/include/core/page_cache.h`)

- `mb_pcache_read(obj, offset, dst, len, out_read)` — fetches pages through `mb_vm_obj_get_page`, calling `pager->page_in` on misses (with sequential read-ahead of up to 4 pages when consecutive pindices are accessed).
- `mb_pcache_write(obj, offset, src, len, out_written)` — populates partial pages via `page_in`, copies data, marks pages `MB_PG_DIRTY`, and updates dirty count.
- `mb_pcache_sync(obj, start_pindex, end_pindex)` — iterates dirty pages in ascending `pindex` order, transitions `DIRTY -> WRITEBACK`, invokes `pager->page_out`, clears `WRITEBACK` (re-marking `DIRTY` + recording `sticky_err` on failure).
- `mb_pcache_take_error(obj)` — returns and clears sticky write error (`MB_EIO` / `MB_ENOSPC`) for `fsync(2)` / `close(2)`.
- `mb_pcache_invalidate(obj, from_pindex)` — evicts pages at or beyond `from_pindex` (used on `truncate` and unmount).
- `mb_pcache_reclaim_clean(obj, target_pages)` — evicts unmapped clean `RESIDENT` pages (`RESIDENT -> LEAVING -> EMPTY`) and frees their physical frames back to `core/mem`.

## Ownership, Coherency, and Lock Order

- `read(2)`, `write(2)`, and `mmap(2)` on regular UFS2/msdosfs/tmpfs files share the exact same `vnode->vm_obj`, so `mmap` writes are immediately visible to `read` and vice versa with zero double buffering.
- Block-device metadata caching (UFS2 superblock, cylinder groups, indirect blocks, directories) uses a dedicated `mb_vm_object_t` backed by the GEOM provider's `MB_BIO_READ`/`MB_BIO_WRITE` pager, so `mb_pcache_sync` + `MB_BIO_FLUSH` provides ordered crash-consistent write-back.
- Lock rank: `MB_RANK_VFS (14)` → `MB_RANK_OBJECT (30)` → `MB_RANK_FRAMES (50)`. Pager I/O (`page_in` / `page_out`) runs **without** holding `obj->lock` while the slot is in `CLAIMED` (read) or `WRITEBACK` (write) state.

## Failure Handling

- On `page_in` I/O failure (`MB_EIO` / `MB_ENXIO`), the `CLAIMED` slot reverts to `EMPTY`, frees the allocated frame, wakes waiters, and returns the exact error.
- On `page_out` I/O failure, the page stays `DIRTY` (data not silently dropped), `obj->sticky_err` records the error, and `fsync` reports it to userland.

## Verification

- Host unit tests (`tests/test_memory.c`) covering `mb_pcache_read`/`write`, read-ahead, `sync` ordering, sticky error reporting, and shrinker reclamation.
- Existing `check/` model (`vmobj-slot-claim`) plus extended dirty/writeback reclaim invariant.
- QEMU verification: `mmap` + `write` + `fsync` coherency on UFS2 and `msdosfs`, plus power-cut durability after `fsync`.

## Non-Goals

- Swap devices and anonymous paging to disk (M4+).
- Multi-threaded background `bufdaemon` tuning (M3 uses synchronous `fsync`/`sync` + periodic write-back flush hook).
