# Low-Level Designs (LLDs)

Low-level designs are written **just in time** when their milestone begins, per [the roadmap](../roadmap.md#low-level-designs-llds).

Each LLD lives here as `docs/lld/<name>.md` and covers:
- C23 types, tagged state enums, and capability annotations
- Public header interface and module dependencies
- Ownership, lifetimes, and lock-rank ordering
- Failure paths and rollback behaviour
- Verification plan (host ASan/UBSan tests, fuzzers, `check/` models with planted bugs, and differential tests)
- Explicit non-goals

## Index

| Milestone | LLD | Status |
|---|---|---|
| M0 | [`abi-import`](abi-import.md) | Accepted & implemented (2026-12-27) |
| M0 | [`foundation`](foundation.md) | Accepted & implemented (2026-12-27) |
| M1 | [`kernel-layout`](kernel-layout.md) | Accepted & implemented (2026-12-27) |
| M1 | [`kernel-memory`](kernel-memory.md) | Accepted & implemented (2026-12-27) |
| M1 | [`threads`](threads.md) | Accepted & implemented (2026-12-27) |
| M1 | [`machine-graph`](machine-graph.md) | Accepted & implemented (2026-12-27) |
| M2 | [`syscall-path`](syscall-path.md) | Accepted & implemented (2026-12-27) |
| M2 | [`address-spaces`](address-spaces.md) | Accepted & implemented (2026-12-27) |
| M2 | [`process-lifecycle`](process-lifecycle.md) | Accepted & implemented (2026-12-27) |
| M2 | [`vnode-layer`](vnode-layer.md) | Accepted & implemented (2026-12-27) |
| M3 | [`leases`](leases.md) | Accepted & implemented (2026-12-27) |
| M3 | [`device-memory`](device-memory.md) | Accepted & implemented (2026-12-27) |
| M3 | [`storage-graph`](storage-graph.md) | Accepted & implemented (2026-12-27) |
| M3 | [`page-cache`](page-cache.md) | Accepted & implemented (2026-12-27) |
| M3 | [`reclamation`](reclamation.md) | Accepted & implemented (2026-12-27) |
| M3 | [`ufs`](ufs.md) | Accepted & implemented (2026-12-27) |
