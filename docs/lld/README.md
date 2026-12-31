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
| M4 | [`signals-and-terminals`](signals-and-terminals.md) | Accepted & implemented (2026-12-28) |
| M4 | [`kqueue`](kqueue.md) | Accepted & implemented (2026-12-28) |
| M4 | [`umtx`](umtx.md) | Accepted & implemented (2026-12-28) |
| M4 | [`sysctl-projection`](sysctl-projection.md) | Accepted & implemented (2026-12-28) |
| M4 | [`authorization`](authorization.md) | Accepted & implemented (2026-12-28) |
| M4 | [`sockets`](sockets.md) | Accepted & implemented (2026-12-28) |
| M5 | [`packets`](packets.md) | Accepted & implemented (2026-12-28) |
| M5 | [`interfaces-and-routes`](interfaces-and-routes.md) | Accepted & implemented (2026-12-28) |
| M5 | [`tcp`](tcp.md) | Accepted & implemented (2026-12-28) |
| M6 | [`aml`](aml.md) | Accepted & implemented (2026-12-28) |
| M6 | [`iommu`](iommu.md) | Accepted & implemented (2026-12-28) |
| M6 | [`usb`](usb.md) | Accepted & implemented (2026-12-28) |
| M6 | [`scheduler`](scheduler.md) | Accepted & implemented (2026-12-28) |
| M7 | [`islands`](islands.md) | Accepted & implemented (2026-12-30) |
| M7 | [`thermal-budget`](thermal-budget.md) | Accepted & implemented (2026-12-30) |
| G1 | [`drm-core`](drm-core.md) | Accepted & implemented (2026-12-30) |
| G2 | [`drm-buffers`](drm-buffers.md) | Accepted & implemented (2026-12-30) |
| G3 | [`display-chain`](display-chain.md) | Accepted & implemented (2026-12-30) |
| G4 | [`panthor`](panthor.md) | Accepted & implemented (2026-12-30) |
| G5 | [`radeon`](radeon.md) | Accepted & implemented (2026-12-30) |
| G8 | [`i915`](i915.md) | Accepted & implemented (2026-12-30) |
| M8 | [`media-interface`](media-interface.md) | Accepted & implemented (2026-12-30) |
| H1–H2 | [`input`](input.md) | Accepted & implemented (2026-12-30) |
| H3 | [`sound`](sound.md) | Accepted & implemented (2026-12-30) |
| K1 | [`module-linking`](module-linking.md) | Accepted & implemented (2026-12-30) |
| C1 | [`jails`](jails.md) | Accepted & implemented (2026-12-30) |
| C2 | [`security-controls`](security-controls.md) | Accepted & implemented (2026-12-30) |
| C3 | [`pf`](pf.md) | Accepted & implemented (2026-12-31) |
| M9 | [`devices-without-iommu`](devices-without-iommu.md) | Accepted & implemented (2026-12-31) |
| M10 | [`qualcomm-services`](qualcomm-services.md) | Accepted & implemented (2026-12-31) |
