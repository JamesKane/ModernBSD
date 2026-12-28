# LLD: `storage-graph`

*Accepted on 2026-12-27.* M3. High-level designs: [11 Files and storage](../design/11-storage.md), [07 Leases and lifetimes](../design/07-lifetimes.md).

**Purpose.** Implement a GEOM-compatible storage graph (`services/geom/`) supporting disk registration (`vtbd0`), GPT and MBR partition tasting (`lib/geom`), partition labels (`/dev/gpt/<label>`), memory disks (`md`), orphan/spoil teardown over `mb_gate_t`, and FreeBSD-compatible `kern.geom.confxml` sysctl projection.

## C23 Types and States

### Pure C23 Partition Parsers (`lib/include/lib/geom.h`, host-fuzzed)

```c
enum mb_part_scheme : uint8_t {
    MB_PART_NONE = 0,
    MB_PART_GPT,
    MB_PART_MBR,
};

enum mb_part_kind : uint8_t {
    MB_PKIND_UNKNOWN = 0,
    MB_PKIND_EFI,
    MB_PKIND_FREEBSD_UFS,
    MB_PKIND_FREEBSD_BOOT,
    MB_PKIND_FREEBSD_SWAP,
    MB_PKIND_FREEBSD_ZFS,
    MB_PKIND_MSDOS,
};

typedef struct {
    uint32_t index;            /* 1-based partition number (p1, p2 / s1, s2) */
    uint64_t start_lba;
    uint64_t sector_count;
    enum mb_part_kind kind;
    uint8_t type_guid[16];
    uint8_t part_guid[16];
    char label[40];            /* UTF-16LE GPT name decoded to ASCII */
} mb_part_entry_t;
```

- Validates MBR signature (`0x55AA`), protective MBR vs real MBR partitions, GPT primary/backup header signature (`"EFI PART"`), header CRC32, partition array CRC32, LBA bounds, and non-overlapping ranges.
- Recognizes FreeBSD GPT type GUIDs (`516e7cb6-6ecf-11d6-8ff8-00022d09712b` for `freebsd-ufs`, `c12a7328-...` for `efi`, `516e7cb5-...` for `freebsd-swap`, `516e7cba-...` for `freebsd-zfs`, `ebd0a0a2-...` for `ms-basic-data`).

### Kernel GEOM Graph (`services/include/services/geom.h`)

```c
enum mb_bio_cmd : uint8_t {
    MB_BIO_READ = 0,
    MB_BIO_WRITE,
    MB_BIO_FLUSH,
};

typedef struct mb_bio mb_bio_t;
typedef struct mb_geom_provider mb_geom_provider_t;
typedef struct mb_geom_consumer mb_geom_consumer_t;
```

- **Single-owner `mb_bio_t`:** carries `cmd`, `offset` (bytes), `length` (bytes), `data`, `error`, and completion callback/waiter. Completed exactly once via `mb_bio_complete(bio, err)`.
- **Provider (`mb_geom_provider_t`):** owns an `mb_gate_t` (for lock-free hot-path I/O entry and safe orphan drain), `name` (e.g. `vtbd0`, `vtbd0p1`, `vtbd0p2`, `gpt/rootfs`, `md0`), `mediasize`, `sectorsize`, `read_only`, parent `mb_geom_class_t`, and `start_bio` / `orphan` / `spoil` ops.
- **Tasting pipeline:** when a disk provider (`vtbd0` or `md0`) is published:
  1. `DEV` class publishes `/dev/<name>` in `devfs`.
  2. `PART` class reads LBA 0..33, runs `lib/geom` GPT/MBR parser, and creates child providers (`vtbd0p1`, `vtbd0p2`, ...) that remap offsets and enforce bounds.
  3. `LABEL` class publishes `/dev/gpt/<label>` alias providers for named GPT partitions.
- **Orphan & Spoil:**
  - When a driver's lease ends (forced unbind or hot-unplug), the disk driver calls `mb_geom_orphan(provider, MB_ENXIO)`.
  - `mb_geom_orphan` closes the provider's `mb_gate_t`, recursively orphans all attached consumers and child partition/label providers, unregisters `/dev/*` nodes, fails new I/Os immediately with `MB_ENXIO`, and waits for in-flight BIOs to drain.
  - Opening a parent provider for write triggers `spoil` on idle sibling consumers so partition tables re-taste cleanly after modification.

## Lock-Rank Ordering

- `MB_RANK_GEOM = 13` (between `LEASE = 12` and `VFS = 14`).
- `start_bio` enters the provider's `mb_gate_t` without holding the global GEOM topology lock, preventing lock inversion during I/O completion or orphan drain.

## Verification

- Host unit tests & `libFuzzer` target (`fuzz_geom_gpt_mbr`) over `lib/src/geom.c` with corpus covering valid GPT, backup GPT, MBR, corrupted CRCs, and overlapping/truncated entries.
- `check/` model (`geom-orphan-io`) verifying concurrent `start_bio` vs `mb_geom_orphan` never touches freed provider state and drains cleanly.
- QEMU test: boot with GPT disk (ESP + UFS2 `rootfs`), verify `/dev/vtbd0`, `/dev/vtbd0p1`, `/dev/vtbd0p2`, `/dev/gpt/rootfs`, `md0` RAM disk, and `kern.geom.confxml`; force-unbind `vtbd0` under active I/O and confirm orphan cascade + empty lease ledger.

## Non-Goals

- Full `/dev/geom.ctl` live `gpart` write ioctl mutations (deferred to M4 when `gpart` userland tools are tested).
- RAID/encryption GEOM classes (`mirror`, `stripe`, `eli` — Track C).
