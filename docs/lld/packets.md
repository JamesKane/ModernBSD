# LLD: `packets` — Single-Owner `mb_packet_t` and `lib/netparse`

*Status: Accepted (2026-12-28). Milestone M5 (`docs/roadmap.md`, `docs/design/12-network.md`).*

## 1. Purpose

Replaces FreeBSD's comment-disciplined `struct mbuf` chains and manual `m_pullup` pointer casts with:
1. **`mb_packet_t` (`services/net/packet.c`)**: a single-owner packet handle (`[[nodiscard]]`, `MB_TAKE(pkt)` move discipline) supporting inline buffers, reference-counted external buffers (zero-copy `sendfile`/TX), unmapped physical page arrays (DMA/NIC offloads), full packet metadata (RX interface, RSS hash, checksum/TSO/LRO offload flags, VLAN tag, protocol tags), and per-CPU slab magazine counters projected to `netstat -m`.
2. **`lib/netparse` (`lib/include/lib/netparse.h`, `lib/src/netparse.c`)**: pure C23 bounds-checked `mb_span_t` parsers and serializers for Ethernet II, 802.1Q VLAN, ARP, IPv4, ICMPv4, IPv6, ICMPv6/NDP, UDP, TCP (with MSS/WScale/SACK/Timestamps options), and a verified classic BPF instruction VM (`mb_bpf_validate`, `mb_bpf_eval`).

## 2. C23 Types and Tagged States

```c
enum mb_pkt_storage : uint8_t {
    MB_PKT_STOR_INLINE   = 0, /* 2048-byte inline slab buffer (standard Ethernet MTU + headroom) */
    MB_PKT_STOR_EXTERNAL = 1, /* refcounted external buffer (jumbo/sendfile/clone) */
    MB_PKT_STOR_UNMAPPED = 2, /* array of physical page frames + offset/len (DMA/kTLS) */
};

typedef struct mb_pkt_ext {
    mb_refcount_t refs;
    uint8_t *MB_NONNULL base;
    size_t cap;
    void (*MB_NULLABLE free_fn)(void *MB_NULLABLE ctx, uint8_t *MB_NONNULL base, size_t cap);
    void *MB_NULLABLE free_ctx;
} mb_pkt_ext_t;

constexpr uint32_t MB_PKT_F_RX_CSUM_IP   = 1U << 0;
constexpr uint32_t MB_PKT_F_RX_CSUM_L4   = 1U << 1;
constexpr uint32_t MB_PKT_F_TX_CSUM_IP   = 1U << 2;
constexpr uint32_t MB_PKT_F_TX_CSUM_TCP  = 1U << 3;
constexpr uint32_t MB_PKT_F_TX_CSUM_UDP  = 1U << 4;
constexpr uint32_t MB_PKT_F_VLAN         = 1U << 5;
constexpr uint32_t MB_PKT_F_BCAST        = 1U << 6;
constexpr uint32_t MB_PKT_F_MCAST        = 1U << 7;
constexpr uint32_t MB_PKT_F_LOOPBACK     = 1U << 8;

typedef struct mb_packet {
    enum mb_pkt_storage storage;
    uint32_t flags;
    uint32_t rx_ifindex;
    uint32_t rss_hash;
    uint16_t vlan_tci;
    uint16_t head_off;     /* headroom before payload */
    uint32_t len;          /* active payload bytes */
    uint32_t cap;          /* total backing capacity */
    mb_pkt_ext_t *MB_NULLABLE ext;
    uint64_t unmapped_pa[8];
    uint8_t unmapped_npages;
    struct mb_packet *MB_NULLABLE next; /* queue linkage (owned by queue while linked) */
    alignas(16) uint8_t inline_buf[2048];
} mb_packet_t;
```

## 3. Ownership & Move Discipline

- `mb_pkt_alloc()` and `mb_pkt_clone()` are `[[nodiscard]]`. Every live `mb_packet_t *` has exactly **one** owner at all times (a thread stack variable, a TX/RX ring slot, a socket queue, or a retransmit queue).
- Ownership transfer uses `MB_TAKE(pkt)` (sets caller's pointer to `nullptr` while passing ownership to the callee), so accidental double-free or use-after-handoff traps immediately in debug builds and under host ASan.
- `mb_pkt_prepend(pkt, n)` reserves `n` bytes from headroom (`head_off >= n`, default 128 bytes for Virtio-net + Ethernet + VLAN + IPv6 + TCP headers).
- `mb_pkt_pull(pkt, n)` advances `head_off` and decreases `len` with explicit bounds checks.
- `mb_pkt_data(pkt)` / `mb_pkt_span(pkt)` return bounds-checked views into active payload.

## 4. Per-CPU Counters (`netstat -m`)

`mb_pkt_stats_t` maintains per-CPU allocation/free/in-use/failure counters (lock-free atomic aggregates) projected to `kern.ipc.mbstat` and UMA mbuf stats so stock `netstat -m` reports accurate live packet counts.

## 5. `lib/netparse` Checked Parsers & BPF VM

- Every parser takes `mb_span_t raw` and outputs a typed struct + remaining payload `mb_span_t *out_payload`, returning `[[nodiscard]] mb_errno_t` (`MB_OK` or `MB_EINVAL`/`MB_EMSGSIZE`). No raw pointer casts onto packet bytes; all multi-byte big-endian reads/writes use explicit byte-order helpers (`mb_be16_read`, `mb_be32_read`, etc.).
- Internet checksum (`mb_inet_cksum`, `mb_inet_pseudo4_cksum`, `mb_inet_pseudo6_cksum`) handles odd-length and split spans cleanly.
- Classic BPF VM (`mb_bpf_validate`, `mb_bpf_eval`): validates jump targets (forward-only, bounded length, valid opcodes, non-zero division check) and evaluates filters in O(n) with zero dynamic allocation and zero raw-boundary lines.

## 6. Lock Ordering

- `MB_RANK_NET_PKT = 36` (below `MB_RANK_ZONE = 40`, above `MB_RANK_NET_NIC = 35`).
- `lib/netparse` is pure functional L2 code (zero locks, zero heap allocations, host-testable and fuzzable).

## 7. Verification Plan

- Host ASan/UBSan unit tests (`tests/test_lib.c`): Ethernet/ARP/IPv4/ICMPv4/IPv6/ICMPv6/NDP/UDP/TCP parse/serialize round-trips, checksums, malformed/truncated edge cases, BPF validator & evaluator.
- `libFuzzer` + ASan/UBSan (`tests/fuzz_net.c`): 50,000+ fuzzed frames across `lib/netparse`, `mb_bpf_validate`/`eval`, and `lib/tcp`.
- `check/` Model 16 (`net-packet-ownership`): verifies single-owner packet handoff across RX/TX/clone/free with a planted double-free bug caught by the model checker.

## 8. Non-Goals (M5)

- IPv4/IPv6 hardware TSO/LRO segmentation offload (flags plumbed; software segmentation used first).
- Zero-copy `sendfile` external page pinning (storage variant plumbed; wired in Track C).
