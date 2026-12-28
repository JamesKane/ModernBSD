# 12 Networking

**Purpose.** Provide FreeBSD's socket semantics, IPv4/IPv6/TCP/UDP stack, packet filtering (`pf`), virtual interfaces, and network configuration interfaces with strict packet ownership, safe header parsing, and instance-based virtual stacks.

## What it replaces

FreeBSD's network stack is fast and mature; "read FreeBSD before replacing it" applies most strongly here. We port the protocol state machines and wire behaviour closely (keeping authors' notices) while modernizing four structural areas:

| FreeBSD | ModernBSD (C23) |
|---|---|
| `struct mbuf` chains with comment-only ownership conventions | `mb_packet_t` single-owner handles (`[[nodiscard]]`, `MB_TAKE(pkt)` move discipline, ASan-verified on host tests) |
| Pointer-cast header overlays after manual `m_pullup` checks | `lib/netparse` checked header parsers operating on `mb_span_t`, handling split/unaligned headers once |
| PCB flags + multi-lock reference counts | Explicit tagged-union connection state + gate-and-drain teardown ([07](07-lifetimes.md)) |
| `VNET` global-swapping macros | Every network stack is an explicit `mb_netstack_t *` instance from day one — zero global network state |

## Packets (`mb_packet_t`)

Keeps everything that makes `mbuf` fast: external counted storage for zero-copy `sendfile`, unmapped page arrays for kernel TLS and NIC offloads, packet metadata (RX interface, RSS hash, checksum/TSO/LRO offload flags, VLAN, tags), and per-CPU slab magazines (`netstat -m` projected from these counters).

## Stack layers

```text
 sockets        stream, datagram, raw, UNIX-domain, routing, netlink; sockbufs; accept filters
 transport      TCP (pluggable stack & congestion control ops tables), UDP, SCTP, raw IP
 network        IPv4, IPv6, ICMP, ND, ARP, multicast, reassembly, IPsec, tunnels
 routing        FIBs, nexthops (epoch-protected), routing sockets & netlink projections
 filter         pf first; ipfw/dummynet by measured use
 link           Ethernet, VLAN, bridge, lagg, epair, tun/tap, loopback, WireGuard, BPF
 interfaces     L4 driver ops table [08]; multi-queue; RSS; offloads
```

- **Sockets:** exact FreeBSD contract for options, watermarks, `kqueue`/`poll`, `SCM_RIGHTS` descriptor passing (with cycle collection shared with future Mach ports if Track X is accepted), `SO_REUSEPORT_LB`, `sendfile`, and error codes. UNIX-domain sockets come first (M4).
- **TCP:** pure C23 `lib/tcp` state machine tested on the host with scripted packet traces and differentially against stock FreeBSD over virtual links with loss and reordering. Pluggable `const struct mb_tcp_cc_ops *` supports NewReno and CUBIC first.
- **Configuration:** L6 decodes `SIOC*` ioctls, routing sockets, and netlink into typed requests; routing-socket and netlink notifications are two L6 renderings of one internal event type.
- **`pf`:** `/dev/pf` `nvlist` ioctls match `pfctl`; filter hooks return a mandatory `[[nodiscard]] enum mb_pfil_verdict` (`PASS`, `DROP`, `CONSUMED`) checked by `-Wswitch-enum`.
- **Virtual stacks (`VIMAGE`):** because every stack is a `mb_netstack_t` struct, a jail's VNET is simply another instance connected via `epair`/bridge and torn down via a lease ending.
- **Cryptography:** one shared crypto framework (IPsec, kTLS, WireGuard, GELI, `/dev/random`) built from permissively licensed primitives, verified against test vectors on the host, with constant-time requirements documented and per-ISA assembly in L1 where needed.

## Performance

Per-CPU RX/TX queues, batching across the L4↔L5 boundary, zero shared cache lines per packet on the receive path, RSS flow affinity, checksum/TSO/LRO offloads, and epoch-protected lock-free route/interface lookups (`MB_REQUIRES(epoch)`). Hot-path assembly is inspected directly and benchmarked against stock from M6.
