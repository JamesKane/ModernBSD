# LLD: `interfaces-and-routes` — `mb_netstack_t`, L4 `virtio-net`, Routes, Neighbours, and BPF

*Status: Accepted (2026-12-28). Milestone M5 (`docs/roadmap.md`, `docs/design/12-network.md`).*

## 1. Purpose

Provides an instance-based, zero-global-state network stack (`mb_netstack_t *`), epoch-protected interface and routing tables, ARP and IPv6 NDP neighbor discovery, `/dev/bpf` packet capture/injection (for unmodified FreeBSD `dhclient` and `tcpdump`), L4 zero-raw `virtio-net` under L3 leases and L3 DMA, and unified `SIOC*` / `AF_ROUTE` / `AF_NETLINK` projections.

## 2. Instance-Based Stack (`mb_netstack_t`)

Zero global network variables: every interface, route, neighbor entry, socket, and TCP/UDP PCB holds an explicit `mb_netstack_t *ns` pointer. Boot creates the default host stack `mb_netstack_default()` (`netstack0`); future Track C1 VNET jails simply allocate additional `mb_netstack_t` instances.

```c
enum mb_if_kind : uint8_t {
    MB_IF_LOOPBACK = 0,
    MB_IF_ETHERNET = 1,
};

typedef struct mb_net_ops {
    mb_errno_t (*MB_NONNULL tx)(void *MB_NONNULL drv_ctx, mb_packet_t *MB_NONNULL pkt);
    void (*MB_NULLABLE set_promisc)(void *MB_NONNULL drv_ctx, bool enabled);
    bool (*MB_NULLABLE link_up)(void *MB_NONNULL drv_ctx);
} mb_net_ops_t;
```

## 3. L4 Zero-Raw `virtio-net` Driver (`drivers/src/virtio_net.c`)

- Discovers Virtio 1.0 modern PCI network devices (`vendor 0x1af4`, `device 0x1041` modern or `0x1000` transitional) via `mb_pci_register_driver`.
- Operates strictly inside L3 leases (`mb_lease_create`, `mb_gate_t`, 10-step lease ending) and L3 DMA (`mb_dma_map_t`, bounce/quarantine), with zero raw-boundary lines.
- Interrupts: MSI-X per queue with automatic INTx fallback (identical to `virtio-blk`).
- Queues: RX virtqueue (queue 0, pre-posted 64 RX DMA buffers with 12-byte `virtio_net_hdr_v1` prefix) and TX virtqueue (queue 1, synchronous completion reclaim).
- Forced unbind: `mb_vtnet_force_unbind_test()` ends the lease under active traffic, closes the gate, detaches the interface from `mb_netstack_t`, drains RX/TX rings, unmaps all DMA buffers, and verifies 0 remaining grants in the lease ledger.

## 4. Epoch-Protected Interfaces & Routing Table

- Interface slots (`MAX_IFACES = 16`) store name (`lo0`, `vtnet0`), `ifindex` (1-based), MAC address, MTU, flags (`IFF_UP`, `IFF_RUNNING`, `IFF_BROADCAST`, `IFF_MULTICAST`, `IFF_LOOPBACK`, `IFF_PROMISC`), up to 8 IPv4 addresses/masks and 8 IPv6 addresses/prefixlens (including auto-configured EUI-64 link-local `fe80::` + SLAAC global addresses), and traffic counters.
- Routing tables (IPv4 `MB_MAX_ROUTES = 64` and IPv6 `MB_MAX_ROUTES6 = 64`) use longest-prefix-match (LPM) lookup under `mb_kern_epoch_enter()`/`mb_kern_epoch_exit()`. Route insertions, replacements, and deletions swap immutable route snapshots and retire old tables via `mb_kern_epoch_retire()` — zero lock contention on the RX/TX fast path.
- Direct subnet routes are installed automatically on `SIOCAIFADDR` / `SIOCAIFADDR_IN6`, and default/static routes are managed via `AF_ROUTE` (`RTM_ADD`/`RTM_DELETE`/`RTM_CHANGE`/`RTM_GET`) and `AF_NETLINK` `NETLINK_ROUTE`.

## 5. ARP & IPv6 NDP Neighbour Tables

- **ARP (IPv4):** 64-entry table with tagged states (`EMPTY`, `INCOMPLETE`, `REACHABLE`, `STALE`), up to 4 queued pending `mb_packet_t`s per unresolved IPv4 next-hop, automatic ARP Request broadcast on miss, ARP Reply handling (flushing pending packets immediately), and gratuitous ARP reply to requests for local IPs.
- **NDP (IPv6):** 64-entry table implementing RFC 4861 Neighbor Solicitation (NS) on solicited-node multicast (`ff02::1:ffXX:XXXX`), Neighbor Advertisement (NA) replies, Router Solicitation (RS) on interface up, and Router Advertisement (RA) prefix/default-router processing (SLAAC + default gateway).
- Both tables project cleanly to `net.routetable` (`NET_RT_FLAGS` with `RTF_LLDATA`) and `NETLINK_ROUTE` `RTM_GETNEIGH` so stock `arp -an` and `ndp -an` work unmodified.

## 6. `/dev/bpf` Packet Capture & Raw Injection (`services/net/bpf.c`)

- Clonable per-open `/dev/bpf` descriptors (`MB_FILE_BPF` in `devfs`/`fdtable`).
- Supports full FreeBSD `BIOC*` ioctls (`BIOCSETIF`, `BIOCGETIF`, `BIOCGBLEN`, `BIOCSBLEN`, `BIOCSETF`, `BIOCSETFNR`, `BIOCIMMEDIATE`, `BIOCPROMISC`, `BIOCSHDRCMPLT`, `BIOCGHDRCMPLT`, `BIOCGDLT`, `BIOCGDLTLIST`, `BIOCSRTIMEOUT`, `BIOCGRTIMEOUT`, `BIOCFEEDBACK`, `BIOCGSTATS`, `BIOCFLUSH`, `BIOCVERSION`, `BIOCSSEESENT`, `BIOCGSEESENT`, `BIOCLOCK`).
- Frames delivered to BPF readers are filtered by `lib/netparse`'s `mb_bpf_eval()`, wrapped in `struct bpf_hdr` (4-byte aligned `BPF_WORDALIGN`), and support `poll`/`kqueue` readiness and read timeouts.
- `write()` on a bound `/dev/bpf` fd injects raw Ethernet frames directly onto the bound interface (inserting source MAC unless `BIOCSHDRCMPLT` is set) — the exact path used by unmodified FreeBSD `dhclient(8)`.

## 7. Lock Ordering

```text
MB_RANK_SOCKET (22) < MB_RANK_KQUEUE (25)
  < MB_RANK_NET_STACK (31) < MB_RANK_NET_ROUTE (32) < MB_RANK_NET_NEIGH (33)
  < MB_RANK_NET_BPF (34) < MB_RANK_NET_NIC (35) < MB_RANK_NET_PKT (36)
  < MB_RANK_ZONE (40)
```

- NIC RX IRQ/poll releases `MB_RANK_NET_NIC` before invoking `mb_net_rx()`.
- `mb_net_rx()` releases `MB_RANK_NET_BPF`, `MB_RANK_NET_NEIGH`, and `MB_RANK_NET_STACK` before calling into transport/sockets (`MB_RANK_SOCKET`).
- `mb_kq_notify_io()` (`MB_RANK_KQUEUE`) is always invoked with zero network locks held.

## 8. Verification Plan

- `check/` Model 17 (`net-route-epoch-replace`): verifies lock-free epoch route lookup racing with concurrent route replacement/reclamation (catches planted premature-free bug).
- `./mb nettest`: boots unmodified FreeBSD with `virtio-net-pci`, runs stock `dhclient vtnet0`, `ifconfig`, `route`, `arp`, `ndp`, `netstat -rn/-m/-an`, `ping`, `ping6`, `tcpdump`, `fetch`, `pkg bootstrap -y`, plus forced `vtnet0` unbind under active traffic.

## 9. Non-Goals (M5)

- `epair`, `bridge`, `vlan`, `lagg`, `tun`/`tap`, `pf`, IPsec, and WireGuard (scheduled for Track C3/C4 per roadmap).
