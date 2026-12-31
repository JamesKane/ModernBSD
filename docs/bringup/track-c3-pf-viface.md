# Track C3 Bring-Up Report: `pf` Firewall & Virtual Interfaces (`bridge`, `vlan`, `epair`, `tun`/`tap`, `lagg`)

*Completed 2026-12-31 across `amd64`, `arm64`, and `riscv64`.*

## Summary

Track C3 delivers a native C23 per-VNET `pf` packet filter (stateful inspection, CIDR/port/interface/table filtering, transactional rulesets, stateful IPv4 NAT/RDR, Generic Netlink `"pfctl"` control plane, and `/dev/pf` ioctls) alongside Layer 2/Layer 3 virtual network interfaces (`if_bridge`, `if_vlan`, `if_epair`, clonable `/dev/tun*`/`/dev/tap*` `if_tuntap`, and `if_lagg`) — running unmodified stock FreeBSD 16.0 `pfctl(8)`, `ifconfig(8)`, `jail(8)`, `jexec(8)`, and `ping(8)` end-to-end across `amd64`, `arm64`, and `riscv64` with zero raw-boundary escapes.

## Implemented Components

- **ABI Header Import ([`contract/abi/headers.txt`](../../contract/abi/headers.txt)):**
  - Imported `netpfil/pf/pf.h` and `netpfil/pf/pf_nl.h` (`396` headers verified byte-for-byte against FreeBSD `4ae5cb639ea414eaaeb52a31046da9b980a4ff73`).
- **Layer 2 Pure `pf` & Virtual Interface Engine ([`lib/include/lib/pf.h`](../../lib/include/lib/pf.h), [`lib/src/pf.c`](../../lib/src/pf.c)):**
  - Zero-raw, zero-heap pure C23 logic: IPv4/IPv6 + TCP/UDP/ICMP/ICMPv6 packet parser (`mb_pf_parse_pkt`), CIDR/port/interface/table LPM rule evaluator (`mb_pf_rule_match`, `mb_pf_eval_rules`), bidirectional state key builder and TCP FSM (`mb_pf_make_state_key`, `mb_pf_tcp_state_advance`), RFC 1624 incremental IPv4/TCP/UDP NAT/RDR rewriter (`mb_pf_rewrite_ipv4`), Bridge L2 MAC forwarding database (`mb_bridge_fdb_*`), 802.1Q/QinQ VLAN tag peek/encap/decap (`mb_vlan_*`), and `lagg` L2/L3/L4 flow hash + failover/round-robin/loadbalance/LACP/broadcast port selector (`mb_lagg_*`).
- **Layer 5 Virtual Interfaces ([`services/include/services/netstack.h`](../../services/include/services/netstack.h), [`services/net/netstack.c`](../../services/net/netstack.c), [`services/net/tuntap.c`](../../services/net/tuntap.c)):**
  - Raised per-VNET `MB_NET_MAX_IFACES` to `32` and added unified cloning (`mb_netstack_create_cloned_iface`) for `epair`, `bridge`, `vlan` (including `<parent>.<vid>` shorthand), `lagg`, `tun`, and `tap`.
  - **`if_bridge`:** Full L2 switching across member ports (MAC learning, unicast FDB forwarding, unknown/broadcast flooding, member add/delete, FDB table query/flush).
  - **`if_vlan`:** 802.1Q (`0x8100`) and QinQ (`0x88a8`) tagging/untagging, PCP priority control, and strict VLAN ID isolation on RX demux.
  - **`if_lagg`:** Link aggregation supporting `failover` (with automatic live failover on link-down), `roundrobin`, `loadbalance`, `lacp`, and `broadcast` protocols with configurable L2/L3/L4 hash.
  - **`if_tuntap` (`/dev/tun*`, `/dev/tap*`):** Clonable character devices (`MB_FILE_TUNTAP`, `DEV_TUN`, `DEV_TAP`) with `TUNSIFHEAD`, `TUNGIFNAME`, L3 IPv4/IPv6 (`tun`) and L2 Ethernet (`tap`) read/write injection/capture, and `poll`/`kqueue` readiness wakeups.
  - **IPv4 Forwarding & `pf` Hooks:** Per-VNET `net.inet.ip.forwarding` forwarding path with `MB_PF_IN` / `MB_PF_OUT` hooks on IPv4/IPv6 RX and TX.
- **Layer 5 `pf` Firewall & Generic Netlink `"pfctl"` ([`services/include/services/pf.h`](../../services/include/services/pf.h), [`services/net/pf.c`](../../services/net/pf.c), [`services/net/socket.c`](../../services/net/socket.c), [`services/net/transport.c`](../../services/net/transport.c)):**
  - Per-VNET `mb_pf_inst_t` with interface-scoped stateful inspection, stateful IPv4 SNAT/RDR + reverse return-path translation, address tables (`<name>`), transactional rulesets (`BEGIN`/`ADDRULE`/`COMMIT`/`ROLLBACK`), Generic Netlink `"pfctl"` (`NETLINK_GENERIC` = 16, `GENL_ID_CTRL` family discovery, `MB_PFNL_FAMILY_ID = 0x0015`), and `/dev/pf` (`MB_FILE_PF`, `DEV_PF`) auxiliary ioctls (`DIOCSTART`, `DIOCSTOP`, `DIOCXBEGIN`/`COMMIT`/`ROLLBACK`, `DIOCIGETIFACES`, `DIOCRGETTABLES`, `DIOCGETSYNCOOKIES` packed `nvlist`, `DIOCGETALTQS -> ENODEV`).
- **Layer 6 FreeBSD 16.0 Control Plane ([`contract/syscall/src/sys_net.c`](../../contract/syscall/src/sys_net.c), [`contract/syscall/src/sys_vfs.c`](../../contract/syscall/src/sys_vfs.c), [`contract/syscall/src/sys_sysctl.c`](../../contract/syscall/src/sys_sysctl.c)):**
  - Wired `SIOCIFGCLONERS`, `SIOCIFCREATE`/`2`, `SIOCGIFGROUP`/`SIOCGIFGMEMB`, `SIOCSDRVSPEC`/`SIOCGDRVSPEC` (bridge), `SIOC{SET,GET}VLAN`/`SIOC{S,G}VLANPCP`, `SIOC{S,G}LAGG*`, `mb_sys_pf_ioctl`, `mb_sys_tuntap_ioctl`, and `net.inet.ip.forwarding`.

## Verification Results (All 3 ISAs: `amd64`, `arm64`, `riscv64`)

| Suite | Result |
|---|---|
| `./mb check` | PASS — zero raw-boundary lines in `lib/`, `machine/`, `drivers/`, `services/`, non-ABI `contract/`, and `modules/`; `raw-boundary.tsv` unchanged (50 entries) |
| `./mb build` | PASS — 0 warnings / 0 errors across `amd64`, `arm64`, and `riscv64` |
| `./mb test` | PASS — `abi --check` (396 headers), 4 positive × 3 ISAs + 9 negative compiler probes, 8/8 host ASan/UBSan suites (`lib_core_unit` including `test_pf_viface()`), **46 `check/` kernel concurrency models catching 50/50 planted bugs** (added Model 44 `pf-ruleset-commit-vs-packet-eval`, Model 45 `bridge-fdb-update-vs-delm`, and Model 46 `tuntap-rx-enqueue-vs-close`) |
| `fuzz_c3` (`libFuzzer` + ASan/UBSan) | PASS — 50,000 runs over `pf` packet parsing, rule matching, table LPM, RFC 1624 NAT/RDR rewrite, bridge FDB learning/eviction, 802.1Q VLAN tag encap/decap, and `lagg` flow hashing (0 crashes, 0 UB, 0 leaks) |
| `./mb pftest` (`amd64`, `arm64`, `riscv64`) | PASS on all 3 ISAs — C17 API suite (`c3_pf_test`: `/dev/tun` L3 `TUNSIFHEAD` loopback, `/dev/tap` L2 Ethernet injection/capture, `/dev/pf` `DIOCSTART`/`DIOCSTOP`); unmodified stock `ifconfig(8)` `bridge0` L2 switching + FDB learning across two VNET jails (`c3a` ↔ `c3b`) + `deletem`/`destroy`; 802.1Q `vlan0` (`vlan 100 vlandev epair2a`) + `epair2b.100` bidirectional ping; `lagg0` `failover` + live `epair3a down` failover + `roundrobin`; unmodified stock `pfctl(8)` `-e`/`-si`, `block all` drop verification, stateful `pass out quick proto icmp keep state` + `pfctl -ss`, dynamic table `-t blocked -T add/show/test/delete` live blocking/unblocking, stateful IPv4 NAT (`nat on epair5a from 10.65.0.0/24 to any -> (epair5a)`) forwarding `c3lan` → `c3wan` (`ttl=63`, 0% loss), `pfctl -F all`, `pfctl -d`, and clean `halt -p` |
| Regressions (`./mb jailtest amd64`, `./mb sectest amd64`, `./mb boot`) | PASS |
