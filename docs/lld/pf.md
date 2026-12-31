# LLD: Packet Filter (`pf`) & Virtual Network Interfaces (`bridge`, `vlan`, `epair`, `tun`/`tap`, `lagg`)

*Track C3 — written just-in-time before implementation.*

## 1. Goal & Scope

Deliver FreeBSD 16.0's packet filter (`pf`) and virtual L2/L3 network interfaces (`if_bridge`, `if_vlan`, `if_tuntap` `/dev/tun` & `/dev/tap`, `if_lagg`, plus C1 `epair` integration) cleanly inside ModernBSD's instance-based `mb_netstack_t` (VNET) architecture, running unmodified stock FreeBSD 16.0 **`pfctl(8)`** and **`ifconfig(8)`** end-to-end across `amd64`, `arm64`, and `riscv64` with zero raw-boundary escapes.

### Userland Contract Covered
1. **`pf(4)` & `pfctl(8)`**:
   - Generic Netlink family `"pfctl"` (`NETLINK_GENERIC`, `netpfil/pf/pf_nl.h`) used by FreeBSD 16.0 `libpfctl` & `pfctl(8)`:
     - Lifecycle & status: `PFNL_CMD_START`, `PFNL_CMD_STOP`, `PFNL_CMD_GET_STATUS`, `PFNL_CMD_CLEAR_STATUS`, `PFNL_CMD_SET_STATUSIF`, `PFNL_CMD_SET_DEBUG`, `PFNL_CMD_SET_TIMEOUT`, `PFNL_CMD_GET_TIMEOUT`, `PFNL_CMD_SET_LIMIT`, `PFNL_CMD_GET_LIMIT`.
     - Transactional rulesets: `PFNL_CMD_BEGIN`, `PFNL_CMD_COMMIT`, `PFNL_CMD_ROLLBACK`, `PFNL_CMD_ADDRULE`, `PFNL_CMD_GETRULES`, `PFNL_CMD_GETRULE`, `PFNL_CMD_GET_RULESETS`, `PFNL_CMD_GET_RULESET`, `PFNL_CMD_BEGIN_ADDRS`, `PFNL_CMD_ADD_ADDR`, `PFNL_CMD_GET_ADDRS`, `PFNL_CMD_GET_ADDR`.
     - Stateful inspection & NAT/RDR: `PFNL_CMD_GETSTATES`, `PFNL_CMD_CLRSTATES`, `PFNL_CMD_KILLSTATES`, `PFNL_CMD_GETCREATORS`, `PFNL_CMD_NATLOOK`, `PFNL_CMD_GET_SRCNODES`.
     - Tables: `PFNL_CMD_ADD_TABLE`, `PFNL_CMD_DEL_TABLE`, `PFNL_CMD_CLEAR_TABLES`, `PFNL_CMD_GET_TSTATS`, `PFNL_CMD_CLR_TSTATS`, `PFNL_CMD_CLR_ADDRS`, `PFNL_CMD_TABLE_ADD_ADDR`, `PFNL_CMD_TABLE_DEL_ADDR`, `PFNL_CMD_TABLE_SET_ADDR`, `PFNL_CMD_TABLE_GET_ADDR`, `PFNL_CMD_TABLE_GET_ASTATS`, `PFNL_CMD_TABLE_CLEAR_ASTATS`, `PFNL_CMD_TABLE_TEST_ADDRS`, `PFNL_CMD_INA_DEFINE`.
     - OSFP stubs (`PFNL_CMD_OSFP_FLUSH`/`GET`/`ADD`) and `/dev/pf` (`DEV_PF`, `MB_FILE_PF`) with `DIOC*` auxiliary ioctls (`DIOCSTART`, `DIOCSTOP`, `DIOCSETREASS`, `DIOCSETHOSTID`, `DIOCSETIFFLAG`, `DIOCCLRIFFLAG`, `DIOCGETSYNCOOKIES`, `DIOCSETSYNCOOKIES`, `DIOCGETSTATUSNV`).
   - Packet filtering (`pass`, `block`, `quick`, `in`/`out`, `on <if>`, `inet`/`inet6`, `proto`, src/dst CIDR or `<table_name>`, port operators `=`/`!=`/`<`/`<=`/`>`/`>=`/`<>`/`><`/`:`, TCP `flags`, `keep state`), stateful return-path bypass, TCP/UDP/ICMP state table with expiry, and IPv4 NAT/RDR translation with RFC 1624 incremental checksum update.
2. **Bridges (`if_bridge`)**:
   - Clonable `bridgeN` via `SIOCIFGCLONERS`/`SIOCIFCREATE`/`SIOCIFCREATE2`/`SIOCIFDESTROY`.
   - `SIOCSDRVSPEC`/`SIOCGDRVSPEC` (`net/if_bridgevar.h`): `BRDGADD`, `BRDGDEL`, `BRDGGIFS`, `BRDGRTS`, `BRDGFLUSH`, `BRDGSADDR`, `BRDGDADDR`, `BRDGGCACHE`/`BRDGSCACHE`, `BRDGGTO`/`BRDGSTO`, `BRDGGFLAGS`/`BRDGSFLAGS`, `BRDGGDEFPVID`/`BRDGSDEFPVID`, `BRDGPARAM`, `BRDGGIFVLANSET`, `BRDGSIFFLAGS`.
   - Real L2 FDB MAC learning, unicast switching, unknown/broadcast/multicast flooding, local bridge-interface IP delivery, and FDB aging.
3. **VLANs (`if_vlan`)**:
   - Clonable `vlanN` and `<parent>.<vid>` via `SIOCIFCREATE`/`SIOCIFCREATE2`/`SIOCIFDESTROY`.
   - `SIOCSETVLAN`, `SIOCGETVLAN`, `SIOCSVLANPCP`, `SIOCGVLANPCP` (`net/if_vlan_var.h`).
   - Real 802.1Q (`0x8100`) and QinQ (`0x88A8`) tag encapsulation on TX and tag strip + child dispatch on RX.
4. **`tun`/`tap` (`if_tuntap`)**:
   - Clonable `tunN`/`tapN` via `SIOCIFCREATE`/`SIOCIFDESTROY` AND `/dev/tun`, `/dev/tap`, `/dev/tunN`, `/dev/tapN` character devices (`MB_FILE_TUNTAP`).
   - L3 IPv4/IPv6 packet injection/capture on `tun` (with optional 4-byte `AF_*` `TUNSIFHEAD` header) and L2 Ethernet frame injection/capture on `tap` (bridgeable & VLAN-capable), with `read`/`write`/`poll`/`kqueue` `EVFILT_READ` and `net/if_tun.h` + `net/if_tap.h` ioctls (`TUNSIFHEAD`/`TUNGIFHEAD`, `TUNSIFMODE`, `TUNGIFNAME`, `TAPGIFNAME`, `TAPSIFINFO`/`TAPGIFINFO`, `FIONBIO`, `FIONREAD`).
5. **`lagg` (`if_lagg`)**:
   - Clonable `laggN` via `SIOCIFCREATE`/`SIOCIFDESTROY`.
   - `SIOCSLAGG`, `SIOCGLAGG`, `SIOCSLAGGPORT`, `SIOCGLAGGPORT`, `SIOCSLAGGDELPORT`, `SIOCSLAGGOPTS`, `SIOCGLAGGOPTS`, `SIOCSLAGGHASH`, `SIOCGLAGGFLAGS` (`net/if_lagg.h`).
   - Real `failover`, `roundrobin`, `loadbalance`, `lacp`, and `broadcast` TX distribution with automatic failover when a member link goes down and RX ingress aggregation.

## 2. Architecture & Layering

| Layer | Files | Responsibility |
|---|---|---|
| Layer 2 (`lib/`) | `lib/include/lib/pf.h`, `lib/src/pf.c` | Pure zero-raw, zero-heap C23 engines: `pf` packet descriptor parser, port/CIDR/rule evaluator, stateful flow key + TCP FSM, RFC 1624 NAT/RDR rewriter, table longest-prefix matcher, bridge FDB table (learn/lookup/age/flush), 802.1Q VLAN encap/decap, and `lagg` failover/RR/hash selector. |
| Layer 5 (`services/net/`) | `services/include/services/pf.h`, `services/net/pf.c`, `services/net/pf_nl.c`, `services/net/viface.c`, `services/net/netstack.c`, `services/net/transport.c` | Per-VNET (`mb_netstack_t`) `pf` state, transactional ruleset commit, state table & expiry, table store, Generic Netlink `"pfctl"` command processor, `/dev/pf` device, virtual interface data planes (`bridge`, `vlan`, `tun`/`tap`, `lagg`), and `/dev/tun*`/`/dev/tap*` char device endpoints. |
| Layer 5 (`services/vfs/`) | `services/include/services/vfs.h`, `services/vfs/fdtable.c`, `services/vfs/devfs.c` | `MB_FILE_PF`, `MB_FILE_TUNTAP`, `DEV_PF`, `DEV_TUN`, `DEV_TAP` device nodes and refcounted open-file lifecycle. |
| Layer 6 (`contract/syscall/`) | `contract/syscall/src/sys_net.c`, `contract/syscall/src/sys_vfs.c` | `SIOC*` ioctls for `bridge`/`vlan`/`lagg`/`tun`/`tap`, `/dev/pf` `DIOC*` ioctls, `/dev/tun`/`/dev/tap` `read`/`write`/`ioctl`/`poll`/`kqueue`, and `NETLINK_GENERIC` socket plumbing. |

## 3. Ownership, Lifetimes, & Lock Ordering

- **Lock ranks:** `pf` uses `MB_RANK_NET` (same rank as netstack data plane; `pf` lock is acquired cleanly without nesting inside `ns->lock` during packet evaluation — `netstack` snapshots interface name/index before calling `mb_pf_test()`, or releases `ns->lock` before invoking `pf` hooks).
- **Per-VNET isolation:** Every `mb_netstack_t` owns its own `mb_pf_inst_t *pf` allocated at netstack creation and torn down on `mb_netstack_release()` after all interfaces and sockets drain.
- **Transactional ruleset swap:** `PFNL_CMD_BEGIN` allocates a staging ruleset with a monotonic `ticket`; `PFNL_CMD_ADDRULE` appends to the staging ruleset; `PFNL_CMD_COMMIT` atomically swaps staging into active under `pf->lock` and frees the old ruleset only after no concurrent reader holds it (verified by Model 44).
- **Virtual interface teardown:** Removing a member from a `bridge` or `lagg` (or destroying a parent of a `vlan` or closing `/dev/tunN`) detaches pointers under `ns->lock` before releasing the interface or freeing the FDB/member slot (verified by Models 45 and 46).
- **Interface capacity:** `MB_NET_MAX_IFACES` is raised from `8U` to `32U` to comfortably accommodate `lo0` + hardware NICs + multiple `epair`/`bridge`/`vlan`/`tun`/`tap`/`lagg` interfaces in a single VNET.

## 4. Verification Plan (C, P)

1. **Host ASan/UBSan Unit Tests (`tests/test_lib.c`):** `test_pf_viface()` testing BSM-free pure `pf` rule matching, quick/last-match semantics, TCP/UDP state transitions, NAT/RDR RFC 1624 checksum invariance, negated-CIDR table LPM, bridge FDB learning/aging/eviction, 802.1Q tag encap/decap, and `lagg` failover/RR/hash selection.
2. **Concurrency Models (`tests/test_models.c`, `check/`):**
   - Model 44: `pf-ruleset-commit-vs-packet-eval` (planted bug: freeing replaced ruleset without synchronization while packet evaluation reads it).
   - Model 45: `bridge-fdb-update-vs-delm` (planted bug: member port detached while ingress FDB lookup forwards a frame to it).
   - Model 46: `tuntap-rx-enqueue-vs-close` (planted bug: `tun`/`tap` device closed and queue torn down while TX enqueues a packet).
3. **Fuzzing (`tests/fuzz_c3.c`):** 50,000+ `libFuzzer` + ASan/UBSan runs covering `pf` packet parser, rule evaluation, NAT/RDR rewrite, table LPM, bridge FDB ops, 802.1Q tag parser, and `lagg` hash selection.
4. **3-ISA QEMU End-to-End (`./mb pftest` on `amd64`, `arm64`, `riscv64`):**
   - C17 API/dataplane test (`tests/c3/c3_pf_test.c`): `/dev/tun` L3 packet loopback + `TUNSIFHEAD`, `/dev/tap` L2 Ethernet frame injection/capture, `pf` Generic Netlink + `/dev/pf` smoke.
   - Unmodified stock FreeBSD userland script (`tests/c3/c3_pf_inspect.sh`):
     - **Bridge + `epair` + VNET:** `ifconfig bridge create`, `addm epair0a addm epair1a`, two VNET jails pinging each other across `bridge0`, `ifconfig bridge0 addr` showing learned MACs, `delm` + `destroy`.
     - **802.1Q VLAN:** `ifconfig vlan create vlan 100 vlandev epair0a`, paired `epair0b.100` in VNET jail, bidirectional `ping` over tagged 802.1Q frames, verifying untagged isolation.
     - **`lagg` Failover & Round-Robin:** `ifconfig lagg create laggproto failover laggport epair0a laggport epair1a`, verifying traffic succeeds, bringing primary port down (`ifconfig epair0a down`) and verifying automatic failover to secondary port, plus `laggproto roundrobin` / `loadbalance`.
     - **Stock `pfctl(8)` Firewall, Stateful Pass, Tables, & NAT/RDR:** `pfctl -e`, `pfctl -f` loading `block all` / `pass quick proto icmp` / stateful TCP/UDP rules + `<blocked>` table + `nat` / `rdr` rules, `pfctl -sr`, `pfctl -sn`, `pfctl -ss`, `pfctl -si`, `pfctl -t blocked -T add/show/test`, verifying blocked traffic drops and allowed/stateful/NAT/RDR traffic succeeds, `pfctl -F all`, `pfctl -d`.

## 5. Non-Goals

- `ALTQ` traffic shaping / `dummynet` pipes (return `EOPNOTSUPP` cleanly).
- `pfsync(4)` multi-host state replication and `carp(4)` VRRP failover (deferred to future networking milestones).
- IEEE 802.1D Spanning Tree Protocol (STP) state machine over bridges (STP configuration fields stored/reported cleanly; loop-free topologies assumed).
