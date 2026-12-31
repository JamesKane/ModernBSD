/* SPDX-License-Identifier: BSD-2-Clause */
/* Copyright (c) 2026, James R Kane */
/*
 * Layer 5 Instance-Based Network Stack (mb_netstack_t), Single-Owner Packets
 * (mb_packet_t), Interfaces, Epoch-Protected Routes, ARP/NDP Neighbours,
 * IPv4/IPv6/ICMP, UDP/TCP/RAW Transport, and /dev/bpf
 * (docs/lld/packets.md, docs/lld/interfaces-and-routes.md, docs/lld/tcp.md).
 * Zero raw-boundary lines.
 */

#ifndef MB_SERVICES_NETSTACK_H
#define MB_SERVICES_NETSTACK_H

#include <core/exec.h>
#include <drivers/net.h>
#include <lib/netparse.h>
#include <lib/tcp.h>
#include <mb/sync.h>
#include <mb/types.h>

/* ---------------- Single-Owner Packet (mb_packet_t) ---------------- */

enum mb_pkt_storage : uint8_t {
    MB_PKT_STOR_INLINE = 0,
    MB_PKT_STOR_EXTERNAL = 1,
    MB_PKT_STOR_UNMAPPED = 2,
};

constexpr size_t MB_PKT_INLINE_CAP = 2048U;
constexpr uint16_t MB_PKT_DEFAULT_HEADROOM = 128U;

constexpr uint32_t MB_PKT_F_RX_CSUM_IP = 1U << 0;
constexpr uint32_t MB_PKT_F_RX_CSUM_L4 = 1U << 1;
constexpr uint32_t MB_PKT_F_TX_CSUM_IP = 1U << 2;
constexpr uint32_t MB_PKT_F_TX_CSUM_TCP = 1U << 3;
constexpr uint32_t MB_PKT_F_TX_CSUM_UDP = 1U << 4;
constexpr uint32_t MB_PKT_F_VLAN = 1U << 5;
constexpr uint32_t MB_PKT_F_BCAST = 1U << 6;
constexpr uint32_t MB_PKT_F_MCAST = 1U << 7;
constexpr uint32_t MB_PKT_F_LOOPBACK = 1U << 8;

typedef struct mb_pkt_ext {
    mb_refcount_t refs;
    uint8_t *MB_NONNULL base;
    size_t cap;
    void (*MB_NULLABLE free_fn)(void *MB_NULLABLE ctx, uint8_t *MB_NONNULL base, size_t cap);
    void *MB_NULLABLE free_ctx;
} mb_pkt_ext_t;

typedef struct mb_packet {
    enum mb_pkt_storage storage;
    uint32_t flags;
    uint32_t rx_ifindex;
    uint32_t rss_hash;
    uint16_t vlan_tci;
    uint16_t head_off;
    uint32_t len;
    uint32_t cap;
    mb_pkt_ext_t *MB_NULLABLE ext;
    uint64_t unmapped_pa[8];
    uint8_t unmapped_npages;
    struct mb_packet *MB_NULLABLE next;
    alignas(16) uint8_t inline_buf[MB_PKT_INLINE_CAP];
} mb_packet_t;

typedef struct mb_pkt_stats {
    uint64_t allocs;
    uint64_t frees;
    uint64_t in_use;
    uint64_t failures;
    uint64_t ext_allocs;
} mb_pkt_stats_t;

[[nodiscard]] mb_packet_t *MB_NULLABLE mb_pkt_alloc(size_t payload_hint);
[[nodiscard]] mb_packet_t *MB_NULLABLE mb_pkt_alloc_copy(const void *MB_NONNULL data, size_t len);
[[nodiscard]] mb_packet_t *MB_NULLABLE mb_pkt_clone(const mb_packet_t *MB_NONNULL src);
void mb_pkt_free(mb_packet_t *MB_NULLABLE pkt);
uint8_t *MB_NONNULL mb_pkt_data(mb_packet_t *MB_NONNULL pkt);
const uint8_t *MB_NONNULL mb_pkt_cdata(const mb_packet_t *MB_NONNULL pkt);
mb_span_t mb_pkt_span(const mb_packet_t *MB_NONNULL pkt);
[[nodiscard]] uint8_t *MB_NULLABLE mb_pkt_prepend(mb_packet_t *MB_NONNULL pkt, size_t n);
[[nodiscard]] bool mb_pkt_pull(mb_packet_t *MB_NONNULL pkt, size_t n);
[[nodiscard]] bool mb_pkt_append(mb_packet_t *MB_NONNULL pkt, const void *MB_NONNULL src, size_t n);
void mb_pkt_get_stats(mb_pkt_stats_t *MB_NONNULL out);

/* ---------------- Interfaces, Routes, Neighbours & Stack ---------------- */

typedef struct mb_netstack mb_netstack_t;

constexpr size_t MB_NET_MAX_IFACES = 32U;
constexpr size_t MB_NET_MAX_ADDRS = 8U;
constexpr size_t MB_NET_MAX_ROUTES = 64U;
constexpr size_t MB_NET_MAX_NEIGH = 64U;

enum mb_if_kind : uint8_t {
    MB_IF_LOOPBACK = 0,
    MB_IF_ETHERNET = 1,
    MB_IF_TUN = 2,
};

enum mb_viface_type : uint8_t {
    MB_VIF_NONE = 0,
    MB_VIF_EPAIR = 1,
    MB_VIF_BRIDGE = 2,
    MB_VIF_VLAN = 3,
    MB_VIF_TUN = 4,
    MB_VIF_TAP = 5,
    MB_VIF_LAGG = 6,
};

typedef struct {
    uint32_t addr;      /* network byte order */
    uint32_t mask;      /* network byte order */
    uint32_t broadcast; /* network byte order */
} mb_ifaddr4_t;

typedef struct {
    uint8_t addr[16];
    uint8_t prefix_len;
    uint32_t flags;
} mb_ifaddr6_t;

typedef struct mb_iface_info {
    uint32_t index; /* 1-based */
    enum mb_if_kind kind;
    enum mb_viface_type vif_type;
    char name[16];
    uint8_t mac[6];
    uint32_t flags;
    uint32_t mtu;
    bool link_up;
    uint64_t ipackets;
    uint64_t opackets;
    uint64_t ibytes;
    uint64_t obytes;
    size_t n_addr4;
    mb_ifaddr4_t addr4[MB_NET_MAX_ADDRS];
    size_t n_addr6;
    mb_ifaddr6_t addr6[MB_NET_MAX_ADDRS];
} mb_iface_info_t;

typedef struct mb_route4_entry {
    uint32_t dst;     /* network byte order */
    uint32_t mask;    /* network byte order */
    uint32_t gateway; /* 0 = direct */
    uint32_t ifindex;
    uint32_t flags;   /* RTF_UP | RTF_GATEWAY | RTF_HOST | RTF_STATIC */
} mb_route4_entry_t;

typedef struct mb_route6_entry {
    uint8_t dst[16];
    uint8_t prefix_len;
    uint8_t gateway[16];
    bool has_gateway;
    uint32_t ifindex;
    uint32_t flags;
} mb_route6_entry_t;

typedef struct mb_neigh4_info {
    uint32_t ip; /* network byte order */
    uint8_t mac[6];
    uint32_t ifindex;
    bool reachable;
} mb_neigh4_info_t;

typedef struct mb_neigh6_info {
    uint8_t ip[16];
    uint8_t mac[6];
    uint32_t ifindex;
    bool reachable;
} mb_neigh6_info_t;

/* Stack lifecycle (explicit instance; zero global network state; multi-VNET). */
mb_netstack_t *MB_NONNULL mb_netstack_default(void);
void mb_netstack_init_default(void);
[[nodiscard]] mb_errno_t mb_netstack_create(mb_netstack_t *MB_NULLABLE *MB_NONNULL out);
void mb_netstack_retain(mb_netstack_t *MB_NONNULL ns);
void mb_netstack_release(mb_netstack_t *MB_NONNULL ns);
uint32_t mb_netstack_id(const mb_netstack_t *MB_NONNULL ns);
void mb_netstack_start_timer(mb_netstack_t *MB_NONNULL ns);
void mb_netstack_attach_nic(mb_netstack_t *MB_NONNULL ns, mb_nic_dev_t *MB_NONNULL nic);
[[nodiscard]] mb_errno_t mb_netstack_create_epair(mb_netstack_t *MB_NONNULL ns,
                                                  char *MB_NONNULL out_a_name, size_t a_cap,
                                                  char *MB_NULLABLE out_b_name, size_t b_cap);
[[nodiscard]] mb_errno_t mb_netstack_create_cloned_iface(mb_netstack_t *MB_NONNULL ns,
                                                         const char *MB_NONNULL req_name,
                                                         char *MB_NONNULL out_name,
                                                         size_t out_cap);
[[nodiscard]] mb_errno_t mb_netstack_destroy_iface(mb_netstack_t *MB_NONNULL ns,
                                                   const char *MB_NONNULL name);
[[nodiscard]] mb_errno_t mb_netstack_move_iface(mb_netstack_t *MB_NONNULL src_ns,
                                                const char *MB_NONNULL name,
                                                mb_netstack_t *MB_NONNULL dst_ns);
void mb_netstack_return_ifaces(mb_netstack_t *MB_NONNULL ns);
void mb_netstack_timer_tick(void);
struct mb_pf_inst *MB_NULLABLE mb_netstack_pf(mb_netstack_t *MB_NONNULL ns);
bool mb_netstack_get_forwarding(mb_netstack_t *MB_NONNULL ns);
void mb_netstack_set_forwarding(mb_netstack_t *MB_NONNULL ns, bool enable);
[[nodiscard]] bool mb_net_ifname_has_addr(mb_netstack_t *MB_NONNULL ns,
                                          const char *MB_NONNULL ifname, uint8_t af,
                                          const uint8_t addr[MB_NONNULL static 16]);
[[nodiscard]] bool mb_net_ifname_first_addr4(mb_netstack_t *MB_NONNULL ns,
                                             const char *MB_NONNULL ifname,
                                             uint32_t *MB_NONNULL out_ip_be);
uint64_t mb_net_now_ms(void);
uint64_t mb_net_now_us(void);
[[nodiscard]] mb_errno_t mb_net_force_unbind_nic(mb_netstack_t *MB_NONNULL ns,
                                                 uint32_t *MB_NULLABLE out_remaining_grants);

/* Interface queries & configuration (used by SIOC*, AF_ROUTE, NETLINK_ROUTE, sysctl). */
size_t mb_net_list_ifaces(mb_netstack_t *MB_NONNULL ns, mb_iface_info_t *MB_NONNULL out,
                          size_t max_out);
[[nodiscard]] bool mb_net_get_iface_by_name(mb_netstack_t *MB_NONNULL ns,
                                            const char *MB_NONNULL name,
                                            mb_iface_info_t *MB_NONNULL out);
[[nodiscard]] bool mb_net_get_iface_by_index(mb_netstack_t *MB_NONNULL ns, uint32_t ifindex,
                                             mb_iface_info_t *MB_NONNULL out);
[[nodiscard]] mb_errno_t mb_net_iface_set_flags(mb_netstack_t *MB_NONNULL ns,
                                                const char *MB_NONNULL name, uint32_t flags);
[[nodiscard]] mb_errno_t mb_net_iface_set_mtu(mb_netstack_t *MB_NONNULL ns,
                                              const char *MB_NONNULL name, uint32_t mtu);
[[nodiscard]] mb_errno_t mb_net_iface_add_addr4(mb_netstack_t *MB_NONNULL ns,
                                                const char *MB_NONNULL name, uint32_t addr,
                                                uint32_t mask, uint32_t bcast);
[[nodiscard]] mb_errno_t mb_net_iface_del_addr4(mb_netstack_t *MB_NONNULL ns,
                                                const char *MB_NONNULL name, uint32_t addr);
[[nodiscard]] mb_errno_t mb_net_iface_add_addr6(mb_netstack_t *MB_NONNULL ns,
                                                const char *MB_NONNULL name,
                                                const uint8_t addr[MB_NONNULL static 16],
                                                uint8_t prefix_len);
[[nodiscard]] mb_errno_t mb_net_iface_del_addr6(mb_netstack_t *MB_NONNULL ns,
                                                const char *MB_NONNULL name,
                                                const uint8_t addr[MB_NONNULL static 16]);

/* Epoch-protected routing table API. */
[[nodiscard]] mb_errno_t mb_net_route4_add(mb_netstack_t *MB_NONNULL ns, uint32_t dst,
                                           uint32_t mask, uint32_t gw, uint32_t ifindex,
                                           uint32_t flags);
[[nodiscard]] mb_errno_t mb_net_route4_del(mb_netstack_t *MB_NONNULL ns, uint32_t dst,
                                           uint32_t mask);
[[nodiscard]] bool mb_net_route4_lookup(mb_netstack_t *MB_NONNULL ns, uint32_t dst,
                                        mb_route4_entry_t *MB_NONNULL out,
                                        uint32_t *MB_NULLABLE out_src_ip);
size_t mb_net_route4_list(mb_netstack_t *MB_NONNULL ns, mb_route4_entry_t *MB_NONNULL out,
                          size_t max_out);

[[nodiscard]] mb_errno_t mb_net_route6_add(mb_netstack_t *MB_NONNULL ns,
                                           const uint8_t dst[MB_NONNULL static 16],
                                           uint8_t prefix_len,
                                           const uint8_t *MB_NULLABLE gw, uint32_t ifindex,
                                           uint32_t flags);
[[nodiscard]] mb_errno_t mb_net_route6_del(mb_netstack_t *MB_NONNULL ns,
                                           const uint8_t dst[MB_NONNULL static 16],
                                           uint8_t prefix_len);
[[nodiscard]] bool mb_net_route6_lookup(mb_netstack_t *MB_NONNULL ns,
                                        const uint8_t dst[MB_NONNULL static 16],
                                        mb_route6_entry_t *MB_NONNULL out,
                                        uint8_t *MB_NULLABLE out_src_ip);
size_t mb_net_route6_list(mb_netstack_t *MB_NONNULL ns, mb_route6_entry_t *MB_NONNULL out,
                          size_t max_out);

/* Neighbour projections (for arp -an / ndp -an / netlink). */
size_t mb_net_neigh4_list(mb_netstack_t *MB_NONNULL ns, mb_neigh4_info_t *MB_NONNULL out,
                          size_t max_out);
size_t mb_net_neigh6_list(mb_netstack_t *MB_NONNULL ns, mb_neigh6_info_t *MB_NONNULL out,
                          size_t max_out);

/* Packet TX entrypoints (takes ownership of pkt!). */
[[nodiscard]] mb_errno_t mb_net_tx_ipv4(mb_netstack_t *MB_NONNULL ns, uint32_t src_be,
                                        uint32_t dst_be, uint8_t proto, uint8_t ttl,
                                        mb_packet_t *MB_NONNULL pkt);
[[nodiscard]] mb_errno_t mb_net_tx_ipv6(mb_netstack_t *MB_NONNULL ns,
                                        const uint8_t src[MB_NONNULL static 16],
                                        const uint8_t dst[MB_NONNULL static 16], uint8_t proto,
                                        uint8_t hop_limit, mb_packet_t *MB_NONNULL pkt);
[[nodiscard]] mb_errno_t mb_net_tx_raw_eth(mb_netstack_t *MB_NONNULL ns, uint32_t ifindex,
                                           const uint8_t *MB_NONNULL frame, size_t len,
                                           bool hdr_complete);

/* Transport RX hooks (implemented in services/net/transport.c). */
void mb_net_rx_udp4(mb_netstack_t *MB_NONNULL ns, uint32_t src_be, uint32_t dst_be,
                    const mb_udp_hdr_t *MB_NONNULL uh, mb_span_t payload);
void mb_net_rx_udp6(mb_netstack_t *MB_NONNULL ns, const uint8_t src[MB_NONNULL static 16],
                    const uint8_t dst[MB_NONNULL static 16], const mb_udp_hdr_t *MB_NONNULL uh,
                    mb_span_t payload);
void mb_net_rx_tcp4(mb_netstack_t *MB_NONNULL ns, uint32_t src_be, uint32_t dst_be,
                    const mb_tcp_hdr_t *MB_NONNULL th, mb_span_t payload);
void mb_net_rx_tcp6(mb_netstack_t *MB_NONNULL ns, const uint8_t src[MB_NONNULL static 16],
                    const uint8_t dst[MB_NONNULL static 16], const mb_tcp_hdr_t *MB_NONNULL th,
                    mb_span_t payload);
void mb_net_rx_raw4(mb_netstack_t *MB_NONNULL ns, uint8_t proto, uint32_t src_be, uint32_t dst_be,
                    mb_span_t full_ipv4_pkt);
void mb_net_rx_raw6(mb_netstack_t *MB_NONNULL ns, uint8_t proto,
                    const uint8_t src[MB_NONNULL static 16],
                    const uint8_t dst[MB_NONNULL static 16], mb_span_t l4_pkt);
void mb_net_transport_timer_tick(mb_netstack_t *MB_NONNULL ns, uint64_t now_ms);
void mb_net_transport_on_iface_down(mb_netstack_t *MB_NONNULL ns, uint32_t ifindex);
void mb_net_transport_abort_netstack(mb_netstack_t *MB_NONNULL ns);

/* Global default TCP CC algorithm setting (sysctl net.inet.tcp.cc.algorithm). */
const char *MB_NONNULL mb_net_get_default_tcp_cc(mb_netstack_t *MB_NONNULL ns);
[[nodiscard]] mb_errno_t mb_net_set_default_tcp_cc(mb_netstack_t *MB_NONNULL ns,
                                                   const char *MB_NONNULL name);

/* ---------------- /dev/bpf Clonable Packet Capture & Injection ---------------- */

typedef struct mb_bpf_desc mb_bpf_desc_t;

[[nodiscard]] mb_errno_t mb_bpf_open(mb_netstack_t *MB_NONNULL ns,
                                     mb_bpf_desc_t *MB_NULLABLE *MB_NONNULL out);
void mb_bpf_retain(mb_bpf_desc_t *MB_NONNULL b);
void mb_bpf_release(mb_bpf_desc_t *MB_NONNULL b);
void mb_bpf_tap(mb_netstack_t *MB_NONNULL ns, uint32_t ifindex, const uint8_t *MB_NONNULL frame,
                size_t len, bool is_tx);
[[nodiscard]] mb_errno_t mb_bpf_read(mb_bpf_desc_t *MB_NONNULL b, void *MB_NONNULL dst, size_t len,
                                     bool nonblock, size_t *MB_NONNULL out_read,
                                     mb_sleepable_t *MB_NONNULL ctx) MB_REQUIRES(ctx);
[[nodiscard]] mb_errno_t mb_bpf_write(mb_bpf_desc_t *MB_NONNULL b, const void *MB_NONNULL frame,
                                      size_t len, size_t *MB_NONNULL out_written);
uint16_t mb_bpf_poll(mb_bpf_desc_t *MB_NONNULL b, uint16_t events);
[[nodiscard]] mb_errno_t mb_bpf_set_if(mb_bpf_desc_t *MB_NONNULL b, const char *MB_NONNULL ifname);
[[nodiscard]] mb_errno_t mb_bpf_get_if(mb_bpf_desc_t *MB_NONNULL b, char *MB_NONNULL out_name,
                                       size_t cap);
[[nodiscard]] mb_errno_t mb_bpf_set_filter(mb_bpf_desc_t *MB_NONNULL b,
                                           const mb_bpf_insn_t *MB_NULLABLE insns, size_t count,
                                           bool flush);
void mb_bpf_set_immediate(mb_bpf_desc_t *MB_NONNULL b, bool imm);
void mb_bpf_set_hdrcmplt(mb_bpf_desc_t *MB_NONNULL b, bool hc);
bool mb_bpf_get_hdrcmplt(mb_bpf_desc_t *MB_NONNULL b);
void mb_bpf_set_sees_sent(mb_bpf_desc_t *MB_NONNULL b, bool sees);
bool mb_bpf_get_sees_sent(mb_bpf_desc_t *MB_NONNULL b);
void mb_bpf_set_timeout_ms(mb_bpf_desc_t *MB_NONNULL b, uint64_t ms);
uint64_t mb_bpf_get_timeout_ms(mb_bpf_desc_t *MB_NONNULL b);
size_t mb_bpf_get_blen(mb_bpf_desc_t *MB_NONNULL b);
size_t mb_bpf_set_blen(mb_bpf_desc_t *MB_NONNULL b, size_t req);
void mb_bpf_flush(mb_bpf_desc_t *MB_NONNULL b);
void mb_bpf_get_stats(mb_bpf_desc_t *MB_NONNULL b, uint32_t *MB_NONNULL out_recv,
                      uint32_t *MB_NONNULL out_drop);
size_t mb_bpf_bytes_available(mb_bpf_desc_t *MB_NONNULL b);

/* ---------------- Track C3 Virtual Interfaces: Bridge, VLAN, LAGG, TUN/TAP ---------------- */

typedef struct {
    char name[16];
    uint32_t flags;
    uint32_t ifindex;
    uint8_t portno;
} mb_bridge_member_info_t;

typedef struct {
    char ifname[16];
    uint8_t mac[6];
    uint64_t expire_sec;
    bool is_static;
} mb_bridge_fdb_info_t;

[[nodiscard]] mb_errno_t mb_net_bridge_addm(mb_netstack_t *MB_NONNULL ns,
                                            const char *MB_NONNULL br_name,
                                            const char *MB_NONNULL mem_name);
[[nodiscard]] mb_errno_t mb_net_bridge_delm(mb_netstack_t *MB_NONNULL ns,
                                            const char *MB_NONNULL br_name,
                                            const char *MB_NONNULL mem_name);
[[nodiscard]] mb_errno_t mb_net_bridge_list_members(mb_netstack_t *MB_NONNULL ns,
                                                    const char *MB_NONNULL br_name,
                                                    mb_bridge_member_info_t *MB_NULLABLE out,
                                                    size_t max_out, size_t *MB_NONNULL out_count);
[[nodiscard]] mb_errno_t mb_net_bridge_list_fdb(mb_netstack_t *MB_NONNULL ns,
                                                const char *MB_NONNULL br_name,
                                                mb_bridge_fdb_info_t *MB_NULLABLE out,
                                                size_t max_out, size_t *MB_NONNULL out_count);
[[nodiscard]] mb_errno_t mb_net_bridge_flush(mb_netstack_t *MB_NONNULL ns,
                                             const char *MB_NONNULL br_name, bool flush_all);
[[nodiscard]] mb_errno_t mb_net_bridge_set_addr(mb_netstack_t *MB_NONNULL ns,
                                                const char *MB_NONNULL br_name,
                                                const char *MB_NONNULL mem_name,
                                                const uint8_t mac[MB_NONNULL static 6]);
[[nodiscard]] mb_errno_t mb_net_bridge_del_addr(mb_netstack_t *MB_NONNULL ns,
                                                const char *MB_NONNULL br_name,
                                                const uint8_t mac[MB_NONNULL static 6]);
[[nodiscard]] mb_errno_t mb_net_bridge_get_params(mb_netstack_t *MB_NONNULL ns,
                                                  const char *MB_NONNULL br_name,
                                                  uint32_t *MB_NONNULL out_max_entries,
                                                  uint32_t *MB_NONNULL out_timeout_sec,
                                                  uint32_t *MB_NONNULL out_flags,
                                                  uint16_t *MB_NONNULL out_defpvid);
[[nodiscard]] mb_errno_t mb_net_bridge_set_params(mb_netstack_t *MB_NONNULL ns,
                                                  const char *MB_NONNULL br_name,
                                                  uint32_t max_entries, bool set_max,
                                                  uint32_t timeout_sec, bool set_timeout,
                                                  uint32_t flags, bool set_flags, uint16_t defpvid,
                                                  bool set_defpvid);

[[nodiscard]] mb_errno_t mb_net_vlan_set(mb_netstack_t *MB_NONNULL ns,
                                         const char *MB_NONNULL vlan_name,
                                         const char *MB_NONNULL parent_name, uint16_t tag,
                                         uint16_t proto);
[[nodiscard]] mb_errno_t mb_net_vlan_get(mb_netstack_t *MB_NONNULL ns,
                                         const char *MB_NONNULL vlan_name,
                                         char *MB_NONNULL out_parent, size_t parent_cap,
                                         uint16_t *MB_NONNULL out_tag,
                                         uint16_t *MB_NONNULL out_proto);
[[nodiscard]] mb_errno_t mb_net_vlan_set_pcp(mb_netstack_t *MB_NONNULL ns,
                                             const char *MB_NONNULL vlan_name, uint8_t pcp);
[[nodiscard]] mb_errno_t mb_net_vlan_get_pcp(mb_netstack_t *MB_NONNULL ns,
                                             const char *MB_NONNULL vlan_name,
                                             uint8_t *MB_NONNULL out_pcp);

typedef struct {
    char portname[16];
    uint32_t prio;
    uint32_t flags;
} mb_lagg_port_info_t;

[[nodiscard]] mb_errno_t mb_net_lagg_set_proto(mb_netstack_t *MB_NONNULL ns,
                                               const char *MB_NONNULL lagg_name, uint32_t proto);
[[nodiscard]] mb_errno_t mb_net_lagg_add_port(mb_netstack_t *MB_NONNULL ns,
                                              const char *MB_NONNULL lagg_name,
                                              const char *MB_NONNULL port_name);
[[nodiscard]] mb_errno_t mb_net_lagg_del_port(mb_netstack_t *MB_NONNULL ns,
                                              const char *MB_NONNULL lagg_name,
                                              const char *MB_NONNULL port_name);
[[nodiscard]] mb_errno_t mb_net_lagg_get_all(mb_netstack_t *MB_NONNULL ns,
                                             const char *MB_NONNULL lagg_name,
                                             uint32_t *MB_NONNULL out_proto,
                                             mb_lagg_port_info_t *MB_NULLABLE out_ports,
                                             size_t max_ports, size_t *MB_NONNULL out_count);
[[nodiscard]] mb_errno_t mb_net_lagg_get_port(mb_netstack_t *MB_NONNULL ns,
                                              const char *MB_NONNULL port_name,
                                              char *MB_NONNULL out_lagg_name, size_t cap,
                                              mb_lagg_port_info_t *MB_NONNULL out_info);
[[nodiscard]] mb_errno_t mb_net_lagg_set_hash(mb_netstack_t *MB_NONNULL ns,
                                              const char *MB_NONNULL lagg_name,
                                              uint32_t hash_flags);
[[nodiscard]] mb_errno_t mb_net_lagg_get_flags(mb_netstack_t *MB_NONNULL ns,
                                               const char *MB_NONNULL lagg_name,
                                               uint32_t *MB_NONNULL out_flags);
[[nodiscard]] mb_errno_t mb_net_lagg_set_opts(mb_netstack_t *MB_NONNULL ns,
                                              const char *MB_NONNULL lagg_name, int opts);
[[nodiscard]] mb_errno_t mb_net_lagg_get_opts(mb_netstack_t *MB_NONNULL ns,
                                              const char *MB_NONNULL lagg_name,
                                              int *MB_NONNULL out_opts,
                                              uint32_t *MB_NONNULL out_count,
                                              uint32_t *MB_NONNULL out_active);

/* Clonable /dev/tun & /dev/tap endpoints */
typedef struct mb_tuntap_dev mb_tuntap_dev_t;

[[nodiscard]] mb_errno_t mb_tuntap_open(mb_netstack_t *MB_NONNULL ns, bool is_tap, int unit,
                                        mb_tuntap_dev_t *MB_NULLABLE *MB_NONNULL out);
void mb_tuntap_retain(mb_tuntap_dev_t *MB_NONNULL dev);
void mb_tuntap_release(mb_tuntap_dev_t *MB_NONNULL dev);
void mb_tuntap_close_fd(mb_tuntap_dev_t *MB_NONNULL dev);
void mb_tuntap_enqueue_rx(mb_tuntap_dev_t *MB_NONNULL dev, const uint8_t *MB_NONNULL data,
                          size_t len, bool is_v6);
[[nodiscard]] mb_errno_t mb_tuntap_read(mb_tuntap_dev_t *MB_NONNULL dev, void *MB_NONNULL dst,
                                        size_t len, bool nonblock, size_t *MB_NONNULL out_read,
                                        mb_sleepable_t *MB_NONNULL ctx) MB_REQUIRES(ctx);
[[nodiscard]] mb_errno_t mb_tuntap_write(mb_tuntap_dev_t *MB_NONNULL dev,
                                         const void *MB_NONNULL src, size_t len,
                                         size_t *MB_NONNULL out_written);
uint16_t mb_tuntap_poll(mb_tuntap_dev_t *MB_NONNULL dev, uint16_t events);
size_t mb_tuntap_bytes_available(mb_tuntap_dev_t *MB_NONNULL dev);
void mb_tuntap_get_ifname(mb_tuntap_dev_t *MB_NONNULL dev, char *MB_NONNULL out, size_t cap);
void mb_tuntap_set_ifhead(mb_tuntap_dev_t *MB_NONNULL dev, bool enable);
bool mb_tuntap_get_ifhead(mb_tuntap_dev_t *MB_NONNULL dev);
void mb_tuntap_set_debug(mb_tuntap_dev_t *MB_NONNULL dev, int dbg);
int mb_tuntap_get_debug(mb_tuntap_dev_t *MB_NONNULL dev);
void mb_tuntap_get_info(mb_tuntap_dev_t *MB_NONNULL dev, uint32_t *MB_NONNULL out_mtu,
                        uint8_t *MB_NONNULL out_type);

/* Internal netstack hooks used by tuntap.c */
[[nodiscard]] mb_errno_t mb_netstack_bind_tuntap(mb_netstack_t *MB_NONNULL ns, bool is_tap,
                                                 int unit, mb_tuntap_dev_t *MB_NONNULL *MB_NONNULL inout_dev);
void mb_net_rx_from_tuntap(mb_netstack_t *MB_NONNULL ns, uint32_t ifindex, bool is_tap,
                           const uint8_t *MB_NONNULL data, size_t len, bool is_v6);

#endif /* MB_SERVICES_NETSTACK_H */
