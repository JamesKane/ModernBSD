/* SPDX-License-Identifier: BSD-2-Clause */
/* Copyright (c) 2026, James R Kane */
/*
 * Layer 2 Pure Packet Filter (pf) & Virtual L2/L3 Network Interface Engine
 * (docs/lld/pf.md). Zero raw-boundary lines, zero heap allocations.
 */

#ifndef MB_LIB_PF_H
#define MB_LIB_PF_H

#include <mb/types.h>

/* ---------------- pf Core Constants (matching netpfil/pf/pf.h) ---------------- */

constexpr uint8_t MB_PF_AF_UNSPEC = 0U;
constexpr uint8_t MB_PF_AF_INET = 2U;
constexpr uint8_t MB_PF_AF_INET6 = 28U;

constexpr uint8_t MB_PF_INOUT = 0U;
constexpr uint8_t MB_PF_IN = 1U;
constexpr uint8_t MB_PF_OUT = 2U;

constexpr uint8_t MB_PF_PASS = 0U;
constexpr uint8_t MB_PF_DROP = 1U;
constexpr uint8_t MB_PF_SCRUB = 2U;
constexpr uint8_t MB_PF_NOSCRUB = 3U;
constexpr uint8_t MB_PF_NAT = 4U;
constexpr uint8_t MB_PF_NONAT = 5U;
constexpr uint8_t MB_PF_BINAT = 6U;
constexpr uint8_t MB_PF_NOBINAT = 7U;
constexpr uint8_t MB_PF_RDR = 8U;
constexpr uint8_t MB_PF_NORDR = 9U;
constexpr uint8_t MB_PF_MATCH = 12U;

constexpr uint8_t MB_PF_OP_NONE = 0U;
constexpr uint8_t MB_PF_OP_IRG = 1U;
constexpr uint8_t MB_PF_OP_EQ = 2U;
constexpr uint8_t MB_PF_OP_NE = 3U;
constexpr uint8_t MB_PF_OP_LT = 4U;
constexpr uint8_t MB_PF_OP_LE = 5U;
constexpr uint8_t MB_PF_OP_GT = 6U;
constexpr uint8_t MB_PF_OP_GE = 7U;
constexpr uint8_t MB_PF_OP_XRG = 8U;
constexpr uint8_t MB_PF_OP_RRG = 9U;

constexpr uint8_t MB_PF_ADDR_ADDRMASK = 0U;
constexpr uint8_t MB_PF_ADDR_NOROUTE = 1U;
constexpr uint8_t MB_PF_ADDR_DYNIFTL = 2U;
constexpr uint8_t MB_PF_ADDR_TABLE = 3U;
constexpr uint8_t MB_PF_ADDR_URPFFAILED = 5U;
constexpr uint8_t MB_PF_ADDR_RANGE = 6U;

constexpr uint8_t MB_PF_KEEP_NONE = 0U;
constexpr uint8_t MB_PF_STATE_NORMAL = 1U;
constexpr uint8_t MB_PF_STATE_MODULATE = 2U;
constexpr uint8_t MB_PF_STATE_SYNPROXY = 3U;

/* TCP state levels for stateful inspection */
constexpr uint8_t MB_PF_TCPS_CLOSED = 0U;
constexpr uint8_t MB_PF_TCPS_SYN_SENT = 2U;
constexpr uint8_t MB_PF_TCPS_ESTABLISHED = 4U;
constexpr uint8_t MB_PF_TCPS_FIN_WAIT_2 = 9U;
constexpr uint8_t MB_PF_TCPS_CLOSING = 7U;
constexpr uint8_t MB_PF_TCPS_TIME_WAIT = 10U;

/* ---------------- pf Packet Descriptor & Rule Matching ---------------- */

typedef struct {
    uint8_t af;          /* MB_PF_AF_INET or MB_PF_AF_INET6 */
    uint8_t proto;       /* IPPROTO_TCP=6, UDP=17, ICMP=1, ICMPV6=58, ... */
    uint8_t tcp_flags;   /* TH_FIN..TH_CWR */
    uint8_t icmp_type;
    uint8_t icmp_code;
    uint16_t sport;      /* host byte order (or ICMP echo id) */
    uint16_t dport;      /* host byte order (or ICMP echo id) */
    uint16_t l4_off;     /* offset of L4 header inside packet */
    uint16_t pkt_len;    /* total IP packet length */
    uint8_t src[16];     /* IPv4 in bytes [0..3], IPv6 in [0..15] */
    uint8_t dst[16];     /* IPv4 in bytes [0..3], IPv6 in [0..15] */
} mb_pf_pdesc_t;

typedef struct {
    uint8_t addr_type;   /* MB_PF_ADDR_ADDRMASK, MB_PF_ADDR_TABLE, MB_PF_ADDR_DYNIFTL */
    uint8_t neg;         /* 0 or 1 */
    uint8_t port_op;     /* MB_PF_OP_* */
    uint8_t addr[16];    /* network byte order */
    uint8_t mask[16];    /* network byte order */
    uint16_t port[2];    /* host byte order */
    char tblname[64];    /* for MB_PF_ADDR_TABLE */
    char ifname[16];     /* for MB_PF_ADDR_DYNIFTL */
} mb_pf_addr_spec_t;

typedef struct {
    uint32_t nr;
    uint8_t action;      /* MB_PF_PASS, MB_PF_DROP, MB_PF_NAT, MB_PF_RDR, ... */
    uint8_t direction;   /* MB_PF_INOUT, MB_PF_IN, MB_PF_OUT */
    uint8_t quick;
    uint8_t ifnot;
    uint8_t keep_state;
    uint8_t af;          /* 0=any, 2=INET, 28=INET6 */
    uint8_t proto;       /* 0=any, else IPPROTO_* */
    uint8_t flags;       /* TCP flags to match */
    uint8_t flagset;     /* TCP flag mask */
    uint8_t icmp_type;   /* 1-based in FreeBSD pf (0=any, val-1 = actual type) */
    uint8_t icmp_code;   /* 1-based in FreeBSD pf (0=any, val-1 = actual code) */
    uint8_t log;
    uint32_t rule_flag;
    char ifname[16];
    char label[64];
    mb_pf_addr_spec_t src;
    mb_pf_addr_spec_t dst;
    /* Translation target (for NAT / RDR / BINAT) */
    uint8_t xlat_af;
    uint8_t xlat_addr[16];
    uint8_t xlat_mask[16];
    uint16_t xlat_port[2]; /* host byte order */
    char xlat_ifname[16];
} mb_pf_rule_core_t;

typedef struct {
    uint8_t af;          /* MB_PF_AF_INET or MB_PF_AF_INET6 */
    uint8_t prefix_len;  /* 0..32 (v4) or 0..128 (v6) */
    uint8_t neg;         /* 0 or 1 (!cidr) */
    uint8_t addr[16];    /* network byte order */
} mb_pf_table_entry_t;

typedef bool (*mb_pf_table_lookup_fn_t)(void *MB_NULLABLE ctx, const char *MB_NONNULL tblname,
                                        uint8_t af, const uint8_t addr[MB_NONNULL static 16]);
typedef bool (*mb_pf_dynif_lookup_fn_t)(void *MB_NULLABLE ctx, const char *MB_NONNULL ifname,
                                        uint8_t af, const uint8_t addr[MB_NONNULL static 16]);

[[nodiscard]] bool mb_pf_parse_pkt(const uint8_t *MB_NONNULL pkt, size_t len,
                                   mb_pf_pdesc_t *MB_NONNULL out);

[[nodiscard]] bool mb_pf_addr_match(uint8_t af, const uint8_t rule_addr[MB_NONNULL static 16],
                                    const uint8_t rule_mask[MB_NONNULL static 16],
                                    const uint8_t pkt_addr[MB_NONNULL static 16], bool neg);

[[nodiscard]] bool mb_pf_port_match(uint8_t op, uint16_t p0, uint16_t p1, uint16_t pkt_port);

[[nodiscard]] bool mb_pf_table_match(const mb_pf_table_entry_t *MB_NULLABLE entries, size_t count,
                                     uint8_t af, const uint8_t pkt_addr[MB_NONNULL static 16]);

[[nodiscard]] bool mb_pf_rule_match(const mb_pf_rule_core_t *MB_NONNULL rule,
                                    const mb_pf_pdesc_t *MB_NONNULL pd, uint8_t dir,
                                    const char *MB_NONNULL ifname,
                                    mb_pf_table_lookup_fn_t MB_NULLABLE tbl_fn,
                                    mb_pf_dynif_lookup_fn_t MB_NULLABLE dyn_fn,
                                    void *MB_NULLABLE ctx);

[[nodiscard]] uint8_t mb_pf_eval_rules(const mb_pf_rule_core_t *MB_NULLABLE rules, size_t count,
                                       const mb_pf_pdesc_t *MB_NONNULL pd, uint8_t dir,
                                       const char *MB_NONNULL ifname,
                                       mb_pf_table_lookup_fn_t MB_NULLABLE tbl_fn,
                                       mb_pf_dynif_lookup_fn_t MB_NULLABLE dyn_fn,
                                       void *MB_NULLABLE ctx,
                                       int32_t *MB_NULLABLE out_matched_idx);

/* ---------------- pf State Key, TCP FSM & RFC 1624 NAT/RDR Rewrite ---------------- */

typedef struct {
    uint8_t af;
    uint8_t proto;
    uint16_t port[2];    /* host byte order */
    uint8_t addr[2][16]; /* network byte order */
} mb_pf_state_key_t;

void mb_pf_make_state_key(const mb_pf_pdesc_t *MB_NONNULL pd, bool reverse,
                          mb_pf_state_key_t *MB_NONNULL out);
[[nodiscard]] uint32_t mb_pf_state_key_hash(const mb_pf_state_key_t *MB_NONNULL k);
[[nodiscard]] bool mb_pf_state_key_equal(const mb_pf_state_key_t *MB_NONNULL a,
                                         const mb_pf_state_key_t *MB_NONNULL b);
void mb_pf_tcp_state_advance(uint8_t *MB_NONNULL src_state, uint8_t *MB_NONNULL dst_state,
                             uint8_t tcp_flags, bool from_orig);

/* In-place IPv4 NAT/RDR rewrite with RFC 1624 incremental IP + TCP/UDP checksum update. */
[[nodiscard]] bool mb_pf_rewrite_ipv4(uint8_t *MB_NONNULL pkt, size_t len, bool rewrite_src,
                                      uint32_t new_ip_be, bool rewrite_port,
                                      uint16_t new_port_host);

/* ---------------- Bridge L2 FDB Engine (Zero-Heap) ---------------- */

constexpr size_t MB_BRIDGE_FDB_CAP = 128U;

typedef struct {
    bool valid;
    bool is_static;
    uint8_t mac[6];
    uint32_t port_ifindex;
    uint64_t expire_sec;
} mb_bridge_fdb_entry_t;

typedef struct {
    uint32_t max_entries;
    uint32_t timeout_sec;
    mb_bridge_fdb_entry_t entries[MB_BRIDGE_FDB_CAP];
} mb_bridge_fdb_t;

void mb_bridge_fdb_init(mb_bridge_fdb_t *MB_NONNULL fdb, uint32_t max_entries,
                        uint32_t timeout_sec);
void mb_bridge_fdb_learn(mb_bridge_fdb_t *MB_NONNULL fdb, const uint8_t mac[MB_NONNULL static 6],
                         uint32_t port_ifindex, uint64_t now_sec, bool is_static);
[[nodiscard]] bool mb_bridge_fdb_lookup(const mb_bridge_fdb_t *MB_NONNULL fdb,
                                        const uint8_t mac[MB_NONNULL static 6], uint64_t now_sec,
                                        uint32_t *MB_NONNULL out_port_ifindex);
void mb_bridge_fdb_flush(mb_bridge_fdb_t *MB_NONNULL fdb, bool flush_static,
                         uint32_t only_ifindex);
void mb_bridge_fdb_age(mb_bridge_fdb_t *MB_NONNULL fdb, uint64_t now_sec);
[[nodiscard]] bool mb_bridge_fdb_delete(mb_bridge_fdb_t *MB_NONNULL fdb,
                                        const uint8_t mac[MB_NONNULL static 6]);

/* ---------------- 802.1Q / QinQ VLAN Tagging Engine ---------------- */

constexpr uint16_t MB_VLAN_TPID_8021Q = 0x8100U;
constexpr uint16_t MB_VLAN_TPID_QINQ = 0x88A8U;

[[nodiscard]] bool mb_vlan_peek(const uint8_t *MB_NONNULL frame, size_t len,
                                uint16_t *MB_NONNULL out_tpid, uint16_t *MB_NONNULL out_vid,
                                uint8_t *MB_NONNULL out_pcp);
[[nodiscard]] bool mb_vlan_encap(const uint8_t *MB_NONNULL in_frame, size_t in_len, uint16_t tpid,
                                 uint16_t vid, uint8_t pcp, uint8_t *MB_NONNULL out_frame,
                                 size_t out_cap, size_t *MB_NONNULL out_len);
[[nodiscard]] bool mb_vlan_decap(const uint8_t *MB_NONNULL in_frame, size_t in_len,
                                 uint16_t *MB_NONNULL out_tpid, uint16_t *MB_NONNULL out_vid,
                                 uint8_t *MB_NONNULL out_pcp, uint8_t *MB_NONNULL out_frame,
                                 size_t out_cap, size_t *MB_NONNULL out_len);

/* ---------------- lagg Link Aggregation Selector ---------------- */

constexpr uint32_t MB_LAGG_PROTO_NONE = 0U;
constexpr uint32_t MB_LAGG_PROTO_ROUNDROBIN = 1U;
constexpr uint32_t MB_LAGG_PROTO_FAILOVER = 2U;
constexpr uint32_t MB_LAGG_PROTO_LOADBALANCE = 3U;
constexpr uint32_t MB_LAGG_PROTO_LACP = 4U;
constexpr uint32_t MB_LAGG_PROTO_BROADCAST = 5U;

constexpr uint32_t MB_LAGG_HASH_L2 = 1U << 0;
constexpr uint32_t MB_LAGG_HASH_L3 = 1U << 1;
constexpr uint32_t MB_LAGG_HASH_L4 = 1U << 2;

[[nodiscard]] uint32_t mb_lagg_hash_frame(const uint8_t *MB_NONNULL frame, size_t len,
                                          uint32_t hash_flags);
[[nodiscard]] bool mb_lagg_select_port(uint32_t proto, const uint32_t *MB_NULLABLE active_ports,
                                       size_t n_active, const uint8_t *MB_NONNULL frame, size_t len,
                                       uint32_t hash_flags, uint32_t *MB_NONNULL rr_counter,
                                       uint32_t *MB_NONNULL out_port);

#endif /* MB_LIB_PF_H */
