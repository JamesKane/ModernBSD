/* SPDX-License-Identifier: BSD-2-Clause */
/* Copyright (c) 2026, James R Kane */
/*
 * Layer 2 Pure Packet Filter (pf) & Virtual L2/L3 Network Interface Engine
 * (docs/lld/pf.md). Zero raw-boundary lines, zero heap allocations.
 */

#include <lib/pf.h>

#include <mb/mem.h>

static inline uint16_t pf_rd16_be(const uint8_t *MB_NONNULL p) {
    return (uint16_t)(((uint16_t)p[0] << 8) | (uint16_t)p[1]);
}

static inline void pf_wr16_be(uint8_t *MB_NONNULL p, uint16_t v) {
    p[0] = (uint8_t)(v >> 8);
    p[1] = (uint8_t)(v & 0xFFU);
}

/* ---------------- pf Packet Parser ---------------- */

bool mb_pf_parse_pkt(const uint8_t *MB_NONNULL pkt, size_t len, mb_pf_pdesc_t *MB_NONNULL out) {
    memset(out, 0, sizeof(*out));
    if (len < 20U) {
        return false;
    }
    uint8_t ver = (uint8_t)(pkt[0] >> 4);
    if (ver == 4U) {
        size_t ihl = (size_t)(pkt[0] & 0x0FU) * 4U;
        if (ihl < 20U || ihl > len) {
            return false;
        }
        uint16_t tot = pf_rd16_be(pkt + 2U);
        if (tot < ihl || (size_t)tot > len) {
            return false;
        }
        out->af = MB_PF_AF_INET;
        out->proto = pkt[9];
        out->l4_off = (uint16_t)ihl;
        out->pkt_len = tot;
        memcpy(out->src, pkt + 12U, 4U);
        memcpy(out->dst, pkt + 16U, 4U);
    } else if (ver == 6U) {
        if (len < 40U) {
            return false;
        }
        uint16_t plen = pf_rd16_be(pkt + 4U);
        size_t tot = 40U + (size_t)plen;
        if (tot > len || tot > 65535U) {
            return false;
        }
        out->af = MB_PF_AF_INET6;
        out->proto = pkt[6];
        out->l4_off = 40U;
        out->pkt_len = (uint16_t)tot;
        memcpy(out->src, pkt + 8U, 16U);
        memcpy(out->dst, pkt + 24U, 16U);
    } else {
        return false;
    }

    size_t l4_off = out->l4_off;
    size_t l4_len = (size_t)out->pkt_len - l4_off;
    const uint8_t *l4 = pkt + l4_off;
    if (out->proto == 6U /* TCP */) {
        if (l4_len >= 14U) {
            out->sport = pf_rd16_be(l4 + 0U);
            out->dport = pf_rd16_be(l4 + 2U);
            out->tcp_flags = l4[13];
        }
    } else if (out->proto == 17U /* UDP */) {
        if (l4_len >= 8U) {
            out->sport = pf_rd16_be(l4 + 0U);
            out->dport = pf_rd16_be(l4 + 2U);
        }
    } else if (out->proto == 1U /* ICMP */ || out->proto == 58U /* ICMPv6 */) {
        if (l4_len >= 2U) {
            out->icmp_type = l4[0];
            out->icmp_code = l4[1];
        }
        if (l4_len >= 6U &&
            ((out->proto == 1U && (out->icmp_type == 8U || out->icmp_type == 0U)) ||
             (out->proto == 58U && (out->icmp_type == 128U || out->icmp_type == 129U)))) {
            uint16_t id = pf_rd16_be(l4 + 4U);
            out->sport = id;
            out->dport = id;
        }
    }
    return true;
}

/* ---------------- pf Address / Port / Table / Rule Matching ---------------- */

bool mb_pf_addr_match(uint8_t af, const uint8_t rule_addr[MB_NONNULL static 16],
                      const uint8_t rule_mask[MB_NONNULL static 16],
                      const uint8_t pkt_addr[MB_NONNULL static 16], bool neg) {
    size_t nbytes = (af == MB_PF_AF_INET6) ? 16U : 4U;
    bool eq = true;
    for (size_t i = 0U; i < nbytes; i++) {
        if ((pkt_addr[i] & rule_mask[i]) != (rule_addr[i] & rule_mask[i])) {
            eq = false;
            break;
        }
    }
    return neg ? !eq : eq;
}

bool mb_pf_port_match(uint8_t op, uint16_t p0, uint16_t p1, uint16_t pkt_port) {
    switch (op) {
    case MB_PF_OP_NONE:
        return true;
    case MB_PF_OP_EQ:
        return pkt_port == p0;
    case MB_PF_OP_NE:
        return pkt_port != p0;
    case MB_PF_OP_LT:
        return pkt_port < p0;
    case MB_PF_OP_LE:
        return pkt_port <= p0;
    case MB_PF_OP_GT:
        return pkt_port > p0;
    case MB_PF_OP_GE:
        return pkt_port >= p0;
    case MB_PF_OP_IRG:
        return pkt_port > p0 && pkt_port < p1;
    case MB_PF_OP_XRG:
        return pkt_port < p0 || pkt_port > p1;
    case MB_PF_OP_RRG:
        return pkt_port >= p0 && pkt_port <= p1;
    default:
        return false;
    }
}

static bool pf_prefix_match(uint8_t af, const uint8_t net_addr[MB_NONNULL static 16],
                            uint8_t prefix_len, const uint8_t pkt_addr[MB_NONNULL static 16]) {
    uint8_t max_bits = (af == MB_PF_AF_INET6) ? 128U : 32U;
    if (prefix_len > max_bits) {
        prefix_len = max_bits;
    }
    size_t full_bytes = (size_t)(prefix_len / 8U);
    uint8_t rem_bits = (uint8_t)(prefix_len % 8U);
    for (size_t i = 0U; i < full_bytes; i++) {
        if (net_addr[i] != pkt_addr[i]) {
            return false;
        }
    }
    if (rem_bits != 0U) {
        uint8_t mask = (uint8_t)(0xFFU << (8U - rem_bits));
        if ((net_addr[full_bytes] & mask) != (pkt_addr[full_bytes] & mask)) {
            return false;
        }
    }
    return true;
}

bool mb_pf_table_match(const mb_pf_table_entry_t *MB_NULLABLE entries, size_t count, uint8_t af,
                       const uint8_t pkt_addr[MB_NONNULL static 16]) {
    if (entries == nullptr || count == 0U) {
        return false;
    }
    int best_plen = -1;
    bool best_neg = true;
    for (size_t i = 0U; i < count; i++) {
        const mb_pf_table_entry_t *e = &entries[i];
        if (e->af != af) {
            continue;
        }
        uint8_t max_bits = (af == MB_PF_AF_INET6) ? 128U : 32U;
        uint8_t plen = (e->prefix_len > max_bits) ? max_bits : e->prefix_len;
        if (!pf_prefix_match(af, e->addr, plen, pkt_addr)) {
            continue;
        }
        if ((int)plen > best_plen || ((int)plen == best_plen && e->neg != 0U)) {
            best_plen = (int)plen;
            best_neg = (e->neg != 0U);
        }
    }
    return (best_plen >= 0) && !best_neg;
}

static bool pf_match_addr_spec(const mb_pf_addr_spec_t *MB_NONNULL spec, uint8_t af,
                               const uint8_t pkt_addr[MB_NONNULL static 16], uint16_t pkt_port,
                               bool check_port, mb_pf_table_lookup_fn_t MB_NULLABLE tbl_fn,
                               mb_pf_dynif_lookup_fn_t MB_NULLABLE dyn_fn, void *MB_NULLABLE ctx) {
    bool amatch = false;
    if (spec->addr_type == MB_PF_ADDR_TABLE) {
        bool in_tbl = (tbl_fn != nullptr && spec->tblname[0] != '\0')
                          ? tbl_fn(ctx, spec->tblname, af, pkt_addr)
                          : false;
        amatch = (spec->neg != 0U) ? !in_tbl : in_tbl;
    } else if (spec->addr_type == MB_PF_ADDR_DYNIFTL) {
        bool in_if = (dyn_fn != nullptr && spec->ifname[0] != '\0')
                         ? dyn_fn(ctx, spec->ifname, af, pkt_addr)
                         : false;
        amatch = (spec->neg != 0U) ? !in_if : in_if;
    } else {
        amatch = mb_pf_addr_match(af, spec->addr, spec->mask, pkt_addr, spec->neg != 0U);
    }
    if (!amatch) {
        return false;
    }
    if (check_port && spec->port_op != MB_PF_OP_NONE) {
        if (!mb_pf_port_match(spec->port_op, spec->port[0], spec->port[1], pkt_port)) {
            return false;
        }
    }
    return true;
}

bool mb_pf_rule_match(const mb_pf_rule_core_t *MB_NONNULL rule,
                      const mb_pf_pdesc_t *MB_NONNULL pd, uint8_t dir,
                      const char *MB_NONNULL ifname, mb_pf_table_lookup_fn_t MB_NULLABLE tbl_fn,
                      mb_pf_dynif_lookup_fn_t MB_NULLABLE dyn_fn, void *MB_NULLABLE ctx) {
    if (rule->direction != MB_PF_INOUT && rule->direction != dir) {
        return false;
    }
    if (rule->ifname[0] != '\0') {
        bool same_if = (strcmp(rule->ifname, ifname) == 0);
        if (rule->ifnot != 0U) {
            if (same_if) {
                return false;
            }
        } else if (!same_if) {
            return false;
        }
    }
    if (rule->af != 0U && rule->af != pd->af) {
        return false;
    }
    if (rule->proto != 0U && rule->proto != pd->proto) {
        return false;
    }
    bool has_ports = (pd->proto == 6U || pd->proto == 17U);
    if (!pf_match_addr_spec(&rule->src, pd->af, pd->src, pd->sport, has_ports, tbl_fn, dyn_fn,
                            ctx)) {
        return false;
    }
    if (!pf_match_addr_spec(&rule->dst, pd->af, pd->dst, pd->dport, has_ports, tbl_fn, dyn_fn,
                            ctx)) {
        return false;
    }
    if (pd->proto == 6U && rule->flagset != 0U) {
        if ((pd->tcp_flags & rule->flagset) != (rule->flags & rule->flagset)) {
            return false;
        }
    }
    if (pd->proto == 1U || pd->proto == 58U) {
        if (rule->icmp_type != 0U && pd->icmp_type != (uint8_t)(rule->icmp_type - 1U)) {
            return false;
        }
        if (rule->icmp_code != 0U && pd->icmp_code != (uint8_t)(rule->icmp_code - 1U)) {
            return false;
        }
    }
    return true;
}

uint8_t mb_pf_eval_rules(const mb_pf_rule_core_t *MB_NULLABLE rules, size_t count,
                         const mb_pf_pdesc_t *MB_NONNULL pd, uint8_t dir,
                         const char *MB_NONNULL ifname, mb_pf_table_lookup_fn_t MB_NULLABLE tbl_fn,
                         mb_pf_dynif_lookup_fn_t MB_NULLABLE dyn_fn, void *MB_NULLABLE ctx,
                         int32_t *MB_NULLABLE out_matched_idx) {
    uint8_t action = MB_PF_PASS;
    int32_t matched = -1;
    if (rules != nullptr) {
        for (size_t i = 0U; i < count; i++) {
            const mb_pf_rule_core_t *r = &rules[i];
            if (r->action != MB_PF_PASS && r->action != MB_PF_DROP && r->action != MB_PF_MATCH) {
                continue;
            }
            if (!mb_pf_rule_match(r, pd, dir, ifname, tbl_fn, dyn_fn, ctx)) {
                continue;
            }
            if (r->action != MB_PF_MATCH) {
                action = r->action;
                matched = (int32_t)i;
                if (r->quick != 0U) {
                    break;
                }
            }
        }
    }
    if (out_matched_idx != nullptr) {
        *out_matched_idx = matched;
    }
    return action;
}

/* ---------------- pf State Key, TCP FSM & RFC 1624 NAT/RDR Rewrite ---------------- */

void mb_pf_make_state_key(const mb_pf_pdesc_t *MB_NONNULL pd, bool reverse,
                          mb_pf_state_key_t *MB_NONNULL out) {
    memset(out, 0, sizeof(*out));
    out->af = pd->af;
    out->proto = pd->proto;
    size_t nbytes = (pd->af == MB_PF_AF_INET6) ? 16U : 4U;
    if (!reverse) {
        memcpy(out->addr[0], pd->src, nbytes);
        memcpy(out->addr[1], pd->dst, nbytes);
        out->port[0] = pd->sport;
        out->port[1] = pd->dport;
    } else {
        memcpy(out->addr[0], pd->dst, nbytes);
        memcpy(out->addr[1], pd->src, nbytes);
        out->port[0] = pd->dport;
        out->port[1] = pd->sport;
    }
}

uint32_t mb_pf_state_key_hash(const mb_pf_state_key_t *MB_NONNULL k) {
    uint32_t h = 2166136261U;
    const uint8_t *p = (const uint8_t *)k;
    for (size_t i = 0U; i < sizeof(*k); i++) {
        h ^= (uint32_t)p[i];
        h *= 16777619U;
    }
    return h;
}

bool mb_pf_state_key_equal(const mb_pf_state_key_t *MB_NONNULL a,
                           const mb_pf_state_key_t *MB_NONNULL b) {
    if (a->af != b->af || a->proto != b->proto || a->port[0] != b->port[0] ||
        a->port[1] != b->port[1]) {
        return false;
    }
    size_t nbytes = (a->af == MB_PF_AF_INET6) ? 16U : 4U;
    return (memcmp(a->addr[0], b->addr[0], nbytes) == 0) &&
           (memcmp(a->addr[1], b->addr[1], nbytes) == 0);
}

void mb_pf_tcp_state_advance(uint8_t *MB_NONNULL src_state, uint8_t *MB_NONNULL dst_state,
                             uint8_t tcp_flags, bool from_orig) {
    uint8_t *cur = from_orig ? src_state : dst_state;
    uint8_t *peer = from_orig ? dst_state : src_state;
    constexpr uint8_t F_FIN = 0x01U;
    constexpr uint8_t F_SYN = 0x02U;
    constexpr uint8_t F_RST = 0x04U;
    constexpr uint8_t F_ACK = 0x10U;

    if ((tcp_flags & F_RST) != 0U) {
        *cur = MB_PF_TCPS_TIME_WAIT;
        *peer = MB_PF_TCPS_TIME_WAIT;
        return;
    }
    if ((tcp_flags & F_SYN) != 0U) {
        if (*cur < MB_PF_TCPS_SYN_SENT) {
            *cur = MB_PF_TCPS_SYN_SENT;
        }
        if ((tcp_flags & F_ACK) != 0U && *peer >= MB_PF_TCPS_SYN_SENT) {
            *cur = MB_PF_TCPS_ESTABLISHED;
        }
    } else if ((tcp_flags & F_ACK) != 0U) {
        if (*cur == MB_PF_TCPS_SYN_SENT && *peer >= MB_PF_TCPS_SYN_SENT) {
            *cur = MB_PF_TCPS_ESTABLISHED;
            *peer = MB_PF_TCPS_ESTABLISHED;
        }
    }
    if ((tcp_flags & F_FIN) != 0U) {
        if (*cur < MB_PF_TCPS_CLOSING) {
            *cur = MB_PF_TCPS_CLOSING;
        }
        if (*peer >= MB_PF_TCPS_CLOSING) {
            *cur = MB_PF_TCPS_FIN_WAIT_2;
            *peer = MB_PF_TCPS_FIN_WAIT_2;
        }
    }
}

/* RFC 1624 incremental 16-bit ones'-complement checksum adjustment. */
static uint16_t pf_csum_adjust16(uint16_t old_csum, uint16_t old_val, uint16_t new_val) {
    uint32_t sum = ((uint32_t)(~((uint32_t)old_csum)) & 0xFFFFU);
    sum += ((uint32_t)(~((uint32_t)old_val)) & 0xFFFFU);
    sum += (uint32_t)new_val;
    while ((sum >> 16) != 0U) {
        sum = (sum & 0xFFFFU) + (sum >> 16);
    }
    return (uint16_t)(~sum & 0xFFFFU);
}

static uint16_t pf_csum_adjust32(uint16_t old_csum, const uint8_t old_ip[MB_NONNULL static 4],
                                 const uint8_t new_ip[MB_NONNULL static 4]) {
    uint16_t c = pf_csum_adjust16(old_csum, pf_rd16_be(old_ip), pf_rd16_be(new_ip));
    return pf_csum_adjust16(c, pf_rd16_be(old_ip + 2U), pf_rd16_be(new_ip + 2U));
}

bool mb_pf_rewrite_ipv4(uint8_t *MB_NONNULL pkt, size_t len, bool rewrite_src, uint32_t new_ip_be,
                        bool rewrite_port, uint16_t new_port_host) {
    if (len < 20U || (pkt[0] >> 4) != 4U) {
        return false;
    }
    size_t ihl = (size_t)(pkt[0] & 0x0FU) * 4U;
    if (ihl < 20U || ihl > len) {
        return false;
    }
    uint8_t proto = pkt[9];
    size_t ip_off = rewrite_src ? 12U : 16U;
    uint8_t old_ip[4];
    uint8_t new_ip[4];
    memcpy(old_ip, pkt + ip_off, 4U);
    memcpy(new_ip, &new_ip_be, 4U);

    if (memcmp(old_ip, new_ip, 4U) != 0) {
        uint16_t ip_csum = pf_rd16_be(pkt + 10U);
        ip_csum = pf_csum_adjust32(ip_csum, old_ip, new_ip);
        pf_wr16_be(pkt + 10U, ip_csum);
        memcpy(pkt + ip_off, new_ip, 4U);
    }

    size_t l4_len = len - ihl;
    uint8_t *l4 = pkt + ihl;
    if (proto == 6U /* TCP */ && l4_len >= 20U) {
        uint16_t tcp_csum = pf_rd16_be(l4 + 16U);
        if (memcmp(old_ip, new_ip, 4U) != 0) {
            tcp_csum = pf_csum_adjust32(tcp_csum, old_ip, new_ip);
        }
        if (rewrite_port) {
            size_t poff = rewrite_src ? 0U : 2U;
            uint16_t old_p = pf_rd16_be(l4 + poff);
            if (old_p != new_port_host) {
                tcp_csum = pf_csum_adjust16(tcp_csum, old_p, new_port_host);
                pf_wr16_be(l4 + poff, new_port_host);
            }
        }
        pf_wr16_be(l4 + 16U, tcp_csum);
    } else if (proto == 17U /* UDP */ && l4_len >= 8U) {
        uint16_t udp_csum = pf_rd16_be(l4 + 6U);
        bool had_udp_csum = (udp_csum != 0U);
        if (had_udp_csum && memcmp(old_ip, new_ip, 4U) != 0) {
            udp_csum = pf_csum_adjust32(udp_csum, old_ip, new_ip);
        }
        if (rewrite_port) {
            size_t poff = rewrite_src ? 0U : 2U;
            uint16_t old_p = pf_rd16_be(l4 + poff);
            if (old_p != new_port_host) {
                if (had_udp_csum) {
                    udp_csum = pf_csum_adjust16(udp_csum, old_p, new_port_host);
                }
                pf_wr16_be(l4 + poff, new_port_host);
            }
        }
        if (had_udp_csum) {
            if (udp_csum == 0U) {
                udp_csum = 0xFFFFU;
            }
            pf_wr16_be(l4 + 6U, udp_csum);
        }
    }
    return true;
}

/* ---------------- Bridge L2 FDB Engine ---------------- */

void mb_bridge_fdb_init(mb_bridge_fdb_t *MB_NONNULL fdb, uint32_t max_entries,
                        uint32_t timeout_sec) {
    memset(fdb, 0, sizeof(*fdb));
    if (max_entries == 0U || max_entries > (uint32_t)MB_BRIDGE_FDB_CAP) {
        max_entries = (uint32_t)MB_BRIDGE_FDB_CAP;
    }
    fdb->max_entries = max_entries;
    fdb->timeout_sec = (timeout_sec == 0U) ? 240U : timeout_sec;
}

void mb_bridge_fdb_learn(mb_bridge_fdb_t *MB_NONNULL fdb, const uint8_t mac[MB_NONNULL static 6],
                         uint32_t port_ifindex, uint64_t now_sec, bool is_static) {
    /* Ignore multicast/broadcast source addresses. */
    if ((mac[0] & 0x01U) != 0U || port_ifindex == 0U) {
        return;
    }
    size_t cap = fdb->max_entries;
    if (cap == 0U || cap > MB_BRIDGE_FDB_CAP) {
        cap = MB_BRIDGE_FDB_CAP;
    }
    size_t free_idx = cap;
    size_t oldest_idx = cap;
    uint64_t oldest_exp = UINT64_MAX;

    for (size_t i = 0U; i < cap; i++) {
        mb_bridge_fdb_entry_t *e = &fdb->entries[i];
        if (e->valid && memcmp(e->mac, mac, 6U) == 0) {
            if (!e->is_static || is_static) {
                e->port_ifindex = port_ifindex;
                e->is_static = is_static;
                e->expire_sec = is_static ? 0ULL : (now_sec + (uint64_t)fdb->timeout_sec);
            }
            return;
        }
        if (!e->valid || (!e->is_static && e->expire_sec <= now_sec)) {
            if (free_idx == cap) {
                free_idx = i;
            }
        } else if (!e->is_static && e->expire_sec < oldest_exp) {
            oldest_exp = e->expire_sec;
            oldest_idx = i;
        }
    }
    size_t slot = (free_idx < cap) ? free_idx : oldest_idx;
    if (slot >= cap) {
        return;
    }
    mb_bridge_fdb_entry_t *e = &fdb->entries[slot];
    e->valid = true;
    e->is_static = is_static;
    memcpy(e->mac, mac, 6U);
    e->port_ifindex = port_ifindex;
    e->expire_sec = is_static ? 0ULL : (now_sec + (uint64_t)fdb->timeout_sec);
}

bool mb_bridge_fdb_lookup(const mb_bridge_fdb_t *MB_NONNULL fdb,
                          const uint8_t mac[MB_NONNULL static 6], uint64_t now_sec,
                          uint32_t *MB_NONNULL out_port_ifindex) {
    if ((mac[0] & 0x01U) != 0U) {
        return false;
    }
    size_t cap = fdb->max_entries;
    if (cap == 0U || cap > MB_BRIDGE_FDB_CAP) {
        cap = MB_BRIDGE_FDB_CAP;
    }
    for (size_t i = 0U; i < cap; i++) {
        const mb_bridge_fdb_entry_t *e = &fdb->entries[i];
        if (!e->valid) {
            continue;
        }
        if (!e->is_static && e->expire_sec <= now_sec) {
            continue;
        }
        if (memcmp(e->mac, mac, 6U) == 0) {
            *out_port_ifindex = e->port_ifindex;
            return true;
        }
    }
    return false;
}

void mb_bridge_fdb_flush(mb_bridge_fdb_t *MB_NONNULL fdb, bool flush_static,
                         uint32_t only_ifindex) {
    for (size_t i = 0U; i < MB_BRIDGE_FDB_CAP; i++) {
        mb_bridge_fdb_entry_t *e = &fdb->entries[i];
        if (!e->valid) {
            continue;
        }
        if (only_ifindex != 0U && e->port_ifindex != only_ifindex) {
            continue;
        }
        if (!e->is_static || flush_static) {
            e->valid = false;
        }
    }
}

void mb_bridge_fdb_age(mb_bridge_fdb_t *MB_NONNULL fdb, uint64_t now_sec) {
    for (size_t i = 0U; i < MB_BRIDGE_FDB_CAP; i++) {
        mb_bridge_fdb_entry_t *e = &fdb->entries[i];
        if (e->valid && !e->is_static && e->expire_sec <= now_sec) {
            e->valid = false;
        }
    }
}

bool mb_bridge_fdb_delete(mb_bridge_fdb_t *MB_NONNULL fdb,
                          const uint8_t mac[MB_NONNULL static 6]) {
    for (size_t i = 0U; i < MB_BRIDGE_FDB_CAP; i++) {
        mb_bridge_fdb_entry_t *e = &fdb->entries[i];
        if (e->valid && memcmp(e->mac, mac, 6U) == 0) {
            e->valid = false;
            return true;
        }
    }
    return false;
}

/* ---------------- 802.1Q / QinQ VLAN Tagging Engine ---------------- */

bool mb_vlan_peek(const uint8_t *MB_NONNULL frame, size_t len, uint16_t *MB_NONNULL out_tpid,
                  uint16_t *MB_NONNULL out_vid, uint8_t *MB_NONNULL out_pcp) {
    if (len < 18U) {
        return false;
    }
    uint16_t tpid = pf_rd16_be(frame + 12U);
    if (tpid != MB_VLAN_TPID_8021Q && tpid != MB_VLAN_TPID_QINQ) {
        return false;
    }
    uint16_t tci = pf_rd16_be(frame + 14U);
    *out_tpid = tpid;
    *out_vid = (uint16_t)(tci & 0x0FFFU);
    *out_pcp = (uint8_t)((tci >> 13) & 0x07U);
    return true;
}

bool mb_vlan_encap(const uint8_t *MB_NONNULL in_frame, size_t in_len, uint16_t tpid, uint16_t vid,
                   uint8_t pcp, uint8_t *MB_NONNULL out_frame, size_t out_cap,
                   size_t *MB_NONNULL out_len) {
    if (in_len < 14U || in_len + 4U > out_cap || vid > 4094U) {
        return false;
    }
    if (tpid != MB_VLAN_TPID_8021Q && tpid != MB_VLAN_TPID_QINQ) {
        tpid = MB_VLAN_TPID_8021Q;
    }
    uint16_t tci = (uint16_t)((((uint32_t)(pcp & 0x07U)) << 13) | ((uint32_t)vid & 0x0FFFU));
    memcpy(out_frame, in_frame, 12U);
    pf_wr16_be(out_frame + 12U, tpid);
    pf_wr16_be(out_frame + 14U, tci);
    memcpy(out_frame + 16U, in_frame + 12U, in_len - 12U);
    *out_len = in_len + 4U;
    return true;
}

bool mb_vlan_decap(const uint8_t *MB_NONNULL in_frame, size_t in_len,
                   uint16_t *MB_NONNULL out_tpid, uint16_t *MB_NONNULL out_vid,
                   uint8_t *MB_NONNULL out_pcp, uint8_t *MB_NONNULL out_frame, size_t out_cap,
                   size_t *MB_NONNULL out_len) {
    if (!mb_vlan_peek(in_frame, in_len, out_tpid, out_vid, out_pcp)) {
        return false;
    }
    size_t nlen = in_len - 4U;
    if (nlen < 14U || nlen > out_cap) {
        return false;
    }
    memcpy(out_frame, in_frame, 12U);
    memcpy(out_frame + 12U, in_frame + 16U, in_len - 16U);
    *out_len = nlen;
    return true;
}

/* ---------------- lagg Link Aggregation Selector ---------------- */

static inline uint32_t fnv_mix(uint32_t h, const uint8_t *MB_NONNULL data, size_t n) {
    for (size_t i = 0U; i < n; i++) {
        h ^= (uint32_t)data[i];
        h *= 16777619U;
    }
    return h;
}

uint32_t mb_lagg_hash_frame(const uint8_t *MB_NONNULL frame, size_t len, uint32_t hash_flags) {
    if (hash_flags == 0U) {
        hash_flags = MB_LAGG_HASH_L2 | MB_LAGG_HASH_L3 | MB_LAGG_HASH_L4;
    }
    uint32_t h = 2166136261U;
    if (len < 14U) {
        return fnv_mix(h, frame, len);
    }
    size_t off = 12U;
    uint16_t etype = pf_rd16_be(frame + off);
    off += 2U;
    if ((etype == MB_VLAN_TPID_8021Q || etype == MB_VLAN_TPID_QINQ) && len >= 18U) {
        etype = pf_rd16_be(frame + 16U);
        off = 18U;
    }
    if ((hash_flags & MB_LAGG_HASH_L2) != 0U) {
        h = fnv_mix(h, frame, 12U);
        h ^= (uint32_t)etype;
        h *= 16777619U;
    }
    if (etype == 0x0800U /* IPv4 */ && len >= off + 20U) {
        const uint8_t *ip = frame + off;
        size_t ihl = (size_t)(ip[0] & 0x0FU) * 4U;
        if ((hash_flags & MB_LAGG_HASH_L3) != 0U) {
            h = fnv_mix(h, ip + 12U, 8U);
            h ^= (uint32_t)ip[9];
            h *= 16777619U;
        }
        if ((hash_flags & MB_LAGG_HASH_L4) != 0U && ihl >= 20U &&
            (ip[9] == 6U || ip[9] == 17U) && len >= off + ihl + 4U) {
            h = fnv_mix(h, ip + ihl, 4U);
        }
    } else if (etype == 0x86DDU /* IPv6 */ && len >= off + 40U) {
        const uint8_t *ip6 = frame + off;
        if ((hash_flags & MB_LAGG_HASH_L3) != 0U) {
            h = fnv_mix(h, ip6 + 8U, 32U);
            h ^= (uint32_t)ip6[6];
            h *= 16777619U;
        }
        if ((hash_flags & MB_LAGG_HASH_L4) != 0U && (ip6[6] == 6U || ip6[6] == 17U) &&
            len >= off + 44U) {
            h = fnv_mix(h, ip6 + 40U, 4U);
        }
    }
    return h;
}

bool mb_lagg_select_port(uint32_t proto, const uint32_t *MB_NULLABLE active_ports, size_t n_active,
                         const uint8_t *MB_NONNULL frame, size_t len, uint32_t hash_flags,
                         uint32_t *MB_NONNULL rr_counter, uint32_t *MB_NONNULL out_port) {
    if (active_ports == nullptr || n_active == 0U) {
        return false;
    }
    switch (proto) {
    case MB_LAGG_PROTO_FAILOVER:
        *out_port = active_ports[0];
        return true;
    case MB_LAGG_PROTO_ROUNDROBIN: {
        uint32_t idx = (*rr_counter)++;
        *out_port = active_ports[idx % n_active];
        return true;
    }
    case MB_LAGG_PROTO_LOADBALANCE:
    case MB_LAGG_PROTO_LACP: {
        uint32_t h = mb_lagg_hash_frame(frame, len, hash_flags);
        *out_port = active_ports[h % n_active];
        return true;
    }
    case MB_LAGG_PROTO_BROADCAST:
        *out_port = active_ports[0];
        return true;
    default:
        return false;
    }
}
